#!/usr/bin/env python3
"""Compile and run Boring Browser's C++20 & Rust hot-path micro-benchmarks.

Compiles standalone C++20 hot-path benchmarks at /O2 (-O2 on POSIX) with
clang-cl / clang++ and optionally runs Rust's release-mode bench_adblock
binary, then validates measured p50_us and p95_us timings against checked-in
hardware-tolerant regression budgets in tools/testdata/microbench_budgets.json.

Usage:
  python boring-core/tools/bench/run_microbench.py --check
  python boring-core/tools/bench/run_microbench.py --suite cpp --check
  python boring-core/tools/bench/run_microbench.py --suite rust --check
  python boring-core/tools/bench/run_microbench.py --list
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
TOOLS_DIR = BENCH_DIR.parent
CORE = TOOLS_DIR.parent
RUST_DIR = CORE / "rust"
SHIMS_DIR = TOOLS_DIR / "fuzz" / "shims"
DEFAULT_BUDGETS_PATH = TOOLS_DIR / "testdata" / "microbench_budgets.json"

CPP_HARNESS = "tools/bench/bench_hotpaths.cc"
CPP_SOURCES: tuple[str, ...] = (
    "components/boring/adblock/startup_cache.cc",
    "components/boring/privacy/privacy_shields_v2.cc",
    "components/boring/privacy/link_unwrapper.cc",
    "components/boring/scam/login_impersonation.cc",
    "components/boring/scam/lookalike_brands.cc",
    "components/boring/scam/bitb_oauth_guard.cc",
    "components/boring/search/search_bangs.cc",
    "components/boring/reader/reader_prefs.cc",
    "components/boring/reader/article_archiver.cc",
    "components/boring/folder_copy/folder_sync_crypto.cc",
)

CPP_BENCH_IDS: tuple[str, ...] = (
    "scam_host_index_contains",
    "scam_host_index_deserialize",
    "lna_evaluate",
    "privacy_referer",
    "login_impersonation_detect",
    "folder_sync_encrypt",
    "folder_sync_decrypt",
    "link_unwrapper_unwrap",
    "bitb_oauth_classify",
    "search_bang_expand",
    "article_archiver_sanitize",
)

RUST_BENCH_IDS: tuple[str, ...] = (
    "boring_adblock_check_request",
    "boring_adblock_check_request_multi_2",
    "boring_adblock_url_cosmetic_resources",
    "boring_adblock_url_cosmetic_resources_multi_2",
    "boring_adblock_hidden_class_id_selectors",
    "boring_adblock_hidden_class_id_selectors_multi_2",
    "adblock_hidden_selectors_packed",
    "boring_adblock_check_rules",
    "boring_adblock_deserialize",
    "boring_scamlist_contains",
)

ALL_BENCH_IDS: tuple[str, ...] = (*CPP_BENCH_IDS, *RUST_BENCH_IDS)


def find_compiler(explicit: str | None = None) -> str:
    """Locate clang-cl on Windows or clang++ on POSIX."""
    if explicit:
        return explicit
    if os.name == "nt":
        candidates = (
            Path(
                r"E:\ung-159-112\build\src\third_party\llvm-build\Release+Asserts\bin\clang-cl.exe"
            ),
            Path(
                r"E:\ung-159-58\build\src\third_party\llvm-build\Release+Asserts\bin\clang-cl.exe"
            ),
        )
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        for name in ("clang-cl", "clang++"):
            found = shutil.which(name)
            if found:
                return found
        raise FileNotFoundError(
            "clang-cl.exe or clang++ not found; pass --compiler explicitly"
        )

    for name in ("clang++", "g++"):
        found = shutil.which(name)
        if found:
            return found
    raise FileNotFoundError("clang++ not found on PATH; pass --compiler explicitly")


def build_compile_command(
    *,
    compiler: str,
    out_binary: Path,
    core_dir: Path = CORE,
    shims_dir: Path = SHIMS_DIR,
) -> list[str]:
    """Construct the standalone C++20 /O2 (-O2) compile command."""
    src_files = [
        str(core_dir / CPP_HARNESS),
        *(str(core_dir / src) for src in CPP_SOURCES),
    ]
    is_clang_cl = Path(compiler).stem.lower() == "clang-cl"

    if is_clang_cl:
        return [
            compiler,
            "/nologo",
            "/std:c++20",
            "/EHsc",
            "/O2",
            "/W3",
            "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
            "/DBORING_FOLDER_SYNC_STANDALONE",
            f"/I{core_dir}",
            *src_files,
            f"/Fe:{out_binary}",
            f"/Fo:{out_binary.parent}{os.sep}",
            # Pass bcrypt.lib directly instead of after /link so MSVC/clang-cl's
            # appended _CL_ env flags (e.g. pytest conftest.py) never leak into
            # lld-link as linker inputs.
            "bcrypt.lib",
        ]

    cmd = [
        compiler,
        "-std=c++20",
        "-O2",
        "-Wall",
        "-Wextra",
        f"-I{core_dir}",
    ]
    if os.name == "nt":
        cmd.append("-DBORING_FOLDER_SYNC_STANDALONE")
    else:
        cmd.append(f"-I{shims_dir}")
    cmd.extend(src_files)
    cmd.extend(["-o", str(out_binary)])
    if os.name == "nt":
        cmd.append("-lbcrypt")
    else:
        cmd.append("-lcrypto")
    return cmd


def load_budgets(path: Path = DEFAULT_BUDGETS_PATH) -> dict[str, Any]:
    """Load and validate checked-in micro-benchmark regression budgets."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("budgets"), dict):
        raise ValueError(f"invalid microbench budgets schema in {path}")
    return raw


def evaluate_budgets(
    measured: Mapping[str, Mapping[str, Any]],
    budgets_doc: Mapping[str, Any],
    *,
    expected_ids: Sequence[str] | None = None,
    tolerance_factor: float = 1.0,
) -> dict[str, Any]:
    """Compare measured benchmark results against configured p50/p95 ceilings."""
    if tolerance_factor <= 0:
        raise ValueError("tolerance_factor must be positive")
    budgets_map = budgets_doc.get("budgets", {})
    if not isinstance(budgets_map, Mapping):
        raise ValueError("budgets_doc missing 'budgets' object")

    ids_to_check = (
        list(expected_ids) if expected_ids is not None else sorted(measured.keys())
    )
    violations: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []

    for bench_id in ids_to_check:
        budget = budgets_map.get(bench_id)
        if not isinstance(budget, Mapping):
            violations.append(
                {
                    "id": bench_id,
                    "reason": "missing_budget",
                    "detail": f"no budget entry defined for {bench_id}",
                }
            )
            continue

        sample = measured.get(bench_id)
        if not isinstance(sample, Mapping):
            violations.append(
                {
                    "id": bench_id,
                    "reason": "missing_measurement",
                    "detail": f"benchmark {bench_id} did not emit results",
                }
            )
            continue

        p50 = float(sample.get("p50_us", -1.0))
        p95 = float(sample.get("p95_us", -1.0))
        ops = float(sample.get("ops_per_sec", 0.0))
        max_p50 = float(budget["max_p50_us"]) * tolerance_factor
        max_p95 = float(budget["max_p95_us"]) * tolerance_factor

        row_ok = True
        if p50 < 0 or p95 < 0:
            row_ok = False
            violations.append(
                {
                    "id": bench_id,
                    "reason": "invalid_timing",
                    "detail": f"negative or missing timing (p50={p50}, p95={p95})",
                }
            )
        if p50 > max_p50:
            row_ok = False
            violations.append(
                {
                    "id": bench_id,
                    "reason": "p50_budget_exceeded",
                    "measured_us": p50,
                    "budget_us": round(max_p50, 3),
                    "detail": f"{bench_id} p50 {p50:.3f} us > budget {max_p50:.3f} us",
                }
            )
        if p95 > max_p95:
            row_ok = False
            violations.append(
                {
                    "id": bench_id,
                    "reason": "p95_budget_exceeded",
                    "measured_us": p95,
                    "budget_us": round(max_p95, 3),
                    "detail": f"{bench_id} p95 {p95:.3f} us > budget {max_p95:.3f} us",
                }
            )

        rows.append(
            {
                "id": bench_id,
                "suite": str(budget.get("suite", "")),
                "p50_us": round(p50, 3),
                "max_p50_us": round(max_p50, 3),
                "p95_us": round(p95, 3),
                "max_p95_us": round(max_p95, 3),
                "ops_per_sec": round(ops, 1),
                "passed": row_ok,
            }
        )

    return {
        "passed": len(violations) == 0,
        "checked_count": len(rows),
        "violations": violations,
        "rows": rows,
    }


def run_cpp_benchmarks(
    *,
    compiler: str,
    iters: int,
    deserialize_iters: int,
    crypto_iters: int,
    warmup: int,
) -> dict[str, Any]:
    """Compile and execute bench_hotpaths.cc in a clean temp directory."""
    exe_suffix = ".exe" if os.name == "nt" else ""
    base_tmp = os.environ.get("TMP") or None
    with tempfile.TemporaryDirectory(prefix="boring-microbench-", dir=base_tmp) as tmp:
        work = Path(tmp)
        out_bin = work / f"bench_hotpaths{exe_suffix}"
        compile_cmd = build_compile_command(compiler=compiler, out_binary=out_bin)
        built = subprocess.run(
            compile_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if built.returncode != 0:
            raise RuntimeError(
                f"failed to compile bench_hotpaths.cc (rc={built.returncode}):\n"
                f"{built.stdout}\n{built.stderr}"
            )

        run_cmd = [
            str(out_bin),
            "--iters",
            str(iters),
            "--deserialize-iters",
            str(deserialize_iters),
            "--crypto-iters",
            str(crypto_iters),
            "--warmup",
            str(warmup),
        ]
        ran = subprocess.run(
            run_cmd,
            cwd=work,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if ran.returncode != 0:
            raise RuntimeError(
                f"bench_hotpaths failed (rc={ran.returncode}):\n"
                f"{ran.stdout}\n{ran.stderr}"
            )
        return json.loads(ran.stdout)


def run_rust_benchmarks(
    *,
    iters: int,
    deserialize_iters: int,
    warmup: int,
    rust_dir: Path = RUST_DIR,
) -> dict[str, Any]:
    """Run cargo run --release --locked --bin bench_adblock and parse JSON."""
    cargo = shutil.which("cargo")
    if not cargo:
        raise FileNotFoundError("cargo not found on PATH")
    cmd = [
        cargo,
        "run",
        "--release",
        "--locked",
        "--quiet",
        "--bin",
        "bench_adblock",
        "--",
        "--json",
        "--iters",
        str(iters),
        "--deserialize-iters",
        str(deserialize_iters),
        "--warmup",
        str(warmup),
    ]
    ran = subprocess.run(
        cmd,
        cwd=rust_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if ran.returncode != 0:
        raise RuntimeError(
            f"bench_adblock failed (rc={ran.returncode}):\n{ran.stdout}\n{ran.stderr}"
        )
    return json.loads(ran.stdout)


def render_summary(evaluation: Mapping[str, Any]) -> str:
    """Format a compact ASCII summary table (zero em dashes)."""
    status = "PASS" if evaluation["passed"] else "FAIL"
    lines = [
        f"microbench: {status} ({evaluation['checked_count']} benchmarks checked)",
        f"{'benchmark':38s} {'p50_us':>10s} {'budget':>10s} {'p95_us':>10s} {'budget':>10s} {'ops/s':>12s}  state",
    ]
    for row in evaluation["rows"]:
        tag = "OK" if row["passed"] else "FAIL"
        lines.append(
            f"{row['id']:38s} "
            f"{row['p50_us']:10.3f} {row['max_p50_us']:10.3f} "
            f"{row['p95_us']:10.3f} {row['max_p95_us']:10.3f} "
            f"{row['ops_per_sec']:12.1f}  {tag}"
        )
    for v in evaluation["violations"]:
        lines.append(f"VIOLATION: {v['detail']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Run C++20 and Rust hot-path micro-benchmarks against regression budgets."
    )
    ap.add_argument(
        "--suite",
        choices=("all", "cpp", "rust"),
        default="all",
        help="which benchmark suite(s) to execute (default: all)",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero if any benchmark exceeds its configured budget",
    )
    ap.add_argument(
        "--budgets",
        type=Path,
        default=DEFAULT_BUDGETS_PATH,
        help="path to microbench_budgets.json",
    )
    ap.add_argument(
        "--tolerance-factor",
        type=float,
        default=1.0,
        help="multiplier applied to checked-in budgets (default: 1.0)",
    )
    ap.add_argument("--compiler", default=None, help="override C++20 compiler path")
    ap.add_argument("--iters", type=int, default=500, help="samples per fast benchmark")
    ap.add_argument(
        "--deserialize-iters",
        type=int,
        default=60,
        help="samples for deserialize benchmarks",
    )
    ap.add_argument(
        "--crypto-iters",
        type=int,
        default=40,
        help="samples for PBKDF2/AEAD benchmarks",
    )
    ap.add_argument("--warmup", type=int, default=64, help="warmup iterations")
    ap.add_argument(
        "--json",
        dest="json_out",
        type=Path,
        default=None,
        help="write full JSON report to this path",
    )
    ap.add_argument(
        "--print-json",
        action="store_true",
        help="print JSON report to stdout instead of the text summary",
    )
    ap.add_argument(
        "--list",
        action="store_true",
        help="list registered benchmark IDs and exit",
    )
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        for bid in ALL_BENCH_IDS:
            print(bid)
        return 0

    try:
        budgets_doc = load_budgets(args.budgets)
    except (OSError, ValueError, json.JSONDecodeError) as err:
        print(f"run_microbench: failed to load budgets: {err}", file=sys.stderr)
        return 2

    measured: dict[str, dict[str, Any]] = {}
    expected_ids: list[str] = []

    try:
        if args.suite in ("all", "cpp"):
            compiler = find_compiler(args.compiler)
            cpp_res = run_cpp_benchmarks(
                compiler=compiler,
                iters=args.iters,
                deserialize_iters=args.deserialize_iters,
                crypto_iters=args.crypto_iters,
                warmup=args.warmup,
            )
            measured.update(cpp_res.get("benchmarks", {}))
            expected_ids.extend(CPP_BENCH_IDS)

        if args.suite in ("all", "rust"):
            rust_res = run_rust_benchmarks(
                iters=args.iters,
                deserialize_iters=args.deserialize_iters,
                warmup=args.warmup,
            )
            measured.update(rust_res.get("benchmarks", {}))
            expected_ids.extend(RUST_BENCH_IDS)
    except (FileNotFoundError, RuntimeError, json.JSONDecodeError) as err:
        print(f"run_microbench: {err}", file=sys.stderr)
        return 2

    evaluation = evaluate_budgets(
        measured,
        budgets_doc,
        expected_ids=expected_ids,
        tolerance_factor=args.tolerance_factor,
    )
    report = {
        "schema_version": 1,
        "suite": args.suite,
        "platform": sys.platform,
        "machine": platform.machine(),
        "benchmarks": measured,
        "evaluation": evaluation,
    }

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.print_json:
        print(json.dumps(report, indent=2))
    else:
        print(render_summary(evaluation))

    if args.check and not evaluation["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
