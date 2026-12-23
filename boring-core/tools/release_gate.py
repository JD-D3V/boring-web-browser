#!/usr/bin/env python3
r"""Resumable release-verification orchestrator with safe wave parallelism.

Runs each verification stage once in non-conflicting waves and caches passed
stages in release-gate-state.json keyed by sha256(chrome.exe, chrome.dll,
boring_adblock.dll) plus the repository's git tree hash:

  Wave A (parallel):  unit (connections, patch_budget, security_audit, pytest,
                      plus boring_unittests.exe when present in out/<dir>)
                      + look (icon_identity)
                      || headless (smoke_all --jobs 8, compat_matrix, check_site_breakage)
  Wave B (serial):    window (run_window_pass, skips 4-net-audit)
  Wave C (parallel):  net (net_audit --all --seconds 90 --jobs 8)
                      || package (mini_installer, package, branded_string_check,
                         validate_admx, check_package)
  Wave D (optional):  perf (perf_regression_gate via --stage perf or --perf-report)

Legacy headful look captures (measure_native.py / pages_look.py) only run when
explicitly opted in via --with-look-capture (or --look-dir), in their own
serial desktop wave.

Re-running after fixing one failure skips every stage whose binary + git tree
fingerprint is unchanged, unless --force is passed.

Usage:
  python release_gate.py --dry-run
  python release_gate.py --tree <tree> --out-dir out\Default --stage all
  python release_gate.py --stage unit --stage headless
  python release_gate.py --stage package --force
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
REPO = CORE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import build_config  # noqa: E402

STAGES = ("unit", "headless", "window", "net", "look", "package")
OPTIONAL_STAGES = ("perf",)
ALL_STAGES = (*STAGES, *OPTIONAL_STAGES)
FINGERPRINT_BINARIES = ("chrome.exe", "chrome.dll", "boring_adblock.dll")
OPTIONAL_UNITTEST_BINARY = "boring_unittests.exe"
DEFAULT_PERF_BASELINE = HERE / "testdata" / "perf_baseline_r5.json"
STATE_FILENAME = "release-gate-state.json"
DEFAULT_TREE = build_config.tree_root(use_env=False)
DEFAULT_JOBS = min(12, os.cpu_count() or 12)
DEFAULT_HEADLESS_JOBS = 8
DEFAULT_NET_JOBS = 8
DEFAULT_NET_SECONDS = 90
TARGET_CPU_RE = re.compile(r'^\s*target_cpu\s*=\s*"([^"]+)"')


@dataclass
class CommandSpec:
    label: str
    argv: list[str]
    cwd: Path
    env_overrides: dict[str, str | None] = field(default_factory=dict)


@dataclass
class StagePlan:
    name: str
    commands: list[CommandSpec]
    note: str = ""


@dataclass
class Wave:
    name: str
    lanes: list[list[str]]


def default_tree_root() -> Path:
    """Tree root recorded on '# tree ' in boring-core/UPSTREAM_VERSION."""
    return build_config.tree_root(use_env=False)


def resolve_out_dir(tree: Path, out_dir: str | None = None) -> Path:
    """Resolve output directory from --out-dir, BORING_OUT, or out\\Default."""
    src = tree / "build" / "src"
    chosen = out_dir or os.environ.get("BORING_OUT")
    if not chosen:
        return src / "out" / "Default"
    candidate = Path(chosen)
    return candidate if candidate.is_absolute() else (src / candidate)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_binary_hashes(out_dir: Path) -> dict[str, str | None]:
    """SHA-256 of chrome.exe, chrome.dll, boring_adblock.dll (and optional boring_unittests.exe)."""
    hashes: dict[str, str | None] = {}
    for name in FINGERPRINT_BINARIES:
        path = out_dir / name
        hashes[name] = sha256_file(path) if path.is_file() else None
    unittests_path = out_dir / OPTIONAL_UNITTEST_BINARY
    if unittests_path.is_file():
        hashes[OPTIONAL_UNITTEST_BINARY] = sha256_file(unittests_path)
    return hashes


def compute_git_tree_hash(repo_dir: Path) -> str:
    """Git tree hash of HEAD, folded with any tracked working-tree diff."""
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD^{tree}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "no-git"
    if res.returncode != 0 or not res.stdout.strip():
        return "no-git"
    tree_sha = res.stdout.strip()
    try:
        diff = subprocess.run(
            ["git", "-C", str(repo_dir), "diff", "HEAD"],
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return tree_sha
    if diff.returncode == 0 and diff.stdout:
        dirty = hashlib.sha256(diff.stdout).hexdigest()[:16]
        return f"{tree_sha}+dirty:{dirty}"
    return tree_sha


def compute_fingerprint(out_dir: Path, repo_dir: Path = REPO) -> dict:
    """Combined fingerprint from binary SHA-256s + git tree hash."""
    binaries = compute_binary_hashes(out_dir)
    git_tree = compute_git_tree_hash(repo_dir)
    payload = json.dumps(
        {"binaries": binaries, "git_tree": git_tree},
        sort_keys=True,
    ).encode("utf-8")
    return {
        "key": hashlib.sha256(payload).hexdigest(),
        "binaries": binaries,
        "git_tree": git_tree,
    }


def load_state(path: Path) -> dict:
    """Read release-gate-state.json, returning an empty structure if missing/corrupt."""
    if not path.is_file():
        return {"version": 1, "stages": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "stages": {}}
    if not isinstance(data, dict) or not isinstance(data.get("stages"), dict):
        return {"version": 1, "stages": {}}
    return data


def save_state(path: Path, state: dict) -> None:
    """Atomically persist release-gate-state.json."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".release-gate-", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(state, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def is_stage_cached(state: dict, stage: str, fingerprint_key: str) -> bool:
    """True when this stage already passed for the exact current fingerprint."""
    entry = state.get("stages", {}).get(stage)
    if not isinstance(entry, dict):
        return False
    return entry.get("status") == "pass" and entry.get("fingerprint") == fingerprint_key


def parse_stages(raw: list[str] | None) -> list[str]:
    """Expand --stage values (single, repeated, comma-separated, or 'all')."""
    if not raw:
        return list(STAGES)
    tokens: list[str] = []
    for item in raw:
        for part in item.split(","):
            name = part.strip().lower()
            if name:
                tokens.append(name)
    if not tokens:
        return list(STAGES)
    unknown = [t for t in tokens if t != "all" and t not in ALL_STAGES]
    if unknown:
        valid = ", ".join((*ALL_STAGES, "all"))
        raise ValueError(f"unknown stage(s): {', '.join(unknown)} (valid: {valid})")
    if "all" in tokens:
        extras = [s for s in OPTIONAL_STAGES if s in tokens]
        return [*STAGES, *extras]
    # Preserve canonical execution order without duplicates.
    wanted = set(tokens)
    return [s for s in ALL_STAGES if s in wanted]


def read_chromium_version(src: Path) -> str:
    version_file = src / "chrome" / "VERSION"
    if not version_file.is_file():
        return ""
    parts = {}
    for line in version_file.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parts[k.strip()] = v.strip()
    keys = ("MAJOR", "MINOR", "BUILD", "PATCH")
    if all(k in parts for k in keys):
        return ".".join(parts[k] for k in keys)
    return ""


def newest_artifact(directory: Path, pattern: str) -> Path | None:
    if not directory.is_dir():
        return None
    hits = sorted(directory.glob(pattern), key=lambda p: p.stat().st_mtime)
    return hits[-1] if hits else None


def find_look_dir(
    explicit: str | None = None, *, with_capture: bool = False
) -> Path | None:
    """Locate optional legacy measure_native.py / pages_look.py folder.

    Returns None unless `explicit` is given or `with_capture=True`, so the look
    stage runs icon_identity.py without accidentally triggering the 18-25 min
    legacy capture pass on checkouts where look107 exists.
    """
    if explicit:
        path = Path(explicit)
        return path if path.is_dir() else None
    if not with_capture:
        return None
    for candidate in (
        HERE,
        REPO / ".workflow" / "scratch" / "r4" / "build" / "look107",
    ):
        if (candidate / "measure_native.py").is_file():
            return candidate
    return None


def _stage_uses_headful(plan: StagePlan) -> bool:
    return any(
        spec.env_overrides.get("BORING_ALLOW_HEADFUL") == "1" for spec in plan.commands
    )


def build_execution_waves(
    selected: list[str],
    plans: dict[str, StagePlan],
    *,
    serial: bool = False,
) -> list[Wave]:
    """Group selected stages into safe execution waves.

    - Wave A (parallel): unit + look (when offline icon_identity only) || headless
    - Wave B (serial, exclusive desktop): window (and look if headful capture enabled)
    - Wave C (parallel): net || package
    """
    if serial:
        return [Wave(stage, [[stage]]) for stage in selected]

    selected_set = set(selected)
    look_headful = "look" in plans and _stage_uses_headful(plans["look"])
    waves: list[Wave] = []

    lane_a1 = [
        s
        for s in ("unit", "look")
        if s in selected_set and (s != "look" or not look_headful)
    ]
    lane_a2 = ["headless"] if "headless" in selected_set else []
    wave_a_lanes = [lane for lane in (lane_a1, lane_a2) if lane]
    if wave_a_lanes:
        waves.append(Wave("Wave A", wave_a_lanes))

    if "window" in selected_set:
        waves.append(Wave("Wave B", [["window"]]))
    if look_headful and "look" in selected_set:
        waves.append(Wave("Wave B (look capture)", [["look"]]))

    lane_c1 = ["net"] if "net" in selected_set else []
    lane_c2 = ["package"] if "package" in selected_set else []
    wave_c_lanes = [lane for lane in (lane_c1, lane_c2) if lane]
    if wave_c_lanes:
        waves.append(Wave("Wave C", wave_c_lanes))

    if "perf" in selected_set:
        waves.append(Wave("Wave D (perf)", [["perf"]]))

    return waves


def base_tool_env(tree: Path, out_dir: Path) -> dict[str, str | None]:
    """Standard environment overrides for verification tools and check_package."""
    tmp_dir = r"E:\tmp" if os.name == "nt" else tempfile.gettempdir()
    return {
        "BORING_OUT": str(out_dir),
        "BORING_SRC": str(tree / "build" / "src"),
        "TMP": tmp_dir,
        "TEMP": tmp_dir,
        "PYTHONUTF8": "1",
    }


def detect_out_arch(out_dir: Path, explicit_arch: str | None = None) -> str:
    """Resolve target Windows arch (x64 or arm64) from flag or out/<dir>/args.gn."""
    if explicit_arch is not None:
        return build_config.normalize_arch(explicit_arch)
    args_gn = out_dir / "args.gn"
    if args_gn.is_file():
        try:
            for raw in args_gn.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                stripped = raw.split("#", 1)[0].strip()
                match = TARGET_CPU_RE.match(stripped)
                if match:
                    candidate = match.group(1).strip().lower()
                    if candidate in build_config.SUPPORTED_ARCHES:
                        return build_config.normalize_arch(candidate)
        except OSError:
            pass
    return build_config.DEFAULT_ARCH


def discover_js_test_suites(repo_dir: Path = REPO) -> list[Path]:
    """Discover all isolated-world JS test suites (mirrors .github/workflows/tests.yml)."""
    boring_dir = repo_dir / "boring-core" / "components" / "boring"
    suites: list[Path] = []
    if boring_dir.is_dir():
        suites.extend(sorted(boring_dir.rglob("test_*.js")))
    proto_test = (
        repo_dir / "boring-core" / "tools" / "tests" / "assistance_protocol.test.cjs"
    )
    if proto_test.is_file():
        suites.append(proto_test)
    return suites


def build_extended_unit_commands(
    tree: Path,
    out_dir: Path,
    *,
    repo_dir: Path = REPO,
) -> list[CommandSpec]:
    """Build validate_admx, node --test, and cargo test --locked commands for unit."""
    base_env = base_tool_env(tree, out_dir)
    tools_dir = repo_dir / "boring-core" / "tools"
    rust_dir = repo_dir / "boring-core" / "rust"
    cmds: list[CommandSpec] = [
        CommandSpec(
            label="validate_admx",
            argv=[sys.executable, str(tools_dir / "validate_admx.py")],
            cwd=repo_dir,
            env_overrides=dict(base_env),
        ),
    ]
    js_suites = discover_js_test_suites(repo_dir)
    if js_suites:
        cmds.append(
            CommandSpec(
                label="js_tests",
                argv=["node", "--test", *(str(p) for p in js_suites)],
                cwd=repo_dir,
                env_overrides=dict(base_env),
            )
        )
    if (rust_dir / "Cargo.toml").is_file():
        cmds.append(
            CommandSpec(
                label="cargo_test",
                argv=["cargo", "test", "--locked"],
                cwd=rust_dir,
                env_overrides=dict(base_env),
            )
        )
    return cmds


def build_stage_plans(
    tree: Path,
    out_dir: Path,
    logs_dir: Path,
    *,
    jobs: int = DEFAULT_JOBS,
    net_seconds: int = DEFAULT_NET_SECONDS,
    headless_jobs: int = DEFAULT_HEADLESS_JOBS,
    net_jobs: int = DEFAULT_NET_JOBS,
    look_dir: Path | None = None,
    perf_report: Path | None = None,
    perf_baseline: Path | None = None,
    arch: str | None = None,
    with_full_unit: bool = False,
) -> dict[str, StagePlan]:
    """Construct the exact non-overlapping command plan for every stage."""
    _ = detect_out_arch(out_dir, arch)
    base_env = base_tool_env(tree, out_dir)

    unit_cmds = [
        CommandSpec(
            label="check_connections",
            argv=[sys.executable, str(HERE / "check_connections.py")],
            cwd=REPO,
            env_overrides=dict(base_env),
        ),
        CommandSpec(
            label="patch_budget",
            argv=[
                sys.executable,
                str(HERE / "patch_budget.py"),
                "--check",
            ],
            cwd=REPO,
            env_overrides=dict(base_env),
        ),
        CommandSpec(
            label="security_audit",
            argv=[
                sys.executable,
                str(HERE / "security_audit.py"),
                "--out-dir",
                str(out_dir),
                "--repo",
                str(REPO),
                "--json",
                str(logs_dir / "security-audit.json"),
                "--markdown",
                "-",
            ],
            cwd=REPO,
            env_overrides=dict(base_env),
        ),
        CommandSpec(
            label="pytest",
            argv=[
                sys.executable,
                "-m",
                "pytest",
                "-n",
                "auto",
                str(HERE / "tests"),
            ],
            cwd=REPO,
            env_overrides=dict(base_env),
        ),
    ]
    boring_unittests_exe = out_dir / OPTIONAL_UNITTEST_BINARY
    if boring_unittests_exe.is_file():
        unit_cmds.append(
            CommandSpec(
                label="boring_unittests",
                argv=[str(boring_unittests_exe)],
                cwd=out_dir,
                env_overrides=dict(base_env),
            )
        )
    if with_full_unit:
        unit_cmds.extend(build_extended_unit_commands(tree, out_dir, repo_dir=REPO))

    # Headless stage explicitly strips BORING_ALLOW_HEADFUL so headful smokes
    # NEVER overlap with the window stage.
    headless_env = dict(base_env)
    headless_env["BORING_ALLOW_HEADFUL"] = None
    headless_chrome = str(out_dir / "chrome.exe")
    headless_cmds = [
        CommandSpec(
            label="smoke_all (headless)",
            argv=[
                sys.executable,
                str(HERE / "smoke_all.py"),
                "--out-dir",
                str(out_dir),
                "--jobs",
                str(max(1, int(headless_jobs))),
            ],
            cwd=HERE,
            env_overrides=dict(headless_env),
        ),
        CommandSpec(
            label="compat_matrix (headless)",
            argv=[
                sys.executable,
                str(HERE / "compat_matrix.py"),
                "--browser",
                headless_chrome,
                "--json",
                str(logs_dir / "compat-matrix.json"),
                "--markdown",
                str(logs_dir / "compat-matrix.md"),
            ],
            cwd=HERE,
            env_overrides=dict(headless_env),
        ),
        CommandSpec(
            label="check_site_breakage (headless)",
            argv=[
                sys.executable,
                str(HERE / "check_site_breakage.py"),
                "--headless",
                "--browser",
                headless_chrome,
                "--json",
                str(logs_dir / "site-breakage.json"),
                "--markdown",
                str(logs_dir / "site-breakage.md"),
            ],
            cwd=HERE,
            env_overrides=dict(headless_env),
        ),
    ]

    # Window stage skips 4-net-audit so the net stage runs net_audit.py once.
    window_env = dict(base_env)
    window_env["BORING_ALLOW_HEADFUL"] = "1"
    window_cmds = [
        CommandSpec(
            label="run_window_pass (no net-audit)",
            argv=[
                sys.executable,
                str(HERE / "run_window_pass.py"),
                "--build",
                str(out_dir),
                "--out",
                str(logs_dir / "window-pass"),
                "--skip",
                "4-net-audit",
                "--yes",
            ],
            cwd=HERE,
            env_overrides=window_env,
        ),
    ]

    net_env = dict(base_env)
    net_env["BORING_ALLOW_HEADFUL"] = "1"
    net_cmds = [
        CommandSpec(
            label="net_audit",
            argv=[
                sys.executable,
                str(HERE / "net_audit.py"),
                "--all",
                "--seconds",
                str(net_seconds),
                "--jobs",
                str(max(1, int(net_jobs))),
                "--out",
                str(logs_dir / "net"),
            ],
            cwd=HERE,
            env_overrides=net_env,
        ),
    ]

    look_cmds = [
        CommandSpec(
            label="icon_identity",
            argv=[
                sys.executable,
                str(HERE / "icon_identity.py"),
                "--exe",
                str(out_dir / "chrome.exe"),
                "--out",
                str(logs_dir / "icons"),
            ],
            cwd=HERE,
            env_overrides=dict(base_env),
        ),
    ]
    if look_dir is not None:
        if (look_dir / "measure_native.py").is_file():
            look_cmds.append(
                CommandSpec(
                    label="measure_native",
                    argv=[
                        sys.executable,
                        "-B",
                        "-u",
                        str(look_dir / "measure_native.py"),
                        "capture",
                        "--plan",
                        "full",
                    ],
                    cwd=look_dir,
                    env_overrides={**base_env, "BORING_ALLOW_HEADFUL": "1"},
                )
            )
        if (look_dir / "pages_look.py").is_file():
            pages_out = str(logs_dir / "pages-look")
            look_cmds.append(
                CommandSpec(
                    label="pages_look (light)",
                    argv=[
                        sys.executable,
                        "-B",
                        "-u",
                        str(look_dir / "pages_look.py"),
                        pages_out,
                    ],
                    cwd=look_dir,
                    env_overrides={
                        **base_env,
                        "BORING_ALLOW_HEADFUL": "1",
                        "LOOK_DARK": None,
                    },
                )
            )
            look_cmds.append(
                CommandSpec(
                    label="pages_look (dark)",
                    argv=[
                        sys.executable,
                        "-B",
                        "-u",
                        str(look_dir / "pages_look.py"),
                        pages_out,
                    ],
                    cwd=look_dir,
                    env_overrides={
                        **base_env,
                        "BORING_ALLOW_HEADFUL": "1",
                        "LOOK_DARK": "1",
                    },
                )
            )

    pkg_jobs = max(1, int(jobs))
    package_cmds = [
        CommandSpec(
            label="mini_installer",
            argv=[
                "cmd",
                "/c",
                str(HERE / "build_chrome.bat"),
                "-j",
                str(pkg_jobs),
                "mini_installer",
            ],
            cwd=REPO,
            env_overrides=dict(base_env),
        ),
        CommandSpec(
            label="package.py",
            argv=[sys.executable, str(tree / "package.py")],
            cwd=tree,
            env_overrides=dict(base_env),
        ),
        CommandSpec(
            label="branded_string_check (--leftovers)",
            argv=[
                sys.executable,
                str(HERE / "branded_string_check.py"),
                "--leftovers",
                "--out",
                str(out_dir),
            ],
            cwd=HERE,
            env_overrides=dict(base_env),
        ),
        CommandSpec(
            label="validate_admx",
            argv=[
                sys.executable,
                str(HERE / "validate_admx.py"),
            ],
            cwd=REPO,
            env_overrides=dict(base_env),
        ),
    ]

    baseline_path = (
        perf_baseline if perf_baseline is not None else DEFAULT_PERF_BASELINE
    )
    if perf_report is not None:
        perf_cmds = [
            CommandSpec(
                label="perf_regression_gate",
                argv=[
                    sys.executable,
                    str(HERE / "perf_regression_gate.py"),
                    "--baseline",
                    str(baseline_path),
                    "--candidate",
                    str(perf_report),
                    "--json",
                    str(logs_dir / "perf-regression.json"),
                    "--markdown",
                    str(logs_dir / "perf-regression.md"),
                ],
                cwd=REPO,
                env_overrides=dict(base_env),
            ),
        ]
    else:
        candidate_json = logs_dir / "bench-candidate.json"
        perf_cmds = [
            CommandSpec(
                label="bench_compare (headless)",
                argv=[
                    sys.executable,
                    str(HERE / "bench_compare.py"),
                    "--headless",
                    "--with-workload",
                    "--boring",
                    headless_chrome,
                    "--json",
                    str(candidate_json),
                    "--markdown",
                    str(logs_dir / "bench-candidate.md"),
                ],
                cwd=HERE,
                env_overrides=dict(headless_env),
            ),
            CommandSpec(
                label="perf_regression_gate",
                argv=[
                    sys.executable,
                    str(HERE / "perf_regression_gate.py"),
                    "--baseline",
                    str(baseline_path),
                    "--candidate",
                    str(candidate_json),
                    "--json",
                    str(logs_dir / "perf-regression.json"),
                    "--markdown",
                    str(logs_dir / "perf-regression.md"),
                ],
                cwd=REPO,
                env_overrides=dict(base_env),
            ),
        ]

    return {
        "unit": StagePlan("unit", unit_cmds),
        "headless": StagePlan("headless", headless_cmds),
        "window": StagePlan("window", window_cmds),
        "net": StagePlan("net", net_cmds),
        "look": StagePlan("look", look_cmds),
        "package": StagePlan("package", package_cmds),
        "perf": StagePlan("perf", perf_cmds),
    }


def apply_env_overrides(
    base: dict[str, str], overrides: dict[str, str | None]
) -> dict[str, str]:
    env = dict(base)
    for key, value in overrides.items():
        if value is None:
            env.pop(key, None)
        else:
            env[key] = value
    return env


def run_command_spec(spec: CommandSpec, log_path: Path) -> int:
    env = apply_env_overrides(dict(os.environ), spec.env_overrides)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a", encoding="utf-8", errors="replace") as log:
        log.write(f"\n$ {' '.join(spec.argv)}\n")
        log.flush()
        proc = subprocess.run(
            spec.argv,
            cwd=str(spec.cwd),
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
    return proc.returncode


def run_stage(
    plan: StagePlan,
    tree: Path,
    out_dir: Path,
    logs_dir: Path,
    runner=run_command_spec,
    *,
    arch: str | None = None,
) -> tuple[int, float, Path]:
    log_path = logs_dir / f"{plan.name}.log"
    started = time.monotonic()
    for spec in plan.commands:
        code = runner(spec, log_path)
        if code != 0:
            return code, time.monotonic() - started, log_path

    # Post-package artifact verification reads the newest zip/installer written
    # by package.py right above for the active target architecture (x64/arm64).
    if plan.name == "package":
        resolved_arch = detect_out_arch(out_dir, arch)
        zip_path = newest_artifact(tree / "build", f"*_windows_{resolved_arch}.zip")
        installer = newest_artifact(tree / "build", f"*_installer_{resolved_arch}.exe")
        if not zip_path or not installer:
            return 1, time.monotonic() - started, log_path
        version = read_chromium_version(tree / "build" / "src")
        argv = [
            sys.executable,
            str(HERE / "check_package.py"),
            "--zip",
            str(zip_path),
            "--installer",
            str(installer),
            "--arch",
            resolved_arch,
        ]
        if version:
            argv.extend(["--expect-version", version])
        check_spec = CommandSpec(
            label="check_package",
            argv=argv,
            cwd=HERE,
            env_overrides=base_tool_env(tree, out_dir),
        )
        code = runner(check_spec, log_path)
        if code != 0:
            return code, time.monotonic() - started, log_path

    return 0, time.monotonic() - started, log_path


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Resumable release verification orchestrator (no stage overlap)."
    )
    ap.add_argument(
        "--tree",
        default=None,
        help="Chromium build tree root (defaults to UPSTREAM_VERSION '# tree')",
    )
    ap.add_argument(
        "--out-dir",
        default=None,
        help="build output dir (relative to <tree>\\build\\src or absolute; defaults to BORING_OUT or out\\Default)",
    )
    ap.add_argument(
        "--stage",
        action="append",
        default=None,
        help="stage(s) to run: unit|headless|window|net|look|package|perf|all (repeatable or comma-separated; perf is opt-in or enabled by --perf-report)",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="ignore cached stage completions and re-run selected stages",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="print fingerprint, cache status, and planned commands without running",
    )
    ap.add_argument(
        "--state-file",
        default=None,
        help=f"path to cache state file (defaults to <out-dir>\\{STATE_FILENAME})",
    )
    ap.add_argument(
        "--logs-dir",
        default=None,
        help="directory for stage logs (defaults to logs\\release-gate-<timestamp>)",
    )
    ap.add_argument(
        "--jobs",
        type=int,
        default=DEFAULT_JOBS,
        help=f"parallelism for mini_installer build (default {DEFAULT_JOBS})",
    )
    ap.add_argument(
        "--net-seconds",
        type=int,
        default=DEFAULT_NET_SECONDS,
        help=f"seconds per scenario for net_audit.py (default {DEFAULT_NET_SECONDS})",
    )
    ap.add_argument(
        "--look-dir",
        default=None,
        help="optional directory containing measure_native.py / pages_look.py (implies --with-look-capture)",
    )
    ap.add_argument(
        "--with-look-capture",
        action="store_true",
        help="also run legacy measure_native.py / pages_look.py capture pass in look stage",
    )
    ap.add_argument(
        "--serial",
        action="store_true",
        help="disable wave parallelism and run selected stages one at a time",
    )
    ap.add_argument(
        "--perf-report",
        default=None,
        help="existing bench_compare.py JSON report to gate via perf_regression_gate.py (enables the perf stage automatically)",
    )
    ap.add_argument(
        "--perf-baseline",
        default=None,
        help="baseline bench_compare.py JSON report for the perf stage (defaults to testdata/perf_baseline_r5.json)",
    )
    ap.add_argument(
        "--arch",
        choices=build_config.SUPPORTED_ARCHES,
        default=None,
        help="target Windows architecture for package verification (x64 or arm64; auto-detected from args.gn or defaults to x64)",
    )
    ap.add_argument(
        "--full-unit",
        "--with-full-unit",
        dest="full_unit",
        action="store_true",
        help="also run validate_admx.py, isolated-world JS (node --test), and Rust (cargo test --locked) inside the unit stage",
    )
    ap.add_argument(
        "--keep-going",
        action="store_true",
        help="continue running remaining stages after a failure",
    )
    return ap


def _describe_wave(wave: Wave) -> str:
    mode = "parallel" if len(wave.lanes) > 1 else "serial"
    lanes_text = " || ".join(" + ".join(lane) for lane in wave.lanes)
    return f"{wave.name} ({mode}: {lanes_text})"


def main(argv: list[str] | None = None, *, runner=run_command_spec) -> int:
    ap = _build_parser()
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)

    try:
        selected = parse_stages(args.stage)
    except ValueError as err:
        print(f"release_gate: {err}", file=sys.stderr)
        return 2
    if args.perf_report and "perf" not in selected:
        selected.append("perf")

    tree = Path(args.tree).resolve() if args.tree else default_tree_root()
    out_dir = resolve_out_dir(tree, args.out_dir)
    state_path = (
        Path(args.state_file).resolve()
        if args.state_file
        else (out_dir / STATE_FILENAME)
    )
    stamp = time.strftime("%Y%m%d-%H%M%S")
    logs_dir = (
        Path(args.logs_dir).resolve()
        if args.logs_dir
        else (REPO / "logs" / f"release-gate-{stamp}")
    )

    fingerprint = compute_fingerprint(out_dir, REPO)
    state = load_state(state_path)
    look_dir = find_look_dir(args.look_dir, with_capture=args.with_look_capture)
    perf_report = Path(args.perf_report).resolve() if args.perf_report else None
    perf_baseline = Path(args.perf_baseline).resolve() if args.perf_baseline else None
    arch = detect_out_arch(out_dir, args.arch)
    plans = build_stage_plans(
        tree,
        out_dir,
        logs_dir,
        jobs=args.jobs,
        net_seconds=args.net_seconds,
        look_dir=look_dir,
        perf_report=perf_report,
        perf_baseline=perf_baseline,
        arch=arch,
        with_full_unit=args.full_unit,
    )
    waves = build_execution_waves(selected, plans, serial=args.serial)

    print(f"release_gate: tree={tree} out={out_dir}")
    print(
        f"  fingerprint: {fingerprint['key'][:16]}  git={fingerprint['git_tree'][:24]}"
    )
    for name, digest in fingerprint["binaries"].items():
        print(f"  {name:<20} {digest[:16] if digest else 'MISSING'}")
    print(f"  state file:  {state_path}")
    print(f"  stages:      {', '.join(selected)}")
    print(f"  waves:       {'; '.join(_describe_wave(w) for w in waves)}")

    if args.dry_run:
        print("\nDry run plan (nothing executed):")
        for wave in waves:
            print(f"\n-- {_describe_wave(wave)} --")
            for lane in wave.lanes:
                for stage in lane:
                    cached = (not args.force) and is_stage_cached(
                        state, stage, fingerprint["key"]
                    )
                    tag = "CACHED (would skip)" if cached else "RUN"
                    print(f"\n[{stage}] {tag}")
                    for spec in plans[stage].commands:
                        print(f"  ({spec.label}) $ {' '.join(spec.argv)}")
        return 0

    state["version"] = 1
    state["fingerprint"] = fingerprint["key"]
    state["binaries"] = fingerprint["binaries"]
    state["git_tree"] = fingerprint["git_tree"]
    state.setdefault("stages", {})

    state_lock = threading.Lock()
    results_by_stage: dict[str, tuple[str, float]] = {}
    failed = 0

    def _run_lane(lane_stages: list[str]) -> int:
        lane_failed = 0
        for stage in lane_stages:
            with state_lock:
                print(f"\n[{stage}] running...", flush=True)
            code, elapsed, log_path = run_stage(
                plans[stage], tree, out_dir, logs_dir, runner=runner, arch=arch
            )
            status = "pass" if code == 0 else "fail"
            with state_lock:
                state["stages"][stage] = {
                    "status": status,
                    "exit_code": code,
                    "fingerprint": fingerprint["key"],
                    "seconds": round(elapsed, 2),
                    "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
                    "log": str(log_path),
                }
                save_state(state_path, state)
                print(
                    f"[{stage}] {status.upper()} (exit {code}, {elapsed:.1f}s) -> {log_path}",
                    flush=True,
                )
                results_by_stage[stage] = (status, elapsed)
            if code != 0:
                lane_failed += 1
                if not args.keep_going:
                    break
        return lane_failed

    for wave in waves:
        active_lanes: list[list[str]] = []
        for lane in wave.lanes:
            pending: list[str] = []
            for stage in lane:
                if not args.force and is_stage_cached(state, stage, fingerprint["key"]):
                    with state_lock:
                        print(
                            f"\n[{stage}] CACHED (fingerprint {fingerprint['key'][:12]} unchanged)",
                            flush=True,
                        )
                        results_by_stage[stage] = ("cached", 0.0)
                else:
                    pending.append(stage)
            if pending:
                active_lanes.append(pending)

        if not active_lanes:
            continue

        wave_failed = 0
        if len(active_lanes) == 1:
            wave_failed += _run_lane(active_lanes[0])
        else:
            with state_lock:
                print(f"\n-- {_describe_wave(wave)} --", flush=True)
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=len(active_lanes)
            ) as pool:
                futures = [pool.submit(_run_lane, lane) for lane in active_lanes]
                for fut in concurrent.futures.as_completed(futures):
                    wave_failed += fut.result()

        failed += wave_failed
        if wave_failed and not args.keep_going:
            break

    print("\nSummary")
    print("-------")
    for stage in selected:
        if stage in results_by_stage:
            status, elapsed = results_by_stage[stage]
            print(f"  {stage:<12} {status:<8} {elapsed:6.1f}s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
