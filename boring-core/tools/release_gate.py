#!/usr/bin/env python3
r"""Resumable release-verification orchestrator with zero stage overlap.

Runs each verification stage once in order and caches passed stages in
release-gate-state.json keyed by sha256(chrome.exe, chrome.dll,
boring_adblock.dll) plus the repository's git tree hash:

  1. unit      offline Python tool tests (pytest -n auto) + connections check
  2. headless  smoke_all.py strictly headless-only (BORING_ALLOW_HEADFUL unset)
  3. window    run_window_pass.py (skips 4-net-audit so net runs only once)
  4. net       net_audit.py --all (single run, full dwell windows)
  5. look      icon_identity.py plus optional measure_native / pages_look
  6. package   mini_installer, package.py, check_package.py, branded leftovers

Re-running after fixing one failure skips every stage whose binary + git tree
fingerprint is unchanged, unless --force is passed.

Usage:
  python release_gate.py --dry-run
  python release_gate.py --tree E:\ung-158-107 --out-dir out\Default --stage all
  python release_gate.py --stage unit --stage headless
  python release_gate.py --stage package --force
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
REPO = CORE.parent

STAGES = ("unit", "headless", "window", "net", "look", "package")
FINGERPRINT_BINARIES = ("chrome.exe", "chrome.dll", "boring_adblock.dll")
STATE_FILENAME = "release-gate-state.json"
DEFAULT_TREE = Path(r"E:\ung-158-107")
DEFAULT_JOBS = min(12, os.cpu_count() or 12)
DEFAULT_NET_SECONDS = 90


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


def default_tree_root() -> Path:
    """Tree root recorded on '# tree ' in boring-core/UPSTREAM_VERSION."""
    version_file = CORE / "UPSTREAM_VERSION"
    if version_file.is_file():
        for line in version_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("# tree "):
                raw = line[len("# tree ") :].strip()
                if raw:
                    return Path(raw)
    return DEFAULT_TREE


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
    """SHA-256 of chrome.exe, chrome.dll, and boring_adblock.dll (or None if missing)."""
    hashes: dict[str, str | None] = {}
    for name in FINGERPRINT_BINARIES:
        path = out_dir / name
        hashes[name] = sha256_file(path) if path.is_file() else None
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
    if not tokens or "all" in tokens:
        return list(STAGES)
    unknown = [t for t in tokens if t not in STAGES]
    if unknown:
        valid = ", ".join((*STAGES, "all"))
        raise ValueError(f"unknown stage(s): {', '.join(unknown)} (valid: {valid})")
    # Preserve canonical execution order without duplicates.
    wanted = set(tokens)
    return [s for s in STAGES if s in wanted]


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


def find_look_dir(explicit: str | None = None) -> Path | None:
    """Locate optional measure_native.py / pages_look.py folder if present."""
    if explicit:
        path = Path(explicit)
        return path if path.is_dir() else None
    for candidate in (
        HERE,
        REPO / ".workflow" / "scratch" / "r4" / "build" / "look107",
    ):
        if (candidate / "measure_native.py").is_file():
            return candidate
    return None


def build_stage_plans(
    tree: Path,
    out_dir: Path,
    logs_dir: Path,
    *,
    jobs: int = DEFAULT_JOBS,
    net_seconds: int = DEFAULT_NET_SECONDS,
    look_dir: Path | None = None,
) -> dict[str, StagePlan]:
    """Construct the exact non-overlapping command plan for every stage."""
    src = tree / "build" / "src"
    base_env: dict[str, str | None] = {
        "BORING_OUT": str(out_dir),
        "BORING_SRC": str(src),
        "TMP": r"E:\tmp" if os.name == "nt" else tempfile.gettempdir(),
        "TEMP": r"E:\tmp" if os.name == "nt" else tempfile.gettempdir(),
        "PYTHONUTF8": "1",
    }

    unit_cmds = [
        CommandSpec(
            label="check_connections",
            argv=[sys.executable, str(HERE / "check_connections.py")],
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

    # Headless stage explicitly strips BORING_ALLOW_HEADFUL so headful smokes
    # NEVER overlap with the window stage.
    headless_env = dict(base_env)
    headless_env["BORING_ALLOW_HEADFUL"] = None
    headless_cmds = [
        CommandSpec(
            label="smoke_all (headless)",
            argv=[
                sys.executable,
                str(HERE / "smoke_all.py"),
                "--out-dir",
                str(out_dir),
            ],
            cwd=HERE,
            env_overrides=headless_env,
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
    ]

    return {
        "unit": StagePlan("unit", unit_cmds),
        "headless": StagePlan("headless", headless_cmds),
        "window": StagePlan("window", window_cmds),
        "net": StagePlan("net", net_cmds),
        "look": StagePlan("look", look_cmds),
        "package": StagePlan("package", package_cmds),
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
) -> tuple[int, float, Path]:
    log_path = logs_dir / f"{plan.name}.log"
    started = time.monotonic()
    for spec in plan.commands:
        code = runner(spec, log_path)
        if code != 0:
            return code, time.monotonic() - started, log_path

    # Post-package artifact verification reads the newest zip/installer written
    # by package.py right above.
    if plan.name == "package":
        zip_path = newest_artifact(tree / "build", "*_windows_x64.zip")
        installer = newest_artifact(tree / "build", "*_installer_x64.exe")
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
        ]
        if version:
            argv.extend(["--expect-version", version])
        check_spec = CommandSpec(
            label="check_package",
            argv=argv,
            cwd=HERE,
            env_overrides={"BORING_OUT": str(out_dir)},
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
        help="Chromium build tree root (defaults to UPSTREAM_VERSION '# tree' or E:\\ung-158-107)",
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
        help="stage(s) to run: unit|headless|window|net|look|package|all (repeatable or comma-separated)",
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
        help="optional directory containing measure_native.py / pages_look.py",
    )
    ap.add_argument(
        "--keep-going",
        action="store_true",
        help="continue running remaining stages after a failure",
    )
    return ap


def main(argv: list[str] | None = None, *, runner=run_command_spec) -> int:
    ap = _build_parser()
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)

    try:
        selected = parse_stages(args.stage)
    except ValueError as err:
        print(f"release_gate: {err}", file=sys.stderr)
        return 2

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
    look_dir = find_look_dir(args.look_dir)
    plans = build_stage_plans(
        tree,
        out_dir,
        logs_dir,
        jobs=args.jobs,
        net_seconds=args.net_seconds,
        look_dir=look_dir,
    )

    print(f"release_gate: tree={tree} out={out_dir}")
    print(
        f"  fingerprint: {fingerprint['key'][:16]}  git={fingerprint['git_tree'][:24]}"
    )
    for name, digest in fingerprint["binaries"].items():
        print(f"  {name:<20} {digest[:16] if digest else 'MISSING'}")
    print(f"  state file:  {state_path}")
    print(f"  stages:      {', '.join(selected)}")

    if args.dry_run:
        print("\nDry run plan (nothing executed):")
        for stage in selected:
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

    results: list[tuple[str, str, float]] = []
    failed = 0
    for stage in selected:
        if not args.force and is_stage_cached(state, stage, fingerprint["key"]):
            print(
                f"\n[{stage}] CACHED (fingerprint {fingerprint['key'][:12]} unchanged)"
            )
            results.append((stage, "cached", 0.0))
            continue
        print(f"\n[{stage}] running...", flush=True)
        code, elapsed, log_path = run_stage(
            plans[stage], tree, out_dir, logs_dir, runner=runner
        )
        status = "pass" if code == 0 else "fail"
        state["stages"][stage] = {
            "status": status,
            "exit_code": code,
            "fingerprint": fingerprint["key"],
            "seconds": round(elapsed, 2),
            "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "log": str(log_path),
        }
        save_state(state_path, state)
        print(f"[{stage}] {status.upper()} (exit {code}, {elapsed:.1f}s) -> {log_path}")
        results.append((stage, status, elapsed))
        if code != 0:
            failed += 1
            if not args.keep_going:
                break

    print("\nSummary")
    print("-------")
    for stage, status, elapsed in results:
        print(f"  {stage:<12} {status:<8} {elapsed:6.1f}s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
