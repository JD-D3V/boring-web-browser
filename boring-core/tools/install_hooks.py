"""Install or verify the repository's .githooks via git config core.hooksPath.

Usage:
  python boring-core/tools/install_hooks.py
  python boring-core/tools/install_hooks.py --check
  python boring-core/tools/install_hooks.py --uninstall
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

EXPECTED_HOOKS_PATH = ".githooks"
EXPECTED_HOOKS = ("pre-commit", "commit-msg")
EXPECTED_EMAIL = "189687039+JD-D3V@users.noreply.github.com"


def run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def find_repo_root() -> Path:
    here = Path(__file__).resolve().parent
    res = run_git(["rev-parse", "--show-toplevel"], cwd=here)
    if res.returncode == 0 and res.stdout.strip():
        return Path(res.stdout.strip())
    return here.parent.parent


def ensure_executable(path: Path) -> None:
    if os.name == "nt":
        return
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Configure git core.hooksPath to use .githooks."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify hooks are present and core.hooksPath is active.",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Unset core.hooksPath.",
    )
    args = parser.parse_args(argv)

    root = find_repo_root()
    hooks_dir = root / EXPECTED_HOOKS_PATH

    if args.uninstall:
        res = run_git(["config", "--unset", "core.hooksPath"], cwd=root)
        if res.returncode in (0, 5):
            print("Unset git config core.hooksPath.")
            return 0
        print(f"Failed to unset core.hooksPath: {res.stderr.strip()}", file=sys.stderr)
        return 1

    missing = [name for name in EXPECTED_HOOKS if not (hooks_dir / name).is_file()]
    if missing:
        print(
            f"Missing hook file(s) in {hooks_dir}: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 1

    if args.check:
        cur = run_git(["config", "--get", "core.hooksPath"], cwd=root).stdout.strip()
        if cur != EXPECTED_HOOKS_PATH:
            print(
                f"core.hooksPath is {cur!r}, expected {EXPECTED_HOOKS_PATH!r}. "
                "Run: python boring-core/tools/install_hooks.py",
                file=sys.stderr,
            )
            return 1
        print(f"OK: core.hooksPath={cur} ({', '.join(EXPECTED_HOOKS)})")
        return 0

    for name in EXPECTED_HOOKS:
        ensure_executable(hooks_dir / name)

    res = run_git(["config", "core.hooksPath", EXPECTED_HOOKS_PATH], cwd=root)
    if res.returncode != 0:
        print(f"Failed to set core.hooksPath: {res.stderr.strip()}", file=sys.stderr)
        return 1

    verify = run_git(["config", "--get", "core.hooksPath"], cwd=root).stdout.strip()
    if verify != EXPECTED_HOOKS_PATH:
        print(
            f"Verification failed: core.hooksPath={verify!r}",
            file=sys.stderr,
        )
        return 1

    print(f"Installed git hooks: core.hooksPath = {verify}")
    print(f"Active hooks in {hooks_dir}: {', '.join(EXPECTED_HOOKS)}")

    email = run_git(["config", "user.email"], cwd=root).stdout.strip()
    if email.lower() != EXPECTED_EMAIL.lower():
        print(
            f"WARNING: git config user.email is {email!r}; "
            f"pre-commit requires {EXPECTED_EMAIL!r}.",
            file=sys.stderr,
        )
    if not shutil.which("ruff"):
        print(
            "WARNING: ruff is not on PATH; pre-commit requires ruff "
            "(python -m pip install ruff).",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
