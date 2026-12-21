"""Safely prune clean, merged git worktrees (and optionally their merged branches).

Defaults to --dry-run. Pass --apply to actually remove worktrees.

Safety invariants:
  - Never removes the primary repo root (e.g. E:\\WEBBrowser), the current
    working tree, locked worktrees, or explicitly protected worktrees
    (port-<major>, port-<prev>, pipeline-speedups).
  - Never removes a worktree with ANY staged, unstaged, or untracked files.
  - Never removes a worktree whose HEAD is not an ancestor of at least one
    merge target (default: origin/main plus active/previous port/<major>).
  - Never uses `git worktree remove --force` or `git branch -D` on unmerged
    refs.

Usage:
  python boring-core/tools/prune_worktrees.py
  python boring-core/tools/prune_worktrees.py --apply
  python boring-core/tools/prune_worktrees.py --apply --prune-branches
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import build_config  # noqa: E402


def _active_port_majors() -> tuple[int, ...]:
    """Return previous and active Chromium major milestones from UPSTREAM_VERSION."""
    try:
        major = int(build_config.chromium_major())
    except (build_config.ConfigError, ValueError):
        return ()
    return (major - 1, major) if major > 1 else (major,)


_PORT_MAJORS = _active_port_majors()
DEFAULT_MERGE_TARGETS = ("origin/main", *(f"port/{m}" for m in _PORT_MAJORS))
PROTECTED_WORKTREE_NAMES = frozenset(
    {"webbrowser", "pipeline-speedups", *(f"port-{m}" for m in _PORT_MAJORS)}
)
PROTECTED_BRANCHES = frozenset(
    {
        "main",
        "master",
        "gh-pages",
        *(f"port/{m}" for m in _PORT_MAJORS),
        "perf/pipeline-speedups",
        "release-4",
    }
)


@dataclass
class WorktreeInfo:
    path: Path
    head: str
    branch: str | None
    bare: bool = False
    detached: bool = False
    locked: bool = False
    prunable: bool = False
    is_primary: bool = False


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


def normalize_path(path: Path) -> str:
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    text = str(resolved).replace("\\", "/").rstrip("/")
    return text.lower() if os.name == "nt" else text


def dir_size_bytes(root: Path) -> int:
    total = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or os.path.isjunction(entry.path):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        else:
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def fmt_bytes(num_bytes: int) -> str:
    if num_bytes >= 1024**3:
        return f"{num_bytes / (1024**3):.2f} GiB"
    if num_bytes >= 1024**2:
        return f"{num_bytes / (1024**2):.1f} MiB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes} B"


def unlink_junctions(root: Path) -> None:
    """Safely remove NTFS directory junctions inside root without touching targets."""
    stack = [root]
    junctions: list[Path] = []
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if os.path.isjunction(entry.path):
                            junctions.append(Path(entry.path))
                        elif not entry.is_symlink() and entry.is_dir(
                            follow_symlinks=False
                        ):
                            stack.append(Path(entry.path))
                    except OSError:
                        continue
        except OSError:
            continue
    for junction in junctions:
        os.rmdir(junction)


def parse_worktrees(repo_dir: Path) -> list[WorktreeInfo]:
    res = run_git(["worktree", "list", "--porcelain"], cwd=repo_dir)
    if res.returncode != 0:
        raise RuntimeError(f"git worktree list failed: {res.stderr.strip()}")

    result: list[WorktreeInfo] = []
    cur: dict[str, str] = {}
    for line in [*res.stdout.splitlines(), ""]:
        if not line.strip():
            if cur and "worktree" in cur:
                branch_ref = cur.get("branch")
                branch_name = (
                    branch_ref.removeprefix("refs/heads/")
                    if branch_ref and branch_ref.startswith("refs/heads/")
                    else None
                )
                result.append(
                    WorktreeInfo(
                        path=Path(cur["worktree"]),
                        head=cur.get("HEAD", ""),
                        branch=branch_name,
                        bare="bare" in cur,
                        detached="detached" in cur,
                        locked="locked" in cur,
                        prunable="prunable" in cur,
                        is_primary=len(result) == 0,
                    )
                )
            cur = {}
            continue
        key, _, val = line.partition(" ")
        cur[key] = val
    return result


def resolve_targets(repo_dir: Path, targets: list[str]) -> list[str]:
    valid: list[str] = []
    for ref in targets:
        res = run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=repo_dir)
        if res.returncode == 0:
            valid.append(ref)
    if not valid:
        raise RuntimeError(
            f"None of the merge targets exist as commits: {', '.join(targets)}"
        )
    return valid


def is_merged_into_any(repo_dir: Path, commit: str, targets: list[str]) -> str | None:
    if not commit:
        return None
    for ref in targets:
        res = run_git(["merge-base", "--is-ancestor", commit, ref], cwd=repo_dir)
        if res.returncode == 0:
            return ref
    return None


def is_worktree_clean(wt_path: Path) -> tuple[bool, str]:
    res = run_git(
        ["status", "--porcelain", "--untracked-files=all"],
        cwd=wt_path,
    )
    if res.returncode != 0:
        return False, f"git status failed ({res.stderr.strip()})"
    if res.stdout.strip():
        count = len(res.stdout.splitlines())
        return False, f"dirty ({count} uncommitted/untracked path(s))"
    return True, "clean"


def evaluate_worktree(
    wt: WorktreeInfo,
    repo_dir: Path,
    targets: list[str],
    protected_paths: set[str],
    extra_protected_names: set[str],
) -> tuple[str, str]:
    """Return (decision, reason) where decision is 'remove', 'prune-missing', or 'keep'."""
    norm = normalize_path(wt.path)
    if wt.is_primary or norm in protected_paths:
        return "keep", "protected path"
    if wt.path.name.lower() in extra_protected_names:
        return "keep", f"protected worktree name ({wt.path.name})"
    if wt.branch and wt.branch in PROTECTED_BRANCHES:
        return "keep", f"protected branch ({wt.branch})"
    if wt.bare:
        return "keep", "bare worktree"
    if wt.locked:
        return "keep", "locked"

    if not wt.path.exists():
        return "prune-missing", "directory missing on disk (prunable)"

    clean, clean_msg = is_worktree_clean(wt.path)
    if not clean:
        return "keep", clean_msg

    merged_into = is_merged_into_any(repo_dir, wt.head, targets)
    if not merged_into:
        return "keep", f"unmerged HEAD ({wt.head[:8]})"

    return "remove", f"clean + merged into {merged_into}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safely prune clean, merged git worktrees (dry-run by default)."
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually remove eligible worktrees (default is dry-run).",
    )
    parser.add_argument(
        "--prune-branches",
        action="store_true",
        help="Also delete local branches belonging to removed worktrees (only when merged).",
    )
    parser.add_argument(
        "--target",
        action="append",
        dest="targets",
        help=(
            "Merge target ref (repeatable). "
            f"Defaults to: {', '.join(DEFAULT_MERGE_TARGETS)}."
        ),
    )
    parser.add_argument(
        "--protect",
        action="append",
        default=[],
        help="Additional worktree basename to protect (repeatable).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Path inside the git repository (default: current script's repo).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print every kept worktree and its reason.",
    )
    args = parser.parse_args(argv)

    start_dir = (
        Path(args.repo).resolve() if args.repo else Path(__file__).resolve().parent
    )
    top_res = run_git(["rev-parse", "--show-toplevel"], cwd=start_dir)
    if top_res.returncode != 0:
        print(f"Not inside a git repository: {start_dir}", file=sys.stderr)
        return 1
    current_wt = Path(top_res.stdout.strip())

    common_res = run_git(["rev-parse", "--git-common-dir"], cwd=current_wt)
    common_dir = Path(common_res.stdout.strip())
    if not common_dir.is_absolute():
        common_dir = (current_wt / common_dir).resolve()
    primary_root = common_dir.parent

    targets = resolve_targets(primary_root, args.targets or list(DEFAULT_MERGE_TARGETS))
    worktrees = parse_worktrees(primary_root)

    protected_paths = {
        normalize_path(primary_root),
        normalize_path(current_wt),
        normalize_path(Path(r"E:\WEBBrowser")),
    }
    protected_names = {n.lower() for n in PROTECTED_WORKTREE_NAMES} | {
        n.lower() for n in args.protect
    }

    to_remove: list[tuple[WorktreeInfo, str, int]] = []
    missing_prunable: list[WorktreeInfo] = []
    kept: list[tuple[WorktreeInfo, str]] = []

    for wt in worktrees:
        decision, reason = evaluate_worktree(
            wt,
            primary_root,
            targets,
            protected_paths,
            protected_names,
        )
        if decision == "remove":
            size = dir_size_bytes(wt.path)
            to_remove.append((wt, reason, size))
        elif decision == "prune-missing":
            missing_prunable.append(wt)
        else:
            kept.append((wt, reason))

    mode_label = "APPLY" if args.apply else "DRY-RUN"
    total_reclaimable = sum(size for _, _, size in to_remove)
    print(f"[{mode_label}] Merge targets: {', '.join(targets)}")
    print(
        f"[{mode_label}] Scanned {len(worktrees)} worktrees: "
        f"{len(to_remove)} removable ({fmt_bytes(total_reclaimable)}), "
        f"{len(missing_prunable)} missing/prunable, "
        f"{len(kept)} kept."
    )

    for wt, reason, size in to_remove:
        branch_label = wt.branch or f"detached@{wt.head[:8]}"
        print(f"  REMOVE  {wt.path}  [{branch_label}]  ({fmt_bytes(size)}; {reason})")

    for wt in missing_prunable:
        branch_label = wt.branch or f"detached@{wt.head[:8]}"
        print(f"  PRUNE   {wt.path}  [{branch_label}]  (missing on disk)")

    if args.verbose:
        for wt, reason in kept:
            branch_label = wt.branch or f"detached@{wt.head[:8]}"
            print(f"  KEEP    {wt.path}  [{branch_label}]  ({reason})")
    else:
        reason_counts: dict[str, int] = {}
        for _wt, reason in kept:
            bucket = reason.split("(", 1)[0].strip()
            reason_counts[bucket] = reason_counts.get(bucket, 0) + 1
        summary = ", ".join(f"{k}={v}" for k, v in sorted(reason_counts.items()))
        print(f"  Kept breakdown: {summary}")

    if not args.apply:
        print("\nDry-run only. Re-run with --apply to remove the listed worktrees.")
        return 0

    removed_count = 0
    reclaimed_bytes = 0
    removed_branches: list[str] = []
    failures: list[str] = []

    for wt, _reason, size in to_remove:
        unlink_junctions(wt.path)
        res = run_git(["worktree", "remove", str(wt.path)], cwd=primary_root)
        if res.returncode == 0:
            removed_count += 1
            reclaimed_bytes += size
            if wt.branch:
                removed_branches.append(wt.branch)
        else:
            failures.append(f"{wt.path}: {res.stderr.strip()}")

    prune_res = run_git(["worktree", "prune"], cwd=primary_root)
    if prune_res.returncode != 0:
        failures.append(f"git worktree prune: {prune_res.stderr.strip()}")

    deleted_branches = 0
    if args.prune_branches and removed_branches:
        # Re-read active worktrees to ensure branch is not checked out elsewhere.
        active_branches = {
            wt.branch for wt in parse_worktrees(primary_root) if wt.branch
        }
        for branch in sorted(set(removed_branches)):
            if branch in PROTECTED_BRANCHES or branch in active_branches:
                continue
            sha_res = run_git(
                ["rev-parse", "--verify", f"refs/heads/{branch}"], cwd=primary_root
            )
            if sha_res.returncode != 0:
                continue
            if not is_merged_into_any(primary_root, sha_res.stdout.strip(), targets):
                continue
            # Safe delete: verified merged into one of the configured targets.
            del_res = run_git(["branch", "-D", branch], cwd=primary_root)
            if del_res.returncode == 0:
                deleted_branches += 1

    print(
        f"\n[APPLY] Removed {removed_count}/{len(to_remove)} worktrees, "
        f"reclaimed {fmt_bytes(reclaimed_bytes)}"
        + (
            f", deleted {deleted_branches} merged local branches."
            if args.prune_branches
            else "."
        )
    )
    if failures:
        print(f"[APPLY] {len(failures)} failure(s):", file=sys.stderr)
        for fail in failures:
            print(f"  - {fail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
