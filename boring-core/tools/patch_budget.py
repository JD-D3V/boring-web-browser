#!/usr/bin/env python3
"""Audit and enforce Boring Browser's Chromium patch-diet budget.

Reads boring-core/patches/series alongside the active patch set resolved via
build_config.py (boring-core/patches/<major>/ overriding shared
boring-core/patches/), computes per-patch rebase-risk metrics, detects
overlapping upstream file stacks and consolidation candidates, and enforces
hard CI ceilings and series integrity checks.

Usage:
  python boring-core/tools/patch_budget.py --markdown
  python boring-core/tools/patch_budget.py --json
  python boring-core/tools/patch_budget.py --check --max-patches 110
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import build_config  # noqa: E402

DEFAULT_PATCHES_DIR = CORE / "patches"
DEFAULT_UPSTREAM_VERSION = build_config.DEFAULT_UPSTREAM_VERSION
DEFAULT_MAX_PATCHES = 110
DEFAULT_MAX_TOTAL_HUNKS = 1100
DEFAULT_TOP = 10

CONSOLIDATION_MAX_FILES = 3
CONSOLIDATION_MAX_HUNKS = 12
CONSOLIDATION_MAX_CHANGED_LINES = 150

EXIT_OK = 0
EXIT_BUDGET_FAILED = 1
EXIT_CONFIG_ERROR = 2

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

# High-churn Chromium upstream files ranked by rebase fragility.
# Tier 1 captures the core Chromium integration hubs explicitly watched on
# every 48-hour security update and milestone jump; Tier 2 captures busy UI
# and browser glue files; Tier 3 captures other GN build files.
TIER1_EXACT_PATHS: dict[str, tuple[int, str]] = {
    "chrome/browser/BUILD.gn": (15, "chrome/browser/BUILD.gn"),
}
TIER1_BASENAMES: dict[str, tuple[int, str]] = {
    "browser_view.cc": (15, "browser_view.cc"),
    "browser_view.h": (15, "browser_view.h"),
    "toolbar_view.cc": (15, "toolbar_view.cc"),
    "toolbar_view.h": (15, "toolbar_view.h"),
    "settings_ui.cc": (15, "settings_ui.cc"),
}
TIER2_EXACT_PATHS: dict[str, tuple[int, str]] = {
    "chrome/browser/ui/BUILD.gn": (8, "chrome/browser/ui/BUILD.gn"),
    "chrome/renderer/BUILD.gn": (8, "chrome/renderer/BUILD.gn"),
    "chrome/browser/ui/views/toolbar/BUILD.gn": (
        8,
        "chrome/browser/ui/views/toolbar/BUILD.gn",
    ),
}
TIER2_BASENAMES: dict[str, tuple[int, str]] = {
    "settings_ui.ts": (8, "settings_ui.*"),
    "settings_ui.css": (8, "settings_ui.*"),
    "settings_ui.html.ts": (8, "settings_ui.*"),
    "browser_command_controller.cc": (8, "browser_command_controller.cc"),
    "chrome_command_ids.h": (8, "chrome_command_ids.h"),
    "layout_constants.cc": (8, "layout_constants.cc"),
    "location_bar_view.cc": (8, "location_bar_view.cc"),
    "location_bar_view.h": (8, "location_bar_view.h"),
    "app_menu_model.cc": (8, "app_menu_model.cc"),
    "app_menu_model.h": (8, "app_menu_model.h"),
    "tab_features.cc": (8, "tab_features.cc"),
    "tab_style.cc": (8, "tab_style.cc"),
    "horizontal_tab_style_views.cc": (8, "horizontal_tab_style_views.cc"),
    "vertical_tab_style_views.cc": (8, "vertical_tab_style_views.cc"),
    "prefs_util.cc": (8, "prefs_util.cc"),
    "browser_prefs.cc": (8, "browser_prefs.cc"),
}


class BudgetConfigError(RuntimeError):
    """Raised when CLI options or patch tree configuration are invalid."""


@dataclass
class PatchFileStat:
    path: str
    hunks: int = 0
    added: int = 0
    removed: int = 0
    created: bool = False
    deleted: bool = False

    @property
    def changed(self) -> int:
        return self.added + self.removed


@dataclass
class ParsedPatch:
    files: list[str] = field(default_factory=list)
    created_files: list[str] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)
    file_stats: dict[str, PatchFileStat] = field(default_factory=dict)
    hunk_count: int = 0
    added_lines: int = 0
    removed_lines: int = 0

    @property
    def changed_lines(self) -> int:
        return self.added_lines + self.removed_lines


def classify_high_churn(relpath: str) -> tuple[int, str] | None:
    """Return (weight, rule_label) if relpath is a high-churn Chromium file."""
    norm = relpath.replace("\\", "/").lstrip("./")
    if norm in TIER1_EXACT_PATHS:
        return TIER1_EXACT_PATHS[norm]
    basename = norm.rsplit("/", 1)[-1]
    if basename.startswith("chrome_browser_main"):
        return (15, "chrome_browser_main*")
    if basename in TIER1_BASENAMES:
        return TIER1_BASENAMES[basename]
    if norm in TIER2_EXACT_PATHS:
        return TIER2_EXACT_PATHS[norm]
    if basename.startswith("chrome_content_browser_client"):
        return (8, "chrome_content_browser_client*")
    if basename.startswith("browser_view_"):
        return (8, "browser_view_*")
    if basename in TIER2_BASENAMES:
        return TIER2_BASENAMES[basename]
    if basename == "BUILD.gn":
        return (3, "BUILD.gn")
    return None


def is_safe_patch_name(name: str) -> bool:
    """True when a series entry is a plain relative patch filename."""
    if not name or name in (".", ".."):
        return False
    if "/" in name or "\\" in name:
        return False
    if WIN_DRIVE_PREFIX_RE.match(name):
        return False
    return not any(ord(ch) < 32 for ch in name)


def resolve_patch_set(
    patch_set: str | None = None,
    upstream_version: Path = DEFAULT_UPSTREAM_VERSION,
) -> str:
    """Resolve the active Chromium major patch-set directory name."""
    if patch_set is not None:
        cleaned = patch_set.strip()
        if not build_config.PATCH_SET_RE.fullmatch(cleaned):
            raise BudgetConfigError(
                f"patch_set must be a Chromium major integer, got {patch_set!r}"
            )
        return cleaned
    try:
        return build_config.chromium_major(upstream_version)
    except build_config.ConfigError as exc:
        raise BudgetConfigError(str(exc)) from exc


def read_series(series_path: Path) -> list[str]:
    """Read patch filenames from patches/series, preserving order and duplicates."""
    if not series_path.is_file():
        raise BudgetConfigError(f"series file not found: {series_path}")
    entries: list[str] = []
    for raw in series_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries.append(line)
    return entries


def resolve_active_patch(
    patches_dir: Path, patch_set: str, name: str
) -> tuple[Path | None, str]:
    """Resolve one series entry to patches/<major>/<name> or shared patches/<name>."""
    if patch_set:
        override = patches_dir / patch_set / name
        if override.is_file():
            return override, f"patches/{patch_set}"
    shared = patches_dir / name
    if shared.is_file():
        return shared, "shared"
    return None, "missing"


def find_orphan_patches(
    patches_dir: Path, patch_set: str, series_names: set[str]
) -> list[str]:
    """Return sorted relative posix paths of *.patch files outside series."""
    orphans: list[str] = []
    for path in sorted(patches_dir.glob("*.patch"), key=lambda p: p.name):
        if path.is_file() and path.name not in series_names:
            orphans.append(path.name)
    active_dir = patches_dir / patch_set if patch_set else None
    if active_dir is not None and active_dir.is_dir():
        for path in sorted(active_dir.glob("*.patch"), key=lambda p: p.name):
            if path.is_file() and path.name not in series_names:
                orphans.append(f"{patch_set}/{path.name}")
    return sorted(orphans)


def _normalize_diff_path(raw: str, strip_prefix: str) -> str:
    cleaned = raw.split("\t", 1)[0].strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        cleaned = cleaned[1:-1]
    cleaned = cleaned.replace("\\", "/")
    if cleaned.startswith(strip_prefix):
        cleaned = cleaned[len(strip_prefix) :]
    return cleaned.lstrip("./")


def parse_patch_text(text: str) -> ParsedPatch:
    """Parse unified diff metrics (files, hunks, added/removed lines)."""
    parsed = ParsedPatch()
    current_file: str | None = None
    pending_old: str | None = None
    in_hunk = False
    old_rem = 0
    new_rem = 0

    for line in text.splitlines():
        if in_hunk:
            # Header boundaries always end a hunk; once expected hunk counts
            # reach zero, '--- ' / '+++ ' also start a new file header (while
            # still tolerating slightly undercounted hand-rebased hunk tails).
            at_count_end = old_rem == 0 and new_rem == 0
            if (
                line.startswith("diff --git ")
                or HUNK_RE.match(line) is not None
                or (at_count_end and line.startswith(("--- ", "+++ ")))
            ):
                in_hunk = False
            elif line.startswith("+"):
                parsed.added_lines += 1
                if current_file is not None:
                    parsed.file_stats[current_file].added += 1
                new_rem = max(0, new_rem - 1)
                continue
            elif line.startswith("-"):
                parsed.removed_lines += 1
                if current_file is not None:
                    parsed.file_stats[current_file].removed += 1
                old_rem = max(0, old_rem - 1)
                continue
            elif line.startswith(" ") or line == "":
                old_rem = max(0, old_rem - 1)
                new_rem = max(0, new_rem - 1)
                continue
            elif line.startswith("\\"):
                continue
            else:
                in_hunk = False

        if line.startswith("diff --git "):
            pending_old = None
            current_file = None
            continue

        if line.startswith("--- "):
            pending_old = line[4:].split("\t", 1)[0].strip()
            continue

        if line.startswith("+++ "):
            new_raw = line[4:].split("\t", 1)[0].strip()
            old_raw = pending_old or ""
            created = old_raw in ("/dev/null", "a/dev/null")
            deleted = new_raw in ("/dev/null", "b/dev/null")
            if deleted:
                target = _normalize_diff_path(old_raw, "a/") if old_raw else ""
            else:
                target = _normalize_diff_path(new_raw, "b/")
            if target and target != "/dev/null":
                stat = parsed.file_stats.get(target)
                if stat is None:
                    stat = PatchFileStat(
                        path=target,
                        created=created,
                        deleted=deleted,
                    )
                    parsed.file_stats[target] = stat
                    parsed.files.append(target)
                else:
                    stat.created = stat.created or created
                    stat.deleted = stat.deleted or deleted
                if created and target not in parsed.created_files:
                    parsed.created_files.append(target)
                if deleted and target not in parsed.deleted_files:
                    parsed.deleted_files.append(target)
                current_file = target
            else:
                current_file = None
            pending_old = None
            continue

        match = HUNK_RE.match(line)
        if match:
            parsed.hunk_count += 1
            if current_file is not None:
                parsed.file_stats[current_file].hunks += 1
            old_rem = 1 if match.group(2) is None else int(match.group(2))
            new_rem = 1 if match.group(4) is None else int(match.group(4))
            in_hunk = old_rem > 0 or new_rem > 0

    return parsed


def parse_patch_file(path: Path) -> ParsedPatch:
    """Parse unified diff metrics from a patch file on disk."""
    return parse_patch_text(path.read_text(encoding="utf-8", errors="replace"))


def risk_tier_for_score(score: float) -> str:
    if score >= 100.0:
        return "critical"
    if score >= 50.0:
        return "high"
    if score >= 20.0:
        return "medium"
    return "low"


def _is_small_patch(
    patch_entry: dict,
    *,
    max_files: int = CONSOLIDATION_MAX_FILES,
    max_hunks: int = CONSOLIDATION_MAX_HUNKS,
    max_changed_lines: int = CONSOLIDATION_MAX_CHANGED_LINES,
) -> bool:
    return (
        0 < patch_entry["file_count"] <= max_files
        and patch_entry["hunk_count"] <= max_hunks
        and patch_entry["changed_lines"] <= max_changed_lines
    )


def find_consolidation_candidates(
    patch_entries: list[dict],
    *,
    max_files: int = CONSOLIDATION_MAX_FILES,
    max_hunks: int = CONSOLIDATION_MAX_HUNKS,
    max_changed_lines: int = CONSOLIDATION_MAX_CHANGED_LINES,
) -> tuple[list[dict], int]:
    """Identify small patches touching identical or subsumed upstream files.

    Returns (candidates, exact_patches_saved).
    """
    small_entries = [
        entry
        for entry in patch_entries
        if _is_small_patch(
            entry,
            max_files=max_files,
            max_hunks=max_hunks,
            max_changed_lines=max_changed_lines,
        )
    ]

    by_file_set: dict[tuple[str, ...], list[dict]] = defaultdict(list)
    for entry in small_entries:
        key = tuple(sorted(entry["files"]))
        by_file_set[key].append(entry)

    candidates: list[dict] = []
    exact_patches_saved = 0
    exact_member_pairs: set[frozenset[str]] = set()
    exact_single_file_members: set[str] = set()

    for file_tuple, group in by_file_set.items():
        if len(group) < 2:
            continue
        ordered = sorted(group, key=lambda item: item["series_index"])
        names = [item["name"] for item in ordered]
        if len(file_tuple) == 1:
            exact_single_file_members.update(names)
        for i, first in enumerate(names):
            for second in names[i + 1 :]:
                exact_member_pairs.add(frozenset((first, second)))
        saves = len(ordered) - 1
        exact_patches_saved += saves
        combined_hunks = sum(item["hunk_count"] for item in ordered)
        combined_changed = sum(item["changed_lines"] for item in ordered)
        high_churn = any(classify_high_churn(f) is not None for f in file_tuple)
        kind = "exact_same_file" if len(file_tuple) == 1 else "exact_file_set"
        target_desc = (
            file_tuple[0] if len(file_tuple) == 1 else f"{len(file_tuple)} shared files"
        )
        candidates.append(
            {
                "kind": kind,
                "files": list(file_tuple),
                "patches": names,
                "patch_count": len(ordered),
                "patches_saved": saves,
                "combined_hunks": combined_hunks,
                "combined_changed_lines": combined_changed,
                "high_churn": high_churn,
                "rationale": (
                    f"{len(ordered)} small patches exclusively touch {target_desc} "
                    f"({combined_hunks} hunks, {combined_changed} changed lines); "
                    f"merging saves {saves} patch(es)."
                ),
            }
        )

    # Secondary: standalone small single-file patch whose sole file is strictly
    # inside a small multi-file patch (excluding single-file patches already
    # grouped into a cleaner exact_same_file merge above).
    single_file_small = [
        e
        for e in small_entries
        if e["file_count"] == 1 and e["name"] not in exact_single_file_members
    ]
    multi_file_small = [e for e in small_entries if 2 <= e["file_count"] <= max_files]
    seen_subset_keys: set[tuple[str, tuple[str, ...]]] = set()

    for single in single_file_small:
        target_file = single["files"][0]
        hosts = [
            host
            for host in multi_file_small
            if target_file in host["files"]
            and frozenset((single["name"], host["name"])) not in exact_member_pairs
        ]
        if not hosts:
            continue
        # Pick the smallest host patch (fewest files, then fewest hunks) so
        # the suggested merge stays minimal and focused.
        hosts.sort(
            key=lambda h: (
                h["file_count"],
                h["hunk_count"],
                h["changed_lines"],
                h["name"],
            )
        )
        host = hosts[0]
        pair_ordered = sorted([single, host], key=lambda item: item["series_index"])
        pair_names = tuple(item["name"] for item in pair_ordered)
        dedup_key = (target_file, pair_names)
        if dedup_key in seen_subset_keys:
            continue
        seen_subset_keys.add(dedup_key)
        combined_hunks = single["hunk_count"] + host["hunk_count"]
        combined_changed = single["changed_lines"] + host["changed_lines"]
        candidates.append(
            {
                "kind": "subset_single_file",
                "files": [target_file],
                "patches": list(pair_names),
                "patch_count": 2,
                "patches_saved": 1,
                "combined_hunks": combined_hunks,
                "combined_changed_lines": combined_changed,
                "high_churn": classify_high_churn(target_file) is not None,
                "rationale": (
                    f"Single-file patch {single['name']} overlaps {target_file} "
                    f"already touched by small patch {host['name']} "
                    f"({combined_hunks} hunks combined)."
                ),
            }
        )

    kind_priority = {
        "exact_same_file": 0,
        "exact_file_set": 1,
        "subset_single_file": 2,
    }
    candidates.sort(
        key=lambda item: (
            kind_priority[item["kind"]],
            -item["patches_saved"],
            -int(item["high_churn"]),
            item["combined_hunks"],
            item["files"],
            item["patches"],
        )
    )
    return candidates, exact_patches_saved


def analyze_patch_tree(
    patches_dir: Path = DEFAULT_PATCHES_DIR,
    *,
    patch_set: str | None = None,
    upstream_version: Path = DEFAULT_UPSTREAM_VERSION,
    max_patches: int = DEFAULT_MAX_PATCHES,
    max_total_hunks: int | None = DEFAULT_MAX_TOTAL_HUNKS,
) -> dict:
    """Audit the active patch tree and return a structured report dictionary."""
    if not patches_dir.is_dir():
        raise BudgetConfigError(f"patches directory not found: {patches_dir}")
    if max_patches < 0:
        raise BudgetConfigError(f"--max-patches must be >= 0, got {max_patches}")
    if max_total_hunks is not None and max_total_hunks < 0:
        raise BudgetConfigError(
            f"--max-total-hunks must be >= 0, got {max_total_hunks}"
        )

    active_patch_set = resolve_patch_set(patch_set, upstream_version)
    series_entries = read_series(patches_dir / "series")

    counts = Counter(series_entries)
    duplicate_series = sorted(name for name, count in counts.items() if count > 1)
    unsafe_series = sorted(
        {name for name in series_entries if not is_safe_patch_name(name)}
    )

    # Deduplicate while preserving series order for per-patch analysis.
    seen_names: set[str] = set()
    ordered_unique: list[str] = []
    for name in series_entries:
        if name not in seen_names:
            seen_names.add(name)
            ordered_unique.append(name)

    missing_patches: list[str] = []
    parsed_records: list[tuple[int, str, str, Path, ParsedPatch]] = []
    file_to_patches: dict[str, list[str]] = defaultdict(list)
    file_hunks_total: Counter[str] = Counter()
    file_changed_total: Counter[str] = Counter()

    for idx, name in enumerate(ordered_unique):
        if not is_safe_patch_name(name):
            continue
        resolved_path, source = resolve_active_patch(
            patches_dir, active_patch_set, name
        )
        if resolved_path is None:
            missing_patches.append(name)
            continue
        parsed = parse_patch_file(resolved_path)
        parsed_records.append((idx, name, source, resolved_path, parsed))
        for rel in parsed.files:
            file_to_patches[rel].append(name)
            stat = parsed.file_stats[rel]
            file_hunks_total[rel] += stat.hunks
            file_changed_total[rel] += stat.changed

    orphan_patches = find_orphan_patches(patches_dir, active_patch_set, seen_names)

    overlaps: list[dict] = []
    for rel, patch_list in file_to_patches.items():
        if len(patch_list) < 2:
            continue
        churn = classify_high_churn(rel)
        overlaps.append(
            {
                "file": rel,
                "patch_count": len(patch_list),
                "patches": list(patch_list),
                "total_hunks": file_hunks_total[rel],
                "total_changed_lines": file_changed_total[rel],
                "high_churn": churn is not None,
                "high_churn_label": churn[1] if churn is not None else None,
            }
        )
    overlaps.sort(
        key=lambda item: (
            -item["patch_count"],
            -int(item["high_churn"]),
            -item["total_hunks"],
            item["file"],
        )
    )

    patch_entries: list[dict] = []
    total_files_touched = 0
    total_hunks = 0
    total_added = 0
    total_removed = 0
    override_count = 0
    shared_count = 0
    high_churn_patch_count = 0

    for idx, name, source, resolved_path, parsed in parsed_records:
        file_count = len(parsed.files)
        total_files_touched += file_count
        total_hunks += parsed.hunk_count
        total_added += parsed.added_lines
        total_removed += parsed.removed_lines
        if source == "shared":
            shared_count += 1
        else:
            override_count += 1

        high_churn_hits: list[dict] = []
        high_churn_score = 0.0
        for rel in parsed.files:
            churn = classify_high_churn(rel)
            if churn is not None:
                weight, label = churn
                high_churn_score += weight
                high_churn_hits.append({"file": rel, "weight": weight, "rule": label})
        if high_churn_hits:
            high_churn_patch_count += 1

        overlapping_files = [
            rel for rel in parsed.files if len(file_to_patches[rel]) >= 2
        ]
        overlap_score = sum(
            (len(file_to_patches[rel]) - 1) * 2.0 for rel in overlapping_files
        )
        max_stack_depth = max(
            (len(file_to_patches[rel]) for rel in parsed.files), default=0
        )

        hunk_score = round(parsed.hunk_count * 1.5, 2)
        spread_score = round(file_count * 2.0, 2)
        line_churn_score = round(
            parsed.added_lines * 0.04 + parsed.removed_lines * 0.20, 2
        )
        total_risk = round(
            hunk_score
            + spread_score
            + line_churn_score
            + high_churn_score
            + overlap_score,
            1,
        )

        rel_display = resolved_path.relative_to(patches_dir).as_posix()
        patch_entries.append(
            {
                "name": name,
                "series_index": idx,
                "source": source,
                "path": rel_display,
                "file_count": file_count,
                "files": list(parsed.files),
                "created_files": list(parsed.created_files),
                "deleted_files": list(parsed.deleted_files),
                "hunk_count": parsed.hunk_count,
                "added_lines": parsed.added_lines,
                "removed_lines": parsed.removed_lines,
                "changed_lines": parsed.changed_lines,
                "high_churn_files": high_churn_hits,
                "overlapping_files": overlapping_files,
                "overlapping_file_count": len(overlapping_files),
                "max_file_stack_depth": max_stack_depth,
                "rebase_risk_score": total_risk,
                "risk_tier": risk_tier_for_score(total_risk),
                "risk_breakdown": {
                    "hunks": hunk_score,
                    "file_spread": spread_score,
                    "line_churn": line_churn_score,
                    "high_churn": round(high_churn_score, 2),
                    "overlaps": round(overlap_score, 2),
                },
            }
        )

    patch_entries.sort(
        key=lambda item: (
            -item["rebase_risk_score"],
            -item["hunk_count"],
            item["name"],
        )
    )

    consolidation_candidates, exact_savings = find_consolidation_candidates(
        patch_entries
    )

    violations: list[dict[str, str]] = []
    active_patch_count = len(series_entries)
    if active_patch_count > max_patches:
        violations.append(
            {
                "code": "MAX_PATCHES_EXCEEDED",
                "message": (
                    f"active patch count {active_patch_count} exceeds "
                    f"--max-patches ceiling {max_patches}"
                ),
            }
        )
    if max_total_hunks is not None and total_hunks > max_total_hunks:
        violations.append(
            {
                "code": "MAX_TOTAL_HUNKS_EXCEEDED",
                "message": (
                    f"total hunks {total_hunks} exceeds "
                    f"--max-total-hunks ceiling {max_total_hunks}"
                ),
            }
        )
    for name in unsafe_series:
        violations.append(
            {
                "code": "UNSAFE_SERIES_ENTRY",
                "message": f"unsafe patch entry in series: {name!r}",
            }
        )
    for name in duplicate_series:
        violations.append(
            {
                "code": "DUPLICATE_SERIES_ENTRY",
                "message": f"duplicate patch listed in series: {name}",
            }
        )
    for name in missing_patches:
        violations.append(
            {
                "code": "MISSING_SERIES_PATCH",
                "message": (
                    f"series entry missing from patches/{active_patch_set}/ "
                    f"and patches/: {name}"
                ),
            }
        )
    for rel in orphan_patches:
        violations.append(
            {
                "code": "ORPHAN_PATCH_FILE",
                "message": f"orphaned patch file not listed in series: {rel}",
            }
        )

    exact_group_count = sum(
        1
        for cand in consolidation_candidates
        if cand["kind"] in ("exact_same_file", "exact_file_set")
    )

    return {
        "schema_version": 1,
        "patch_set": active_patch_set,
        "patches_dir": patches_dir.resolve().as_posix(),
        "summary": {
            "active_patches": active_patch_count,
            "max_patches": max_patches,
            "total_files_touched": total_files_touched,
            "unique_upstream_files": len(file_to_patches),
            "overlapping_file_count": len(overlaps),
            "total_hunks": total_hunks,
            "max_total_hunks": max_total_hunks,
            "total_added_lines": total_added,
            "total_removed_lines": total_removed,
            "total_changed_lines": total_added + total_removed,
            "patch_set_overrides": override_count,
            "shared_patches": shared_count,
            "high_churn_patch_count": high_churn_patch_count,
            "consolidation_candidate_count": len(consolidation_candidates),
            "exact_consolidation_group_count": exact_group_count,
            "exact_consolidation_savings": exact_savings,
        },
        "integrity": {
            "missing_patches": missing_patches,
            "orphan_patches": orphan_patches,
            "duplicate_series": duplicate_series,
            "unsafe_series": unsafe_series,
        },
        "check": {
            "passed": len(violations) == 0,
            "violations": violations,
        },
        "patches": patch_entries,
        "overlaps": overlaps,
        "consolidation_candidates": consolidation_candidates,
    }


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|")


def format_markdown(report: dict, *, top: int = DEFAULT_TOP) -> str:
    """Render a concise GitHub-Flavored Markdown audit report."""
    s = report["summary"]
    check = report["check"]
    status = (
        "PASS" if check["passed"] else f"FAIL ({len(check['violations'])} violation(s))"
    )
    hunk_ceiling = (
        str(s["max_total_hunks"]) if s["max_total_hunks"] is not None else "unbounded"
    )

    lines: list[str] = [
        f"# Patch Diet Budget Audit (Chromium {report['patch_set']})",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Budget Gate Status | **{status}** |",
        f"| Active Patches / Ceiling | {s['active_patches']} / {s['max_patches']} |",
        f"| Total Hunks / Ceiling | {s['total_hunks']} / {hunk_ceiling} |",
        f"| Patch Source Split | {s['patch_set_overrides']} in `patches/{report['patch_set']}/`, {s['shared_patches']} shared |",
        f"| Upstream Files Touched | {s['unique_upstream_files']} unique ({s['total_files_touched']} total refs, {s['overlapping_file_count']} overlapping) |",
        f"| Diff Churn | +{s['total_added_lines']} / -{s['total_removed_lines']} ({s['total_changed_lines']} changed lines) |",
        f"| High-Churn Patches | {s['high_churn_patch_count']} |",
        f"| Consolidation Potential | {s['exact_consolidation_savings']} exact-match patch(es) saveable ({s['exact_consolidation_group_count']} exact + {s['consolidation_candidate_count'] - s['exact_consolidation_group_count']} subset groups) |",
        "",
    ]

    if check["violations"]:
        lines.append("## Budget and Integrity Violations")
        lines.append("")
        for item in check["violations"]:
            lines.append(f"- `{item['code']}`: {item['message']}")
        lines.append("")

    top_n = max(1, top)
    lines.append(
        f"## Top {min(top_n, len(report['patches']))} Highest Rebase-Risk Patches"
    )
    lines.append("")
    if report["patches"]:
        lines.extend(
            [
                "| Rank | Patch | Source | Files | Hunks | +Add/-Del | Overlaps | High-Churn Hits | Risk Score | Tier |",
                "| ---: | --- | --- | ---: | ---: | ---: | ---: | --- | ---: | --- |",
            ]
        )
        for rank, item in enumerate(report["patches"][:top_n], start=1):
            hc_rules = list(dict.fromkeys(h["rule"] for h in item["high_churn_files"]))
            hc_text = ", ".join(hc_rules[:3])
            if len(hc_rules) > 3:
                hc_text += f" (+{len(hc_rules) - 3})"
            if not hc_text:
                hc_text = "-"
            lines.append(
                f"| {rank} | `{_md_escape(item['name'])}` | `{item['source']}` | "
                f"{item['file_count']} | {item['hunk_count']} | "
                f"+{item['added_lines']}/-{item['removed_lines']} | "
                f"{item['overlapping_file_count']} | {_md_escape(hc_text)} | "
                f"{item['rebase_risk_score']:.1f} | {item['risk_tier']} |"
            )
    else:
        lines.append("No active patches found.")
    lines.append("")

    lines.append(
        f"## Top {min(top_n, len(report['overlaps']))} Overlapping Upstream File Hotspots"
    )
    lines.append("")
    if report["overlaps"]:
        lines.extend(
            [
                "| Upstream File | Patches | Total Hunks | High-Churn | Patch Stack |",
                "| --- | ---: | ---: | --- | --- |",
            ]
        )
        for item in report["overlaps"][:top_n]:
            hc = item["high_churn_label"] or "-"
            stack = ", ".join(f"`{p}`" for p in item["patches"])
            lines.append(
                f"| `{_md_escape(item['file'])}` | {item['patch_count']} | "
                f"{item['total_hunks']} | {_md_escape(hc)} | {stack} |"
            )
    else:
        lines.append("No overlapping upstream files detected.")
    lines.append("")

    candidates = report["consolidation_candidates"]
    lines.append(f"## Top {min(top_n, len(candidates))} Consolidation Candidates")
    lines.append("")
    if candidates:
        lines.extend(
            [
                "| Rank | Kind | Target File(s) | Patches | Saves | Hunks | Changed Lines |",
                "| ---: | --- | --- | --- | ---: | ---: | ---: |",
            ]
        )
        for rank, cand in enumerate(candidates[:top_n], start=1):
            files_text = ", ".join(f"`{_md_escape(f)}`" for f in cand["files"])
            patches_text = ", ".join(f"`{_md_escape(p)}`" for p in cand["patches"])
            lines.append(
                f"| {rank} | `{cand['kind']}` | {files_text} | {patches_text} | "
                f"{cand['patches_saved']} | {cand['combined_hunks']} | "
                f"{cand['combined_changed_lines']} |"
            )
    else:
        lines.append("No small-patch consolidation candidates found.")
    lines.append("")

    return "\n".join(lines)


def format_text(report: dict, *, top: int = DEFAULT_TOP) -> str:
    """Render a compact plain-text summary for terminal output."""
    s = report["summary"]
    check = report["check"]
    status = "PASS" if check["passed"] else "FAIL"
    hunk_ceiling = (
        str(s["max_total_hunks"]) if s["max_total_hunks"] is not None else "unbounded"
    )
    lines = [
        f"patch_budget (Chromium {report['patch_set']}): {status}",
        f"  patches:  {s['active_patches']} / {s['max_patches']} "
        f"({s['patch_set_overrides']} overrides, {s['shared_patches']} shared)",
        f"  hunks:    {s['total_hunks']} / {hunk_ceiling} "
        f"(+{s['total_added_lines']} / -{s['total_removed_lines']} lines)",
        f"  files:    {s['unique_upstream_files']} unique "
        f"({s['overlapping_file_count']} overlapping, "
        f"{s['high_churn_patch_count']} patches touch high-churn files)",
        f"  diet:     {s['exact_consolidation_savings']} exact-match patch(es) saveable "
        f"({s['consolidation_candidate_count']} candidate groups)",
    ]
    if check["violations"]:
        lines.append("\nViolations:")
        for item in check["violations"]:
            lines.append(f"  - [{item['code']}] {item['message']}")

    top_n = max(1, top)
    if report["patches"]:
        lines.append(
            f"\nTop {min(top_n, len(report['patches']))} highest rebase-risk patches:"
        )
        for item in report["patches"][:top_n]:
            lines.append(
                f"  {item['rebase_risk_score']:6.1f} [{item['risk_tier']:<8}] "
                f"{item['name']:<38} {item['file_count']:2d}f {item['hunk_count']:3d}h "
                f"+{item['added_lines']}/-{item['removed_lines']}"
            )
    if report["consolidation_candidates"]:
        cands = report["consolidation_candidates"]
        lines.append(f"\nTop {min(top_n, len(cands))} consolidation candidates:")
        for cand in cands[:top_n]:
            lines.append(
                f"  [{cand['kind']}] save {cand['patches_saved']}: "
                f"{', '.join(cand['patches'])} -> {', '.join(cand['files'])}"
            )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=(
            "Audit Boring Browser Chromium patches for rebase risk, overlaps, "
            "consolidation candidates, and hard CI budget gates."
        )
    )
    ap.add_argument(
        "--patches-dir",
        type=Path,
        default=DEFAULT_PATCHES_DIR,
        help="Path to boring-core/patches directory (default: %(default)s)",
    )
    ap.add_argument(
        "--upstream-version",
        type=Path,
        default=DEFAULT_UPSTREAM_VERSION,
        help="Path to boring-core/UPSTREAM_VERSION for resolving active major",
    )
    ap.add_argument(
        "--patch-set",
        default=None,
        help="Optional Chromium major override (defaults to build_config.chromium_major)",
    )
    ap.add_argument(
        "--max-patches",
        type=int,
        default=DEFAULT_MAX_PATCHES,
        help=f"Maximum allowed active patches in series (default: {DEFAULT_MAX_PATCHES})",
    )
    ap.add_argument(
        "--max-total-hunks",
        type=int,
        default=DEFAULT_MAX_TOTAL_HUNKS,
        help=(
            "Maximum allowed total hunks across active patches "
            f"(default: {DEFAULT_MAX_TOTAL_HUNKS})"
        ),
    )
    ap.add_argument(
        "--top",
        type=int,
        default=DEFAULT_TOP,
        help=f"Number of top items per table in text/markdown output (default: {DEFAULT_TOP})",
    )
    fmt = ap.add_mutually_exclusive_group()
    fmt.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON report",
    )
    fmt.add_argument(
        "--markdown",
        action="store_true",
        dest="as_markdown",
        help="Emit GitHub-Flavored Markdown audit report",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write rendered output instead of stdout",
    )
    ap.add_argument(
        "--check",
        action="store_true",
        help=(
            "Enforce hard CI gates (exit 1 if patch/hunk ceiling exceeded, "
            "orphaned .patch files exist outside series, or series entries are missing)"
        ),
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    if args.top < 1:
        print(f"patch_budget: --top must be >= 1, got {args.top}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    try:
        report = analyze_patch_tree(
            args.patches_dir,
            patch_set=args.patch_set,
            upstream_version=args.upstream_version,
            max_patches=args.max_patches,
            max_total_hunks=args.max_total_hunks,
        )
    except (BudgetConfigError, OSError) as exc:
        print(f"patch_budget: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    if args.as_json:
        rendered = json.dumps(report, indent=2) + "\n"
    elif args.as_markdown:
        rendered = format_markdown(report, top=args.top)
    else:
        rendered = format_text(report, top=args.top)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)

    if args.check and not report["check"]["passed"]:
        return EXIT_BUDGET_FAILED
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
