#!/usr/bin/env python3
"""Offline unit tests for boring-core/tools/patch_budget.py.

Covers:
  - Unified diff parsing (multi-file, created/deleted files, '+++'/'---' inside
    hunks, hand-rebased hunk tails, quoted paths, duplicate file sections).
  - Active patch-set resolution via build_config.py (patches/<major>/ overriding
    shared patches/, fallback when patches/<major>/ is absent, --patch-set).
  - High-churn Chromium file classification and deterministic rebase-risk scores.
  - Overlapping upstream file stack detection and consolidation candidates
    (exact_same_file, exact_file_set, subset_single_file, large-patch exclusion).
  - Hard CI budget gates and exit codes (--check, --max-patches,
    --max-total-hunks, orphan detection, missing series entries, duplicates,
    unsafe paths, config errors).
  - JSON, Markdown, plain text, and --output rendering.
  - Live active repository check against boring-core/patches/.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import build_config  # noqa: E402
import patch_budget  # noqa: E402


def make_diff(
    file_specs: list[tuple[str, int, int, int]],
    *,
    created: bool = False,
    deleted: bool = False,
) -> str:
    """Build a valid synthetic unified diff.

    Each tuple in file_specs is (relpath, hunks, added_per_hunk, removed_per_hunk).
    """
    chunks: list[str] = []
    for relpath, hunks, add_n, rem_n in file_specs:
        old_hdr = "/dev/null" if created else f"a/{relpath}"
        new_hdr = "/dev/null" if deleted else f"b/{relpath}"
        chunks.append(f"diff --git a/{relpath} b/{relpath}")
        chunks.append(f"--- {old_hdr}")
        chunks.append(f"+++ {new_hdr}")
        for idx in range(hunks):
            start = 10 + idx * 30
            old_count = rem_n + (0 if created else 2)
            new_count = add_n + (0 if deleted else 2)
            chunks.append(f"@@ -{start},{old_count} +{start},{new_count} @@")
            if not created and not deleted:
                chunks.append(" // context before")
            for r in range(rem_n):
                chunks.append(f"-int old_val_{idx}_{r} = {r};")
            for a in range(add_n):
                chunks.append(f"+int new_val_{idx}_{a} = {a};")
            if not created and not deleted:
                chunks.append(" // context after")
    return "\n".join(chunks) + "\n"


def write_upstream_version(path: Path, version: str = "159.0.8154.112-1.1") -> Path:
    path.write_text(
        f"# tracked upstream\n{version}\n# tree E:\\ung-159-112\n",
        encoding="utf-8",
    )
    return path


def create_mock_patch_tree(
    tmp_path: Path,
    *,
    major: str = "159",
    series: list[str],
    shared_patches: dict[str, str],
    override_patches: dict[str, str] | None = None,
) -> tuple[Path, Path]:
    """Create an isolated patches/ directory and UPSTREAM_VERSION file."""
    patches_dir = tmp_path / "patches"
    patches_dir.mkdir(parents=True, exist_ok=True)
    (patches_dir / "series").write_text(
        "# mock patch series\n\n" + "\n".join(series) + "\n",
        encoding="utf-8",
    )
    for name, content in shared_patches.items():
        (patches_dir / name).write_text(content, encoding="utf-8")
    if override_patches is not None:
        major_dir = patches_dir / major
        major_dir.mkdir(parents=True, exist_ok=True)
        for name, content in override_patches.items():
            (major_dir / name).write_text(content, encoding="utf-8")
    upstream = write_upstream_version(
        tmp_path / "UPSTREAM_VERSION", f"{major}.0.8154.112-1.1"
    )
    return patches_dir, upstream


# -------------------------------------------------------------- diff parsing


def test_parse_patch_text_handles_created_deleted_and_marker_lines_in_hunks():
    diff = "\n".join(
        [
            "diff --git a/chrome/browser/new_helper.cc b/chrome/browser/new_helper.cc",
            "new file mode 100644",
            "--- /dev/null",
            "+++ b/chrome/browser/new_helper.cc",
            "@@ -0,0 +1,3 @@",
            "+// header",
            "+++ added_plus_prefix();",
            "+return 1;",
            "diff --git a/chrome/browser/old_helper.cc b/chrome/browser/old_helper.cc",
            "deleted file mode 100644",
            "--- a/chrome/browser/old_helper.cc",
            "+++ /dev/null",
            "@@ -1,2 +0,0 @@",
            "--- removed_dash_prefix();",
            "-return 0;",
            "diff --git a/chrome/browser/normal.cc b/chrome/browser/normal.cc",
            '--- "a/chrome/browser/normal.cc"\t2026-12-20',
            '+++ "b/chrome/browser/normal.cc"\t2026-12-20',
            "@@ -5,2 +5,3 @@",
            " keep_a();",
            "+added_one();",
            " keep_b();",
            "+added_after_undercounted_tail();",
        ]
    )
    parsed = patch_budget.parse_patch_text(diff)
    assert parsed.files == [
        "chrome/browser/new_helper.cc",
        "chrome/browser/old_helper.cc",
        "chrome/browser/normal.cc",
    ]
    assert "/dev/null" not in parsed.files
    assert parsed.created_files == ["chrome/browser/new_helper.cc"]
    assert parsed.deleted_files == ["chrome/browser/old_helper.cc"]
    assert parsed.hunk_count == 3
    assert parsed.added_lines == 5
    assert parsed.removed_lines == 2
    assert parsed.file_stats["chrome/browser/new_helper.cc"].added == 3
    assert parsed.file_stats["chrome/browser/old_helper.cc"].removed == 2
    assert parsed.file_stats["chrome/browser/normal.cc"].added == 2


def test_parse_patch_text_deduplicates_repeated_file_and_handles_empty():
    empty = patch_budget.parse_patch_text("")
    assert empty.files == []
    assert empty.hunk_count == 0
    assert empty.changed_lines == 0

    dup = make_diff([("chrome/browser/a.cc", 1, 2, 1)]) + make_diff(
        [("chrome/browser/a.cc", 1, 3, 0)]
    )
    parsed = patch_budget.parse_patch_text(dup)
    assert parsed.files == ["chrome/browser/a.cc"]
    assert parsed.hunk_count == 2
    assert parsed.added_lines == 5
    assert parsed.removed_lines == 1


# ------------------------------------------- high-churn & rebase-risk scoring


def test_classify_high_churn_matches_core_chromium_hubs_and_ignores_normal_files():
    assert patch_budget.classify_high_churn("chrome/browser/BUILD.gn") == (
        15,
        "chrome/browser/BUILD.gn",
    )
    assert patch_budget.classify_high_churn(
        "chrome/browser/chrome_browser_main.cc"
    ) == (
        15,
        "chrome_browser_main*",
    )
    assert patch_budget.classify_high_churn(
        "chrome/browser/performance_manager/chrome_browser_main_extra_parts_pm.cc"
    ) == (15, "chrome_browser_main*")
    assert patch_budget.classify_high_churn(
        "chrome/browser/ui/views/frame/browser_view.cc"
    ) == (15, "browser_view.cc")
    assert patch_budget.classify_high_churn(
        "chrome/browser/ui/views/toolbar/toolbar_view.cc"
    ) == (15, "toolbar_view.cc")
    assert patch_budget.classify_high_churn(
        "chrome/browser/ui/webui/settings/settings_ui.cc"
    ) == (15, "settings_ui.cc")
    assert patch_budget.classify_high_churn(
        "chrome/browser/resources/settings/settings_ui/settings_ui.css"
    ) == (8, "settings_ui.*")
    assert patch_budget.classify_high_churn("chrome/common/BUILD.gn") == (3, "BUILD.gn")
    assert (
        patch_budget.classify_high_churn("chrome/browser/boring_leaf_helper.cc") is None
    )


def test_rebase_risk_ranks_high_churn_overlapping_patch_above_small_leaf(tmp_path):
    patches_dir, upstream = create_mock_patch_tree(
        tmp_path,
        series=["risky-hub.patch", "overlap-peer.patch", "tiny-leaf.patch"],
        shared_patches={
            "risky-hub.patch": make_diff(
                [
                    ("chrome/browser/BUILD.gn", 2, 10, 4),
                    ("chrome/browser/ui/views/frame/browser_view.cc", 4, 25, 15),
                    ("chrome/browser/ui/views/toolbar/toolbar_view.cc", 3, 20, 10),
                ]
            ),
            "overlap-peer.patch": make_diff(
                [("chrome/browser/ui/views/toolbar/toolbar_view.cc", 1, 3, 0)]
            ),
            "tiny-leaf.patch": make_diff([("chrome/browser/leaf_only.cc", 1, 2, 0)]),
        },
        override_patches={},
    )
    report = patch_budget.analyze_patch_tree(
        patches_dir, upstream_version=upstream, max_patches=10, max_total_hunks=50
    )
    assert report["check"]["passed"] is True
    names = [p["name"] for p in report["patches"]]
    assert names[0] == "risky-hub.patch"
    assert names[-1] == "tiny-leaf.patch"

    risky = report["patches"][0]
    leaf = report["patches"][-1]
    assert risky["rebase_risk_score"] > leaf["rebase_risk_score"]
    assert risky["risk_breakdown"]["high_churn"] == 45.0
    assert risky["overlapping_files"] == [
        "chrome/browser/ui/views/toolbar/toolbar_view.cc"
    ]
    assert leaf["high_churn_files"] == []
    assert leaf["risk_tier"] == "low"


# ----------------------------------------- active set, overlaps & consolidation


def test_patch_set_override_precedence_and_missing_major_dir_fallback(tmp_path):
    # Override in patches/159/ takes precedence over shared patches/.
    patches_dir, upstream = create_mock_patch_tree(
        tmp_path,
        major="159",
        series=["overridden.patch", "shared-only.patch"],
        shared_patches={
            "overridden.patch": make_diff([("chrome/old.cc", 1, 1, 0)]),
            "shared-only.patch": make_diff([("chrome/shared.cc", 2, 4, 1)]),
        },
        override_patches={
            "overridden.patch": make_diff([("chrome/new_159.cc", 3, 9, 2)]),
        },
    )
    report = patch_budget.analyze_patch_tree(
        patches_dir, upstream_version=upstream, max_patches=10, max_total_hunks=50
    )
    by_name = {p["name"]: p for p in report["patches"]}
    assert by_name["overridden.patch"]["source"] == "patches/159"
    assert by_name["overridden.patch"]["files"] == ["chrome/new_159.cc"]
    assert by_name["overridden.patch"]["hunk_count"] == 3
    assert by_name["shared-only.patch"]["source"] == "shared"
    assert report["summary"]["patch_set_overrides"] == 1
    assert report["summary"]["shared_patches"] == 1

    # Brand-new milestone 160 without patches/160/ directory falls back cleanly.
    report_160 = patch_budget.analyze_patch_tree(
        patches_dir, patch_set="160", max_patches=10, max_total_hunks=50
    )
    assert report_160["patch_set"] == "160"
    assert report_160["check"]["passed"] is True
    assert report_160["summary"]["patch_set_overrides"] == 0
    assert report_160["summary"]["shared_patches"] == 2
    by_name_160 = {p["name"]: p for p in report_160["patches"]}
    assert by_name_160["overridden.patch"]["files"] == ["chrome/old.cc"]


def test_overlap_and_consolidation_candidate_detection(tmp_path):
    patches_dir, upstream = create_mock_patch_tree(
        tmp_path,
        series=[
            "tab-a.patch",
            "tab-b.patch",
            "tab-c.patch",
            "webui-a.patch",
            "webui-b.patch",
            "subset-single.patch",
            "subset-host.patch",
            "huge-overlap.patch",
        ],
        shared_patches={
            # 3 small patches touching exact same single file -> saves 2.
            "tab-a.patch": make_diff(
                [("chrome/browser/ui/tabs/tab_features.cc", 2, 5, 0)]
            ),
            "tab-b.patch": make_diff(
                [("chrome/browser/ui/tabs/tab_features.cc", 1, 2, 0)]
            ),
            "tab-c.patch": make_diff(
                [("chrome/browser/ui/tabs/tab_features.cc", 1, 3, 1)]
            ),
            # 2 small patches touching exact same 2-file set -> saves 1.
            "webui-a.patch": make_diff(
                [
                    ("chrome/browser/ui/webui/BUILD.gn", 1, 2, 0),
                    ("chrome/browser/ui/webui/chrome_web_ui_configs.cc", 2, 4, 0),
                ]
            ),
            "webui-b.patch": make_diff(
                [
                    ("chrome/browser/ui/webui/BUILD.gn", 1, 1, 0),
                    ("chrome/browser/ui/webui/chrome_web_ui_configs.cc", 1, 2, 0),
                ]
            ),
            # Standalone single-file patch subsumed by small 2-file host -> subset_single_file.
            "subset-single.patch": make_diff(
                [("chrome/browser/ui/tabs/BUILD.gn", 1, 3, 0)]
            ),
            "subset-host.patch": make_diff(
                [
                    ("chrome/browser/ui/tabs/BUILD.gn", 1, 2, 0),
                    ("chrome/browser/ui/tabs/other.cc", 1, 2, 0),
                ]
            ),
            # Huge patch touching tab_features.cc -> must appear in overlaps but NOT consolidation.
            "huge-overlap.patch": make_diff(
                [("chrome/browser/ui/tabs/tab_features.cc", 20, 12, 3)]
            ),
        },
        override_patches={},
    )
    report = patch_budget.analyze_patch_tree(
        patches_dir, upstream_version=upstream, max_patches=20, max_total_hunks=200
    )

    overlaps = {item["file"]: item for item in report["overlaps"]}
    assert overlaps["chrome/browser/ui/tabs/tab_features.cc"]["patch_count"] == 4
    assert overlaps["chrome/browser/ui/tabs/tab_features.cc"]["patches"] == [
        "tab-a.patch",
        "tab-b.patch",
        "tab-c.patch",
        "huge-overlap.patch",
    ]
    assert overlaps["chrome/browser/ui/tabs/tab_features.cc"]["high_churn"] is True

    cands = report["consolidation_candidates"]
    assert report["summary"]["exact_consolidation_savings"] == 3
    assert report["summary"]["exact_consolidation_group_count"] == 2

    assert cands[0]["kind"] == "exact_same_file"
    assert cands[0]["patches"] == ["tab-a.patch", "tab-b.patch", "tab-c.patch"]
    assert cands[0]["patches_saved"] == 2

    assert cands[1]["kind"] == "exact_file_set"
    assert cands[1]["patches"] == ["webui-a.patch", "webui-b.patch"]
    assert cands[1]["patches_saved"] == 1

    subset = [c for c in cands if c["kind"] == "subset_single_file"]
    assert len(subset) == 1
    assert subset[0]["patches"] == ["subset-single.patch", "subset-host.patch"]

    # Large patch must never be proposed as a small consolidation candidate.
    for cand in cands:
        assert "huge-overlap.patch" not in cand["patches"]


# ----------------------------------------- hard CI budget gates & integrity


def test_check_fails_on_max_patches_and_max_total_hunks_ceilings(tmp_path):
    patches_dir, upstream = create_mock_patch_tree(
        tmp_path,
        series=["a.patch", "b.patch", "c.patch"],
        shared_patches={
            "a.patch": make_diff([("chrome/a.cc", 3, 3, 0)]),
            "b.patch": make_diff([("chrome/b.cc", 4, 4, 0)]),
            "c.patch": make_diff([("chrome/c.cc", 5, 5, 0)]),
        },
        override_patches={},
    )

    # Exceeding both --max-patches and --max-total-hunks fails --check with exit 1.
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = patch_budget.main(
            [
                "--patches-dir",
                str(patches_dir),
                "--upstream-version",
                str(upstream),
                "--max-patches",
                "2",
                "--max-total-hunks",
                "10",
                "--json",
                "--check",
            ]
        )
    assert rc == patch_budget.EXIT_BUDGET_FAILED
    payload = json.loads(out.getvalue())
    assert payload["check"]["passed"] is False
    codes = {v["code"] for v in payload["check"]["violations"]}
    assert codes == {"MAX_PATCHES_EXCEEDED", "MAX_TOTAL_HUNKS_EXCEEDED"}

    # Without --check, report is emitted with exit 0 while still flagging passed=False.
    out2 = io.StringIO()
    with contextlib.redirect_stdout(out2):
        rc2 = patch_budget.main(
            [
                "--patches-dir",
                str(patches_dir),
                "--upstream-version",
                str(upstream),
                "--max-patches",
                "2",
                "--json",
            ]
        )
    assert rc2 == patch_budget.EXIT_OK
    assert json.loads(out2.getvalue())["check"]["passed"] is False


def test_check_detects_orphans_missing_duplicates_and_unsafe_series_entries(tmp_path):
    patches_dir, upstream = create_mock_patch_tree(
        tmp_path,
        major="159",
        series=[
            "ok.patch",
            "ok.patch",
            "missing.patch",
            "../escape.patch",
        ],
        shared_patches={
            "ok.patch": make_diff([("chrome/ok.cc", 1, 2, 0)]),
            "orphan-root.patch": make_diff([("chrome/orphan.cc", 1, 1, 0)]),
        },
        override_patches={
            "orphan-159.patch": make_diff([("chrome/orphan159.cc", 1, 1, 0)]),
        },
    )
    # Archived older milestone directory should NOT trigger active-set orphan noise.
    old_dir = patches_dir / "153"
    old_dir.mkdir()
    (old_dir / "retired-153.patch").write_text(
        make_diff([("chrome/old.cc", 1, 1, 0)]), encoding="utf-8"
    )

    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = patch_budget.main(
            [
                "--patches-dir",
                str(patches_dir),
                "--upstream-version",
                str(upstream),
                "--max-patches",
                "10",
                "--json",
                "--check",
            ]
        )
    assert rc == patch_budget.EXIT_BUDGET_FAILED
    payload = json.loads(out.getvalue())
    integrity = payload["integrity"]
    assert integrity["missing_patches"] == ["missing.patch"]
    assert integrity["orphan_patches"] == ["159/orphan-159.patch", "orphan-root.patch"]
    assert integrity["duplicate_series"] == ["ok.patch"]
    assert integrity["unsafe_series"] == ["../escape.patch"]

    codes = {v["code"] for v in payload["check"]["violations"]}
    assert codes == {
        "MISSING_SERIES_PATCH",
        "ORPHAN_PATCH_FILE",
        "DUPLICATE_SERIES_ENTRY",
        "UNSAFE_SERIES_ENTRY",
    }


def test_cli_markdown_text_output_file_and_config_errors(tmp_path):
    patches_dir, upstream = create_mock_patch_tree(
        tmp_path,
        series=["a.patch", "b.patch"],
        shared_patches={
            "a.patch": make_diff([("chrome/browser/BUILD.gn", 1, 2, 0)]),
            "b.patch": make_diff([("chrome/browser/BUILD.gn", 1, 3, 1)]),
        },
        override_patches={},
    )

    md_file = tmp_path / "out" / "budget.md"
    rc = patch_budget.main(
        [
            "--patches-dir",
            str(patches_dir),
            "--upstream-version",
            str(upstream),
            "--markdown",
            "--check",
            "--output",
            str(md_file),
        ]
    )
    assert rc == patch_budget.EXIT_OK
    md_text = md_file.read_text(encoding="utf-8")
    assert "# Patch Diet Budget Audit (Chromium 159)" in md_text
    assert "**PASS**" in md_text
    assert "Top 2 Highest Rebase-Risk Patches" in md_text
    assert "Top 1 Overlapping Upstream File Hotspots" in md_text
    assert "Top 1 Consolidation Candidates" in md_text
    assert "\u2014" not in md_text

    # Plain text mode.
    txt_out = io.StringIO()
    with contextlib.redirect_stdout(txt_out):
        rc_txt = patch_budget.main(
            [
                "--patches-dir",
                str(patches_dir),
                "--upstream-version",
                str(upstream),
            ]
        )
    assert rc_txt == patch_budget.EXIT_OK
    assert "patch_budget (Chromium 159): PASS" in txt_out.getvalue()

    # Invalid configuration cases return EXIT_CONFIG_ERROR (2).
    bad_argvs = [
        ["--patches-dir", str(tmp_path / "does-not-exist")],
        ["--patches-dir", str(patches_dir), "--patch-set", "../159"],
        [
            "--patches-dir",
            str(patches_dir),
            "--upstream-version",
            str(upstream),
            "--max-patches",
            "-1",
        ],
        [
            "--patches-dir",
            str(patches_dir),
            "--upstream-version",
            str(upstream),
            "--max-total-hunks",
            "-5",
        ],
        [
            "--patches-dir",
            str(patches_dir),
            "--upstream-version",
            str(upstream),
            "--top",
            "0",
        ],
    ]
    for argv in bad_argvs:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = patch_budget.main(argv)
        assert code == patch_budget.EXIT_CONFIG_ERROR
        assert "patch_budget:" in err.getvalue()

    # Missing series file returns EXIT_CONFIG_ERROR.
    (patches_dir / "series").unlink()
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = patch_budget.main(
            [
                "--patches-dir",
                str(patches_dir),
                "--upstream-version",
                str(upstream),
                "--check",
            ]
        )
    assert code == patch_budget.EXIT_CONFIG_ERROR


# --------------------------------------------------- live active repo check


def test_active_repository_passes_patch_budget_gate():
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = patch_budget.main(["--check", "--json"])
    assert rc == patch_budget.EXIT_OK
    report = json.loads(out.getvalue())

    assert report["patch_set"] == build_config.chromium_major()
    assert report["check"]["passed"] is True
    assert report["check"]["violations"] == []

    summary = report["summary"]
    assert 1 <= summary["active_patches"] <= patch_budget.DEFAULT_MAX_PATCHES
    assert summary["total_hunks"] <= patch_budget.DEFAULT_MAX_TOTAL_HUNKS
    assert summary["unique_upstream_files"] > 0
    assert summary["overlapping_file_count"] > 0
    assert summary["exact_consolidation_savings"] >= 0

    integrity = report["integrity"]
    assert integrity["missing_patches"] == []
    assert integrity["orphan_patches"] == []
    assert integrity["duplicate_series"] == []
    assert integrity["unsafe_series"] == []

    # Markdown output renders cleanly against the live repository.
    md = patch_budget.format_markdown(report, top=10)
    assert "**PASS**" in md
    assert "Top 10 Highest Rebase-Risk Patches" in md
    cand_top = min(10, summary["consolidation_candidate_count"])
    assert f"Top {cand_top} Consolidation Candidates" in md


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))
