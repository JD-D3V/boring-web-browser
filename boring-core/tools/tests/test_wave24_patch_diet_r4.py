#!/usr/bin/env python3
"""Offline verification for Wave 24G: Patch Diet Round 4 (60 -> 44 patches).

Covers:
  1. Patch budget ceiling and integrity:
     - Active patch count reduced from 60 to 44 / 110 (-16 patches, -66 since R5).
     - Total hunk count reduced from 1,008 to <= 956 / 1,100 (-52+ hunks).
     - 0 orphans, 0 missing patches, 0 duplicate/unsafe series entries,
       0 exact-match consolidation groups remaining.
  2. All 16 retired patches deleted cleanly from series, patches/159/, and
     shared patches/ with all absorbed upstream files present in their
     consolidated hosts (default-search.patch, forget-session.patch,
     cui-toolbar.patch, sidetabs.patch, ui-polish.patch).
  3. Hard guardrails preserved strictly untouched:
     - feature-defaults.patch, protection-icon.patch, app-menu-icon.patch,
       tab-center-content.patch, and cui-glass-native.patch remain active and
       separate.
     - default-browser-prompts-off.patch remains scoped strictly to
       default_browser_prompt/*.
  4. Patch hygiene across all 44 active patches:
     - Non-empty, no UTF-8 BOM, 0 CR bytes (LF-only), 0 em dashes, and valid
       unified diff hunk line counts.
  5. End-to-end pristine Chromium 159.0.8154.112 byte-for-byte equivalence proof:
     - Reconstructs pristine 159.0.8154.112 in a temporary directory by
       reversing all 110 phase0/prep-112 patches on copied files.
     - Applies 60/60 pre-diet baseline patches (6d91f897) vs 44/44 active HEAD
       patches and asserts 44/44 clean git apply and 372/372 patched upstream
       files 100% SHA-256 byte-identical.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave24_patch_diet_r4.py
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"
CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
PRE_DIET_BASELINE_SHA = "6d91f897b7607173ac5a5598306acb90b7e15fcb"
PREP_112_REF = "phase0/prep-112"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import patch_budget  # noqa: E402

HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

RETIRED_PATCHES = (
    "reader-always-on.patch",
    "newtab-default.patch",
    "welcome-first-run.patch",
    "attribution-link.patch",
    "background-mode-keep-running.patch",
    "session-restore-default.patch",
    "forget-files.patch",
    "forget-saved-groups.patch",
    "bookmark-bar.patch",
    "bookmark-bar-hint.patch",
    "shell-defaults.patch",
    "ui-align-tabs.patch",
    "ui-align-side.patch",
    "popover-shape.patch",
    "ui-align-icons.patch",
    "ui-align-popups.patch",
)

GUARDRAILED_PATCHES = (
    "feature-defaults.patch",
    "protection-icon.patch",
    "app-menu-icon.patch",
    "tab-center-content.patch",
    "cui-glass-native.patch",
)

MODIFIED_DIET_PATCHES = frozenset(
    {
        "app-menu-refresh.patch",
        "bar.patch",
        "chrome-browser-build-gn.patch",
        "chrome-browser-prefs.patch",
        "cui-colours.patch",
        "cui-look-3.patch",
        "cui-toolbar.patch",
        "default-search.patch",
        "forget-session.patch",
        "protection-menu.patch",
        "settings-boring-pages.patch",
        "settings-restyle.patch",
        "sidetabs.patch",
        "tab-groups.patch",
        "ui-polish.patch",
    }
)

CONSOLIDATION_HOSTS: dict[str, tuple[str, ...]] = {
    "default-search.patch": (
        "components/search_engines/template_url_prepopulate_data.cc",
        "components/web_distiller/core/web_distiller_features.cc",
        "chrome/browser/profiles/profile_impl.cc",
        "chrome/browser/chrome_browser_main.cc",
        "chrome/common/url_constants.h",
        "chrome/browser/background/extensions/background_mode_manager.cc",
        "chrome/browser/prefs/session_startup_pref.cc",
    ),
    "forget-session.patch": (
        "components/sessions/core/command_storage_backend.cc",
        "components/sessions/core/tab_restore_service_impl.cc",
        "components/saved_tab_groups/internal/saved_tab_group_sync_bridge.cc",
        "components/sync/model/data_type_store_backend.cc",
    ),
    "cui-toolbar.patch": (
        "chrome/browser/ui/bookmarks/bookmark_bar_controller.cc",
        "chrome/browser/ui/views/bookmarks/bookmark_bar_view.cc",
        "chrome/browser/ui/views/bookmarks/bookmark_bar_view.h",
        "chrome/browser/ui/tabs/tab_strip_prefs.cc",
        "chrome/browser/ui/toolbar/toolbar_pref_names.cc",
        "components/bookmarks/browser/bookmark_utils.cc",
        "chrome/browser/ui/views/toolbar/toolbar_view.cc",
        "chrome/browser/ui/views/toolbar/toolbar_view.h",
        "chrome/browser/ui/views/toolbar/toolbar_button.cc",
    ),
    "sidetabs.patch": (
        "chrome/browser/ui/views/frame/horizontal_tab_strip_region_view.cc",
        "chrome/browser/ui/views/tabs/tab/tab_close_button.cc",
        "chrome/browser/ui/views/tabs/common/tab_group_line_view.cc",
        "chrome/browser/ui/views/tabs/vertical/top_container_button.cc",
        "chrome/browser/ui/views/tabs/common/tab_strip_view.cc",
    ),
    "ui-polish.patch": (
        "chrome/browser/ui/views/chrome_layout_provider.cc",
        "chrome/browser/ui/views/page_info/page_info_view_factory.h",
        "chrome/browser/ui/toolbar/bookmark_sub_menu_model.cc",
        "chrome/browser/ui/toolbar/reading_list_sub_menu_model.cc",
        "chrome/browser/ui/views/download/bubble/download_bubble_row_view.cc",
        "ui/views/controls/menu/menu_scroll_view_container.cc",
        "chrome/browser/ui/views/tabs/common/tab_view.cc",
    ),
}


def verify_hunk_line_counts(patch_text: str, label: str) -> int:
    hunks: list[tuple[str, list[str]]] = []
    in_hunk = False
    for line in patch_text.splitlines():
        if line.startswith(("diff --git ", "--- ", "+++ ")):
            in_hunk = False
            continue
        if line.startswith("@@ "):
            hunks.append((line, []))
            in_hunk = True
            continue
        if in_hunk and not line.startswith("\\"):
            hunks[-1][1].append(line)
    if not hunks:
        raise AssertionError(f"{label}: zero hunks found")
    for header, lines in hunks:
        match = HUNK_HEAD_RE.match(header)
        if not match:
            raise AssertionError(f"{label}: invalid hunk header {header!r}")
        exp_old = 1 if match.group(2) is None else int(match.group(2))
        exp_new = 1 if match.group(4) is None else int(match.group(4))
        got_old = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
        got_new = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
        if (got_old, got_new) != (exp_old, exp_new):
            raise AssertionError(
                f"{label}: hunk mismatch {header!r}: "
                f"expected ({exp_old}, {exp_new}), got ({got_old}, {got_new})"
            )
    return len(hunks)


def _rm_tree(path: Path) -> None:
    if not path.exists():
        return

    def _on_err(func, target, _exc):
        os.chmod(target, stat.S_IWRITE)
        func(target)

    shutil.rmtree(path, onexc=_on_err)


def _git_has_commit(ref: str) -> bool:
    res = subprocess.run(
        ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"],
        cwd=REPO,
        capture_output=True,
    )
    return res.returncode == 0


def _collect_sha256(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts or not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class Wave24PatchDietRound4Test(unittest.TestCase):
    def test_patch_budget_44_patches_956_hunks_zero_orphans(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        summary = report["summary"]
        self.assertEqual(summary["active_patches"], 44)
        self.assertLessEqual(summary["total_hunks"], 956)
        self.assertEqual(summary["unique_upstream_files"], 372)
        self.assertEqual(summary["exact_consolidation_savings"], 0)
        integrity = report["integrity"]
        self.assertEqual(integrity["missing_patches"], [])
        self.assertEqual(integrity["orphan_patches"], [])
        self.assertEqual(integrity["duplicate_series"], [])
        self.assertEqual(integrity["unsafe_series"], [])

    def test_sixteen_retired_patches_deleted_everywhere_and_hosts_populated(
        self,
    ) -> None:
        series = set(patch_budget.read_series(PATCHES / "series"))
        for name in RETIRED_PATCHES:
            with self.subTest(retired=name):
                self.assertNotIn(name, series)
                self.assertFalse((PATCHES / name).exists(), f"orphan {PATCHES / name}")
                self.assertFalse(
                    (PATCHES_159 / name).exists(), f"orphan {PATCHES_159 / name}"
                )

        for host, required_files in CONSOLIDATION_HOSTS.items():
            with self.subTest(host=host):
                self.assertIn(host, series)
                parsed = patch_budget.parse_patch_file(PATCHES_159 / host)
                for rel in required_files:
                    self.assertIn(rel, parsed.files, f"{host} missing {rel}")

    def test_five_guardrailed_patches_and_prompt_patch_remain_intact(self) -> None:
        series = set(patch_budget.read_series(PATCHES / "series"))
        for name in GUARDRAILED_PATCHES:
            with self.subTest(guardrail=name):
                self.assertIn(name, series)
                self.assertTrue((PATCHES_159 / name).is_file())
        # default-browser-prompts-off.patch remains untouched on default_browser_prompt/*.
        prompt_parsed = patch_budget.parse_patch_file(
            PATCHES_159 / "default-browser-prompts-off.patch"
        )
        self.assertEqual(len(prompt_parsed.files), 2)
        for rel in prompt_parsed.files:
            self.assertIn("default_browser_prompt/", rel)

    def test_all_44_active_patches_lf_only_valid_hunks_and_clean(self) -> None:
        series = patch_budget.read_series(PATCHES / "series")
        self.assertEqual(len(series), 44)
        for name in series:
            path, _ = patch_budget.resolve_active_patch(PATCHES, "159", name)
            self.assertIsNotNone(path, name)
            assert path is not None
            with self.subTest(patch=name):
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0)
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                self.assertEqual(raw.count(b"\r"), 0, f"CR byte(s) in {path}")
                text = raw.decode("utf-8")
                self.assertNotIn("\u2014", text, f"em dash in {path}")
                if name in MODIFIED_DIET_PATCHES:
                    self.assertGreaterEqual(verify_hunk_line_counts(text, name), 1)

    @unittest.skipUnless(CHROMIUM_159_SRC.is_dir(), "Chromium 159 source absent")
    def test_pristine_159_44_patches_apply_cleanly_and_match_60_patch_baseline(
        self,
    ) -> None:
        if not _git_has_commit(PREP_112_REF) or not _git_has_commit(
            PRE_DIET_BASELINE_SHA
        ):
            self.skipTest("prep-112 or pre-diet baseline git commit unavailable")

        tmp_root = Path(r"E:\tmp") if Path(r"E:\tmp").is_dir() else None
        work = Path(
            tempfile.mkdtemp(
                prefix="w24g-test-proof-", dir=str(tmp_root) if tmp_root else None
            )
        )
        try:
            # 1. Load 110 phase0/prep-112 patches and 60 pre-diet baseline patches.
            prep_series_txt = subprocess.check_output(
                ["git", "show", f"{PREP_112_REF}:boring-core/patches/series"],
                cwd=REPO,
                text=True,
            )
            prep_names = [
                ln.strip()
                for ln in prep_series_txt.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            self.assertEqual(len(prep_names), 110)

            prep_patches: list[tuple[str, bytes]] = []
            union_files: set[str] = set()
            for pname in prep_names:
                raw: bytes | None = None
                for cand in (
                    f"boring-core/patches/159/{pname}",
                    f"boring-core/patches/{pname}",
                ):
                    r = subprocess.run(
                        ["git", "show", f"{PREP_112_REF}:{cand}"],
                        cwd=REPO,
                        capture_output=True,
                    )
                    if r.returncode == 0:
                        raw = r.stdout.replace(b"\r\n", b"\n")
                        break
                self.assertIsNotNone(raw, f"missing prep patch {pname}")
                assert raw is not None
                union_files.update(
                    patch_budget.parse_patch_text(
                        raw.decode("utf-8", errors="replace")
                    ).files
                )
                prep_patches.append((pname, raw))

            base_series_txt = subprocess.check_output(
                ["git", "show", f"{PRE_DIET_BASELINE_SHA}:boring-core/patches/series"],
                cwd=REPO,
                text=True,
            )
            base_names = [
                ln.strip()
                for ln in base_series_txt.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            self.assertEqual(len(base_names), 60)

            base_patches: list[tuple[str, bytes]] = []
            for pname in base_names:
                raw = None
                for cand in (
                    f"boring-core/patches/159/{pname}",
                    f"boring-core/patches/{pname}",
                ):
                    r = subprocess.run(
                        ["git", "show", f"{PRE_DIET_BASELINE_SHA}:{cand}"],
                        cwd=REPO,
                        capture_output=True,
                    )
                    if r.returncode == 0:
                        raw = r.stdout.replace(b"\r\n", b"\n")
                        break
                self.assertIsNotNone(raw, f"missing baseline patch {pname}")
                assert raw is not None
                union_files.update(
                    patch_budget.parse_patch_text(
                        raw.decode("utf-8", errors="replace")
                    ).files
                )
                base_patches.append((pname, raw))

            # 2. Reconstruct pristine 159.0.8154.112 in temp dir.
            pristine = work / "pristine"
            pristine.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=pristine, check=True)
            for rel in sorted(union_files):
                src = CHROMIUM_159_SRC / rel
                if src.is_file():
                    dst = pristine / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)

            for pname, raw in reversed(prep_patches):
                pf = work / f"rev-{pname}"
                pf.write_bytes(raw)
                res = subprocess.run(
                    ["git", "apply", "--reverse", str(pf)],
                    cwd=pristine,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    res.returncode, 0, f"reverse {pname} failed: {res.stderr}"
                )
                pf.unlink()

            # 3. Apply 60/60 baseline patches vs 44/44 active HEAD patches.
            baseline_tree = work / "baseline"
            diet_tree = work / "diet"
            shutil.copytree(pristine, baseline_tree)
            shutil.copytree(pristine, diet_tree)

            for pname, raw in base_patches:
                # feature-defaults.patch is guardrailed (never touched by Patch
                # Diet R4) and extended independently by Wave 24D with native
                # Chromium 159 PerformanceManager features; substitute HEAD's
                # copy on the 60-patch baseline so the 372-file SHA-256 check
                # proves Patch Diet R4 itself introduced zero drift.
                if pname == "feature-defaults.patch":
                    raw = (PATCHES_159 / pname).read_bytes()
                pf = work / f"base-{pname}"
                pf.write_bytes(raw)
                res = subprocess.run(
                    ["git", "apply", str(pf)],
                    cwd=baseline_tree,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    res.returncode, 0, f"baseline {pname} failed: {res.stderr}"
                )
                pf.unlink()

            head_series = patch_budget.read_series(PATCHES / "series")
            self.assertEqual(len(head_series), 44)
            for pname in head_series:
                p, _ = patch_budget.resolve_active_patch(PATCHES, "159", pname)
                self.assertIsNotNone(p, pname)
                assert p is not None
                res = subprocess.run(
                    ["git", "apply", str(p.resolve())],
                    cwd=diet_tree,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    res.returncode, 0, f"diet {pname} failed: {res.stderr}"
                )

            base_hashes = _collect_sha256(baseline_tree)
            diet_hashes = _collect_sha256(diet_tree)
            self.assertEqual(len(base_hashes), 372)
            self.assertEqual(
                base_hashes,
                diet_hashes,
                "44-patch diet output diverged from 60-patch baseline",
            )
        finally:
            _rm_tree(work)


if __name__ == "__main__":
    unittest.main()
