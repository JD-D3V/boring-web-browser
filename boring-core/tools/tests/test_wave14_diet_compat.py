#!/usr/bin/env python3
"""Offline verification for Wave 14 Track 14A: Tab-Stack Patch Diet + Compat.

Covers:
  1. Tab-stack patch diet (-6 patches, -30 hunks):
     - 6 retired tab patches deleted from series, patches/159/, and patches/.
     - Single collapsed patches/159/tab-center-content.patch with exact 7 hunks
       across tab_style.cc (1h), horizontal_tab_style_views.cc (2h), tab.cc (4h)
       and 0 hunks on layout_constants.cc.
     - protection-icon.patch and app-menu-icon.patch remain strictly separate.
     - Active patch budget passes at <= 93/110 patches, <= 1,100 hunks,
       0 orphans, 0 exact-match consolidation groups remaining.
  2. Opt-in site-driven PWA / Web App Install APIs toggle:
     - Local State pref boring.features.web_app_install_apis (default false)
       read null-safely in ChromeFeatureListCreator::ConvertFlagsToSwitches()
       via BoringKeepFeaturesOff(command_line, local_state_.get()).
     - Allowlisted in prefs_util.cc and wired to a calm restart-noticed toggle
       in Settings -> System (cui-settings.patch).
  3. PDF Ink2 extra styles ON, signatures & XFA honestly documented:
     - PdfInk2:text-annotations-extra-styles/true enabled via separate
       kBoringDefaultFeatureParams[] (outside Blink kBoringDefaultOnFeatures[]).
     - kPdfInk2Signatures stays off (empty Chromium 159 upstream stub) and
       pdf_enable_xfa stays false; both documented in known-issues.html and
       LIMITATIONS.md.
  4. Split-view side-tab corner artifact fix:
     - MultiContentsViewMiniToolbar paints FrameTheme and updates domain_label_
       to kColorFrameActive/kColorFrameInactive on the side-tab frame row.
     - cui-glass-native hides MultiContentsBackgroundView (opacity 0.0f) under
       boring_mica && horizontal_layout.is_split_view and clears leftover sheet
       background radii before split-view rounded corners apply.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave14_diet_compat.py
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"
CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import patch_budget  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

RETIRED_TAB_PATCHES = (
    "tab-shape.patch",
    "tab-underline.patch",
    "tab-mock-metrics.patch",
    "tab-connected.patch",
    "tab-separator-pinned.patch",
    "tab-chrome-sizes.patch",
)

OWNED_PATCHES = (
    "tab-center-content.patch",
    "feature-defaults.patch",
    "cui-settings.patch",
    "cui-sheet.patch",
    "cui-glass-native.patch",
)


def extract_file_diff(patch_text: str, relpath: str) -> str:
    marker = f"+++ b/{relpath}\n"
    if marker not in patch_text:
        return ""
    body = patch_text.split(marker, 1)[1]
    return body.split("\ndiff --git ", 1)[0]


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


class Wave14TabStackDietTest(unittest.TestCase):
    def test_patch_budget_reclaims_six_patches_with_zero_orphans(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        summary = report["summary"]
        self.assertLessEqual(summary["active_patches"], 93)
        self.assertLessEqual(
            summary["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )
        self.assertEqual(summary["exact_consolidation_savings"], 0)
        integrity = report["integrity"]
        self.assertEqual(integrity["missing_patches"], [])
        self.assertEqual(integrity["orphan_patches"], [])
        self.assertEqual(integrity["duplicate_series"], [])
        self.assertEqual(integrity["unsafe_series"], [])

    def test_six_retired_tab_patches_deleted_everywhere_active(self) -> None:
        series = set(patch_budget.read_series(PATCHES / "series"))
        for name in RETIRED_TAB_PATCHES:
            with self.subTest(retired=name):
                self.assertNotIn(name, series)
                self.assertFalse((PATCHES / name).exists())
                self.assertFalse((PATCHES_159 / name).exists())
        # Guardrail: protection-icon.patch must NOT be merged into app-menu-icon.patch.
        self.assertIn("protection-icon.patch", series)
        self.assertIn("app-menu-icon.patch", series)

    def test_collapsed_tab_patch_has_exact_seven_hunks_and_zero_layout_constants(
        self,
    ) -> None:
        path = PATCHES_159 / "tab-center-content.patch"
        parsed = patch_budget.parse_patch_file(path)
        self.assertEqual(parsed.hunk_count, 7)
        self.assertEqual(
            parsed.files,
            [
                "chrome/browser/ui/tabs/tab_style.cc",
                "chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc",
                "chrome/browser/ui/views/tabs/tab.cc",
            ],
        )
        self.assertNotIn("chrome/browser/ui/layout_constants.cc", parsed.files)
        self.assertEqual(
            parsed.file_stats["chrome/browser/ui/tabs/tab_style.cc"].hunks, 1
        )
        self.assertEqual(
            parsed.file_stats[
                "chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc"
            ].hunks,
            2,
        )
        self.assertEqual(
            parsed.file_stats["chrome/browser/ui/views/tabs/tab.cc"].hunks, 4
        )

    def test_all_owned_patches_are_lf_only_valid_hunks_no_em_dash_no_legacy_word(
        self,
    ) -> None:
        for name in OWNED_PATCHES:
            path = patch_file(name)
            with self.subTest(patch=name):
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0)
                self.assertNotIn(b"\r", raw, f"CRLF found in {path}")
                text = raw.decode("utf-8")
                self.assertNotIn("\u2014", text, f"Em dash found in {path}")
                self.assertNotRegex(
                    text, r"(?i)\bsenior\b", f"Forbidden word in {path}"
                )
                self.assertGreaterEqual(verify_hunk_line_counts(text, name), 1)


class Wave14OptInWebAppInstallTest(unittest.TestCase):
    def test_feature_defaults_gates_web_app_install_apis_on_local_state_pref(
        self,
    ) -> None:
        text = patch_file("feature-defaults.patch").read_text(encoding="utf-8")
        gn_diff = extract_file_diff(text, "chrome/browser/metrics/BUILD.gn")
        cc_diff = extract_file_diff(
            text, "chrome/browser/metrics/chrome_feature_list_creator.cc"
        )
        self.assertIn('+    "//components/boring/core",', gn_diff)
        self.assertIn('+#include "components/boring/core/boring_prefs.h"', cc_diff)
        self.assertIn('+#include "components/prefs/pref_service.h"', cc_diff)
        self.assertIn(
            "void BoringKeepFeaturesOff(base::CommandLine* command_line,\n"
            "+                           const PrefService* local_state)",
            cc_diff,
        )
        self.assertIn(
            "local_state &&\n"
            "+      local_state->FindPreference(boring::prefs::kBoringWebAppInstallApis) &&\n"
            "+      local_state->GetBoolean(boring::prefs::kBoringWebAppInstallApis);",
            cc_diff,
        )
        self.assertIn(
            "BoringKeepFeaturesOff(base::CommandLine::ForCurrentProcess(),\n"
            "+                        local_state_.get());",
            cc_diff,
        )
        # Opt-in only skips auto-disabling; it must never strip explicit --disable-features.
        self.assertNotIn("std::erase_if(disabled, web_app", cc_diff)

    def test_cui_settings_allowlists_pref_and_adds_restart_toggle(self) -> None:
        text = patch_file("cui-settings.patch").read_text(encoding="utf-8")
        prefs_diff = extract_file_diff(
            text, "chrome/browser/extensions/api/settings_private/prefs_util.cc"
        )
        html_diff = extract_file_diff(
            text,
            "chrome/browser/resources/settings/system_page/system_page.html.ts",
        )
        ts_diff = extract_file_diff(
            text, "chrome/browser/resources/settings/system_page/system_page.ts"
        )

        self.assertIn(
            '(*s_allowlist)["boring.features.web_app_install_apis"] =', prefs_diff
        )
        self.assertIn("settings_api::PrefType::kBoolean;", prefs_diff)

        self.assertIn('id="boringWebAppInstallApis" class="hr"', html_diff)
        self.assertIn('pref-key="boring.features.web_app_install_apis"', html_diff)
        self.assertIn("Requires a restart.", html_diff)
        self.assertIn("shouldShowWebAppInstallRestart_()", html_diff)
        self.assertIn("$i18n{restart}", html_diff)
        self.assertNotIn("\u2014", html_diff)

        self.assertIn(
            "'boring.features.web_app_install_apis': 'boringWebAppInstallApisPref_'",
            ts_diff,
        )
        self.assertIn("protected shouldShowWebAppInstallRestart_(): boolean", ts_diff)
        self.assertIn("webAppInstallApisEnabledAtStartup_", ts_diff)


class Wave14PdfInk2AndXfaTest(unittest.TestCase):
    def test_pdf_ink2_extra_styles_enabled_and_signatures_xfa_kept_off(self) -> None:
        fd = patch_file("feature-defaults.patch").read_text(encoding="utf-8")
        self.assertIn('"PdfInk2:text-annotations-extra-styles/true"', fd)
        self.assertIn("kBoringDefaultFeatureParams[]", fd)
        self.assertNotIn("signatures/true", fd)
        self.assertNotIn("PdfXfaSupport", fd)

        # Ensure pdf_enable_xfa stays false in gn_setup.bat and bump.py.
        gn_setup = (TOOLS / "gn_setup.bat").read_text(encoding="utf-8")
        self.assertIn("pdf_enable_xfa=false", gn_setup)
        self.assertNotIn("pdf_enable_xfa=true", gn_setup)
        bump_py = (TOOLS / "bump.py").read_text(encoding="utf-8")
        self.assertIn('"pdf_enable_xfa=false"', bump_py)

    @unittest.skipUnless(CHROMIUM_159_SRC.is_dir(), "Chromium 159 source absent")
    def test_chromium_159_pdf_ink2_upstream_evidence_verified(self) -> None:
        sig_panel = (
            CHROMIUM_159_SRC
            / "chrome/browser/resources/pdf/elements/viewer_signature_side_panel.html.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("<div></div>", sig_panel)
        styles_ts = (
            CHROMIUM_159_SRC
            / "chrome/browser/resources/pdf/elements/text_styles_selector.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("pdfTextAnnotationsExtraStylesEnabled", styles_ts)

    def test_docs_honestly_document_pdf_ink2_xfa_and_pwa_toggle(self) -> None:
        known = (REPO / "docs/download/known-issues.html").read_text(encoding="utf-8")
        limits = (REPO / "docs/portfolio/LIMITATIONS.md").read_text(encoding="utf-8")
        for label, text in (("known-issues.html", known), ("LIMITATIONS.md", limits)):
            with self.subTest(doc=label):
                self.assertNotIn("\u2014", text)
                self.assertIn("pdf_enable_xfa", text)
                self.assertIn("160+", text)
                self.assertIn("underline and strikethrough", text.lower())
        self.assertIn("kPdfInk2Signatures", limits)
        self.assertIn("PdfInk2:text-annotations-extra-styles/true", limits)
        self.assertIn("InstallElement", limits)
        self.assertIn("WebAppInstallation", limits)


class Wave14SplitViewSideTabFixTest(unittest.TestCase):
    def test_cui_sheet_matches_mini_toolbar_to_side_tab_frame_surface(self) -> None:
        text = patch_file("cui-sheet.patch").read_text(encoding="utf-8")
        mini = extract_file_diff(
            text, "chrome/browser/ui/views/frame/multi_contents_view_mini_toolbar.cc"
        )
        self.assertTrue(mini)
        self.assertIn(
            "browser_view && browser_view->ShouldDrawVerticalTabStrip()", mini
        )
        self.assertIn("!browser_view->IsFullscreen()", mini)
        self.assertIn("!features::IsGlassFrameEnabled()", mini)
        self.assertIn("ui::kColorFrameActive", mini)
        self.assertIn("ui::kColorFrameInactive", mini)
        self.assertIn("ThemedBackground::ThemeChoice::kFrameTheme", mini)
        self.assertIn("ThemedBackground::ThemeChoice::kToolbarTheme", mini)
        self.assertIn(
            "view->GetWidget() ? view->GetWidget()->ShouldPaintAsActive()", mini
        )

    def test_cui_glass_native_hides_split_view_backing_and_clears_radii(self) -> None:
        text = patch_file("cui-glass-native.patch").read_text(encoding="utf-8")
        layout = extract_file_diff(
            text,
            "chrome/browser/ui/views/frame/layout/browser_view_tabbed_layout_impl.cc",
        )
        self.assertTrue(layout)
        self.assertIn(
            "+          (layout_data_->boring_frame_row || boring_mica) &&\n"
            "                   layout_data_->horizontal_layout.is_split_view",
            layout,
        )
        self.assertIn(
            "if (boring_mica && layout_data_->horizontal_layout.is_split_view &&\n"
            "+      !views().multi_contents_view->GetBackgroundRadii().IsEmpty()) {\n"
            "+    views().multi_contents_view->SetBackgroundRadii(gfx::RoundedCornersF());",
            layout,
        )

    def test_known_issues_updated_for_split_view_fix(self) -> None:
        known = (REPO / "docs/download/known-issues.html").read_text(encoding="utf-8")
        self.assertNotIn(
            "In split view with side tabs, small corner artifacts can occasionally appear near pane edges.",
            known,
        )
        self.assertIn("fixed in Release 6 source", known)


if __name__ == "__main__":
    unittest.main()
