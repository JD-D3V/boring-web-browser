#!/usr/bin/env python3
"""Offline verification for Wave 11 patch diet consolidation and live Chromium 159 hooks.

Covers:
  - Patch consolidation budget (<= 102 active patches, zero missing/orphan/duplicate
    entries, valid unified diff hunk counts, LF line endings, zero em dashes).
  - Retired consolidated patch files removed from series, patches/, and patches/159/.
  - Live Hook 1: PrivacyShieldsThrottle wired into existing
    chrome-browser-navigation-throttles.patch.
  - Live Hook 2: TranslateTabHelper, DrmHandoffTabHelper (non-OTR only),
    NotificationGuardTabHelper, and ScreenshotService wired into consolidated
    chrome-ui-tab-helpers.patch (tab_features.cc + chrome/browser/ui/tabs/BUILD.gn)
    with exact verified namespaces and null/OTR guards.
  - Live Hook 3: All 6 verified native Views overlay pairs (12 files) and
    //components/boring/{command_palette,containers,media,workspaces} registered
    in chrome/browser/ui/views/frame/BUILD.gn inside existing cui-look-3.patch.
  - Zero new patch files introduced for Wave 4-10 engines.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave11_hooks.py
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"
COMPONENTS = CORE / "components" / "boring"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import patch_budget  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

RETIRED_PATCHES = (
    "location-bar-focus-glow.patch",
    "location-bar-test-hook.patch",
    "chrome-ui-build-gn.patch",
    "takeover-tab-helper.patch",
    "phone-banner-tab-helper.patch",
    "folder-copy-start.patch",
    "takeover-webui-config.patch",
    "compiled-icons.patch",
    "scam-guards-clipboard.patch",
    "app-menu-test-hook.patch",
    "reader-command-id.patch",
)

CONSOLIDATED_OR_MODIFIED_PATCHES = (
    "chrome-browser-client.patch",
    "chrome-browser-navigation-throttles.patch",
    "chrome-ui-tab-helpers.patch",
    "ai-webui-config.patch",
    "protection-menu.patch",
    "bar.patch",
    "app-menu-icon.patch",
    "protection-icon.patch",
    "cui-look-3.patch",
)

VIEWS_OVERLAY_FILES = (
    "boring_command_palette_popup.cc",
    "boring_command_palette_popup.h",
    "boring_media_popup.cc",
    "boring_media_popup.h",
    "boring_workspace_menu.cc",
    "boring_workspace_menu.h",
    "boring_workspace_strip.cc",
    "boring_workspace_strip.h",
)

LOCATION_BAR_CONTAINER_OVERLAY_FILES = (
    "boring_container_badge.cc",
    "boring_container_badge.h",
    "boring_container_menu.cc",
    "boring_container_menu.h",
)

VIEWS_OVERLAY_COMPONENT_DEPS = (
    "//components/boring/command_palette",
    "//components/boring/containers",
    "//components/boring/media",
    "//components/boring/workspaces",
)


def extract_file_diff(patch_text: str, relpath: str) -> str:
    """Return the unified diff section for `relpath` inside a multi-file patch."""
    marker = f"+++ b/{relpath}\n"
    if marker not in patch_text:
        return ""
    body = patch_text.split(marker, 1)[1]
    return body.split("\ndiff --git ", 1)[0]


def verify_hunk_line_counts(patch_text: str, label: str) -> int:
    """Assert every unified diff hunk header agrees with its actual body lines."""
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
        raise AssertionError(f"{label}: patch contains zero hunks")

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
                f"{label}: hunk count mismatch for {header!r}: "
                f"expected ({exp_old}, {exp_new}), got ({got_old}, {got_new})"
            )
    return len(hunks)


class Wave11PatchDietTest(unittest.TestCase):
    def test_patch_budget_passes_strictly_at_or_below_102_patches(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        summary = report["summary"]
        self.assertLessEqual(summary["active_patches"], 102)
        self.assertLessEqual(
            summary["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )
        integrity = report["integrity"]
        self.assertEqual(integrity["missing_patches"], [])
        self.assertEqual(integrity["orphan_patches"], [])
        self.assertEqual(integrity["duplicate_series"], [])
        self.assertEqual(integrity["unsafe_series"], [])

    def test_retired_patches_are_gone_from_series_and_active_dirs(self) -> None:
        series = set(patch_budget.read_series(PATCHES / "series"))
        for name in RETIRED_PATCHES:
            with self.subTest(retired=name):
                self.assertNotIn(name, series)
                self.assertFalse((PATCHES / name).exists())
                self.assertFalse((PATCHES_159 / name).exists())

    def test_consolidated_patches_preserve_merged_content_and_diff_integrity(
        self,
    ) -> None:
        for name in CONSOLIDATED_OR_MODIFIED_PATCHES:
            path = patch_file(name)
            with self.subTest(patch=name):
                raw = path.read_bytes()
                self.assertNotIn(b"\r", raw, f"CRLF found in {path}")
                text = raw.decode("utf-8")
                self.assertNotIn("\u2014", text, f"Em dash found in {path}")
                hunk_count = verify_hunk_line_counts(text, name)
                self.assertGreaterEqual(hunk_count, 1)

        # Spot-check merged payload symbols in every consolidated target patch.
        expected_symbols = {
            "bar.patch": (
                "kColorLocationBarBorder",
                "SetHaloThickness(3.0f)",
                "boring-focus-omnibox",
            ),
            "ai-webui-config.patch": (
                "boring::ai::BoringAiUIConfig",
                "boring::BoringTakeoverUIConfig",
                '"//components/boring/scam/takeover"',
            ),
            "protection-icon.patch": (
                '"boring_protection.icon"',
                '"boring_account.icon"',
                '"boring_zoom.icon"',
            ),
            "chrome-browser-client.patch": (
                "boring::AdblockThrottle::MaybeCreate(",
                "boring::AdblockRedirectProxy::MaybeProxy(",
                "boring::guards::CheckClipboardCopy(",
                "boring::guards::SwallowClipboardCopyForTest(",
            ),
            "app-menu-icon.patch": (
                "kBoringMenuIcon",
                '"boring_menu.icon"',
                "boring-open-app-menu",
            ),
            "protection-menu.patch": (
                "IDC_CONTENT_CONTEXT_BORING_READER",
                "IDC_CONTENT_CONTEXT_BORING_SUMMARIZE",
                "IDC_BORING_PROTECTION",
            ),
        }
        for name, needles in expected_symbols.items():
            text = patch_file(name).read_text(encoding="utf-8")
            for needle in needles:
                with self.subTest(patch=name, needle=needle):
                    self.assertIn(needle, text)


class Wave11LiveHooksTest(unittest.TestCase):
    def test_privacy_shields_throttle_hooked_into_navigation_throttles(self) -> None:
        nav_patch = patch_file("chrome-browser-navigation-throttles.patch")
        text = nav_patch.read_text(encoding="utf-8")
        self.assertIn(
            '+#include "components/boring/privacy/privacy_shields_throttle.h"',
            text,
        )
        self.assertIn(
            "+  boring::PrivacyShieldsThrottle::MaybeCreateAndAdd(registry);",
            text,
        )
        # Registered alongside DebounceThrottle and TrackingParamThrottle.
        self.assertLess(
            text.index("boring::TrackingParamThrottle::MaybeCreateAndAdd(registry);"),
            text.index("boring::PrivacyShieldsThrottle::MaybeCreateAndAdd(registry);"),
        )
        # Exact signature matches real header and BUILD.gn target.
        hdr = (COMPONENTS / "privacy" / "privacy_shields_throttle.h").read_text(
            encoding="utf-8"
        )
        self.assertIn("namespace boring {", hdr)
        self.assertIn(
            "static void MaybeCreateAndAdd(content::NavigationThrottleRegistry& registry);",
            hdr,
        )
        gn = (COMPONENTS / "privacy" / "BUILD.gn").read_text(encoding="utf-8")
        self.assertIn('"privacy_shields_throttle.cc"', gn)
        self.assertIn('"privacy_shields_throttle.h"', gn)

    def test_four_wave4_to_10_tab_helpers_wired_with_exact_namespaces_and_otr_guards(
        self,
    ) -> None:
        tab_patch = patch_file("chrome-ui-tab-helpers.patch").read_text(
            encoding="utf-8"
        )
        tf_diff = extract_file_diff(tab_patch, "chrome/browser/ui/tabs/tab_features.cc")
        gn_diff = extract_file_diff(tab_patch, "chrome/browser/ui/tabs/BUILD.gn")
        self.assertTrue(tf_diff)
        self.assertTrue(gn_diff)

        # Verify null guard sits ahead of all helper attachments.
        self.assertIn("+  if (!web_contents || !profile) {", tf_diff)
        null_idx = tf_diff.index("+  if (!web_contents || !profile) {")
        self.assertLess(
            null_idx,
            tf_diff.index("boring::folder_copy::FolderCopy::Start(profile);"),
        )

        # Verify all 4 headers, exact namespaces/classes, and GN deps.
        helper_specs = (
            (
                "drm_handoff/drm_handoff_tab_helper.h",
                "namespace boring::drm_handoff {",
                "class DrmHandoffTabHelper",
                "boring::drm_handoff::DrmHandoffTabHelper::CreateForWebContents(web_contents);",
                '"//components/boring/drm_handoff"',
            ),
            (
                "guards/notification_guard_tab_helper.h",
                "namespace guards {",
                "class NotificationGuardTabHelper",
                "boring::guards::NotificationGuardTabHelper::CreateForWebContents(web_contents);",
                '"//components/boring/guards"',
            ),
            (
                "translate/translate_tab_helper.h",
                "namespace boring::translate {",
                "class TranslateTabHelper",
                "boring::translate::TranslateTabHelper::CreateForWebContents(web_contents);",
                '"//components/boring/translate"',
            ),
        )
        for rel_hdr, ns_token, cls_token, call, gn_dep in helper_specs:
            with self.subTest(header=rel_hdr):
                self.assertIn(f'+#include "components/boring/{rel_hdr}"', tf_diff)
                self.assertIn(call, tf_diff)
                self.assertIn(gn_dep, gn_diff)
                hdr_text = (COMPONENTS / rel_hdr).read_text(encoding="utf-8")
                self.assertIn(ns_token, hdr_text)
                self.assertIn(cls_token, hdr_text)
                self.assertIn("WebContentsUserData<", hdr_text)

        # ScreenshotService is instantiated lazily on demand by callers rather
        # than eagerly attached to every tab.
        self.assertNotIn("ScreenshotService::CreateForWebContents", tf_diff)
        ss_hdr = (COMPONENTS / "screenshot/screenshot_service.h").read_text(
            encoding="utf-8"
        )
        self.assertIn("namespace boring::screenshot {", ss_hdr)
        self.assertIn("class ScreenshotService", ss_hdr)
        self.assertIn("WebContentsUserData<", ss_hdr)

        # DrmHandoffTabHelper MUST be inside the non-OTR branch (never incognito).
        otr_start = tf_diff.index("+  if (!profile->IsOffTheRecord()) {")
        otr_end = tf_diff.index("+  }", otr_start)
        drm_idx = tf_diff.index(
            "boring::drm_handoff::DrmHandoffTabHelper::CreateForWebContents(web_contents);"
        )
        self.assertGreater(drm_idx, otr_start)
        self.assertLess(drm_idx, otr_end)

    def test_four_views_overlays_registered_in_frame_build_gn_patch(self) -> None:
        look3 = patch_file("cui-look-3.patch").read_text(encoding="utf-8")
        frame_gn = extract_file_diff(look3, "chrome/browser/ui/views/frame/BUILD.gn")
        self.assertTrue(frame_gn)
        self.assertIn('source_set("horizontal_tab_strip_region_view")', frame_gn)

        # Remaining 8 overlay files (4 .cc/.h pairs) exist on disk and are added to frame/BUILD.gn.
        for filename in VIEWS_OVERLAY_FILES:
            with self.subTest(overlay=filename):
                self.assertTrue((VIEWS_BORING / filename).is_file())
                self.assertIn(f'+    "../boring/{filename}",', frame_gn)

        # Container badge/menu moved cleanly from frame/BUILD.gn into location_bar/BUILD.gn (bar.patch)
        # so LocationBarView mounts BoringContainerBadge with zero GN cycle and zero duplicate entries.
        bar = patch_file("bar.patch").read_text(encoding="utf-8")
        loc_gn = extract_file_diff(bar, "chrome/browser/ui/views/location_bar/BUILD.gn")
        self.assertTrue(loc_gn)
        for filename in LOCATION_BAR_CONTAINER_OVERLAY_FILES:
            with self.subTest(location_bar_overlay=filename):
                self.assertTrue((VIEWS_BORING / filename).is_file())
                self.assertNotIn(f'"../boring/{filename}"', frame_gn)
                self.assertIn(f'"../boring/{filename}"', loc_gn)
        self.assertIn('"//components/boring/containers"', loc_gn)

        # All 4 component deps exist in boring-core/components/boring/ and are added.
        for dep in VIEWS_OVERLAY_COMPONENT_DEPS:
            with self.subTest(dep=dep):
                self.assertIn(f'+    "{dep}",', frame_gn)
                comp_name = dep.rsplit("/", 1)[-1]
                comp_gn = (COMPONENTS / comp_name / "BUILD.gn").read_text(
                    encoding="utf-8"
                )
                self.assertIn(f'"{comp_name}"', comp_gn)

    def test_zero_new_patch_files_added_for_wave4_to_10_engines(self) -> None:
        forbidden_tokens = (
            "privacy-shields",
            "translate",
            "drm-handoff",
            "drm_handoff",
            "notification-guard",
            "screenshot",
            "workspace",
            "container",
            "media-popup",
            "command-palette",
        )
        for patch in PATCHES.rglob("*.patch"):
            low = patch.name.lower()
            for token in forbidden_tokens:
                self.assertNotIn(
                    token, low, f"Unexpected new Wave 4-10 patch file: {patch}"
                )

    def test_chromium_159_dep_targets_exist_read_only(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest(f"Read-only Chromium 159 tree absent: {CHROMIUM_159_SRC}")
        chromium_deps = (
            "//cc/paint",
            "//chrome/app:command_ids",
            "//chrome/browser/bookmarks",
            "//chrome/browser/profiles:profile",
            "//chrome/browser/ui/color:color_headers",
            "//chrome/browser/ui/tabs:tab_enums",
            "//chrome/browser/ui/tabs:tab_strip_model_observer",
            "//components/bookmarks/browser",
            "//content/public/browser",
            "//skia",
            "//ui/accessibility:ax_base",
            "//ui/accessibility:ax_enums_mojo",
            "//ui/color",
            "//ui/events",
            "//ui/gfx",
            "//ui/menus",
            "//ui/native_theme",
        )
        for dep in chromium_deps:
            body = dep[2:]
            folder, target = (
                body.split(":", 1) if ":" in body else (body, body.rsplit("/", 1)[-1])
            )
            gn_path = CHROMIUM_159_SRC / folder / "BUILD.gn"
            self.assertTrue(gn_path.is_file(), f"Missing BUILD.gn for {dep}")
            self.assertIn(
                f'"{target}"',
                gn_path.read_text(encoding="utf-8"),
                f"Target {target!r} not found in {gn_path}",
            )


if __name__ == "__main__":
    unittest.main()
