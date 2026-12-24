#!/usr/bin/env python3
"""Bookmarks bar on by default, matching the toolbar, and the focus hook.

Source-level checks only: nothing here needs the built browser.

Usage:
  python -m unittest boring-core/tools/tests/test_bookmarks_bar.py -v
"""

import re
import sys
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
PATCHES = CORE / "patches"
SERIES = PATCHES / "series"
MIXER = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "color"
    / "boring_color_mixer.cc"
)
TOOLS = CORE / "tools"

sys.path.insert(0, str(TOOLS))

from newest_set import NEWEST  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

HOOK = patch_file("bar.patch")


def added(text):
    return "\n".join(ln[1:] for ln in text.splitlines() if ln.startswith("+"))


class DefaultOnTest(unittest.TestCase):
    def test_every_engine_set_keeps_the_pref_default_true(self):
        targets = (
            (NEWEST, "cui-toolbar.patch"),
            ("154", "shell-defaults.patch"),
            ("153", "shell-defaults.patch"),
        )
        for sub, name in targets:
            p = PATCHES / sub / name
            text = p.read_text(encoding="utf-8")
            self.assertRegex(
                text,
                r"(?m)^ +prefs::kShowBookmarkBar, true,",
                f"{p} must leave the pref default true",
            )
            self.assertNotRegex(
                text,
                r"(?m)^\+\s+prefs::kShowBookmarkBar, false",
                f"{p} turns the bar off in a new profile",
            )

    def test_no_patch_turns_the_pref_default_off(self):
        for p in PATCHES.rglob("*.patch"):
            text = p.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?m)^\+.*kShowBookmarkBar,\s*false", str(p))

    def test_toggle_command_is_left_alone(self):
        # Ctrl+Shift+B is Chromium's IDC_SHOW_BOOKMARK_BAR; no patch of ours
        # may remove it or the controller's pref handling.
        for p in PATCHES.rglob("*.patch"):
            text = p.read_text(encoding="utf-8")
            for ln in text.splitlines():
                if ln.startswith("-") and not ln.startswith("---"):
                    self.assertNotIn("IDC_SHOW_BOOKMARK_BAR", ln, str(p))
                    self.assertNotIn("ToggleBookmarkBar", ln, str(p))


class SavedTabGroupsTest(unittest.TestCase):
    """Ledger item 32 (JD, Q18: off for everyone). The saved tab groups
    button is off the bookmarks bar by default, and the bar's menu still
    has its switch, which writes the same pref (smoke_toolbar.py shows the
    bar with the pref on)."""

    def test_registered_default_is_off(self):
        text = patch_file("cui-toolbar.patch").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^-\s+prefs::kShowTabGroupsInBookmarkBar, true,")
        self.assertRegex(text, r"(?m)^\+\s+prefs::kShowTabGroupsInBookmarkBar, false,")

    def test_the_menu_switch_is_left_alone(self):
        # bookmark_context_menu_controller.cc toggles and ticks the pref
        # (IDC_BOOKMARK_BAR_TOGGLE_SHOW_TAB_GROUPS); no patch of ours
        # touches that file or removes the command.
        for p in PATCHES.rglob("*.patch"):
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("bookmark_context_menu_controller.cc", text, str(p))
            for ln in text.splitlines():
                if ln.startswith("-") and not ln.startswith("---"):
                    self.assertNotIn("TOGGLE_SHOW_TAB_GROUPS", ln, str(p))


class StyleTest(unittest.TestCase):
    def setUp(self):
        self.mixer = MIXER.read_text(encoding="utf-8")

    def test_bar_is_the_toolbar_surface(self):
        self.assertRegex(
            self.mixer, r"mixer\[kColorBookmarkBarBackground\]\s*=\s*\{p\.toolbar\}"
        )

    def test_text_and_icons_use_the_toolbar_ink(self):
        for cid in (
            "kColorBookmarkBarForeground",
            "kColorBookmarkButtonIcon",
            "kColorBookmarkFolderIcon",
        ):
            self.assertRegex(self.mixer, rf"mixer\[{cid}\]\s*=\s*\{{p\.ink\}}")

    def test_separator_is_the_hairline(self):
        self.assertRegex(
            self.mixer,
            r"mixer\[kColorBookmarkBarSeparatorChromeRefresh\]\s*=\s*\{p\.line\}",
        )


class FocusHookTest(unittest.TestCase):
    def setUp(self):
        self.text = HOOK.read_text(encoding="utf-8")

    def test_in_series_with_the_glow(self):
        names = [ln.strip() for ln in SERIES.read_text().splitlines()]
        self.assertNotIn("omnibox-shape.patch", names)
        self.assertIn("bar.patch", names)
        self.assertIn("SetHaloThickness(3.0f)", self.text)

    def test_only_runs_with_the_switch(self):
        body = added(self.text)
        self.assertIn('HasSwitch(\n          "boring-focus-omnibox")', body)
        self.assertIn("FocusLocation(", body)

    def test_hunk_counts_are_consistent(self):
        # git apply rejects a hunk whose header disagrees with its body.
        hunks = []
        in_hunk = False
        for ln in self.text.splitlines():
            if ln.startswith(("diff --git ", "--- ", "+++ ")):
                in_hunk = False
                continue
            if ln.startswith("@@"):
                hunks.append((ln, []))
                in_hunk = True
            elif in_hunk and not ln.startswith("\\"):
                hunks[-1][1].append(ln)
        self.assertTrue(hunks)
        for head, lines in hunks:
            m = re.match(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", head)
            exp_old = 1 if m.group(1) is None else int(m.group(1))
            exp_new = 1 if m.group(2) is None else int(m.group(2))
            old = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
            new = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
            self.assertEqual((old, new), (exp_old, exp_new), head)

    def test_capture_tool_passes_the_switch(self):
        import capture_native

        self.assertEqual(capture_native.FOCUS_HOOK, "--boring-focus-omnibox")
        self.assertIn("boring-focus-omnibox", self.text)
        src = (TOOLS / "capture_native.py").read_text(encoding="utf-8")
        self.assertIn("--focus-omnibox", src)
        self.assertIn("chrome_args.append(FOCUS_HOOK)", src)


if __name__ == "__main__":
    unittest.main()
