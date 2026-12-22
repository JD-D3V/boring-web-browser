#!/usr/bin/env python3
"""The open tab stays joined to the toolbar using stock Chromium shapes.

Chromium paints the open tab with feet that flare into the toolbar
(PathType::kActiveTab) and outlines it with PathType::kBorder, while
inactive/hovered tabs use PathType::kHighlight. After Wave 14A collapsed the
retired tab-underline / tab-connected revert pair, no Boring patch overrides
those paths, preserving Chromium's connected active-tab geometry directly.

Usage:
  python -m unittest boring-core/tools/tests/test_tab_connected.py -v
"""

import unittest
from pathlib import Path

from newest_set import TREE
from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCHES = CORE / "patches"
PATCH = patch_file("tab-center-content.patch")
SERIES = PATCHES / "series"
HORIZONTAL_STYLE = (
    TREE
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "tabs"
    / "common"
    / "horizontal_tab_style_views.cc"
)


class TabConnectedTest(unittest.TestCase):
    def test_retired_revert_pair_is_removed_from_series(self):
        names = [
            ln.strip()
            for ln in SERIES.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        self.assertIn("tab-center-content.patch", names)
        for retired in ("tab-underline.patch", "tab-connected.patch"):
            self.assertNotIn(retired, names)
            self.assertFalse((PATCHES / retired).exists(), retired)
            self.assertFalse((PATCHES / "159" / retired).exists(), retired)

    def test_collapsed_patch_leaves_active_tab_and_border_paths_stock(self):
        text = PATCH.read_text(encoding="utf-8")
        self.assertNotIn("PaintTabBackgroundFill", text)
        self.assertNotIn("PaintBackgroundStroke", text)
        self.assertNotIn("PathType::kActiveTab", text)
        self.assertNotIn("PathType::kBorder", text)

    def test_hover_highlight_path_only_adjusts_vertical_offset(self):
        added = "\n".join(
            ln[1:]
            for ln in PATCH.read_text(encoding="utf-8").splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        )
        self.assertIn("if (path_type == TabStyle::PathType::kHighlight)", added)
        self.assertIn("GetLayoutConstant(LayoutConstant::kTabStripPadding) / 2", added)

    @unittest.skipUnless(HORIZONTAL_STYLE.is_file(), "no source tree (BORING_SRC)")
    def test_chromium_tree_retains_connected_active_tab_and_border_shapes(self):
        src = HORIZONTAL_STYLE.read_text(encoding="utf-8")
        self.assertIn("TabStyle::PathType::kActiveTab", src)
        self.assertIn("TabStyle::TabSelectionState::kActive", src)
        self.assertIn("TabStyle::PathType::kBorder", src)
        self.assertIn("TabStyle::PathType::kHighlight", src)


if __name__ == "__main__":
    unittest.main()
