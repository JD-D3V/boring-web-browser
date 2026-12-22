#!/usr/bin/env python3
"""The tab strip keeps Chrome's own sizes and shape without dead revert patches.

Wave 14A retired tab-shape, tab-underline, tab-mock-metrics, tab-connected,
tab-separator-pinned, and tab-chrome-sizes so Chromium's stock tab sizes stay
untouched directly rather than being overridden and reverted. Only the real
cumulative diffs remain in tab-center-content.patch: separator bottom margin
0, highlight vertical centering, content bottom inset, favicon/title
centering, and semibold active-tab title weight (0 hunks on layout_constants).

Usage:
  python -m unittest boring-core/tools/tests/test_tab_chrome_sizes.py -v
"""

import re
import unittest
from pathlib import Path

from newest_set import TREE
from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCHES = CORE / "patches"
SERIES = PATCHES / "series"
PATCH = patch_file("tab-center-content.patch")

RETIRED = (
    "tab-shape.patch",
    "tab-underline.patch",
    "tab-mock-metrics.patch",
    "tab-connected.patch",
    "tab-separator-pinned.patch",
    "tab-chrome-sizes.patch",
)

STOCK_TAB_STYLE = (
    "constexpr int kSeparatorThickness = 2;",
    "constexpr int kSeparatorHorizontalMargin = 2;",
    "constexpr int kSeparatorHeight = 16;",
    "constexpr int kTabWidth = 232;",
    "constexpr int kTabPinnedContentWidth = 24;",
    "return 10;",
    "return 12;",
)


class TabChromeSizesTest(unittest.TestCase):
    def test_retired_revert_chain_is_removed_and_collapsed_patch_active(self):
        names = [
            ln.strip()
            for ln in SERIES.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        self.assertIn("tab-center-content.patch", names)
        for name in RETIRED:
            self.assertNotIn(name, names)
            self.assertFalse((PATCHES / name).exists(), name)
            self.assertFalse((PATCHES / "159" / name).exists(), name)

    def test_drops_all_mock_metric_overrides(self):
        text = PATCH.read_text(encoding="utf-8")
        for gone in (
            "kTabWidth = 190",
            "kTabWidth = 195",
            "standard_pinned_width = 44",
            "set_left(12)",
            "set_right(30)",
            "set_left(13)",
            "set_right(32)",
            "kContentInsetLeft",
            "kSeparatorHeight = 14",
            "return 42 +",
            "return 44 +",
            "bottom_left_corner_radius = 0;",
        ):
            self.assertNotIn(gone, text, gone)

    def test_keeps_content_centring_and_separator_bottom_inset(self):
        text = PATCH.read_text(encoding="utf-8")
        self.assertIn(
            "base_style_insets.set_bottom(\n+      GetLayoutConstant(LayoutConstant::kTabVerticalPadding));",
            text,
        )
        self.assertIn("kSeparatorHorizontalMargin, 0,", text)

    def test_touches_only_the_three_tab_files_and_not_layout_constants(self):
        text = PATCH.read_text(encoding="utf-8")
        files = re.findall(r"^\+\+\+ b/\S*/(\S+)", text, re.M)
        self.assertEqual(
            sorted(files),
            [
                "horizontal_tab_style_views.cc",
                "tab.cc",
                "tab_style.cc",
            ],
        )
        self.assertNotIn("layout_constants.cc", text)

    @unittest.skipUnless(
        (TREE / "chrome" / "browser" / "ui" / "tabs" / "tab_style.cc").is_file(),
        "no source tree (BORING_SRC)",
    )
    def test_chromium_tree_keeps_stock_sizes(self):
        tab_style = (
            TREE / "chrome" / "browser" / "ui" / "tabs" / "tab_style.cc"
        ).read_text(encoding="utf-8")
        for want in STOCK_TAB_STYLE:
            self.assertIn(want, tab_style, want)
        layout = (TREE / "chrome" / "browser" / "ui" / "layout_constants.cc").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "return 34 + GetLayoutConstant(LayoutConstant::kTabstripToolbarOverlap);",
            layout,
        )


if __name__ == "__main__":
    unittest.main()
