#!/usr/bin/env python3
"""End-state tab strip style invariants after collapsing the 7-patch tab stack.

Wave 14A collapsed the historical revert chain (tab-shape, tab-underline,
tab-mock-metrics, tab-connected, tab-separator-pinned, tab-chrome-sizes)
into a single 7-hunk tab-center-content.patch. These tests pin the active
end-state invariants: no active-tab accent underline, active-tab semibold
title weight, stock Chromium tab dimensions untouched, and zero edits on
layout_constants.cc.

Usage:
  python -m unittest boring-core/tools/tests/test_tab_style.py -v
"""

import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCHES = CORE / "patches"
PATCH = patch_file("tab-center-content.patch")
SERIES = PATCHES / "series"

RETIRED_TAB_PATCHES = (
    "tab-shape.patch",
    "tab-underline.patch",
    "tab-mock-metrics.patch",
    "tab-connected.patch",
    "tab-separator-pinned.patch",
    "tab-chrome-sizes.patch",
)


def added():
    return [
        ln[1:]
        for ln in PATCH.read_text(encoding="utf-8").splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]


class TabStyleTest(unittest.TestCase):
    def test_collapsed_patch_is_in_series_and_retired_patches_are_gone(self):
        names = [
            ln.strip()
            for ln in SERIES.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        self.assertIn("tab-center-content.patch", names)
        for retired in RETIRED_TAB_PATCHES:
            self.assertNotIn(retired, names)
            self.assertFalse((PATCHES / retired).exists(), retired)
            self.assertFalse((PATCHES / "159" / retired).exists(), retired)

    def test_the_open_tab_has_no_underline(self):
        text = "\n".join(added())
        self.assertNotIn("kUnderlineHeight", text)
        self.assertNotIn("kColorSysPrimary", text)

    def test_active_tab_title_is_semibold(self):
        text = "\n".join(added())
        self.assertIn("gfx::Font::Weight::SEMIBOLD", text)
        self.assertIn("gfx::Font::Weight::NORMAL", text)
        self.assertIn('#include "ui/gfx/font.h"', text)
        self.assertIn('#include "ui/gfx/font_list.h"', text)

    def test_stock_tab_metrics_are_not_overridden(self):
        text = PATCH.read_text(encoding="utf-8")
        self.assertNotIn("layout_constants.cc", text)
        for obsolete in (
            "kTabWidth = 190",
            "kTabWidth = 195",
            "standard_pinned_width = 44",
            "set_left(12)",
            "set_right(30)",
            "set_left(13)",
            "set_right(32)",
            "kContentInsetLeft",
            "return 42 +",
            "return 44 +",
        ):
            self.assertNotIn(obsolete, text)


if __name__ == "__main__":
    unittest.main()
