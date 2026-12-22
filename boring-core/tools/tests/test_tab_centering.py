#!/usr/bin/env python3
"""The favicon, title, close button and separator sit on the centre of the tab body.

Chromium puts the favicon at the top of the tab's content area and centres
the title in the whole view, which only lines up when the tab is exactly as
tall as the icon needs. tab-center-content.patch makes the content area
symmetrical about the visible 34 DIP tab body, centres the icon, title,
highlight shape and tab separator on it, and gives the active tab a semibold
title.

Usage:
  python -m unittest boring-core/tools/tests/test_tab_centering.py -v
"""

import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCH = patch_file("tab-center-content.patch")
SERIES = CORE / "patches" / "series"

# Chromium's own layout constants for the tab strip (layout_constants.cc).
STRIP_PADDING = 6
OVERLAP = 1
VERTICAL_PADDING = 6
TAB_BODY_HEIGHT = 34


def patch_text():
    return PATCH.read_text(encoding="utf-8")


def tab_view_height():
    return TAB_BODY_HEIGHT + STRIP_PADDING + OVERLAP


class TabCenteringTest(unittest.TestCase):
    def test_patch_is_in_the_series_and_retired_metrics_patch_is_gone(self):
        names = [
            ln.strip()
            for ln in SERIES.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
        self.assertIn("tab-center-content.patch", names)
        self.assertNotIn("tab-mock-metrics.patch", names)
        self.assertNotIn("tab-chrome-sizes.patch", names)

    def test_content_area_is_centred_on_the_visible_tab_body(self):
        # The patch sets the bottom inset to the vertical padding; the
        # overlap is added by the caller. The top inset stays Chromium's.
        self.assertRegex(
            patch_text(),
            r"set_bottom\(\s*\+?\s*GetLayoutConstant\(LayoutConstant::kTabVerticalPadding\)\)",
        )
        h = tab_view_height()
        top = VERTICAL_PADDING + STRIP_PADDING
        bottom = OVERLAP + VERTICAL_PADDING
        contents_centre = (top + (h - bottom)) / 2
        body_centre = (STRIP_PADDING + (h - OVERLAP)) / 2
        self.assertEqual(contents_centre, body_centre)

    def test_favicon_is_centred_in_the_content_area(self):
        self.assertIn(
            "Center(contents_rect.height(), favicon_bounds.height())", patch_text()
        )

    def test_title_is_centred_in_the_content_area_not_the_whole_view(self):
        text = patch_text()
        self.assertIn("title_bounds(title_left, contents_rect.y(), title_width,", text)
        self.assertIn("contents_rect.height());", text)
        self.assertNotIn(
            "+    const gfx::Rect title_bounds(title_left, GetLocalBounds().y()", text
        )

    def test_touches_only_the_three_tab_files(self):
        files = sorted(
            ln.rsplit("/", 1)[1]
            for ln in patch_text().splitlines()
            if ln.startswith("+++ ")
        )
        self.assertEqual(
            files,
            ["horizontal_tab_style_views.cc", "tab.cc", "tab_style.cc"],
        )


if __name__ == "__main__":
    unittest.main()
