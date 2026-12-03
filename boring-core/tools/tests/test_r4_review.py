#!/usr/bin/env python3
"""Faults found by looking at Release 4's windows and code before it went out.

Each test reads the source of one fix. What a person sees is measured in the
built browser by the smoke tests and looked at in pictures.

Usage: python -m unittest tools.tests.test_r4_review (from boring-core)
"""

import re
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
for path in (str(TESTS.parent), str(TESTS)):
    if path not in sys.path:
        sys.path.insert(0, path)

import icon_map  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

OVERLAY = CORE / "chromium_src"
ACCOUNTS = OVERLAY / "chrome/browser/ui/views/toolbar/boring_accounts_button.cc"
READER = OVERLAY / "components/dom_distiller/core/css/distilledpage_desktop.css"


def added(name, path):
    """What a patch of the newest set adds to one file."""
    text = patch_file(name).read_text(encoding="utf-8")
    part = text.split(f"+++ b/{path}\n", 1)[1]
    part = re.split(r"^(?:diff --git |--- a/)", part, maxsplit=1, flags=re.M)[0]
    return "\n".join(ln[1:] for ln in part.splitlines() if ln.startswith("+"))


class PrivacyTest(unittest.TestCase):
    def test_the_performance_tier_is_the_one_of_the_core_count_we_give(self):
        folder = "third_party/blink/renderer/core/frame/"
        name = "fingerprint-uniform.patch"
        switch = "RuntimeEnabledFeatures::FingerprintingClientRectsNoiseEnabled()"
        for file, value in (
            ("navigator_concurrent_hardware.cc", 8),
            ("navigator_cpu_performance.cc", 3),
        ):
            with self.subTest(file):
                text = added(name, folder + file)
                self.assertIn(f"if ({switch}) {{\n    return {value};\n  }}", text)


class ForgetTest(unittest.TestCase):
    def test_the_gap_before_the_saved_tabs_go_is_short(self):
        text = (OVERLAY / "chrome/browser/ui/views/boring/boring_forget.cc").read_text(
            encoding="utf-8"
        )
        every = int(re.search(r"kWindowCheckEvery = base::Millis\w+\((\d+)\)", text)[1])
        checks = int(re.search(r"kWindowChecks = (\d+);", text)[1])
        self.assertLessEqual(every, 10)
        self.assertEqual(every * checks, 10_000)


class PopupsTest(unittest.TestCase):
    def test_the_extensions_menu_grows_with_its_rows(self):
        text = added(
            "ui-polish.patch",
            "chrome/browser/ui/views/extensions/extensions_menu_view.cc",
        )
        self.assertIn("/*autosize=*/true),", text)

    def test_the_cross_is_in_the_middle_of_the_title(self):
        text = added("ui-polish.patch", "ui/views/bubble/bubble_frame_view.cc")
        self.assertIn("gfx::Vector2d(close_->GetInsets().right(), 1);", text)

    def test_the_accounts_lines_are_all_one_thickness(self):
        text = ACCOUNTS.read_text(encoding="utf-8")
        self.assertNotIn("views::Separator", text)
        self.assertEqual(text.count("SetBorder(std::make_unique<RuleAbove>());"), 3)
        self.assertIn("std::max(1, static_cast<int>(std::lround(scale)))", text)

    def test_an_accounts_circle_is_drawn_on_whole_pixels(self):
        text = ACCOUNTS.read_text(encoding="utf-8")
        self.assertNotIn("views::ImageView", text)
        circle = text.split("class RowCircle", 1)[1].split("\n};", 1)[0]
        self.assertIn("canvas->UndoDeviceScaleFactor()", circle)
        self.assertIn("std::floor(kRowCircle * scale) - (whole ? 0 : 1)", circle)
        self.assertIn("std::make_unique<RowCircle>(", text)


class AddressFieldTest(unittest.TestCase):
    def test_a_zoomed_page_is_marked_with_a_magnifier(self):
        plus, minus = "zoom_plus_chrome_refresh_old", "zoom_minus_chrome_refresh_old"
        self.assertIn(plus, icon_map.ICON_MAP["c-zoom"])
        self.assertIn(minus, icon_map.ICON_MAP["b-zoom-out"])
        # The same glass, and only the upright missing from the second.
        symbols = icon_map._symbols()
        glass = symbols["b-zoom-out"].split(' d="', 1)[1].split("M8 11h6", 1)[0]
        self.assertIn(f' d="{glass}M11 8v6M8 11h6"', symbols["c-zoom"])
        for name in (plus, minus):
            icon = OVERLAY / f"chrome/app/vector_icons/{name}.icon"
            self.assertIn("ARC_TO", icon.read_text(encoding="utf-8"), name)


class PagesTest(unittest.TestCase):
    SETTINGS = "chrome/browser/resources/settings/"

    def test_a_customize_rows_words_are_level_with_its_icon(self):
        text = added(
            "ui-polish.patch",
            "chrome/browser/resources/side_panel/customize_chrome/"
            "customize_toolbar/toolbar.css",
        )
        self.assertIn(".toggle-title {\n  line-height: 18px;", text)

    def test_the_line_in_the_email_row_has_room_on_both_sides(self):
        text = added(
            "ui-polish.patch",
            self.SETTINGS + "autofill_page/contact_info/contact_info_page.css",
        )
        self.assertIn("margin-inline-start: 20px;", text)

    def test_a_switch_rows_words_start_where_a_radio_buttons_do(self):
        text = added(
            "ui-polish.patch", self.SETTINGS + "controls/settings_toggle_button.css"
        )
        icon = int(re.search(r"margin-inline-end: (\d+)px;", text)[1])
        # A 20px icon here, a 16px button and 20px there.
        self.assertEqual(20 + icon, 16 + 20)

    def test_a_drop_downs_arrow_keeps_clear_of_its_text(self):
        text = added(
            "settings-restyle.patch", "ui/webui/resources/cr_elements/md_select_lit.css"
        )
        self.assertIn("var(--md-arrow-width) + 8px);", text)

    def test_the_readers_slider_is_filled_without_a_gap(self):
        rules = re.findall(
            r"\.tickmarks option\.before-thumb \{\s*background: ([^;]+);",
            READER.read_text(encoding="utf-8"),
        )
        # Ours comes after Chromium's own and wins.
        self.assertEqual(rules[-1], "var(--boring-accent)")


class SideTabsTest(unittest.TestCase):
    def test_the_narrow_lists_line_is_in_the_middle_before_a_group(self):
        text = added(
            "sidetabs.patch",
            "chrome/browser/ui/views/tabs/common/tab_strip_view_layout.cc",
        )
        self.assertIn(
            "} else if (should_show_separator && group_first) {\n    section_gap = -4;",
            text,
        )


if __name__ == "__main__":
    unittest.main()
