#!/usr/bin/env python3
"""The menu styling matches the approved mock.

The mock is the "In context" menu in design/v7/icons-dotted. Its numbers are
read from the page's own CSS, and the patch and colour mixer are checked
against them, so the real menu cannot drift from what was approved. The corners
are the compiled design's (design/v12-compiled, Window.dc.html), which came later
and draws the menu and every pop-up with the same ones.

Usage:
  python -m unittest boring-core/tools/tests/test_menu_style.py -v
"""

import re
import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
REPO = CORE.parent
PATCH = patch_file("app-menu-refresh.patch")
WIDTH_PATCH = PATCH
MENU_VIEWS = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_app_menu.cc"
)
BUTTON = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "toolbar"
    / "boring_protection_button.cc"
)
SERIES = CORE / "patches" / "series"
MIXER = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "color"
    / "boring_color_mixer.cc"
)
MOCK = REPO / "design" / "v7" / "icons-dotted" / "src" / "template.html"
COMPILED = REPO / "design" / "v12-compiled" / "canvas-source" / "Window.dc.html"
POPUP_CORNER = 12


def mock_css():
    text = MOCK.read_text(encoding="utf-8")
    menu = re.search(r"\.menu\{(.*?)\}", text, re.S).group(1)
    button = re.search(r"\.menu button\{(.*?)\}", text, re.S).group(1)
    hr = re.search(r"\.menu hr\{(.*?)\}", text, re.S).group(1)
    return menu, button, hr


def patch_value(name):
    text = PATCH.read_text(encoding="utf-8")
    # The value after the patch: an added line, or one the patch leaves as is.
    m = re.search(rf"^[+ ]\s*{re.escape(name)}\s*=\s*(\d+);", text, re.M)
    assert m, f"{name} not set in {PATCH.name}"
    return int(m.group(1))


class MenuStyleTest(unittest.TestCase):
    def test_patch_targets_the_windows_menu_config_and_is_in_the_series(self):
        text = PATCH.read_text(encoding="utf-8")
        self.assertIn("ui/views/controls/menu/menu_config_win.cc", text)
        names = [ln.strip() for ln in SERIES.read_text().splitlines()]
        self.assertNotIn("menu-style.patch", names)
        self.assertIn("app-menu-refresh.patch", names)

    def test_corner_radius_is_the_other_popups(self):
        self.assertEqual(patch_value("corner_radius"), POPUP_CORNER)
        if COMPILED.exists():  # design/ is kept out of the repository
            page = COMPILED.read_text(encoding="utf-8")
            drawn = re.findall(
                r'role="(?:menu|dialog)"[^>]*?border-radius: (\d+)px', page
            )
            self.assertEqual(set(drawn), {str(POPUP_CORNER)})

    def test_outer_padding_is_the_mocks(self):
        menu, _, _ = mock_css()
        pad = int(re.search(r"padding:(\d+)px", menu).group(1))
        self.assertEqual(patch_value("rounded_menu_vertical_border_size"), pad)

    def test_row_hover_radius_and_vertical_padding_are_the_mocks(self):
        _, button, _ = mock_css()
        item_radius = int(re.search(r"border-radius:(\d+)px", button).group(1))
        vertical = int(re.search(r"padding:(\d+)px \d+px", button).group(1))
        self.assertEqual(patch_value("item_corner_radius"), item_radius)
        self.assertEqual(patch_value("item_vertical_margin"), vertical)

    def test_icon_to_text_gap_is_the_mocks(self):
        _, button, _ = mock_css()
        gap = int(re.search(r"gap:(\d+)px", button).group(1))
        self.assertEqual(patch_value("item_horizontal_padding"), gap)

    def test_separator_spacing_is_the_mocks(self):
        _, _, hr = mock_css()
        margin = int(re.search(r"margin:(\d+)px", hr).group(1))
        self.assertEqual(patch_value("separator_upper_height"), margin)
        self.assertEqual(patch_value("separator_lower_height"), margin)

    def test_menu_text_is_one_pixel_bigger_than_the_system_menu_font(self):
        # The mock's rows are 13.5 px; the Windows menu font is 12 px, and
        # Chromium sizes fonts in whole pixels, so 13 is the nearest.
        text = PATCH.read_text(encoding="utf-8")
        self.assertIn("DeriveWithSizeDelta(1)", text)

    def test_app_menu_has_a_minimum_width_and_a_wide_shortcut_gap(self):
        # The dark menu came out 22 px narrower than the light one, and
        # "Delete browsing data..." sat 12 px from its shortcut.
        text = WIDTH_PATCH.read_text(encoding="utf-8")
        names = SERIES.read_text().split()
        self.assertNotIn("menu-width.patch", names)
        self.assertIn("app-menu-refresh.patch", names)
        self.assertIn("set_minimum_preferred_width(360)", text)
        # The main menu then narrows it to the compiled design's 320 and 1
        # more, so that its three top buttons divide it evenly
        # (boring::StyleAppMenu runs right after).
        views = MENU_VIEWS.read_text(encoding="utf-8")
        self.assertIn("constexpr int kMenuWidth = 321;", views)
        self.assertEqual((321 - 2 * 6 - 2 * 6) % 3, 0)  # padding, gaps
        self.assertIn("submenu->set_minimum_preferred_width(kMenuWidth);", views)
        self.assertIn(
            "max_minor_text_width_ += 2 * config.item_horizontal_padding;", text
        )

    def test_protection_chip_text_is_13px_medium(self):
        # The master window (design/v12-compiled Window.dc.html) draws the
        # toolbar's labelled buttons at font-weight 500.
        src = BUTTON.read_text(encoding="utf-8")
        self.assertIn("DeriveWithSizeDelta(13 - current_font.GetFontSize())", src)
        self.assertIn("DeriveWithWeight(gfx::Font::Weight::MEDIUM)", src)
        self.assertNotIn("Weight::NORMAL", src)

    def test_forget_label_is_the_protection_chips_weight(self):
        # Ledger item 35: Forget and Protected side by side in one weight,
        # the drawn 500.
        patch = patch_file("cui-toolbar.patch").read_text(encoding="utf-8")
        forget = patch[patch.index('+    SetText(u"Forget");') :]
        forget = forget[: forget.index("+  }")]
        self.assertIn("DeriveWithWeight(gfx::Font::Weight::MEDIUM)", forget)
        self.assertNotIn("NORMAL", forget)

    def test_menu_colours_come_from_the_palette(self):
        src = MIXER.read_text(encoding="utf-8")
        for name, field in (
            ("kColorMenuBackground", "paper"),
            ("kColorMenuBorder", "line"),
            ("kColorMenuItemForeground", "ink"),
            ("kColorMenuItemForegroundSecondary", "muted"),
            ("kColorMenuSeparator", "line"),
            ("kColorMenuIcon", "ink"),
        ):
            self.assertRegex(src, rf"mixer\[ui::{name}\]\s*=\s*\{{p\.{field}\}}")

    def test_main_menu_cards_and_zoom_buttons_have_their_own_colours(self):
        # The refreshed main menu (design/v9-menu, mockup A; numbers in
        # test_app_menu_refresh.py): rows on a filled card hover with an
        # accent wash, as the tint hardly shows there, and the zoom row's
        # round buttons stand off the card.
        src = MIXER.read_text(encoding="utf-8")
        for name in (
            "kColorAppMenuToolsAndActionsBackground",
            "ui::kColorAppMenuRowBackgroundHovered",
            "ui::kColorMenuButtonBackground",
            "ui::kColorMenuButtonBackgroundSelected",
        ):
            self.assertIn(f"mixer[{name}]", src)

    def test_row_hover_uses_the_accent_tint(self):
        src = MIXER.read_text(encoding="utf-8")
        self.assertRegex(
            src, r"mixer\[ui::kColorMenuItemBackgroundHighlighted\]\s*=\s*\{p\.tint\}"
        )
        self.assertRegex(
            src, r"mixer\[ui::kColorMenuItemBackgroundSelected\]\s*=\s*\{p\.tint\}"
        )

    def test_rounded_menu_and_bubble_shells_are_16_dip(self):
        polish = patch_file("ui-polish.patch").read_text(encoding="utf-8")
        self.assertIn("+  corner_radius = 16;", polish)
        self.assertIn("+  auxiliary_corner_radius = 16;", polish)
        self.assertIn("+  touchable_corner_radius = 16;", polish)
        self.assertIn("views::ShapeContextTokens::kDialogRadius", polish)
        self.assertIn("+    return 16;", polish)
        self.assertIn(
            "+    return size.IsEmpty() ? 16 : LayoutProvider::GetCornerRadiusMetric(token, size);",
            polish,
        )


if __name__ == "__main__":
    unittest.main()
