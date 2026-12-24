#!/usr/bin/env python3
"""Where things sit in the menus, pop-ups and dialogs, read from the sources.

The measured audit of Release 3 found text under the middle of its icon, columns
that did not line up, buttons of two shapes and lines that show only at 125 and
150%. The smokes measure the built browser (smoke_app_menu, smoke_site_panel,
smoke_search_menu, smoke_passport, smoke_customize_toolbar); these pin the
numbers and the patches without one.

Usage:
  python -m unittest boring-core/tools/tests/test_popup_places.py -v
"""

import re
import sys
import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
TOOLS = CORE / "tools"
PATCHES = CORE / "patches"
VIEWS = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views"
MENU = VIEWS / "boring" / "boring_app_menu.cc"
PASSPORT = VIEWS / "boring" / "boring_passport_bubble.cc"
SHIELD = VIEWS / "toolbar" / "boring_protection_button.cc"
MIXER = CORE / "chromium_src/chrome/browser/ui/color/boring_color_mixer.cc"


def read(path):
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def patch(name):
    return read(patch_file(name))


def added(text):
    return "\n".join(ln[1:] for ln in text.splitlines() if re.match(r"\+(?!\+\+)", ln))


def constant(path, name):
    return int(re.search(rf"constexpr int {name} = (\d+);", read(path)).group(1))


class AppMenuTest(unittest.TestCase):
    def test_rows_start_where_they_are_drawn(self):
        # 6 of menu, 3 of card, 10 of row.
        inset = constant(MENU, "kMenuPadding") + constant(MENU, "kCardPadding") + 10
        self.assertEqual(constant(MENU, "kRowInset"), inset)
        self.assertIn(
            "root->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(0, kRowInset)));",
            read(MENU),
        )

    def test_the_page_rows_are_one_card(self):
        # StyleAppMenu ends a card at any separator.
        text = patch("app-menu-refresh.patch")
        page = text[text.index('+  AddTitle(u"Page");') :]
        page = page[: page.index("@@")]
        self.assertIn("   CreateZoomMenu();\n-  AddSeparator", page)
        self.assertNotIn("+  AddSeparator", page)

    def test_the_bar_is_34_high_and_the_tiles_54(self):
        line = 20  # of the labels
        bar = line + 2 * constant(MENU, "kBarVerticalPadding")
        self.assertEqual(bar, constant(MENU, "kBarButtonHeight"))
        icon, gap = constant(MENU, "kTileIconSize"), constant(MENU, "kTileIconGap")
        self.assertEqual(icon + gap + line + 2 * gap, constant(MENU, "kTileHeight"))
        # The drop moves what is in a tile and adds nothing to its height.
        self.assertIn("content.height() - kTileDrop +", read(MENU))

    def test_a_tile_centres_its_icon_in_itself_not_in_its_label(self):
        self.assertIn(
            "bar ? views::BoxLayout::CrossAxisAlignment::kCenter\n"
            "            : views::BoxLayout::CrossAxisAlignment::kStretch",
            read(MENU),
        )


class MenuRowsTest(unittest.TestCase):
    PATCH = "menu-icon-hover.patch"

    def test_title_and_shortcut_are_lifted_together(self):
        text = added(patch(self.PATCH))
        self.assertIn("GetCapitalsLift(font_list)", text)
        self.assertIn("GetCapitalsLift(render_text->font_list())", text)
        # The minor icon is centred in the same box, so the box itself stays.
        self.assertNotIn("minor_text_bounds.Offset", text)
        self.assertNotIn("minor_text_bounds =", text)

    def test_the_lift_is_one_at_the_menus_size(self):
        # Segoe UI at 13px: baseline 15, height 18, capitals 9 or 10.
        self.assertIn(
            "(2 * font.GetBaseline() - font.GetCapHeight() - font.GetHeight()) / 2",
            patch(self.PATCH),
        )
        for capitals in (9, 10):
            self.assertEqual((2 * 15 - capitals - 18) // 2, 1)

    def test_it_comes_before_the_menu_refresh(self):
        # Which is made against menu_item_view.cc as this leaves it.
        names = read(PATCHES / "series").split()
        self.assertLess(names.index(self.PATCH), names.index("app-menu-refresh.patch"))

    def test_a_row_of_the_page_menu_has_no_icon_of_its_own(self):
        text = patch("protection-menu.patch")
        hunk = text[text.index("AppendQRCodeGeneratorItem") :]
        self.assertIn("+  draw_icon = false;\n   if (draw_icon) {", hunk)


class AlignPatchTest(unittest.TestCase):
    NAME = "ui-polish.patch"
    POPUP_FILES = (
        "chrome/browser/ui/views/download/bubble/download_bubble_row_view.cc",
        "ui/views/controls/menu/menu_scroll_view_container.cc",
    )

    def _popup_chunks(self):
        chunks = {}
        for chunk in patch(self.NAME).split("diff --git ")[1:]:
            rel = chunk.split(" b/", 1)[1].splitlines()[0]
            if rel in self.POPUP_FILES:
                chunks[rel] = chunk
        return chunks

    def test_it_is_small_marked_and_before_the_tail_other_tests_pin(self):
        names = read(PATCHES / "series").split()
        self.assertNotIn("ui-align-popups.patch", names)
        self.assertEqual(names.count(self.NAME), 1)
        self.assertGreater(names.index(self.NAME), names.index("sidetabs.patch"))
        chunks = self._popup_chunks()
        self.assertEqual(sorted(chunks), sorted(self.POPUP_FILES))
        for rel, chunk in chunks.items():
            self.assertIn("// boring: ", added(chunk), rel)
            self.assertLessEqual(len(added(chunk).splitlines()), 4)

    def test_a_scrolling_menus_button_paints_no_rectangle(self):
        text = self._popup_chunks()[
            "ui/views/controls/menu/menu_scroll_view_container.cc"
        ]
        self.assertIn("-        ui::NativeTheme::kMenuItemBackground", text)
        self.assertNotIn("kMenuItemBackground", added(text))

    def test_the_download_icon_is_in_the_middle_of_its_two_lines(self):
        text = self._popup_chunks()[
            "chrome/browser/ui/views/download/bubble/download_bubble_row_view.cc"
        ]
        self.assertIn(
            "       ->AddColumn(views::LayoutAlignment::kCenter,\n"
            "-                  views::LayoutAlignment::kStart,\n"
            "+                  views::LayoutAlignment::kCenter,\n",
            text,
        )


class DialogTest(unittest.TestCase):
    def test_only_the_space_under_the_text_is_24(self):
        text = added(patch("ui-polish.patch"))
        self.assertIn("DISTANCE_DIALOG_CONTENT_MARGIN_BOTTOM_TEXT", text)
        self.assertNotIn("CONTENT_MARGIN_TOP_TEXT", text)

    def test_buttons_have_one_shape(self):
        text = added(patch("ui-polish.patch"))
        self.assertRegex(
            text,
            r"token == views::ShapeContextTokens::kButtonRadius\) \{\n"
            r"    return size\.IsEmpty\(\) \? 16 : "
            r"LayoutProvider::GetCornerRadiusMetric\(token, size\);",
        )


class PassportTest(unittest.TestCase):
    def test_lines_are_separators(self):
        # A border with only a top side also colours a strip at the bottom at
        # 125 and 150%.
        text = read(PASSPORT)
        self.assertNotIn("CreateSolidSidedBorder", text)
        self.assertEqual(text.count("AddRule("), 3)  # itself, the rows, the footer

    def test_facts_are_the_size_of_other_popups_and_level_with_their_icon(self):
        self.assertEqual(constant(PASSPORT, "kFactFontSize"), 13)
        icon = constant(PASSPORT, "kIconSize")
        above = (20 - icon) // 2  # in the label's 20 line
        self.assertIn(
            f"image->SetBorder(views::CreateEmptyBorder(gfx::Insets::TLBR({above}, 0, 0, 0)));",
            read(PASSPORT),
        )

    def test_the_buttons_that_share_the_row_ask_for_no_width(self):
        text = read(PASSPORT)
        self.assertIn("shares_row ? 1 : button->GetPreferredSize().width()", text)
        self.assertIn("if (shares_row) {", text)


class ShieldPanelTest(unittest.TestCase):
    def test_lines_start_where_the_title_does(self):
        # 18 from the edge, as in the other pop-ups. The title too: it is a line
        # of the panel's own, not the dialog's.
        text = read(SHIELD)
        self.assertEqual(constant(SHIELD, "kRowInset"), 12)
        self.assertIn("constexpr int kContentsInset = 18 - kRowInset;", text)
        self.assertIn("panel_delegate_->SetShowTitle(false);", text)
        self.assertIn("gfx::Insets::TLBR(16, kRowInset, 2, kRowInset)", text)
        # Nothing in the panel has an inset of its own.
        self.assertEqual(
            re.findall(r"Insets::VH\(\d+, (?!0\)|kRowInset|kContentsInset|10\))", text),
            [],
        )

    def test_the_switch_is_the_customize_panels(self):
        text = read(SHIELD)
        self.assertIn("constexpr gfx::Size kSwitchSize(34, 20);", text)
        self.assertEqual(20 - 2 * constant(SHIELD, "kSwitchKnobInset"), 16)
        css = patch("ui-polish.patch")
        self.assertIn("+  --cr-toggle-track-width: 34px;", css)
        self.assertIn("+  --cr-toggle-knob-size: 16px;", css)


class ColourTest(unittest.TestCase):
    def test_lines_are_the_palettes_except_in_high_contrast(self):
        src = read(MIXER)
        stop = src.index("ContrastMode::kHigh")
        for name in ("ui::kColorSeparator", "kColorSidePanelDivider"):
            line = f"mixer[{name}] = {{p.line}};"
            self.assertEqual(src.count(line), 1, name)
            self.assertGreater(src.index(line), stop, name)

    def test_the_knob_shows_on_a_switch_that_is_off(self):
        src = read(MIXER)
        block = src[src.index("if (p.edge != p.line) {") :]
        block = block[: block.index("\n  }\n")]
        self.assertIn("mixer[ui::kColorToggleButtonThumbOff] = {SK_ColorWHITE};", block)

    def test_popups_use_rounded_shells_pill_chips_and_solid_satin_wash(self):
        popup_h = read(VIEWS / "boring" / "boring_popup.h")
        self.assertIn("inline constexpr int kPopupCornerRadius = 16;", popup_h)
        self.assertIn("inline constexpr int kPopupCardRadius = 14;", popup_h)
        self.assertIn("inline constexpr int kPopupRowRadius = 10;", popup_h)
        self.assertIn("SK_AlphaOPAQUE", popup_h)
        self.assertIn("PaintSatinPopupSurface(", popup_h)
        self.assertIn("CreateTonalChipBackground(", popup_h)
        accounts = read(VIEWS / "toolbar" / "boring_accounts_button.cc")
        self.assertIn(
            "constexpr int kPanelCorner = boring_ui::kPopupCornerRadius;", accounts
        )
        self.assertIn(
            "constexpr int kAddButtonCorner = kAddButtonHeight / 2;", accounts
        )
        self.assertIn(
            "boring_ui::CreateTonalChipBackground(owner, -1.0f, 0x18)", accounts
        )
        self.assertIn("boring_ui::CreateSatinPopupBackground(", accounts)
        self.assertNotIn(
            "CreateRoundedRectBorder(1, kSmallCorner, kColorBoringEdge)", accounts
        )


def smoke_module():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    try:
        import smoke_app_menu as smoke
    except (ImportError, OSError, AttributeError) as e:
        raise unittest.SkipTest(f"smoke_app_menu does not import here: {e}") from e
    return smoke


class MenuSmokeTest(unittest.TestCase):
    """The measuring in smoke_app_menu.py, on a drawn row and on Release 3's
    numbers."""

    WIDTH, HEIGHT = 120, 40

    def setUp(self):
        self.smoke = smoke_module()

    def picture(self, icon, letter):
        """A card with an icon and a letter drawn as filled boxes."""
        px = bytearray([250, 250, 250, 255] * (self.WIDTH * self.HEIGHT))
        for left, top, right, bottom in (icon, letter):
            for y in range(top, bottom):
                for x in range(left, right):
                    at = (y * self.WIDTH + x) * 4
                    px[at : at + 3] = bytes([30, 30, 30])
        return px

    def test_the_icon_and_the_letter_are_found(self):
        px = self.picture((25, 13, 35, 23), (52, 14, 60, 23))
        row = self.smoke.row_ink(px, self.WIDTH, (4, 5, 118, 35), 1.0)
        self.assertEqual(
            row,
            {"icon": 21.0, "word": 48.0, "iconMiddle": 13.0, "letterMiddle": 13.5},
        )

    def test_an_empty_row_is_none(self):
        px = bytearray([250, 250, 250, 255] * (self.WIDTH * self.HEIGHT))
        self.assertIsNone(self.smoke.row_ink(px, self.WIDTH, (4, 5, 118, 35), 1.0))

    GOOD = {
        "boxes": {
            "New tab": [30, 18, 129, 72],
            "New window": [135, 18, 234, 72],
            "New Incognito window": [240, 18, 339, 72],
            "Downloads": [24, 163, 345, 193],
            "Zoom": [24, 314, 345, 347],
            "Print": [24, 347, 345, 377],
            "Settings": [30, 639, 124, 673],
        },
        "downloads": {
            "icon": 21.8,
            "word": 48.0,
            "iconMiddle": 15.0,
            "letterMiddle": 15.5,
        },
    }

    def test_the_menu_as_drawn_passes(self):
        self.assertEqual(self.smoke.check_places(self.GOOD), [])

    def test_release_3s_menu_fails(self):
        # Measured from its pictures: raw/menu-1280x800@1 of the audit.
        boxes = {
            **self.GOOD["boxes"],
            "Zoom": [24, 314, 345, 350],
            "Print": [24, 354, 345, 387],
            "Settings": [30, 649, 124, 689],
        }
        ink = {"icon": 27.0, "word": 53.0, "iconMiddle": 15.0, "letterMiddle": 16.5}
        problems = self.smoke.check_places({"boxes": boxes, "downloads": ink})
        self.assertEqual(len(problems), 5, problems)

    def test_nothing_measured_fails(self):
        self.assertTrue(self.smoke.check_places({}))
        self.assertTrue(self.smoke.check_places({**self.GOOD, "downloads": None}))


if __name__ == "__main__":
    unittest.main()
