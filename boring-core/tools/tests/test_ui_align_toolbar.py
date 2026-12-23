"""The toolbar row's sums (cui-toolbar.patch, including folded ui-align-toolbar,
and the files round it).

The smokes measure the row in a window. These read the numbers where they are
written and do the sums the comments there give, so a change to one of them
fails here before a build does.
"""

import re
import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
VIEWS = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views"


def text(*parts):
    return CORE.joinpath(*parts).read_text(encoding="utf-8")


def added(patch):
    """The lines a patch adds, without their mark."""
    lines = patch_file(patch).read_text(encoding="utf-8").splitlines()
    return "\n".join(
        ln[1:] for ln in lines if ln.startswith("+") and not ln.startswith("+++")
    )


def number(source, name):
    """A constexpr int of ours by its name."""
    m = re.search(rf"constexpr int {name} = (\d+);", source)
    assert m, name
    return int(m.group(1))


ALIGN = added("cui-toolbar.patch")
BAR = added("bar.patch")
CHIP = (VIEWS / "boring" / "boring_passport_chip.cc").read_text(encoding="utf-8")
SHIELD = (VIEWS / "toolbar" / "boring_protection_button.cc").read_text(encoding="utf-8")
ACCOUNTS = (VIEWS / "toolbar" / "boring_accounts_button.cc").read_text(encoding="utf-8")

# Chromium's own, round the field's parts: LocationBarView::Layout().
EDGE, INNER, TRAILING_INNER, TRAILING_EDGE = 5, 8, 8, 12
ICON_BOX = 24


class PatchTests(unittest.TestCase):
    def test_in_the_series_after_the_patches_it_builds_on(self):
        names = text("patches", "series").split()
        self.assertNotIn("ui-align-toolbar.patch", names)
        at = names.index("cui-toolbar.patch")
        self.assertLess(at, names.index("sidetabs.patch"))

    def test_every_changed_file_is_marked(self):
        patch = patch_file("cui-toolbar.patch").read_text(encoding="utf-8")
        aligned_files = {
            "chrome/browser/ui/layout_constants.cc",
            "chrome/browser/ui/views/bookmarks/bookmark_bar_view.cc",
            "chrome/browser/ui/views/location_bar/location_bar_view.cc",
            "chrome/browser/ui/views/toolbar/pinned_action_toolbar_button.cc",
            "chrome/browser/ui/views/toolbar/toolbar_view.cc",
        }
        seen = set()
        for chunk in patch.split("diff --git ")[1:]:
            path = chunk.split(" ", 1)[0].removeprefix("a/")
            if path in aligned_files:
                seen.add(path)
                lines = [ln for ln in chunk.splitlines() if ln.startswith("+")]
                self.assertIn("boring:", "\n".join(lines[1:]), path)
        self.assertEqual(seen, aligned_files)


class RowTests(unittest.TestCase):
    """One icon size, one button height, even sides."""

    def test_the_shield_and_the_account_take_the_rows_icon_size(self):
        self.assertNotIn("kShieldSize", SHIELD)
        self.assertIn("GetIconSize()", SHIELD)
        self.assertNotIn("kGlyphSize", ACCOUNTS)
        self.assertIn("accounts.empty() ? GetIconSize() : kButtonCircle", ACCOUNTS)

    def test_the_accounts_button_keeps_one_size(self):
        self.assertRegex(
            ACCOUNTS,
            r"GetLayoutConstant\(LayoutConstant::kToolbarButtonHeight\) - image_size\) /\s+2\)",
        )

    def test_forget_and_protected_have_the_same_sides(self):
        forget = added("cui-toolbar.patch")
        forget = forget[forget.index('SetText(u"Forget")') :]
        forget = forget[: forget.index("SetName(")]
        self.assertIn("::GetLayoutInsets(TOOLBAR_BUTTON).top()", forget)
        self.assertIn("TLBR(above, 10, above, 2)", forget)
        self.assertIn("SetImageLabelSpacing(7)", forget)
        # The side the spacing after the word is on follows this in right to
        # left windows.
        self.assertIn("SetHorizontalAlignment(gfx::ALIGN_LEFT)", forget)
        self.assertEqual(number(SHIELD, "kSidePadding"), 10)
        self.assertEqual(number(SHIELD, "kShieldWordGap"), 7)
        self.assertIn("TLBR(above, kSidePadding, above, 2)", SHIELD)
        for source in (forget, SHIELD):
            # It sets what ToolbarButton overwrites, the space after the word.
            self.assertNotIn("SetLabelSideSpacing", source)
        # 2, and half the 16 corner of a 32 high button.
        self.assertEqual(2 + (32 // 2) // 2, 10)

    def test_the_word_keeps_the_rows_ink(self):
        self.assertIn("color_id = kColorToolbarText;", SHIELD)
        self.assertNotIn("kColorToolbarButtonText", SHIELD)
        # A private window has Chromium's colours: there the toolbar's text is
        # (199, 199, 199) and the words on the buttons beside it (227, 227, 227).
        self.assertRegex(
            SHIELD,
            r"if \(browser_->GetProfile\(\)->IsOffTheRecord\(\)\) \{[^}]*"
            r"color_id = ui::kColorLabelForeground;\s*\}",
        )
        again = SHIELD[SHIELD.index("::UpdateColorsAndInsets() {") :]
        again = again[: again.index("\n}\n")]
        self.assertIn("SetEnabledTextColors(*word_color_)", again)

    def test_the_incognito_pill_is_one_of_the_row(self):
        self.assertIn("gfx::Insets::TLBR(6, 10, 6, 4)", ALIGN)
        self.assertIn("DeriveWithSizeDelta(13 - font.GetFontSize())", ALIGN)
        self.assertIn("DeriveWithWeight(gfx::Font::Weight::MEDIUM)", ALIGN)

    def test_downloads_has_one_line_under_its_arrow(self):
        self.assertIn("action_id_ != kActionShowDownloads", ALIGN)


class FieldTests(unittest.TestCase):
    """What is in the address field, and what goes first when it is narrow."""

    def test_the_fields_parts_are_as_high_as_they_are_wide(self):
        look = added("cui-look-3.patch")
        self.assertRegex(look, r"the row 50\. Touch was 36 already\.\s+return 36;")
        self.assertIn("return touch_ui ? 3 : 6;", ALIGN)
        self.assertEqual(36 - 2 * 6, ICON_BOX)

    def test_the_hint_keeps_clear_of_the_star_and_gives_way_whole(self):
        hint = BAR[BAR.index("if (width() >= 320) {") :]
        hint = hint[: hint.index("}")]
        self.assertIn("/*auto_collapse=*/true", hint)
        self.assertIn("constexpr int kAtTheEnd = 10;", hint)
        self.assertIn("/*edge_padding=*/kAtTheEnd", hint)
        # While something is typed the star is gone but its container is not:
        # 0 wide, with the field's own padding taken. The hint is 10 in then too.
        self.assertIn("page_action_container_->GetPreferredSize().width() > 0;", hint)
        self.assertIn(
            "page_icons ? 8 : kAtTheEnd - trailing_decorations_edge_padding", hint
        )
        self.assertIn("SetElideBehavior(gfx::NO_ELIDE)", BAR)

    def test_the_bars_columns_meet(self):
        # The results' row: 6 in the card and 10 in the row, the card 6 wider
        # than the field; then a 16 glyph and 12 to the words.
        self.assertIn("gap: 12px;", BAR)
        self.assertIn("padding: 0 10px;", BAR)
        glyph = 10
        words = glyph + 16 + 12
        icon_indent, text_indent = (
            int(n)
            for n in re.search(
                r"over the Bar's open results.*?return (\d+);.*?return (\d+);",
                patch_file("cui-toolbar.patch")
                .read_text(encoding="utf-8")
                .replace("-      return 7;\n", "")
                .replace("-      return 6;\n", ""),
                re.S,
            ).groups()
        )
        # The icon's button starts after the edge and the indent, and has 4
        # round its 16 glyph.
        self.assertEqual(EDGE + icon_indent + 4, glyph)
        self.assertEqual(EDGE + icon_indent + ICON_BOX + INNER + text_indent, words)
        # Search mode: its chip has 2 ahead of the icon and 4 of its own gap.
        keyword = int(
            re.search(r"icon_left \+= (\d+); /\*icon_indent_keyword", ALIGN).group(1)
        )
        self.assertEqual(EDGE + keyword + 2, glyph)
        self.assertIn("return 8;", ALIGN)
        self.assertEqual(glyph + 16 + 4 + 8, words)

    def test_protected_gives_way_before_the_hint(self):
        self.assertEqual(number(SHIELD, "kFieldBesideWord"), 320)
        self.assertIn("if (width() >= 320) {", BAR)
        self.assertGreater(number(SHIELD, "kFieldSlack"), 0)
        self.assertIn("FitBesideField(location_bar_view_->width())", ALIGN)

    def test_only_known_and_new_drop_their_word(self):
        rule = CHIP[CHIP.index("bool MayDropWord(") :]
        rule = rule[: rule.index("\n}\n")]
        self.assertEqual(re.findall(r"Chip::(\w+)", rule), ["kKnown", "kNewToYou"])
        self.assertIn("PassportChip::ShowsWord(this)", added("passport.patch"))
        # The dot still says the word: name and tooltip.
        self.assertIn("a11y.SetName(boring::passport::ChipText(chip));", CHIP)
        self.assertIn("icon->SetTooltipText(Text(icon));", CHIP)

    def test_what_the_field_asks_for_does_not_depend_on_what_it_got(self):
        # Else the row would have two layouts at one width.
        body = CHIP[CHIP.index("int PassportChip::FieldWidth(") :]
        body = body[: body.index("\n}\n")]
        self.assertNotIn("ShowsWord", body)
        self.assertNotIn("->width()", body)
        self.assertIn("/*least=*/true", ALIGN)
        self.assertIn("if (!is_popup_mode_) {", ALIGN)

    def test_the_narrow_window_adds_up(self):
        """900 wide with side tabs open, as the audit photographed it."""
        dot = 2 * number(CHIP, "kChipPadding") + number(CHIP, "kDotSize")
        self.assertEqual(dot, 27)
        paddings = EDGE + INNER + TRAILING_INNER + TRAILING_EDGE
        self.assertEqual(paddings, 33)
        # The list takes 248 and the window's buttons 171; then the margins,
        # back, reload, Extensions, the shield, the account, the overflow
        # button, the hairline and the menu.
        toolbar = 900 - 248 - 171
        fixed = 6 + 32 + 2 + 32 + 10 + 10 + 4 * (32 + 2) - 2 + 4 + 1 + 4 + 32 + 6
        field = toolbar - fixed
        self.assertEqual((toolbar, fixed, field), (481, 273, 208))
        # With the chip's 99 the address would have 52: the word goes.
        beside_word = number(CHIP, "kAddressBesideWord")
        self.assertLess(field - paddings - 99 - ICON_BOX, beside_word)
        self.assertGreaterEqual(field - paddings - dot - ICON_BOX, beside_word)
        # And the field never asks for more than it can have there, with the
        # word of a warning (Blocked, about 86) as with a dot.
        least = number(CHIP, "kLeastAddress")
        self.assertLessEqual(2 + paddings + 86 + ICON_BOX + least, field)
        # What it asks for keeps the word.
        self.assertGreaterEqual(number(CHIP, "kWantedAddress"), beside_word)

    def test_the_dot_is_on_its_words_line_or_its_chips_middle(self):
        # An 8 high image in the 28 high chip starts at 10.
        self.assertIn("gfx::Size(kDotSize + kDotGapShare, kDotSize + 1)", CHIP)
        self.assertIn("beside_word_ ? 4.5f : 4.f", CHIP)
        chip = number(CHIP, "kChipHeight")
        self.assertEqual((chip - (number(CHIP, "kDotSize") + 1)) // 2 + 4, chip // 2)


if __name__ == "__main__":
    unittest.main()
