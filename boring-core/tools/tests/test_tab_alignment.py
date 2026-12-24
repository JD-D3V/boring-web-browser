#!/usr/bin/env python3
"""Everything in the row of top tabs sits on the tabs' own middle line, and
the measuring half of the smokes that check it on our window.

The numbers are worked out from the patches and the overlay: a strip of 41
DIP, 6 above the tabs, 34 of tab body (middle 23) and 1 hidden under the
toolbar.

Usage:
  python -m unittest boring-core/tools/tests/test_tab_alignment.py -v
"""

import re
import sys
import unittest
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CORE / "tools"))

import strip_checks as sc  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

VIEWS = CORE / "chromium_src/chrome/browser/ui/views"
# Chromium's layout constants (layout_constants.cc, tab_style.cc, kept stock
# after collapsing the tab stack into tab-center-content.patch).
STRIP_PADDING = 6
OVERLAP = 1
TAB_HEIGHT = 34 + OVERLAP
STRIP = TAB_HEIGHT + STRIP_PADDING
NEW_TAB_BUTTON = 28
SEPARATOR = 16
FOOT = 12


def patch(name):
    return patch_file(name).read_text(encoding="utf-8")


def added(text):
    """The added lines joined, with runs of spaces as one, so a wrapped line
    reads as one."""
    lines = [
        ln[1:]
        for ln in text.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]
    return re.sub(r"\s+", " ", " ".join(lines))


def constant(text, name):
    return int(re.search(rf"constexpr int {name} = (\d+);", text).group(1))


class RowNumbers(unittest.TestCase):
    TOGGLE = (VIEWS / "frame/boring_shelf_toggle.h").read_text(encoding="utf-8")
    CHIP = (VIEWS / "boring/boring_earlier_chip.h").read_text(encoding="utf-8")

    def test_the_middle_is_the_tab_bodys(self):
        self.assertEqual(sc.MIDDLE, STRIP_PADDING + (TAB_HEIGHT - OVERLAP) / 2)
        self.assertEqual(sc.MIDDLE, 23)

    def test_shelf_toggle_and_its_line(self):
        text = added(patch("sidetabs.patch"))
        self.assertIn(
            "const int tabs_bottom = height() - "
            "GetLayoutConstant(LayoutConstant::kTabstripToolbarOverlap);",
            text,
        )
        bottom = STRIP - OVERLAP
        height = constant(self.TOGGLE, "kHeight")
        under = int(
            re.search(r"tabs_bottom - (\d+) - BoringShelfToggle::kHeight", text).group(
                1
            )
        )
        self.assertEqual(bottom - under - height / 2, sc.MIDDLE)
        under, line = map(
            int,
            re.search(r"tabs_bottom - (\d+) - (\d+)\), 1, (\d+)", text).groups()[:2],
        )
        self.assertEqual(line, SEPARATOR)
        self.assertEqual(bottom - under - line / 2, sc.MIDDLE)

    def test_first_tab_body_is_as_far_from_the_line_as_the_toggle(self):
        # The strip starts kLeadingWidth less the first tab's foot in, so the
        # tab's body starts where the divider block ends.
        self.assertIn(
            "tab_strip_left_margin.value_or( -TabStyle::Get()->GetBottomCornerRadius())"
            " + BoringShelfToggle::kLeadingWidth;",
            added(patch("sidetabs.patch")),
        )
        width, gap, pad = (
            constant(self.TOGGLE, n)
            for n in ("kWidth", "kDividerGap", "kLeadingPadding")
        )
        leading = pad + width + gap + 1 + gap
        line_right = pad + width + gap + 1
        body = leading - FOOT + FOOT
        self.assertEqual(body - line_right, gap)

    def test_toggle_icon_is_told_where_to_sit(self):
        cc = (VIEWS / "frame/boring_shelf_toggle.cc").read_text(encoding="utf-8")
        self.assertIn("SetImageHorizontalAlignment(ALIGN_CENTER);", cc)
        self.assertIn("SetImageVerticalAlignment(ALIGN_MIDDLE);", cc)

    def test_earlier_chip(self):
        text = added(patch("sidetabs.patch"))
        self.assertIn(
            "const int chip_bottom = height() - "
            "GetLayoutConstant(LayoutConstant::kTabstripToolbarOverlap) - "
            "BoringEarlierChip::kBottomMargin;",
            text,
        )
        height, bottom, left, right = (
            constant(self.CHIP, n)
            for n in ("kHeight", "kBottomMargin", "kLeftMargin", "kRightMargin")
        )
        self.assertEqual(STRIP - OVERLAP - bottom - height / 2, sc.MIDDLE)
        # As drawn: 8 after the last tab's body, 4 before the New tab button.
        self.assertEqual(STRIP_PADDING + left, 8)
        self.assertEqual(right, 4)
        cc = (VIEWS / "boring/boring_earlier_chip.cc").read_text(encoding="utf-8")
        self.assertIn("kLeftMargin + GetPreferredSize().width() + kRightMargin", cc)
        self.assertIn("CrossAxisAlignment::kStretch", cc)
        # The words on the titles' baseline: capitals 18 to 27. LabelButton and
        # Label round a 13px font's 10 high capitals down half a DIP and the
        # titles' 9 up, so the chip's labels leave 1 under them.
        self.assertIn(
            "label->SetBorder(views::CreateEmptyBorder(gfx::Insets::TLBR(0, 0, 1, 0)));",
            cc,
        )
        chip_top, box = STRIP - OVERLAP - bottom - height + 1, height - 2 - 1
        self.assertEqual(chip_top + (box - 10) // 2 + 10, 12 + (22 - 9) // 2 + 9)

    def test_new_tab_button(self):
        self.assertIn(
            "const int top_inset = (extra_vertical_space + "
            "GetLayoutConstant(LayoutConstant::kTabStripPadding)) / 2;",
            added(patch("sidetabs.patch")),
        )
        extra = STRIP - OVERLAP - NEW_TAB_BUTTON
        top = (extra + STRIP_PADDING) // 2
        self.assertEqual(top + NEW_TAB_BUTTON / 2, sc.MIDDLE)
        # The border still makes up the strip's whole height.
        self.assertEqual(top + NEW_TAB_BUTTON + (extra - top + OVERLAP), STRIP)

    def test_the_plus_is_in_the_middle_of_its_button(self):
        # LabelButton centres the icon in the whole 41, border and all, which
        # leaves the plus at 20 in a circle whose middle is 23.
        text = added(patch("sidetabs.patch"))
        self.assertIn(
            "child.bounds.set_y(contents.y() + (contents.height() - height) / 2);",
            text,
        )
        self.assertIn(
            "views::ProposedLayout CalculateProposedLayout( "
            "const views::SizeBounds& size_bounds) const override;",
            text,
        )
        top, icon = 9, 16
        self.assertEqual((STRIP - icon) // 2 + icon / 2, 20)
        y = top + (NEW_TAB_BUTTON - icon) // 2
        self.assertEqual(y + icon / 2, sc.MIDDLE)

    def test_lines_between_tabs(self):
        text = added(patch("tab-center-content.patch"))
        self.assertIn(
            "kSeparatorHorizontalMargin, 0, ",
            text,
        )
        # GetSeparatorBounds(): half of what is left over, under the top margin.
        top = STRIP_PADDING + (STRIP - OVERLAP - SEPARATOR - STRIP_PADDING) // 2
        self.assertEqual((top, top + SEPARATOR), (15, 31))
        self.assertEqual(top + SEPARATOR / 2, sc.MIDDLE)

    def test_hover_shape(self):
        text = added(patch("tab-center-content.patch"))
        self.assertIn("if (path_type == TabStyle::PathType::kHighlight) { top +=", text)
        self.assertIn(
            "std::round( GetLayoutConstant(LayoutConstant::kTabStripPadding) / 2 * scale)",
            text,
        )
        shape = TAB_HEIGHT - STRIP_PADDING - OVERLAP
        top = STRIP_PADDING + STRIP_PADDING // 2
        self.assertEqual((top, top + shape), (9, 37))
        self.assertEqual(top + shape / 2, sc.MIDDLE)

    def test_no_line_against_an_open_groups_wash(self):
        self.assertIn(
            "if (!right_tab->IsGroupCollapsed()) { return 0.0f; }",
            added(patch("tab-groups.patch")),
        )


class NewPatch(unittest.TestCase):
    ALIGNED_TAB_FILES = (
        "chrome/browser/ui/bookmarks/bookmark_utils.cc",
        "chrome/browser/ui/views/frame/browser_frame_view_win.cc",
        "chrome/browser/ui/views/frame/horizontal_tab_strip_region_view.cc",
        "chrome/browser/ui/views/tabs/tab/tab_close_button.cc",
        "chrome/browser/ui/views/tabs/tab_strip_control_button.cc",
        "chrome/browser/ui/views/tabs/tab_strip_control_button.h",
    )

    def test_before_the_patches_that_must_come_last(self):
        names = [
            ln.strip()
            for ln in (CORE / "patches/series").read_text().splitlines()
            if ln.strip()
        ]
        self.assertNotIn("ui-align-tabs.patch", names)
        at = names.index("sidetabs.patch")
        self.assertLess(names.index("tab-groups.patch"), at)
        self.assertLess(at, names.index("settings-restyle.patch"))

    def test_every_file_is_marked(self):
        seen = set()
        for part in patch("sidetabs.patch").split("diff --git ")[1:]:
            rel = part.split(" b/", 1)[1].splitlines()[0]
            if rel in self.ALIGNED_TAB_FILES:
                seen.add(rel)
                self.assertIn("boring:", added(part), rel)
        self.assertEqual(sorted(seen), sorted(self.ALIGNED_TAB_FILES))

    def test_close_x_is_smaller_than_its_slot_and_centred(self):
        text = added(patch("sidetabs.patch"))
        self.assertIn(
            "GetLayoutConstant(LayoutConstant::kTabCloseButtonSize) - 2;", text
        )
        # Without this the smaller X would sit at the slot's left edge.
        self.assertIn("SetHorizontalAlignment(gfx::ALIGN_CENTER);", text)

    def test_window_buttons_with_side_tabs_only(self):
        text = added(patch("sidetabs.patch"))
        self.assertIn(
            "!IsMaximized() && GetBrowserView()->ShouldDrawVerticalTabStrip()"
            " ? WindowTopY() : 0;",
            text,
        )
        self.assertIn("toolbar_height + kVerticalPadding - space_above", text)
        toolbar, padding, button = 50, 2, 32
        # Not maximised: the buttons start 1 down. Maximised: at the top.
        for start, height in ((1, toolbar + padding - 1), (0, toolbar + padding)):
            row = start + height
            self.assertEqual(row, 52)
            glyph = start + (height - 10) // 2 + 5
            self.assertEqual(glyph, (row - button) // 2 + button // 2)

    def test_bookmark_icons(self):
        self.assertIn(
            "FromVectorIcon(*icon_id, color, gfx::kFaviconSize);",
            added(patch("sidetabs.patch")),
        )
        text = added(patch("cui-toolbar.patch"))
        self.assertIn("constexpr int kBoringMarkSize = 14;", text)
        self.assertEqual(
            len(re.findall(r"kBoringMarkIcon, [\w:]+, kBoringMarkSize\)", text)), 2
        )


FRAME = (236, 234, 230)
WHITE = (255, 255, 255)
INK = (93, 90, 84)
GREY = (226, 223, 217)
BAND = (219, 233, 232)


def blank(w, h, rgb=FRAME):
    return [[rgb] * w for _ in range(h)]


def fill(rows, box, rgb):
    x0, y0, x1, y1 = box
    for y in range(y0, y1):
        for x in range(x0, x1):
            rows[y][x] = rgb


def cross(rows, cx, cy, size, rgb=INK):
    """A plus of `size` DIP with its middle at (cx, cy)."""
    half = size // 2
    fill(rows, (cx - half, cy - 1, cx + half, cy + 1), rgb)
    fill(rows, (cx - 1, cy - half, cx + 1, cy + half), rgb)


def strip(old=False):
    """A drawn tab strip, as ours is now or as it was when the audit measured
    it: three tabs, the last open, the Shelf button pressed, the chip."""
    rows = blank(960, 60)
    fill(rows, (0, 40, 960, 60), WHITE)
    first = 57 if old else 45
    tabs = [(first + i * 238, 0, first + i * 238 + 256, 41) for i in range(3)]
    toggle = (8, 9, 40, 39) if old else (8, 8, 40, 38)
    line = (48, 17, 49, 33) if old else (48, 15, 49, 31)
    fill(rows, toggle, GREY)
    icon = (10, 12, 22, 22) if old else (18, 18, 30, 28)
    fill(rows, icon, INK)
    fill(rows, line, GREY)
    between = tabs[0][2] - 12 + 2
    fill(
        rows,
        (between, 12, between + 2, 28) if old else (between, 15, between + 2, 31),
        GREY,
    )
    # The open tab and its feet.
    body = (tabs[2][0] + 12, 6, tabs[2][2] - 12, 40)
    fill(rows, body, WHITE)
    fill(rows, (body[0] - 4, 36, body[2] + 4, 40), WHITE)
    controls = [(sc.TOGGLE, "Show or hide the Shelf", toggle), (sc.LINE, "", line)]
    for tab in tabs:
        close = (tab[2] - 42, 9, tab[2] - 14, 37)
        size = 10 if old else 8
        mx, my = close[0] + 14, close[1] + 14
        fill(
            rows, (mx - size // 2, my - size // 2, mx + size // 2, my + size // 2), INK
        )
        controls += [(sc.TAB, "A page", tab), (sc.CLOSE, "Close", close)]
    left = body[2] + (14 if old else 8)
    chip = (left, 11, left + 93, 37) if old else (left, 10, left + 93, 36)
    fill(rows, chip, GREY)
    e = chip[0] + 31
    fill(rows, (e, 20, e + 5, 29) if old else (e, 18, e + 5, 27), INK)
    plus = (chip[2] + (0 if old else 4), 0, chip[2] + (28 if old else 32), 41)
    cross(rows, plus[0] + 14, 20 if old else 23, 12)
    controls += [(sc.CHIP, "Earlier 3", chip), (sc.NEW_TAB, "New Tab", plus)]
    return controls, rows


class Pictures(unittest.TestCase):
    def test_a_strip_on_one_line_passes(self):
        facts = sc.strip_facts(*strip(), 1.0)
        self.assertEqual(facts["lines"], [(15.0, 31.0)])
        self.assertEqual(facts["plus"], 23)
        self.assertEqual(facts["line_to_tab"], 8)
        result = sc.strip_ok(facts)
        self.assertTrue(all(result.values()), (result, facts))
        self.assertEqual(len(result), 12)

    def test_the_audited_strip_fails_on_each_fault(self):
        facts = sc.strip_facts(*strip(old=True), 1.0)
        bad = [what for what, holds in sc.strip_ok(facts).items() if not holds]
        for word in (
            "Shelf icon",
            "toggle is",
            "shelf_line",
            "plus",
            "chip is",
            "chip_word",
            "line_to_tab",
            "tab_to_chip",
            "chip_to_plus",
            "line between two tabs",
            "the X in a tab",
        ):
            self.assertTrue(any(word in what for what in bad), (word, bad))

    def test_a_group_first_has_no_gap_to_measure(self):
        controls, rows = strip()
        controls.append((sc.HEADER, "Trip", (30, 0, 94, 41)))
        self.assertIsNone(sc.strip_facts(controls, rows, 1.0)["line_to_tab"])

    def test_nothing_there_is_nothing_said(self):
        facts = sc.strip_facts([], blank(50, 50), 1.0)
        self.assertEqual(facts["lines"], [])
        self.assertEqual(sc.strip_ok(facts), {})

    def test_band_stub(self):
        rows = blank(300, 60)
        fill(rows, (113, 6, 280, 37), BAND)
        self.assertIs(sc.band_stub(rows, BAND, 1.0), False)
        fill(rows, (111, 12, 113, 28), GREY)
        self.assertIs(sc.band_stub(rows, BAND, 1.0), True)
        self.assertIsNone(sc.band_stub(blank(300, 60), BAND, 1.0))

    def test_bookmark_facts(self):
        def bar(ribbon, folder):
            rows = blank(400, 40, WHITE)
            site, fold, every = (10, 4, 90, 28), (92, 4, 180, 28), (280, 4, 390, 28)
            fill(rows, (18, 8, 34, 24), INK)  # a 16 DIP site icon
            fill(rows, (41, 12, 80, 21), INK)  # its name
            fill(rows, (100, 10, 100 + folder - 3, 22), INK)
            fill(rows, (100 + folder + 7, 12, 170, 21), INK)
            mid = 16 - ribbon // 2
            fill(rows, (290, mid, 297, mid + ribbon), INK)
            fill(rows, (305, 12, 380, 21), INK)
            controls = [
                (sc.BOOKMARK, "Mail", site),
                (sc.FOLDER, "Holiday", fold),
                (sc.FOLDER, "All bookmarks", every),
            ]
            return sc.bookmark_facts(controls, rows, 1.0)

        good = bar(10, 16)
        self.assertEqual(good["ribbon"], 10)
        self.assertEqual(good["site_name"], good["folder_name"])
        audited = bar(15, 20)
        self.assertEqual(audited["ribbon"], 15)
        self.assertEqual(audited["folder_name"] - audited["site_name"], 4)

    def test_window_buttons_off(self):
        def row(glyph_middle):
            rows = blank(300, 60)
            buttons = [(100 + 46 * i, 1, 146 + 46 * i, 52) for i in range(3)]
            x = buttons[1][0] + 23
            fill(rows, (x - 5, glyph_middle - 5, x + 5, glyph_middle + 5), INK)
            controls = [(sc.WINDOW_BUTTON, "", b) for b in buttons]
            controls.append((sc.MENU, "Boring Browser", (60, 10, 92, 42)))
            return sc.window_buttons_off(controls, rows, 1.0)

        self.assertEqual(row(26), 0)
        self.assertEqual(row(27), 1)
        self.assertIsNone(sc.window_buttons_off([], blank(10, 10), 1.0))


if __name__ == "__main__":
    unittest.main()
