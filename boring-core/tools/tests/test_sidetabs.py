"""Side tabs in the Shelf (ledger item 14), and the Shelf's pinned tile mark
(item 15): the pure part of smoke_sidetabs.py, and checks on the patch and
overlay files that need no browser."""

import re
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
CORE = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import smoke_sidetabs  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

PATCH = patch_file("sidetabs.patch")
SRC = CORE / "chromium_src/chrome/browser/ui/views"
OVERLAY = [
    SRC / "tabs/common/boring_side_tab_heading.h",
    SRC / "tabs/common/boring_side_tab_heading.cc",
    SRC / "tabs/vertical/boring_new_tab_row.h",
    SRC / "tabs/vertical/boring_new_tab_row.cc",
]
SHELF = SRC / "side_panel/boring_shelf"


def series():
    return [
        ln.strip()
        for ln in (CORE / "patches/series").read_text().splitlines()
        if ln.strip()
    ]


def added_lines(text):
    return [
        ln[1:]
        for ln in text.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    ]


class StateTests(unittest.TestCase):
    NAMES = [smoke_sidetabs.TOGGLE, "Open tabs", "New tab", "Weather"]

    def test_everything_present(self):
        s = smoke_sidetabs.side_tabs_state(self.NAMES)
        self.assertTrue(s["toggle"] and s["open_heading"] and s["new_tab"])
        self.assertFalse(s["pinned_heading"])
        self.assertFalse(s["tab_search"])

    def test_tab_search_is_noticed(self):
        s = smoke_sidetabs.side_tabs_state(self.NAMES + ["Search tabs"])
        self.assertTrue(s["tab_search"])

    def test_top_tabs_have_no_heading(self):
        s = smoke_sidetabs.side_tabs_state([smoke_sidetabs.TOGGLE, "Weather"])
        self.assertFalse(s["open_heading"])

    def test_seed_profile_disables_glass_by_default(self):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "profile"
            smoke_sidetabs.seed_profile(profile, True, bookmarks=False)
            prefs = json.loads(
                (profile / "Default" / "Preferences").read_text(encoding="utf-8")
            )
        self.assertEqual(prefs["vertical_tabs"], {"enabled": True})
        self.assertEqual(prefs["bookmark_bar"], {"show_on_all_tabs": False})
        self.assertIs(prefs["boring"]["appearance"]["glass"], False)


class HeadingPlaceTests(unittest.TestCase):
    """cui-look-4: "Open tabs" between the groups and the loose tabs."""

    LOOK3 = patch_file("cui-look-3.patch").read_text()

    def test_between(self):
        head, above, below = (10, 100, 200, 118), (10, 60, 200, 92), (10, 120, 200, 152)
        self.assertTrue(smoke_sidetabs.heading_between(head, above, below))
        self.assertTrue(smoke_sidetabs.heading_between(head, None, below))
        self.assertFalse(
            smoke_sidetabs.heading_between(head, (10, 60, 200, 105), below)
        )
        self.assertFalse(
            smoke_sidetabs.heading_between(head, above, (10, 110, 200, 140))
        )
        self.assertFalse(smoke_sidetabs.heading_between(None, above, below))

    def test_first_rect_skips_empty(self):
        rects = [("Weather", (0, 0, 0, 0)), ("Weather", (1, 2, 3, 4))]
        self.assertEqual(
            smoke_sidetabs.first_rect(rects, lambda t: t == "Weather"), (1, 2, 3, 4)
        )
        self.assertIsNone(smoke_sidetabs.first_rect(rects, lambda t: t == "x"))

    def test_heading_moved_into_the_unpinned_container(self):
        self.assertIn(
            'boring_open_heading_ =\n+        AddChildView(std::make_unique<BoringSideTabHeading>(u"Open tabs"))',
            self.LOOK3,
        )
        # No duplicate open heading creation left in tab_strip_view.cc after consolidation.
        side = PATCH.read_text(encoding="utf-8")
        tab_strip_cc = side.split(
            "diff --git a/chrome/browser/ui/views/tabs/common/tab_strip_view.cc ", 1
        )[1].split("\ndiff --git ", 1)[0]
        self.assertNotIn("boring_open_heading_", tab_strip_cc)
        # Always listed in the layout, shown or hidden.
        self.assertIn("boring_heading, false,", self.LOOK3)
        self.assertIn("first_loose_after_group", self.LOOK3)


class SheetTests(unittest.TestCase):
    """cui-look-4: the page in a rounded sheet (folded into cui-glass-native.patch)."""

    SHEET = patch_file("cui-glass-native.patch")

    def test_states(self):
        client = (0, 0, 1000, 800)
        self.assertEqual(
            smoke_sidetabs.sheet_state((260, 60, 992, 792), client, 1.0)[0], "sheet"
        )
        self.assertEqual(
            smoke_sidetabs.sheet_state((260, 60, 1000, 800), client, 1.0)[0], "flush"
        )
        self.assertEqual(
            smoke_sidetabs.sheet_state((260, 60, 980, 800), client, 1.0)[0], "other"
        )
        # 8 DIP at 150 % is 12 pixels.
        self.assertEqual(
            smoke_sidetabs.sheet_state((390, 90, 1488, 1188), (0, 0, 1500, 1200), 1.5)[
                0
            ],
            "sheet",
        )
        self.assertEqual(smoke_sidetabs.sheet_state(None, client, 1.0)[0], "other")

    @staticmethod
    def picture(w, h, box, radius_cut):
        """BGRA bytes: grey, with a magenta box whose four corner pixels are
        grey when radius_cut."""
        px = bytearray(b"\x80\x80\x80\xff" * (w * h))
        for y in range(box[1], box[3]):
            for x in range(box[0], box[2]):
                corner = x in (box[0], box[2] - 1) and y in (box[1], box[3] - 1)
                if not (radius_cut and corner):
                    px[(y * w + x) * 4 : (y * w + x) * 4 + 4] = b"\xff\x00\xff\xff"
        return bytes(px)

    def test_colour_box_and_corners(self):
        box = (3, 2, 17, 12)
        rounded = self.picture(20, 15, box, True)
        self.assertEqual(
            smoke_sidetabs.colour_box(20, 15, rounded, smoke_sidetabs.MAGENTA), box
        )
        self.assertEqual(
            smoke_sidetabs.rounded_corners(20, rounded, box, smoke_sidetabs.MAGENTA, 3),
            4,
        )
        square = self.picture(20, 15, box, False)
        self.assertEqual(
            smoke_sidetabs.rounded_corners(20, square, box, smoke_sidetabs.MAGENTA, 3),
            0,
        )
        self.assertIsNone(
            smoke_sidetabs.colour_box(4, 4, b"\x00" * 64, smoke_sidetabs.MAGENTA)
        )

    @staticmethod
    def window(w, h, sheet, page, cut, line=False, stray=None):
        """BGRA of a window: frame grey; the sheet white with the page
        magenta inside it; the sheet's four corner pixels grey when `cut`;
        `line` draws a darker row just above the sheet; `stray` paints one
        white pixel (x, y)."""
        px = bytearray(b"\xe4\xe8\xea\xff" * (w * h))

        def put(x, y, bgra):
            px[(y * w + x) * 4 : (y * w + x) * 4 + 4] = bgra

        for y in range(sheet[1], sheet[3]):
            for x in range(sheet[0], sheet[2]):
                corner = x in (sheet[0], sheet[2] - 1) and y in (sheet[1], sheet[3] - 1)
                if cut and corner:
                    continue
                inside_page = page[0] <= x < page[2] and page[1] <= y < page[3]
                put(x, y, b"\xff\x00\xff\xff" if inside_page else b"\xff\xff\xff\xff")
        if line:
            for x in range(sheet[0], sheet[2]):
                put(x, sheet[1] - 1, b"\x80\x80\x80\xff")
        if stray:
            put(stray[0], stray[1], b"\xff\xff\xff\xff")
        return bytes(px)

    def test_sheet_facts(self):
        w, h = 400, 300
        # List 0-100, toolbar 0-50, info bar 50-80, page 80-292; margin 8.
        sheet, page = (100, 50, 392, 292), (100, 80, 392, 292)
        bitmap = self.window(w, h, sheet, page, True)
        box = smoke_sidetabs.colour_box(w, h, bitmap, smoke_sidetabs.MAGENTA)
        f = smoke_sidetabs.sheet_facts(w, bitmap, 0, 0, w, h, 1.0, box)
        self.assertTrue(f["row_ok"])
        self.assertEqual(f["sheet"], sheet)
        self.assertTrue(f["infobar"])
        self.assertEqual(f["corners"], 4)
        self.assertEqual(f["gaps"], (8, 8))
        self.assertIsNone(f["margin_bad"])
        self.assertFalse(f["top_line"])
        self.assertFalse(f["left_line"])
        # Square corners, a hairline above, surface colour in the margin.
        square = smoke_sidetabs.sheet_facts(
            w, self.window(w, h, sheet, page, False), 0, 0, w, h, 1.0, box
        )
        self.assertEqual(square["corners"], 0)
        lined = smoke_sidetabs.sheet_facts(
            w, self.window(w, h, sheet, page, True, line=True), 0, 0, w, h, 1.0, box
        )
        self.assertTrue(lined["top_line"])
        stray = smoke_sidetabs.sheet_facts(
            w,
            self.window(w, h, sheet, page, True, stray=(396, 60)),
            0,
            0,
            w,
            h,
            1.0,
            box,
        )
        self.assertEqual(stray["margin_bad"], 60)
        # No info bar: the sheet is the page.
        alone = self.window(w, h, page, page, True)
        box = smoke_sidetabs.colour_box(w, h, alone, smoke_sidetabs.MAGENTA)
        f = smoke_sidetabs.sheet_facts(w, alone, 0, 0, w, h, 1.0, box)
        self.assertFalse(f["infobar"])
        self.assertEqual(f["corners"], 4)
        self.assertTrue(smoke_sidetabs.near((1, 2, 3), (4, 5, 6), 3))
        self.assertFalse(smoke_sidetabs.near((1, 2, 3), (9, 2, 3), 3))

    def test_top_row_tabs(self):
        client = (0, 0, 1280, 800)
        rects = [
            ("Live1", (250, 2, 450, 36)),
            ("Live2 - Memory usage - 5 MB", (450, 2, 650, 36)),
            ("Live3", (12, 120, 236, 152)),
            ("Other", (700, 2, 900, 36)),
        ]
        top = smoke_sidetabs.top_row_tabs(
            rects, ["Live1", "Live2", "Live3"], client, 1.0
        )
        self.assertEqual([t for t, _r in top], ["Live1", "Live2 - Memory usage - 5 MB"])
        self.assertEqual(
            smoke_sidetabs.top_row_tabs(rects[2:], ["Live3"], client, 1.0), []
        )

    def test_expected_follows_the_series(self):
        self.assertEqual(
            smoke_sidetabs.sheet_expected(), "cui-glass-native.patch" in series()
        )

    def test_own_patch_last_and_scoped_to_frame_files(self):
        names = series()
        self.assertNotIn("cui-sheet.patch", names)
        if "cui-glass-native.patch" not in names:
            self.skipTest("cui-glass-native.patch taken out of the series")
        # Only settings-restyle.patch may come after cui-glass-native.patch.
        self.assertTrue(
            set(names[names.index("cui-glass-native.patch") + 1 :])
            <= {"settings-restyle.patch"},
            names[names.index("cui-glass-native.patch") + 1 :],
        )
        text = self.SHEET.read_text()
        files = set(re.findall(r"^\+\+\+ b/(\S+)", text, re.M))
        self.assertTrue(
            {
                "chrome/browser/ui/views/frame/layout/browser_view_tabbed_layout_impl.cc",
                "chrome/browser/ui/views/frame/multi_contents_view_mini_toolbar.cc",
            }
            <= files
        )
        added = "\n".join(added_lines(text))
        # Top tabs, app and pop-up windows untouched: every look change sits
        # behind the side tabs flags.
        for word in ("bool boring_frame_row = false;", "bool boring_sheet = false;"):
            self.assertIn(word, added, word)
        self.assertIn("boring", added)
        # Side tabs only, never fullscreen, split view or glass; beside a side
        # panel the sheet stands in for Chromium's shadow box.
        for word in (
            "TabStripType::kVertical",
            "!is_fullscreen(layout_data_->window_state)",
            "!layout_data_->horizontal_layout.is_split_view",
            "!in_glass_mode()",
            "info.shadow_box = false",
            "kBoringSheetMargin = 8",
            "kBoringSheetRadius = 10.0f",
        ):
            self.assertIn(word, added, word)


FRAME = (0xEC, 0xEA, 0xE6)
INK = (0x1F, 0x1E, 0x1C)
QUIET = (0x5D, 0x5A, 0x54)
EDGE = (0x8A, 0x86, 0x7D)
TEAL = (0x0F, 0x6F, 0x66)
TINT = (0xD9, 0xEC, 0xEA)
WHITE = (0xFF, 0xFF, 0xFF)


class Drawing:
    """A made-up picture of the list, 300 by 800 at 100 %, on the frame colour."""

    W, H = 300, 800

    def __init__(self):
        self.px = bytearray(bytes((*FRAME[::-1], 255)) * (self.W * self.H))

    def fill(self, box, rgb):
        line = bytes((*rgb[::-1], 255)) * (box[2] - box[0])
        for y in range(box[1], box[3]):
            at = (y * self.W + box[0]) * 4
            self.px[at : at + len(line)] = line

    def outline(self, box, rgb, inside):
        self.fill(box, rgb)
        self.fill((box[0] + 1, box[1] + 1, box[2] - 1, box[3] - 1), inside)


class PlacesTests(unittest.TestCase):
    """The measures of smoke_sidetabs's check_wide and check_narrow, on drawings
    with the sums the patches make: the toolbar row 52 high, then 8, 20, 8, tiles
    of 40, 18, a label of 22, 6, tabs of 32 and 2 between them."""

    CLIENT = (0, 0, 300, 800)

    def wide(self, **over):
        at = {
            "Show or hide the Shelf": (12, 10, 44, 42),
            "Pinned": (12, 60, 236, 88),
            "Mail": (12, 88, 62, 128),
            "Calendar": (70, 88, 120, 128),
            "Bank": (128, 88, 178, 128),
            "Recipes": (186, 88, 236, 128),
            "label": (20, 146, 61, 168),
            "line": (20, 174, 23, 240),
            "Train times": (23, 174, 236, 206),
            "Hotel booking": (23, 208, 236, 240),
            "Open tabs": (12, 258, 236, 284),
            "Local news": (12, 284, 236, 316),
            "Weather": (12, 318, 236, 350),
            "New tab": (12, 754, 236, 788),
            "shelf icon": (22, 21, 34, 31),
            "plus": (26, 767, 35, 776),
            "shortcut": (192, 767, 224, 776),
            "under the button": None,
        }
        at.update(over)
        d = Drawing()
        d.fill(at["Show or hide the Shelf"], at.get("fill", smoke_sidetabs.TOGGLE_ON))
        d.fill(at["shelf icon"], INK)
        for name in ("Mail", "Calendar", "Bank", "Recipes"):
            x0, y0, x1, y1 = at[name]
            d.outline(at[name], (0xE2, 0xDF, 0xD9), WHITE)
            left = x0 + (x1 - x0 - 16) // 2
            d.fill((left, y0 + 12, left + 16, y1 - 12), INK)
        d.fill(at["label"], TEAL)
        d.fill(at["Train times"], TINT)
        d.fill(at["Hotel booking"], TINT)
        d.fill(at["line"], TEAL)
        d.outline(at["New tab"], EDGE, FRAME)
        d.fill(at["plus"], QUIET)
        d.fill((49, 767, 57, 776), QUIET)
        d.fill(at["shortcut"], QUIET)
        if at["under the button"]:
            d.fill(at["under the button"], (0xE2, 0xDF, 0xD9))
        drawn = ("label", "line", "shelf icon", "plus", "shortcut", "fill")
        rects = [(k, v) for k, v in at.items() if v and k not in drawn]
        return self.failures(smoke_sidetabs.check_wide, d, rects)

    def failures(self, check, drawing, rects):
        failed = []

        def checks(what, ok, note=""):
            if not ok:
                failed.append(what)

        check(checks, 300, bytes(drawing.px), rects, self.CLIENT, 1.0, TEAL)
        return failed

    def test_the_list_as_built_passes(self):
        self.assertEqual(self.wide(), [])

    def test_each_old_fault_is_caught(self):
        for what, over in (
            ("tiles end where", {"Recipes": (183, 88, 233, 128)}),
            ("Pinned text to the tiles", {"Pinned": (12, 64, 236, 88)}),
            ("tiles to the group's label", {"label": (20, 140, 61, 162)}),
            ("label's height", {"label": (20, 144, 61, 170)}),
            ("label to its first tab", {"label": (20, 144, 61, 166)}),
            ("group to Open tabs", {"Open tabs": (12, 256, 236, 282)}),
            ("Open tabs text to the first", {"Open tabs": (12, 260, 236, 284)}),
            ("line starts under its label", {"line": (15, 174, 18, 240)}),
            ("line touches its tabs", {"line": (15, 174, 18, 240)}),
            ("filled while the list is wide", {"fill": FRAME}),
            ("its icon is on its middle", {"shelf icon": (20, 21, 32, 31)}),
            ("drawn at 16", {"shelf icon": (20, 20, 36, 32)}),
            ("no line under the Shelf", {"under the button": (12, 52, 236, 53)}),
            ("plus is level", {"plus": (26, 766, 35, 775)}),
            ("shortcut stands on", {"shortcut": (192, 766, 224, 775)}),
        ):
            failed = self.wide(**over)
            self.assertTrue(any(what in f for f in failed), f"{what}: {failed}")

    def narrow(self, chip=(12, 300, 44, 326), button=(12, 756, 44, 788), plus=10):
        d = Drawing()
        d.fill((22, 21, 34, 31), QUIET)
        d.fill((6, 300, 9, 394), TEAL)
        if chip:
            d.fill(chip, TEAL)
            d.fill((24, 311, 32, 315), WHITE)
        d.outline(button, EDGE, FRAME)
        x, y = button[0] + (32 - plus) // 2, button[1] + (32 - plus) // 2
        d.fill((x, y, x + plus, y + plus), QUIET)
        rects = [("Show or hide the Shelf", (12, 10, 44, 42)), ("New tab", button)]
        return self.failures(smoke_sidetabs.check_narrow, d, rects)

    def test_narrow(self):
        self.assertEqual(self.narrow(), [])
        self.assertTrue(any("filled chip" in f for f in self.narrow(chip=None)))
        low = self.narrow(button=(12, 655, 44, 687))
        self.assertTrue(any("at the foot" in f for f in low), low)

    def test_small_measures(self):
        self.assertTrue(smoke_sidetabs.is_dip(22, 18, 1.25))
        self.assertTrue(smoke_sidetabs.is_dip(27, 18, 1.5))
        self.assertFalse(smoke_sidetabs.is_dip(16, 18, 1.0))
        self.assertFalse(smoke_sidetabs.is_dip(20, 18, 1.25))
        self.assertEqual(
            smoke_sidetabs.off_middle((8, 8, 24, 24), (0, 0, 32, 34)), (0, -1)
        )
        d = Drawing()
        d.fill((100, 0, 109, 40), FRAME)
        self.assertIsNone(smoke_sidetabs.ink_box(300, bytes(d.px), (100, 0, 120, 20)))
        # The room between a page and a panel, and after the panel.
        d.fill((0, 0, 90, 40), WHITE)
        d.fill((99, 0, 291, 40), WHITE)
        self.assertEqual(
            smoke_sidetabs.gaps_along(300, bytes(d.px), 20, 90, 300), (9, 9)
        )


class PlaceSumsTests(unittest.TestCase):
    """The numbers behind those places, at their source."""

    SIDE = PATCH.read_text(encoding="utf-8")
    LOOK3 = patch_file("cui-look-3.patch").read_text(encoding="utf-8")
    ALIGN = SIDE

    def test_new_patch_is_small_and_marked(self):
        names = series()
        self.assertNotIn("ui-align-tabs.patch", names)
        self.assertNotIn("ui-align-side.patch", names)
        self.assertLess(names.index("tab-groups.patch"), names.index("sidetabs.patch"))
        for chunk in self.ALIGN.split("diff --git ")[1:]:
            self.assertIn("boring", "\n".join(added_lines(chunk)).lower(), chunk[:80])

    def test_tiles_are_even_and_fill_the_row(self):
        # The layout's own arithmetic, at every width the list can have.
        for row in range(126 - 24, 400 - 24 + 1):
            for count in (1, 2, 3, 4):
                fits = min(count, 4, (row - 32) // (32 + 6) + 1)
                left = row - fits * 32 - 6 * (fits - 1)
                tile, gap, wider = 32 + left // fits, 6, 0
                if fits > 1:
                    spare = left % fits
                    if tile % 2:
                        tile, spare = tile - 1, spare + fits
                    gap += spare // (fits - 1)
                    wider = spare % (fits - 1)
                    self.assertEqual(tile % 2, 0)
                used = fits * tile + (fits - 1) * gap + wider
                self.assertEqual(used if fits > 1 else row, row, (row, fits))
                self.assertLessEqual(gap, 6 + 7)
                if (row, fits) == (224, 4):
                    self.assertEqual((tile, gap, wider), (50, 8, 0))
        for line in (
            "int spare = available_width % children_on_row;",
            "tile_gap += spare / (children_on_row - 1);",
            "wider_gaps = spare % (children_on_row - 1);",
        ):
            self.assertIn(line, self.SIDE)

    def test_sections_are_18_apart(self):
        self.assertIn(
            "section_gap = 18 - region_vertical_padding - (group_first ? 6 : 0);",
            self.SIDE,
        )
        self.assertIn("boring_after_folded_group ? 10 : 14;", self.LOOK3)
        earlier = (SRC / "boring/boring_side_earlier_section.cc").read_text()
        self.assertIn("kGapAbove = 18;", earlier)

    def test_headings_hold_their_own_room(self):
        head = OVERLAY[0].read_text()
        self.assertIn("kRoomAboveRows = 6;", head)
        self.assertIn("kRoomAboveTiles = 8;", head)
        self.assertIn('u"Pinned", BoringSideTabHeading::kRoomAboveTiles', self.SIDE)

    def test_line_under_the_label_and_tabs_against_it(self):
        self.assertIn("kTabLeadingPadding = 11;", self.ALIGN)
        groups = patch_file("tab-groups.patch").read_text(encoding="utf-8")
        self.assertIn(
            "group_line_bounds.set_x(base_child_x - kGroupLineWidth);", groups
        )
        self.assertIn("TabGroupView::kTabLeadingPadding", groups)
        self.assertIn("MeetsGroupLine(delegate_->GetView())", groups)

    def test_shelf_button_is_the_one_over_the_tabs(self):
        self.assertIn("+      return 16;", self.LOOK3)
        self.assertIn("SetHorizontalAlignment(gfx::ALIGN_CENTER);", self.ALIGN)
        self.assertIn("kColorBoringShelfToggleOn, 7", self.LOOK3)
        self.assertIn("top_button_separator->SetVisible(false);", self.LOOK3)
        # Its ring and fill have the same corners.
        self.assertIn(
            "InstallRoundRectHighlightPathGenerator(collapse_button_,", self.SIDE
        )

    def test_narrow_list(self):
        self.assertIn(
            "SetMainAxisAlignment(collapsed ? views::LayoutAlignment::kEnd", self.SIDE
        )
        self.assertIn("BoringNewTabRow::kRadius, kColorBoringSideNewTabRing", self.SIDE)
        self.assertIn("IsBoringNarrow(previous_bounds.width())", self.LOOK3)
        self.assertIn("boring_count_label_->SetVisible(!boring_narrow);", self.LOOK3)

    def test_rows_are_level(self):
        for f in (
            "tabs/vertical/boring_new_tab_row.cc",
            "side_panel/boring_shelf/shelf_row.cc",
        ):
            text = (SRC / f).read_text()
            self.assertIn("gfx::Insets::TLBR(1, 0, 0, 0)", text, f)
            self.assertIn("gfx::Insets::TLBR(2, 0, 0, 0)", text, f)
        # 1 over the 15 icon and 2 over the 20 note land on whole DIPs in both rows.
        for height in (32, 34):
            self.assertEqual((height - 15 - 1) % 2, 0)
            self.assertEqual((height - 20 - 2) % 2, 0)

    def test_panel_takes_the_sheets_margin_on_its_side(self):
        sheet = SheetTests.SHEET.read_text(encoding="utf-8")
        self.assertIn("(1.0 - side_panel_reveal_amount) *", sheet)
        self.assertIn("side_panel_is_animating ? kBoringSheetMargin : trailing", sheet)
        # Layout is mirrored by the views, never by hand.
        self.assertNotIn("base::i18n::IsRTL() ? kBoringSheetMargin", sheet)


class PatchTests(unittest.TestCase):
    def test_last_in_series_after_shelf(self):
        names = series()
        at = names.index("sidetabs.patch")
        self.assertNotIn("passport.patch", names)
        self.assertGreater(at, names.index("bar.patch"))
        # Only later pieces' patches come after sidetabs.patch (which now
        # consolidates Shelf, Side tabs, and Earlier tabs).
        self.assertTrue(
            set(names[at + 1 :])
            <= {
                "cui-look-3.patch",
                "ui-polish.patch",
                "cui-glass-native.patch",
                "settings-restyle.patch",
            },
            names[at + 1 :],
        )

    def test_top_tabs_stay_the_default(self):
        text = PATCH.read_text()
        added = "\n".join(added_lines(text))
        self.assertNotIn("kVerticalTabsEnabled", text)
        self.assertNotIn("tab_strip_prefs.cc", text)
        self.assertNotIn("tab_strip_prefs", added)

    def test_every_changed_file_is_marked(self):
        for chunk in PATCH.read_text().split("diff --git ")[1:]:
            name = chunk.split(" ", 1)[0]
            self.assertIn("boring", "\n".join(added_lines(chunk)).lower(), name)

    def test_no_new_command_id(self):
        # Only the Shelf (40320) and Earlier (40321, 40322) command IDs live in
        # the consolidated sidetabs.patch; Side tabs itself adds none.
        added = "\n".join(added_lines(PATCH.read_text()))
        ids = re.findall(r"#define IDC_BORING_\w+ (\d+)", added)
        self.assertEqual(ids, ["40320", "40321", "40322"])

    def test_visible_words(self):
        files = [PATCH, *OVERLAY]
        for f in files:
            text = f.read_text()
            self.assertNotIn("—", text, f.name)
            self.assertNotIn("–", text, f.name)
        # Strings a person reads: the quoted text of added lines.
        for f in [*OVERLAY, PATCH]:
            for ln in (
                added_lines(f.read_text()) if f == PATCH else f.read_text().splitlines()
            ):
                for lit in re.findall(r'u"([^"]*)"', ln):
                    self.assertNotRegex(lit, r"(?i)chrom", f"{f.name}: {lit}")

    def test_no_network(self):
        for f in OVERLAY:
            text = f.read_text()
            for word in (
                "URLLoader",
                "SimpleURLLoader",
                "NetworkContext",
                "http://",
                "https://",
            ):
                self.assertNotIn(word, text, f.name)

    def test_sizes_from_the_design(self):
        text = PATCH.read_text(encoding="utf-8")
        look3 = patch_file("cui-look-3.patch").read_text(encoding="utf-8")
        self.assertIn("kVerticalTabStripDefaultUncollapsedWidth = 248", text)
        self.assertIn("return 32;", look3)  # tab row (layout_constants.cc)
        self.assertIn("return 40;", look3)  # pinned tile (layout_constants.cc)
        self.assertIn("kTabPadding = 6", text)

    def test_names(self):
        row = (SRC / "tabs/vertical/boring_new_tab_row.cc").read_text()
        self.assertIn('u"New tab"', row)
        self.assertIn("GetAcceleratorForCommandId", row)  # not a typed shortcut
        self.assertNotIn("Ctrl", row)
        self.assertIn("Show or hide the Shelf", PATCH.read_text(encoding="utf-8"))
        self.assertIn(
            'u"Open tabs"', patch_file("cui-look-3.patch").read_text(encoding="utf-8")
        )
        self.assertIn('u"Pinned"', PATCH.read_text(encoding="utf-8"))

    def test_toggle_routes_to_the_collapse_command(self):
        text = (SHELF / "boring_shelf_coordinator.cc").read_text()
        self.assertIn("IDC_TOGGLE_VERTICAL_TABS_COLLAPSE", text)
        self.assertIn("kVerticalTabsEnabled", text)


class PinnedTileMarkTests(unittest.TestCase):
    """Item 15: the tile shows the letter the new tab page shows."""

    def test_tile_takes_a_mark_not_the_link_glyph(self):
        data = (SHELF / "shelf_data.cc").read_text()
        self.assertIn("item.mark = TileMark(item.title)", data)
        view = (SHELF / "boring_shelf_view.cc").read_text()
        self.assertIn("items[i].mark, items[i].title", view)
        row = (SHELF / "shelf_row.cc").read_text()
        self.assertIn("views::Label>(mark)", row)

    def test_same_fallbacks_as_the_new_tab_page(self):
        data = (SHELF / "shelf_data.cc").read_text()
        # '?' when there is no name, and upper case, as charAt(0).toUpperCase().
        self.assertIn('u"?"', data)
        self.assertIn("base::i18n::ToUpper", data)
        page = (CORE / "components/boring/newtab/newtab_ui.cc").read_text()
        self.assertIn("(name || '?').charAt(0).toUpperCase()", page)


if __name__ == "__main__":
    unittest.main()
