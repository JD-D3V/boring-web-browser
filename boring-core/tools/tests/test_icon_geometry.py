#!/usr/bin/env python3
"""The rules every icon of ours is drawn to, measured on the committed files.

Offline, and needs no Chromium tree. Each .icon file under chromium_src is
read with the meaning Chromium gives it (round caps and joins, so a line's ink
reaches half its width past the path on every side) and measured in units of
the 24 grid the set is drawn on, whatever canvas the file declares. One unit
is 2/3 of a pixel at 16 and 5/6 at 20, both at 100%.

  one line weight    2 units
  centred            the ink's middle within half a unit of the canvas's
  one size           the longest side of the ink 16 to 19.6 units
  nothing clipped    at least a pixel at 16 of clear canvas on every side

A drawing that breaks a rule on purpose is listed with the reason, and the
list fails when it no longer applies.
"""

import math
import re
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import icon_map  # noqa: E402
import svg_to_icon  # noqa: E402

CHROMIUM_SRC = TOOLS.parent / "chromium_src"
GRID = 24
NEAR = 0.01
# Files round to four decimals; where two half circles meet, that moves the ink.
ROUNDING = 0.05

# Thinner lines, as the master window draws them.
LINE = {
    "c-close": 1.8,
    "c-chevron-right": 1.8,
    "b-chevron-left": 1.8,
    "b-chevron-up": 1.8,
    "b-chevron-down": 1.8,
    "c-shield-alert": 1.7,
}
# Longest side of the ink outside 16 to 19.6 units.
SIZE = {
    "c-close": "two diagonals look bigger than a shape of the same box",
    "b-stop": "the same X as c-close, at the toolbar's line weight",
    "c-chevron-right": "an arrow head beside words, not a picture",
    "b-chevron-left": "the same arrow head",
    "b-chevron-up": "the same arrow head",
    "b-chevron-down": "the same arrow head",
    "c-dots": "three dots; their steps fall on whole pixels at 20 and 16",
    "c-eye": "wide and low; at the common width it would be a slit",
}


def arc(x0, y0, rx, ry, _turn, large, sweep, x1, y1, steps=64):
    """Points along an SVG arc. None of ours is turned."""
    if (x0, y0) == (x1, y1):
        return [(x1, y1)]
    dx, dy = (x0 - x1) / 2, (y0 - y1) / 2
    grow = max(1, math.hypot(dx / rx, dy / ry))
    rx, ry = rx * grow, ry * grow
    over = (rx * dy) ** 2 + (ry * dx) ** 2
    k = math.sqrt(max(0, (rx * ry) ** 2 - over) / over)
    k = -k if bool(large) == bool(sweep) else k
    ox, oy = k * rx * dy / ry, -k * ry * dx / rx
    start = math.atan2((dy - oy) / ry, (dx - ox) / rx)
    turn = math.atan2((-dy - oy) / ry, (-dx - ox) / rx) - start
    if sweep and turn < 0:
        turn += math.tau
    if not sweep and turn > 0:
        turn -= math.tau
    cx, cy = ox + (x0 + x1) / 2, oy + (y0 + y1) / 2
    return [
        (
            cx + rx * math.cos(start + turn * i / steps),
            cy + ry * math.sin(start + turn * i / steps),
        )
        for i in range(1, steps + 1)
    ]


def cubic(x0, y0, x1, y1, x2, y2, x3, y3, steps=64):
    out = []
    for i in range(1, steps + 1):
        t, u = i / steps, 1 - i / steps
        a, b, c, d = u**3, 3 * u * u * t, 3 * u * t * t, t**3
        out.append(
            (a * x0 + b * x1 + c * x2 + d * x3, a * y0 + b * y1 + c * y2 + d * y3)
        )
    return out


class Drawing:
    """One .icon file: its lines and its ink box, in units of the 24 grid."""

    def __init__(self, text):
        self.canvas = icon_map.REFERENCE_SIZE_DIP
        self.lines = []  # the width of each stroked path
        self.circles = []  # filled ones: (x, y, r)
        points = []  # (x, y, half the line width there)
        half = 0.0
        at = first = (0.0, 0.0)
        for row in text.splitlines():
            if not row.strip() or row.lstrip().startswith("//"):
                continue
            name, *rest = [v.strip() for v in row.strip().rstrip(",").split(",")]
            a = [float(v) for v in rest]
            path = []
            if name == "CANVAS_DIMENSIONS":
                self.canvas = int(a[0])
            elif name == "NEW_PATH":
                half = 0.0
            elif name == "STROKE":
                half = a[0] / 2
                self.lines.append(a[0])
            elif name == "MOVE_TO":
                path = [tuple(a)]
                first = path[0]
            elif name == "LINE_TO":
                path = [tuple(a)]
            elif name == "H_LINE_TO":
                path = [(a[0], at[1])]
            elif name == "V_LINE_TO":
                path = [(at[0], a[0])]
            elif name == "CUBIC_TO":
                path = cubic(*at, *a)
            elif name == "ARC_TO":
                path = arc(*at, *a)
            elif name == "CLOSE":
                path = [first]
            elif name == "CIRCLE":
                x, y, r = a
                path = [(x - r, y - r), (x + r, y + r)]
                if not half:
                    self.circles.append((x, y, r))
            elif name == "ROUND_RECT":
                x, y, w, h, _r = a
                path = [(x, y), (x + w, y + h)]
            elif name not in ("FLIPS_IN_RTL", "FILL_RULE_NONZERO"):
                raise ValueError("the test does not know " + name)
            if path:
                at = path[-1]
                points += [(x, y, half) for x, y in path]
        k = GRID / self.canvas
        self.lines = [w * k for w in self.lines]
        self.circles = [(x * k, y * k, r * k) for x, y, r in self.circles]
        self.left = k * min(x - h for x, _y, h in points)
        self.right = k * max(x + h for x, _y, h in points)
        self.top = k * min(y - h for _x, y, h in points)
        self.bottom = k * max(y + h for _x, y, h in points)

    @property
    def box(self):
        return self.right - self.left, self.bottom - self.top

    @property
    def off(self):
        """How far the ink's middle is right of and below the canvas's."""
        return (self.left + self.right - GRID) / 2, (self.top + self.bottom - GRID) / 2


SID_OF = {name: sid for sid, names in icon_map.ICON_MAP.items() for name in names}


def drawn():
    """(our id, path, text) of each icon file the generator writes."""
    for path in sorted(CHROMIUM_SRC.rglob("*.icon")):
        text = path.read_text(encoding="utf-8")
        if "from the rounded icon set" in text:
            yield SID_OF.get(path.stem), path, text


class IconGeometryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = [(sid, p, Drawing(text)) for sid, p, text in drawn()]
        cls.by_id = {sid: d for sid, _p, d in cls.files}

    def bad(self, check):
        """The drawings a rule does not hold for, one file name for each."""
        return {sid: p.name for sid, p, d in self.files if not check(sid, d)}

    def test_every_icon_file_is_the_sets_or_the_products(self):
        self.assertGreater(len(self.files), 200)
        self.assertEqual([p.name for sid, p, _d in self.files if sid is None], [])
        self.assertEqual(sorted(set(icon_map.ICON_MAP) - set(self.by_id)), [])
        ours = {p for _s, p, _d in self.files}
        for path in set(CHROMIUM_SRC.rglob("*.icon")) - ours:
            # export_brand.py's plate with the B, approved as it stands.
            self.assertIn(
                "GENERATED by boring-core/tools/export_brand.py",
                path.read_text(encoding="utf-8"),
                path.name,
            )

    def test_one_line_weight(self):
        self.assertEqual(
            self.bad(
                lambda sid, d: all(abs(w - LINE.get(sid, 2)) < NEAR for w in d.lines)
            ),
            {},
        )
        # Lines everywhere: only the dots are filled and nothing else.
        self.assertEqual({s for s, d in self.by_id.items() if not d.lines}, {"c-dots"})

    def test_the_ink_is_centred(self):
        self.assertEqual(self.bad(lambda _s, d: max(map(abs, d.off)) <= 0.5 + NEAR), {})

    def test_one_size(self):
        def fits(d):
            return 16 - NEAR <= max(d.box) <= 19.6

        self.assertEqual(self.bad(lambda sid, d: sid in SIZE or fits(d)), {})
        stale = [sid for sid in SIZE if fits(self.by_id[sid])]
        self.assertEqual(stale, [], "no longer an exception")

    def test_nothing_is_clipped(self):
        # A pixel at 16 is 1.5 units.
        def clear(_sid, d):
            return min(d.left, d.top, GRID - d.right, GRID - d.bottom) >= 1.5

        self.assertEqual(self.bad(clear), {})

    def test_copies_of_one_drawing_are_the_same_shape(self):
        # Whatever canvas a file declares.
        for sid, path, d in self.files:
            one = self.by_id[sid]
            for a, b in zip(d.box + d.off, one.box + one.off, strict=True):
                self.assertAlmostEqual(a, b, delta=ROUNDING, msg=path.name)

    def test_plus_and_minus_are_a_pair(self):
        plus, minus = self.by_id["c-plus"], self.by_id["b-minus"]
        self.assertAlmostEqual(plus.box[0], minus.box[0], delta=NEAR)
        self.assertAlmostEqual(minus.box[1], 2, delta=NEAR)
        # Drawn side by side by name with no size, so one default size each.
        for a, b in (
            ("add_old", "remove_old"),  # the zoom bubble
            ("zoom_plus_menu_refresh_old", "zoom_minus_menu_refresh_old"),  # the menu
        ):
            sizes = {
                d.canvas
                for _s, p, d in self.files
                if p.stem in (a, b) and "chrome/app" in p.as_posix()
            }
            self.assertEqual(sizes, {16}, (a, b))

    def test_the_four_chevrons_are_one_drawing(self):
        right = self.by_id["c-chevron-right"]
        for sid in ("b-chevron-left", "b-chevron-up", "b-chevron-down"):
            d = self.by_id[sid]
            want = right.box if sid == "b-chevron-left" else right.box[::-1]
            for got, expected in zip(d.box, want, strict=True):
                self.assertAlmostEqual(got, expected, delta=NEAR, msg=sid)
            self.assertLess(max(map(abs, d.off)), NEAR, sid)

    def test_the_menu_dots_fall_on_whole_pixels(self):
        # At 20 and at 16, 100%: three equal dots, not one sharp and two smeared.
        dots = self.by_id["c-dots"].circles
        self.assertEqual(len(dots), 3)
        for size in (16, 20):
            for x, y, _r in dots:
                for v in (x, y):
                    px = v * size / GRID
                    self.assertAlmostEqual(px, round(px), delta=NEAR)

    def test_extension_squares_keep_a_clear_gap(self):
        # 14.5 - 9.5 less one line width leaves 3 units: 2 pixels at 16 and
        # 2.5 at 20. It was 1 unit, which is grey at either size.
        body = icon_map._symbols()["c-ext"]
        self.assertIn("M4 4h5.5v5.5H4z", body)
        self.assertIn("M14.5 4H20v5.5h-5.5z", body)

    def test_the_reader_is_the_open_book_and_fits_the_row(self):
        # Chromium's was 18 wide at 20 beside icons of 13 to 15.
        d = self.by_id["b-reader"]
        self.assertLessEqual(d.box[0] * 20 / GRID, 15 + NEAR)
        self.assertEqual(SID_OF["menu_book"], "b-reader")
        button = (
            CHROMIUM_SRC / "chrome/browser/ui/views/toolbar/boring_reader_button.cc"
        )
        self.assertIn(
            "SetVectorIcon(kMenuBookIcon)", button.read_text(encoding="utf-8")
        )


class CommittedFilesTest(unittest.TestCase):
    """The committed files are the generator's, checked without its tree."""

    def test_icon_files_come_from_the_svg(self):
        # test_icon_map.py does this against Chromium's own files, which says
        # whether the canvas is right too; here the canvas is taken as given.
        symbols = icon_map._symbols()
        for sid, path, text in drawn():
            canvas = int(re.search(r"CANVAS_DIMENSIONS, (\d+)", text).group(1))
            want = svg_to_icon.convert_symbol(
                symbols[sid], path.stem, canvas, "FLIPS_IN_RTL" in text
            )
            self.assertEqual(text, want, path.name)

    def test_web_icons_come_from_the_svg(self):
        symbols = icon_map._symbols()
        folder = CHROMIUM_SRC / icon_map.WEB_ICON_DIR
        for name, (sid, size) in icon_map.WEB_ICONS.items():
            text = (folder / (name + ".svg")).read_text(encoding="utf-8")
            self.assertEqual(text, icon_map.web_icon(symbols[sid], size), name)
        # Nothing in the folder is drawn by hand.
        self.assertEqual(
            sorted(p.stem for p in folder.glob("*.svg")), sorted(icon_map.WEB_ICONS)
        )

    def test_the_results_magnifier_is_the_fields(self):
        # The field draws search_chrome_refresh_old.icon, a search row right
        # under it the page's search_cr23_old.svg.
        self.assertEqual(SID_OF["search_chrome_refresh_old"], "c-find")
        for name in ("search_cr23", "search_cr23_old", "boring_bar_find"):
            self.assertEqual(icon_map.WEB_ICONS[name][0], "c-find")


if __name__ == "__main__":
    unittest.main()
