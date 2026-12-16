#!/usr/bin/env python3
"""Is everything in the top rows of our window on one line and the right size?

The measuring half of checks in smoke_toolbar, smoke_shelf, smoke_earlier,
smoke_sidetabs and smoke_tabgroups. A window is read as two things: the boxes
of its controls (UI Automation, by view class, so no name has to be known) and
its pixels (PrintWindow of our own window). Nothing is sent as input.

Everything but read_window() and controls_of() is arithmetic on those two, so
the unit tests run it on drawn pictures.

The tab strip is 41 DIP: 6 above the tabs, 34 of tab body, 1 hidden under the
toolbar. Its middle line is the body's, 23 DIP down. The limits are for a
window at 100%, which is what the smokes open.
"""

from collections import Counter

BODY_TOP = 6
BODY_BOTTOM = 40
MIDDLE = (BODY_TOP + BODY_BOTTOM) / 2
# How far a tab's painted body is from each side of its view: its foot.
FOOT = 12
# The views these checks look for.
TOGGLE = "BoringShelfToggle"
LINE = "Separator"
TAB = "Tab"
HEADER = "TabGroupHeader"
CLOSE = "TabCloseButton"
NEW_TAB = "TabStripControlButton"
CHIP = "BoringEarlierChip"
WINDOW_BUTTON = "WindowsCaptionButton"
MENU = "BrowserAppMenuButton"
BOOKMARK = "BookmarkButton"
FOLDER = "BookmarkFolderButton"


def far(a, b, tol):
    return any(abs(x - y) > tol for x, y in zip(a, b, strict=True))


def ink_box(rows, box, tol=32, ground=None):
    """(left, top, right, bottom), right and bottom exclusive, of what is
    drawn inside `box`: the pixels unlike `ground`, or unlike the box's
    commonest colour. None when there is nothing."""
    left, top, right, bottom = (round(v) for v in box)
    top, bottom = max(0, top), min(len(rows), bottom)
    left, right = max(0, left), min(len(rows[0]), right)
    if right <= left or bottom <= top:
        return None
    if ground is None:
        plain = Counter(p for y in range(top, bottom) for p in rows[y][left:right])
        ground = plain.most_common(1)[0][0]
    xs, ys = [], []
    for y in range(top, bottom):
        marks = [x for x in range(left, right) if far(rows[y][x], ground, tol)]
        if marks:
            xs += [marks[0], marks[-1]]
            ys.append(y)
    return (min(xs), ys[0], max(xs) + 1, ys[-1] + 1) if ys else None


def inset(box, dip, scale):
    d = dip * scale
    return (box[0] + d, box[1] + d, box[2] - d, box[3] - d)


def middle(box):
    return ((box[0] + box[2]) / 2, (box[1] + box[3]) / 2)


def off_centre(rows, box, scale, edge=3):
    """(right, down): how far in DIP the drawing in a button is from the
    button's middle. The outer `edge` DIP are left out, where a rounded
    ground ends. None when nothing is drawn."""
    ink = ink_box(rows, inset(box, edge, scale))
    if ink is None:
        return None
    (ix, iy), (bx, by) = middle(ink), middle(box)
    return (round((ix - bx) / scale, 2), round((iy - by) / scale, 2))


def ink_size(rows, box, scale, edge=3):
    ink = ink_box(rows, inset(box, edge, scale))
    if ink is None:
        return None
    return (
        round((ink[2] - ink[0]) / scale, 2),
        round((ink[3] - ink[1]) / scale, 2),
    )


def of(controls, cls):
    """The boxes of the shown controls of one view class, left to right."""
    return sorted(
        r for c, _n, r in controls if c == cls and r[2] > r[0] and r[3] > r[1]
    )


def strip_facts(controls, rows, scale):
    """Where things are in the row of top tabs, in DIP. `controls` are
    (view class, name, box in the picture). Keys (None where a thing is not
    shown):
      toggle_icon   the Shelf toggle's drawing off its button's middle
      toggle, shelf_line, chip   their own middles, down from the window's top
      plus          the middle of the New tab button's plus
      lines         (top, bottom) of each line drawn between two tabs
      toggle_to_line, line_to_tab   the gaps round the line after the toggle,
                    up to the first tab's painted body
      tab_to_chip, chip_to_plus     the gaps round the Earlier chip, from the
                    last tab's painted body to the New tab button
      chip_word     the middle of the chip's capital E
      close         the X's width and its place off its button's middle"""
    top = min((r[1] for r in of(controls, TAB)), default=0)

    def down(y):
        return round((y - top) / scale, 2)

    facts = dict.fromkeys(
        (
            "toggle_icon",
            "toggle",
            "shelf_line",
            "plus",
            "toggle_to_line",
            "line_to_tab",
            "chip",
            "chip_word",
            "tab_to_chip",
            "chip_to_plus",
            "close",
        )
    )
    tabs = of(controls, TAB)
    toggle = next(iter(of(controls, TOGGLE)), None)
    plus = next(iter(of(controls, NEW_TAB)), None)
    chip = next(iter(of(controls, CHIP)), None)
    if toggle:
        facts["toggle"] = down(middle(toggle)[1])
        facts["toggle_icon"] = off_centre(rows, toggle, scale)
        # The only separator in the row is the one after the toggle.
        line = next(
            (r for r in of(controls, LINE) if r[0] >= toggle[2] and r[1] < 40 * scale),
            None,
        )
        if line:
            facts["shelf_line"] = down(middle(line)[1])
            facts["toggle_to_line"] = round((line[0] - toggle[2]) / scale, 2)
            headers = of(controls, HEADER)
            if tabs and not (headers and headers[0] < tabs[0]):
                body = tabs[0][0] + FOOT * scale
                facts["line_to_tab"] = round((body - line[2]) / scale, 2)
    if plus:
        # Its view is as tall as the strip and its last DIP is the toolbar's.
        x0, y0, x1, y1 = inset(plus, 4, scale)
        ink = ink_box(rows, (x0, y0, x1, y1))
        facts["plus"] = down(middle(ink)[1]) if ink else None
    if chip:
        facts["chip"] = down(middle(chip)[1])
        if tabs:
            facts["tab_to_chip"] = round(
                (chip[0] - tabs[-1][2] + FOOT * scale) / scale, 2
            )
        if plus:
            facts["chip_to_plus"] = round((plus[0] - chip[2]) / scale, 2)
        # A 1 DIP edge, 10 of padding, the 13 DIP clock and 7 of gap come
        # before the word, so its E is 31 in and about 6 wide.
        x, y0, _x1, y1 = inset(chip, 3, scale)
        e = ink_box(rows, (x + 27 * scale, y0, x + 34 * scale, y1))
        facts["chip_word"] = down(middle(e)[1]) if e else None
    crosses = of(controls, CLOSE)
    if crosses:
        size, off = (
            ink_size(rows, crosses[0], scale),
            off_centre(rows, crosses[0], scale),
        )
        facts["close"] = (size[0], *off) if size else None
    facts["lines"] = [
        found for tab in tabs[:-1] if (found := line_between(rows, tab, top, scale))
    ]
    return facts


def line_between(rows, left_tab, top, scale):
    """(top, bottom) in DIP of the short line after a tab, or None when there
    is none (it or the next tab is open, or in a group). The gap between two
    bodies is 6 DIP with the line in its middle. An open tab's foot and a
    group's band reach into the gap too, but are shorter or much taller."""
    x = round(left_tab[2] - FOOT * scale + 3 * scale)
    y0, y1 = round(top + 3 * scale), round(top + (BODY_BOTTOM - 1) * scale)
    if not 0 <= x < len(rows[0]):
        return None
    ground, start = rows[y0][x], None
    for y in range(y0, y1 + 1):
        drawn = y < y1 and far(rows[y][x], ground, 6)
        if drawn and start is None:
            start = y
        elif not drawn and start is not None:
            if 12 * scale <= y - start <= 20 * scale:
                return (round((start - top) / scale, 2), round((y - top) / scale, 2))
            start = None
    return None


def strip_ok(facts):
    """{what: holds} for strip_facts, for the things that are shown. Half a
    pixel can not be drawn, so a middle may be up to 0.75 DIP out; the faults
    these are here for were 1.5 DIP and more."""
    out = {}

    def near(key, want, tol):
        if facts[key] is not None:
            out[f"{key} is {want}"] = abs(facts[key] - want) <= tol

    if facts["toggle_icon"]:
        out["the Shelf icon is in the middle of its button"] = (
            max(abs(v) for v in facts["toggle_icon"]) <= 0.75
        )
    for key in ("toggle", "shelf_line", "plus", "chip"):
        near(key, MIDDLE, 0.75)
    near("chip_word", MIDDLE - 0.5, 0.8)
    for key in ("toggle_to_line", "line_to_tab", "tab_to_chip"):
        near(key, 8, 0.75)
    near("chip_to_plus", 4, 0.75)
    for a, b in facts["lines"]:
        out[f"the line between two tabs is centred, {a} to {b}"] = (
            abs((a + b) / 2 - MIDDLE) <= 0.75 and abs(b - a - 16) <= 1
        )
    if facts["close"]:
        width, right, down = facts["close"]
        out["the X in a tab is small and in the middle of its button"] = (
            6.5 <= width <= 9.05 and abs(right) <= 0.75 and abs(down) <= 0.75
        )
    return out


def band_stub(rows, tint_rgb, scale, tol=4):
    """Is a short line stuck to the start of a group's band? Looks at the 3
    DIP before the band's first pixel, against the strip just before them.
    None when no band is found."""
    y = round(20 * scale)
    start = next((x for x, p in enumerate(rows[y]) if not far(p, tint_rgb, tol)), None)
    if start is None or start < 8 * scale:
        return None
    plain = rows[y][start - round(6 * scale)]
    return any(
        far(rows[row][x], plain, 6)
        for row in range(round(13 * scale), round(30 * scale))
        for x in range(start - round(3 * scale), start - 1)
    )


def bookmark_facts(controls, rows, scale):
    """The bookmarks bar, in DIP: the All bookmarks ribbon's height, and how
    far into a site's button and a folder's button their names start."""

    def parts(box):
        """Ink columns in a button, joined over gaps under 4 DIP: its icon,
        then its name."""
        x0, y0, x1, y1 = (round(v) for v in inset(box, 2, scale))
        plain = Counter(p for y in range(y0, y1) for p in rows[y][x0:x1])
        ground = plain.most_common(1)[0][0]
        found = []
        for x in range(x0, x1):
            if any(far(rows[y][x], ground, 32) for y in range(y0, y1)):
                if found and x - found[-1][1] <= 4 * scale:
                    found[-1][1] = x + 1
                else:
                    found.append([x, x + 1])
        return found, (y0, y1), ground

    def name_start(box):
        found = parts(box)[0]
        return round((found[1][0] - box[0]) / scale, 2) if len(found) > 1 else None

    sites, folders = of(controls, BOOKMARK), of(controls, FOLDER)
    facts = {"ribbon": None, "site_name": None, "folder_name": None}
    if folders:
        last = folders[-1]  # All bookmarks, at the far end
        found, (y0, y1), ground = parts(last)
        if found:
            ink = ink_box(rows, (found[0][0], y0, found[0][1], y1), ground=ground)
            facts["ribbon"] = round((ink[3] - ink[1]) / scale, 2) if ink else None
    if sites:
        facts["site_name"] = name_start(sites[0])
    if len(folders) > 1:
        facts["folder_name"] = name_start(folders[0])
    return facts


def window_buttons_off(controls, rows, scale):
    """With side tabs the window buttons share the toolbar's row: how far in
    DIP the Maximize or Restore mark is below the toolbar's own icons. None
    when either is not shown."""
    buttons, menu = of(controls, WINDOW_BUTTON), of(controls, MENU)
    if len(buttons) != 3 or not menu:
        return None
    ink = ink_box(rows, inset(buttons[1], 3, scale))
    if ink is None:
        return None
    return round((middle(ink)[1] - middle(menu[0])[1]) / scale, 2)


# --- our window -------------------------------------------------------------


def ink_runs(rows, box, gap, tol=32):
    """[(left, right)] of what is drawn inside `box`, side by side: things less
    than `gap` apart are one."""
    left, top, right, bottom = (round(v) for v in box)
    ground = Counter(
        p for y in range(top, bottom) for p in rows[y][left:right]
    ).most_common(1)[0][0]
    out = []
    for x in range(left, right):
        if any(far(rows[y][x], ground, tol) for y in range(top, bottom)):
            if out and x - out[-1][1] < gap:
                out[-1][1] = x + 1
            else:
                out.append([x, x + 1])
    return [tuple(r) for r in out]


def controls_of(hwnd, origin):
    """[(view class, name, box)] of every control of our window, boxes in the
    picture's pixels (`origin`: the window's left and top on the screen)."""
    import ctypes
    from ctypes import wintypes

    from smoke_site_panel import Window, _call, oleaut32

    out = []
    with Window(hwnd) as w:
        for name, element in w.items:
            if not element:
                continue
            text, r = ctypes.c_void_p(), wintypes.RECT()
            try:
                _call(element, 30, ctypes.addressof(text))  # get_CurrentClassName
                _call(element, 43, ctypes.addressof(r))  # get_CurrentBoundingRectangle
                cls = ctypes.wstring_at(text.value) if text else ""
            except OSError:
                continue
            finally:
                if text:
                    oleaut32.SysFreeString(text)
            x, y = origin
            out.append((cls, name, (r.left - x, r.top - y, r.right - x, r.bottom - y)))
    return out


def read_window(hwnd, path):
    """(controls, rows, scale) of our window now; its picture is kept at
    `path`."""
    import ctypes

    from capture_native import RECT, grab, user32
    from smoke_tabgroups import read_png

    r = RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    grab(hwnd, str(path))
    rows = read_png(path)[2]
    scale = (user32.GetDpiForWindow(hwnd) or 96) / 96
    return controls_of(hwnd, (r.left, r.top)), rows, scale
