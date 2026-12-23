#!/usr/bin/env python3
"""Smoke test: side tabs in the Shelf (ledger item 14, compiled screen C09).

Runs the real browser with a temp profile under E:\\tmp that already has
vertical_tabs.enabled set (written to its Preferences file, so no input is
sent from the OS). A small local server on 127.0.0.1 serves the pages. UI
Automation on our own window reads names and presses buttons; WebDriver reads
the page's width and counts tabs.

What it asserts (nothing is asserted that was not looked at):
  1. Default: a fresh profile keeps top tabs (no "Open tabs" heading, the
     Shelf toggle is in the tab strip).
  2. Side tabs on: a control named "Show or hide the Shelf", the headings
     "Open tabs" (and no "Pinned" while nothing is pinned), a "New tab" button.
  3. The list is about 248 DIP wide (the page gives up 248 to 272 DIP).
  4. Tab search, the organizer and the other strip buttons are not drawn
     (no control named like "Search tabs").
  5. Pressing the toggle narrows the list to icons (the page gets wider);
     pressing it again widens it.
  6. Pressing "New tab" opens a tab (WebDriver window handles grow by one).
  7. Private window: side tabs, or top tabs, but a working window with its
     toggle. App window: no list.
  8. Captures: PrintWindow of our window with side tabs, light and dark,
     beside C09 (--captures).
  9. "Open tabs" heading: with no group it sits right above the first tab;
     with one group and two loose tabs (made by smoke_tabgroups.py's test
     extension) its top is below the group's last tab and its bottom above
     the first loose tab (UI Automation bounds).
 10. The page in a rounded sheet: with cui-glass-native.patch in the series the
     page stops 8 DIP (6 to 10) short of the client area's right and bottom
     edges; without it, it runs to both. The page's edges come from its own
     pixels (painted magenta after the photograph, read with PrintWindow).
     With the sheet only (sheet_facts, check_sheet): the toolbar row is the
     list's colour at its left, middle and window buttons; the sheet (the
     info bar, when WebDriver's automation bar shows, and the page) has four
     rounded corners, the top two on the info bar when there is one;
     nothing but frame colour in the 8 DIP right margin from top to bottom;
     no line above the sheet or between it and the list; the bookmarks bar,
     shown or hidden, is the frame colour. Light and dark, the bookmarks bar
     on and off, no info bar, the list narrowed with its toggle, another
     window in front, maximised (puts the window on a monitor for about two
     seconds). With Chromium's Customize toolbar side panel open the row
     stays the frame colour and the page keeps its corners and 8 DIP below
     (Reading mode's panel did not show in these off-screen test windows,
     top tabs or side, so it is not used);
     split view keeps the row the frame colour with no light strip below
     the pages; a
     private window holds the sheet; a top tabs window keeps its toolbar
     colour and its page runs to the edges. Fullscreen is not run (an off
     screen window does not go fullscreen): the sheet is off there by code.
 11. Ledger 60: side tabs replace the top row. Top tabs at start, switched
     live to side from Settings (chrome.settingsPrivate, as the Tabs row
     writes it) with several tabs open, a second window, back to top, side
     again, then a restart on the same profile: each window shows either
     the side list with no tab in the top 40 DIP band, or the top row with
     no list, never both; no tab is lost; every tab but the open one is
     named once in UI Automation.
 12. Places and sizes (run_places, check_wide, check_narrow), with four
     pinned tabs, a group of two and two loose tabs, from UI Automation
     bounds and our window's own pixels. Wide: the tiles are one width and
     end where the tab rows end; 8 DIP under Pinned, 6 under Open tabs and
     the group's label, 18 between the sections; the label is 22 high; the
     group's line is under the label's leading edge and touches its tabs;
     no line under the Shelf button, which is filled with its icon on its
     middle; the New tab row's plus and shortcut are level with its words.
     Narrow: the group is a filled 32 by 26 chip with its arrow; New tab
     stays at the foot, outlined, with its plus on its middle.
The Earlier section is checked by smoke_earlier.py (scenario_side).

Usage: python boring-core/tools/smoke_sidetabs.py [--out DIR] [--captures DIR]
"""

import argparse
import json
import os
import sys
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import page_checks
import strip_checks
from capture_native import frame_window, grab
from drive import CHROME, Browser
from smoke_local import Checks
from smoke_site_panel import Window

# Chrome's parent: chromedriver, set as each Browser starts.
DRIVER_PID = [None]

TOGGLE = "Show or hide the Shelf"
NEW_TAB = "New tab"
OPEN_HEADING = "Open tabs"
PINNED_HEADING = "Pinned"
LIST_WIDTH = 248
# The page is measured by its exact colour (magenta). A display colour
# profile shifts page colours, so every browser here draws in sRGB.
SRGB = "--force-color-profile=srgb"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        title = self.path.strip("/") or "Home"
        body = f"<!doctype html><title>{title}</title><p>{title}</p>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def side_tabs_state(names):
    """What the names on our window say about the side tabs list: a dict of
    facts. Pure, so it is tested without a browser."""
    have = set(names)
    return {
        "toggle": TOGGLE in have,
        "open_heading": OPEN_HEADING in have,
        "pinned_heading": PINNED_HEADING in have,
        "new_tab": NEW_TAB in have,
        "tab_search": any("search tabs" in n.lower() for n in have),
    }


def width_taken(b):
    """DIP the page gives up beside the list: the window's outer width minus
    the page's inner width."""
    outer, inner = b.run("return [window.outerWidth, window.innerWidth]")
    return outer - inner


def names_of(under):
    with Window(frame_window(CHROME, under=under)) as w:
        return w.names()


def shortcut_of(under, name):
    """The UI Automation AcceleratorKey of the first control named `name`.
    The shortcut a button draws is inside the button, so it is not a name of
    its own; the button carries it as its key shortcut."""
    import ctypes

    from smoke_site_panel import _call, oleaut32
    found = None
    with Window(frame_window(CHROME, under=under)) as w:
        for text, element in w.items:
            if text != name or not element:
                continue
            key = ctypes.c_void_p()
            try:
                _call(element, 24, ctypes.addressof(key))  # get_CurrentAcceleratorKey
                found = ctypes.wstring_at(key.value) if key else ""
            except OSError:
                found = ""
            finally:
                if key:
                    oleaut32.SysFreeString(key)
            if found:
                return found
    return found


def rects_of(under):
    """[(name, (left, top, right, bottom))] of every named control on our
    window, in screen pixels, read through UI Automation."""
    import ctypes
    from ctypes import wintypes

    from smoke_site_panel import _call  # noqa: PLC0415

    out = []
    with Window(frame_window(CHROME, under=under)) as w:
        for text, element in w.items:
            if not (element and text):
                continue
            r = wintypes.RECT()
            _call(element, 43, ctypes.addressof(r))  # get_CurrentBoundingRectangle
            out.append((text, (r.left, r.top, r.right, r.bottom)))
    return out


def buttons_off(under, out, name):
    """How far in DIP the Maximize or Restore mark is below the middle of
    the toolbar's menu button, or None."""
    hwnd = frame_window(CHROME, under=under)
    return strip_checks.window_buttons_off(*strip_checks.read_window(hwnd, Path(out) / name))


def first_rect(rects, wanted):
    """The first non-empty rectangle whose name `wanted` accepts, or None."""
    for text, r in rects:
        if wanted(text) and r[2] > r[0] and r[3] > r[1]:
            return r
    return None


SERIES = Path(__file__).resolve().parents[1] / "patches" / "series"


def sheet_expected():
    """The page sits in a rounded sheet with side tabs while
    cui-glass-native.patch (which holds the folded cui-sheet hunks) is in the
    series."""
    try:
        names = [ln.strip() for ln in SERIES.read_text(encoding="utf-8").splitlines()]
    except OSError:
        return False
    return "cui-glass-native.patch" in names or "cui-sheet.patch" in names


def sheet_state(page, client, scale):
    """Screen C09's sheet from two screen rectangles (left, top, right,
    bottom): the page and our window's client area. "sheet" when the page
    stops 6 to 10 DIP short of the client's right and bottom edges (drawn 8),
    "flush" when it runs to both edges, else "other". Pure."""
    if not (page and client and scale):
        return "other", None
    right = (client[2] - page[2]) / scale
    bottom = (client[3] - page[3]) / scale
    gaps = (round(right, 1), round(bottom, 1))
    if 6 <= right <= 10 and 6 <= bottom <= 10:
        return "sheet", gaps
    if abs(right) <= 1.5 and abs(bottom) <= 1.5:
        return "flush", gaps
    return "other", gaps


def page_and_client(under, title):
    """The page's rectangle (the largest control named `title`: the tab has
    the same name but is small) and the client rectangle of our window, in
    screen pixels, and the window's scale."""
    import ctypes
    from ctypes import wintypes

    hwnd = frame_window(CHROME, under=under)
    user32 = ctypes.windll.user32
    rc = wintypes.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rc))
    origin = wintypes.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(origin))
    client = (origin.x, origin.y, origin.x + rc.right, origin.y + rc.bottom)
    scale = (user32.GetDpiForWindow(hwnd) or 96) / 96
    named = [r for text, r in rects_of(under) if text == title and r[2] > r[0] and r[3] > r[1]]
    page = max(named, key=lambda r: (r[2] - r[0]) * (r[3] - r[1]), default=None)
    return page, client, scale


MAGENTA = (255, 0, 255)
PAINT_PAGE_JS = (
    "document.documentElement.style.background = '#ff00ff';"
    "document.body.style.background = '#ff00ff';"
    "document.body.style.color = '#ff00ff';"
    "return [innerWidth, innerHeight];"
)


def _print_window(hwnd):
    """(width, height, BGRA bytes, window rect) of our window, drawn by
    PrintWindow (our window only, never a screen grab)."""
    import ctypes

    from capture_native import BITMAPINFOHEADER, RECT, gdi32, user32  # noqa: PLC0415

    r = RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(r))
    w, h = r.right - r.left, r.bottom - r.top
    screen = user32.GetDC(0)
    mem = gdi32.CreateCompatibleDC(screen)
    bmp = gdi32.CreateCompatibleBitmap(screen, w, h)
    gdi32.SelectObject(mem, bmp)
    user32.PrintWindow(hwnd, mem, 2)
    info = BITMAPINFOHEADER()
    info.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    info.biWidth, info.biHeight, info.biPlanes, info.biBitCount = w, -h, 1, 32
    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(mem, bmp, 0, h, buf, ctypes.byref(info), 0)
    gdi32.DeleteObject(bmp)
    gdi32.DeleteDC(mem)
    user32.ReleaseDC(0, screen)
    return w, h, bytes(buf), (r.left, r.top, r.right, r.bottom)


def colour_box(w, h, bgra, colour):
    """(left, top, right, bottom) of the pixels exactly `colour` (RGB), right
    and bottom exclusive, or None. Pure."""
    want = bytes((colour[2], colour[1], colour[0]))
    xs, ys = [], []
    for y in range(0, h):
        row = bgra[y * w * 4:(y + 1) * w * 4]
        first = last = None
        for x in range(w):
            if row[x * 4:x * 4 + 3] == want:
                if first is None:
                    first = x
                last = x
        if first is not None:
            xs += [first, last]
            ys.append(y)
    if not ys:
        return None
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


def rounded_corners(w, bgra, box, colour, inset):
    """How many of the box's four corner pixels are NOT `colour` while the
    pixels `inset` inside along both edges are: 4 means four rounded
    corners. Pure."""
    want = bytes((colour[2], colour[1], colour[0]))

    def at(x, y):
        return bgra[(y * w + x) * 4:(y * w + x) * 4 + 3] == want

    left, top, right, bottom = box[0], box[1], box[2] - 1, box[3] - 1
    count = 0
    for cx, cy, dx, dy in ((left, top, 1, 1), (right, top, -1, 1), (left, bottom, 1, -1), (right, bottom, -1, -1)):
        if not at(cx, cy) and at(cx + dx * inset, cy) and at(cx, cy + dy * inset):
            count += 1
    return count


def _wait_painted(under, b, *, paint=True, ms=200, hwnd=None, timeout=5.0):
    """Paint the active page magenta (when `paint` is true) and return
    `(hwnd, w, h, bgra, wr, box)` once PrintWindow sees magenta pixels."""
    if paint and b is not None:
        b.run(PAINT_PAGE_JS)
        draw_again(b, ms=ms)
    hwnd = hwnd or frame_window(CHROME, under=under)
    deadline = time.monotonic() + timeout
    while True:
        w, h, bgra, wr = _print_window(hwnd)
        box = colour_box(w, h, bgra, MAGENTA)
        if box or time.monotonic() >= deadline:
            return hwnd, w, h, bgra, wr, box
        time.sleep(0.1)


def page_from_pixels(under, b):
    """The page's rectangle on screen, found by painting it magenta and
    reading our window's own pixels, plus the window's client rectangle,
    scale and the number of rounded corners."""
    import ctypes
    from ctypes import wintypes

    hwnd, w, h, bgra, wr, box = _wait_painted(under, b, paint=True)
    user32 = ctypes.windll.user32
    rc = wintypes.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rc))
    origin = wintypes.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(origin))
    client = (origin.x, origin.y, origin.x + rc.right, origin.y + rc.bottom)
    scale = (user32.GetDpiForWindow(hwnd) or 96) / 96
    if not box:
        return None, client, scale, 0
    page = (wr[0] + box[0], wr[1] + box[1], wr[0] + box[2], wr[1] + box[3])
    return page, client, scale, rounded_corners(w, bgra, box, MAGENTA, max(4, round(6 * scale)))


def pixel(w, bgra, x, y):
    """RGB of one pixel of a PrintWindow bitmap. Pure."""
    i = (y * w + x) * 4
    return (bgra[i + 2], bgra[i + 1], bgra[i])


def near(a, b, tol=4):
    """Two RGB colours within `tol` on every channel. Pure."""
    return bool(a and b) and all(abs(p - q) <= tol for p, q in zip(a, b, strict=False))


def is_dip(px, dip, scale):
    """A length of `px` pixels is `dip` DIP. The pixel and a half is for the
    two edges, which round to whole pixels at 125 and 150 %. Pure."""
    return abs(px - dip * scale) <= 1.5


def solid_box(w, bgra, area, colour, run=8, tol=6):
    """(left, top, right, bottom) of the block of `colour` in `area` (the same
    four, in the bitmap): every row with `run` such pixels side by side, from
    the first such row down to the last one before a row without, and from
    their first to their last pixel of the colour. None when there is none.
    Pure."""
    left = top = right = bottom = None
    for y in range(area[1], area[3]):
        hits = [near(pixel(w, bgra, x, y), colour, tol) for x in range(area[0], area[2])]
        together = best = 0
        for hit in hits:
            together = together + 1 if hit else 0
            best = max(best, together)
        if best < run:
            if top is not None:
                break
            continue
        first = area[0] + hits.index(True)
        last = area[2] - 1 - hits[::-1].index(True)
        top = y if top is None else top
        bottom = y + 1
        left = first if left is None else min(left, first)
        right = last + 1 if right is None else max(right, last + 1)
    return None if top is None else (left, top, right, bottom)


def ink_box(w, bgra, area, tol=40):
    """(left, top, right, bottom) of what is drawn in `area`: the pixels more
    than `tol` away, on some channel, from the colour most of it has. None
    when nothing is. Pure."""
    pixels = {(x, y): pixel(w, bgra, x, y)
              for y in range(area[1], area[3]) for x in range(area[0], area[2])}
    if not pixels:
        return None
    ground = Counter(pixels.values()).most_common(1)[0][0]
    drawn = [at for at, c in pixels.items() if not near(c, ground, tol)]
    if not drawn:
        return None
    xs, ys = [x for x, _ in drawn], [y for _, y in drawn]
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


def off_middle(box, around):
    """(right, down) pixels from the middle of `around` to the middle of
    `box`. Pure."""
    return ((box[0] + box[2] - around[0] - around[2]) / 2,
            (box[1] + box[3] - around[1] - around[3]) / 2)


def inset(box, px):
    return (box[0] + px, box[1] + px, box[2] - px, box[3] - px)


def sheet_facts(w, bgra, ox, oy, cw, ch, scale, page):
    """What screen C09's look comes to in one PrintWindow bitmap of our
    window. `ox, oy, cw, ch`: the client area inside the bitmap; `page`:
    the page's box (left, top, right, bottom exclusive) in the bitmap, found
    by its magenta. The frame colour is read from the list, 4 DIP in from
    the window's left edge, half way down. Pure, so it is tested without a
    browser. Keys:
      list, row (three toolbar row samples 3 DIP below the top: just right
      of the list, the middle, inside the window-button block), row_ok;
      sheet (left, top, right, bottom of info bars + page: the page box
      grown upward to the first frame-colour pixel), infobar (the sheet
      starts above the page); corners (how many of the sheet's four corners
      are rounded: the corner pixel is frame colour while 12 DIP in along
      both edges is not); gaps (right, bottom DIP to the client's edges);
      top_dip (the sheet's top below the client's top); bar_ok (when a
      bar sits above the sheet, 6 DIP above the sheet at three quarters
      across is frame colour); margin_bad (first y, in DIP, in the 8 DIP
      margin column 4 DIP from the right edge that is not frame colour, or
      None); top_line / left_line (any pixel on the row just above the sheet
      / the column just left of it that is not frame colour: a hairline or
      a square corner)."""
    s = scale
    d = lambda v: max(1, round(v * s))  # noqa: E731
    frame = pixel(w, bgra, ox + d(4), oy + ch // 2)
    left, top, right, bottom = page
    row_y = oy + d(3)
    xs = (left + d(4), (left + right) // 2, ox + cw - d(70))
    row = [pixel(w, bgra, x, row_y) for x in xs]
    probe = left + d(30)
    sheet_top = top
    while sheet_top - 1 > oy and not near(pixel(w, bgra, probe, sheet_top - 1), frame):
        sheet_top -= 1
    sheet = (left, sheet_top, right, bottom)

    def inside(x, y):
        return not near(pixel(w, bgra, x, y), frame)

    corners = 0
    corner_map = ""
    i = d(12)
    for cx, cy, dx, dy in ((left, sheet_top, 1, 1), (right - 1, sheet_top, -1, 1),
                           (left, bottom - 1, 1, -1), (right - 1, bottom - 1, -1, -1)):
        if not inside(cx, cy) and inside(cx + dx * i, cy) and inside(cx, cy + dy * i):
            corners += 1
            corner_map += "R"
        else:
            corner_map += "S"
    margin_bad = None
    mx = ox + cw - d(4)
    # From 12 DIP down: the window's own rounded corner sits above that.
    for y in range(oy + d(12), oy + ch - d(14)):
        if not near(pixel(w, bgra, mx, y), frame):
            margin_bad = round((y - oy) / s, 1)
            break
    # A hairline on the sheet's top is taken into the sheet by the scan
    # above; it shows as a top row unlike the rows just below it.
    middle = range(left + d(12), right - d(12), 3)
    top_line = (sheet_top > oy + 1 and any(
        not near(pixel(w, bgra, x, sheet_top - 1), frame) for x in middle)) or all(
        not near(pixel(w, bgra, x, sheet_top), pixel(w, bgra, x, sheet_top + 2)) for x in middle)
    left_line = any(not near(pixel(w, bgra, left - 1, y), frame)
                    for y in range(sheet_top + d(12), bottom - d(12), 3))
    top_dip = round((sheet_top - oy) / s, 1)
    bar_ok = near(pixel(w, bgra, left + (right - left) * 3 // 4, sheet_top - d(6)), frame)
    return {
        "list": frame, "row": row, "row_ok": all(near(c, frame) for c in row),
        "sheet": sheet, "infobar": sheet_top < top, "corners": corners,
        # Top left, top right, bottom left, bottom right: R rounded, S not.
        "corner_map": corner_map,
        "gaps": (round((ox + cw - right) / s, 1), round((oy + ch - bottom) / s, 1)),
        "top_dip": top_dip, "bar_ok": bar_ok, "margin_bad": margin_bad,
        "top_line": top_line, "left_line": left_line,
    }


def look_of(under, b=None, paint=True, hwnd=None):
    """sheet_facts of our window now (`hwnd`, else the biggest window of
    ours), the page painted magenta first."""
    import ctypes
    from ctypes import wintypes

    hwnd, w, _h, bgra, wr, box = _wait_painted(under, b, paint=paint, hwnd=hwnd)
    user32 = ctypes.windll.user32
    rc = wintypes.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rc))
    origin = wintypes.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(origin))
    scale = (user32.GetDpiForWindow(hwnd) or 96) / 96
    if not box:
        return None
    return sheet_facts(w, bgra, origin.x - wr[0], origin.y - wr[1], rc.right, rc.bottom, scale, box)


def check_sheet(checks, label, f, infobar=None, bar=None):
    """Assert the sheet of screen C09 (T1 to T4) from sheet_facts."""
    if f is None:
        checks(f"{label}: the page was found by its pixels", False, "no magenta")
        return
    checks(f"{label}: the toolbar row is the list's colour (left, middle, window buttons)",
           f["row_ok"], f"list {f['list']} row {f['row']}")
    checks(f"{label}: the sheet stops 8 DIP short of the right and bottom edges",
           all(6 <= g <= 10 for g in f["gaps"]), f"gaps {f['gaps']}")
    checks(f"{label}: the sheet has four rounded corners", f["corners"] == 4,
           f"{f['corner_map']} (top left, top right, bottom left, bottom right); sheet {f['sheet']}")
    checks(f"{label}: nothing but the frame colour in the right margin, top to bottom",
           f["margin_bad"] is None, f"first other pixel at {f['margin_bad']} DIP")
    checks(f"{label}: no line or square corner above the sheet", not f["top_line"], str(f["sheet"]))
    checks(f"{label}: no line between the list and the sheet", not f["left_line"], str(f["sheet"]))
    if infobar is not None:
        checks(f"{label}: the info bar is {'in' if infobar else 'not in'} the sheet",
               f["infobar"] == infobar, str(f["sheet"]))
    if bar is not None:
        # Toolbar 50 DIP; the bookmarks bar adds about 28 below it.
        has_bar = f["top_dip"] >= 70
        checks(f"{label}: the bookmarks bar is {'shown' if bar else 'hidden'} above the sheet",
               has_bar == bar, f"sheet top {f['top_dip']} DIP")
        if bar:
            checks(f"{label}: the bookmarks bar is the frame colour", f["bar_ok"], str(f["list"]))


def cdp(b, cmd, params):
    return b._req("POST", f"/session/{b.sid}/goog/cdp/execute", {"cmd": cmd, "params": params})


def top_row_tabs(rects, titles, client, scale):
    """Tabs named in `titles` that sit in a horizontal tab strip: in the top
    band of the client area (their top within 40 DIP of it) and wider than
    tall. Pure."""
    out = []
    for text, r in rects:
        if not any(text.startswith(t) for t in titles):
            continue
        if r[2] <= r[0] or r[3] <= r[1]:
            continue
        if r[1] - client[1] < 40 * scale and (r[2] - r[0]) > 2 * (r[3] - r[1]):
            out.append((text, r))
    return out


def heading_between(heading, above, below):
    """Screen C09: the "Open tabs" heading's top is at or below the bottom of
    the tab above it, and its bottom at or above the top of the tab below.
    Pure, so it is tested without a browser."""
    if not (heading and below):
        return False
    if above and heading[1] < above[3]:
        return False
    return heading[3] <= below[1]


def press(under, name):
    with Window(frame_window(CHROME, under=under)) as w:
        return w.press(lambda text: text == name)


def wait_for(fn, timeout=15.0, step=0.1):
    deadline = time.monotonic() + timeout
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(step)
        value = fn()
    return value


def wait_stable(fn, timeout=4.0, step=0.1, hits=2):
    """Poll `fn` until it returns the same value `hits` consecutive times."""
    deadline = time.monotonic() + timeout
    last = fn()
    same = 1
    while same < hits and time.monotonic() < deadline:
        time.sleep(step)
        now = fn()
        same = same + 1 if now == last else 1
        last = now
    return last


def wait_doc_ready(b, timeout=10.0):
    return bool(wait_for(lambda: b.run("return document.readyState") == "complete", timeout))


def handles(b):
    return b._req("GET", f"/session/{b.sid}/window/handles")["value"]


def seed_profile(profile, vertical, bookmarks=True, glass=False):
    """A profile with side tabs on, written before the browser starts.
    `bookmarks` False hides the bookmarks bar (it is on by default).
    `glass` defaults to False so PrintWindow opaque-pixel checks read exact
    surface colours without Desktop Acrylic translucency."""
    default = Path(profile) / "Default"
    default.mkdir(parents=True, exist_ok=True)
    prefs = {
        "vertical_tabs": {"enabled": bool(vertical)},
        "boring": {"appearance": {"glass": bool(glass)}},
    }
    if not bookmarks:
        prefs["bookmark_bar"] = {"show_on_all_tabs": False}
    (default / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")


def shoot(out, dark, folder, checks):
    try:
        hwnd = frame_window(CHROME, under=DRIVER_PID[0])
    except (LookupError, RuntimeError, OSError) as e:
        checks("our window to photograph", False, str(e))
        return
    # Tiny DWM settle so the latest frame is present for PrintWindow.
    time.sleep(0.15)
    theme = "dark" if dark else "light"
    path = Path(out) / f"sidetabs-{theme}.png"
    grab(hwnd, str(path))
    print("saved", path)
    both = page_checks.save_capture(path, "sidetabs", "C09", dark=dark, folder=folder, label="c09-sidetabs")
    if both:
        print("saved", both)


def run_main(port, out, captures, dark, checks, full):
    theme = "dark" if dark else "light"
    base = f"http://127.0.0.1:{port}"
    args = ["--window-size=1280,800", SRGB]
    if dark:
        args.append("--force-dark-mode")
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        with Browser(headful=True, user_data_dir=str(profile), args=args) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            b.get(base + "/")
            for n in range(3):
                want_count = len(handles(b)) + 1
                b.run("window.open(arguments[0])", [f"{base}/Page{n}"])
                wait_for(lambda c=want_count: len(handles(b)) >= c, 10)
            # Measure in the tab a person sees: WebDriver stays on the first
            # tab, which window.open sent to the background, and a background
            # tab is not resized when the list narrows. Switching to a tab
            # makes it the active one.
            b._req("POST", f"/session/{b.sid}/window", {"handle": handles(b)[-1]})
            wait_doc_ready(b, 10)
            under = DRIVER_PID[0]
            # 2. The list and its parts.
            ready = wait_for(lambda: TOGGLE in names_of(under), 20)
            state = side_tabs_state(names_of(under))
            checks(f"{theme}: a control named {TOGGLE}", bool(ready), str(state))
            checks(f"{theme}: Open tabs heading", state["open_heading"], str(state))
            checks(f"{theme}: no Pinned heading while nothing is pinned", not state["pinned_heading"], str(state))
            checks(f"{theme}: a New tab button", state["new_tab"], str(state))
            # WebDriver's automation bar names the product, never Chrome.
            bar_names = [n for n in names_of(under) if "automated test software" in n]
            checks(f"{theme}: the automation bar says Boring Browser",
                   bool(bar_names) and all(n.startswith("Boring Browser is being controlled")
                                           for n in bar_names), str(bar_names))
            # Screen C09: the New tab row shows its shortcut at the right.
            key = shortcut_of(under, NEW_TAB)
            checks(f"{theme}: the New tab row shows Ctrl+T", key == "Ctrl+T", repr(key))
            # With no group the Open tabs heading sits right above the first
            # loose tab (below Pinned when there is one).
            rects = rects_of(under)
            head = first_rect(rects, lambda t: t == OPEN_HEADING)
            first_tab = first_rect(rects, lambda t: t.startswith("Home"))
            checks(f"{theme}: with no group, Open tabs sits right above the first tab",
                   heading_between(head, None, first_tab) and first_tab[1] - head[3] <= 24,
                   f"heading {head}, first tab {first_tab}")
            # 4. The strip's other buttons are gone.
            checks(f"{theme}: no tab search button in the list", not state["tab_search"], str(state))
            # 3. Width.
            taken = width_taken(b)
            checks(f"{theme}: the page gives up about {LIST_WIDTH} DIP",
                   LIST_WIDTH <= taken <= LIST_WIDTH + 24, str(taken))
            # The page in a rounded sheet (cui-glass-native.patch): 8 DIP of frame
            # to its right and below; without the patch it runs to the edges.
            # The page's own pixels (painted magenta for the measure, after
            # the photograph) give its edges; UI Automation has no page box.
            # WebDriver's automation bar is an info bar: here the sheet is the
            # info bar and the page, the top corners on the info bar.
            shoot(out, dark, captures, checks)
            want = "sheet" if sheet_expected() else "flush"
            page, client, scale, corners = page_from_pixels(under, b)
            got, gaps = sheet_state(page, client, scale)
            checks(f"{theme}: the page is {'in a sheet' if want == 'sheet' else 'flush'}"
                   " (series has cui-glass-native.patch: " + str(want == "sheet") + ")",
                   got == want, f"right, bottom gap DIP {gaps}; page {page}; client {client}")
            if want == "sheet":
                check_sheet(checks, f"{theme}, info bar", look_of(under, b, paint=False), infobar=True, bar=True)
            # The window buttons share the toolbar's row and its middle line.
            off = buttons_off(under, out, f"sidetabs-buttons-{theme}.png")
            checks(f"{theme}: the window buttons are on the toolbar icons' line",
                   off is not None and abs(off) <= 0.75, f"{off} DIP lower")
            if not full:
                return
            # 5. The toggle narrows the list and widens it again.
            press(under, TOGGLE)
            narrow = wait_for(lambda: width_taken(b) < LIST_WIDTH - 40, 8)
            checks("the toggle narrows the list to icons", bool(narrow), str(width_taken(b)))
            if sheet_expected():
                # T10: the sheet holds beside the narrow list. The page is
                # drawn again first, so it is measured where the narrowing
                # left it, not mid-way.
                wait_stable(lambda: width_taken(b), timeout=4.0)
                b.run("location.reload()")
                wait_doc_ready(b, 10)
                draw_again(b, ms=250)
                grab(frame_window(CHROME, under=under), str(Path(out) / f"sidetabs-collapsed-{theme}.png"))
                check_sheet(checks, "list narrowed", look_of(under, b), infobar=True, bar=True)
            press(under, TOGGLE)
            wide = wait_for(lambda: width_taken(b) >= LIST_WIDTH, 8)
            checks("the toggle widens it again", bool(wide), str(width_taken(b)))
            if not sheet_expected():
                # Without the sheet there is no margin to keep when maximised,
                # and nothing to put on a monitor.
                run_new_tab(b, under, checks)
                return
            # Fullscreen (no sheet, the page fills the screen) is proved by the
            # code path, not here: an off-screen window does not go
            # fullscreen, and this test puts no window on a monitor for it.
            # Maximised: the sheet keeps its 8 DIP and corners. This puts the
            # window on a monitor for about two seconds.
            rect = b._req("GET", f"/session/{b.sid}/window/rect")["value"]
            try:
                b._req("POST", f"/session/{b.sid}/window/maximize", {})
                wait_for(
                    lambda: b._req("GET", f"/session/{b.sid}/window/rect")["value"]["width"] != rect["width"],
                    5.0,
                )
                wait_stable(lambda: b._req("GET", f"/session/{b.sid}/window/rect")["value"], timeout=3.0)
                b.run("location.reload()")
                wait_doc_ready(b, 10)
                draw_again(b, ms=250)
                grab(frame_window(CHROME, under=under), str(Path(out) / f"sidetabs-maximised-{theme}.png"))
                check_sheet(checks, "maximised", look_of(under, b), infobar=True, bar=True)
                off = buttons_off(under, out, "sidetabs-buttons-maximised.png")
                checks("maximised: the window buttons are on the toolbar icons' line",
                       off is not None and abs(off) <= 0.75, f"{off} DIP lower")
            except RuntimeError as e:
                checks("maximised: WebDriver could maximise the window", False, str(e)[:200])
            b._req("POST", f"/session/{b.sid}/window/rect",
                   {k: rect[k] for k in ("x", "y", "width", "height")})
            wait_for(
                lambda: abs(b._req("GET", f"/session/{b.sid}/window/rect")["value"]["width"] - rect["width"]) <= 4,
                5.0,
            )
            run_new_tab(b, under, checks)


SPLIT_JS = r"""
// cui-sheet: two tabs in one split view, the split in front (Chromium's own
// chrome.tabs.createSplit, as smoke_tabs.py makes one).
window.sceneSplit = async () => {
  await clear();
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const [a, b] = await open(['Left page', 'Right page']);
  const loadDeadline = Date.now() + 5000;
  while (Date.now() < loadDeadline) {
    const [ta, tb] = await Promise.all([chrome.tabs.get(a), chrome.tabs.get(b)]);
    if (ta.status === 'complete' && tb.status === 'complete') break;
    await wait(100);
  }
  const s = await chrome.tabs.createSplit([a, b]);
  await chrome.tabs.update(a, {active: true});
  const splitDeadline = Date.now() + 3000;
  let x, y;
  while (Date.now() < splitDeadline) {
    [x, y] = await Promise.all([chrome.tabs.get(a), chrome.tabs.get(b)]);
    if (x.splitViewId && x.splitViewId === y.splitViewId) break;
    await wait(100);
  }
  return {made: Number.isInteger(s), same: !!x.splitViewId && x.splitViewId === y.splitViewId};
};
"""


def row_and_list(under):
    """(list colour, [toolbar row samples], bitmap facts) of our window
    without touching the page: for states where the page is not one sheet
    (a side panel, split view). Samples 3 DIP below the top, just right of
    the list (found as the first pixel along that row, from 40 DIP in, that
    is not the list's colour 30 DIP down), the middle, the window buttons."""
    import ctypes
    from ctypes import wintypes

    hwnd = frame_window(CHROME, under=under)
    user32 = ctypes.windll.user32
    w, h, bgra, wr = _print_window(hwnd)
    rc = wintypes.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rc))
    origin = wintypes.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(origin))
    s = (user32.GetDpiForWindow(hwnd) or 96) / 96
    ox, oy, cw, ch = origin.x - wr[0], origin.y - wr[1], rc.right, rc.bottom
    frame = pixel(w, bgra, ox + round(4 * s), oy + ch // 2)
    y = oy + round(3 * s)
    xs = (ox + round(260 * s), ox + cw // 2, ox + cw - round(70 * s))
    return frame, [pixel(w, bgra, x, y) for x in xs]


def gaps_along(w, bgra, y, start, end):
    """(first, last) runs of the colour at `start` along row y from start to
    end, in pixels: how far the frame goes right of the page before the side
    panel begins, and how far it goes from the panel to the window's edge.
    Pure."""
    ground = pixel(w, bgra, start, y)
    first = start
    while first < end and near(pixel(w, bgra, first, y), ground):
        first += 1
    last = end
    while last > first and near(pixel(w, bgra, last - 1, y), ground):
        last -= 1
    return first - start, end - last


def panel_gaps(under, b, paint=True):
    """gaps_along half way down, in DIP, with the page painted magenta."""
    if paint and b is not None:
        b.run(PAINT_PAGE_JS)
        draw_again(b, ms=200)
    deadline = time.monotonic() + 5.0
    while True:
        w, bgra, _rects, client, s = picture_of(under)
        h = len(bgra) // (4 * w)
        page = colour_box(w, h, bgra, MAGENTA)
        if page or time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    if not page:
        return None, None
    first, last = gaps_along(w, bgra, (page[1] + page[3]) // 2, page[2] + 1, client[2])
    return round((first + 1) / s, 1), round(last / s, 1)


def set_pref(b, pref, value):
    """Write a Chromium pref via chrome.settingsPrivate from the Settings page."""
    b.get("chrome://settings/appearance")
    wait_for(lambda: b.run("return !!(window.chrome && chrome.settingsPrivate)"), 10)
    return b.run_async(
        "const done = arguments[arguments.length - 1];"
        "chrome.settingsPrivate.setPref(arguments[0], arguments[1], '', ok => {"
        "  chrome.settingsPrivate.getPref(arguments[0], p => done([ok, p.value]));"
        "});",
        [pref, value],
    )


def _check_inactive_sheet(b, under, base, out, theme, label, checks):
    """Put a small pop-up window in front and verify the inactive main window's sheet."""
    from smoke_site_panel import browser_windows  # noqa: PLC0415

    main = frame_window(CHROME, under=under)
    before_wins = len(browser_windows(under))
    b.run("window.open(arguments[0], 'other', 'popup,width=420,height=320')", [base + "/Other"])
    wait_for(lambda: len(browser_windows(under)) > before_wins, 10)
    # Tiny DWM settle for inactive frame repaint after the popup takes focus.
    time.sleep(0.15)
    check_sheet(checks, f"{label}, another window in front",
                look_of(under, b, paint=False, hwnd=main))
    grab(main, str(Path(out) / f"sheet-{theme}-inactive.png"))


def run_sheet_plain(port, out, captures, dark, checks, bookmarks, extras=None):
    """The sheet with no info bar (no automation bar): the page alone, four
    rounded corners, the bookmarks bar shown or not. `extras` "panel":
    Chromium's reading side panel opened (T6); "inactive": the window put
    behind a second window; "panel_then_nobookmarks_inactive": runs panel,
    hides the bookmarks bar in the same browser session, and checks inactive."""
    theme = "dark" if dark else "light"
    label = f"{theme}, no info bar, bookmarks bar {'on' if bookmarks else 'off'}"
    base = f"http://127.0.0.1:{port}"
    args = ["--window-size=1280,800", SRGB] + (["--force-dark-mode"] if dark else [])
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True, bookmarks=bookmarks)
        with Browser(headful=True, user_data_dir=str(profile), args=args,
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            b.get(base + "/Sheet")
            wait_for(lambda: OPEN_HEADING in names_of(under), 20)
            wait_doc_ready(b, 10)
            # Tiny DWM settle so PrintWindow captures the settled window.
            time.sleep(0.15)
            chrome_h = b.run("return window.outerHeight - window.innerHeight")
            name = f"sheet-{theme}" + ("" if bookmarks else "-nobookmarks") + ".png"
            grab(frame_window(CHROME, under=under), str(Path(out) / name))
            check_sheet(checks, label, look_of(under, b), infobar=False, bar=bookmarks)
            if extras in ("panel", "panel_then_nobookmarks_inactive"):
                # T6: one of Chromium's side panels, Customize toolbar, opened
                # from Settings, Appearance (as smoke_settings_appearance.py
                # opens it); then the tab goes back to the plain page.
                import smoke_settings_appearance as sa  # noqa: PLC0415
                b.get("chrome://settings/appearance")
                wait_for(lambda: b.run(sa.PAGE + "return !!(r && r.querySelector('#customizeToolbar'));"), 10)
                b.run(sa.CLICK, ["#customizeToolbar"])
                checks("side panel: Customize toolbar opened Chromium's side panel", sa.panel_open(b))
                b.get(base + "/Sheet")
                wait_doc_ready(b, 10)
                shown = bool(wait_for(lambda: "Close side panel" in names_of(under), 10))
                checks("side panel: still open on the plain page", shown)
                grab(frame_window(CHROME, under=under), str(Path(out) / f"sidepanel-{theme}.png"))
                f = look_of(under, b)
                if f is None:
                    checks("side panel: the page was found by its pixels", False, "no magenta")
                else:
                    checks("side panel: the toolbar row stays the list's colour (left, middle, window buttons)",
                           f["row_ok"], f"list {f['list']} row {f['row']}")
                    checks("side panel: the page keeps four rounded corners", f["corners"] == 4,
                           f"{f['corner_map']}; sheet {f['sheet']}")
                    checks("side panel: the page keeps 8 DIP of frame below it", 6 <= f["gaps"][1] <= 10,
                           f"gaps {f['gaps']}")
                    # One gap round the panel: from the page to the panel's own
                    # edge as from that to the window's edge (8 and its line).
                    between, after = panel_gaps(under, b, paint=False)
                    checks("side panel: the gap before the panel is the gap after it",
                           between is not None and 6 <= between <= 11 and abs(between - after) <= 2,
                           f"{between} DIP before, {after} DIP after")
                    checks("side panel: no line above the page or beside the list",
                           not f["top_line"] and not f["left_line"], str(f["sheet"]))
                if extras == "panel_then_nobookmarks_inactive":
                    if shown:
                        press(under, "Close side panel")
                        wait_for(lambda: "Close side panel" not in names_of(under), 10)
                    set_pref(b, "bookmark_bar.show_on_all_tabs", False)
                    b.get(base + "/Sheet")
                    wait_doc_ready(b, 10)
                    wait_for(lambda: b.run("return window.outerHeight - window.innerHeight") < chrome_h - 15, 5.0)
                    draw_again(b, ms=200)
                    nobar_label = f"{theme}, no info bar, bookmarks bar off"
                    grab(frame_window(CHROME, under=under), str(Path(out) / f"sheet-{theme}-nobookmarks.png"))
                    check_sheet(checks, nobar_label, look_of(under, b), infobar=False, bar=False)
                    _check_inactive_sheet(b, under, base, out, theme, nobar_label, checks)
                    return
                return
            if extras != "inactive":
                return
            # The window not in front: the row and the list change together.
            # A small pop-up window takes the front; our window is measured
            # by its own handle, taken before.
            _check_inactive_sheet(b, under, base, out, theme, label, checks)


def _check_split(b, under, out, checks):
    import ctypes
    from ctypes import wintypes

    import smoke_tabgroups as tg  # noqa: PLC0415

    made = tg.call(b, "sceneSplit")
    checks("split: two tabs in one split view", isinstance(made, dict) and made.get("made")
           and made.get("same"), str(made))
    wait_for(lambda: any(n.startswith("Left page") for n in names_of(under))
             and any(n.startswith("Right page") for n in names_of(under)), 10)
    draw_again(b, ms=250)
    grab(frame_window(CHROME, under=under), str(Path(out) / "split-light.png"))
    frame, row = row_and_list(under)
    checks("split: the toolbar row stays the list's colour (left, middle, window buttons)",
           all(near(c, frame) for c in row), f"list {frame} row {row}")
    # The gap below the two pages, 4 DIP above the client's bottom, at
    # a quarter and three quarters across the page area: frame colour.
    hwnd = frame_window(CHROME, under=under)
    w, h, bgra, wr = _print_window(hwnd)
    rc = wintypes.RECT()
    ctypes.windll.user32.GetClientRect(hwnd, ctypes.byref(rc))
    origin = wintypes.POINT(0, 0)
    ctypes.windll.user32.ClientToScreen(hwnd, ctypes.byref(origin))
    ox, oy = origin.x - wr[0], origin.y - wr[1]
    y = oy + rc.bottom - 4
    gap = [pixel(w, bgra, ox + x, y) for x in (400, 700, 1000)]
    checks("split: the room below the pages is the frame colour, no light strip",
           all(near(c, frame) for c in gap), f"list {frame} below {gap}")


def run_split(port, out, checks):
    """T6: Chromium's split view on the frame row: the toolbar row stays the
    frame colour and the room around the two pages is the frame colour (no
    light backing). Made by the tab groups test extension."""
    import smoke_tabgroups as tg  # noqa: PLC0415

    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        ext = Path(tmp) / "ext"
        ext.mkdir()
        tg.write_extension(ext)
        run_js = ext / "run.js"
        run_js.write_text(run_js.read_text(encoding="utf-8") + SPLIT_JS, encoding="utf-8")
        args = ["--window-size=1280,800", SRGB, "--load-extension=" + str(ext)]
        with Browser(headful=True, user_data_dir=str(profile), args=args,
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            tg.run_page(b)
            _check_split(b, under, out, checks)


def run_private(port, out, checks, check_variant=False):
    """T11: a private window with side tabs, the sheet in its own frame
    colour."""
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        with Browser(headful=True, user_data_dir=str(profile),
                     args=["--window-size=1280,800", SRGB, "--incognito"],
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            b.get(f"http://127.0.0.1:{port}/Private")
            wait_for(lambda: TOGGLE in names_of(under), 20)
            wait_doc_ready(b, 10)
            if check_variant:
                names = names_of(under)
                state = side_tabs_state(names)
                checks("private window: toggle is True", state["toggle"] is True, str(sorted(names))[:300])
            # Tiny DWM settle before PrintWindow capture.
            time.sleep(0.15)
            grab(frame_window(CHROME, under=under), str(Path(out) / "private-light.png"))
            check_sheet(checks, "private window", look_of(under, b), infobar=False)


def run_top_tabs(port, out, checks, check_default=False):
    """T7: a top tabs window keeps its own look: the toolbar row is not the
    frame colour of the tab strip above it, and the page runs to the
    window's edges (no sheet). cap_t7-style pixel compares live with the
    builder's notes."""
    import ctypes
    from ctypes import wintypes

    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, False)
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", SRGB],
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            b.get(f"http://127.0.0.1:{port}/Top")
            wait_for(lambda: TOGGLE in names_of(under), 20)
            wait_doc_ready(b, 10)
            if check_default:
                names = names_of(under)
                state = side_tabs_state(names)
                for key, want in (("open_heading", False), ("toggle", True)):
                    checks(f"default profile: {key} is {want}", state[key] == want, str(sorted(names))[:300])
            hwnd, w, h, bgra, wr, box = _wait_painted(under, b, paint=True)
            rc = wintypes.RECT()
            ctypes.windll.user32.GetClientRect(hwnd, ctypes.byref(rc))
            origin = wintypes.POINT(0, 0)
            ctypes.windll.user32.ClientToScreen(hwnd, ctypes.byref(origin))
            ox, oy = origin.x - wr[0], origin.y - wr[1]
            strip = pixel(w, bgra, ox + rc.right // 2, oy + 3)
            toolbar = pixel(w, bgra, ox + rc.right // 2, oy + 44)
            checks("top tabs: the toolbar row keeps its own colour, not the frame's",
                   not near(toolbar, strip), f"strip {strip} toolbar {toolbar}")
            flush = bool(box) and box[2] >= ox + rc.right - 1 and box[3] >= oy + rc.bottom - 1
            checks("top tabs: the page runs to the window's right and bottom edges", flush,
                   f"page {box} client {(ox, oy, ox + rc.right, oy + rc.bottom)}")


def run_new_tab(b, under, checks):
    # 6. New tab opens a tab.
    before = len(handles(b))
    press(under, NEW_TAB)
    wait_for(lambda: len(handles(b)) == before + 1, 8)
    after = len(handles(b))
    checks("New tab opens a tab", after == before + 1, f"{before} -> {after}")


GROUP_FIRST_JS = r"""
// cui-look-4: screen C09's order, the group first, then two loose tabs.
window.sceneGroupFirst = async () => {
  await clear();
  await group(await open(['Train times', 'Hotel booking', 'City map']), 'Trip', 'cyan');
  await open(['Local news', 'Weather']);
  return finish();
};
"""


def _check_groups(b, under, checks):
    import smoke_tabgroups as tg  # noqa: PLC0415

    groups = tg.call(b, "sceneGroupFirst")
    checks("groups: the Trip group was made",
           isinstance(groups, list) and len(groups) == 1 and groups[0].get("tabs") == 3, str(groups))
    wait_for(
        lambda: (
            first_rect(rects_of(under), lambda t: t == OPEN_HEADING) is not None
            and first_rect(rects_of(under), lambda t: t.startswith("City map")) is not None
            and first_rect(rects_of(under), lambda t: t.startswith("Local news")) is not None
        ),
        10,
    )
    rects = rects_of(under)
    head = first_rect(rects, lambda t: t == OPEN_HEADING)
    last_group_tab = first_rect(rects, lambda t: t.startswith("City map"))
    first_loose = first_rect(rects, lambda t: t.startswith("Local news"))
    checks("groups: Open tabs sits between the group and the loose tabs",
           heading_between(head, last_group_tab, first_loose),
           f"heading {head}, City map {last_group_tab}, Local news {first_loose}")


def run_groups(checks):
    """One group and two loose tabs: the "Open tabs" heading's top is below
    the group's last tab and above the first loose tab. The group is made by
    smoke_tabgroups.py's test extension (chrome.tabs.group), driven through
    WebDriver; nothing is sent to the OS."""
    import smoke_tabgroups as tg  # noqa: PLC0415

    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        ext = Path(tmp) / "ext"
        ext.mkdir()
        tg.write_extension(ext)
        run_js = ext / "run.js"
        run_js.write_text(run_js.read_text(encoding="utf-8") + GROUP_FIRST_JS, encoding="utf-8")
        args = ["--window-size=1280,800", SRGB, "--load-extension=" + str(ext)]
        with Browser(headful=True, user_data_dir=str(profile), args=args,
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            tg.run_page(b)
            _check_groups(b, under, checks)


PLACES_JS = r"""
// Four pinned tiles, a group of two, two loose tabs, then this page.
window.scenePlaces = async () => {
  await clear();
  for (const id of await open(['Mail', 'Calendar', 'Bank', 'Recipes'])) {
    await chrome.tabs.update(id, {pinned: true});
  }
  await group(await open(['Train times', 'Hotel booking']), 'Trip', 'cyan');
  await open(['Local news', 'Weather']);
  return finish();
};
"""
# The Shelf button while the list is wide (kColorBoringShelfToggleOn, light).
TOGGLE_ON = (0xD0, 0xCC, 0xC4)


def check_wide(checks, w, bgra, rects, client, s, group_rgb):
    """Places and sizes in the wide list. `rects`: names and boxes in the
    bitmap; `client`: our client area in it; `s`: the scale. Pure apart from
    `checks`."""
    def box(start):
        return first_rect(rects, lambda t: t.startswith(start))

    tiles = [box(t) for t in ("Mail", "Calendar", "Bank", "Recipes")]
    train, hotel = box("Train times"), box("Hotel booking")
    news, weather = box("Local news"), box("Weather")
    pinned = first_rect(rects, lambda t: t == PINNED_HEADING)
    opened = first_rect(rects, lambda t: t == OPEN_HEADING)
    toggle = first_rect(rects, lambda t: t == TOGGLE)
    row = first_rect(rects, lambda t: t.lower() == NEW_TAB.lower())
    found = {"tiles": all(tiles), "group": bool(train and hotel), "loose": bool(news and weather),
             "headings": bool(pinned and opened), "toggle": bool(toggle), "New tab": bool(row)}
    checks("places: every part of the list was found", all(found.values()), str(found))
    if not all(found.values()):
        return

    # Pinned: one width, and the row ends where the tab rows end.
    widths = [t[2] - t[0] for t in tiles]
    checks("places: the pinned tiles are one width", max(widths) - min(widths) <= (0 if s == int(s) else 1),
           str(widths))
    checks("places: the pinned tiles end where the tab rows end", abs(tiles[3][2] - weather[2]) <= 1,
           f"tiles {tiles[3][2]}, rows {weather[2]}")
    for name, tile in zip(("Mail", "Calendar", "Bank", "Recipes"), tiles, strict=False):
        icon = ink_box(w, bgra, inset(tile, round(5 * s)))
        off = off_middle(icon, tile) if icon else None
        checks(f"places: the icon is on the middle of the {name} tile",
               bool(off) and abs(off[0]) <= 1 and abs(off[1]) <= 1, f"off by {off} px")

    # Rooms: 8 under Pinned, 6 under the label and Open tabs, 18 between
    # sections. A heading's text line is the 20 at the top of its box.
    label = solid_box(w, bgra, (toggle[0], tiles[0][3] + 1, weather[2], train[1]), group_rgb)
    checks("places: the group's label was found", bool(label))
    if not label:
        return
    for what, px, want in (
        ("from the Pinned text to the tiles", tiles[0][1] - pinned[1] - 20 * s, 8),
        ("from the tiles to the group's label", label[1] - tiles[0][3], 18),
        ("from the label to its first tab", train[1] - label[3], 6),
        ("from the group to Open tabs", opened[1] - hotel[3], 18),
        ("from the Open tabs text to the first tab", news[1] - opened[1] - 20 * s, 6),
        ("the label's height", label[3] - label[1], 22),
    ):
        checks(f"places: {what} is {want} DIP", is_dip(px, want, s), f"{px / s:.1f} DIP")

    # The group's line: under the label's leading edge, against its tabs.
    line = solid_box(w, bgra, (client[0], train[1] + 2, train[0] + 2, hotel[3] - 2), group_rgb, run=2)
    checks("places: the group's line starts under its label", bool(line) and abs(line[0] - label[0]) <= 1,
           f"line {line}, label {label}")
    checks("places: the group's line touches its tabs", bool(line) and abs(line[2] - train[0]) <= 1,
           f"line {line}, tab {train}")

    # The Shelf button: filled, its icon on its middle, no line under it.
    middle = (toggle[1] + toggle[3]) // 2
    fill = pixel(w, bgra, toggle[0] + round(3 * s), middle)
    checks("places: the Shelf button is filled while the list is wide", near(fill, TOGGLE_ON, 6), str(fill))
    icon = ink_box(w, bgra, inset(toggle, round(4 * s)))
    off = off_middle(icon, toggle) if icon else None
    checks("places: its icon is on its middle", bool(off) and abs(off[0]) <= 1 and abs(off[1]) <= 1,
           f"off by {off} px")
    checks("places: its icon is drawn at 16, as over the tabs",
           bool(icon) and (icon[2] - icon[0]) <= 14 * s, f"ink {icon}")
    ground = pixel(w, bgra, client[0] + round(4 * s), middle)
    x = (toggle[2] + weather[2]) // 2
    lines = [y for y in range(toggle[3] + 1, pinned[1]) if not near(pixel(w, bgra, x, y), ground)]
    checks("places: no line under the Shelf button", not lines, f"other pixels at y {lines[:3]}")

    # The New tab row: 1 + 10 to the plus, its 15 and 10 to the words.
    top, bottom = row[1] + round(4 * s), row[3] - round(4 * s)
    words = row[0] + round(35 * s)
    plus = ink_box(w, bgra, (row[0] + round(6 * s), top, words - round(3 * s), bottom), 70)
    capital = ink_box(w, bgra, (words, top, words + round(10 * s), bottom), 70)
    note = ink_box(w, bgra, (row[2] - round(45 * s), top, row[2] - round(8 * s), bottom), 70)
    level = abs(off_middle(plus, capital)[1]) if plus and capital else None
    checks("places: the New tab row's plus is level with its words", level is not None and level <= 0.75 * s,
           f"plus {plus}, N {capital}")
    # The plus of "Ctrl+T" and its letters stand on the line.
    step = abs(note[3] - capital[3]) if note and capital else None
    checks("places: its shortcut stands on the words' line", step is not None and step <= (0 if s == int(s) else 1),
           f"Ctrl+T {note}, N {capital}")


def check_narrow(checks, w, bgra, rects, client, s, group_rgb):
    """The list narrowed to icons. As check_wide."""
    button = first_rect(rects, lambda t: t.lower() == NEW_TAB.lower())
    toggle = first_rect(rects, lambda t: t == TOGGLE)
    checks("narrow: the Shelf and New tab buttons were found", bool(button and toggle))
    if not (button and toggle):
        return
    # The group: a chip over the column of icons, not three dots.
    chip = solid_box(w, bgra, (toggle[0] - 2, toggle[3], toggle[2] + 2, button[1]), group_rgb)
    ok = bool(chip) and is_dip(chip[2] - chip[0], 32, s) and is_dip(chip[3] - chip[1], 26, s)
    checks("narrow: the group is a filled chip, 32 by 26", ok, str(chip))
    if chip:
        arrow = ink_box(w, bgra, inset(chip, round(4 * s)))
        off = off_middle(arrow, chip) if arrow else None
        checks("narrow: the chip has its arrow on its middle", bool(off) and abs(off[0]) <= 1, f"{arrow} in {chip}")
    # New tab: at the foot, where the wide row was, with its outline.
    checks("narrow: New tab stays at the foot of the list", is_dip(client[3] - button[3], 12, s),
           f"{(client[3] - button[3]) / s:.1f} DIP under it")
    ground = pixel(w, bgra, client[0] + round(4 * s), (button[1] + button[3]) // 2)
    middle = (button[1] + button[3]) // 2
    edge = pixel(w, bgra, button[0], middle)
    inside = pixel(w, bgra, button[0] + round(4 * s), middle)
    checks("narrow: New tab has the row's outline and no fill",
           not near(edge, ground, 40) and near(inside, ground), f"edge {edge}, inside {inside}, list {ground}")
    plus = ink_box(w, bgra, inset(button, round(4 * s)))
    off = off_middle(plus, button) if plus else None
    checks("narrow: the plus is on the button's middle", bool(off) and abs(off[0]) <= 1 and abs(off[1]) <= 1,
           f"off by {off} px")
    fill = pixel(w, bgra, toggle[0] + round(3 * s), (toggle[1] + toggle[3]) // 2)
    checks("narrow: the Shelf button is not filled", near(fill, ground), str(fill))


DRAW_JS = """
const ms = arguments[0];
const done = arguments[arguments.length - 1];
if (document.visibilityState !== 'visible') { done(false); return; }
const dot = document.createElement('div');
dot.style.cssText = 'position:fixed;left:50%;top:50%;width:2px;height:2px;background:#888';
document.documentElement.append(dot);
const end = performance.now() + ms;
const step = () => {
  dot.style.opacity = dot.style.opacity === '1' ? '0.5' : '1';
  if (performance.now() < end) { requestAnimationFrame(step); return; }
  dot.remove();
  requestAnimationFrame(() => requestAnimationFrame(() => done(true)));
};
step();
"""


def draw_again(b, ms=600):
    """Lets the page in front of each window draw for `ms` milliseconds; says how
    many there were. Call it before a picture that is measured after something
    has moved. Windows does not keep up with a window that is on no monitor:
    the browser's last few frames, and so the end of a slide, are not in
    PrintWindow's picture until newer ones come (a list narrowed to 56 was
    photographed at 64 or 90 for as long as we looked, while a trace had every
    frame drawn and handed over). It goes through the tabs, so the keyboard
    does not stay where it was in the browser's own controls."""
    here = b._req("GET", f"/session/{b.sid}/window")["value"]
    drew = 0
    try:
        for handle in b._req("GET", f"/session/{b.sid}/window/handles")["value"]:
            b._req("POST", f"/session/{b.sid}/window", {"handle": handle})
            drew += bool(b.run_async(DRAW_JS, [ms]))
    finally:
        b._req("POST", f"/session/{b.sid}/window", {"handle": here})
    # Tiny DWM settle for final frame handover to PrintWindow.
    time.sleep(0.15)
    return drew


def picture_of(under):
    """(width, BGRA, names and boxes in it, client box in it, scale) of our
    window, drawn by PrintWindow. After anything has moved: draw_again()
    first."""
    import ctypes
    from ctypes import wintypes

    hwnd = frame_window(CHROME, under=under)
    user32 = ctypes.windll.user32
    rects = rects_of(under)
    w, _h, bgra, wr = _print_window(hwnd)
    rc = wintypes.RECT()
    user32.GetClientRect(hwnd, ctypes.byref(rc))
    origin = wintypes.POINT(0, 0)
    user32.ClientToScreen(hwnd, ctypes.byref(origin))
    scale = (user32.GetDpiForWindow(hwnd) or 96) / 96

    def here(r):
        return (r[0] - wr[0], r[1] - wr[1], r[2] - wr[0], r[3] - wr[1])

    client = here((origin.x, origin.y, origin.x + rc.right, origin.y + rc.bottom))
    return w, bgra, [(t, here(r)) for t, r in rects], client, scale


def _check_places(b, under, out, checks, group_rgb):
    import smoke_tabgroups as tg  # noqa: PLC0415

    groups = tg.call(b, "scenePlaces")
    checks("places: the Trip group was made",
           isinstance(groups, list) and len(groups) == 1 and groups[0].get("tabs") == 2, str(groups))
    wait_for(
        lambda: (
            first_rect(rects_of(under), lambda t: t == PINNED_HEADING) is not None
            and first_rect(rects_of(under), lambda t: t.startswith("Weather")) is not None
        ),
        10,
    )
    draw_again(b)
    grab(frame_window(CHROME, under=under), str(Path(out) / "places-wide.png"))
    check_wide(checks, *picture_of(under), group_rgb)
    press(under, TOGGLE)
    checks("narrow: the list narrowed", bool(wait_for(lambda: width_taken(b) < LIST_WIDTH - 40, 8)),
           str(width_taken(b)))
    wait_stable(lambda: width_taken(b), timeout=4.0)
    draw_again(b)
    grab(frame_window(CHROME, under=under), str(Path(out) / "places-narrow.png"))
    check_narrow(checks, *picture_of(under), group_rgb)


def run_places(out, checks):
    """12. Where things are and how big, wide and narrow (light)."""
    import smoke_tabgroups as tg  # noqa: PLC0415

    group_rgb = tg.group_colours()["cyan"][0]
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        ext = Path(tmp) / "ext"
        ext.mkdir()
        tg.write_extension(ext)
        run_js = ext / "run.js"
        run_js.write_text(run_js.read_text(encoding="utf-8") + PLACES_JS, encoding="utf-8")
        args = ["--window-size=1280,800", SRGB, "--load-extension=" + str(ext)]
        with Browser(headful=True, user_data_dir=str(profile), args=args,
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            tg.run_page(b)
            _check_places(b, under, out, checks, group_rgb)


def run_tabgroup_scenes(out, checks, include_split=False):
    """Share one extension-enabled browser across groups, split (when sheet is
    expected) and places (wide + narrow); each scene starts by clearing tabs."""
    import smoke_tabgroups as tg  # noqa: PLC0415

    group_rgb = tg.group_colours()["cyan"][0]
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        ext = Path(tmp) / "ext"
        ext.mkdir()
        tg.write_extension(ext)
        run_js = ext / "run.js"
        run_js.write_text(
            run_js.read_text(encoding="utf-8") + GROUP_FIRST_JS + SPLIT_JS + PLACES_JS,
            encoding="utf-8",
        )
        args = ["--window-size=1280,800", SRGB, "--load-extension=" + str(ext)]
        with Browser(headful=True, user_data_dir=str(profile), args=args,
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            run_handle = tg.run_page(b)
            _check_groups(b, under, checks)
            if include_split:
                b._req("POST", f"/session/{b.sid}/window", {"handle": run_handle})
                _check_split(b, under, out, checks)
                b._req("POST", f"/session/{b.sid}/window", {"handle": run_handle})
            _check_places(b, under, out, checks, group_rgb)


def run_start_with_three(port, checks):
    """13. A window started with three addresses shows three tabs at once, at
    100 and 200%, in normal and private windows: the list is as high as its
    tabs. Nothing is resized or opened after the start, which would lay the
    window out again."""
    from smoke_memory import close, launch  # noqa: PLC0415

    titles = ("Alpha", "Beta", "Gamma")
    for scale in (1, 2):
        for kind, extra in (("window", []), ("private window", ["--incognito"])):
            with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp", ignore_cleanup_errors=True) as tmp:
                profile = Path(tmp) / "profile"
                seed_profile(profile, True)
                args = ["--window-size=1280,800", f"--force-device-scale-factor={scale}", *extra]
                proc, cdp = launch(CHROME, profile, args, [f"http://127.0.0.1:{port}/{t}" for t in titles])
                try:
                    wait_for(
                        lambda: (
                            NEW_TAB in names_of(os.getpid())
                            and all(any(n.startswith(t) for n in names_of(os.getpid())) for t in titles)
                        ),
                        20,
                    )
                    # Tiny DWM settle before reading the window pixels.
                    time.sleep(0.15)
                    hwnd = frame_window(CHROME, under=os.getpid())
                    controls, _, s = strip_checks.read_window(hwnd, Path(tmp) / "start.png")
                    tabs = [b for c, _, b in controls if c == "TabView"]
                    row = next((b for c, _, b in controls if c == "BoringNewTabRow"), None)
                    heights = [round((b[3] - b[1]) / s, 1) for b in tabs]
                    apart = len(tabs) == 3 and all(b[1] >= a[3] - s for a, b in zip(tabs, tabs[1:], strict=False))
                    checks(f"{kind} started with three tabs at {scale * 100}%: all three are there, whole",
                           apart and min(heights) >= 30 and row is not None and tabs[-1][3] < row[1],
                           f"heights {heights} tabs {tabs} New tab {row}")
                finally:
                    close(proc, cdp)


def run_small(port, out, checks):
    """14. In a window of 640 the list is 126 wide and the New tab row keeps its
    words: the shortcut gives way."""
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, True)
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=640,700", SRGB],
                     keep_switches=["enable-automation"]) as b:
            under = DRIVER_PID[0] = b.proc.pid
            b.get(f"http://127.0.0.1:{port}/Small")
            wait_for(lambda: NEW_TAB in names_of(under), 20)
            wait_doc_ready(b, 10)
            for idx, (width, both) in enumerate(((640, False), (1280, True))):
                if idx:
                    rect = b._req("GET", f"/session/{b.sid}/window/rect")["value"]
                    b._req("POST", f"/session/{b.sid}/window/rect",
                           {"x": rect["x"], "y": rect["y"], "width": width, "height": 700})
                    wait_for(lambda w=width, br=b: abs(br.run("return window.outerWidth") - w) <= 16, 8)
                    wait_stable(lambda br=b: width_taken(br), timeout=4.0)
                    draw_again(b, ms=250)
                else:
                    # Tiny DWM settle before reading the window pixels.
                    time.sleep(0.15)
                hwnd = frame_window(CHROME, under=under)
                controls, rows, s = strip_checks.read_window(hwnd, Path(out) / f"small-{width}.png")
                row = next((box for c, _, box in controls if c == "BoringNewTabRow"), None)
                # Past the plus: the words, then the shortcut 10 or more on.
                ink = row and strip_checks.ink_runs(rows, (row[0] + 32 * s, row[1] + 4 * s, row[2] - 4 * s, row[3] - 4 * s), 8 * s)
                wide = [round((r - left) / s) for left, r in ink or []]
                checks(f"{width} wide: the New tab row says New tab" + (", then the shortcut" if both else " and nothing else"),
                       len(wide) == (2 if both else 1) and wide[0] >= 38, f"row {row} ink {wide}")


LIVE_TITLES = ["Live1", "Live2", "Live3", "Live4"]


def set_side_tabs(b, value):
    """Write vertical_tabs.enabled the way Settings, Appearance, Tabs does
    (chrome.settingsPrivate from the Settings page, in the running window)."""
    return set_pref(b, "vertical_tabs.enabled", value)


def frames_of(pid):
    """Our browser windows (those with an address bar): [(hwnd, names, rects, client, scale)]."""
    import ctypes
    from ctypes import wintypes

    from smoke_site_panel import _call, browser_windows  # noqa: PLC0415

    user32 = ctypes.windll.user32
    out = []
    for hwnd in browser_windows(pid):
        try:
            with Window(hwnd) as w:
                names = w.names()
                if "Address and search bar" not in names:
                    continue
                rects = []
                for text, element in w.items:
                    if not (element and text):
                        continue
                    r = wintypes.RECT()
                    _call(element, 43, ctypes.addressof(r))
                    rects.append((text, (r.left, r.top, r.right, r.bottom)))
        except (LookupError, OSError):
            continue
        rc = wintypes.RECT()
        user32.GetClientRect(hwnd, ctypes.byref(rc))
        origin = wintypes.POINT(0, 0)
        user32.ClientToScreen(hwnd, ctypes.byref(origin))
        client = (origin.x, origin.y, origin.x + rc.right, origin.y + rc.bottom)
        scale = (user32.GetDpiForWindow(hwnd) or 96) / 96
        out.append((hwnd, names, rects, client, scale))
    return out


def tab_layout(frame, titles):
    """'side' when the window shows the side list and no tab of `titles` in a
    top row, 'top' when every such tab is in the top row and there is no
    list, else 'mixed'; with how often each title is named."""
    _hwnd, names, rects, client, scale = frame
    counts = {t: sum(1 for n in names if n.startswith(t)) for t in titles}
    top = top_row_tabs(rects, titles, client, scale)
    has_list = OPEN_HEADING in names
    present = [t for t in titles if counts[t]]
    if has_list and not top:
        return "side", counts
    in_top = {t for t in titles for text, _r in top if text.startswith(t)}
    if not has_list and set(present) <= in_top:
        return "top", counts
    return "mixed", counts


def check_layout(checks, label, pid, titles, want):
    ok = wait_for(lambda: [f for f in frames_of(pid) if tab_layout(f, titles)[0] == want], 15)
    frames = frames_of(pid)
    for i, f in enumerate(frames):
        got, counts = tab_layout(f, titles)
        checks(f"{label}: window {i + 1} shows {want} tabs only", got == want,
               f"got {got}; {counts}; top row {top_row_tabs(f[2], titles, f[3], f[4])[:3]}")
        # The open tab (the last one opened) also has its page in the tree,
        # which repeats its title; every other tab is named once.
        once = {t: c for t, c in counts.items() if t in titles[:-1]}
        checks(f"{label}: window {i + 1} names each tab once",
               all(c <= 1 for c in once.values()), str(once))
    return bool(ok)


SECOND_TITLE = "SecondWin"


def check_second_window(checks, label, pid, want):
    """The window that holds the tab SECOND_TITLE, looked at by itself: with
    want 'side' it has the side list and that tab is in no top row; with
    'top' the tab is in the top row and there is no list. It fails when the
    window is not found, so it never passes with nothing checked."""
    titles = [SECOND_TITLE]

    def mine():
        return [f for f in frames_of(pid) if any(n.startswith(SECOND_TITLE) for n in f[1])]

    wait_for(lambda: [f for f in mine() if tab_layout(f, titles)[0] == want], 15)
    found = mine()
    checks(f"{label}: the window holding {SECOND_TITLE} was found", len(found) == 1,
           f"{len(found)} windows hold it")
    for f in found:
        got, counts = tab_layout(f, titles)
        checks(f"{label}: that window shows {want} tabs only", got == want,
               f"got {got}; list {OPEN_HEADING in f[1]}; {counts}; "
               f"top row {top_row_tabs(f[2], titles, f[3], f[4])[:3]}")


def run_live_switch(port, out, checks):
    """Ledger 60: side tabs replace the top row, they never double up.
    Start with top tabs, switch to side live from Settings (several tabs
    open), open a second window, switch back to top, switch to side again,
    then restart the browser on the same profile."""
    base = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, False)
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", SRGB]) as b:
            DRIVER_PID[0] = b.proc.pid
            pid = b.proc.pid
            b.get(base + "/Home")
            for t in LIVE_TITLES:
                want_count = len(handles(b)) + 1
                b.run("window.open(arguments[0])", [f"{base}/{t}"])
                wait_for(lambda c=want_count: len(handles(b)) >= c, 10)
            tabs_before = len(handles(b))
            check_layout(checks, "live, at start", pid, LIVE_TITLES, "top")
            ok = set_side_tabs(b, True)
            checks("live: Settings writes side tabs on", ok == [True, True], str(ok))
            check_layout(checks, "live, switched to side", pid, LIVE_TITLES, "side")
            checks("live, switched to side: no tab lost", len(handles(b)) == tabs_before,
                   f"{tabs_before} -> {len(handles(b))}")
            # Tiny DWM settle before PrintWindow capture.
            time.sleep(0.15)
            try:
                path = Path(out) / "sidetabs-live-light.png"
                grab(frame_window(CHROME, under=pid), str(path))
                print("saved", path)
            except (LookupError, RuntimeError, OSError) as e:
                checks("live: our window to photograph", False, str(e))
            # A second window, opened with side tabs on.
            b._req("POST", f"/session/{b.sid}/window/new", {"type": "window"})
            two = wait_for(lambda: len(frames_of(pid)) >= 2, 12)
            checks("live: a second window opened", bool(two), str(len(frames_of(pid))))
            # Give the second window a tab of its own, so a top strip drawn in
            # it would show that title in the top band of that window.
            first_handle = handles(b)[0]
            b._req("POST", f"/session/{b.sid}/window", {"handle": handles(b)[-1]})
            b.get(base + "/" + SECOND_TITLE)
            check_second_window(checks, "live, second window, side", pid, "side")
            check_layout(checks, "live, two windows, side", pid, LIVE_TITLES, "side")
            b._req("POST", f"/session/{b.sid}/window", {"handle": first_handle})
            # Back to the top: the top row returns, the list goes.
            ok = set_side_tabs(b, False)
            checks("live: Settings writes side tabs off", ok == [True, False], str(ok))
            check_layout(checks, "live, switched back to top", pid, LIVE_TITLES, "top")
            check_second_window(checks, "live, second window, back to top", pid, "top")
            checks("live, back to top: no tab lost", len(handles(b)) == tabs_before + 1,
                   f"{tabs_before} + 1 -> {len(handles(b))}")
            ok = set_side_tabs(b, True)
            checks("live: side tabs on again before the restart", ok == [True, True], str(ok))
        # Restart on the same profile: side tabs stay on, no top row.
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", SRGB]) as b:
            DRIVER_PID[0] = b.proc.pid
            b.get(base + "/Restart1")
            for t in ("Restart2", "Restart3"):
                want_count = len(handles(b)) + 1
                b.run("window.open(arguments[0])", [f"{base}/{t}"])
                wait_for(lambda c=want_count: len(handles(b)) >= c, 10)
            check_layout(checks, "after a restart", b.proc.pid, ["Restart2", "Restart3"], "side")


def run_variant(name, extra_args, vertical, checks, expect):
    with tempfile.TemporaryDirectory(prefix="sidetabs-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_profile(profile, vertical)
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", SRGB, *extra_args]) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            under = DRIVER_PID[0]

            def ready():
                try:
                    names = names_of(under)
                except (LookupError, RuntimeError, OSError):
                    return False
                if not names:
                    return False
                if expect.get("toggle") is True:
                    return TOGGLE in names
                return b.run("return document.readyState") == "complete"

            wait_for(ready, 15)
            # Tiny UI settle when checking absence of controls (e.g. app window).
            if not expect.get("toggle"):
                time.sleep(0.15)
            names = names_of(under)
            state = side_tabs_state(names)
            for key, want in expect.items():
                checks(f"{name}: {key} is {want}", state[key] == want, str(sorted(names))[:300])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=r"E:\tmp\sidetabs-shots")
    page_checks.add_captures_option(ap)
    args = ap.parse_args()
    Path(args.out).mkdir(parents=True, exist_ok=True)
    checks = Checks()
    server = serve()
    port = server.server_address[1]
    try:
        # 1. Top tabs stay the default, and keep their look untouched.
        run_top_tabs(port, args.out, checks, check_default=True)
        run_main(port, args.out, args.captures, False, checks, full=True)
        run_main(port, args.out, args.captures, True, checks, full=False)
        has_sheet = sheet_expected()
        if has_sheet:
            # 10. The sheet without an info bar, light and dark, with and
            # without the bookmarks bar; another window in front; a side
            # panel; split view; a private window.
            run_sheet_plain(port, args.out, args.captures, False, checks, bookmarks=True,
                            extras="panel_then_nobookmarks_inactive")
            run_sheet_plain(port, args.out, args.captures, True, checks, bookmarks=True)
            run_private(port, args.out, checks, check_variant=True)
        else:
            run_variant("private window", ["--incognito"], True, checks, {"toggle": True})
        # 9, 10 (split), 12. Groups, split view (when sheet expected), and places
        # (wide + narrow), sharing one extension-loaded browser session.
        run_tabgroup_scenes(args.out, checks, include_split=has_sheet)
        run_start_with_three(port, checks)
        run_small(port, args.out, checks)
        # 11. Ledger 60: side tabs replace the top row, at start and live.
        run_live_switch(port, args.out, checks)
        # 7. An app window has no list.
        run_variant("app window", [f"--app=http://127.0.0.1:{port}/"], True, checks,
                    {"open_heading": False, "new_tab": False})
    finally:
        server.shutdown()
    return checks.result("sidetabs")


if __name__ == "__main__":
    sys.exit(main())
