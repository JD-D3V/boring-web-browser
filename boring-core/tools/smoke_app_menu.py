#!/usr/bin/env python3
"""Check the main menu's entries: the new layout, and that nothing went.

Opens the app menu through UI Automation on our own window (Expand on the
menu button, as smoke_forget.py and smoke_site_panel.py do), reads the
accessible names in it, measures it by PrintWindow of the menu's own
window, then opens each submenu the same way and reads those. Last it
presses New tab, Settings, Protection and About Boring Browser (UI Automation
Invoke) and checks through WebDriver that each opened its page, presses
Reading mode in More tools and checks the reading side panel appeared, and
presses Forget this session and checks it asks first (then cancels). The menu
and its submenus must have no name that says Chrome or Chromium. A second launch
with --boring-open-app-menu=keys has the browser send key events to its own
open menu (Down, Up, Left, Right, End, Enter) and checks what each selected.
Two more launches have it send its menu mouse events the same way: a click on
Settings, and the mouse held since the menu button and let go on Settings.
With Google chosen as the search engine the menu has the same entries, and a
page's right-click menu has none of Google's (DevTools sends that press to the
page). Sends no mouse or keys to the desktop.

    python smoke_app_menu.py                           # wired: window pass 1e, smoke_all
    python smoke_app_menu.py --save before.json        # on the old build
                                    (its layout check fails there; the file is what counts)
    python smoke_app_menu.py --compare before.json     # on the new build
    python smoke_app_menu.py [--dark] --captures DIR   # DIR/menu/c07-light.png or c07-dark.png

It always checks the mockup A layout (design/v9-menu): exactly the entries of
LAYOUT in that order (an extra, repeated or moved one fails), the menu's
height (MENU_HEIGHT), and where things sit in it (check_places): three equal top
buttons, the Page rows in one card, a bar 34 high, and in the Downloads row the
icon and the word's capital level with each other and in their columns. The rows
of each submenu are one height (check_rows): an icon drawn at 20 among icons of
16 makes its row 2 taller and moves every word sideways. Its headings are small
like the main menu's, so they are one height too, and no taller than a row.
--compare also fails if any entry of the saved menu, top level or inside a
submenu, is missing now. That the patch keeps every command is checked
without a browser by tests/test_app_menu_refresh.py.
Needs the built browser (BORING_OUT / BORING_CHROME as for the smoke tests).
"""

import argparse
import contextlib
import ctypes
import itertools
import json
import os
import re
import sys
import tempfile
import time

import page_checks
from capture_app_menu import shoot_popup
from capture_native import frame_window
from capture_search_menu import grab_raw, window_rect
from drive import CHROME, Browser
from net_audit import choose_engine
from smoke_site_panel import (
    ACTIONS,
    COLLAPSE,
    Window,
    _release,
    browser_windows,
    foreground_is_ours,
    oleaut32,
    rect_of,
)
from smoke_siteoff import _call

# The menu's height in DIP, border included, in a fresh profile with no
# update, warning or managed row. The compiled design's finish (cui-menu):
# 769 less the smaller tiles, cards, rows, headings and bar; the canvas draws
# about 670. Release 3 was 683: 6 came off the bar (34 high, not 40) and 10 with
# the Page rows in one card (a gap of 4 and two paddings of 3).
MENU_HEIGHT = 667
TOLERANCE = 6
# The compiled design opens the menu 94 DIP below the window's top, and the
# whole menu must clear an 800 DIP tall window (screen C07).
MENU_TOP = 94
WINDOW_HEIGHT = 800

# The new menu, top to bottom: tiles, headings with their rows, the bar.
LAYOUT = [
    "New tab",
    "New window",
    "New Incognito window",
    "Browse",
    "Passwords and autofill",
    "History",
    "Downloads",
    "Bookmarks and lists",
    "Extensions",
    "Delete browsing data",
    "Page",
    "Zoom",
    "Make Text Smaller",
    "Make Text Larger",
    "Full screen",
    "Print",
    "Translate",
    "Find and edit",
    "Save and share",
    "More tools",
    "Browser",
    "Protection",
    "Forget this session",
    "About Boring Browser",
    "Settings",
    "Exit",
]
SUBMENUS = [
    "Passwords and autofill",
    "History",
    "Bookmarks and lists",
    "Extensions",
    "Find and edit",
    "Save and share",
    "More tools",
]
# Page the Reading mode press runs on: a menu row is only a command, so the
# check is that the reading side panel opens.
ARTICLE = "data:text/html,<title>t</title><h1>Hello</h1><p>" + "word " * 300 + "</p>"
# What Chromium adds to both menus when the search engine is Google: rows that
# send the page to it. "Search Google for ..." on selected words is not one.
GOOGLES = re.compile(r"\blens\b|image search|gemini|\bai\b|ask google", re.IGNORECASE)
# UIA_MenuItemControlTypeId.
MENU_ITEM = 50011
# A row that opens a submenu is 1 DIP taller than its neighbours; a row with
# a bigger icon is 2 or more (DIP, a little less for rounding to pixels).
ROW_SPREAD = 1.9
# The headings inside submenus.
HEADINGS = ("Cast", "Save", "Share", "Recent tabs")
FORGET_ROW = "Forget this session"
FORGET_TITLE = "Forget this session?"
# Visible text must never name the upstream product.
UPSTREAM = re.compile(r"chrom(e|ium)", re.IGNORECASE)
KEYS_FILE = "boring-app-menu-keys.txt"
# The keys WalkKeysForTest (boring_app_menu.cc) sends, in order: Down, Up,
# Left, Right, End (X), Home (H), Enter (E).
KEYS = "DRRL" + "D" * 20 + "XLRL" + "U" * 14 + "HDDDUXLE"
# What MouseToSettingsForTest (boring_app_menu.cc) does when asked.
MOUSE_STEPS = ("click", "drag")
# A row's name ends with its shortcut ("Downloads Ctrl+J").
SHORTCUT = re.compile(r"\s+((Ctrl|Alt|Shift|F\d+)(\+\S+)*)$")


def plain(name):
    return SHORTCUT.sub("", name.strip())


def is_app_menu_button(name):
    return name.startswith("Customize and control") or name in (
        "Chromium",
        "Boring Browser",
    )


def window_names(b, frame, wanted, timeout=10.0):
    """Names of the first window of ours, not the frame, that `wanted` likes."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for hwnd in browser_windows(b.proc.pid):
            if hwnd == frame:
                continue
            try:
                with Window(hwnd) as w:
                    names = [plain(n) for n in w.names()]
            except OSError:
                continue
            if wanted(names):
                return hwnd, names
        time.sleep(0.3)
    return None, []


def element_class(element):
    text = ctypes.c_void_p()
    try:
        _call(element, 30, ctypes.addressof(text))  # get_CurrentClassName
        return ctypes.wstring_at(text.value) if text else ""
    except OSError:
        return ""
    finally:
        if text:
            oleaut32.SysFreeString(text)


def press_menu_button(frame):
    with Window(frame) as w:
        # On chrome://boring-newtab both the location bar chip and the page's
        # hero wordmark share the name "Boring Browser"; select the real
        # BrowserAppMenuButton by UIA class name first.
        candidates = [
            e
            for name, e in w.items
            if e and name and is_app_menu_button(name) and element_class(e) == "BrowserAppMenuButton"
        ]
        if candidates:
            for pattern_id, iid, method, _label in ACTIONS:
                pattern = w.pattern(candidates[-1], pattern_id, iid)
                if pattern is None:
                    continue
                try:
                    _call(pattern, method)
                    return
                except OSError:
                    continue
                finally:
                    _release(pattern)
        last = len(w.elements(is_app_menu_button))
        calls = itertools.count(1)
        w.press(lambda n: is_app_menu_button(n) and next(calls) == last)


def open_menu(b, frame, tries=3):
    """The open app menu's window and names, opening the menu if it is shut.

    A menu on a desktop that is busy sometimes closes by itself, so a shut
    menu is opened again rather than failing the run at once."""
    for _ in range(tries):
        menu, top = window_names(b, frame, lambda ns: "Downloads" in ns, timeout=1)
        if menu:
            return menu, top
        try:
            press_menu_button(frame)
        except (LookupError, RuntimeError, OSError):
            continue
        menu, top = window_names(b, frame, lambda ns: "Downloads" in ns)
        if menu:
            return menu, top
    raise SystemExit("the app menu did not open")


# Chromium shuts an open menu as soon as another window becomes active
# (MenuPreTargetHandlerAura::OnWindowActivated). Pressing the menu button
# makes the browser window active, and on a desktop someone is using another
# program can take the foreground back a moment later (smoke_forget.py found
# the same, 2026-12-06). In smoke_all of 2026-12-08 the five rows pressed after
# New tab all came back "no control with that name": each menu had shut before
# its row took the press. WebDriver's switch to a tab activates the window too
# (Target.activateTarget), so press_opens_tab reads the tabs before the menu
# opens. A menu that shut before its row took the press is opened again, up to
# MENU_TRIES times, and the log says so each time. A menu that is open without
# the row, and a row that refuses the press in an open menu, still fail at once.
MENU_TRIES = 4


def menu_open(hwnd):
    """Whether `hwnd` is still the app menu, open and showing its rows."""
    if not ctypes.windll.user32.IsWindowVisible(hwnd):
        return False
    try:
        with Window(hwnd) as w:
            return "Downloads" in [plain(n) for n in w.names()]
    except OSError:
        return False


def in_front(b):
    """Whose window is in front, without naming another program's window."""
    try:
        ours, _title = foreground_is_ours(b.proc.pid)
    except Exception:
        return "unknown"
    return "the test browser" if ours else "another program"


def press_row(b, frame, name, verb="press"):
    """Press `name` in the app menu, opening the menu when it is shut. None when
    the row took the press, else what went wrong."""
    for attempt in range(1, MENU_TRIES + 1):
        menu, _ = open_menu(b, frame)
        try:
            with Window(menu) as w:
                w.press(lambda n: plain(n) == name)
            return None
        except (LookupError, RuntimeError, OSError) as e:
            # A menu on its way out can still be read for a moment.
            time.sleep(0.3)
            if menu_open(menu):
                return f"could not {verb} {name}: {e}"
        print(
            f"  try {attempt} of {MENU_TRIES}: the menu shut before {name} "
            f"took the press; in front: {in_front(b)}"
        )
    return f"could not {verb} {name}: the menu shut {MENU_TRIES} times"


def row_heights(hwnd):
    """{name: height in DIP} of the rows in an open menu's window."""
    scale = ctypes.windll.user32.GetDpiForWindow(hwnd) / 96
    out = {}
    with Window(hwnd) as w:
        for text, element in w.items:
            if not element or not text:
                continue
            kind = ctypes.c_int()
            _call(element, 21, ctypes.addressof(kind))  # get_CurrentControlType
            if kind.value == MENU_ITEM:
                r = rect_of(element)
                out[plain(text)] = (r.bottom - r.top) / scale
    return out


def read_submenu(b, frame, row, heights, tries=3):
    """The names inside the submenu of `row`, or a note that it did not open.
    Puts the heights of its rows into `heights`."""
    why = "no window"
    for _ in range(tries):
        menu, _ = open_menu(b, frame)
        try:
            with Window(menu) as w:
                w.press(lambda n: plain(n) == row)
        except (LookupError, RuntimeError, OSError) as e:
            why = str(e)
            continue
        hwnd, names = window_names(
            b, frame, lambda ns: bool(ns) and "Downloads" not in ns, timeout=5
        )
        if names:
            with contextlib.suppress(OSError, RuntimeError):
                heights[row] = row_heights(hwnd)
        try:
            with Window(menu) as w:
                w.press(lambda n: plain(n) == row, COLLAPSE)
        except (LookupError, RuntimeError, OSError):
            pass
        time.sleep(0.3)
        if names:
            return names
    return [f"<could not open: {why}>"]


# Where a row's content starts, in DIP from the menu's left edge, as drawn: 6
# of menu, 3 of card and 10 of row padding, then the 16 icon and 12 more.
ICON_START = 19
WORD_START = 47
# How far, in DIP, the middle of the capital may be from the icon's.
LEVEL = 1.0
PLACES = ("New tab", "New window", "New Incognito window", "Zoom", "Print",
          "Settings", "Downloads")


def ink(px, width, box, ground):
    """The box (left, top, right, bottom) of what is drawn inside `box` on the
    plain colour `ground`, or None. `px` is BGRA, top down."""
    left, top, right, bottom = box
    xs, ys = [], []
    for y in range(top, bottom):
        for x in range(left, right):
            at = (y * width + x) * 4
            if max(abs(px[at + c] - ground[c]) for c in range(3)) > 60:
                xs.append(x)
                ys.append(y)
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1) if xs else None


def row_ink(px, width, row, scale):
    """The icon of a menu row and the first letter after it, in a picture of
    the menu where the row's box is `row`: where each starts, in DIP from the
    row's left edge, and the middle of each, in DIP from its top. None when
    either is not there."""
    left, top, right, bottom = row
    # A spot inside the card, in front of the icon.
    at = ((top + bottom) // 2 * width + left + round(11 * scale)) * 4
    ground = px[at : at + 3]

    def part(start, end):
        box = (start, top + round(3 * scale), min(end, right), bottom - round(3 * scale))
        return ink(px, width, box, ground)

    icon = part(left + round(13 * scale), left + round(42 * scale))
    if not icon:
        return None
    # The word starts after a gap wider than any in the icon.
    x, blank = icon[0], 0
    while blank < 6 * scale and x < left + 70 * scale:
        x += 1
        blank = 0 if part(x, x + 1) else blank + 1
    icon = part(icon[0], x)
    word = part(x, left + round(80 * scale))
    if not word:
        return None
    # Its capital is at least 7 wide at 13px.
    letter = part(word[0], word[0] + round(7 * scale))
    return {
        "icon": round((icon[0] - left) / scale, 1),
        "word": round((letter[0] - left) / scale, 1),
        "iconMiddle": round(((icon[1] + icon[3]) / 2 - top) / scale, 2),
        "letterMiddle": round(((letter[1] + letter[3]) / 2 - top) / scale, 2),
    }


def read_places(menu):
    """The boxes, in DIP, of the rows and buttons check_places looks at, by UI
    Automation, and what is drawn in the Downloads row, from a picture."""
    boxes = {}
    with Window(menu) as w:
        for name, element in w.items:
            if element and plain(name) in PLACES:
                r = rect_of(element)
                boxes.setdefault(plain(name), (r.left, r.top, r.right, r.bottom))
    scale = (ctypes.windll.user32.GetDpiForWindow(menu) or 96) / 96
    places = {"boxes": {n: [round(v / scale, 1) for v in b] for n, b in boxes.items()}}
    if "Downloads" in boxes:
        x, y, _, _ = window_rect(menu)
        width, _, px = grab_raw(menu)
        left, top, right, bottom = boxes["Downloads"]
        row = (left - x, top - y, right - x, bottom - y)
        places["downloads"] = row_ink(px, width, row, scale)
    return places


def check_places(places):
    boxes = places.get("boxes", {})
    missing = [n for n in PLACES if n not in boxes]
    if missing:
        return [f"could not measure {missing}"]
    problems = []
    widths = [round(boxes[n][2] - boxes[n][0], 1) for n in PLACES[:3]]
    if max(widths) - min(widths) > 1.5:  # a rounded edge on each side
        problems.append(f"the top buttons are {widths} wide, not equal")
    gap = round(boxes["Print"][1] - boxes["Zoom"][3], 1)
    if abs(gap) > 1:
        problems.append(f"Print starts {gap} under Zoom: the Page rows are not one card")
    bar = round(boxes["Settings"][3] - boxes["Settings"][1], 1)
    if abs(bar - 34) > 1:
        problems.append(f"Settings is {bar} high, not 34")
    row = places.get("downloads")
    if not row:
        return [*problems, "could not measure the Downloads row"]
    off = round(row["letterMiddle"] - row["iconMiddle"], 2)
    if abs(off) > LEVEL:
        problems.append(f"the D of Downloads is {off} under the middle of its icon")
    # The glyph starts up to 4 inside its 16 box, the D about 1 after its start.
    if not ICON_START - 0.5 <= row["icon"] <= ICON_START + 4.5:
        problems.append(f"the Downloads icon starts at {row['icon']}, not {ICON_START}")
    if not WORD_START - 0.5 <= row["word"] <= WORD_START + 2.5:
        problems.append(f"the word Downloads starts at {row['word']}, not {WORD_START}")
    return problems


def read_menu(b, frame, shot):
    menu, top = open_menu(b, frame)
    try:
        height = shoot_popup(menu, shot)
    except (OSError, ValueError) as e:
        print("could not measure the menu:", e)
        height = None
    places = {}
    try:
        places = read_places(menu)
    except (OSError, RuntimeError, ValueError, IndexError) as e:
        print("could not measure the rows:", e)
    rows = {}
    subs = {row: read_submenu(b, frame, row, rows) for row in SUBMENUS if row in top}
    return {"top": top, "submenus": subs, "height": height, "places": places, "rows": rows}


def handles(b):
    return b._req("GET", f"/session/{b.sid}/window/handles")["value"]


def tab_urls(b):
    """{handle: url} of every tab; the driver ends up on the last one."""
    urls = {}
    for handle in handles(b):
        b._req("POST", f"/session/{b.sid}/window", {"handle": handle})
        urls[handle] = b.current_url()
    return urls


def press_opens_tab(b, frame, name, url_prefix):
    """Press `name` in the open menu; None when a tab came to show a page at
    the prefix (a new tab, the tab in front, or one that was already open,
    as Settings is), else what went wrong. The driver is left on that tab."""
    # Before the menu opens: switching tabs activates the window, which shuts
    # an open menu.
    before = tab_urls(b)
    why = press_row(b, frame, name)
    if why:
        return why
    deadline = time.time() + 10
    now = before
    while time.time() < deadline:
        now = tab_urls(b)
        for handle, url in now.items():
            if url.startswith(url_prefix) and before.get(handle) != url:
                b._req("POST", f"/session/{b.sid}/window", {"handle": handle})
                return None
        time.sleep(0.3)
    changed = [u for h, u in now.items() if before.get(h) != u]
    return f"{name} opened {changed}" if changed else f"{name} opened nothing"


def check_layout(menu):
    top = menu["top"]
    problems = []
    if top != LAYOUT:
        missing = [n for n in LAYOUT if n not in top]
        extra = [n for n in top if n not in LAYOUT]
        repeated = sorted({n for n in top if top.count(n) > 1})
        if missing:
            problems.append(f"missing at the top level: {missing}")
        if extra:
            problems.append(f"extra at the top level: {extra}")
        if repeated:
            problems.append(f"repeated at the top level: {repeated}")
        if not (missing or extra or repeated):
            problems.append(f"order is {top}")
    height = menu.get("height")
    if height is None:
        problems.append("the menu's height was not measured")
    elif abs(height - MENU_HEIGHT) > TOLERANCE:
        problems.append(f"the menu is {height:.0f} DIP tall, not {MENU_HEIGHT}")
    if height is not None and MENU_TOP + height > WINDOW_HEIGHT:
        problems.append(
            f"the menu ({height:.0f} DIP from {MENU_TOP}) does not clear a "
            f"{WINDOW_HEIGHT} DIP tall window"
        )
    for row, names in menu["submenus"].items():
        if not names or names[0].startswith("<could not open"):
            problems.append(f"submenu {row} did not open")
    return problems


def check_rows(menu):
    """The rows of one submenu are one height, so their icons are one size, and
    its headings are one height, a row's or less."""
    problems = []
    for sub in menu["submenus"]:
        every = menu["rows"].get(sub) or {}
        rows = {name: h for name, h in every.items() if name not in HEADINGS}
        heads = {name: h for name, h in every.items() if name in HEADINGS}
        if heads and rows and not (
            max(heads.values()) - min(heads.values()) < 1 and max(heads.values()) <= min(rows.values())
        ):
            problems.append(f"submenu {sub}: the headings are not one height, a row's or less: {heads}, rows {min(rows.values()):.1f}")
        if not rows:
            problems.append(f"the rows of submenu {sub} were not measured")
        elif max(rows.values()) - min(rows.values()) > ROW_SPREAD:
            tallest = max(rows, key=rows.get)
            problems.append(
                f"submenu {sub}: {tallest!r} is {rows[tallest]:.1f} DIP tall, "
                f"others {min(rows.values()):.1f}"
            )
    return problems


def check_upstream_names(menu):
    """No entry of the menu or of a submenu says Chrome or Chromium."""
    seen = [("top level", n) for n in menu["top"]]
    for row, names in menu["submenus"].items():
        seen += [(row, n) for n in names]
    return [f"{where} shows {n!r}" for where, n in seen if UPSTREAM.search(n)]


def targets(b):
    """(type, url) of every DevTools target in the browser."""
    infos = b._req(
        "POST",
        f"/session/{b.sid}/goog/cdp/execute",
        {"cmd": "Target.getTargets", "params": {}},
    )["value"]["targetInfos"]
    return [(t["type"], t["url"]) for t in infos]


def press_reading_mode(b, frame):
    """Press Reading mode in More tools; None when the reading side panel
    opened, else what went wrong."""
    b.get(ARTICLE)
    time.sleep(1)
    for attempt in range(1, MENU_TRIES + 1):
        why = press_row(b, frame, "More tools", verb="open")
        if why:
            return why
        sub, _ = window_names(b, frame, lambda ns: "Reading mode" in ns, timeout=5)
        if not sub:
            return "More tools did not show Reading mode"
        try:
            with Window(sub) as w:
                w.press(lambda n: plain(n) == "Reading mode")
            break
        except (LookupError, RuntimeError, OSError) as e:
            time.sleep(0.3)
            if ctypes.windll.user32.IsWindowVisible(sub):
                return f"could not press Reading mode: {e}"
        print(
            f"  try {attempt} of {MENU_TRIES}: More tools shut before Reading "
            f"mode took the press; in front: {in_front(b)}"
        )
    else:
        return f"could not press Reading mode: the menu shut {MENU_TRIES} times"
    deadline = time.time() + 10
    while time.time() < deadline:
        if any("read-anything-side-panel" in url for _, url in targets(b)):
            return None
        time.sleep(0.3)
    return "Reading mode opened no reading side panel"


def press_forget(b, frame):
    """Press Forget this session; None when it asked first and Cancel kept
    every tab, else what went wrong. Forget itself is smoke_forget.py's."""
    before = set(handles(b))
    why = press_row(b, frame, FORGET_ROW)
    if why:
        return why
    deadline = time.time() + 10
    dialog = None
    while time.time() < deadline and not dialog:
        for hwnd in browser_windows(b.proc.pid):
            try:
                with Window(hwnd) as w:
                    names = [plain(n) for n in w.names()]
            except OSError:
                continue
            if FORGET_TITLE in names and "Cancel" in names and "Forget" in names:
                dialog = hwnd
                break
        time.sleep(0.3)
    if not dialog:
        return f"{FORGET_ROW} asked nothing"
    try:
        with Window(dialog) as w:
            title = rect_of(w.elements(lambda n: n == FORGET_TITLE)[-1])
            text = rect_of(w.elements(lambda n: n.startswith("This closes every"))[-1])
            scale = (ctypes.windll.user32.GetDpiForWindow(dialog) or 96) / 96
            gap = round((text.top - title.bottom) / scale, 1)
            w.press(lambda n: plain(n) == "Cancel")
    except (LookupError, RuntimeError, OSError) as e:
        return f"could not press Cancel: {e}"
    time.sleep(1.5)
    if set(handles(b)) != before:
        return f"Cancel on {FORGET_ROW} still closed or opened tabs"
    if abs(gap - 8) > 2:
        return f"the text of {FORGET_TITLE} starts {gap} under its title, not 8"
    return None


def walk_keys(args):
    """The keyboard walk: --boring-open-app-menu=keys opens the menu and
    sends it key events inside the browser (boring_app_menu.cc,
    WalkKeysForTest), which writes (key, selection) after each. Returns
    those and whether the Enter at the end opened Settings."""
    with (
        tempfile.TemporaryDirectory(
            prefix="app-menu-keys-", dir=os.environ.get("TMP") or None
        ) as profile,
        Browser(
            user_data_dir=profile,
            args=[*args, "--boring-open-app-menu=keys"],
            headful=True,
        ) as b,
    ):
        b.get("chrome://boring-newtab")
        report = os.path.join(profile, KEYS_FILE)
        deadline = time.time() + 20
        while time.time() < deadline and not os.path.exists(report):
            time.sleep(0.3)
        time.sleep(0.5)
        settings = False
        while time.time() < deadline + 5 and not settings:
            for handle in handles(b):
                b._req("POST", f"/session/{b.sid}/window", {"handle": handle})
                settings = settings or b.current_url().startswith("chrome://settings")
            time.sleep(0.3)
        text = ""
        if os.path.exists(report):
            with open(report, encoding="utf-8") as f:
                text = f.read()
    steps = [line.split(" ", 1) for line in text.splitlines() if " " in line]
    return [(k, plain(n.replace("&", ""))) for k, n in steps], settings


def check_keys(steps, settings):
    """Left and Right move across the tiles and the bar; Up and Down step
    through a row's buttons first, as in the stock zoom row, and never stop
    on a heading; Enter presses the selected button."""
    problems = [] if settings else ["Enter on Settings opened no Settings page"]
    if "".join(k for k, _ in steps) != KEYS:
        return [f"the key walk stopped after {len(steps)} keys: {steps}", *problems]
    names = [name for _, name in steps]
    if set(names) & {"Browse", "Page", "Browser"}:
        problems.append(f"a heading took the selection: {names}")
    want = {
        0: "New tab",
        1: "New window",  # Right
        2: "New Incognito window",  # Right
        3: "New window",  # Left
        24: "Exit",  # End
        25: "Settings",  # Left
        26: "Exit",  # Right
        27: "Settings",  # Left
        42: "New tab",  # Home
        45: "Passwords and autofill",  # Down past Browse
        46: "New Incognito window",  # Up past Browse
        47: "Exit",  # End
        48: "Settings",  # Left, then Enter
    }
    for i, name in want.items():
        if names[i] != name:
            problems.append(f"key {i + 1} ({KEYS[i]}) selected {names[i]}, not {name}")
    down, up = names[4:24], names[28:42]
    for walk, pairs in (
        (
            down,
            [
                ("New Incognito window", "Passwords and autofill"),
                ("Delete browsing data", "Make Text Smaller"),
                ("More tools", "Protection"),
            ],
        ),
        (
            up,
            [
                ("Protection", "More tools"),
                ("Make Text Smaller", "Delete browsing data"),
            ],
        ),
    ):
        for a, b in pairs:
            if not any(walk[k : k + 2] == [a, b] for k in range(len(walk) - 1)):
                problems.append(f"no step from {a} to {b} in {walk}")
    return problems


def mouse_opens_settings(args, step):
    """--boring-open-app-menu=click or =drag opens the menu and sends it mouse
    events inside the browser (boring_app_menu.cc, MouseToSettingsForTest),
    ending with the button let go on Settings. None when that opened the
    Settings page, else what went wrong."""
    with (
        tempfile.TemporaryDirectory(
            prefix=f"app-menu-{step}-", dir=os.environ.get("TMP") or None
        ) as profile,
        Browser(
            user_data_dir=profile,
            args=[*args, f"--boring-open-app-menu={step}"],
            headful=True,
        ) as b,
    ):
        b.get("chrome://boring-newtab")
        deadline = time.time() + 20
        while time.time() < deadline:
            if any(u.startswith("chrome://settings") for u in tab_urls(b).values()):
                return None
            time.sleep(0.3)
    return f"mouse {step}: letting go on Settings opened no Settings page"


def menus_with_google(args):
    """What is wrong with the two menus when the search engine is Google."""
    with tempfile.TemporaryDirectory(
        prefix="app-menu-google-", dir=os.environ.get("TMP") or None
    ) as profile:
        choose_engine(profile, "Google")
        with Browser(user_data_dir=profile, args=args, headful=True) as b:
            b.get(ARTICLE)
            frame = frame_window(CHROME, under=b.proc.pid)
            menu, top = open_menu(b, frame)
            with (
                contextlib.suppress(LookupError, RuntimeError, OSError),
                Window(frame) as w,
            ):
                w.press(is_app_menu_button, COLLAPSE)
            for kind in ("mousePressed", "mouseReleased"):
                press = {"type": kind, "x": 400, "y": 30, "button": "right"}
                b._req(
                    "POST",
                    f"/session/{b.sid}/goog/cdp/execute",
                    {
                        "cmd": "Input.dispatchMouseEvent",
                        "params": {**press, "clickCount": 1},
                    },
                )
            _, page = window_names(
                b, frame, lambda ns: any(n.startswith("View page source") for n in ns)
            )
    print("with Google, the page's menu:", page)
    problems = []
    if top != LAYOUT:
        extra = [n for n in top if n not in LAYOUT] or top
        problems.append(f"with Google as the search engine the menu has {extra}")
    if not page:
        problems.append("the page's right-click menu did not open")
    google = [n for n in page if GOOGLES.search(n)]
    if google:
        problems.append(f"with Google as the search engine a page's menu has {google}")
    return problems


def compare(before, after):
    problems = []
    gone = sorted(set(before["top"]) - set(after["top"]))
    if gone:
        problems.append(f"gone from the top level: {gone}")
    for row, names in before["submenus"].items():
        now = after["submenus"].get(row, [])
        lost = sorted(set(names) - set(now))
        if lost:
            problems.append(f"gone from {row}: {lost}")
    return problems


def parse_args(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--save", help="write what the menu holds to this file")
    ap.add_argument("--compare", help="a file --save wrote on the old build")
    ap.add_argument("--dark", action="store_true")
    ap.add_argument("--shot", help="keep the picture of the open menu here")
    page_checks.add_captures_option(ap)
    return ap.parse_args(argv)


def main(argv=None):
    opts = parse_args(argv)
    ctypes.windll.shcore.SetProcessDpiAwareness(2)

    args = [
        "--disable-background-mode",
        "--disable-boring-updates",
        "--disable-boring-list-updates",
        "--window-size=1360,900",
    ]
    if opts.dark:
        args.append("--force-dark-mode")
    pressed = []
    with (
        tempfile.TemporaryDirectory(
            prefix="app-menu-", dir=os.environ.get("TMP") or None
        ) as profile,
        Browser(user_data_dir=profile, args=args, headful=True) as b,
    ):
        b.get("chrome://boring-newtab")
        frame = frame_window(CHROME, under=b.proc.pid)
        menu = read_menu(b, frame, opts.shot or os.path.join(profile, "menu.png"))
        both = page_checks.save_capture(
            opts.shot or os.path.join(profile, "menu.png"), "menu", "c07", dark=opts.dark, folder=opts.captures
        )
        if both:
            print("saved", both)
        if not opts.dark:
            for name, prefix in (
                ("New tab", "chrome://"),
                ("Settings", "chrome://settings"),
                ("Protection", "chrome://boring-protection"),
                ("About Boring Browser", "chrome://settings/help"),
            ):
                pressed.append(press_opens_tab(b, frame, name, prefix))
            pressed.append(press_reading_mode(b, frame))
            pressed.append(press_forget(b, frame))
    steps, settings = [], False
    if opts.dark:
        print("dark run: skipped theme-independent functional launches")
    else:
        steps, settings = walk_keys(args)
        pressed += [mouse_opens_settings(args, step) for step in MOUSE_STEPS]
        pressed += menus_with_google(args)

    print("top level:", menu["top"])
    if not opts.dark:
        print("keys:", steps)
    for row, names in menu["submenus"].items():
        print(f"{row}: {names}")
    if opts.save:
        with open(opts.save, "w", encoding="utf-8") as f:
            json.dump(menu, f, indent=1)
        print("saved", opts.save)
    print("places:", json.dumps(menu["places"]))
    problems = check_layout(menu) + check_rows(menu) + check_upstream_names(menu)
    problems += check_places(menu["places"])
    problems += [p for p in pressed if p]
    if not opts.dark:
        problems += check_keys(steps, settings)
    if opts.compare:
        with open(opts.compare, encoding="utf-8") as f:
            problems += compare(json.load(f), menu)
    for p in problems:
        print("FAIL", p)
    print("PASS" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
