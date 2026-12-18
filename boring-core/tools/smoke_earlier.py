#!/usr/bin/env python3
"""Smoke test: Earlier tabs (ledger item 16, compiled screen C08).

Runs the real browser with temp profiles under E:\\tmp. Timers are shortened
with the --boring-earlier-*-seconds switches (they only shorten timers). A
small local server on 127.0.0.1 serves the pages. WebDriver counts tabs, UI
Automation on our own window reads names and presses buttons, PrintWindow
photographs our window. No input is sent from the OS.

What it asserts (nothing is asserted that was not looked at):
  1. Off by default: a fresh profile, tabs left alone past the shortened
     day: no tab closes, no "Boring Earlier Tabs" file, no chip.
  2. Switched on (pref seeded): background tabs move after the shortened
     day, the active tab stays, the file exists and parses, every entry is a
     web address, the chip is named "Earlier N". The chip sits on the tabs'
     own middle line, its word too, 8 DIP after the last tab and 4 before the
     New tab button (strip_checks.py).
  3. Never moves: a tab with a leave-this-site handler, and a chrome:// tab,
     stay open while others move.
  4. Incognito: with the switch on, a private window records nothing (no
     file, no chip).
  5. Reopen: a row in the pop-up opens a tab (handles +1) and leaves the
     list. Clear: "Clear earlier tabs" then "Clear" empties the file and
     leaves open tabs alone.
  6. Expiry: entries older than the shortened 30 days leave the file; the
     page is still in History.
  7. History: clearing browsing history removes the matching entries.
  8. Version guard: a file with version 2 is never written and no tab moves.
  9. Captures: PrintWindow of the pop-up, light and dark (--captures).
 10. Side tabs (screen C09): with side tabs and Earlier on, tabs still move;
     the list's Earlier section shows "Earlier", "kept 30 days" and the
     newest moved tab; pressing that row reopens the tab (handles +1), the
     entry leaves the file and the row goes. Earlier off, with an entry
     left in the file: no section.
Not checked here: pinned and grouped tabs (no hook can pin or group a tab
without input, so the rule is code only), a tab playing audio, unsaved form
input, the Settings switch and the first-run row (not reachable without
input).

Usage: python boring-core/tools/smoke_earlier.py [--out DIR] [--captures DIR]
"""

import argparse
import ctypes
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import page_checks
import smoke_sidetabs
import strip_checks
from capture_native import frame_window, grab
from drive import CHROME, Browser
from smoke_local import Checks
from smoke_site_panel import Window, browser_windows, rect_of

# Chrome's parent: chromedriver, set as each Browser starts.
DRIVER_PID = [None]

FILE_NAME = "Boring Earlier Tabs"
FAST = [
    "--boring-earlier-idle-seconds=3",
    "--boring-earlier-check-seconds=1",
    "--boring-earlier-settle-seconds=1",
]
# Wait long enough past idle + settle + check cycles for negative assertions
# (proving no tab moved when Earlier is off, in incognito, or version-guarded).
NO_MOVE_WAIT = 6.0
CLEAR_HISTORY_JS = """
const done = arguments[arguments.length - 1];
// Initialize first, as Settings' own dialog does: the handler answers only
// a page it has allowed, and a clear sent before that crashes the browser.
import('chrome://resources/js/cr.js')
  .then(m => m.sendWithPromise('initializeClearBrowsingData')
    .then(() => m.sendWithPromise('clearBrowsingData',
                                  ['browser.clear_data.browsing_history'], 0)))
  .then(() => done(true), e => done('error: ' + e));
"""


# A page that never stops drawing, so that the end of a slide is in our pictures
# (smoke_sidetabs.draw_again). That function's own way goes through the tabs,
# which takes the keyboard off the row whose ring is looked at here.
DRAWING = (
    "<style>i{position:fixed;left:50%;top:50%;width:2px;height:2px;background:#888;"
    "animation:a .3s infinite alternate}@keyframes a{to{opacity:.5}}</style><i></i>"
)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.strip("/") or "Home"
        script = ""
        if name.startswith("Guarded"):
            script = "<script>window.onbeforeunload = () => 'x';</script>"
        if name.startswith(("Side", "Page")):
            script = DRAWING
        body = f"<!doctype html><title>{name}</title><p>{name}</p>{script}".encode()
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


# --- pure helpers, tested without a browser ------------------------------


def make_entry(entry_id, url, moved_ms, last_used_ms=None, title="A page"):
    """One entry as the browser writes it (times are decimal text)."""
    return {
        "id": entry_id,
        "moved": str(moved_ms),
        "last_used": str(moved_ms if last_used_ms is None else last_used_ms),
        "title": title,
        "url": url,
        "selected_index": 0,
        "navigations": [{"url": url, "title": title}],
    }


def file_text(entries, version=1):
    return json.dumps({"version": version, "entries": entries})


def parse_file(text):
    """The entries of a file's text, or None when it is not ours."""
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return None
    return data["entries"]


def web_only(entries):
    return all(str(e.get("url", "")).startswith(("http://", "https://")) for e in entries)


def chip_count(names):
    """The number on the chip from the names on our window ("Earlier 3"), or
    None when there is no chip."""
    for name in names:
        parts = name.split()
        if len(parts) == 2 and parts[0] == "Earlier" and parts[1].isdigit():
            return int(parts[1])
    return None


def now_ms():
    return int(time.time() * 1000)


def earlier_file(profile):
    return Path(profile) / "Default" / FILE_NAME


def read_entries(profile, timeout=5.0):
    """The tabs in the Earlier file, or None when there is no file. Windows
    refuses a read in the moment the browser replaces or deletes it: then
    again, until `timeout`."""
    path = earlier_file(profile)
    deadline = time.monotonic() + timeout
    while path.exists():
        try:
            return parse_file(path.read_text(encoding="utf-8"))
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)
        except FileNotFoundError:
            pass
    return None


def seed_prefs(profile, enabled, *, opaque=False):
    default = Path(profile) / "Default"
    default.mkdir(parents=True, exist_ok=True)
    boring = {}
    if enabled:
        boring["earlier"] = {"enabled": True}
    if opaque:
        # Turn Desktop Acrylic glass off so PrintWindow strip geometry reads
        # exact opaque surface colours (same as smoke_toolbar.py's opaque_prefs).
        boring["appearance"] = {"glass": False}
    prefs = {"boring": boring} if boring else {}
    (default / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")


# --- browser side ---------------------------------------------------------


def handles(b):
    return b._req("GET", f"/session/{b.sid}/window/handles")["value"]


def wait_for(fn, timeout=30.0, step=0.1):
    deadline = time.monotonic() + timeout
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(step)
        value = fn()
    return value


def names_of(pid):
    try:
        with Window(frame_window(CHROME, under=pid)) as w:
            return w.names()
    except (LookupError, RuntimeError, OSError):
        return []


def tab_marks(pid):
    """How many "Close" buttons our window shows: one per tab plus the same
    few every time. Compared with itself it counts tabs without asking
    chromedriver. Any WebDriver request about the tabs attaches DevTools to
    every one, and Chromium's own rule never puts a tab with DevTools
    attached to sleep, so a test that listed the tabs first would test
    nothing."""
    return names_of(pid).count("Close")


def open_pages(b, base, kinds):
    for kind in kinds:
        b.run("window.open(arguments[0])", [f"{base}/{kind}"])
    if kinds and DRIVER_PID[0] is not None:
        # Poll UIA (never handles(b), which attaches DevTools and blocks sleeping).
        wait_for(
            lambda: all(any(n.startswith(k) for n in names_of(DRIVER_PID[0])) for k in kinds),
            10,
        )


def pressing(pid, name_wanted):
    """Press the first control named so, in the frame or in a pop-up of ours."""
    for hwnd in browser_windows(pid):
        try:
            with Window(hwnd) as w:
                if any(name_wanted(n) for n in w.names()):
                    return w.press(name_wanted)
        except (LookupError, OSError):
            continue
    return None


def popup_names(pid):
    out = []
    for hwnd in browser_windows(pid):
        try:
            with Window(hwnd) as w:
                out.extend(w.names())
        except OSError:
            continue
    return out


def footer_fits(pid, labels):
    """Screen C08: each footer button is at least as wide as its whole text
    (Segoe UI 12px at the window's scale, the buttons' own size), so neither
    reads "Show..." or "Clear earlier...".
    {label: (button width, text width)} for the labels found."""
    from ctypes import wintypes

    from smoke_site_panel import _call  # noqa: PLC0415

    gdi32, user32 = ctypes.windll.gdi32, ctypes.windll.user32
    out = {}
    for hwnd in browser_windows(pid):
        try:
            with Window(hwnd) as w:
                scale = user32.GetDpiForWindow(hwnd) / 96 or 1
                dc = user32.GetDC(None)
                font = gdi32.CreateFontW(-round(12 * scale), 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0,
                                         "Segoe UI")
                old = gdi32.SelectObject(dc, font)
                try:
                    for text, element in w.items:
                        if element and text in labels:
                            rect = wintypes.RECT()
                            _call(element, 43, ctypes.addressof(rect))
                            size = wintypes.SIZE()
                            gdi32.GetTextExtentPoint32W(dc, text, len(text), ctypes.byref(size))
                            out[text] = (rect.right - rect.left, size.cx)
                finally:
                    gdi32.SelectObject(dc, old)
                    gdi32.DeleteObject(font)
                    user32.ReleaseDC(None, dc)
        except (LookupError, OSError):
            continue
    return out


def footer_places(pid, row, first, last):
    """How far the footer's first button starts after a row's left side, and its
    last one ends before the row's right side, in DIP. None when one is missing.
    The headings' words are 10 in from a row's left side and a row's site name 8
    from its right side; a footer button has 8 beside its words."""
    user32 = ctypes.windll.user32
    for hwnd in browser_windows(pid):
        try:
            with Window(hwnd) as w:
                # A button before the words in it, which have its name too.
                found = {text: rect_of(e) for text, e in reversed(w.items) if e and text in (row, first, last)}
        except (LookupError, OSError):
            continue
        if len(found) == 3:
            scale = user32.GetDpiForWindow(hwnd) / 96 or 1
            return [
                round((found[first].left - found[row].left) / scale, 1),
                round((found[row].right - found[last].right) / scale, 1),
            ]
    return None


def new_profile(tmp, enabled, *, opaque=False):
    profile = Path(tmp) / "profile"
    seed_prefs(profile, enabled, opaque=opaque)
    return profile


def scenario_off(base, checks):
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = new_profile(tmp, False)
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", *FAST]) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            b.get(base + "/")
            open_pages(b, base, ["Page1", "Page2", "Page3"])
            before = tab_marks(DRIVER_PID[0])
            # Negative timer check: wait past idle + settle + check cycles.
            time.sleep(NO_MOVE_WAIT)
            now = tab_marks(DRIVER_PID[0])
            checks("off by default: no tab closed", before > 0 and now == before, f"{before} -> {now}")
            checks("off by default: no file kept", not earlier_file(profile).exists())
            checks("off by default: no chip", chip_count(names_of(DRIVER_PID[0])) is None)


def scenario_on(base, out, captures, checks):
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = new_profile(tmp, True, opaque=True)
        args = ["--window-size=1280,800", *FAST, "--boring-open-earlier"]
        with Browser(headful=True, user_data_dir=str(profile), args=args) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            pid = b.proc.pid
            b.get(base + "/")
            b.run("window.open('chrome://version')")
            wait_for(lambda: any("About Version" in n or "version" in n.lower() for n in names_of(pid)), 10)
            open_pages(b, base, ["Page1", "Page2", "Guarded1", "Page3", "Page4"])
            before = tab_marks(pid)
            moved = wait_for(lambda: (read_entries(profile) or []), 40)
            checks("on: tabs moved to the file", bool(moved), f"{len(moved or [])}")
            wait_for(lambda: tab_marks(pid) < before, 10)
            after = tab_marks(pid)
            checks("on: open tabs went down", before > 0 and after < before, f"{before} -> {after}")
            wait_for(
                lambda: (
                    (c := chip_count(names_of(pid))) is not None
                    and c == len(read_entries(profile) or [])
                ),
                15,
            )
            entries = read_entries(profile) or []
            checks("on: every entry is a web address", bool(entries) and web_only(entries))
            checks("on: the leave-this-site tab was not moved",
                   not any("Guarded" in e.get("url", "") for e in entries))
            checks("on: the chrome:// tab was not moved",
                   not any(e.get("url", "").startswith("chrome:") for e in entries))
            count = chip_count(names_of(pid))
            checks("on: the chip is named Earlier and the count", count == len(entries),
                   f"chip {count}, file {len(entries)}")
            facts = strip_checks.strip_facts(*strip_checks.read_window(
                frame_window(CHROME, under=pid), Path(out) / "earlier-chip.png"))
            for key in ("chip", "chip_word", "tab_to_chip", "chip_to_plus"):
                checks(f"on: the chip's place: {key} was found", facts[key] is not None, str(facts))
            for what, holds in strip_checks.strip_ok(facts).items():
                checks(f"on: tab strip: {what}", holds, str(facts))
            # The pop-up opened by --boring-open-earlier.
            wait_for(lambda: "Clear earlier tabs" in popup_names(pid), 10)
            names = popup_names(pid)
            checks("the pop-up shows its title and Clear", "Clear earlier tabs" in names,
                   str(sorted(names))[:300])
            show_all = f"Show all {len(entries)}"
            checks("the footer reads Show all N and Clear earlier tabs",
                   show_all in names and "Clear earlier tabs" in names, str(sorted(names))[:300])
            fits = footer_fits(pid, {show_all, "Clear earlier tabs"})
            checks("both footer buttons are wide enough for their whole text",
                   len(fits) == 2 and all(w >= t for w, t in fits.values()), str(fits))
            shoot(out, captures, checks, "light")
            # Reopen: press a row (its title is the page's title).
            titles = [e["title"] for e in entries]
            row = next((n for n in names if n in titles), None)
            places = row and footer_places(pid, row, show_all, "Clear earlier tabs")
            checks("the footer's words start under the headings and end under the rows' site names",
                   places == [2, 0], str(places))
            if row:
                open_before = len(handles(b))
                pressing(pid, lambda n, r=row: n == r)
                reopened = wait_for(lambda: len(handles(b)) == open_before + 1, 10)
                checks("Reopen: a row opens a tab", bool(reopened))
                left = wait_for(lambda: len(read_entries(profile) or []) == len(entries) - 1, 10)
                checks("Reopen: the entry left the file", bool(left))
            else:
                checks("Reopen: a row to press", False, str(sorted(names))[:300])
            # Clear: press, then confirm.
            tabs_before = len(handles(b))
            cleared = False
            steps = []
            # A row press closes the pop-up; the chip opens it again.
            if row:
                wait_for(lambda: "Clear earlier tabs" not in popup_names(pid), 10)
                for _ in range(5):
                    try:
                        steps.append(f"chip {pressing(pid, lambda n: chip_count([n]) is not None)}")
                    except RuntimeError as e:
                        steps.append(f"chip refused {str(e)[:60]}")
                        time.sleep(0.2)
                        continue
                    if wait_for(lambda: "Clear earlier tabs" in popup_names(pid), 4):
                        break
            asked = pressing(pid, lambda n: n == "Clear earlier tabs")
            steps.append(f"ask {asked}")
            if asked is not None:
                wait_for(lambda: "Clear" in popup_names(pid), 5)
                confirmed = pressing(pid, lambda n: n == "Clear")
                steps.append(f"confirm {confirmed}")
                if confirmed is not None:
                    cleared = bool(wait_for(lambda: (read_entries(profile) or []) == [], 10))
            steps.append(f"file {read_entries(profile)}")
            checks("Clear: asks, then empties the file", cleared, "; ".join(steps)[:400])
            checks("Clear: open tabs untouched", len(handles(b)) >= tabs_before - 1)


def shoot(out, folder, checks, theme):
    try:
        hwnd = frame_window(CHROME, under=DRIVER_PID[0])
    except (LookupError, RuntimeError, OSError) as e:
        checks("our window to photograph", False, str(e))
        return
    # Tiny DWM settle so PrintWindow captures the settled popup frame.
    time.sleep(0.15)
    path = Path(out) / f"earlier-{theme}.png"
    grab(hwnd, str(path))
    print("saved", path)
    both = page_checks.save_capture(path, "earlier", "C08", dark=(theme == "dark"),
                                    folder=folder, label="c08-earlier")
    if both:
        print("saved", both)


def scenario_incognito(base, checks):
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = new_profile(tmp, True)
        args = ["--window-size=1280,800", "--incognito", *FAST]
        with Browser(headful=True, user_data_dir=str(profile), args=args) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            b.get(base + "/")
            open_pages(b, base, ["Page1", "Page2", "Page3"])
            before = tab_marks(DRIVER_PID[0])
            # Negative timer check: wait past idle + settle + check cycles.
            time.sleep(NO_MOVE_WAIT)
            now = tab_marks(DRIVER_PID[0])
            checks("incognito: nothing moved", before > 0 and now == before, f"{before} -> {now}")
            checks("incognito: nothing recorded", not earlier_file(profile).exists())
            checks("incognito: no chip", chip_count(names_of(DRIVER_PID[0])) is None)


def scenario_expiry_and_history(base, checks):
    """Combine expiry (old entries pruned on startup) and history deletion
    (fresh entry kept past expiry, then removed when browsing history clears)
    into one browser session."""
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = new_profile(tmp, False)
        old = now_ms() - 600_000
        entries = [
            make_entry("old1", f"{base}/Old1", old, title="Old1"),
            make_entry("old2", f"{base}/Old2", old, title="Old2"),
            make_entry("h1", f"{base}/Hist1", now_ms(), title="Hist1"),
        ]
        earlier_file(profile).write_text(file_text(entries), encoding="utf-8")
        # keep=120s: old1/old2 (600s old) expire immediately; h1 (0s old) stays until cleared.
        args = ["--window-size=1280,800", *FAST, "--boring-earlier-keep-seconds=120"]
        with Browser(headful=True, user_data_dir=str(profile), args=args) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            expired = wait_for(
                lambda: [e["id"] for e in (read_entries(profile) or [])] == ["h1"],
                25,
            )
            checks("expiry: old entries left the file", bool(expired), str(read_entries(profile)))
            b.get(base + "/Hist1")
            wait_for(lambda: b.run("return document.readyState") == "complete", 10)
            # Tiny settle so HistoryService commits the visit before clearing.
            time.sleep(0.15)
            b.get("chrome://settings/clearBrowserData")
            wait_for(lambda: b.run("return document.readyState") == "complete", 10)
            result = b.run_async(CLEAR_HISTORY_JS)
            gone = wait_for(lambda: read_entries(profile) == [], 15)
            checks("history: clearing history removed the entry", bool(gone), str(result))


def scenario_version(base, checks):
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = new_profile(tmp, True)
        text = file_text([make_entry("v2", f"{base}/V2", now_ms())], version=2)
        earlier_file(profile).write_text(text, encoding="utf-8")
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", *FAST]) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            b.get(base + "/")
            open_pages(b, base, ["Page1", "Page2"])
            before = tab_marks(DRIVER_PID[0])
            # Negative timer check: wait past idle + settle + check cycles.
            time.sleep(NO_MOVE_WAIT)
            now = tab_marks(DRIVER_PID[0])
            checks("version guard: no tab moved", before > 0 and now == before, f"{before} -> {now}")
        same = earlier_file(profile).read_text(encoding="utf-8") == text
        checks("version guard: the file was never written", same)


# --- side tabs: the Earlier section in the list (cui-look-4) ----------------

SECTION_NOTE = "kept 30 days"


def seed_side_prefs(profile, enabled):
    """Side tabs on, Earlier tabs on or off, written before the browser starts."""
    default = Path(profile) / "Default"
    default.mkdir(parents=True, exist_ok=True)
    prefs = {"vertical_tabs": {"enabled": True}, "boring": {"earlier": {"enabled": bool(enabled)}}}
    (default / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")


def side_section(names, titles):
    """What the names on our window say about the side tabs Earlier section.
    Pure, tested without a browser. The note "kept 30 days" belongs to the
    section only: the pop-up is never opened in these scenarios and the Shelf
    side panel stays closed with side tabs."""
    have = list(names)
    rows = [t for t in titles if t in have]
    return {
        "shown": "Earlier" in have and SECTION_NOTE in have,
        "rows": rows,
        "show_all": next((n for n in have if n.startswith("Show all ")), None),
    }


def room_above(rects, heading, scale):
    """DIP from the lowest row over `heading` in the side list to it: the named
    controls at least 150 wide and no more than 34 high whose bottom is above
    it, in its own column. None when there is none. Pure."""
    over = [r[3] for _t, r in rects
            if r[3] <= heading[1] and r[0] >= heading[0] - 2 and r[0] < heading[2]
            and r[2] - r[0] >= 150 * scale and 20 * scale <= r[3] - r[1] <= 34 * scale]
    return (heading[1] - max(over)) / scale if over else None


def ring_sides(w, bgra, row, scale):
    """The sides of `row` (left, top, right, bottom in the bitmap) that have a
    line drawn within 4 DIP inside their edge, as a word: "top bottom left
    right" for a whole ring. Pure."""
    at, near = smoke_sidetabs.pixel, smoke_sidetabs.near
    deep, clear = round(4 * scale), round(6 * scale)
    x, y = row[0] + (row[2] - row[0]) * 6 // 10, (row[1] + row[3]) // 2
    found = []
    for side, line, ground in (
        ("top", [(x, row[1] + d) for d in range(deep)], (x, row[1] + clear)),
        ("bottom", [(x, row[3] - 1 - d) for d in range(deep)], (x, row[3] - 1 - clear)),
        ("left", [(row[0] + d, y) for d in range(deep)], (row[0] + clear, y)),
        ("right", [(row[2] - 1 - d, y) for d in range(deep)], (row[2] - 1 - clear, y)),
    ):
        under = at(w, bgra, *ground)
        if any(not near(at(w, bgra, *p), under, 40) for p in line):
            found.append(side)
    return " ".join(found)


def text_step(w, bgra, one, other):
    """Pixels from the first ink in `one` to the first ink in `other`, across.
    None when either is empty. Pure."""
    a, b = (smoke_sidetabs.ink_box(w, bgra, box, 70) for box in (one, other))
    return b[0] - a[0] if a and b else None


def scenario_side(base, checks):
    """Side tabs on, Earlier on: a tab moves, the section shows its row,
    pressing the row reopens the tab and the row goes."""
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_side_prefs(profile, True)
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", *FAST]) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            pid = b.proc.pid
            b.get(base + "/")
            open_pages(b, base, ["Side1", "Side2", "Side3"])
            # No WebDriver question about the tabs before they move (see
            # tab_marks): only the file is read.
            moved = wait_for(lambda: (read_entries(profile) or []), 40)
            checks("side tabs: tabs still move to Earlier", bool(moved), f"{len(moved or [])}")
            entries = read_entries(profile) or []
            titles = [e["title"] for e in entries]
            seen = wait_for(
                lambda: titles and side_section(names_of(pid), titles)["rows"] == [titles[0]],
                15,
            )
            state = side_section(names_of(pid), titles)
            checks("side tabs: the Earlier section shows with kept 30 days", state["shown"],
                   str(sorted(names_of(pid)))[:300])
            checks("side tabs: the section lists the newest moved tab",
                   bool(seen) and titles and state["rows"] == [titles[0]], f"{state['rows']} of {titles}")
            if len(entries) > 1:
                checks("side tabs: Show all N under the row", state["show_all"] == f"Show all {len(entries)}",
                       str(state["show_all"]))
            # Screen C09: 18 between the sections.
            _w, _bgra, rects, _client, scale = smoke_sidetabs.picture_of(pid)
            heading = smoke_sidetabs.first_rect(rects, lambda t: t == "Earlier")
            room = room_above(rects, heading, scale) if heading else None
            checks("side tabs: Earlier is 18 DIP under the last tab", room is not None and abs(room - 18) <= 1.2,
                   f"{room} DIP")
            if not state["rows"]:
                checks("side tabs: a row to press", False)
                return
            row = state["rows"][0]
            open_before = len(handles(b))
            pressing(pid, lambda n, r=row: n == r)
            reopened = wait_for(lambda: len(handles(b)) == open_before + 1, 10)
            checks("side tabs: pressing the row reopens the tab", bool(reopened))
            left = wait_for(lambda: row not in [e["title"] for e in (read_entries(profile) or [])], 10)
            checks("side tabs: the entry left the list", bool(left))
            # The reopened tab carries the same title in the tab list (and its
            # page in the tree), so the row's own name cannot be counted. The
            # section shows one row: once it lists the next newest entry, or
            # goes when none is left, the pressed row has gone.
            def next_row():
                rest = [e["title"] for e in (read_entries(profile) or [])]
                state_now = side_section(names_of(pid), rest)
                if not rest:
                    return not state_now["shown"]
                return state_now["rows"] == [rest[0]]
            gone = wait_for(next_row, 10)
            checks("side tabs: the row went away (the next newest shows)", bool(gone),
                   str(side_section(names_of(pid), titles)))
            scenario_side_show_all(b, base, pid, profile, checks)


def scenario_side_show_all(b, base, pid, profile, checks):
    """Show all opens the section to every row, ending with Clear earlier
    tabs, which asks first and then empties the list (ledger 16, 55)."""
    open_pages(b, base, ["Side4", "Side5", "Side6"])
    enough = wait_for(lambda: len(read_entries(profile) or []) >= 2, 60)
    # Let the moves settle: every move rebuilds the section, and a press on
    # a row that is being replaced finds no button. Wait until either all three
    # opened tabs are moved or the entry count stays stable past one check cycle.
    last, still = -1, 0
    for _ in range(30):
        entries_now = read_entries(profile) or []
        moved_titles = {e["title"] for e in entries_now}
        count = len(entries_now)
        still = still + 1 if count == last else 0
        last = count
        if (count >= 2 and {"Side4", "Side5"} <= moved_titles) or still >= 3:
            break
        time.sleep(0.5)
    checks("side tabs: two or more tabs (one row and Show all) in Earlier for Show all", bool(enough),
           str(len(read_entries(profile) or [])))
    titles = [e["title"] for e in (read_entries(profile) or [])]
    wait_for(lambda: side_section(names_of(pid), titles)["show_all"], 15)
    show_all = side_section(names_of(pid), titles)["show_all"]
    checks("side tabs: Show all N offered", bool(show_all), str(show_all))
    if not show_all:
        return
    for _ in range(5):
        try:
            pressing(pid, lambda n, s=show_all: n == s)
            break
        except RuntimeError:
            time.sleep(0.3)
            show_all = side_section(names_of(pid), titles)["show_all"] or show_all
    every = wait_for(lambda: set(titles) <= set(side_section(names_of(pid), titles)["rows"]), 10)
    checks("side tabs: Show all lists every Earlier row", bool(every),
           f"{side_section(names_of(pid), titles)['rows']} of {titles}")
    has_clear = wait_for(lambda: "Clear earlier tabs" in names_of(pid), 10)
    checks("side tabs: the opened-out section ends with Clear earlier tabs", bool(has_clear))
    if not has_clear:
        return
    # Show all puts the keyboard on the first row: its whole ring shows, and
    # "Clear earlier tabs" starts where the heading does.
    def read_ring():
        w, bgra, rects, _client, scale = smoke_sidetabs.picture_of(pid)
        first = smoke_sidetabs.first_rect(rects, lambda t: t == titles[0])
        sides = ring_sides(w, bgra, first, scale) if first else None
        return (w, bgra, rects, scale, first, sides)

    deadline = time.monotonic() + 5.0
    w, bgra, rects, scale, first, sides = read_ring()
    while sides != "top bottom left right" and time.monotonic() < deadline:
        time.sleep(0.1)
        w, bgra, rects, scale, first, sides = read_ring()
    checks("side tabs: the first row's keyboard ring has all four sides",
           sides == "top bottom left right", f"{sides!r} of {first}")
    heading = smoke_sidetabs.first_rect(rects, lambda t: t == "Earlier")
    clear = smoke_sidetabs.first_rect(rects, lambda t: t == "Clear earlier tabs")
    step = text_step(w, bgra, heading, clear) if heading and clear else None
    checks("side tabs: Clear earlier tabs starts under the heading", step is not None and abs(step) <= 1,
           f"{step} px")
    pressing(pid, lambda n: n == "Clear earlier tabs")
    asked = wait_for(lambda: any(n.startswith("Clear ") and "from Earlier?" in n for n in names_of(pid))
                     and "Clear" in names_of(pid), 10)
    checks("side tabs: Clear earlier tabs asks first", bool(asked),
           str([n for n in names_of(pid) if n.startswith("Clear")]))
    checks("side tabs: nothing cleared before the answer", len(read_entries(profile) or []) >= len(titles))
    if not asked:
        return
    pressing(pid, lambda n: n == "Cancel")
    back = wait_for(lambda: "Clear earlier tabs" in names_of(pid), 10)
    checks("side tabs: Cancel keeps the list", bool(back) and len(read_entries(profile) or []) >= len(titles))
    pressing(pid, lambda n: n == "Clear earlier tabs")
    wait_for(lambda: "Clear" in names_of(pid), 10)
    open_before = len(handles(b))
    pressing(pid, lambda n: n == "Clear")
    cleared = wait_for(lambda: (read_entries(profile) or []) == [], 10)
    checks("side tabs: Clear empties the list", bool(cleared))
    gone = wait_for(lambda: not side_section(names_of(pid), titles)["shown"], 10)
    checks("side tabs: the section goes once the list is empty", bool(gone))
    checks("side tabs: Clear leaves open tabs alone", len(handles(b)) >= open_before - 1)


def scenario_side_off(base, checks):
    """Side tabs on, Earlier off with an entry left in the file: no section."""
    with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        seed_side_prefs(profile, False)
        entry = make_entry("s1", f"{base}/Kept1", now_ms(), title="Kept1")
        earlier_file(profile).write_text(file_text([entry]), encoding="utf-8")
        with Browser(headful=True, user_data_dir=str(profile), args=["--window-size=1280,800", *FAST]) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            pid = b.proc.pid
            b.get(base + "/")
            wait_for(lambda: "Open tabs" in names_of(pid), 15)
            # Short negative settle past file load so any erroneously shown section would render.
            time.sleep(1.0)
            names = names_of(pid)
            checks("side tabs, Earlier off: the list is there", "Open tabs" in names, str(sorted(names))[:300])
            checks("side tabs, Earlier off: no Earlier section",
                   not side_section(names, ["Kept1"])["shown"] and "Kept1" not in names, str(sorted(names))[:300])


def scenario_side_private(base, checks):
    """Side tabs on, Earlier on with an entry in the file: a private window
    and a guest window show no Earlier section."""
    for label, switch in (("private", "--incognito"), ("guest", "--guest")):
        with tempfile.TemporaryDirectory(prefix="earlier-", dir=r"E:\tmp") as tmp:
            profile = Path(tmp) / "profile"
            seed_side_prefs(profile, True)
            entry = make_entry("p1", f"{base}/Kept2", now_ms(), title="Kept2")
            earlier_file(profile).write_text(file_text([entry]), encoding="utf-8")
            with Browser(headful=True, user_data_dir=str(profile),
                         args=["--window-size=1280,800", switch, *FAST]) as b:
                DRIVER_PID[0] = b.proc.pid
                pid = b.proc.pid
                b.get(base + "/")
                wait_for(
                    lambda p=pid: (
                        "Open tabs" in popup_names(p)
                        or "Show or hide the Shelf" in popup_names(p)
                    ),
                    15,
                )
                # Short negative settle so any erroneously shown section would render.
                time.sleep(1.0)
                names = popup_names(pid)
                checks(f"side tabs, {label} window: no Earlier section",
                       SECTION_NOTE not in names and "Kept2" not in names, str(sorted(set(names)))[:300])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=r"E:\tmp\earlier-shots")
    page_checks.add_captures_option(ap)
    args = ap.parse_args()
    Path(args.out).mkdir(parents=True, exist_ok=True)
    checks = Checks()
    server = serve()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        scenario_off(base, checks)
        scenario_on(base, args.out, args.captures, checks)
        scenario_incognito(base, checks)
        scenario_expiry_and_history(base, checks)
        scenario_version(base, checks)
        scenario_side(base, checks)
        scenario_side_off(base, checks)
        scenario_side_private(base, checks)
    finally:
        server.shutdown()
    return checks.result("earlier tabs")


if __name__ == "__main__":
    sys.exit(main())
