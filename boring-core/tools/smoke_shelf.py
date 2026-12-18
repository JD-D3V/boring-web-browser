#!/usr/bin/env python3
"""Smoke test: the Shelf with top tabs (ledger item 15, compiled screen C03).

Runs the real browser with --boring-open-shelf (the Shelf opens a few
seconds after the window is up, so no input is sent from the OS) and a temp
profile under E:\\tmp. A small local server on 127.0.0.1 serves one page and
one file; no other address is reachable. UI Automation on our own window
reads names and presses buttons; WebDriver reads the page's width.

What it asserts (nothing is asserted that was not looked at):
  1. The toggle: a control named "Show or hide the Shelf" in the tab strip,
     its icon in the middle of the grey button it is while the Shelf is open.
  2. The Shelf opens: a pane named "The Shelf"; the page is narrower by
     about 248 DIP (window outer width minus the page's inner width).
  3. Sections: "Pinned" with a tile for every pinned site (names equal to
     their titles), and, after a file is downloaded, "Saved and downloaded"
     with the file's name.
  3b. The Shelf meets the page in one straight edge: the page's leading
     corners are square, no shadow falls on the Shelf's edge, and the line
     under the toolbar or the bookmarks bar runs over both, so they start
     at the same height (light and dark).
  4. Pressing the toggle closes it (pane gone, page width back) and again
     opens it.
  5. Pressing a pinned tile opens that site in a new tab (WebDriver window
     handles grow by one, the new tab's address is the tile's address).
  5b. One Shelf at a time: turning side tabs on with the Shelf open closes
     the panel; the side list's toggle is there; the page gives up about
     248 DIP, not two Shelves' worth.
  6. Private window: the toggle and Pinned are there, "Saved and downloaded"
     and "Earlier" are not.
  7. App window (--app): no toggle at all.
  8. Captures: PrintWindow of our window with the Shelf open, light and
     dark, beside C03 (--captures).
Not checked here: Groups (needs a tab group made without keyboard input),
the reading list and bookmarks rows, the Bookmarks setting's "In the Shelf"
choice, Earlier (item 16 is not built), right-to-left.

Usage: python boring-core/tools/smoke_shelf.py [--out DIR] [--captures DIR]
"""

import argparse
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
from smoke_site_panel import Window

# Chrome's parent: chromedriver, set as each Browser starts.
DRIVER_PID = [None]

SWITCH = "--boring-open-shelf"
TOGGLE = "Show or hide the Shelf"
PANE = "The Shelf"
FILE_NAME = "Boiler manual.txt"
PINNED = [("Local Library", "/library"), ("Local News", "/news")]
SHELF_WIDTH = 248


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/file"):
            body = b"A file to download."
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{FILE_NAME}"')
        else:
            body = b"<!doctype html><title>Local page</title><p>A page.</p>"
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


def shelf_state(names, pinned_titles, file_name=None):
    """What the names on our window say about the Shelf: a dict of facts.
    Pure, so it is tested without a browser."""
    have = set(names)
    return {
        "toggle": TOGGLE in have,
        "pane": PANE in have,
        "pinned_heading": "Pinned" in have,
        "tiles": [t for t in pinned_titles if t in have],
        "saved_heading": "Saved and downloaded" in have,
        "file": bool(file_name) and file_name in have,
        "earlier_heading": "Earlier" in have,
    }


def width_taken(b):
    """DIP the page gives up to the Shelf: the window's outer width minus
    the page's inner width, less the same figure with no Shelf (frame)."""
    outer, inner = b.run("return [window.outerWidth, window.innerWidth]")
    return outer - inner


def meeting(w, bgra, page, page_rgb, scale):
    """How the Shelf meets the page, in one PrintWindow bitmap of our window
    with top tabs. `page`: the page's box (left, top, right, bottom) in it;
    `page_rgb`: its colour. Pure, so it is tested without a browser. Keys:
      square: both of the page's leading corner pixels are the page's;
      shadow: how many of the Shelf's last 7 columns before its 1 DIP edge
      are not the Shelf's own colour, half way down;
      edge: how many columns that edge has there, in the line's colour;
      line: a line lies right over the Shelf and goes on, at the same
      height and in the same colour, over the page (or its info bar), which
      starts right under it."""
    left, top, right, bottom = page
    at = smoke_sidetabs.pixel
    near = smoke_sidetabs.near
    corners = [at(w, bgra, left, top), at(w, bgra, left, bottom - 1)]
    half = (top + bottom) // 2
    # 4 DIP in from the window's edge: the Shelf's padding, nothing in it.
    shelf_x = left - round((SHELF_WIDTH - 4) * scale)
    own = at(w, bgra, shelf_x, half)
    edge = max(1, round(scale)) + 1
    shadow = [x for x in range(left - edge - 7, left - edge)
              if not near(at(w, bgra, x, half), own, 1)]
    y = bottom - round(20 * scale)
    while y > 0 and near(at(w, bgra, shelf_x, y - 1), own, 2):
        y -= 1
    over = at(w, bgra, shelf_x, y - 1)
    bar = at(w, bgra, shelf_x, y - 1 - round(2 * scale))
    page_x = left + (right - left) * 3 // 4
    line = (not near(over, bar) and near(at(w, bgra, page_x, y - 1), over)
            and not near(at(w, bgra, page_x, y), over))
    thick = 0
    while thick < 9 and near(at(w, bgra, left - 1 - thick, half), over, 2):
        thick += 1
    return {"square": all(near(c, page_rgb) for c in corners), "shadow": len(shadow), "edge": thick,
            "line": line, "shelf_top": y, "over": over, "bar": bar}


def names_of(under):
    with Window(frame_window(CHROME, under=under)) as w:
        return w.names()


def press(under, name):
    with Window(frame_window(CHROME, under=under)) as w:
        return w.press(lambda text: text == name)


def wait_for(fn, timeout=15.0, step=0.4):
    deadline = time.monotonic() + timeout
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(step)
        value = fn()
    return value


def shoot(out, dark, folder, checks):
    try:
        hwnd = frame_window(CHROME, under=DRIVER_PID[0])
    except (LookupError, RuntimeError, OSError) as e:
        checks("our window to photograph", False, str(e))
        return
    time.sleep(0.8)  # past the panel's open motion
    theme = "dark" if dark else "light"
    path = Path(out) / f"shelf-{theme}.png"
    grab(hwnd, str(path))
    print("saved", path)
    both = page_checks.save_capture(path, "shelf", "C03", dark=dark, folder=folder, label="c03-siteshelf")
    if both:
        print("saved", both)


def seed_profile(profile, downloads, glass=False):
    """A profile whose downloads go under E:\\tmp, not to the real folder.
    `glass` defaults to False so PrintWindow opaque-pixel checks read exact
    surface colours without Desktop Acrylic translucency."""
    default = Path(profile) / "Default"
    default.mkdir(parents=True, exist_ok=True)
    prefs = {
        "download": {"default_directory": str(downloads), "prompt_for_download": False},
        "savefile": {"default_directory": str(downloads)},
        "boring": {"appearance": {"glass": bool(glass)}},
    }
    (default / "Preferences").write_text(json.dumps(prefs), encoding="utf-8")


def run_main(port, out, captures, dark, checks, full, scale=1.0):
    theme = "dark" if dark else "light"
    if scale != 1:
        theme += f" at {scale:.0%}"
    base = f"http://127.0.0.1:{port}"
    # Plain sRGB: the page is found by its exact colour.
    args = [SWITCH, "--window-size=1280,800", smoke_sidetabs.SRGB]
    if dark:
        args.append("--force-dark-mode")
    if scale != 1:
        args.append(f"--force-device-scale-factor={scale}")
    with tempfile.TemporaryDirectory(prefix="shelf-", dir=r"E:\tmp") as tmp:
        profile = Path(tmp) / "profile"
        downloads = Path(tmp) / "downloads"
        downloads.mkdir()
        seed_profile(profile, downloads)
        with Browser(headful=True, user_data_dir=str(profile), args=args) as b:
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            # The pinned list is the new tab page's; add two sites to it.
            b.get("chrome://newtab")
            time.sleep(1.5)
            for title, path in PINNED:
                b.run("chrome.send('addShortcut', [arguments[0], arguments[1]])", [title, base + path])
            titles = [t for t, _ in PINNED]
            b.get(base + "/")
            frame_under = DRIVER_PID[0]

            # 1, 2. The toggle, then the Shelf that the hook opens.
            opened = wait_for(lambda: PANE in names_of(frame_under), 20)
            checks(f"{theme}: the Shelf opens (pane named {PANE})", bool(opened))
            # The pane is named before its sections are built and before the
            # panel has finished opening: wait for the tiles and the width.
            wait_for(lambda: shelf_state(names_of(frame_under), titles)["tiles"] == titles, 10)
            wait_for(lambda: width_taken(b) >= SHELF_WIDTH, 6)
            state = shelf_state(names_of(frame_under), titles)
            checks(f"{theme}: toggle named {TOGGLE}", state["toggle"], str(state))
            facts = strip_checks.strip_facts(*strip_checks.read_window(
                frame_window(CHROME, under=frame_under), Path(out) / f"shelf-toggle-{theme}.png"))
            off = facts["toggle_icon"]
            checks(f"{theme}: the toggle's icon is in the middle of its button",
                   bool(off) and max(abs(v) for v in off) <= 0.75, f"right, down DIP {off}")
            checks(f"{theme}: Pinned heading", state["pinned_heading"], str(state))
            checks(f"{theme}: a tile for every pinned site", state["tiles"] == titles,
                   str(state if state["tiles"] == titles else names_of(frame_under)))
            checks(f"{theme}: Earlier is off until item 16", not state["earlier_heading"], str(state))
            taken = width_taken(b)
            checks(f"{theme}: the page gives up about {SHELF_WIDTH} DIP",
                   SHELF_WIDTH <= taken <= SHELF_WIDTH + 24, str(taken))

            # 3. Saved and downloaded: download one file.
            b.get(base + "/file")
            time.sleep(0.5)
            got = wait_for(lambda: (downloads / FILE_NAME).exists(), 15)
            if got:
                state = wait_for(
                    lambda: (lambda s: s if s["file"] else None)(
                        shelf_state(names_of(frame_under), titles, FILE_NAME)), 10) or {}
                checks(f"{theme}: Saved and downloaded lists the file", bool(state.get("file")), str(state))
                checks(f"{theme}: its heading", bool(state.get("saved_heading")), str(state))
            else:
                checks(f"{theme}: the download reached the test folder", False,
                       "the profile's download folder was not honoured; this step is not verified")
            if scale == 1:
                shoot(out, dark, captures, checks)

            # 3b. Where the Shelf meets the page, with the page painted magenta.
            b.get(base + "/")
            b.run(smoke_sidetabs.PAINT_PAGE_JS)
            time.sleep(1.0)
            smoke_sidetabs.draw_again(b)
            w, bgra, _rects, _client, drawn = smoke_sidetabs.picture_of(frame_under)
            page = smoke_sidetabs.colour_box(w, len(bgra) // (4 * w), bgra, smoke_sidetabs.MAGENTA)
            checks(f"{theme}: the page was found by its pixels", bool(page))
            if page:
                # The monitor's scaling, unless this start has its own.
                m = meeting(w, bgra, page, smoke_sidetabs.MAGENTA, drawn if scale == 1 else scale)
                checks(f"{theme}: the page's corners beside the Shelf are square", m["square"], str(m))
                checks(f"{theme}: no shadow on the Shelf's edge", m["shadow"] == 0, str(m))
                checks(f"{theme}: the Shelf's edge is in whole pixels", m["edge"] == int(drawn if scale == 1 else scale), str(m))
                checks(f"{theme}: one line over the Shelf and the page, both start under it", m["line"], str(m))
            if not full:
                return

            # 4. The toggle closes and opens it.
            press(frame_under, TOGGLE)
            gone = wait_for(lambda: PANE not in names_of(frame_under), 8)
            checks("toggle closes the Shelf", bool(gone))
            checks("the page has its width back", width_taken(b) < SHELF_WIDTH, str(width_taken(b)))
            press(frame_under, TOGGLE)
            back = wait_for(lambda: PANE in names_of(frame_under), 8)
            checks("toggle opens it again", bool(back))

            # 5. A pinned tile opens its site in a new tab.
            handles_before = len(b_handles(b))
            press(frame_under, titles[0])
            time.sleep(1.5)
            handles = b_handles(b)
            checks("a pinned tile opens a new tab", len(handles) == handles_before + 1,
                   f"{handles_before} -> {len(handles)}")

            # 6. One Shelf at a time: side tabs turned on while the Shelf is
            # open close the panel; the side list is the Shelf from then on.
            # WebDriver follows the tab it switches to, which becomes the
            # active one (a background tab is not resized, so its width
            # would say nothing).
            b._req("POST", f"/session/{b.sid}/window", {"handle": handles[-1]})
            checks("the Shelf is open before side tabs", PANE in names_of(frame_under))
            ok = set_side_tabs(b, True)
            checks("side tabs turned on", ok == [True, True], str(ok))
            gone = wait_for(lambda: PANE not in names_of(frame_under), 8)
            checks("side tabs close the Shelf panel", bool(gone))
            checks("the side list's toggle is there", TOGGLE in names_of(frame_under))
            taken = width_taken(b)
            checks("one Shelf: the page gives up the side list only",
                   SHELF_WIDTH <= taken <= SHELF_WIDTH + 24, str(taken))


def set_side_tabs(b, value):
    """Write vertical_tabs.enabled the way the Settings row does."""
    b.get("chrome://settings/appearance")
    time.sleep(1.5)
    return b.run_async(
        "const done = arguments[arguments.length - 1];"
        "chrome.settingsPrivate.setPref(arguments[0], arguments[1], '', ok => {"
        "  chrome.settingsPrivate.getPref(arguments[0], p => done([ok, p.value]));"
        "});",
        ["vertical_tabs.enabled", value],
    )


def b_handles(b):
    return b._req("GET", f"/session/{b.sid}/window/handles")["value"]


def run_variant(name, extra_args, port, checks, want_toggle, want_saved):
    with (
        tempfile.TemporaryDirectory(prefix="shelf-", dir=r"E:\tmp") as tmp,
        Browser(
            headful=True,
            user_data_dir=str(Path(tmp) / "profile"),
            args=[SWITCH, "--window-size=1280,800", *extra_args],
        ) as b,
    ):
            DRIVER_PID[0] = b.proc.pid  # chromedriver starts Chrome
            time.sleep(8)
            names = names_of(DRIVER_PID[0])
            state = shelf_state(names, [])
            checks(f"{name}: toggle {'is' if want_toggle else 'is not'} there",
                   state["toggle"] == want_toggle, str(sorted(names))[:300])
            if want_toggle:
                checks(f"{name}: the Shelf opened", state["pane"], str(state))
                checks(f"{name}: no Saved and downloaded", state["saved_heading"] == want_saved, str(state))
                checks(f"{name}: no Earlier", not state["earlier_heading"], str(state))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=r"E:\tmp\shelf-shots")
    page_checks.add_captures_option(ap)
    args = ap.parse_args()
    Path(args.out).mkdir(parents=True, exist_ok=True)
    checks = Checks()
    server = serve()
    port = server.server_address[1]
    try:
        run_main(port, args.out, args.captures, False, checks, full=True)
        run_main(port, args.out, args.captures, True, checks, full=False)
        run_main(port, args.out, args.captures, False, checks, full=False, scale=1.25)
        run_variant("private window", ["--incognito"], port, checks, True, False)
        run_variant("app window", [f"--app=http://127.0.0.1:{port}/"], port, checks, False, False)
    finally:
        server.shutdown()
    return checks.result("shelf")


if __name__ == "__main__":
    sys.exit(main())
