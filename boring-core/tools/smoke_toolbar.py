#!/usr/bin/env python3
"""Smoke test: the toolbar and the bookmarks bar as the compiled screens draw
them (ledger item 5; screens 1 and 14 in design/v12-compiled).

Several short launches of scratch profiles, started straight from chrome.exe:

  1. A new profile, light. The test hook --boring-toolbar-test=buttons lists
     the toolbar in order. After the address bar it reads Forget, Protected,
     Downloads, the accounts button, a hairline, the menu: Forget is a
     pinned button with its word, the shield says "Protected", Chromium's own
     avatar is not shown, and the hairline sits right before the menu. Photographed
     beside the compiled screen 1.
  2. Same profile. Forget is pressed through UI Automation on our own
     window: the "Forget this session?" question comes up, Cancel keeps
     every tab.
  3. Same profile. The Customize toolbar picker lists "Forget this
     session", ticked; unticking it unpins it. After a dark restart there
     is no Forget button and the profile's pinned list still lacks it.
  4. A profile from before Forget existed (pinned list: Downloads only)
     gets Forget pinned once, first; one where that already happened and
     Forget was unpinned keeps it unpinned.
  5. A new profile, dark, photographed beside the compiled screen 1, dark.
  6. Bookmarks bar: on for a new profile. With Chromium's own setting
     bookmark_bar.show_on_all_tabs off it is hidden; on, the bar shows the
     bookmarks and All bookmarks; photographed light and dark beside the
     compiled screen 14.
     All bookmarks' ribbon is the 14 DIP one drawn, and a folder's name
     starts as far into its button as a site's.
  6b. The tab strip, light and dark: the Shelf button's icon is in the middle
     of its button; that button, the line after it, the lines between tabs
     and the New tab button's plus share the tabs' own middle; the line has
     8 DIP on each side; a tab's X is small and centred (strip_checks.py).
  7. An app window (--app=) and a pop-up (window.open with features): the
     taller toolbar margin is the tabbed window's only. The app window has
     its title bar and no toolbar band; the pop-up's slim address bar is
     whole and the page starts just under it (UI Automation rectangles).

  8. The row's sizes, from the boxes the hook writes (check_row): every
     button 32 high on one line with its icon, 20 in size, in its middle;
     Forget, Protected and (private window) Incognito with their words in
     boxes of one height, so on one line, and 10 either side; the hairline 1
     by 18; the field's parts inside the field and 24 high, the star's button
     28, and Ctrl+K 10 from the star. Run on step 1's window, on one with an account
     (the 24 circle in a 32 button), on a private window, and on one 900 wide
     with side tabs, where Protected is down to its shield and nothing hangs
     over the field's end. The words' ink is read from the photographs of the
     first and the private window (check_inks): one colour for all of them.
     The hairline stands 12 after the 24 circle and after the private
     window's pill.
  9. The same window 640 wide: the menu button ends before Minimize, the
     Accounts button is in the overflow menu and its panel opens from there,
     and the field shows the site, not https://. Wide again, all of it is back.
  10. The glow round the field has the field's corners, and at 125% nothing is
     drawn beside the round light of a button that is on (the Customize
     button while its panel is open). At 125% too the star is in the field's
     middle, and the line under the toolbar is one pixel, over a page and over
     the new tab page.

The hook writes what it saw to boring-toolbar-test.txt in the profile.
Only DevTools, UI Automation and PrintWindow of our own windows; nothing is
sent to the OS as input. Not checked here: colours beyond the pictures', and
Forget itself (smoke_forget.py).

    python smoke_toolbar.py [--out E:\\tmp\\cui-toolbar\\shots] [--captures FOLDER]

With --captures (or BORING_CAPTURES) each photograph is also saved beside its
compiled screen as <folder>/toolbar/c01-light.png, c01-dark.png, c14-light.png
and c14-dark.png: the real capture on the left, the compiled screen on the
right.

Needs the built browser (BORING_OUT / BORING_CHROME as for the smoke tests).
"""

import argparse
import contextlib
import ctypes
import json
import math
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import page_checks
import strip_checks
from capture_native import frame_window, grab
from drive import CHROME
from smoke_local import Checks
from smoke_memory import close, launch
from smoke_quick_buttons import click_row, open_picker, pinned_actions, rows
from smoke_site_panel import Window, browser_windows

FORGET_ID = "kActionBoringForgetSession"
DOWNLOADS_ID = "kActionShowDownloads"
FORGET_ROW = "Forget this session"
FORGET_TITLE = "Forget this session?"
REPORT = "boring-toolbar-test.txt"
PINNED = "PinnedActionToolbarButton"
# What the toolbar reads after the address bar on a new profile, as drawn.
EXPECTED_ROW = ["Forget", "Protected", "Downloads", "accounts", "hairline", "menu"]
# The same once Forget is unpinned.
UNPINNED_ROW = ["Protected", "Downloads", "accounts", "hairline", "menu"]
# Buttons that come before the drawn row, or show only now and then.
LEADING = {"BackForwardButton", "ReloadButton", "HomeButton", "ExtensionsToolbarButton", "BoringReaderButton"}
BOOKMARKS = ["Mail", "Bank", "Council", "Recipes"]
FOLDER = "Holiday"


def read_report(profile, timeout=20):
    """The hook's report, in order: ("button", class, name, tooltip, text,
    on) and ("divider",) entries. None until its "end" line is there."""
    path = Path(profile) / "Default" / REPORT
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError):
            lines = path.read_text(encoding="utf-8").splitlines()
            if "end" in lines:
                out = []
                for line in lines:
                    kind, _, rest = line.partition("\t")
                    fields = rest.split("\t")
                    if kind == "button" and len(fields) >= 5:
                        out.append(("button", *fields[:4], fields[-1] == "on"))
                    elif kind == "divider":
                        out.append(("divider",))
                return out
        time.sleep(0.1)
    return None


def read_boxes(profile):
    """The hook's "box" lines, in order: (class, (x, y, width, height), [the
    same for each part of it that shows]), in DIP from the toolbar's corner."""
    out = []
    for line in (Path(profile) / "Default" / REPORT).read_text(encoding="utf-8").splitlines():
        fields = line.split("\t")
        if fields[0] == "box":
            views = [(fields[i], tuple(int(n) for n in fields[i + 1].split())) for i in range(1, len(fields) - 1, 2)]
            out.append((*views[0], views[1:]))
    return out


# The row's buttons, and what each one's icon measures (the avatar's image is
# given 1 more than its 20 by Chromium, so that no edge is cut off at 125%).
ICON_SIZE = {
    "BackForwardButton": 20,
    "ReloadButton": 20,
    "ExtensionsToolbarButton": 20,
    "PinnedActionToolbarButton": 20,
    "BoringProtectionButton": 20,
    "BoringAccountsButton": 20,
    "OverflowButton": 20,
    "BrowserAppMenuButton": 20,
    "AvatarToolbarButton": 21,
}


def middle(box, axis):
    return box[axis] + box[axis + 2] / 2


def check_row(checks, label, boxes, account=False):
    """Sizes and middles of everything in the toolbar row."""
    buttons = [b for b in boxes if b[0] in ICON_SIZE]
    checks(f"{label}: the hook measured the row", len(buttons) >= 6, str([b[0] for b in boxes]))
    checks(
        f"{label}: every button is 32 high, on one line",
        {(b[1][1], b[1][3]) for b in buttons} == {(buttons[0][1][1], 32)} if buttons else False,
        str([(b[0], b[1]) for b in buttons]),
    )
    words = []
    for cls, box, parts in buttons:
        icon = next((b for c, b in parts if c == "ImageView"), None)
        word = next((b for c, b in parts if c == "LabelButtonLabel"), None)
        size = 24 if account and cls == "BoringAccountsButton" else ICON_SIZE[cls]
        seen = f"{cls} {box} {parts}"
        checks(f"{label}: {cls}'s icon is {size}", icon is not None and icon[2:] == (size, size), seen)
        if icon is None:
            continue
        if cls != "AvatarToolbarButton":
            checks(f"{label}: {cls}'s icon is on the row's middle", middle(icon, 1) == middle(box, 1), seen)
        if word is None:
            checks(f"{label}: {cls}'s icon is in the middle of its button", middle(icon, 0) == middle(box, 0), seen)
            continue
        words.append((word[1], word[3]))
        if cls != "AvatarToolbarButton":
            # The word's box holds the 8 after it (half the 16 corner).
            checks(
                f"{label}: {cls} has 10 ahead of its icon, 7 to the word and 10 after it",
                (icon[0] - box[0], word[0] - icon[0] - icon[2], box[0] + box[2] - word[0] - word[2]) == (10, 7, 2),
                seen,
            )
    checks(f"{label}: the buttons' words stand on one line", len(set(words)) <= 1, str(words))
    lines = [b[1][2:] for b in boxes if b[0] == "ToolbarDivider"]
    checks(f"{label}: the hairline is 1 by 18", lines == [(1, 18)], str(lines))
    field = next((b for b in boxes if b[0] == "LocationBarView"), None)
    checks(f"{label}: the address field is 36 high", field is not None and field[1][3] == 36, str(field))
    if field is None:
        return None
    _, (x, y, w, h), parts = field
    parts = [(c, b) for c, b in parts if c != "FocusRing"]
    checks(
        f"{label}: everything in the field is inside it",
        bool(parts) and all(b[0] >= x and b[0] + b[2] <= x + w for c, b in parts),
        str(field),
    )
    tall = {c: b for c, b in parts if c != "LocationIconView"}
    checks(
        f"{label}: the field's parts are 24 high, the star's button 28, on its middle",
        bool(tall)
        and all(
            b[3] == (28 if c == "PageActionContainerView" else 24) and middle(b, 1) == y + h / 2 for c, b in tall.items()
        ),
        str(field),
    )
    star = tall.get("PageActionContainerView")
    hint = tall.get("Label")
    if star and hint:
        # 4 of the 10 are in the star's button.
        checks(f"{label}: Ctrl+K stands 10 from the star", star[0] - hint[0] - hint[2] == 6, str(field))
    return field


def check_inks(checks, label, path, boxes):
    """The buttons' words are one colour in the photograph, at 100% with the
    tabs on top: the toolbar's corner is then at (0, 40) of the window."""
    try:
        from PIL import Image
    except ImportError:
        print("no PIL: the words' ink is not measured")
        return
    inks = {}
    with Image.open(path) as im:
        im = im.convert("RGB")
        for cls, _, parts in boxes:
            x, y, w, h = next((b for c, b in parts if c == "LabelButtonLabel"), (0, 0, 0, 0))
            if cls not in ICON_SIZE or w < 10:
                continue
            word = im.crop((x, y + 40, x + w, y + 40 + h))
            ground = word.getpixel((w - 1, 0))
            # The strongest pixel: what is left of the ink is antialiasing.
            inks[cls] = max(word.getdata(), key=lambda c: distance(c, ground))
    seen = list(inks.values())
    checks(
        f"{label}: the words on the buttons are in one ink",
        len(seen) >= 2 and all(distance(c, seen[0]) <= 12 for c in seen),
        str(inks),
    )


def tag(entry):
    """A short word for one toolbar entry, as the screens name them."""
    if entry[0] == "divider":
        return "hairline"
    _, cls, _name, tip, _text, _on = entry
    if cls == PINNED and tip == FORGET_ROW:
        return "Forget"
    if cls == PINNED and tip == "Downloads":
        return "Downloads"
    if cls == "BoringProtectionButton":
        return "Protected"
    if cls == "BrowserAppMenuButton":
        return "menu"
    if cls == "BoringAccountsButton":
        return "accounts"
    return cls


def drawn_row(report):
    return [tag(e) for e in report or [] if not (e[0] == "button" and e[1] in LEADING)]


def find(report, wanted):
    return next((e for e in report or [] if e[0] == "button" and tag(e) == wanted), None)


# Colours of the photographs (Window.dc.html TOKENS): the bar, the ok green
# of the shield's tick, and the disabled arrow (p.ink at 60% light / 65% dark
# composited over the toolbar so arrows stay legible over Desktop Acrylic).
BAR_RGB = {"light": (255, 255, 255), "dark": (28, 28, 26)}
OK_RGB = {"light": (26, 127, 85), "dark": (76, 195, 138)}
FAINT_RGB = {"light": (121, 120, 119), "dark": (163, 163, 159)}
TOOLBAR_HEIGHT = 50
BOOKMARKS_HEIGHT = 32


def distance(a, b):
    return sum(abs(x - y) for x, y in zip(a, b, strict=False))


def measure(path, theme):
    """What a photograph shows: the toolbar's height (the address bar sits
    in its middle), the bar plus the bookmarks bar down to the hairline,
    the back arrow's strongest colour, and ink just before and just after
    the shield's green tick. None when PIL is missing."""
    try:
        from PIL import Image
    except ImportError:
        return None
    with Image.open(path) as im:
        im = im.convert("RGB")
        w, h = im.size
        bar = BAR_RGB[theme]
        top = next((y for y in range(h) if im.getpixel((3, y)) == bar), None)
        if top is None:
            return {"toolbar": -1, "bars": -1, "arrow": (0, 0, 0), "before": None, "after": None}
        line = next((y for y in range(top, h) if im.getpixel((3, y)) != bar), h)
        # The address bar's rows (with its focus ring when focused): the
        # first non-bar row, down to the last within 42 of it; bookmarks
        # below the toolbar start further down than that.
        field = [y for y in range(top, min(top + 80, line)) if im.getpixel((300, y)) != bar]
        field = [y for y in field if y <= field[0] + 42] if field else []
        mid = (field[0] + field[-1]) / 2 if field else top
        band = range(top + 4, top + 44)
        arrow = max((im.getpixel((x, y)) for x in range(8, 44) for y in band), key=lambda c: distance(c, bar))
        greens = [x for x in range(w // 2, w) for y in band if distance(im.getpixel((x, y)), OK_RGB[theme]) < 40]
        def inked(x0, x1):
            return sum(1 for x in range(max(0, x0), min(w, x1)) for y in band if distance(im.getpixel((x, y)), bar) > 300)
        before = inked(min(greens) - 14, min(greens) - 2) if greens else None
        after = inked(max(greens) + 2, max(greens) + 40) if greens else None
    return {"toolbar": round(2 * (mid - top + 0.5)), "bars": line - top, "arrow": arrow, "before": before, "after": after}


def check_toolbar_picture(checks, theme, path):
    m = measure(path, theme)
    if m is None:
        print("no PIL: the toolbar photograph is not measured")
        return
    checks(f"{theme}: the toolbar row is {TOOLBAR_HEIGHT} high", abs(m["toolbar"] - TOOLBAR_HEIGHT) <= 1, str(m))
    checks(f"{theme}: the tick comes before the word Protected", m["before"] == 0 and (m["after"] or 0) > 10, str(m))
    checks(f"{theme}: a disabled back arrow is the faint ink", distance(m["arrow"], FAINT_RGB[theme]) <= 18, str(m["arrow"]))


def check_icon_files(checks):
    """Back, forward, reload, the star and the menu dots come from our 2px
    glyph files: the ones 157 really builds them from (see the notes in
    .workflow/scratch/compiled/fix/progress-2.md)."""
    src = os.environ.get("BORING_SRC")
    if not src:
        print("BORING_SRC not set: the icon files are not checked")
        return
    for rel in ("components/vector_icons/back_arrow_chrome_refresh_old.icon",
                "components/vector_icons/forward_arrow_chrome_refresh_old.icon",
                "components/vector_icons/reload_chrome_refresh_old.icon",
                "components/omnibox/browser/vector_icons/star.icon",
                "chrome/app/vector_icons/boring_menu.icon"):
        with contextlib.suppress(OSError):
            text = (Path(src) / rel).read_text(encoding="utf-8")
            checks(f"{rel} is our 2px glyph", "boring" in text.splitlines()[0] and "2 px stroke" in text, text.splitlines()[0])
            continue
        checks(f"{rel} is our 2px glyph", False, "missing")


def boring_pref(profile, key):
    """boring.toolbar.<key> from a closed profile's Preferences, or None."""
    with contextlib.suppress(OSError, ValueError):
        prefs = json.loads((Path(profile) / "Default" / "Preferences").read_text(encoding="utf-8"))
        return prefs.get("boring", {}).get("toolbar", {}).get(key)
    return None


def bookmarks_file(titles, folder_title=None):
    """A Bookmarks file: the titles on the bar, and a folder after them when
    asked for; one page in Other bookmarks (so the All bookmarks button has
    something to open)."""

    def url(i, title):
        return {"id": str(10 + i), "name": title, "type": "url", "url": f"https://{title.lower()}.example/", "date_added": "0"}

    def folder(i, name, children):
        return {"id": str(i), "name": name, "type": "folder", "children": children, "date_added": "0", "date_modified": "0"}

    on_bar = [url(i, t) for i, t in enumerate(titles)]
    if folder_title:
        on_bar.append(folder(40, folder_title, [url(31, "Ferry")]))
    return {
        "checksum": "",
        "version": 1,
        "roots": {
            "bookmark_bar": folder(1, "Bookmarks bar", on_bar),
            "other": folder(2, "Other bookmarks", [url(9, "Later")]),
            "synced": folder(3, "Mobile bookmarks", []),
        },
    }


# boring: fix-3b (ledger item 34): an app window and a pop-up, measured by UI
# Automation on our own windows.
APP_TITLE = "Boring app window test"
APP_URL = "data:text/html,%3Ctitle%3EBoring%20app%20window%20test%3C/title%3E%3Ch1%3EApp%3C/h1%3E"
POPUP_TITLE = "Boring pop-up test"
POPUP_JS = f"""(() => {{
  const w = window.open('about:blank', 'boringpop', 'popup,width=520,height=420');
  if (!w) return 'blocked';
  w.document.title = '{POPUP_TITLE}';
  w.document.body.innerHTML = '<h1>Pop-up</h1>';
  return 'opened';
}})()"""
ADDRESS_BAR = "Address and search bar"


def before_hairline(boxes):
    """From the end of what stands before the hairline to the hairline, in DIP."""
    at = next((i for i, b in enumerate(boxes) if b[0] == "ToolbarDivider"), 0)
    if not at:
        return None
    _, (x, _, w, _), _ = boxes[at - 1]
    return boxes[at][1][0] - x - w


def field_text(under):
    """What the address field shows, through UI Automation's value."""
    from smoke_siteoff import _call, oleaut32

    with Window(frame_window(CHROME, under=under)) as w:
        field = w.elements(lambda n: n == ADDRESS_BAR)[0]
        value = w.pattern(field, 10002, "{a94cd8b1-0844-4cd6-9d2d-640537ab39e9}")
        text = ctypes.c_void_p()
        _call(value, 4, ctypes.addressof(text))  # get_CurrentValue
        try:
            return ctypes.wstring_at(text.value) if text else ""
        finally:
            oleaut32.SysFreeString(text)


def check_glow(checks, picture, box):
    """The light round the focused field is 3 DIP wide outside its full capsule
    pill (radius = height / 2, InstallPillHighlightPathGenerator): there is
    glow over the field and at all four 45-degree arcs of its pill ends, and
    none at the outer bounding-box corners where a 9 DIP corner would have it.
    `box` is the field's, in the picture."""
    _, rows, scale = picture
    left, top, right, bottom = (round(v) for v in box)
    r = (bottom - top) / 2
    cx_l, cx_r, cy = left + r, right - r, (top + bottom) / 2
    d = (r + 1.5 * scale) / math.sqrt(2)
    middle = rows[top - max(1, round(1.5 * scale))][(left + right) // 2]
    ground = rows[top - max(4, round(5 * scale))][(left + right) // 2]
    arcs = [
        rows[round(cy - d - 0.5)][round(cx_l - d - 0.5)],
        rows[round(cy - d - 0.5)][round(cx_r + d - 0.5)],
        rows[round(cy + d - 0.5)][round(cx_l - d - 0.5)],
        rows[round(cy + d - 0.5)][round(cx_r + d - 0.5)],
    ]
    dy_out = round(4 * scale)
    outside = [rows[y][x] for y in (top + dy_out, bottom - dy_out - 1) for x in (left - 1, right)]
    checks(
        "the glow round the address field follows its pill corners",
        distance(middle, ground) > 12
        and all(distance(c, middle) <= 24 and distance(c, ground) > 8 for c in arcs)
        and all(distance(c, ground) <= 8 for c in outside),
        f"pill arcs {arcs}, outside corners {outside}, over it {middle}, the bar {ground}",
    )


def check_lit_button(checks, label, picture):
    """Just under the top of the round buttons the only thing drawn is the
    round light of the one that is on: a run as wide as the circle is there.
    A thin run is a line beside it."""
    controls, rows, scale = picture
    button = next((b for c, _, b in controls if c == "BrowserAppMenuButton"), None)
    field = next((b for c, _, b in controls if c == "LocationBarView"), None)
    if not button or not field:
        checks(f"{label}: the toolbar was found", False, str([c[0] for c in controls][:30]))
        return
    runs = []
    for y in (round(button[1]) + 2, round(button[3]) - 3):
        ground = rows[y][round(button[2]) - 2]
        run = 0
        for x in range(round(field[2]) + 4, round(button[2])):
            if distance(rows[y][x], ground) > 8:
                run += 1
            elif run:
                runs.append(run)
                run = 0
    least = 8 * scale
    checks(f"{label}: one button is lit, and nothing thin stands beside it", len(runs) == 2 and min(runs) >= least, str(runs))


def check_whole_pixels(checks, label, picture, star=True):
    """At 125% half pixels are rounded: the star's ink is in the field's middle
    all the same, and the line under the toolbar is one pixel high."""
    controls, rows, scale = picture
    field = next((b for c, _, b in controls if c == "LocationBarView"), None)
    if not field:
        checks(f"{label}: the field was found", False, str([c[0] for c in controls][:30]))
        return
    if star:
        box = next((b for c, _, b in controls if c == "PageActionView" and b[2] > b[0]), None)
        ink = []
        if box:
            x0, y0, x1, y1 = (round(v) for v in box)
            ground = rows[y0 + 1][x0 + 1]
            # Inset 2 px so the square bounds' outer corners do not pick up the
            # rounded address bar pill border around the circular 28 DIP button.
            ink = [
                y
                for y in range(y0 + 2, y1 - 2)
                if any(distance(rows[y][x], ground) > 60 for x in range(x0 + 2, x1 - 2))
            ]
        middle = (ink[0] + ink[-1] + 1) / 2 if ink else None
        want = (field[1] + field[3]) / 2
        checks(f"{label}: the star is in the field's middle", bool(ink) and abs(middle - want) <= 0.75, f"{middle} of {want}, {box}")
    x = round(field[2]) - 2
    y = round(field[3] + 4 * scale)
    ground = rows[y][x]
    end = min(len(rows) - 5, round(field[3] + 60 * scale))
    top = next((n for n in range(y, end) if distance(rows[n][x], ground) > 8), None)
    line = 0
    while top is not None and line < 5 and distance(rows[top + line][x], rows[top][x]) <= 2:
        line += 1
    checks(f"{label}: the line under the toolbar is one pixel", line == 1, f"{line} from row {top}")


def rect_of(element):
    from ctypes import wintypes

    from smoke_siteoff import _call

    r = wintypes.RECT()
    _call(element, 43, ctypes.addressof(r))  # get_CurrentBoundingRectangle
    return r


def window_band(title, timeout=15):
    """(hwnd, names, band) for our window whose title holds `title`. band,
    in DIP from the window's top: content_top (where the page starts),
    field (the address bar's top and height, or None) and inside (the
    address bar lies wholly within the window)."""
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    deadline = time.monotonic() + timeout
    names = []
    while time.monotonic() < deadline:
        for hwnd in browser_windows(os.getpid()):
            try:
                with Window(hwnd) as w:
                    if title not in (w.items[0][0] if w.items else ""):
                        continue
                    names = w.names()
                    scale = (user32.GetDpiForWindow(hwnd) or 96) / 96
                    win = wintypes.RECT()
                    user32.GetWindowRect(hwnd, ctypes.byref(win))
                    # An app window does not name its page after the title
                    # (only its frame and title text carry it), so the page
                    # is the lowest of the big views inside the window: the
                    # frame and the client view start higher up.
                    pages = [rect_of(e) for t, e in w.items if e]
                    pages = [
                        r
                        for r in pages
                        if r.bottom > r.top and win.left <= r.left < win.right and win.top <= r.top < win.bottom
                    ]
                    if not pages or not any(t == title for t, e in w.items if e):
                        continue
                    area = lambda r: (r.right - r.left) * (r.bottom - r.top)  # noqa: E731
                    big = max(area(r) for r in pages)
                    page = max((r for r in pages if area(r) >= big / 2), key=lambda r: r.top)
                    fields = [rect_of(e) for t, e in w.items if e and t == ADDRESS_BAR]
                    fields = [r for r in fields if r.bottom > r.top]
                    field = fields[0] if fields else None
                    band = {
                        "content_top": round((page.top - win.top) / scale, 1),
                        "field": (round((field.top - win.top) / scale, 1), round((field.bottom - field.top) / scale, 1))
                        if field
                        else None,
                        "inside": bool(field)
                        and win.left <= field.left
                        and field.right <= win.right
                        and win.top <= field.top
                        and field.bottom <= win.bottom,
                    }
                    print("window band:", title, band)
                    return hwnd, names, band
            except (OSError, RuntimeError):
                continue
        time.sleep(0.1)
    return None, names, None
# boring: end fix-3b


def opaque_prefs(prefs=None):
    """Return a copy of `prefs` with Desktop Acrylic glass turned off so
    PrintWindow opaque-pixel geometry checks read exact surface colours."""
    out = dict(prefs) if prefs else {}
    boring = dict(out.get("boring") or {})
    appearance = dict(boring.get("appearance") or {})
    appearance.setdefault("glass", False)
    boring["appearance"] = appearance
    out["boring"] = boring
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=r"E:\tmp\cui-toolbar\shots", help="folder for the photographs")
    page_checks.add_captures_option(ap)
    args = ap.parse_args()
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    checks = Checks()
    work = Path(tempfile.mkdtemp(prefix="boring-toolbar-", dir=os.environ.get("TMP", r"E:\tmp")))
    flags = ["--disable-features=CalculateNativeWinOcclusion", "--window-size=1280,800"]
    proc = cdp = None

    def poll_until(fn, timeout=15.0, step=0.1):
        deadline = time.monotonic() + timeout
        value = fn()
        while not value and time.monotonic() < deadline:
            time.sleep(step)
            value = fn()
        return value

    def start(where, extra=(), urls=("about:blank",)):
        nonlocal proc, cdp
        with contextlib.suppress(OSError):
            (Path(where) / "Default" / REPORT).unlink()
        proc, cdp = launch(CHROME, where, [*flags, *extra], urls)
        # Wait until the browser window exists and initial page targets are created.
        def ready():
            with contextlib.suppress(LookupError, RuntimeError, OSError):
                frame_window(CHROME, under=os.getpid())
                return not urls or page_count() >= len(urls)
            return False

        poll_until(ready, 15.0)

    def stop():
        nonlocal proc, cdp
        if proc:
            close(proc, cdp)
        proc = cdp = None

    def hook(where, extra=()):
        start(where, ["--boring-toolbar-test=buttons", *extra])
        report = read_report(where) or []
        print("toolbar:", report)
        return report

    def new_profile(name, prefs=None, bookmarks=None):
        where = work / name
        (where / "Default").mkdir(parents=True)
        (where / "Default" / "Preferences").write_text(json.dumps(opaque_prefs(prefs)), encoding="utf-8")
        if bookmarks:
            (where / "Default" / "Bookmarks").write_text(json.dumps(bookmarks), encoding="utf-8")
        return where

    def shoot(name, screen, dark):
        """PrintWindow of our own window; with --captures it is also saved
        beside the compiled screen as toolbar/<screen>-<light|dark>.png."""
        hwnd = frame_window(CHROME, under=os.getpid())
        # Tiny DWM settle so PrintWindow captures the settled toolbar frame.
        time.sleep(0.15)
        grab(hwnd, str(out / f"{name}.png"))
        print("saved", out / f"{name}.png")
        both = page_checks.save_capture(out / f"{name}.png", "toolbar", screen, dark=dark, folder=args.captures)
        if both:
            print("saved", both)

    def read_window(name):
        # Tiny DWM settle before PrintWindow + UIA snapshot.
        time.sleep(0.15)
        return strip_checks.read_window(frame_window(CHROME, under=os.getpid()), out / f"{name}.png")

    def frame_names():
        with Window(frame_window(CHROME, under=os.getpid())) as w:
            return list(w.names())

    def extensions_shown(timeout=30):
        """A new profile's toolbar settles once the bundled Web Store add-on is
        installed and Chromium's Extensions button joins the row. On a busy
        machine that is later than the hook's fixed 4 seconds, and the field
        narrows after it, so pictures and boxes wait for it."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with contextlib.suppress(LookupError, RuntimeError, OSError):
                if "Extensions" in frame_names():
                    # Tiny layout settle after Extensions button joins the toolbar row.
                    time.sleep(0.15)
                    return True
            time.sleep(0.1)
        return False

    def page_count():
        return len([t for t in cdp.send("Target.getTargets")["targetInfos"] if t["type"] == "page"])

    def press_forget():
        """None when Forget asked first and Cancel kept every tab."""
        before = page_count()
        try:
            with Window(frame_window(CHROME, under=os.getpid())) as w:
                w.press(lambda n: n.startswith(FORGET_ROW))
        except (LookupError, RuntimeError, OSError) as e:
            return f"could not press Forget: {e}"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            # The dialog belongs to the browser process, a child of ours.
            for hwnd in browser_windows(os.getpid()):
                try:
                    with Window(hwnd) as w:
                        names = list(w.names())
                except OSError:
                    continue
                if FORGET_TITLE in names and "Cancel" in names and "Forget" in names:
                    try:
                        with Window(hwnd) as w:
                            w.press(lambda n: n == "Cancel")
                    except (LookupError, RuntimeError, OSError) as e:
                        return f"could not press Cancel: {e}"

                    def dialog_gone():
                        for h in browser_windows(os.getpid()):
                            with contextlib.suppress(OSError), Window(h) as win:
                                if FORGET_TITLE in win.names():
                                    return False
                        return True

                    poll_until(dialog_gone, 5.0)
                    # Tiny settle to confirm Cancel did not trigger delayed tab closes.
                    time.sleep(0.15)
                    return None if page_count() == before else "Cancel still closed or opened tabs"
            time.sleep(0.1)
        return "Forget asked nothing"

    def overflow_accounts():
        """None when the overflow menu has Your accounts and it opens the panel."""
        try:
            with Window(frame_window(CHROME, under=os.getpid())) as w:
                w.press(lambda n: n == "Hidden toolbar buttons")
        except (LookupError, RuntimeError, OSError) as e:
            return f"could not open the overflow menu: {e}"
        pressed = False
        seen = set()
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            for hwnd in browser_windows(os.getpid()):
                try:
                    with Window(hwnd) as w:
                        names = list(w.names())
                        seen.update(names)
                        if "Add an account" in names:
                            return None
                        if not pressed and "Your accounts" in names and ADDRESS_BAR not in names:
                            w.press(lambda n: n == "Your accounts")
                            pressed = True
                except (LookupError, RuntimeError, OSError):
                    continue
            time.sleep(0.1)
        return f"pressed: {pressed}; names seen: {sorted(seen)[:60]}"

    def set_setting_pref(pref, value):
        tab = cdp.open_tab("chrome://settings/appearance", background=False)
        session = cdp.attach(tab)
        cdp.wait_for(session, "!!(window.chrome && chrome.settingsPrivate)", 15)
        return cdp.evaluate(
            session,
            f"new Promise(r => chrome.settingsPrivate.setPref({json.dumps(pref)}, {json.dumps(value)}, '', r))",
        )

    def check_strip(theme):
        required = ("toggle_icon", "shelf_line", "plus", "line_to_tab", "close", "lines")
        deadline = time.monotonic() + 5.0
        facts = strip_checks.strip_facts(*read_window(f"strip-{theme}"))
        while time.monotonic() < deadline and not all(facts[k] for k in required):
            time.sleep(0.25)
            facts = strip_checks.strip_facts(*read_window(f"strip-{theme}"))
        print(f"{theme} tab strip:", facts)
        for key in required:
            checks(f"{theme}: tab strip: {key} was found", bool(facts[key]), str(facts))
        for what, holds in strip_checks.strip_ok(facts).items():
            checks(f"{theme}: tab strip: {what}", holds, str(facts))

    try:
        # 1. A new profile, light (also checks step 10's focused-field glow on the same fresh window).
        profile = new_profile("profile")
        report = hook(profile)
        row = drawn_row(report)
        checks("the toolbar reads Forget, Protected, Downloads, accounts, hairline, menu", row == EXPECTED_ROW, str(row))
        forget = find(report, "Forget")
        checks("Forget is a pinned button with the word Forget", bool(forget) and forget[4] == "Forget", str(forget))
        checks(
            "Forget is named Forget this session and is on",
            bool(forget) and forget[2].startswith(FORGET_ROW) and forget[3] == FORGET_ROW and forget[5],
            str(forget),
        )
        shield = find(report, "Protected")
        checks("the shield says Protected", bool(shield) and shield[4] == "Protected", str(shield))
        checks(
            "Chromium's avatar is not shown; ours is named Your accounts",
            not any(e[0] == "button" and "Avatar" in e[1] for e in report)
            and (find(report, "accounts") or ())[2:3] == ("Your accounts",),
            str(report),
        )
        # Ledger item 43 (JD, Q16): Chromium's own Extensions button stays.
        checks(
            "Chromium's own Extensions button stays on the toolbar",
            any(e[0] == "button" and e[1] == "ExtensionsToolbarButton" for e in report or [])
            or extensions_shown(),
            str(report),
        )
        check_row(checks, "light", read_boxes(profile))
        shoot("toolbar-light", "c01", False)
        check_toolbar_picture(checks, "light", out / "toolbar-light.png")
        check_inks(checks, "light", out / "toolbar-light.png", read_boxes(profile))
        check_icon_files(checks)
        checks("glow: the toolbar settled (Extensions button shown)", extensions_shown())
        picture = read_window("toolbar-glow")
        field = next((b for c, _, b in picture[0] if c == "LocationBarView"), None)
        if field:
            check_glow(checks, picture, field)
        else:
            checks("the address field was found", False)
        stop()
        checks("the one-time pin is marked done", boring_pref(profile, "forget_pinned_once") is True)

        # 2 & 3. Forget asks first, Cancel keeps every tab; then in the same
        # browser session, the picker lists Forget, ticked, and unticking unpins it.
        start(profile, urls=("about:blank", "about:blank#two"))
        poll_until(lambda: any(n.startswith(FORGET_ROW) for n in frame_names()), 10.0)
        problem = press_forget()
        checks("Forget asks first and Cancel keeps every tab", problem is None, str(problem))
        panel = open_picker(cdp)
        checks("the picker opens", panel is not None)
        if panel:
            on = {r["name"]: r["on"] for r in rows(cdp, panel)}
            checks("the picker lists Forget this session, ticked", on.get(FORGET_ROW) is True, str(on))
            checks("unticking Forget works", bool(click_row(cdp, panel, FORGET_ROW)))
            poll_until(
                lambda: {r["name"]: r["on"] for r in rows(cdp, panel)}.get(FORGET_ROW) is False,
                5.0,
            )
            on = {r["name"]: r["on"] for r in rows(cdp, panel)}
            checks("the row shows as off", on.get(FORGET_ROW) is False, str(on))
        stop()
        pins = pinned_actions(profile)
        checks("Forget left the pinned list", FORGET_ID not in pins, str(pins))
        report = hook(profile, ["--force-dark-mode"])
        row = drawn_row(report)
        checks("after a restart Forget stays unpinned", row == UNPINNED_ROW, str(row))
        stop()
        pins = pinned_actions(profile)
        checks("and the pinned list still lacks it", FORGET_ID not in pins, str(pins))

        # 4. Older profiles.
        old = new_profile("old", {"toolbar": {"pinned_actions": [DOWNLOADS_ID]}})
        row = drawn_row(hook(old))
        checks("an older profile gets Forget pinned once, first", row == EXPECTED_ROW, str(row))
        stop()
        pins = pinned_actions(old)
        checks("its pinned list starts with Forget", pins[:2] == [FORGET_ID, DOWNLOADS_ID], str(pins))
        row = drawn_row(hook(old))
        checks("a second start pins nothing more", row == EXPECTED_ROW, str(row))
        stop()
        done = new_profile(
            "old-unpinned",
            {"toolbar": {"pinned_actions": [DOWNLOADS_ID]}, "boring": {"toolbar": {"forget_pinned_once": True}}},
        )
        row = drawn_row(hook(done))
        checks("a profile that unpinned Forget after the one-time pin keeps it unpinned", row == UNPINNED_ROW, str(row))
        stop()

        # 5 & 6b (dark). A new profile, dark; then open 3 more tabs in the same
        # dark session to measure the dark tab strip.
        dark = new_profile("dark")
        row = drawn_row(hook(dark, ["--force-dark-mode"]))
        checks("dark: the same row", row == EXPECTED_ROW, str(row))
        shoot("toolbar-dark", "c01", True)
        check_toolbar_picture(checks, "dark", out / "toolbar-dark.png")
        for _ in range(3):
            cdp.open_tab("about:blank", background=True)
        poll_until(lambda: page_count() >= 4, 10.0)
        check_strip("dark")
        stop()

        # 6. The bookmarks bar: on by default (ledger item 42), and its own
        # setting hides and shows it.
        marks = bookmarks_file(BOOKMARKS)
        fresh = new_profile("bookmarks-default", bookmarks=bookmarks_file(BOOKMARKS, FOLDER))
        start(fresh)
        poll_until(lambda: "All bookmarks" in frame_names(), 10.0)
        names = frame_names()
        bar = strip_checks.bookmark_facts(*read_window("bookmarks-folder"))
        checks("All bookmarks' ribbon is 14 DIP as drawn, not the drawing's own 20",
               bar["ribbon"] is not None and 9 <= bar["ribbon"] <= 13, str(bar))
        checks("a folder's name starts where a site's does",
               None not in (bar["site_name"], bar["folder_name"])
               and abs(bar["site_name"] - bar["folder_name"]) <= 2, str(bar))
        checks("a new profile shows the bookmarks bar", all(any(n.startswith(t) for n in names) for t in BOOKMARKS), str(names))
        checks("the bar's right-hand button reads All bookmarks (screen C14)",
               "All bookmarks" in names and "All Bookmarks" not in names, str(names))
        stop()
        checks(
            "the setting is on by default (nothing turned it off)",
            json.loads((fresh / "Default" / "Preferences").read_text(encoding="utf-8"))
            .get("bookmark_bar", {})
            .get("show_on_all_tabs", True)
            is not False,
        )
        # Ledger item 32 (JD, Q18): the saved tab groups button is off the
        # bar by default (checked below on every bar); the bar menu's switch
        # writes bookmark_bar.show_tab_groups, and with it on the button is back.
        groups = new_profile(
            "bookmarks-groups", {"bookmark_bar": {"show_on_all_tabs": True, "show_tab_groups": True}}, marks
        )
        start(groups)
        poll_until(lambda: "Tab groups" in frame_names(), 10.0)
        names = frame_names()
        checks("the Tab groups switch on puts the button back on the bar", "Tab groups" in names, str(names))
        stop()
        for theme, extra in (("light", []), ("dark", ["--force-dark-mode"])):
            on = new_profile(f"bookmarks-{theme}", {"bookmark_bar": {"show_on_all_tabs": True}}, marks)
            start(on, extra)
            poll_until(
                lambda: all(any(n.startswith(t) for n in frame_names()) for t in BOOKMARKS),
                10.0,
            )
            names = frame_names()
            checks(
                f"{theme}: the bar shows every bookmark",
                all(any(n.startswith(t) for n in names) for t in BOOKMARKS),
                str(names),
            )
            checks(
                f"{theme}: the bar has All bookmarks",
                any(n.lower() == "all bookmarks" for n in names),
                str([n for n in names if "bookmark" in n.lower()]),
            )
            checks(f"{theme}: no Tab groups button on the bar", "Tab groups" not in names, str(names))
            shoot(f"bookmarks-{theme}", "c14", theme == "dark")
            m = measure(out / f"bookmarks-{theme}.png", theme)
            if m:
                checks(
                    f"{theme}: toolbar and bookmarks bar are {TOOLBAR_HEIGHT} + {BOOKMARKS_HEIGHT} high",
                    abs(m["bars"] - TOOLBAR_HEIGHT - BOOKMARKS_HEIGHT) <= 1,
                    str(m),
                )
            if theme == "light":
                # Setting bookmark_bar.show_on_all_tabs off hides the bar live.
                set_setting_pref("bookmark_bar.show_on_all_tabs", False)
                poll_until(
                    lambda: not any(n.startswith(t) for t in BOOKMARKS for n in frame_names()),
                    10.0,
                )
                names = frame_names()
                checks(
                    "the setting off hides the bar",
                    not any(n.startswith(t) for t in BOOKMARKS for n in names),
                    str(names),
                )
            stop()

        # 6b (light) & 7 (pop-up). Four tabs for the light tab strip, then open
        # a pop-up window from the same session (window_band inspects only the pop-up).
        start(new_profile("strip-light"), urls=("about:blank",) * 4)
        check_strip("light")
        page_target = next(t for t in cdp.send("Target.getTargets")["targetInfos"] if t["type"] == "page")
        session = cdp.attach(page_target["targetId"])
        opened = cdp.send("Runtime.evaluate", session, expression=POPUP_JS, userGesture=True, returnByValue=True)
        print("pop-up:", opened.get("result", {}).get("value"))
        hwnd, names, band = window_band(POPUP_TITLE)
        checks("pop-up: the title bar says the page's title", bool(hwnd), str(names[:20]))
        checks(
            "pop-up: the address bar is whole, inside the window",
            band is not None and band["field"] is not None and 12 <= band["field"][1] <= 40 and band["inside"],
            str(band),
        )
        # The text field sits centred in the slim bar (at most 34 high), so
        # the page starts at most 9 DIP under it; the tabbed window's 8 DIP
        # margins would make that 15 or more.
        checks(
            "pop-up: the page starts just under the address bar (no toolbar margins)",
            band is not None and band["field"] is not None and -1 <= band["content_top"] - band["field"][0] - band["field"][1] <= 10,
            str(band),
        )
        stop()

        # 7 (app window). boring: fix-3b (ledger item 34). The taller toolbar
        # margin is the tabbed window's: an app window keeps only its title bar.
        other = new_profile("other-windows")
        start(other, [f"--app={APP_URL}"], urls=())
        hwnd, names, band = window_band(APP_TITLE)
        checks("app window: the title bar says the page's title", bool(hwnd), str(names[:20]))
        checks(
            "app window: only a title bar above the page (no toolbar band)",
            band is not None and 20 <= band["content_top"] <= 60,
            str(band),
        )
        stop()
        # boring: end fix-3b

        # 8. The row's sizes in the other windows it has. An address with a
        # star; nothing has to answer there. Not a chrome:// page: Chromium
        # opens the new tab page for one on the command line.
        page = ("http://127.0.0.1:9/",)
        account = new_profile(
            "account", {"boring": {"accounts": {"list": [{"id": "t1", "provider": "google", "name": "Personal"}]}}}
        )
        start(account, ["--boring-toolbar-test=buttons"], page)
        read_report(account)
        field = check_row(checks, "with an account", read_boxes(account), account=True)
        names = {c for c, _ in field[2]} if field else set()
        checks(
            "with an account: the star and Ctrl+K are both in the field",
            {"PageActionContainerView", "Label"} <= names,
            str(field),
        )
        # 4 of the 12 are inside the button, round its circle.
        away = before_hairline(read_boxes(account))
        checks("with an account: the hairline is 12 after the circle", away == 8, str(away))
        stop()
        private = new_profile("private")
        start(private, ["--boring-toolbar-test=buttons", "--incognito"], page)
        read_report(private)
        boxes = read_boxes(private)
        check_row(checks, "private", boxes)
        checks("private: Incognito is in the row", any(b[0] == "AvatarToolbarButton" for b in boxes), str(boxes))
        away = before_hairline(boxes)
        checks("private: the hairline is 12 after the pill", away == 12, str(away))
        read_window("toolbar-private")
        check_inks(checks, "private", out / "toolbar-private.png", boxes)
        stop()
        narrow = new_profile("narrow", {"vertical_tabs": {"enabled": True}})
        start(narrow, ["--boring-toolbar-test=buttons", "--window-size=900,700"], page)
        report = read_report(narrow) or []
        print("toolbar, 900 wide with side tabs:", report)
        shield = find(report, "Protected")
        checks(
            "900 wide with side tabs: the shield has given up its word, and still says its state",
            bool(shield) and shield[4] == "" and shield[2] == "Protection, on",
            str(shield),
        )
        boxes = read_boxes(narrow)
        check_row(checks, "900 wide with side tabs", boxes)
        checks(
            "900 wide with side tabs: the shield is as wide as the other buttons",
            [b[1][2] for b in boxes if b[0] == "BoringProtectionButton"] == [32],
            str(boxes),
        )
        shoot("toolbar-narrow", "c09", False)
        text = field_text(os.getpid())
        checks("900 wide with side tabs: the field starts with the site", text.startswith("127.0.0.1:9"), text)
        stop()

        # 9. Half of a 1280 wide desktop.
        half = new_profile(
            "half",
            {
                "vertical_tabs": {"enabled": True},
                "boring": {"accounts": {"list": [{"id": "t1", "provider": "google", "name": "Personal"}]}},
            },
        )
        start(half, ["--window-size=640,700"], page)
        poll_until(lambda: field_text(os.getpid()).startswith("127.0.0.1:9"), 10.0)
        controls, _, _ = read_window("toolbar-640")
        box = {c: b for c, _, b in controls if b[2] > b[0]}
        minimize = next((b for c, n, b in controls if c == strip_checks.WINDOW_BUTTON and n == "Minimize"), None)
        menu = box.get("BrowserAppMenuButton")
        checks(
            "640 wide with side tabs: the menu button ends before Minimize",
            bool(menu and minimize) and menu[2] <= minimize[0],
            f"menu {menu} Minimize {minimize}",
        )
        line = box.get("ToolbarDivider")
        checks("640 wide with side tabs: the hairline is there", bool(line and menu) and line[2] <= menu[0], str(line))
        checks("640 wide with side tabs: Accounts has left the row", "BoringAccountsButton" not in box, str(sorted(box)))
        text = field_text(os.getpid())
        checks("640 wide with side tabs: the field starts with the site", text.startswith("127.0.0.1:9"), text)
        problem = overflow_accounts()
        checks("640 wide with side tabs: Your accounts opens from the overflow menu", problem is None, str(problem))
        hwnd = frame_window(CHROME, under=os.getpid())
        ctypes.windll.user32.SetWindowPos(hwnd, 0, 0, 0, 1280, 800, 0x0002 | 0x0004 | 0x0010)
        poll_until(
            lambda: "Your accounts" in frame_names() and field_text(os.getpid()).startswith("http://127.0.0.1:9"),
            5.0,
        )
        controls, _, _ = read_window("toolbar-640-wide-again")
        box = {c: b for c, _, b in controls if b[2] > b[0]}
        text = field_text(os.getpid())
        checks(
            "wide again: Accounts is back in the row, and the whole address in the field",
            "BoringAccountsButton" in box and text.startswith("http://127.0.0.1:9"),
            f"{sorted(box)} {text}",
        )
        stop()

        # 10. Whole pixels and a lit button at 125% (1280 checks both about:blank
        # and the web page in one session; 1283 checks odd DIP rounding).
        fine = new_profile("fine")
        start(fine, ["--force-device-scale-factor=1.25", "--window-size=1280,800"])
        poll_until(lambda: ADDRESS_BAR in frame_names(), 10.0)
        check_whole_pixels(checks, "125%, the new tab page", read_window("toolbar-fine"), star=False)
        first_page = next(t for t in cdp.send("Target.getTargets")["targetInfos"] if t["type"] == "page")
        nav_session = cdp.attach(first_page["targetId"])
        cdp.send("Page.navigate", nav_session, url=page[0])
        poll_until(lambda: "127.0.0.1:9" in field_text(os.getpid()), 10.0)
        check_whole_pixels(checks, "125%, 1280 wide", read_window("toolbar-fine-1280"))
        panel = open_picker(cdp)
        poll_until(lambda: "Close side panel" in frame_names(), 5.0)
        checks("125%, 1280 wide: Customize toolbar opens", panel is not None)
        check_lit_button(checks, "125%, 1280 wide", read_window("toolbar-lit-1280"))
        stop()

        lit = new_profile("lit-1283")
        start(lit, ["--force-device-scale-factor=1.25", "--window-size=1283,800"], page)
        poll_until(lambda: "127.0.0.1:9" in field_text(os.getpid()), 10.0)
        check_whole_pixels(checks, "125%, 1283 wide", read_window("toolbar-fine-1283"))
        panel = open_picker(cdp)
        poll_until(lambda: "Close side panel" in frame_names(), 5.0)
        checks("125%, 1283 wide: Customize toolbar opens", panel is not None)
        check_lit_button(checks, "125%, 1283 wide", read_window("toolbar-lit-1283"))
        stop()
        return checks.result("toolbar")
    finally:
        stop()
        with contextlib.suppress(Exception):
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
