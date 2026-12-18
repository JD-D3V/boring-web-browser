#!/usr/bin/env python3
"""Check "Forget this site" (the shield's panel) and "Forget this session"
(the app menu).

Everything is local. One HTTP server on 127.0.0.1 plays two sites, named
alpha.localhost and beta.localhost (Chromium resolves *.localhost itself,
and http on localhost is not upgraded by HTTPS-Only).

The panel, the app menu and the question the menu asks are native, so they
are opened and pressed through UI Automation on our own windows, as
smoke_site_panel.py does: it reads names and calls the controls' own
actions (Expand for the shield and the app menu button, Invoke for rows and
buttons) and sends no mouse or keys to the desktop. The pages are driven
with WebDriver.

Run one is an earlier session: it leaves a cookie on both sites and visits
each once. Run two is the session under test, on the same profile:

  - both sites get a cookie, local storage, a cached file, a notifications
    permission and a history entry
  - Forget this site on alpha asks first, Cancel keeps everything, Forget
    clears alpha's cookies, storage, cache and permission (the earlier
    cookie too), reloads the tab, and leaves beta untouched
  - Forget this session asks once, closes every tab, clears what this
    session made on both sites, its history included, keeps what was there
    before the session started (the earlier cookie, the earlier history
    entry) and leaves one new tab, whose recent rows hold nothing of it
  - a new tab page that is already open drops its recent rows when history
    is deleted, without a reload

Then the files (LEDGER-r4 item 17), on a profile of their own, with the
browser started straight from chrome.exe. Every address has a random word
in it, so a file either has that word in it or not:

  - an earlier session saves three tab groups and closes a tab
  - the session to forget has an open tab, a closed tab, a tab group of its
    own, and sends the tab of one earlier group, not the last, to another
    address
  - as soon as Forget this session has opened its window, with the browser
    still running, no file the browser keeps tabs in (Sessions,
    Sessions_Encrypted, the saved tab groups) holds an address of that
    session, and Sessions has no file left but the ones being written
  - the browser keeps those last few to itself, so they are read after it
    has quit: they hold the new session and nothing of the old one
  - no address can be found in the encrypted copies by reading them, so the
    browser is started on those alone: it knows the new session and nothing
    of the old one
  - the earlier groups are back as they were, in the order they were in,
    right away and after the next start, which continues with the new session

Usage: python smoke_forget.py [--shots DIR] [--dark]
  --shots photographs the panel row, the question in the panel and the
  question the menu asks into DIR, with --dark in the dark theme. The files
  do not depend on the theme, so --dark leaves that part out.
"""

import argparse
import ctypes
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from capture_native import frame_window, grab
from drive import CHROME, Browser, free_port
from leveldb_text import leveldb_text
from smoke_memory import close
from smoke_session_copies import driver_page, encrypted_only
from smoke_site_panel import (
    Window,
    browser_windows,
    find_panel,
    foreground_is_ours,
    poll,
    press_shield,
    switch_to,
    user32,
    window_handles,
)
from smoke_tabs import hard_kill, launch, page_urls, run_js, wait_urls

ALPHA = "alpha.localhost"
BETA = "beta.localhost"
QUESTION = "Forget this site? You will be signed out of it."
MENU_ROW = "Forget this session"
DIALOG_TITLE = "Forget this session?"

# The pages carry the host and the path in their title, so the history
# page can say which visit it is listing.
PAGE = """<!doctype html>
<meta charset="utf-8">
<title>Forget test %(site)s %(label)s</title>
<h1>Forget test %(site)s %(label)s</h1>
"""


class Handler(BaseHTTPRequestHandler):
    # How many times /cached.txt reached the server, per host: a second
    # fetch that is answered from the browser's cache does not count.
    hits = {}
    lock = threading.Lock()

    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0]
        path = self.path.split("?", 1)[0]
        if path == "/cached.txt":
            with Handler.lock:
                Handler.hits[host] = Handler.hits.get(host, 0) + 1
            body = b"cached"
            kind = "text/plain"
            cache = "max-age=3600"
        else:
            label = path.strip("/") or "home"
            body = (PAGE % {"site": host.split(".")[0], "label": label}).encode()
            kind = "text/html; charset=utf-8"
            cache = "no-store"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

    @classmethod
    def count(cls, host):
        with cls.lock:
            return cls.hits.get(host, 0)


# --- pages ---------------------------------------------------------------

STATE_JS = "return {cookie: document.cookie, k: localStorage.getItem('k')}"

FETCH_TWICE = """
const done = arguments[arguments.length - 1];
fetch('/cached.txt').then(r => r.text())
  .then(() => fetch('/cached.txt')).then(r => r.text())
  .then(() => done(true), e => done(String(e)));
"""

FETCH_ONCE = """
const done = arguments[arguments.length - 1];
fetch('/cached.txt').then(r => r.text()).then(() => done(true), e => done(String(e)));
"""

# What the settings page itself says about the site's notifications permission:
# the stored setting, not what a page is told, which also depends on the
# secure context and the prompt rules.
SETTING_JS = """
const done = arguments[arguments.length - 1];
import('chrome://resources/js/cr.js')
  .then(m => m.sendWithPromise('getOriginPermissions', arguments[0], ['notifications']))
  .then(r => done(r.length ? r[0].setting + '/' + r[0].source : 'none'),
        e => done('error: ' + e));
"""

# All the text of a page, shadow trees included: the history page keeps
# its entries in them.
ALL_TEXT = """
function texts(root, out) {
  for (const el of root.querySelectorAll('*')) {
    if (el.shadowRoot) {
      texts(el.shadowRoot, out);
      out.push(el.shadowRoot.textContent || '');
    }
  }
  return out;
}
return document.body.textContent + '\\n' + texts(document, []).join('\\n');
"""


# The new tab page's "Pick up where you left off" rows, and when the page
# loaded, so a check can tell an update from a reload.
RECENT_JS = """
var rows = [...document.querySelectorAll('#recent-list a.recent-row')];
var host = document.getElementById('recent-btn') || document.getElementById('recent');
return {host: location.host, loaded: performance.timeOrigin,
        hidden: host ? host.hidden : true,
        titles: rows.map(r => r.textContent)};
"""

# What Settings' own "Delete browsing data" sends for the history of the
# last hour (TimePeriod LAST_HOUR is 0), or of the period given as an
# argument: the browsing data remover, the same history deletion Forget this
# session makes.
CLEAR_HISTORY_JS = """
const done = arguments[arguments.length - 1];
const period = arguments.length > 1 ? arguments[0] : 0;
// Initialize first, as Settings' own dialog does: the handler answers
// only a page it has allowed, and a clear sent before that crashes it.
import('chrome://resources/js/cr.js')
  .then(m => m.sendWithPromise('initializeClearBrowsingData')
    .then(() => m.sendWithPromise('clearBrowsingData',
                                  ['browser.clear_data.browsing_history'], period)))
  .then(() => done(true), e => done('error: ' + e));
"""


def recent(b):
    return safe(lambda: b.run(RECENT_JS)) or {}


def safe(fn, default=None):
    """fn(), or `default` while the page cannot answer (a reload, a
    window that is closing)."""
    try:
        return fn()
    except Exception:
        return default


def state(b):
    return safe(lambda: b.run(STATE_JS)) or {"cookie": None, "k": None}


def seed(b, url):
    """Visit `url` and leave a cookie, local storage and a cached file."""
    b.get(url)
    b.run(
        "document.cookie = 's1=1; Max-Age=3600; path=/';"
        "localStorage.setItem('k', 'v'); return true"
    )
    return b.run_async(FETCH_TWICE)


def settings_page(b, origin):
    """Open the site's settings page, once it can take WebUI messages."""
    b.get("chrome://settings/content/siteDetails?site=" + quote(origin, safe=""))
    return poll(lambda: safe(lambda: b.run("return typeof chrome.send")) == "function")


def notifications_setting(b, origin):
    """'setting/source' of the site's notifications permission, e.g. 'allow/preference'
    or 'ask/default'."""
    if not settings_page(b, origin):
        return "no settings page"
    return safe(lambda: b.run_async(SETTING_JS, [origin]), "no answer")


def allow_notifications(b, origin):
    """Give the site the notifications permission, the way its settings page
    does (WebUI message), without a prompt. Returns what the page then says."""
    if not settings_page(b, origin):
        return "no settings page"
    b.run(
        "chrome.send('setOriginPermissions', [arguments[0], 'notifications', 'allow'])",
        [origin],
    )
    time.sleep(1.0)
    return safe(lambda: b.run_async(SETTING_JS, [origin]), "no answer")


def history_text(b, marker):
    """The history page's text, once it lists `marker`; None if it never does."""
    b.get("chrome://history")
    return poll(
        lambda: (lambda t: t if t and marker in t else None)(
            safe(lambda: b.run(ALL_TEXT))
        ),
        timeout=20,
    )


def new_tab(b):
    handle = b._req("POST", f"/session/{b.sid}/window/new", {"type": "tab"})["value"]
    switch_to(b, handle["handle"])


# --- native windows -------------------------------------------------------


def names_of(hwnd):
    try:
        with Window(hwnd) as w:
            return w.names()
    except OSError:
        return []


def window_with(b, frame, wanted, timeout=10.0):
    """(hwnd, names) of the first window of ours, the frame included,
    whose names satisfy `wanted`."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for hwnd in browser_windows(b.proc.pid):
            names = names_of(hwnd)
            if wanted(names):
                return hwnd, names
        time.sleep(0.3)
    return None, []


def press(hwnd, name, actions=None):
    with Window(hwnd) as w:
        if actions is None:
            return w.press(lambda n: n == name)
        return w.press(lambda n: n == name, actions)


# A dialog does nothing with a press that comes sooner after it shows than the
# second click of a double click does (InputEventActivationProtector in
# ui/views), so that a click meant for what was there before cannot answer it.
# The dialog stays, and says nothing. A person reads the question first, we do not.
DIALOG_LISTENS_AFTER = user32.GetDoubleClickTime() / 1000 + 0.3


def answer(dialog, name):
    """Press a button of a dialog, once, when the dialog listens to presses.
    Whether the dialog took it, which is when its window goes away. Never
    presses again: a button that needs two presses is broken."""
    time.sleep(DIALOG_LISTENS_AFTER)
    press(dialog, name)
    return bool(poll(lambda: not user32.IsWindowVisible(dialog), timeout=5))


def big_windows(b):
    """How many browser windows are open: our top level windows that are
    not a tooltip or a menu."""
    from ctypes import wintypes

    count = 0
    for hwnd in browser_windows(b.proc.pid):
        r = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(r))
        if r.right - r.left > 400 and r.bottom - r.top > 300:
            count += 1
    return count


def watch_closing(b, before, timeout=30.0):
    """Wait for the old tabs to go and one new one to be there, saying how
    the counts moved. The new handles, or None at the timeout."""
    start = time.time()
    last = None
    while time.time() - start < timeout:
        handles = safe(lambda: window_handles(b), [])
        old = len(set(handles) & before)
        seen = (len(handles), old, big_windows(b))
        if seen != last:
            print(
                f"  t={time.time() - start:4.1f}s tabs={seen[0]} "
                f"of which old={seen[1]} windows={seen[2]}"
            )
            last = seen
        if len(handles) == 1 and not old:
            return handles
        time.sleep(0.5)
    return None


def dump_tabs(b):
    """Say where each tab is, for a failure."""
    for handle in safe(lambda: window_handles(b), []):
        try:
            switch_to(b, handle)
            print(f"  tab {handle[:8]}: {b.current_url()}")
        except Exception as e:
            print(f"  tab {handle[:8]}: unreadable ({e!r})"[:200])


def is_app_menu_button(name):
    return name.startswith("Customize and control") or name in (
        "Chromium",
        "Boring Browser",
        "Chrome",
    )


# Rows only the app menu has, whatever the profile: a window of ours with one
# of them is the menu, open. A row's name can end with its shortcut.
MENU_MARKS = ("New Incognito window", "About Boring Browser")

# Chromium shuts an open menu as soon as any window becomes active, its own
# frame included (MenuPreTargetHandlerAura::OnWindowActivated), and when a
# click lands outside it, as it should for a person. Pressing the menu button
# makes the browser window active, and the menu of a window off the screen
# shows at the edge of the nearest monitor (MenuController keeps menus on a
# display). On a desktop someone is using, another window can become active
# or a click can come in the second before the row is pressed: a person's
# Alt+Tab in the window pass of 2026-12-02, the foreground taken back from the
# browser in one rerun of three on 2026-12-06. A menu that is gone before its
# row took the press is opened again, up to MENU_TRIES times, and the log says
# so each time. A menu that is open without the row, a menu that never shows,
# and a row that takes the press and asks nothing still fail.
MENU_TRIES = 4


def app_menu(b, frame):
    """The open app menu's window and names, or (None, []) when no menu of
    ours is open."""
    for hwnd in browser_windows(b.proc.pid):
        if hwnd == frame:
            continue
        names = names_of(hwnd)
        if MENU_ROW in names or any(
            n.startswith(mark) for n in names for mark in MENU_MARKS
        ):
            return hwnd, names
    return None, []


def seen_menu(b, frame):
    """app_menu() when a menu is open, None when not, for poll()."""
    found = app_menu(b, frame)
    return found if found[0] else None


def row_in(menu):
    """The menu window's names when Forget this session is among them."""
    names = names_of(menu)
    return names if MENU_ROW in names else None


def foreground_word(b):
    """Whose window is in front, without naming another program's window."""
    try:
        ours, _title = foreground_is_ours(b.proc.pid)
    except Exception:
        return "unknown"
    return "the test browser" if ours else "another program"


def press_menu_row(b, frame):
    """Open the app menu and press Forget this session. The menu's window
    when it was open with the row and the row took the press, else None."""
    for attempt in range(1, MENU_TRIES + 1):
        try:
            with Window(frame) as w:
                how = w.press(is_app_menu_button)
            print(f"  app menu button pressed by {how}")
        except Exception as e:
            print(f"  could not press the app menu button: {e!r}")
            with Window(frame) as w:
                print(f"  frame names: {w.names()[:60]}")
        menu, names = poll(lambda: seen_menu(b, frame), step=0.1) or (None, [])
        if menu and MENU_ROW not in names:
            # Read again for a moment: a first reading can come early.
            names = poll(lambda m=menu: row_in(m), timeout=2) or []
            if not names and user32.IsWindowVisible(menu):
                print(
                    f"  the app menu is open without {MENU_ROW}: {names_of(menu)[:40]}"
                )
                return None
        if not menu:
            why = "no menu was open"
        elif not names:
            why = "it shut before its row was read"
        else:
            try:
                press(menu, MENU_ROW)
                return menu
            except (OSError, LookupError, RuntimeError) as e:
                if user32.IsWindowVisible(menu):
                    print(f"  the open menu's row refused the press: {e!r}")
                    return None
                why = "it shut as its row was pressed"
        print(f"  try {attempt} of {MENU_TRIES}: {why}; in front: {foreground_word(b)}")
    return None


def open_forget_dialog(b, frame):
    """Press Forget this session in the app menu. The menu's window (None when
    no menu with the row took the press), the dialog's window (None for one
    that did not come) and the dialog's names."""
    menu = press_menu_row(b, frame)
    if not menu:
        return None, None, []
    dialog, names = window_with(
        b, frame, lambda ns: DIALOG_TITLE in ns and "Cancel" in ns
    )
    return menu, dialog, names


# --- the files ------------------------------------------------------------

# Where the browser keeps tabs on disk, under the profile.
SESSION_FOLDERS = ("Sessions", "Sessions_Encrypted")
GROUPS_FOLDER = os.path.join("Sync Data", "LevelDB")
TAB_FOLDERS = (*SESSION_FOLDERS, GROUPS_FOLDER)

# The tab groups of the earlier session. Only the first is used in the session
# to forget: taken out and put back, it must not land behind another.
USED = "Used"
EARLIER_GROUPS = (USED, "Middle", "Last")

# Groups are off the bookmarks bar by default. With them on, the bar says
# their order.
GROUPS_ON_BAR = {"bookmark_bar": {"show_on_all_tabs": True, "show_tab_groups": True}}

# How long the browser waits before it writes a change to its tabs.
SAVED_AFTER = 5.0

DRIVER = {
    "manifest.json": json.dumps(
        {
            "manifest_version": 3,
            "name": "smoke_forget driver",
            "version": "1.0",
            "permissions": ["tabs", "sessions", "tabGroups"],
            "background": {"service_worker": "bg.js"},
        }
    ),
    "bg.js": "self.addEventListener('install', () => {});\n",
    "page.html": "<!doctype html><title>driver</title>",
}

# Put the tab at an address in a group of its own. Chromium saves it by
# itself.
GROUP_TAB = """(async () => {
  const [address, title] = %s;
  const tab = (await chrome.tabs.query({})).find(
      t => (t.url || t.pendingUrl || '').startsWith(address));
  if (!tab) return {error: 'no tab'};
  const id = await chrome.tabs.group({tabIds: [tab.id]});
  await chrome.tabGroups.update(id, {title});
  return {group: id};
})()"""

# Send the tab at an address somewhere else, as the address field does.
MOVE_TAB = """(async () => {
  const [from, to] = %s;
  const tab = (await chrome.tabs.query({})).find(
      t => (t.url || t.pendingUrl || '').startsWith(from));
  if (!tab) return {error: 'no tab'};
  await chrome.tabs.update(tab.id, {url: to});
  return {group: tab.groupId};
})()"""


def tab_files(profile_dir):
    """The files the browser keeps tabs in, as 'folder/name' to path."""
    found = {}
    for folder in TAB_FOLDERS:
        path = Path(profile_dir) / folder
        for f in sorted(path.iterdir()) if path.is_dir() else []:
            # LOCK is empty and held by the database on purpose.
            if f.is_file() and f.name != "LOCK":
                found[f"{folder}/{f.name}"] = f
    return found


def look_on_disk(profile_dir, words):
    """Read every file the browser keeps tabs in, as bytes, and the groups'
    database as what it says too: it is compressed, which can hide a word.

    Returns (held, refused, names): which words each file holds, as UTF-8 or
    UTF-16, for the files that hold any; the files the system would not let
    us read, or that make no sense; and the names of all of them."""
    held, refused = {}, []
    files = tab_files(profile_dir)
    for name, path in files.items():
        try:
            data = path.read_bytes()
            if name.startswith(GROUPS_FOLDER):
                data = leveldb_text(path.name, data)
        except FileNotFoundError:
            continue  # Deleted since it was listed, which is fine.
        except (OSError, ValueError):
            refused.append(name)
            continue
        hits = [w for w in words if w.encode() in data or w.encode("utf-16-le") in data]
        if hits:
            held[name] = hits
    return held, refused, list(files)


def session_kind(name):
    """'Sessions/Tabs' for 'Sessions/Tabs_134', None for any other file."""
    folder, _, base = name.partition("/")
    kind, _, stamp = base.partition("_")
    if folder in SESSION_FOLDERS and stamp.isdigit():
        return f"{folder}/{kind}"
    return None


def not_being_written(names):
    """The session files that are not the newest of their kind. The browser
    writes one of each kind at a time and opens it for itself alone
    (FLAG_WIN_EXCLUSIVE_READ in command_storage_backend.cc), so only that one
    may refuse to be read while it runs."""
    newest = {}
    for name in names:
        kind = session_kind(name)
        if kind:
            newest[kind] = max(
                newest.get(kind, name), name, key=lambda n: int(n[len(kind) + 1 :])
            )
    return [n for n in names if newest.get(session_kind(n)) != n]


def groups_on_bar(names):
    """The tab groups on the bookmarks bar from left to right, from the names
    of a window's controls, as [(title, 'Opened' or 'Closed')]. A group's
    heading among the tabs is named by its tabs, so it is not one of them."""
    found = (re.fullmatch(r"(.+) group - (Opened|Closed)", n.strip()) for n in names)
    return [m.groups() for m in found if m]


def earlier_groups(wanted_state=None):
    """The titles of the earlier session's groups in the order the bookmarks
    bar of our window shows them, once all of them are there."""

    def look():
        return [
            title
            for title, state in groups_on_bar(
                names_of(frame_window(CHROME, under=os.getpid()))
            )
            if title in EARLIER_GROUPS and wanted_state in (None, state)
        ]

    poll(lambda: len(look()) == len(EARLIER_GROUPS), timeout=15)
    return look()


def check_disk(check, url, log_args):
    work = Path(tempfile.mkdtemp(prefix="forget-disk-", dir=os.environ.get("TMP")))
    profile = work / "profile"
    default = profile / "Default"
    extension = work / "driver"
    extension.mkdir()
    default.mkdir(parents=True)
    (default / "Preferences").write_text(json.dumps(GROUPS_ON_BAR), encoding="utf-8")
    for name, text in DRIVER.items():
        (extension / name).write_text(text, encoding="utf-8")
    load = f"--load-extension={extension}"
    # The helpers find our windows by the process that started the browser,
    # which here is this one.
    us = SimpleNamespace(proc=SimpleNamespace(pid=os.getpid()))

    def word():
        return uuid.uuid4().hex[:12]

    kept_group, middle_group, last_group, old_closed = word(), word(), word(), word()
    page_of = {
        USED: kept_group,
        EARLIER_GROUPS[1]: middle_group,
        EARLIER_GROUPS[2]: last_group,
    }
    went_to, left_open, own_group, closed = word(), word(), word(), word()
    after = word()
    forgotten = [went_to, left_open, own_group, closed]
    name_of = {
        went_to: "the earlier group's new address",
        left_open: "the open tab",
        own_group: "the session's own group",
        closed: "the closed tab",
        old_closed: "the tab closed before",
        kept_group: "the earlier group",
        middle_group: "the second earlier group",
        last_group: "the third earlier group",
        after: "the new session",
    }

    def say(held):
        return "; ".join(
            f"{f}: {', '.join(name_of[w] for w in ws)}" for f, ws in held.items()
        )

    def at(w):
        return url(BETA, w)

    proc = None
    try:
        # The earlier session.
        proc, cdp = launch(profile, [load])
        time.sleep(2)
        driver = driver_page(cdp)
        # A new group goes in front of the others, so the last one is first.
        for title in reversed(EARLIER_GROUPS):
            page = at(page_of[title])
            cdp.open_tab(page, background=False)
            check(
                f"disk: the earlier session opens a page for {title}",
                wait_urls(cdp, [page]),
            )
            made = run_js(cdp, driver, GROUP_TAB % json.dumps([page, title]))
            check("disk: and puts it in a tab group", "group" in made, str(made))
        tab = cdp.open_tab(at(old_closed), background=False)
        wait_urls(cdp, [at(old_closed)])
        cdp.send("Target.closeTarget", targetId=tab)
        time.sleep(SAVED_AFTER)
        close(proc, cdp)

        # The session to forget.
        proc, cdp = launch(profile, [load, *log_args])
        check(
            "disk: the next start continues with the groups",
            wait_urls(cdp, [at(w) for w in page_of.values()], timeout=30),
            str(page_urls(cdp)),
        )
        driver = driver_page(cdp)
        moved = run_js(
            cdp, driver, MOVE_TAB % json.dumps([at(kept_group), at(went_to)])
        )
        check(
            "disk: the group's tab goes to another address",
            moved.get("group", -1) != -1 and wait_urls(cdp, [at(went_to)]),
            str(moved),
        )
        for w in (left_open, own_group, closed):
            tab = cdp.open_tab(at(w), background=False)
            check(f"disk: {name_of[w]} is there", wait_urls(cdp, [at(w)]))
        cdp.send("Target.closeTarget", targetId=tab)
        made = run_js(cdp, driver, GROUP_TAB % json.dumps([at(own_group), "Own"]))
        check("disk: a tab group of this session is made", "group" in made, str(made))
        time.sleep(SAVED_AFTER)
        held, _, _ = look_on_disk(default, forgotten)
        in_groups = {
            w for f, ws in held.items() if f.startswith(GROUPS_FOLDER) for w in ws
        }
        check(
            "disk: control, the addresses in groups are in the groups' files",
            {went_to, own_group} <= in_groups,
            say(held),
        )

        order = earlier_groups()
        check(
            "disk: the bar shows the earlier groups, and the used one is not the last",
            sorted(order) == sorted(EARLIER_GROUPS) and order[-1] != USED,
            str(order),
        )

        frame = frame_window(CHROME, under=os.getpid())
        _, dialog, _ = open_forget_dialog(us, frame)
        check("disk: Forget this session asks", bool(dialog))
        check(
            "disk: the question takes the press on Forget",
            bool(dialog) and answer(dialog, "Forget"),
        )
        old = [at(w) for w in (*forgotten, *page_of.values())]
        new_window = poll(
            lambda: (
                lambda urls: (
                    urls and not any(u.startswith(o) for u in urls for o in old)
                )
            )(page_urls(cdp)),
            timeout=60,
        )
        check(
            "disk: Forget leaves a window with none of the tabs",
            bool(new_window),
            str(page_urls(cdp)),
        )

        # The window is how Forget says it is done, so nothing waits here.
        held, refused, names = look_on_disk(default, [*forgotten, old_closed])
        shut = refused
        older = not_being_written(names)
        print(f"  files: {', '.join(names)}")
        check(
            "disk: still running, no file holds an address of the forgotten session",
            not held,
            say(held),
        )
        check(
            "disk: no session file is left but the ones being written",
            not [n for n in older if session_kind(n)],
            ", ".join(n for n in older if session_kind(n)),
        )
        check(
            "disk: every other file could be read",
            not [n for n in refused if n in older],
            ", ".join(n for n in refused if n in older),
        )
        if refused:
            print(
                "  kept to itself by the browser, read after it quits: "
                + ", ".join(refused)
            )

        now = earlier_groups("Closed")
        check(
            "disk: the earlier groups are in the order they were in",
            bool(order) and now == order,
            f"was {order}, now {now}",
        )

        cdp.open_tab(at(after), background=False)
        check("disk: the new session opens a page", wait_urls(cdp, [at(after)]))
        time.sleep(SAVED_AFTER)
        held, _, _ = look_on_disk(default, forgotten)
        check("disk: and nothing is written back by then", not held, say(held))
        close(proc, cdp)
        time.sleep(1.0)

        held, refused, names = look_on_disk(
            default, [*forgotten, old_closed, after, *page_of.values()]
        )
        check(
            "disk: after it quit every file can be read",
            not refused,
            ", ".join(refused),
        )
        # Or they could have held anything when Forget was done.
        check(
            "disk: and the ones it kept to itself are among them",
            set(shut) <= set(names),
            f"kept {shut}, now {names}",
        )
        bad = {
            f: [w for w in ws if w in (*forgotten, old_closed)]
            for f, ws in held.items()
        }
        bad = {f: ws for f, ws in bad.items() if ws}
        check(
            "disk: and none holds an address of the forgotten session",
            not bad,
            say(bad),
        )
        check(
            "disk: control, the new session's address is in its file",
            any(after in ws for f, ws in held.items() if f.startswith("Sessions/")),
            say(held),
        )
        in_groups = {
            w for f, ws in held.items() if f.startswith(GROUPS_FOLDER) for w in ws
        }
        check(
            "disk: the earlier groups have their own addresses",
            set(page_of.values()) <= in_groups,
            say(held),
        )

        with open(
            profile / "chrome_debug.log", encoding="utf-8", errors="replace"
        ) as f:
            lines = [ln.strip() for ln in f if "boring_forget" in ln]
        for ln in lines:
            print("  log: " + ln[-160:])
        answers = [ln.rsplit(" ", 1)[-1] for ln in lines if "deleted from disk" in ln]
        check(
            "disk: the browser deleted before and after the data, and says it worked",
            len(answers) == 2 and answers[-1] == "1",
            str(answers),
        )

        known = encrypted_only(
            work, profile, extension, "encrypted", [*forgotten, old_closed, after]
        )
        check(
            "disk: from the encrypted copies alone it knows only the new session",
            known == [after],
            ", ".join(name_of[w] for w in known),
        )

        # The next start.
        proc, cdp = launch(profile, [load])
        check(
            "disk: the next start continues with the new session",
            wait_urls(cdp, [at(after)], timeout=30),
            str(page_urls(cdp)),
        )
        time.sleep(3.0)
        back = [
            u for u in page_urls(cdp) if any(w in u for w in (*forgotten, old_closed))
        ]
        check("disk: and with nothing of the forgotten one", not back, str(back))
        now = earlier_groups("Closed")
        check(
            "disk: and with the earlier groups still in their order",
            bool(order) and now == order,
            f"was {order}, now {now}",
        )
        close(proc, cdp)
        proc = None
    finally:
        if proc and proc.poll() is None:
            hard_kill(proc)
        shutil.rmtree(work, ignore_errors=True)


# --- the test -------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", default=None)
    ap.add_argument("--dark", action="store_true")
    opts = ap.parse_args()
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
    if opts.shots:
        os.makedirs(opts.shots, exist_ok=True)
    theme = "dark" if opts.dark else "light"

    failures = []

    def check(name, ok, detail=""):
        print(
            f"{'PASS' if ok else 'FAIL'}: {name}" + (f" ({detail})" if detail else "")
        )
        if not ok:
            failures.append(name)

    def shot(hwnd, name):
        if opts.shots and hwnd:
            path = os.path.join(opts.shots, f"{name}-{theme}.png")
            w, h = grab(hwnd, path)
            print(f"saved {path} {w}x{h}")

    port = free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def url(host, label):
        return f"http://{host}:{port}/{label}"

    alpha_origin = f"http://{ALPHA}:{port}"
    beta_origin = f"http://{BETA}:{port}"

    # TEST_SWITCH keeps the panel open when its window has no keyboard.
    args = [
        "--boring-shield-panel-test",
        "--disable-background-mode",
        # Chromium's own log, in the profile, with our steps in it.
        "--enable-logging",
        "--vmodule=boring_forget=1",
    ]
    args += ["--window-size=1360,900"]
    if opts.dark:
        args.append("--force-dark-mode")

    try:
        with tempfile.TemporaryDirectory(prefix="forget-") as profile:
            # --- run one: an earlier session -----------------------------
            with Browser(user_data_dir=profile, args=args, headful=True) as b:
                for host in (ALPHA, BETA):
                    want = url(host, "before")
                    b.get(want)
                    seen = safe(lambda: b.run("return [location.href, document.title]"))
                    landed = bool(seen) and seen[0] == want
                    if not landed:
                        # Item 17: once the first load left a document that
                        # refused the cookie. Say where we were, load again.
                        print(f"first load of {want} landed on {seen!r}; loading it again")
                        b.get(want)
                        seen_again = safe(lambda: b.run("return [location.href, document.title]"))
                        landed = bool(seen_again) and seen_again[0] == want
                        seen = [seen, seen_again]
                    check(
                        f"earlier session: {host} first load shows {want}",
                        landed,
                        f"first look: {seen}",
                    )
                    if not landed:
                        continue
                    b.run("document.cookie = 'old=1; Max-Age=3600; path=/'; return 1")
                    check(
                        f"earlier session: cookie on {host}",
                        "old=1" in state(b)["cookie"],
                    )
            time.sleep(1.0)

            # --- run two: the session under test -------------------------
            with Browser(user_data_dir=profile, args=args, headful=True) as b:
                frame = frame_window(CHROME, under=b.proc.pid)

                # What both sites hold before anything is forgotten.
                for host in (ALPHA, BETA):
                    check(
                        f"{host}: a cookie, storage and a cached file are set",
                        seed(b, url(host, "during")) is True
                        and "s1=1" in state(b)["cookie"]
                        and state(b)["k"] == "v"
                        and Handler.count(host) == 1,
                        f"requests for the cached file: {Handler.count(host)}",
                    )
                    allowed = allow_notifications(b, f"http://{host}:{port}")
                    b.get(url(host, "during"))
                    check(
                        f"{host}: notifications are allowed",
                        allowed.startswith("allow/"),
                        allowed,
                    )
                text = history_text(b, f"Forget test {ALPHA.split('.')[0]} during")
                check(
                    "history lists this session's visits and the earlier one",
                    bool(text)
                    and "Forget test beta during" in text
                    and "Forget test alpha before" in text,
                )

                # -- Forget this site, on alpha
                b.get(url(ALPHA, "during"))
                time_origin = b.run("return performance.timeOrigin")
                try:
                    press_shield(frame)
                except Exception as e:
                    print(f"  could not press the shield: {e!r}")
                hwnd, names = find_panel(b, frame)
                check("the shield opens its panel", bool(hwnd))
                check(
                    "the panel has a Forget this site row", "Forget this site" in names
                )
                check(
                    "and no question yet",
                    QUESTION not in names,
                )
                time.sleep(1.0)
                shot(hwnd, "forget-row")

                if hwnd:
                    press(hwnd, "Forget this site")
                    names = poll(
                        lambda: (lambda ns: ns if QUESTION in ns else None)(
                            names_of(hwnd)
                        ),
                        timeout=5,
                    ) or names_of(hwnd)
                    check(
                        "pressing the row asks first, in the panel", QUESTION in names
                    )
                    check(
                        "with Forget and Cancel",
                        "Forget" in names and "Cancel" in names,
                    )
                    time.sleep(0.6)
                    shot(hwnd, "forget-confirm")
                    check(
                        "nothing is deleted while it asks",
                        "s1=1" in state(b)["cookie"] and state(b)["k"] == "v",
                    )

                    press(hwnd, "Cancel")
                    names = poll(
                        lambda: (lambda ns: ns if QUESTION not in ns else None)(
                            names_of(hwnd)
                        ),
                        timeout=5,
                    ) or names_of(hwnd)
                    check(
                        "Cancel puts the row back",
                        "Forget this site" in names and QUESTION not in names,
                    )
                    check(
                        "and keeps everything",
                        "s1=1" in state(b)["cookie"] and state(b)["k"] == "v",
                    )

                    press(hwnd, "Forget this site")
                    poll(lambda: QUESTION in names_of(hwnd), timeout=5)
                    press(hwnd, "Forget")

                reloaded = poll(
                    lambda: (
                        safe(lambda: b.run("return performance.timeOrigin"))
                        not in (None, time_origin)
                    ),
                    timeout=20,
                )
                check("Forget reloads the tab", bool(reloaded))
                cleared = poll(
                    lambda: (
                        lambda s: "s1" not in (s["cookie"] or "") and s["k"] is None
                    )(state(b)),
                    timeout=10,
                )
                s = state(b)
                check(
                    "alpha: cookies and storage are gone, the earlier cookie too",
                    bool(cleared) and "old" not in (s["cookie"] or ""),
                    str(s),
                )
                loc = notifications_setting(b, alpha_origin)
                check(
                    "alpha: notifications are no longer allowed",
                    not loc.startswith("allow/"),
                    loc,
                )
                b.get(url(ALPHA, "during"))
                b.run_async(FETCH_ONCE)
                check(
                    "alpha: the cache is gone, the file came from the server again",
                    Handler.count(ALPHA) == 2,
                    str(Handler.count(ALPHA)),
                )

                loc = notifications_setting(b, beta_origin)
                check(
                    "beta: notifications are still allowed",
                    loc.startswith("allow/"),
                    loc,
                )
                b.get(url(BETA, "during"))
                s = state(b)
                check(
                    "beta: cookies and storage are untouched",
                    "s1=1" in s["cookie"] and "old=1" in s["cookie"] and s["k"] == "v",
                    str(s),
                )
                b.run_async(FETCH_ONCE)
                check(
                    "beta: the cache is untouched",
                    Handler.count(BETA) == 1,
                    str(Handler.count(BETA)),
                )

                # -- Forget this session
                new_tab(b)
                b.get(url(BETA, "second-tab"))
                before = set(window_handles(b))
                check("two tabs are open", len(before) == 2, str(len(before)))
                # alpha has data again, so the session has something to forget.
                b.get(url(ALPHA, "during-again"))
                b.run(
                    "document.cookie = 's2=1; Max-Age=3600; path=/';"
                    "localStorage.setItem('k', 'v'); return 1"
                )

                menu, dialog, names = open_forget_dialog(b, frame)
                check("the app menu has Forget this session", bool(menu))
                check("the menu row asks once, with a dialog", bool(dialog))
                check("with Forget and Cancel", "Forget" in names and "Cancel" in names)
                time.sleep(0.8)
                shot(dialog, "fire-confirm")
                # The same tabs, not only as many: a menu of a window off the
                # screen shows on the nearest monitor (MenuController keeps it
                # on a display), so a person's click can land in it and open
                # a window. Said, and Forget must close that one too.
                asking = set(safe(lambda: window_handles(b), []))
                check(
                    "nothing is closed while it asks",
                    before <= asking,
                    f"{len(before & asking)} of {len(before)} tabs left"
                    + (
                        f", {len(asking - before)} more opened meanwhile"
                        if asking - before
                        else ""
                    ),
                )
                check(
                    "the question takes the press on Forget",
                    bool(dialog) and answer(dialog, "Forget"),
                )

                # The window the driver was on is closed; wait for the new one.
                after = watch_closing(b, before)
                check(
                    "every tab is closed and one new tab is left",
                    bool(after),
                    str(safe(lambda: window_handles(b))),
                )
                if not after:
                    dump_tabs(b)
                if after:
                    # The old tabs came back a moment after the new window
                    # opened; give a restore time to show before judging.
                    time.sleep(4.0)
                    left = safe(lambda: window_handles(b), [])
                    check(
                        "nothing comes back afterwards",
                        len(left) == 1 and left[0] == after[0],
                        str(left),
                    )
                    switch_to(b, after[0])
                    nt = b.current_url()
                    check(
                        "the new tab is the new tab page",
                        "newtab" in nt or nt.startswith("chrome"),
                        nt,
                    )
                    check(
                        "and there is one window",
                        big_windows(b) == 1,
                        str(big_windows(b)),
                    )
                    # Item 45: the new tab Forget leaves, as it is, not reloaded.
                    poll(lambda: recent(b).get("host") == "boring-newtab", timeout=10)
                    left_rows = recent(b).get("titles") or []
                    check(
                        "the new tab left by Forget lists nothing from this session",
                        not any(
                            w in t
                            for t in left_rows
                            for w in ("during", "second-tab")
                        ),
                        str(left_rows),
                    )

                    text = history_text(b, "Forget test alpha before")
                    check(
                        "history from this session is gone",
                        bool(text)
                        and "Forget test alpha during" not in text
                        and "Forget test beta during" not in text
                        and "second-tab" not in text
                        and "during-again" not in text,
                    )
                    check(
                        "and the earlier session's history is kept",
                        bool(text) and "Forget test beta before" in text,
                    )

                    s = None
                    for host in (ALPHA, BETA):
                        b.get(url(host, "after"))
                        s = state(b)
                        gone = (
                            "s1" not in (s["cookie"] or "")
                            and "s2" not in (s["cookie"] or "")
                            and s["k"] is None
                        )
                        check(
                            f"{host}: this session's cookies and storage are gone",
                            gone,
                            str(s),
                        )
                    b.get(url(BETA, "after"))
                    check(
                        "beta: the cookie from before the session is kept",
                        "old=1" in state(b)["cookie"],
                        str(state(b)),
                    )
                    b.run_async(FETCH_ONCE)
                    check(
                        "beta: this session's cache is gone",
                        Handler.count(BETA) == 2,
                        str(Handler.count(BETA)),
                    )

                    # -- Item 45: a new tab page that is already open drops
                    # its rows when history is deleted, without a reload.
                    # Forget this session closes every tab, so the open page
                    # here meets the same deletion through Settings' own
                    # message in another tab.
                    new_tab(b)
                    ntp = b._req("GET", f"/session/{b.sid}/window")["value"]
                    b.get("chrome://newtab")
                    shown = poll(
                        lambda: (lambda r: r if r.get("titles") else None)(recent(b)),
                        timeout=20,
                    ) or recent(b)
                    check(
                        "an open new tab page lists this session's pages",
                        any("after" in t for t in shown.get("titles") or []),
                        str(shown.get("titles")),
                    )
                    new_tab(b)
                    b.get("chrome://settings/clearBrowserData")
                    poll(
                        lambda: safe(lambda: b.run("return typeof chrome.send"))
                        == "function"
                    )
                    cleared = safe(lambda: b.run_async(CLEAR_HISTORY_JS), "no answer")
                    switch_to(b, ntp)
                    gone = poll(
                        lambda: (lambda r: r if r.get("hidden") else None)(recent(b)),
                        timeout=10,
                    ) or recent(b)
                    check(
                        "after a history deletion its rows are gone without a reload",
                        cleared is True
                        and gone.get("hidden") is True
                        and not gone.get("titles")
                        and gone.get("loaded") == shown.get("loaded"),
                        f"clear: {cleared}; {gone}",
                    )

            # What the browser said about the steps of Forget this session.
            log = os.path.join(profile, "chrome_debug.log")
            if os.path.exists(log):
                recently_closed = None
                with open(log, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if "boring_forget" in line:
                            print("  log: " + line.strip()[-160:])
                        if "recently closed entries were" in line:
                            recently_closed = line.strip().rsplit(" ", 1)[-1]
                # The list behind Ctrl+Shift+T and the History menu.
                check(
                    "recently closed is empty",
                    recently_closed == "0",
                    str(recently_closed),
                )
        if not opts.dark:
            check_disk(check, url, ["--enable-logging", "--vmodule=boring_forget=1"])
    finally:
        server.shutdown()

    if failures:
        print(f"\n{len(failures)} failed: " + "; ".join(failures))
        return 1
    print("PASS: Forget this site and Forget this session do what they say")
    return 0


if __name__ == "__main__":
    sys.exit(main())
