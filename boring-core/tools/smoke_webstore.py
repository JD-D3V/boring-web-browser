#!/usr/bin/env python3
"""Check extension installs and the bundled Chromium Web Store (feature 12).

Three checks, none of which goes near the real Chrome Web Store: every
host except 127.0.0.1 resolves to nothing for the whole run.

1. Chromium Web Store is installed into a new profile on its own, is
   enabled, is the version tools/get_chromium_web_store.py pinned, and
   has no update_url, so nothing but a browser release can change it.
   Read from chrome://extensions through developerPrivate.

2. A .crx served from localhost goes to the install prompt: not saved as
   a plain download, not refused as "cannot be added from this website",
   and not installed without asking. The test extension is packed by the
   build's own chrome.exe --pack-extension, the page link is clicked
   over WebDriver, and the prompt is found by the accessible names in
   our own browser's windows (UI Automation, read only: no mouse, keys
   or screen capture). The prompt is left unanswered; the browser quits.

3. The toolbar's Extensions menu grows when an extension arrives while it is
   open, as the bundled one does on a first start. A menu that keeps the size
   it opened with cuts its last row, Manage extensions, in half.

Exit 0 pass, 1 fail.
"""

import contextlib
import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import get_chromium_web_store as cws
from capture_native import chrome_pids, frame_window, parents_of
from drive import CHROME, OUT, Browser, free_port, require_headful
from measure_startup import DevTools
from smoke_site_panel import Window, rect_of

TEST_NAME = "Boring Smoke Test Extension"
PROMPT_TITLE = f'Add "{TEST_NAME}"?'
NO_NETWORK = "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"

EXTENSIONS_INFO = """
var done = arguments[arguments.length - 1];
chrome.developerPrivate.getExtensionsInfo(
    {includeDisabled: true, includeTerminated: true}).then(function(list) {
  done(JSON.stringify(list.map(function(e) {
    return {id: e.id, name: e.name, version: e.version, state: e.state,
            location: e.location, updateUrl: e.updateUrl,
            permissions: ((e.permissions || {}).simplePermissions || [])
                .map(function(p) { return p.message; })};
  })));
}, function(err) { done('error:' + err); });
"""


def scratch(prefix):
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else os.environ.get("TMP")
    return tempfile.mkdtemp(prefix=prefix, dir=base)


def write_test_extension(work):
    src = os.path.join(work, "smoke-ext")
    os.makedirs(src)
    with open(os.path.join(src, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"manifest_version": 3, "name": TEST_NAME, "version": "1.0"}, f)
    return src


def extensions_info(b):
    raw = b.run_async(EXTENSIONS_INFO)
    if raw.startswith("error:"):
        raise RuntimeError(raw)
    return json.loads(raw)


def wait_for_extension(b, predicate, timeout=45):
    deadline = time.time() + timeout
    found = []
    while time.time() < deadline:
        found = extensions_info(b)
        match = [e for e in found if predicate(e)]
        if match:
            return match[0], found
        time.sleep(1)
    return None, found


def check_bundled(check):
    profile = scratch("boring-webstore-")
    try:
        with Browser(user_data_dir=profile, args=[NO_NETWORK]) as b:
            b.get("chrome://extensions")
            ext, seen = wait_for_extension(b, lambda e: e["id"] == cws.EXTENSION_ID)
            check(
                "Chromium Web Store installed into a new profile",
                ext is not None,
                "" if ext else f"saw {[e['name'] for e in seen]}",
            )
            if not ext:
                return
            print("  ", json.dumps(ext))
            check("it is enabled", ext["state"] == "ENABLED", ext["state"])
            check(
                "it is the pinned version",
                ext["version"] == cws.VERSION,
                f"{ext['version']}, pinned {cws.VERSION}",
            )
            check(
                "it has no update_url",
                not ext.get("updateUrl"),
                ext.get("updateUrl") or "",
            )
    finally:
        shutil.rmtree(profile, ignore_errors=True)


# --- the toolbar's Extensions menu -----------------------------------------

MANAGE = "Manage extensions"
# Chromium's inspector for its own windows, so the button gets its press inside
# the browser. UI Automation's one is a press and a let go on the button, which
# opens this menu and shuts it.
INSPECTOR = [
    "--enable-ui-devtools=0",
    "--enable-features=ui-debug-tools-enable-synthetic-events",
]
BUTTON = "ExtensionsToolbarButton"
ROW = 44
SET_ENABLED = """
var done = arguments[arguments.length - 1];
chrome.management.setEnabled(arguments[0], arguments[1]).then(
    function() { done('ok'); }, function(err) { done('error:' + err); });
"""


def press_button(profile):
    with open(os.path.join(profile, "UIDevToolsActivePort"), encoding="utf-8") as f:
        port = int(f.read().split()[0])
    inspector = DevTools(f"ws://127.0.0.1:{port}/0")
    try:
        inspector.call("DOM.enable")
        todo = [inspector.call("DOM.getDocument")["result"]["root"]]
        while todo:
            node = todo.pop()
            if BUTTON in node.get("attributes", []):
                break
            todo += node.get("children", [])
        else:
            raise LookupError(BUTTON)
        for kind in ("mousePressed", "mouseReleased"):
            event = {"type": kind, "x": 14, "y": 14, "button": "left"}
            event["wheelDirection"] = "none"
            inspector.call("DOM.dispatchMouseEvent", nodeId=node["nodeId"], event=event)
    finally:
        inspector.close()


def extensions_menu(pid, frame):
    """The height of the menu's window, the height of its last row, and the
    room under that row, at 100%. None when no menu is open."""
    for hwnd in our_windows(pid):
        if hwnd == frame:
            continue
        with contextlib.suppress(OSError, LookupError), Window(hwnd) as w:
            row = rect_of(w.elements(lambda n: n == MANAGE)[0])
            box = wintypes.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(box))
            scale = user32.GetDpiForWindow(hwnd) / 96
            heights = (
                box.bottom - box.top,
                row.bottom - row.top,
                box.bottom - row.bottom,
            )
            return [round(h / scale) for h in heights]
    return None


def check_menu(check):
    require_headful()
    work = scratch("boring-extmenu-")
    # The toolbar has no Extensions button without an extension that is on.
    args = [NO_NETWORK, "--load-extension=" + write_test_extension(work), *INSPECTOR]
    profile = os.path.join(work, "profile")
    try:
        with Browser(user_data_dir=profile, args=args, headful=True) as b:
            b.get("chrome://extensions")
            ext, _ = wait_for_extension(b, lambda e: e["id"] == cws.EXTENSION_ID)
            check("there is an extension for the Extensions menu", ext is not None)
            if not ext:
                return
            off = b.run_async(SET_ENABLED, [cws.EXTENSION_ID, False])
            time.sleep(1)
            frame = frame_window(CHROME, under=b.proc.pid)
            press_button(profile)
            before = None
            deadline = time.time() + 10
            while before is None and time.time() < deadline:
                time.sleep(0.3)
                before = extensions_menu(b.proc.pid, frame)
            on = b.run_async(SET_ENABLED, [cws.EXTENSION_ID, True])
            time.sleep(2)
            after = extensions_menu(b.proc.pid, frame)
            found = f"{off}, {on}: window, last row, under it {before}, then {after}"
            check(
                "the Extensions menu opens and stays open",
                bool(before and after),
                found,
            )
            if not (before and after):
                return
            check("it grows for a new extension", after[0] >= before[0] + 30, found)
            check(
                "its last row is whole",
                after[1] == ROW and 0 <= after[2] == before[2],
                found,
            )
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --- the test extension and the page that offers it -----------------------


def pack_test_extension(work):
    src = write_test_extension(work)
    packer_profile = os.path.join(work, "packer-profile")
    subprocess.run(
        [
            CHROME,
            "--pack-extension=" + src,
            "--no-message-box",
            "--user-data-dir=" + packer_profile,
        ],
        timeout=120,
        check=False,
    )
    crx = src + ".crx"
    if not os.path.exists(crx):
        raise RuntimeError("chrome.exe --pack-extension made no .crx")
    return crx


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".crx": "application/x-chrome-extension",
    }

    def log_message(self, *args):
        pass


def serve(directory):
    port = free_port()

    def handler(*args, **kwargs):
        return Handler(*args, directory=directory, **kwargs)

    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, port


def write_download_prefs(profile, downloads):
    """Downloads go to a scratch folder, not the Downloads folder."""
    default = os.path.join(profile, "Default")
    os.makedirs(default, exist_ok=True)
    with open(os.path.join(default, "Preferences"), "w", encoding="utf-8") as f:
        json.dump(
            {
                "download": {
                    "default_directory": downloads,
                    "prompt_for_download": False,
                    "directory_upgrade": True,
                }
            },
            f,
        )


# --- reading our own windows, UI Automation through ctypes -----------------
# Read only: accessible names of controls in windows that belong to the
# chrome.exe under test. Vtable slots are from UIAutomationClient.h.

user32 = ctypes.WinDLL("user32")
ole32 = ctypes.WinDLL("ole32")
oleaut32 = ctypes.WinDLL("oleaut32")
oleaut32.SysFreeString.argtypes = [ctypes.c_void_p]


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    def __init__(self, text):
        super().__init__()
        ole32.CLSIDFromString(ctypes.c_wchar_p(text), ctypes.byref(self))


CLSID_CUIAutomation = "{ff48dba4-60ef-4201-aa87-54103eef594e}"
IID_IUIAutomation = "{30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}"
TREE_SCOPE_SUBTREE = 7


def _call(obj, slot, *args):
    vtable = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))
    types = [ctypes.c_void_p] * (len(args) + 1)
    method = ctypes.WINFUNCTYPE(ctypes.HRESULT, *types)(vtable[0][slot])
    method(obj, *args)


def _release(obj):
    if obj:
        vtable = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))
        ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtable[0][2])(obj)


def our_windows(driver_pid):
    """Visible top-level windows of this driver's browser."""
    pids = {
        pid
        for pid, parent in parents_of(chrome_pids(CHROME)).items()
        if parent == driver_pid
    }
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def visit(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value in pids:
                found.append(hwnd)
        return True

    user32.EnumWindows(visit, 0)
    return found


def control_names(hwnd):
    ole32.CoInitializeEx(None, 0x2)
    automation = ctypes.c_void_p()
    ole32.CoCreateInstance(
        ctypes.byref(GUID(CLSID_CUIAutomation)),
        None,
        0x1,
        ctypes.byref(GUID(IID_IUIAutomation)),
        ctypes.byref(automation),
    )
    if not automation:
        raise RuntimeError("UI Automation is not available")
    window = ctypes.c_void_p()
    condition = ctypes.c_void_p()
    found = ctypes.c_void_p()
    names = []
    try:
        _call(automation, 6, hwnd, ctypes.addressof(window))
        _call(automation, 21, ctypes.addressof(condition))
        _call(window, 6, TREE_SCOPE_SUBTREE, condition.value, ctypes.addressof(found))
        count = ctypes.c_int()
        _call(found, 3, ctypes.addressof(count))
        for i in range(count.value):
            element = ctypes.c_void_p()
            _call(found, 4, i, ctypes.addressof(element))
            name = ctypes.c_void_p()
            try:
                _call(element, 23, ctypes.addressof(name))
                if name:
                    names.append(ctypes.wstring_at(name.value))
            except OSError:
                pass
            finally:
                if name:
                    oleaut32.SysFreeString(name)
                _release(element)
    finally:
        for obj in (found, condition, window, automation):
            _release(obj)
    return names


def all_names(driver_pid):
    names = []
    for hwnd in our_windows(driver_pid):
        with contextlib.suppress(OSError):
            names.extend(control_names(hwnd))
    return names


def wait_for_name(driver_pid, predicate, timeout=30):
    deadline = time.time() + timeout
    names = []
    while time.time() < deadline:
        names = all_names(driver_pid)
        if any(predicate(n) for n in names):
            return True, names
        time.sleep(1)
    return False, names


def check_prompt(check):
    require_headful()
    work = scratch("boring-crx-")
    server = None
    try:
        crx = pack_test_extension(work)
        site = os.path.join(work, "site")
        os.makedirs(site)
        shutil.copy(crx, os.path.join(site, "smoke.crx"))
        with open(os.path.join(site, "index.html"), "w", encoding="utf-8") as f:
            f.write('<a id="get" href="/smoke.crx">Get the extension</a>')
        server, port = serve(site)

        profile = os.path.join(work, "profile")
        downloads = os.path.join(work, "downloads")
        os.makedirs(downloads)
        write_download_prefs(profile, downloads)

        with Browser(user_data_dir=profile, args=[NO_NETWORK], headful=True) as b:
            b.get(f"http://127.0.0.1:{port}/")
            # A real click, so the download has a user gesture behind it.
            link = b._req(
                "POST",
                f"/session/{b.sid}/element",
                {"using": "css selector", "value": "#get"},
            )["value"][ELEMENT]
            b._req("POST", f"/session/{b.sid}/element/{link}/click", {})

            shown, names = wait_for_name(b.proc.pid, lambda n: TEST_NAME in n)
            check(
                "a .crx from a web page gets the install prompt",
                shown,
                "" if shown else f"no {PROMPT_TITLE!r}; saw {sorted(set(names))[:40]}",
            )
            refused = [
                n for n in names if "cannot be added" in n or "can't be added" in n
            ]
            check("it is not refused as off-store", not refused, "; ".join(refused))

            # Nothing installed while the prompt waits for an answer.
            b._req("POST", f"/session/{b.sid}/window/new", {"type": "tab"})
            handles = b._req("GET", f"/session/{b.sid}/window/handles")["value"]
            b._req("POST", f"/session/{b.sid}/window", {"handle": handles[-1]})
            b.get("chrome://extensions")
            installed = [e["name"] for e in extensions_info(b)]
            check(
                "it is not installed without asking",
                TEST_NAME not in installed,
                f"installed: {installed}",
            )

    finally:
        if server:
            server.shutdown()
        shutil.rmtree(work, ignore_errors=True)


def main():
    if not os.path.exists(CHROME):
        print("no browser at", CHROME, "(set BORING_OUT)")
        return 1
    print("browser:", OUT)
    failures = []

    def check(name, ok, detail=""):
        print(
            f"{'PASS' if ok else 'FAIL'}: {name}" + (f" ({detail})" if detail else "")
        )
        if not ok:
            failures.append(name)

    check_bundled(check)
    check_prompt(check)
    check_menu(check)
    print()
    print("FAIL" if failures else "PASS", f"{len(failures)} check(s) failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
