#!/usr/bin/env python3
"""Check the 157 fixes found in the first real-window run (ledger 113 to
122) in the build, headless.

  - Settings, Protection: each of the four switches shows its pref's real
    value; switching one in the page writes the pref; a pref changed
    elsewhere moves the switch. Page summaries shows its note. (118)
  - The features this build keeps off are off: the contextual tasks page
    is not there even when --enable-features asks for it (113), the
    action based browser commands are off so our menu commands can be
    enabled (119), Settings reports the old bookmarks bar switch (114).
  - A fresh profile pins no add-on to the toolbar (115) and its side tabs
    do not expand on hover (122).
  - Chromium's "pin to your taskbar" infobar feature (SeparateDefaultAndPinPrompt)
    is off, read from the effective command line (Q52). The CDP feature
    state call only knows a short fixed list, so this is the one proof.
  - So is the "Set as default PDF viewer" infobar feature (PdfInfoBar),
    which follows the default browser bar on a later start (Q56).
  - And two that Chromium 158 turned on: the Windows notification that asks
    to be the default browser again, and the Reading mode chip in the bar.
  - The drag threshold defence that 158.0.8127.107 turned off stays on: a
    press, the page moving a frame under the pointer, and a move to the same
    point start no drag. With the feature turned off by hand the same steps
    do start one, so the check sees the difference.

What only a real window shows (the app menu rows enabled, the bookmarks
bar drawn, no restore infobar) is left to the real-window pass.

Usage: python smoke_r3_fixes.py
Needs BORING_OUT, as the other smoke tests do.
"""

import json
import os
import sys
import tempfile
import time

from drive import Browser
from smoke_local import wait_for

FIND = r"""
function find(root, sel) {
  var hit = root.querySelector(sel);
  if (hit) return hit;
  var all = root.querySelectorAll('*');
  for (var i = 0; i < all.length; i++) {
    if (all[i].shadowRoot) {
      hit = find(all[i].shadowRoot, sel);
      if (hit) return hit;
    }
  }
  return null;
}
"""

TOGGLES = {
    "stopTakeoversToggle": "boring.protection.stop_takeovers",
    "noScamBypassToggle": "boring.protection.no_scam_bypass",
    "hideSponsoredToggle": "boring.hide_sponsored_results",
    "listUpdatesToggle": "boring.list_updates",
}

READ_TOGGLES = FIND + r"""
var out = {};
var ids = arguments[0];
for (var i = 0; i < ids.length; i++) {
  var t = find(document, 'settings-toggle-button#' + ids[i]);
  out[ids[i]] = t ? {checked: !!t.checked,
                     pref: t.pref ? t.pref.value : null} : 'missing';
}
return out;
"""

GET_PREF = """
const [key, done] = arguments;
chrome.settingsPrivate.getPref(key).then(p => done(p.value), e => done('error ' + e));
"""

SET_PREF = """
const [key, value, done] = arguments;
chrome.settingsPrivate.setPref(key, value).then(ok => done(ok), e => done('error ' + e));
"""

COMMAND_LINE = r"""
var el = document.getElementById('command_line');
return el ? el.innerText : '';
"""


def feature_list(command_line, switch):
    out = []
    for part in command_line.split():
        part = part.strip('"')
        if part.startswith(switch + "="):
            out.extend(n.lstrip("*").split("<")[0].split(":")[0]
                       for n in part.split("=", 1)[1].split(","))
    return out


def raw_list(command_line, switch):
    """The entries of every `switch=` on the command line, as written."""
    out = []
    for part in command_line.split():
        part = part.strip('"')
        if part.startswith(switch + "="):
            out.extend(part.split("=", 1)[1].split(","))
    return out


def base_name(entry):
    return entry.lstrip("*").split("<")[0].split(":")[0]


# A link in a frame; pressing it makes the page move the frame 40 px down.
DRAG_INNER = (
    "<body style=margin:0><a id=l href=https://example.invalid/ style=font-size:40px>drag me</a>"
    "<script>window.drags=0;addEventListener(`dragstart`,()=>{window.drags++});"
    "addEventListener(`mousedown`,()=>{setTimeout(()=>{"
    "parent.document.getElementById(`f`).style.top=`140px`},0)});</script>"
)
DRAG_PAGE = (
    "data:text/html,<body style='margin:0'><iframe id=f style='position:absolute;"
    "top:100px;left:100px;width:400px;height:200px;border:0' srcdoc='" + DRAG_INNER + "'></iframe>"
)


def drags_without_moving(b):
    """Press the link, let the page move its frame, move the mouse to the same
    point. Returns (dragstart count, frame moved)."""

    def mouse(kind, x, y, buttons):
        params = {"type": kind, "x": x, "y": y, "buttons": buttons}
        if kind != "mouseMoved" or buttons:
            params["button"] = "left"
        if kind in ("mousePressed", "mouseReleased"):
            params["clickCount"] = 1
        b._req("POST", f"/session/{b.sid}/goog/cdp/execute",
               {"cmd": "Input.dispatchMouseEvent", "params": params})

    b.get(DRAG_PAGE)
    wait_for(b, "(function(){var f=document.getElementById('f');"
                "return !!(f && f.contentDocument && f.contentDocument.getElementById('l'));})()",
             10000)
    x, y = b.run("var f=document.getElementById('f');"
                 "var r=f.contentDocument.getElementById('l').getBoundingClientRect();"
                 "var o=f.getBoundingClientRect();return [o.x+r.x+r.width/2, o.y+r.y+r.height/2]")
    mouse("mouseMoved", x, y, 0)
    mouse("mousePressed", x, y, 1)
    moved = wait_for(b, "document.getElementById('f').style.top === '140px'", 5000)
    time.sleep(0.3)
    mouse("mouseMoved", x, y, 1)
    time.sleep(0.5)
    drags = b.run("return document.getElementById('f').contentWindow.drags")
    mouse("mouseReleased", x, y, 0)
    return drags, moved


def main():
    failures = []

    def check(name, ok, detail=""):
        print(("PASS: " if ok else "FAIL: ") + name + (f" ({detail})" if detail and not ok else ""))
        if not ok:
            failures.append(name)

    tmp = os.environ.get("TMP") or None
    ids = list(TOGGLES)

    with tempfile.TemporaryDirectory(prefix="r3-fixes-", dir=tmp, ignore_cleanup_errors=True) as profile:
        with Browser(user_data_dir=profile) as b:
            # --- 118: Protection switches -----------------------------------
            b.get("chrome://settings/protection")
            wait_for(b, "document.readyState === 'complete'", 10000)
            found = wait_for(
                b, "(function(){" + FIND + "var t = find(document, "
                "'settings-toggle-button#stopTakeoversToggle'); return t && t.pref;})()",
                15000)
            check("protection: the switches get their prefs", found)
            prefs = {k: b.run_async(GET_PREF, [k]) for k in TOGGLES.values()}
            shown = b.run(READ_TOGGLES, [ids])
            check("protection: the prefs this build turns on are on",
                  prefs[TOGGLES["stopTakeoversToggle"]] is True
                  and prefs[TOGGLES["hideSponsoredToggle"]] is True
                  and prefs[TOGGLES["listUpdatesToggle"]] is True, str(prefs))
            for tid, key in TOGGLES.items():
                s = shown.get(tid)
                check(f"protection: {tid} shows {key} = {prefs[key]}",
                      isinstance(s, dict) and s["checked"] == prefs[key]
                      and s["pref"] == prefs[key], f"{s} vs {prefs[key]}")

            key = TOGGLES["stopTakeoversToggle"]
            before = prefs[key]
            b.run(FIND + "find(document, 'settings-toggle-button#stopTakeoversToggle')"
                  ".shadowRoot.querySelector('#control').click(); return 1")
            time.sleep(1.0)
            after = b.run_async(GET_PREF, [key])
            check("protection: switching in the page writes the pref",
                  after is (not before), f"{before} -> {after}")
            b.run_async(SET_PREF, [key, before])
            moved = wait_for(
                b, "(function(){" + FIND
                + "return find(document, 'settings-toggle-button#stopTakeoversToggle')"
                f".checked === {'true' if before else 'false'};}})()", 5000)
            check("protection: a pref changed elsewhere moves the switch", moved)

            # --- 118: Page summaries note -----------------------------------
            b.get("chrome://settings/summaries")
            wait_for(b, "document.readyState === 'complete'", 10000)
            has_note = wait_for(
                b, "(function(){" + FIND + "var n = find(document, 'boring-summaries-page');"
                "var box = n && n.shadowRoot.querySelector('.boring-information');"
                "return box && box.textContent.trim().length > 0;})()", 15000)
            note = b.run(FIND + "var n = find(document, 'boring-summaries-page');"
                         "return n ? n.shadowRoot.querySelector('.boring-information')"
                         ".textContent.trim() : '';")
            check("summaries: the note box says where summaries go", has_note, repr(note))

            # --- 114: Settings has the 154 bookmarks bar switch -------------
            b.get("chrome://settings/appearance")
            wait_for(b, "document.readyState === 'complete'", 10000)
            flag = b.run_async(
                "const done = arguments[0];"
                "import('chrome://resources/js/load_time_data.js').then("
                "m => done(m.loadTimeData.getBoolean("
                "'ntpSimplificationBookmarksBarEnabled')), e => done('error ' + e));")
            check("bookmarks bar: new-tab-only feature off, so the bar follows "
                  "bookmark_bar.show_on_all_tabs", flag is False, str(flag))

            # --- 114, 115, 122: fresh profile prefs -------------------------
            b.get("chrome://version")
            wait_for(b, "document.readyState === 'complete'", 10000)
            cl = b.run(COMMAND_LINE)
            disabled = feature_list(cl, "--disable-features")
            for name in ("UseActionsForBrowserCommands", "ExtensionsPinnedByDefault",
                         "NtpSimplificationBookmarkBar", "SessionRestoreInfobar",
                         "IPH_VerticalTabsExpandOnHoverFeature", "ContextualTasks",
                         "SeparateDefaultAndPinPrompt", "PdfInfoBar",
                         "DefaultBrowserChangedOsNotification",
                         "ReadAnythingOmniboxChip"):
                check(f"command line: {name} is off", name in disabled, cl[-400:])
            enabled = feature_list(cl, "--enable-features")
            check("command line: DragThresholdRequiresMouseMovement is on",
                  "DragThresholdRequiresMouseMovement" in enabled
                  and "DragThresholdRequiresMouseMovement" not in disabled, cl[-400:])
            drags, moved = drags_without_moving(b)
            check("drag threshold: the page moved the frame under the pointer", moved)
            check("drag threshold: no drag without moving the mouse", drags == 0,
                  f"{drags} dragstart")

        time.sleep(1.0)
        prefs_path = os.path.join(profile, "Default", "Preferences")
        try:
            with open(prefs_path, encoding="utf-8") as f:
                stored = json.load(f)
        except OSError as e:
            stored = {"error": str(e)}
        pinned = stored.get("extensions", {}).get("pinned_extensions", [])
        check("fresh profile: no add-on pinned to the toolbar", pinned == [], str(pinned))
        hover = stored.get("vertical_tabs", {}).get("expand_on_hover_enabled")
        check("fresh profile: side tabs do not expand on hover by default",
              hover in (None, False), str(hover))
        show = stored.get("bookmark_bar", {}).get("show_on_all_tabs")
        check("fresh profile: bookmarks bar not turned off", show in (None, True), str(show))

    # --- 113: asked for on the command line, still off ----------------------
    with tempfile.TemporaryDirectory(prefix="r3-fixes-", dir=tmp, ignore_cleanup_errors=True) as profile:
        with Browser(user_data_dir=profile,
                     args=["--enable-features=ContextualTasks,ContextualTasksSidePanel,"
                           "ContextualTasksRearchitecture,"
                           "ContextualTasksSidePanelRearchitecture,"
                           "UseActionsForBrowserCommands,ExtensionsPinnedByDefault"]) as b:
            b.get("chrome://version")
            wait_for(b, "document.readyState === 'complete'", 10000)
            cl = b.run(COMMAND_LINE)
            enabled = feature_list(cl, "--enable-features")
            disabled = feature_list(cl, "--disable-features")
            for name in ("ContextualTasks", "ContextualTasksSidePanel",
                         "ContextualTasksRearchitecture",
                         "ContextualTasksSidePanelRearchitecture",
                         "UseActionsForBrowserCommands"):
                check(f"forced on: {name} still off",
                      name not in enabled and name in disabled, cl[-400:])
            check("forced on: a default-off feature can still be turned on",
                  "ExtensionsPinnedByDefault" in enabled
                  and "ExtensionsPinnedByDefault" not in disabled, cl[-400:])
            b.get("chrome://contextual-tasks")
            time.sleep(2.0)
            body = b.run("return document.body ? document.body.innerText.slice(0, 200) : ''")
            url = b.current_url()
            app = b.run("return !!document.querySelector('contextual-tasks-app')")
            check("forced on: chrome://contextual-tasks does not open",
                  not app, f"{url} {body!r}")

    # --- 127: "*Name" (use the default), a trial or params, still off -------
    with tempfile.TemporaryDirectory(prefix="r3-fixes-", dir=tmp, ignore_cleanup_errors=True) as profile:
        with Browser(user_data_dir=profile,
                     args=["--disable-features=*UseActionsForBrowserCommands,"
                           "AppMenuGlowUp<Trial",
                           "--enable-features=ContextualTasks,"
                           "ContextualTasksSidePanel:param/value,"
                           "*AppMenuGlowUp"]) as b:
            b.get("chrome://version")
            wait_for(b, "document.readyState === 'complete'", 10000)
            cl = b.run(COMMAND_LINE)
            enabled = raw_list(cl, "--enable-features")
            disabled = raw_list(cl, "--disable-features")
            for name in ("UseActionsForBrowserCommands", "ContextualTasks",
                         "ContextualTasksSidePanel", "AppMenuGlowUp"):
                check(f"any form: {name} only as a plain disable",
                      not [e for e in enabled if base_name(e) == name]
                      and [e for e in disabled if base_name(e) == name] == [name],
                      cl[-400:])

    # --- the drag check sees the difference -----------------------------------
    with tempfile.TemporaryDirectory(prefix="r3-fixes-", dir=tmp, ignore_cleanup_errors=True) as profile:
        with Browser(user_data_dir=profile,
                     args=["--disable-features=DragThresholdRequiresMouseMovement"]) as b:
            drags, moved = drags_without_moving(b)
            check("drag threshold off by hand: the same steps start a drag",
                  moved and drags == 1, f"moved {moved}, {drags} dragstart")

    print("FAILED: " + ", ".join(failures) if failures else "ALL PASS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
