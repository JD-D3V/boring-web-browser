#!/usr/bin/env python3
"""Check the welcome page and the links into our pages from settings.

The test driver starts the browser with --no-first-run, so the welcome
page is opened directly. It offers the one protection switch that starts
off (No way past scam warnings), turns it on, and must not offer a way to
turn it off. It shows the B mark and uses it as its tab icon. The settings side menu must link to the Protection and AI
pages. Screenshots go to artifacts/ui-implemented.

"Import from Chrome or Edge" shows only when a Chrome or Edge profile is
found, and opens the import dialog. The browser is pointed at a made up
Chrome profile (see smoke_import.py) for that, and at an empty folder to
check the button stays hidden, so the test never reads the real ones.
"""

import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

from drive import Browser
from smoke_import import import_switches, make_fake_user_data, scratch_root
from smoke_newtab import ICON_LOADS

OUT = Path(__file__).resolve().parents[2] / "artifacts/ui-implemented"

# Settings is built from nested shadow roots.
FIND_DEEP = """
  function find(root, selector) {
    var hit = root.querySelector(selector);
    if (hit) return hit;
    for (var el of root.querySelectorAll('*')) {
      if (el.shadowRoot) {
        hit = find(el.shadowRoot, selector);
        if (hit) return hit;
      }
    }
    return null;
  }
  var link = find(document, arguments[0]);
  return link ? link.getAttribute('href') : null;
"""

# How the Chrome or Edge button and the general import link look.
IMPORT_STATE = r"""
  // null when the element is not on the page at all, so a page without
  // it cannot pass a check that it is hidden.
  function shown(el) {
    return el ? getComputedStyle(el).display !== 'none' : null;
  }
  var button = document.getElementById('import-chromium');
  var other = document.getElementById('import-other');
  return {
    button: shown(button),
    other: shown(other),
    tag: button ? button.tagName : null,
    label: button ? button.textContent.replace(/\s+/g, ' ').trim() : null,
  };
"""


def import_state(b, want_button, timeout=10):
    """The page asks for the answer after it loads, so wait for it."""
    end = time.time() + timeout
    state = {}
    while time.time() < end:
        state = b.run(IMPORT_STATE)
        if state.get("button") == want_button:
            break
        time.sleep(0.5)
    return state


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    checks = {}
    root = scratch_root()
    try:
        chrome_dir = make_fake_user_data(root)
        run_with_chrome(checks, import_switches(chrome_dir, root))
        run_without_chrome(checks, import_switches(f"{root}/no-chrome", root))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    (OUT / "welcome-checks.json").write_text(
        json.dumps(checks, indent=2), encoding="utf-8"
    )
    for name, passed in checks.items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    return int(not all(checks.values()))


def run_without_chrome(checks, switches):
    with (
        tempfile.TemporaryDirectory(prefix="welcome-", dir=OUT) as profile,
        Browser(user_data_dir=profile, args=switches) as b,
    ):
        b.get("chrome://boring-welcome")
        # Nothing to wait for when there is nothing to find, so give the
        # page the time it would take to say otherwise.
        time.sleep(3)
        state = import_state(b, want_button=False, timeout=1)
        checks["no Chrome or Edge: no import button"] = state.get("button") is False
        checks["no Chrome or Edge: general import link"] = state.get("other") is True


def run_with_chrome(checks, switches):
    with (
        tempfile.TemporaryDirectory(prefix="welcome-", dir=OUT) as profile,
        Browser(user_data_dir=profile, args=["--window-size=1360,900", *switches]) as b,
    ):
        b.get("chrome://boring-welcome")
        time.sleep(1)
        checks["welcome has no Senior Safe Mode"] = b.run(
            "return !/senior/i.test(document.body.innerText)"
        )
        checks["welcome offers the one switch that starts off"] = b.run(
            "return ['no-bypass'].every(function(id){"
            "return !document.getElementById(id+'-off').classList"
            ".contains('hidden') && document.getElementById(id+'-done')"
            ".classList.contains('hidden');})"
        )
        # Both Turn on buttons stay one line high and the same size, however
        # long the words beside them are, and the two options do not touch.
        sizes = b.run(
            "return ['no-bypass-on','earlier-on'].map(function(id){"
            "var r=document.getElementById(id).getBoundingClientRect();"
            "return [Math.round(r.width), Math.round(r.height)];})"
        )
        print("Turn on buttons, width and height:", sizes)
        checks["both Turn on buttons are one line high and the same size"] = (
            len(sizes) == 2 and sizes[0] == sizes[1] and 0 < sizes[0][1] <= 44
        )
        gap = b.run(
            "var o=document.querySelectorAll('.option');"
            "return Math.round(o[1].getBoundingClientRect().top"
            " - o[0].getBoundingClientRect().bottom)"
        )
        print("space between the two options:", gap)
        checks["the two welcome options have space between them"] = gap >= 10
        # A low window gives the page a scroll bar, which must not push the
        # column sideways.
        middles = []
        for height in (900, 420):
            b._req(
                "POST",
                f"/session/{b.sid}/window/rect",
                {"x": -32000, "y": -32000, "width": 1360, "height": height},
            )
            time.sleep(0.5)
            middles.append(
                b.run(
                    "var r=document.querySelector('.page').getBoundingClientRect();"
                    "return [(r.left+r.right-window.innerWidth)/2,"
                    " document.documentElement.scrollHeight>window.innerHeight]"
                )
            )
        b._req(
            "POST",
            f"/session/{b.sid}/window/rect",
            {"x": -32000, "y": -32000, "width": 1360, "height": 900},
        )
        print("column off the middle, and whether the page scrolls:", middles)
        checks["the column stays in the middle with a scroll bar and without"] = (
            [scrolls for _, scrolls in middles] == [False, True]
            and all(abs(off) <= 0.5 for off, _ in middles)
        )
        # The other two start on, so there is nothing to offer.
        checks["welcome does not offer the two that start on"] = b.run(
            "return !/screen takeovers|sponsored/i.test(document.body.innerText)"
        )
        checks["welcome switch label and line"] = b.run(
            "var r=document.getElementById('no-bypass-off');"
            "return JSON.stringify([r.querySelector('strong').textContent,"
            "r.querySelector('.why').textContent.replace(/\\s+/g,' ').trim()])==="
            "JSON.stringify(['No way past scam warnings','Takes away the "
            "continue anyway link on a scam warning.'])"
        )
        checks["welcome has no way to turn them off"] = b.run(
            # The Earlier tabs row's own line ("You can turn this off in
            # Settings", ledger Q14 wording) is about that switch, not the
            # protections, so it is left out.
            "var c=document.body.cloneNode(true);"
            "var e=c.querySelector('#earlier-off');if(e)e.remove();"
            "return !c.textContent.match(/turn (it|this|them) off/i)"
        )
        checks["welcome text has no em dash"] = b.run(
            "return !/\\u2014/.test(document.body.innerText)"
        )
        icon = b.run_async(ICON_LOADS)
        checks["welcome tab icon brand.svg loads"] = icon == "ok"
        if icon != "ok":
            print("  icon:", icon)
        checks["welcome B mark loads and is decorative"] = b.run_async(
            "const done=arguments[arguments.length-1];"
            "const img=document.querySelector('img.brand');"
            "if(!img||img.getAttribute('src')!=='brand.svg'||"
            "img.getAttribute('alt')!==''){done(false);return;}"
            "img.decode().then(()=>done(true),()=>done(false));"
        )
        state = import_state(b, want_button=True)
        print("  import:", state)
        checks["Chrome found: import button shown"] = state.get("button") is True
        checks["import button is a button"] = state.get("tag") == "BUTTON"
        checks["import button label"] = (
            state.get("label") == "Import from Chrome or Edge"
        )
        checks["Chrome found: general link gives way"] = state.get("other") is False
        b.screenshot(str(OUT / "welcome.png"))
        for switch in ("no-bypass",):
            b.run(f"document.getElementById('{switch}-on').click()")
            time.sleep(1)
            checks[f"welcome turns {switch} on"] = b.run(
                f"return !document.getElementById('{switch}-done').classList"
                ".contains('hidden') && "
                f"document.getElementById('{switch}-off').classList"
                ".contains('hidden')"
            )
        b.screenshot(str(OUT / "welcome-switches-on.png"))
        b.get("chrome://boring-protection")
        time.sleep(2)
        checks["protection page agrees"] = b.run(
            "return document.getElementById('no-bypass').checked && "
            "document.getElementById('hide-ads').checked && "
            "document.getElementById('stop-takeovers').checked"
        )

        b.get("chrome://boring-welcome")
        import_state(b, want_button=True)
        # A missing button is a failed check, not a crash that hides the
        # rest of the results.
        clicked = b.run(
            "var el = document.getElementById('import-chromium');"
            "if (!el) return false; el.click(); return true;"
        )
        time.sleep(2)
        checks["import button opens the import dialog"] = (
            clicked is True
            and b.current_url().startswith("chrome://settings/importData")
        )

        b.get("chrome://settings")
        time.sleep(3)
        # Protection and Page summaries are settings pages of their own,
        # in the settings menu like every other category.
        checks["settings links to protection"] = (
            b.run(FIND_DEEP, ["a.cr-nav-menu-item[href='/protection']"])
            == "/protection"
        )
        checks["settings links to AI"] = (
            b.run(FIND_DEEP, ["a.cr-nav-menu-item[href='/summaries']"]) == "/summaries"
        )
        b.screenshot(str(OUT / "settings-menu.png"))


if __name__ == "__main__":
    sys.exit(main())
