#!/usr/bin/env python3
"""Check the new tab page (hero brand, offline wallpapers, search bar,
floating bottom glass dock with pinned site badges, Recent toggle popover,
Protection shield link, Customize popover, and account chips).

The page is 100% offline with zero external requests. It shows the top-right
account chips (which wrap and never shrink), the Quartz prism + Boring Browser
wordmark, a centered pill search bar backed by the browser's real default
search engine plus an AI summaries chip, and a sleek floating bottom frosted
glass dock containing compact 38x38 pinned site badges + Add shortcut button,
a Recent toggle pill opening a solid opaque "Pick up where you left off"
popover (the three newest web pages from history, none in Incognito, titles as
plain text, long titles cut on a character, and the host beside every title
even below 560 px), a Protection status shield linking to
chrome://boring-protection, and a Customize button opening a solid opaque
wallpaper popover.

Light and dark photographs of the real window (PrintWindow, never the
screen) are written to artifacts/ui-implemented. With --captures (or
BORING_CAPTURES) each is also saved as <folder>/newtab/c01-light.png and
c02-dark.png: the real capture on the left, the compiled screen on the
right. They need a native window: set BORING_ALLOW_HEADFUL=1, otherwise
that part is skipped and said so.

Usage: python smoke_newtab.py [--captures FOLDER]
"""

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

import page_checks
from drive import Browser, headful_allowed
from smoke_local import HTML, TEST_SITE, Pages
from smoke_search_menu import TEST_SWITCH

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "artifacts/ui-implemented"
NEWTAB_CC = Path(__file__).resolve().parents[1] / "components/boring/newtab/newtab_ui.cc"
WALLPAPERS_H = Path(__file__).resolve().parents[1] / "components/boring/newtab/newtab_wallpapers.h"

# TOKENS rows of Window.dc.html, as the page computes them.
LIGHT_PAGE = "rgb(248, 247, 244)"
DARK_PAGE = "rgb(21, 21, 20)"

# A title with markup in it must show as the characters, never as markup.
MARKUP_TITLE = "<b>Four</b> <img src=x onerror=alert(1)>"
PAGES = {
    "/one": ("<title>Page one</title><p>one</p>", HTML),
    "/two": ("<title>Page two</title><p>two</p>", HTML),
    "/three": ("<title>Page three</title><p>three</p>", HTML),
    "/four": (
        "<title>&lt;b&gt;Four&lt;/b&gt; &lt;img src=x onerror=alert(1)&gt;</title><p>four</p>",
        HTML,
    ),
    # 199 letters then a 4-byte character: a cut at byte 200 would split it.
    "/long": ("<title>" + "a" * 199 + "&#x1F600;</title><p>long</p>", HTML),
}
RESOLVE = f"--host-resolver-rules=MAP {TEST_SITE} 127.0.0.1"


def wait_for(b, condition, timeout_ms=5000):
    """True once the JavaScript expression holds, false at the timeout.

    Polled from here rather than with eval in the page: the page's
    content security policy rightly refuses eval.
    """
    deadline = time.monotonic() + timeout_ms / 1000
    while True:
        if b.run("return !!(" + condition + ")"):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)


# The tab icon must be served by the page itself and be a real SVG. Tried
# with fetch first; if a chrome:// page ever refuses to fetch itself, the
# icon must still decode as an image, otherwise the check fails.
ICON_LOADS = r"""
  const done = arguments[arguments.length - 1];
  const link = document.querySelector('link[rel~="icon"]');
  if (!link || link.getAttribute('href') !== 'brand.svg') {
    done('no icon link to brand.svg');
    return;
  }
  function asImage(why) {
    const img = new Image();
    img.src = link.href;
    img.decode().then(() => done('ok'), () => done(why + ', and not an image'));
  }
  fetch(link.href).then(r => r.text().then(t => {
    const type = r.headers.get('content-type') || '';
    if (r.status === 200 && type.includes('image/svg+xml') && t.includes('<svg')) {
      done('ok');
    } else {
      done('status ' + r.status + ', type ' + type + ', ' + t.length + ' bytes');
    }
  })).catch(e => asImage('fetch failed: ' + e));
"""

# Each embedded offline wallpaper must serve with image/webp and decode cleanly.
# Fetch rejects chrome:// URLs per spec, so inspect headers via XMLHttpRequest
# and decode each image directly from its chrome:// path (obeying img-src 'self').
WALLPAPERS_LOAD = r"""
  const done = arguments[arguments.length - 1];
  const paths = [
    'wallpapers/twilight-forest.webp',
    'wallpapers/glacier-dusk.webp',
    'wallpapers/alpine-dawn.webp',
  ];
  Promise.all(paths.map(path =>
    new Promise(resolve => {
      const x = new XMLHttpRequest();
      x.open('GET', path);
      x.responseType = 'blob';
      x.onload = () => {
        const type = x.getResponseHeader('content-type') || '';
        const size = x.response ? x.response.size : 0;
        if (x.status !== 200 || !type.includes('image/webp') || size < 10000) {
          resolve(path + ': bad status/type/size (' + x.status + ', ' + type + ', ' + size + ')');
          return;
        }
        const img = new Image();
        img.onload = () => {
          resolve(img.naturalWidth === 1440 && img.naturalHeight === 810
            ? 'ok'
            : path + ': unexpected size ' + img.naturalWidth + 'x' + img.naturalHeight);
        };
        img.onerror = () => resolve(path + ': decode failed');
        img.src = path;
      };
      x.onerror = () => resolve(path + ': XHR failed');
      x.send();
    })
  )).then(res => done(res.every(x => x === 'ok') ? 'ok' : res.join('; ')))
    .catch(e => done('check failed: ' + e));
"""

# What the page shows for Recent (dock toggle button + solid popover).
RECENT = r"""
  var rows = [...document.querySelectorAll('#recent-list a.recent-row')];
  var btn = document.getElementById('recent-btn');
  var panel = document.getElementById('recent-panel');
  return {
    btnShown: !!btn && !btn.hidden,
    panelOpen: !!panel && !panel.hidden,
    countText: document.getElementById('recent-count').textContent,
    rows: rows.map(a => ({
      title: a.querySelector('.title').textContent,
      site: a.querySelector('.site').textContent,
      when: a.querySelector('.when').textContent,
      href: a.href,
    })),
    markup: document.querySelectorAll('#recent-list .title b, #recent-list .title i, #recent-list .title img').length,
  };
"""

# Verify the floating bottom dock: pinned site badges stay inside #ntp-dock,
# never overlap, and the dock stays centered with no sideways overflow.
STRIP = r"""
  var dock = document.getElementById('ntp-dock').getBoundingClientRect();
  var vw = document.documentElement.clientWidth;
  var items = [...document.querySelectorAll('#shortcuts li')]
      .filter(li => li.getClientRects().length);
  var boxes = items.map(li => li.getBoundingClientRect());
  var over = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 0.5
      && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 0.5;
  var dockCentered = Math.abs((dock.left + dock.right) / 2 - vw / 2) <= 2.5;
  return {
    count: items.length,
    hasAdd: !!document.getElementById('add-open'),
    outside: boxes.filter(b => b.left < dock.left - 0.5 || b.right > dock.right + 0.5).length,
    overlaps: boxes.filter((a, i) => boxes.slice(i + 1).some(b => over(a, b))).length,
    centered: dockCentered,
    sideways: document.documentElement.scrollWidth > vw,
  };
"""

# The account chips: what is cut, what runs over, and the page's own width.
CHIPS = r"""
  var chips = [...document.querySelectorAll('#accounts .chip')];
  var box = e => e.getBoundingClientRect();
  var over = (a, b) => Math.min(a.right, b.right) - Math.max(a.left, b.left) > 0.5
      && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 0.5;
  var width = document.documentElement.clientWidth;
  return {
    chips: chips.length,
    rows: new Set(chips.map(c => Math.round(box(c).top))).size,
    top: document.getElementById('accounts').offsetHeight,
    cut: chips.flatMap(c => [...c.querySelectorAll('.name, .provider')])
        .filter(e => e.scrollWidth > e.clientWidth).map(e => e.textContent),
    outside: chips.filter(c => box(c).left < 19.5 || box(c).right > width - 19.5
        || [...c.children].some(k => box(k).right > box(c).right)).length,
    overlaps: chips.filter((c, i) => chips.slice(i + 1).some(d => over(box(c), box(d)))).length,
    plus: Math.round(box(document.querySelector('#accounts .add svg')).width),
    sideways: document.documentElement.scrollWidth > width,
  };
"""

# How far a line icon's middle is from its box's middle, and its size.
ICON_OFF = r"""
  return arguments[0].map(s => {
    var svg = document.querySelector(s + ' svg');
    if (!svg) return null;
    var i = svg.getBoundingClientRect(), b = document.querySelector(s).getBoundingClientRect();
    return [(i.left + i.right - b.left - b.right) / 2, (i.top + i.bottom - b.top - b.bottom) / 2,
            Math.round(i.width)];
  });
"""

# True when an element has a fully opaque background and no backdrop blur.
SOLID_OPAQUE = r"""
  var el = document.querySelector(arguments[0]);
  if (!el) return false;
  var cs = getComputedStyle(el);
  var bg = cs.backgroundColor || '';
  var m = bg.match(/^rgba?\(\s*(\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\s*\)$/);
  if (!m) return false;
  var alpha = m[4] === undefined ? 1 : parseFloat(m[4]);
  return alpha >= 0.999 && (cs.backdropFilter === 'none' || !cs.backdropFilter);
"""

VISIBLE = (
    "(function(e){return !!e && e.getClientRects().length>0 && "
    "getComputedStyle(e).display!=='none'})"
)


def add(b, title, url):
    """Open the Add shortcut dialog via the inline Add shortcut tile and submit."""
    b.run(
        "if(document.getElementById('add-form').hidden)"
        "document.getElementById('add-open').click();"
        "document.getElementById('add-title').value=arguments[0];"
        "document.getElementById('add-url').value=arguments[1];"
        "document.getElementById('add-form').requestSubmit()",
        [title, url],
    )


def static_checks(checks):
    """The page's script must at least parse: a missing brace leaves the
    whole page dead and the C++ compile never sees it."""
    text = NEWTAB_CC.read_text(encoding="utf-8")
    js = page_checks.raw_string(text, "kScript")
    checks["page script is found in the source"] = js is not None
    if js is None:
        return
    if not page_checks.have_node():
        print("SKIP: page script syntax (node is not installed)")
        return
    error = page_checks.js_syntax_error(js)
    checks["page script parses"] = error is None
    if error:
        print("  script:", error)
    checks["the page names no web font"] = not re.search(
        r"@import|@font-face|googleapis|gstatic|Inter,", text
    )
    checks["embedded wallpaper header exists with no em dashes"] = (
        WALLPAPERS_H.exists()
        and "\u2014" not in text
        and "\u2014" not in WALLPAPERS_H.read_text(encoding="utf-8")
    )


def shape_checks(b, checks):
    """The fresh profile's page: what is on it and what is not."""
    b.get("chrome://newtab")
    checks["new tab is our page"] = wait_for(b, "location.host==='boring-newtab'")
    checks["tab title is New tab"] = b.run("return document.title==='New tab'")
    icon = b.run_async(ICON_LOADS)
    checks["tab icon brand.svg loads"] = icon == "ok"
    if icon != "ok":
        print("  icon:", icon)

    wps = b.run_async(WALLPAPERS_LOAD)
    checks["offline WebP wallpapers serve as image/webp at 1440x810"] = wps == "ok"
    if wps != "ok":
        print("  wallpapers:", wps)

    # The system font plus the single embedded offline display face: no Inter,
    # and no network font request.
    checks["the computed font is not Inter"] = b.run(
        r"return ![document.body, ...document.querySelectorAll('h2,button,a,input')]"
        r".some(e => /\binter\b/i.test(getComputedStyle(e).fontFamily))"
    )
    checks["the page asks for no font"] = b.run(
        "return document.fonts.size<=1"
        " && [...document.fonts].every(f => f.family.replace(/['\"]/g, '')==='Boring Display')"
        " && !performance.getEntriesByType('resource')"
        r".some(r => /\.(woff2?|ttf|otf)(\?|$)|fonts\.g/i.test(r.name))"
    )

    # Hero wordmark, search bar, AI summaries pill, and action cards.
    checks["hero wordmark renders brand.svg and Boring Browser"] = b.run(
        "var img=document.querySelector('.brand-head img.brand-mark');"
        "var w=document.querySelector('.brand-head .brand-wordmark');"
        "return !!img && img.getAttribute('src')==='brand.svg' && img.complete && img.naturalWidth>0"
        " && !!w && w.textContent.trim()==='Boring Browser'"
    )
    checks["search bar shows default engine placeholder and AI Mode pill without stealing focus"] = wait_for(
        b,
        "(() => {"
        " var inp=document.getElementById('ntp-search');"
        " var ai=document.getElementById('ask-ai');"
        " return !!inp && /^Search .+ or type a URL$/.test(inp.placeholder)"
        "  && document.activeElement !== inp"
        "  && !!ai && ai.tagName==='BUTTON' && ai.textContent.trim()==='AI Mode';"
        "})()",
    )
    # Zero duplicate action cards under search bar; floating bottom dock present.
    checks["zero duplicate action cards under search bar"] = b.run(
        "return !document.getElementById('actions')"
        " && !document.getElementById('action-ai')"
        " && !document.getElementById('action-protection')"
        " && !!document.getElementById('ntp-dock')"
    )
    checks["no old engine button, no Colours button, no Just a Browser"] = b.run(
        "return !document.getElementById('engine') && !document.getElementById('colours')"
        " && !document.documentElement.outerHTML.includes('Just a Browser')"
    )

    # Account chips only appear once the user has configured accounts; a fresh
    # profile keeps the sky unobstructed (toolbar Accounts button adds the first).
    checks["account row stays clean on a fresh profile with zero accounts"] = b.run(
        "var a=document.getElementById('accounts');"
        "return !!a && a.childElementCount===0"
        " && Math.round(a.getBoundingClientRect().height)===56"
    )

    # Pinned sites dock badges + inline Add shortcut button.
    checks["Pinned sites heading is present"] = b.run(
        "var h=document.getElementById('pinned-label');"
        "return !!h && h.textContent==='Pinned sites'"
    )
    checks["starts with Reading and Wikipedia"] = wait_for(
        b,
        "[...document.querySelectorAll('#shortcuts a')].map(a=>a.href)"
        ".join(' ')==='chrome://settings/reading https://www.wikipedia.org/'",
    )
    checks["slim 28px dock icons with visible names underneath sit in one row"] = b.run(
        f"var v={VISIBLE};"
        "var items=[...document.querySelectorAll('#shortcuts li')];"
        "var marks=[...document.querySelectorAll('#shortcuts .shortcut-mark')];"
        "var names=[...document.querySelectorAll('#shortcuts .name')];"
        "return items.length===3 && v(document.getElementById('add-open'))"
        " && items.every(li => li.offsetTop===items[0].offsetTop && li.offsetWidth===82)"
        " && marks.every(m => m.offsetWidth===28 && m.offsetHeight===28)"
        " && names.length===3 && names.every((n, i) => v(n)"
        "    && n.getBoundingClientRect().top >= marks[i].getBoundingClientRect().bottom)"
    )
    off = b.run(ICON_OFF, [["#add-open .shortcut-mark"]])
    print("  Add shortcut plus icon, off the middle and size:", off)
    checks["Add shortcut plus is a 14 px centered line icon"] = all(
        o and abs(o[0]) <= 0.5 and abs(o[1]) <= 0.5 and o[2] == 14 for o in off
    )
    checks["focusing search input shows zero stray inner rectangle outline"] = b.run(
        "var inp=document.getElementById('ntp-search');"
        "inp.focus();"
        "var ok=getComputedStyle(inp).outlineStyle==='none';"
        "inp.blur();"
        "return ok;"
    )
    checks["page colour is the light TOKENS page"] = b.run(
        f"return getComputedStyle(document.body).backgroundColor==='{LIGHT_PAGE}'"
    )
    checks["editor is closed on load"] = b.run(
        "return getComputedStyle(document.getElementById('add-form')).display==='none'"
    )
    checks["tiles arrive with calm motion"] = b.run(
        "var ul=document.getElementById('shortcuts');"
        "var li=ul.querySelector('li');"
        "if(!li||!ul.classList.contains('appear')) return false;"
        "var a=getComputedStyle(li);"
        "return (a.animationName==='tile-in'&&a.animationDuration==='0.22s')||"
        "(a.animationName==='tile-fade'&&"
        "matchMedia('(prefers-reduced-motion: reduce)').matches)"
    )

    # Default wallpaper preset and Customize popover (solid opaque).
    checks["default wallpaper is twilight-forest with dark backdrop tone"] = b.run(
        "return document.body.dataset.wallpaper==='twilight-forest'"
        " && document.body.dataset.backdropTone==='dark'"
    )
    b.run("document.getElementById('customize-btn').click()")
    checks["Customize popover opens and is 100% solid opaque"] = wait_for(
        b, "!document.getElementById('customize-panel').hidden"
    ) and b.run(SOLID_OPAQUE, ["#customize-panel"])
    checks["Customize popover has 4 presets, photo upload, and appearance link"] = b.run(
        "var opts=[...document.querySelectorAll('#wp-grid .wp-option')].map(x=>x.dataset.wp);"
        "var link=document.getElementById('appearance-link');"
        "return opts.join(',')==='twilight-forest,glacier-dusk,alpine-dawn,studio-frost'"
        " && !!document.getElementById('wp-upload-btn')"
        " && !!link && link.href==='chrome://settings/appearance'"
    )
    b.run("document.querySelector('#wp-grid [data-wp=\"alpine-dawn\"]').click()")
    checks["selecting Alpine Dawn switches backdrop tone to light and persists"] = b.run(
        "return document.body.dataset.wallpaper==='alpine-dawn'"
        " && document.body.dataset.backdropTone==='light'"
        " && localStorage.getItem('boring.newtab.wallpaper')==='alpine-dawn'"
    )
    b.run("document.querySelector('#wp-grid [data-wp=\"studio-frost\"]').click()")
    checks["selecting Studio Frost switches backdrop tone to theme and hides image"] = b.run(
        "return document.body.dataset.wallpaper==='studio-frost'"
        " && document.body.dataset.backdropTone==='theme'"
        " && getComputedStyle(document.getElementById('wallpaper')).display==='none'"
    )
    b.run("document.querySelector('#wp-grid [data-wp=\"twilight-forest\"]').click()")
    b.run("document.getElementById('customize-close').click()")
    checks["Customize popover closes cleanly"] = wait_for(
        b, "document.getElementById('customize-panel').hidden"
    )

    # Nothing visited yet: Recent dock button and popover both hidden.
    checks["no history, no Recent dock pill"] = b.run(
        "return document.getElementById('recent-btn').hidden"
        " && document.getElementById('recent-panel').hidden"
        " && document.getElementById('recent-list').children.length===0"
    )

    # Protection state loads cleanly; dock hides redundant Protected pill while
    # healthy and only surfaces a Needs attention alert link if a service fails.
    checks["Protection state resolves without duplicating toolbar Protected pill"] = wait_for(
        b,
        "document.documentElement.dataset.protectionState==='ready'"
        " && document.getElementById('protection').hidden",
        15000,
    )
    checks["Protection dock alert surfaces only on failure and links to Protection page"] = b.run(
        "window.loadProtection({scam: 'failed', ads: 'ready'});"
        "var a=document.getElementById('protection');"
        "var ok=!!a && !a.hidden && a.tagName==='A'"
        " && a.href==='chrome://boring-protection/'"
        " && document.getElementById('protection-text').textContent==='Needs attention';"
        "window.loadProtection({scam: 'ready', ads: 'ready'});"
        "return ok && a.hidden;"
    )

    # Sites: solid opaque dialog, only web addresses, added, edited, kept,
    # removed, and defaults stay removed.
    b.run("document.getElementById('add-open').click()")
    checks["Add shortcut dialog is 100% solid opaque"] = wait_for(
        b, "!document.getElementById('add-form').hidden"
    ) and b.run(SOLID_OPAQUE, ["#add-form"])
    add(b, "Script", "javascript:alert(1)")
    checks["script address is refused"] = wait_for(
        b,
        "!document.getElementById('add-bad').hidden"
        " && document.querySelectorAll('#shortcuts a').length===2",
    )
    b.run("document.getElementById('add-cancel').click()")
    checks["cancel closes the editor"] = wait_for(
        b, "getComputedStyle(document.getElementById('add-form')).display==='none'"
    )
    add(b, "Example", "example.com")
    checks["web address becomes a site"] = wait_for(
        b,
        "[...document.querySelectorAll('#shortcuts a')].some("
        "a=>a.href==='https://example.com/') && "
        "getComputedStyle(document.getElementById('add-form')).display==='none'",
    )
    # Edit the newly added shortcut in place.
    b.run(
        "var edits=document.querySelectorAll('#shortcuts .edit-tile');"
        "edits[edits.length-1].click();"
        "document.getElementById('add-title').value='Example Edited';"
        "document.getElementById('add-form').requestSubmit();"
    )
    checks["shortcut can be edited in place"] = wait_for(
        b,
        "[...document.querySelectorAll('#shortcuts a .name')].some("
        "n=>n.textContent==='Example Edited') && "
        "getComputedStyle(document.getElementById('add-form')).display==='none'",
    )
    b.get("chrome://newtab")
    checks["site survives a reload"] = wait_for(
        b, "document.querySelectorAll('#shortcuts a').length===3"
    )
    for _ in range(3):
        b.run("document.querySelector('#shortcuts .remove').click()")
        wait_for(b, "false", 400)
    checks["sites can be removed"] = wait_for(
        b, "document.querySelectorAll('#shortcuts a').length===0"
    )
    checks["Add shortcut shows by itself when nothing is pinned"] = b.run(
        f"var v={VISIBLE};return v(document.getElementById('add-open'))"
    )
    b.get("chrome://newtab")
    checks["removed defaults stay removed"] = wait_for(
        b,
        "document.getElementById('shortcuts') && "
        "document.querySelectorAll('#shortcuts a').length===0",
    ) and not wait_for(b, "document.querySelectorAll('#shortcuts a').length>0", 1500)

    # Search bar direct URL navigation (offline chrome:// target).
    b.run(
        "var inp=document.getElementById('ntp-search');"
        "inp.value='chrome://settings/appearance';"
        "document.getElementById('ntp-search-form').requestSubmit();"
    )
    checks["search bar navigates directly to typed chrome:// URL"] = wait_for(
        b, "location.href.startsWith('chrome://settings/appearance')"
    )


def alignment_checks(b, checks):
    """Every number of pinned sites (0..8) centers cleanly inside the column
    with no overlap or horizontal scrollbar, and any number of account chips
    fits."""
    b.get("chrome://newtab")
    wait_for(b, "document.querySelectorAll('#shortcuts li').length>0")
    for label, width in (("", 1360), (" at 520 px", 520)):
        resize(b, width, 900)
        wrong = {}
        for n in range(9):
            sites = [{"title": f"Site {i}", "url": f"https://site{i}.example/"} for i in range(n)]
            b.run("window.loadShortcuts(arguments[0], false, false)", [sites])
            got = b.run(STRIP)
            want_add = n < 8
            want_count = n + (1 if want_add else 0)
            if (
                got["count"] != want_count
                or got["hasAdd"] != want_add
                or got["outside"]
                or got["overlaps"]
                or not got["centered"]
                or got["sideways"]
            ):
                wrong[n] = got
        checks[f"0 to 8 sites: centered strip, no overlap, no horizontal scroll{label}"] = not wrong
        if wrong:
            print("  strip:", json.dumps(wrong)[:600])
    names = ("Personal", "Private mail", "Work", "Family", "Old mail", "Choir")
    for n, width in ((5, 760), (5, 520), (12, 1360), (12, 520)):
        resize(b, width, 900)
        people = [
            {"id": str(i), "initial": "A", "name": names[i % 6], "provider": "Outlook"}
            for i in range(n)
        ]
        b.run("window.loadAccounts(arguments[0])", [people])
        got = b.run(CHIPS)
        ok = (
            got["chips"] == n + 1
            and not got["cut"]
            and not got["outside"]
            and not got["overlaps"]
            and not got["sideways"]
            and got["plus"] == 14
            # 11 above and below, 34 a chip, 6 between rows.
            and got["top"] == 16 + 40 * got["rows"]
        )
        checks[f"{n} accounts in a {width} px window: whole chips, in rows, inside the page"] = ok
        if not ok:
            print("  chips:", json.dumps(got))
    resize(b, 1360, 900)


def resize(b, width, height):
    b._req(
        "POST",
        f"/session/{b.sid}/window/rect",
        {"x": -32000, "y": -32000, "width": width, "height": height},
    )
    # The frame takes a few px, so the page is a little narrower.
    wait_for(b, f"Math.abs(window.innerWidth-{width})<40")


def read_recent(b, want, timeout=20):
    """Reloads the new tab page until it lists want pages (history is
    written a moment after a visit), and returns what it shows."""
    deadline = time.monotonic() + timeout
    got = None
    while time.monotonic() < deadline:
        b.get("chrome://newtab")
        wait_for(b, "location.host==='boring-newtab'")
        wait_for(b, f"document.querySelectorAll('#recent-list a').length>={want}", 1500)
        got = b.run(RECENT)
        if len(got["rows"]) >= want:
            break
    return got


def recent_checks(profile, pages, checks):
    """Four pages visited: the three newest are offered, newest first."""
    args = [RESOLVE, "--window-size=1360,900"]
    with Browser(user_data_dir=profile, args=args, keep_switches=["enable-automation"]) as b:
        for path in ("/one", "/two", "/three", "/four"):
            b.get(pages.url(TEST_SITE, path))
            time.sleep(0.6)
        got = read_recent(b, 3)
        rows = got["rows"]
        urls = [pages.url(TEST_SITE, p) for p in ("/four", "/three", "/two")]
        checks["Recent dock pill shows count 3 and popover starts closed"] = bool(
            got["btnShown"] and not got["panelOpen"] and got["countText"] == "3"
        )
        b.run("document.getElementById('recent-btn').click()")
        checks["Recent popover opens cleanly and is 100% solid opaque"] = wait_for(
            b, "!document.getElementById('recent-panel').hidden"
        ) and b.run(SOLID_OPAQUE, ["#recent-panel"])
        checks["Pick up where you left off lists the 3 newest pages"] = len(rows) == 3
        checks["newest first, the oldest left out"] = [r["href"] for r in rows] == urls
        checks["a row shows title, site and when"] = bool(
            len(rows) == 3
            and rows[1]["title"] == "Page three"
            and rows[1]["site"] == TEST_SITE
            and rows[1]["when"] == "Today"
        )
        checks["a title with markup shows as plain text"] = bool(
            rows and rows[0]["title"] == MARKUP_TITLE and got["markup"] == 0
        )
        checks["visited site auto-populates into the dock"] = wait_for(
            b,
            "[...document.querySelectorAll('#shortcuts li[data-auto=\"1\"] a')]"
            ".some(a => a.href.includes('" + TEST_SITE + "'))",
        )
        checks["Reading shortcut renders its built-in SVG icon"] = b.run(
            "var a=[...document.querySelectorAll('#shortcuts a')]"
            ".find(x=>x.href==='chrome://settings/reading');"
            "return !!a && !!a.querySelector('.shortcut-mark svg.site-svg')"
        )
        checks["the heading says Pick up where you left off"] = b.run(
            "return document.getElementById('recent-label').textContent"
            "==='Pick up where you left off'"
        )
        print("  recent:", json.dumps(rows)[:400])
        b.run("document.getElementById('recent-close').click()")
        checks["Recent popover closes cleanly"] = wait_for(
            b, "document.getElementById('recent-panel').hidden"
        )
        # Hero + floating bottom dock fit 1404x631 with zero scrollbar.
        b._req(
            "POST",
            f"/session/{b.sid}/window/rect",
            {"x": -32000, "y": -32000, "width": 1404, "height": 631},
        )
        checks["no scrollbar at 631 px window height"] = wait_for(
            b,
            "window.innerHeight<600 && document.documentElement.scrollHeight"
            "<=document.documentElement.clientHeight",
        )
        checks["Floating bottom dock is fully visible at 631 px"] = wait_for(
            b,
            "document.getElementById('ntp-dock').getBoundingClientRect().height>0"
            " && document.getElementById('ntp-dock').getBoundingClientRect().bottom"
            "<=window.innerHeight",
        )
        # Below 560 px the host still shows beside the title inside the Recent
        # popover (ledger 38): a page's own title never stands alone.
        b._req(
            "POST",
            f"/session/{b.sid}/window/rect",
            {"x": -32000, "y": -32000, "width": 520, "height": 800},
        )
        wait_for(b, "window.innerWidth<560")
        b.run("document.getElementById('recent-btn').click()")
        wait_for(b, "!document.getElementById('recent-panel').hidden")
        narrow = b.run(
            "var rows=[...document.querySelectorAll('#recent-list a.recent-row')];"
            "return {width: window.innerWidth, ok: rows.length===3 && rows.every(a => {"
            " var s=a.querySelector('.site'), t=a.querySelector('.title');"
            " var sr=s.getBoundingClientRect(), tr=t.getBoundingClientRect(), ar=a.getBoundingClientRect();"
            f" return {VISIBLE}(s) && s.textContent===arguments[0] && sr.width>0"
            " && sr.right<=ar.right && tr.right<=sr.left; })}",
            [TEST_SITE],
        )
        print("  narrow window:", narrow)
        checks["below 560 px every row still shows its host beside the title"] = bool(
            narrow["width"] < 560 and narrow["ok"]
        )
        b.run("document.getElementById('recent-close').click()")
        # Verify the search bar submits a local HTTP URL directly via C++.
        local_url = pages.url(TEST_SITE, "/one")
        b.run(
            "var inp=document.getElementById('ntp-search');"
            "inp.value=arguments[0];"
            "document.getElementById('ntp-search-form').requestSubmit();",
            [local_url],
        )
        checks["search bar navigates directly to typed HTTP URL"] = wait_for(
            b, f"location.href==={json.dumps(local_url)}"
        )
    # The same profile as a private window: none of its past.
    with Browser(
        user_data_dir=profile,
        args=[RESOLVE, "--incognito", "--window-size=1360,900"],
        keep_switches=["enable-automation"],
    ) as b:
        b.get("chrome://boring-newtab")
        wait_for(
            b,
            "document.documentElement.dataset.protectionState==='ready'",
            15000,
        )
        time.sleep(1.5)
        got = b.run(RECENT)
        checks["Incognito shows no Recent pill or Pick up popover"] = bool(
            not got["btnShown"] and not got["panelOpen"] and not got["rows"]
        )


# The page takes the window's colours (item 25): each Look, light or dark,
# and a custom accent recolour it. Values are the mixer's palettes
# (boring_color_mixer.cc): page token, toolbar, field, ink, accent.
LOOKS = (
    ("Slate light", "slate", None, [],
     ("rgb(245, 246, 248)", "rgb(255, 255, 255)", "rgb(238, 240, 246)",
      "rgb(35, 36, 46)", "rgb(79, 70, 229)")),
    ("Dusk dark", "dusk", None, ["--force-dark-mode"],
     ("rgb(20, 21, 32)", "rgb(27, 29, 43)", "rgb(38, 40, 56)",
      "rgb(230, 231, 240)", "rgb(155, 152, 255)")),
    ("Soft white with a teal accent", None, "#12a4b6", [],
     (LIGHT_PAGE, "rgb(255, 255, 255)", "rgb(244, 243, 239)",
      "rgb(31, 30, 28)", "rgb(18, 164, 182)")),
)
LOOK_NAMES = ("page", "surface", "field", "ink", "accent")
LOOK_PROBE = """
  var d = document.createElement('div');
  document.body.appendChild(d);
  var r = {};
  for (var k of arguments[0]) {
    d.style.color = 'var(--' + k + ')';
    r[k] = getComputedStyle(d).color;
  }
  d.remove();
  return r;
"""


def look_checks(checks):
    from smoke_colours import seed_profile

    for label, look, accent, extra, values in LOOKS:
        want = dict(zip(LOOK_NAMES, values, strict=True))
        with tempfile.TemporaryDirectory(prefix="newtab-look-", dir=os.environ.get("TMP") or None) as prof:
            seed_profile(prof, look, accent)
            with Browser(user_data_dir=prof, args=[TEST_SWITCH, *extra]) as b:
                b.get("chrome://newtab")
                wait_for(b, f"getComputedStyle(document.body).backgroundColor==='{want['page']}'", 5000)
                got = b.run(LOOK_PROBE, [list(LOOK_NAMES)])
        print(f"  {label}: {got}")
        checks[f"{label}: page, tiles, field, text and focus ring follow the Look and accent"] = got == want


FIELD_NAME = "Address and search bar"


def ink_pixels(w, bgra, box, threshold=60):
    """Pixels inside box (window pixels, right and bottom exclusive) that
    differ from the box's most common colour by more than `threshold`
    (sum of the three channels). Pure."""
    from collections import Counter

    px = []
    for y in range(box[1], box[3]):
        for x in range(box[0], box[2]):
            i = (y * w + x) * 4
            px.append((bgra[i], bgra[i + 1], bgra[i + 2]))
    if not px:
        return 0
    bg = Counter(px).most_common(1)[0][0]
    return sum(1 for p in px if sum(abs(a - c) for a, c in zip(p, bg, strict=True)) > threshold)


def placeholder_ink(hwnd):
    """Text pixels drawn in the empty address field between its icon and the
    middle (the placeholder line, never the hint at the right end; a caret
    alone is about 20), read from our own window's pixels; and whether the
    field has focus."""
    import ctypes
    from ctypes import wintypes

    from smoke_sidetabs import _print_window
    from smoke_site_panel import Window, _call

    rect = None
    focused = None
    with Window(hwnd) as win:
        for text, element in win.items:
            if text == FIELD_NAME and element:
                r = wintypes.RECT()
                _call(element, 43, ctypes.addressof(r))  # get_CurrentBoundingRectangle
                if r.right > r.left:
                    rect = (r.left, r.top, r.right, r.bottom)
                    has = ctypes.c_int(0)
                    try:
                        _call(element, 26, ctypes.addressof(has))  # get_CurrentHasKeyboardFocus
                        focused = bool(has.value)
                    except OSError:
                        focused = None
                    break
    if not rect:
        return 0, focused
    w, h, bgra, wr = _print_window(hwnd)
    scale = (ctypes.windll.user32.GetDpiForWindow(hwnd) or 96) / 96
    left = rect[0] - wr[0] + round(36 * scale)
    right = rect[0] - wr[0] + (rect[2] - rect[0]) * 6 // 10
    top, bottom = rect[1] - wr[1] + 2, rect[3] - wr[1] - 2
    return ink_pixels(w, bgra, (max(0, left), max(0, top), min(w, right), min(h, bottom))), focused


def capture(profile, checks, captures=None):
    """Light and dark photographs of our own window, beside C01 and C02."""
    if not headful_allowed():
        print("SKIP: light and dark captures (set BORING_ALLOW_HEADFUL=1)")
        return
    import ctypes

    from capture_native import frame_window, grab
    from drive import CHROME

    ctypes.windll.shcore.SetProcessDpiAwareness(2)
    for name, extra, screen, dark, paper in (
        ("light", [], "C01", False, LIGHT_PAGE),
        ("dark", ["--force-dark-mode"], "C02", True, DARK_PAGE),
    ):
        with Browser(
            user_data_dir=profile,
            args=[RESOLVE, "--window-size=1360,900", *extra],
            headful=True,
        ) as b:
            b.get("chrome://newtab")
            wait_for(
                b,
                "document.documentElement.dataset.protectionState==='ready'",
                15000,
            )
            wait_for(b, "document.querySelectorAll('#recent-list a').length>0", 5000)
            checks[f"{name}: page colour is the TOKENS page colour"] = b.run(
                f"return getComputedStyle(document.body).backgroundColor==='{paper}'"
            )
            time.sleep(1.0)
            hwnd = frame_window(CHROME, under=b.proc.pid)
            # Screen C01: the empty field shows its line even with focus.
            ink, focused = placeholder_ink(hwnd)
            print(f"  {name}: field ink pixels {ink}, focused {focused}")
            checks[f"{name}: the empty field shows its placeholder line (focused: {focused})"] = ink >= 120
            shot = OUT / f"newtab-{name}.png"
            grab(hwnd, str(shot))
            both = page_checks.save_capture(shot, "newtab", screen, dark=dark, folder=captures)
            print(f"saved {shot}" + (f" and {both}" if both else ", no capture beside the design"))


def long_title_check(pages, checks):
    """A title is cut on a character, never inside one (ledger 38). Its own
    profile, so the captures keep the drawn rows."""
    long_url = pages.url(TEST_SITE, "/long")
    with (
        tempfile.TemporaryDirectory(prefix="newtab-long-", dir=os.environ.get("TMP") or None) as profile,
        Browser(user_data_dir=profile, args=[RESOLVE, "--window-size=1360,900"]) as b,
    ):
        b.get(long_url)
        got = read_recent(b, 1)
    rows = got["rows"] if got else []
    print("  long title row:", json.dumps(rows)[:300])
    checks["a long title is cut before a character it would split, not inside it"] = bool(
        rows and rows[0]["href"] == long_url and rows[0]["title"] == "a" * 199
    )


def main():
    ap = argparse.ArgumentParser()
    page_checks.add_captures_option(ap)
    opts = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    checks = {}
    static_checks(checks)
    with (
        tempfile.TemporaryDirectory(prefix="newtab-", dir=os.environ.get("TMP") or None) as fresh,
        Browser(
            user_data_dir=fresh,
            args=[TEST_SWITCH, "--window-size=1360,900"],
            # The automation infobar would take 56 px off a 631 px window.
            keep_switches=["enable-automation"],
        ) as b,
    ):
        shape_checks(b, checks)
        alignment_checks(b, checks)
    look_checks(checks)
    pages = Pages(PAGES)
    try:
        with tempfile.TemporaryDirectory(prefix="newtab-hist-", dir=os.environ.get("TMP") or None) as profile:
            recent_checks(profile, pages, checks)
            capture(profile, checks, opts.captures)
        long_title_check(pages, checks)
    finally:
        pages.close()

    (OUT / "newtab-checks.json").write_text(json.dumps(checks, indent=2), encoding="utf-8")
    for name, passed in checks.items():
        print(f"{'PASS' if passed else 'FAIL'}: {name}")
    return int(not all(checks.values()))


if __name__ == "__main__":
    sys.exit(main())
