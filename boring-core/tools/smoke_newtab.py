#!/usr/bin/env python3
"""Check the new tab page as drawn (ledger item 8, screens C01 and C02).

The page has no search box. It shows the Pinned sites (one, two or three
share the width of the column, more stand four to a row on the same columns,
and Edit moves none of them) with Edit and Done, "Pick up
where you left off" (the three
newest web pages from history, none in Incognito, a page title with
markup in it shown as plain text, a long title cut on a character, and the
host beside every title even below 560 px), the Protection line with its Details
link, and a row on top for the account chips, which wrap and never shrink. A fresh
profile starts with the Reading and Wikipedia pinned sites; a person can
add and remove sites, with removed defaults staying removed, and only web
addresses become sites, never script or local files. The colours are the
TOKENS rows of the compiled design, and the font is the system's (no
Inter, no web font).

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

# TOKENS rows of Window.dc.html, as the page computes them.
LIGHT_PAGE = "rgb(248, 247, 244)"
DARK_PAGE = "rgb(21, 21, 20)"
LIGHT_EDGE = "rgb(138, 134, 125)"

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

# What the page shows, read in one go.
RECENT = r"""
  var rows = [...document.querySelectorAll('#recent-list a.recent-row')];
  return {
    shown: !document.getElementById('recent').hidden,
    rows: rows.map(a => ({
      title: a.querySelector('.title').textContent,
      site: a.querySelector('.site').textContent,
      when: a.querySelector('.when').textContent,
      href: a.href,
    })),
    markup: document.querySelectorAll('#recent-list b, #recent-list i, #recent-list img').length,
  };
"""

# Each row of tiles as [tiles, left edge and right edge against the column's],
# the left edges by column, and how high the rows are together. Then the same
# tiles while editing.
ROWS = r"""
  var home = document.querySelector('.home').getBoundingClientRect();
  var round = v => Math.round(v * 10) / 10;
  var places = () => [...document.querySelectorAll('#shortcuts li:not(.add-cell)')]
      .map(li => [round(li.offsetLeft), li.offsetTop, li.offsetWidth]);
  var rows = {};
  for (var li of document.querySelectorAll('#shortcuts li')) {
    var r = li.getBoundingClientRect();
    if (r.width) (rows[li.offsetTop] = rows[li.offsetTop] || []).push(r);
  }
  var list = Object.keys(rows).map(Number).sort((a, b) => a - b).map(t => rows[t]);
  var got = {
    height: document.getElementById('shortcuts').offsetHeight,
    rows: list.map(r => [r.length, round(r[0].left - home.left),
                         round(r[r.length - 1].right - home.right)]),
    off: Math.max(...list.flatMap(r => r.map((x, i) => Math.abs(x.left - list[0][i].left)))),
  };
  var before = places();
  setEditing(true);
  got.moved = JSON.stringify(places()) !== JSON.stringify(before);
  var add = document.querySelector('.add-cell');
  got.add = add ? add.getBoundingClientRect().left - home.left : null;
  setEditing(false);
  return got;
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

# The least room between a remove cross (its 1 px ring too) and any tile that is
# not its own, ring too: they are apart sideways or above each other.
CROSS_ROOM = r"""
  var tiles = [...document.querySelectorAll('#shortcuts li')].filter(e => e.getClientRects().length);
  var least = 99;
  for (var li of tiles) {
    var x = li.querySelector('.remove');
    if (!x) continue;
    var c = x.getBoundingClientRect();
    for (var other of tiles) {
      if (other === li) continue;
      var t = other.firstElementChild.getBoundingClientRect();
      least = Math.min(least, Math.max(t.left - c.right, c.left - t.right,
                                       t.top - c.bottom, c.top - t.bottom) - 2);
    }
  }
  return least;
"""

VISIBLE = (
    "(function(e){return !!e && e.getClientRects().length>0 && "
    "getComputedStyle(e).display!=='none'})"
)


def add(b, title, url):
    """The Add a site form, opened the way a person opens it: Edit first."""
    b.run(
        "if(!document.getElementById('pinned').classList.contains('editing'))"
        "document.getElementById('edit').click();"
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


def shape_checks(b, checks):
    """The fresh profile's page: what is on it and what is not."""
    b.get("chrome://newtab")
    checks["new tab is our page"] = wait_for(b, "location.host==='boring-newtab'")
    checks["tab title is New tab"] = b.run("return document.title==='New tab'")
    icon = b.run_async(ICON_LOADS)
    checks["tab icon brand.svg loads"] = icon == "ok"
    if icon != "ok":
        print("  icon:", icon)

    # The system font: no Inter, and no font asked for.
    checks["the computed font is not Inter"] = b.run(
        r"return ![document.body, ...document.querySelectorAll('h2,button,a,input')]"
        r".some(e => /\binter\b/i.test(getComputedStyle(e).fontFamily))"
    )
    checks["the page asks for no font"] = b.run(
        r"return document.fonts.size===0 && !performance.getEntriesByType('resource')"
        r".some(r => /\.(woff2?|ttf|otf)(\?|$)|fonts\.g/i.test(r.name))"
    )

    # Nothing from the old page, and no search box.
    checks["no search box"] = b.run(
        "return !document.querySelector('input[type=search], #search, #engine, "
        "form[role=search], .search')"
    )
    checks["no engine button, no Colours button"] = b.run(
        "return !document.getElementById('engine') && !document.getElementById('colours')"
    )
    checks["no heading and no brand mark above the grid"] = b.run(
        "return !document.querySelector('h1') && !document.querySelector('img.home-brand')"
        " && !document.documentElement.outerHTML.includes('Just a Browser')"
    )
    checks["only the hidden add form has fields"] = b.run(
        "var f=[...document.querySelectorAll('input,textarea,select')];"
        "return f.length===2 && f.every(i=>i.closest('#add-form'))"
        " && getComputedStyle(document.getElementById('add-form')).display==='none'"
    )

    # The row for the account chips (Accounts): a fresh profile has no
    # accounts, so it holds Add account alone (smoke_accounts.py has more).
    checks["account row is there, 56 px high, Add account only"] = b.run(
        "var a=document.getElementById('accounts');"
        "return !!a && a.childElementCount===1"
        " && a.textContent.trim()==='Add account'"
        " && Math.round(a.getBoundingClientRect().height)===56"
    )

    # Pinned sites.
    checks["Pinned sites heading and an Edit button"] = b.run(
        "var h=document.getElementById('pinned-label');var e=document.getElementById('edit');"
        "return h.textContent==='Pinned sites' && e.textContent==='Edit'"
        " && e.getAttribute('aria-pressed')==='false'"
    )
    checks["starts with Reading and Wikipedia"] = wait_for(
        b,
        "[...document.querySelectorAll('#shortcuts a')].map(a=>a.href)"
        ".join(' ')==='chrome://settings/reading https://www.wikipedia.org/'",
    )
    checks["tiles sit in one row, 52 px high"] = b.run(
        "var t=[...document.querySelectorAll('#shortcuts a.shortcut')];"
        # Layout boxes, not getBoundingClientRect: the tiles' arrival motion
        # moves each one by a pixel or so for a moment after load.
        "return t.length===2 && t[0].offsetTop===t[1].offsetTop"
        " && t.every(x=>x.offsetHeight===52)"
    )
    checks["tiles have the list's outline, Add a site the edge colour"] = b.run(
        "var s=e=>getComputedStyle(document.querySelector(e)).boxShadow;"
        "return s('#shortcuts a.shortcut')===s('#recent-list')"
        f" && s('#add-open').includes('{LIGHT_EDGE}')"
    )
    checks["page colour is the light TOKENS page"] = b.run(
        f"return getComputedStyle(document.body).backgroundColor==='{LIGHT_PAGE}'"
    )
    checks["tiles and the list under them draw their outline on the same pixel"] = b.run(
        "var s=e=>getComputedStyle(document.querySelector(e)).boxShadow;"
        "return !s('#shortcuts a.shortcut').includes('inset')"
        " && !s('#recent-list').includes('inset')"
    )
    checks["editor is closed on load"] = b.run(
        "return getComputedStyle(document.getElementById('add-form')).display==='none'"
    )
    checks["remove buttons and Add a site are hidden until Edit"] = b.run(
        f"var v={VISIBLE};"
        "var r=[...document.querySelectorAll('#shortcuts .remove')];"
        "return r.length===2 && !r.some(v) && !v(document.getElementById('add-open'))"
    )
    b.run("document.getElementById('edit').click()")
    checks["Edit shows remove buttons and Add a site, and says Done"] = b.run(
        f"var v={VISIBLE};"
        "var e=document.getElementById('edit');"
        "var r=[...document.querySelectorAll('#shortcuts .remove')];"
        "return e.textContent==='Done' && e.getAttribute('aria-pressed')==='true'"
        " && r.length===2 && r.every(v) && v(document.getElementById('add-open'))"
    )
    off = b.run(ICON_OFF, [["#shortcuts .remove", "#add-open .shortcut-mark"]])
    print("  remove cross and plus, off the middle and size:", off)
    checks["the remove cross and the plus are 14 px line icons in the middle of their box"] = all(
        o and abs(o[0]) <= 0.5 and abs(o[1]) <= 0.5 and o[2] == 14 for o in off
    )
    b.run("document.getElementById('edit').click()")
    checks["Done hides them again"] = b.run(
        f"var v={VISIBLE};"
        "var e=document.getElementById('edit');"
        "return e.textContent==='Edit' && e.getAttribute('aria-pressed')==='false'"
        " && !v(document.getElementById('add-open'))"
        " && ![...document.querySelectorAll('#shortcuts .remove')].some(v)"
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

    # Nothing visited yet: nothing to pick up.
    checks["no history, no Pick up section"] = b.run(
        "return document.getElementById('recent').hidden"
        " && document.getElementById('recent-list').children.length===0"
    )

    # The Protection line and its link.
    checks["Protection line reports real state"] = wait_for(
        b,
        "!document.getElementById('protection').hidden && "
        "/^Protection (is on|needs attention)\\. Details$/.test("
        "document.getElementById('protection-text').textContent)",
        15000,
    )
    checks["its Details link opens the Protection page"] = b.run(
        "var a=document.querySelector('#protection-text a');"
        "return !!a && a.textContent==='Details' && a.href==='chrome://settings/protection'"
    )

    # Sites: only web addresses, added, kept, removed, and defaults stay removed.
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
    checks["Add a site shows by itself when nothing is pinned"] = b.run(
        f"var v={VISIBLE};return v(document.getElementById('add-open'))"
    )
    b.get("chrome://newtab")
    checks["removed defaults stay removed"] = wait_for(
        b,
        "document.getElementById('shortcuts') && "
        "document.querySelectorAll('#shortcuts a').length===0",
    ) and not wait_for(b, "document.querySelectorAll('#shortcuts a').length>0", 1500)


def alignment_checks(b, checks):
    """Every number of pinned sites starts with the heading and, up to a full
    row, ends with it, the rest stands on the first row's columns, and any
    number of account chips fits. The page is handed the lists: what it keeps
    is checked above."""
    b.get("chrome://newtab")
    wait_for(b, "document.querySelectorAll('#shortcuts li').length>0")
    for label, width, per in (("", 1360, 4), (", two to a row below 560 px", 520, 2)):
        resize(b, width, 900)
        wrong = {}
        for n in range(9):
            sites = [{"title": f"Site {i}", "url": f"https://site{i}.example/"} for i in range(n)]
            b.run("window.loadShortcuts(arguments[0], false, false)", [sites])
            got = b.run(ROWS)
            want = [per] * (n // per) + ([n % per] if n % per else []) or [1]
            if (
                [r[0] for r in got["rows"]] != want
                or any(abs(r[1]) > 0.5 for r in got["rows"])
                or abs(got["rows"][0][2]) > 0.5
                or got["off"] > 0.5
                or got["moved"]
                or got["height"] != 62 * len(want) - 10
            ):
                wrong[n] = got
        checks[f"0 to 8 sites: the first row is the column's width, the rest on its columns, Edit moves none{label}"] = not wrong
        if wrong:
            print("  rows:", json.dumps(wrong)[:600])
        b.run("document.getElementById('edit').click()")
        room = b.run(CROSS_ROOM)
        print(f"  room round the remove crosses{label}:", room)
        checks[f"in Edit every remove cross is 2 px or more from the other tiles{label}"] = 2 <= room < 99
        b.run("document.getElementById('edit').click()")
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
        checks["Pick up where you left off lists the 3 newest pages"] = bool(
            got["shown"] and len(rows) == 3
        )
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
        checks["the heading says Pick up where you left off"] = b.run(
            "return document.getElementById('recent-label').textContent"
            "==='Pick up where you left off'"
        )
        print("  recent:", json.dumps(rows)[:400])
        # With three rows the whole page, protection line included, fits a
        # 1404x631 window with no scrollbar.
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
        checks["Protection line is visible at 631 px window height"] = wait_for(
            b,
            "document.getElementById('protection').getBoundingClientRect().height>0"
            " && document.getElementById('protection').getBoundingClientRect().bottom"
            "<=window.innerHeight",
        )
        # Below 560 px the host still shows beside the title (ledger 38):
        # a page's own title never stands alone inside a trusted page.
        b._req(
            "POST",
            f"/session/{b.sid}/window/rect",
            {"x": -32000, "y": -32000, "width": 520, "height": 800},
        )
        wait_for(b, "window.innerWidth<560")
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
    # The same profile as a private window: none of its past.
    with Browser(
        user_data_dir=profile,
        args=[RESOLVE, "--incognito", "--window-size=1360,900"],
        keep_switches=["enable-automation"],
    ) as b:
        b.get("chrome://boring-newtab")
        wait_for(b, "!document.getElementById('protection').hidden", 15000)
        time.sleep(1.5)
        got = b.run(RECENT)
        checks["Incognito shows no Pick up section"] = bool(
            not got["shown"] and not got["rows"]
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
        want = dict(zip(LOOK_NAMES, values))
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
    return sum(1 for p in px if sum(abs(a - c) for a, c in zip(p, bg)) > threshold)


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
            wait_for(b, "!document.getElementById('protection').hidden", 15000)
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
