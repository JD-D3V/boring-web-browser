#!/usr/bin/env python3
"""Smoke test for where things stand in Settings (Release 4, "not centred,
icons off centre or the wrong size").

Headless, through the DOM, in page areas 1904, 1352, 1280, 1000, 760 and 500
wide and at 150%:
- the page column is in the middle of the space beside the sidebar, and the
  search field starts where the page's heading does;
- nothing is wider than the window, and a short page has nothing to scroll;
- the chosen entry stands evenly in the sidebar; as a strip over the page
  (800 wide and under) the entries are in the middle of it, evenly apart, and
  the chosen one is in view;
- lines between rows: one above every row, all of one length, clear of the
  words above and below;
- one style for row titles, one for the second lines, one for drop-downs, one
  for the headings of a page's later parts;
- words, buttons and arrows that share a row share its middle and its end;
- a sub-page's title stands where a main page's does, and the page is called
  what its entry in the menu is called;
- text fields are outlined like the drop-downs;
- a wide window made narrow keeps the chosen entry in view, the sidebar's list
  runs to the window's edge, and a dialog fits a narrow window.

    python smoke_settings_layout.py

Needs the built browser (BORING_OUT as for the other smokes). The sums behind
the numbers are in settings_ui.css and settings_shared_lit.css
(settings-restyle.patch).
"""

import sys
import tempfile
import time

from drive import Browser

# The sidebar's own padding: the chosen entry is this far from both edges.
SIDE = 20
# Between two entries of the strip.
STRIP_GAP = 8
TITLE = ["14px", "500"]
SECOND = ["13px", "400"]
PART_HEADING = ["19.2px", "600"]
DROP_DOWN = [32, "13px", "500"]
# A heading or a sentence over a line, and a word under one.
CLEAR = 10

WIDE = ((1904, 1), (1352, 1), (1280, 1), (1000, 1), (1904, 1.5), (1280, 1.5))
NARROW = ((760, 1), (500, 1), (760, 1.5), (500, 1.5))

HELP = r"""
function roots(root, out) {
  out.push(root);
  for (const e of root.querySelectorAll('*')) if (e.shadowRoot) roots(e.shadowRoot, out);
  return out;
}
function shown(e) { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && e.checkVisibility({visibilityProperty: true}); }
function all(sel) { return roots(document, []).flatMap(r => [...r.querySelectorAll(sel)]).filter(shown); }
function one(sel) { return all(sel)[0]; }
function box(e) { if (!e) return null; const r = e.getBoundingClientRect(); return {l: r.left, t: r.top, r: r.right, b: r.bottom, x: (r.left + r.right) / 2, y: (r.top + r.bottom) / 2}; }
function words(e) { if (!e) return null; const g = document.createRange(); g.selectNodeContents(e); const r = g.getBoundingClientRect(); return {l: r.left, t: r.top, r: r.right, b: r.bottom, y: (r.top + r.bottom) / 2}; }
function type(e) { const c = getComputedStyle(e); return [c.fontSize, c.fontWeight]; }
// The line an element draws along its top: a border, or Settings' own
// background inside the padding.
function line(e) {
  if (!e) return null;
  const c = getComputedStyle(e), r = e.getBoundingClientRect();
  if (parseFloat(c.borderTopWidth) > 0 && c.borderTopStyle !== 'none') return {y: r.top, l: r.left, r: r.right};
  if (!c.backgroundImage.startsWith('linear') || r.height < 1) return null;
  const from = r.left + parseFloat(c.paddingLeft), to = r.right - parseFloat(c.paddingRight);
  const size = /calc\(100% - ([\d.]+)px\)/.exec(c.backgroundSize);
  const cut = size ? parseFloat(size[1]) / 2 : 0;
  return {y: r.top + parseFloat(c.paddingTop), l: from + cut, r: to - cut};
}
"""

FRAME = (
    HELP
    + r"""
const left = one('#left'), main = one('#main'), page = one('#container');
if (!left || !main || !one('.cr-nav-menu-item')) return null;
const chosen = one('.cr-nav-menu-item[selected]'), menu = one('#menu');
const title = one('#header .title') || one('#title');
const L = box(left), M = box(main), P = box(page), end = P.l + page.clientWidth;
return {
  sidebar: [L.l, L.l + left.clientWidth, L.t, L.t + left.clientHeight], column: [M.l, M.r], end,
  heading: title ? words(title).l : null, field: box(one('cr-toolbar-search-field')).l,
  over: [page.scrollWidth - page.clientWidth, page.scrollHeight - page.clientHeight],
  chosen: chosen ? box(chosen) : null, menu: box(menu),
  entries: all('.cr-nav-menu-item').map(box).map(b => [b.l, b.r, b.t, b.b]),
};
"""
)

# One script for each page; each returns what judge() needs.
PAGES = {
    "protection": r"""
const rows = ['protectionDetailsRow', 'stopTakeoversToggle', 'noScamBypassToggle', 'hideSponsoredToggle', 'listUpdatesToggle'];
return {lines: rows.map(i => line(one('#' + i))), above: words(one('.boring-subline')).b};
""",
    "appearance": r"""
const ids = ['boringLookRow', 'boringThemeColorRow', 'boringGradientRow', 'boringAccentRow', 'earlierTabsToggle', 'bookmarksRow', 'toolbarRow'];
const mode = one('#colorSchemeModeRow'), title = mode.querySelector('.cui-title');
return {
  lines: ids.map(i => line(one('#' + i))), look: words(one('#boringLookLabel')).t,
  mode: {top: box(mode).t, y: words(title).y, buttons: box(one('#colorSchemeModeButtons')).y},
  titles: ['#tabsRow .cui-title', '#bookmarksRow .cui-title', '#toolbarRow .cui-title', '#earlierTabsToggle'].map(
      s => type(s.startsWith('#earlier') ? one(s).shadowRoot.querySelector('.label') : one(s))),
  seconds: ['#tabsRow .secondary', '#bookmarksRow .secondary', '#toolbarRow .secondary', '#earlierTabsToggle'].map(
      s => type(s.startsWith('#earlier') ? one(s).shadowRoot.querySelector('#sub-label-text, .cr-secondary-text') : one(s))),
  selects: all('select.md-select').map(s => [Math.round(s.getBoundingClientRect().height), ...type(s)]),
};
""",
    "system": r"""
const proxy = one('#proxy');
return {
  lines: [line(one('#hardwareAcceleration')), line(proxy)],
  proxy: {words: words([...proxy.querySelectorAll('.cr-row-text')].find(shown)).y, icon: box([...proxy.querySelectorAll('cr-icon-button')].find(shown)).y,
          height: box(proxy).b - box(proxy).t, title: type([...proxy.querySelectorAll('.cr-row-text')].find(shown))},
  row: box(one('#hardwareAcceleration')).b - box(one('#hardwareAcceleration')).t,
};
""",
    "performance": r"""
return {parts: ['settings-memory-page', 'settings-speed-page'].map(p => one(p).shadowRoot.querySelector('settings-section').shadowRoot.querySelector('#title')).map(
            t => ({type: type(t), above: parseFloat(getComputedStyle(t).marginTop)})),
        note: words(one('#noSitesAdded .list-item')).l, heading: words(one('#header .title')).l};
""",
    "languages": r"""
const add = one('#addLanguages'), text = one('#languagesSectionHeader');
return {parts: ['settings-spell-check-page', 'settings-translate-page'].map(p => one(p).shadowRoot.querySelector('settings-section').shadowRoot.querySelector('#title')).map(
            t => ({type: type(t), above: parseFloat(getComputedStyle(t).marginTop)})),
        add: box(add).y, text: words(text).y, title: type(text)};
""",
    "autofill": r"""
const title = [...one('settings-autofill-page, autofill-page, #title').getRootNode().querySelectorAll('settings-section')].map(s => s.shadowRoot.querySelector('#title'));
const cards = all('category-reference-card');
return {parts: title.map(t => ({type: type(t), above: parseFloat(getComputedStyle(t).marginTop)})),
        chips: cards.map(c => [Math.min(...[...c.shadowRoot.querySelectorAll('.chips-container cr-button')].map(b => box(b).l)), box(c.shadowRoot.querySelector('hr')).l]),
        widest: Math.max(...all('.chips-container cr-button').map(b => box(b).r)), end: box(cards[0].shadowRoot.querySelector('hr')).r};
""",
    "security": r"""
const title = one('h1.cr-title-text'), head = all('h2.cr-title-text'), back = one('#closeButton');
const advanced = head[head.length - 1], dns = one('#secureDnsToggle'), select = one('#resolverSelect');
const field = one('cr-textarea');
// A select hides what does not fit, so its words are measured beside it.
let cut = 0;
if (select) {
  const c = getComputedStyle(select), pen = document.createElement('canvas').getContext('2d');
  pen.font = c.font;
  cut = pen.measureText(select.selectedOptions[0].text).width - (select.clientWidth - parseFloat(c.paddingLeft) - parseFloat(c.paddingRight));
}
return {cutTitle: title.scrollHeight - title.clientHeight, gap: words(title).l - box(back).r, heads: head.map(type),
        lines: [line(one('settings-secure-dns')), line(dns), line(one('#javascriptOptimizerSettingLink')), line(one('#manageCertificatesLinkRow'))].filter(l => l),
        advanced: words(advanced).b, under: line(dns).y,
        footer: field ? line(field.shadowRoot.querySelector('#footerContainer')) : null,
        select: select ? [Math.round(box(select).b - box(select).t), ...type(select)] : null, cutSelect: cut,
        dnsTitle: one('#resolverLabel') ? type(one('#resolverLabel')) : null};
""",
    "content": r"""
const heads = all('settings-subpage h2').filter(h => h.closest('.cr-row')), rows = all('cr-link-row');
const next = h => Math.min(...all('cr-link-row.hr, cr-link-row, cr-expand-button.cr-row').map(line).filter(l => l && l.y > words(h).b).map(l => l.y));
return {clear: heads.map(h => [h.textContent.trim(), next(h) - words(h).b]),
        arrows: [...new Set([...rows, ...all('cr-expand-button.cr-row')].map(e => Math.round(box(e.shadowRoot.querySelector('cr-icon-button')).x * 2) / 2))],
        expand: all('cr-expand-button.cr-row').map(type)};
""",
    "cookies": r"""
return {add: box(one('#addSite')), end: box(one('cr-toggle')).r, text: words(one('#listHeader'))};
""",
    "searchEngines": r"""
const list = one('settings-search-engines-list').shadowRoot, entry = list.querySelector('settings-search-engine-entry').shadowRoot;
return {title: words(list.querySelector('.shortcut')).l, value: words(entry.querySelector('#shortcut-column')).l,
        table: box(list.querySelector('#headers')).l, page: words(one('settings-subpage h2')).l,
        radios: all('controlled-radio-button').map(e => box(e.shadowRoot.querySelector('.disc-wrapper')).l)};
""",
    "people": r"""
const name = one('#profile-name'), arrow = one('#profile-row .subpage-arrow'), other = one('#importDataDialogTrigger').shadowRoot.querySelector('cr-icon-button');
return {gap: words(name).l - box(one('#profile-icon')).r, icons: [arrow.ironIcon || '', other.ironIcon], arrows: [box(arrow).x, box(other).x]};
""",
    "defaultBrowser": "return {separators: all('.separator').length};",
    "accounts": r"""
const p = one('boring-accounts-page');
const circle = p.shadowRoot.querySelector('.account .circle'), input = p.shadowRoot.querySelector('#renameInput');
const form = p.shadowRoot.querySelector('#otherForm'), first = form.querySelector('cr-input');
return {lines: [...p.shadowRoot.querySelectorAll('.account, .add')].map(line), heading: words(one('#header .title')).l, above: words(p.shadowRoot.querySelector('.boring-subline')).b,
        rename: [box(circle).y, box(input.shadowRoot.querySelector('#input-container')).y, box(p.shadowRoot.querySelector('.rename cr-button')).y],
        name: input.shadowRoot.querySelector('input').getAttribute('aria-label'),
        heights: [...p.shadowRoot.querySelectorAll('.account')].map(a => Math.round(box(a).b - box(a).t)),
        form: box(first).t - box(p.shadowRoot.querySelector('.providers')).b,
        fields: all('cr-input').map(i => getComputedStyle(i.shadowRoot.querySelector('#input-container'))).map(c => [c.borderTopWidth, c.borderTopLeftRadius])};
""",
}
SEED_ACCOUNTS = (
    HELP
    + r"""
const p = one('boring-accounts-page');
if (!p) return false;
p.accounts_ = [{id: 'a1', initial: 'P', name: 'Personal', providerLine: 'Google account'},
               {id: 'a2', initial: 'W', name: 'Work', providerLine: 'Outlook account'}];
p.renameValue_ = 'Personal';
p.renamingId_ = 'a1';
p.showOther_ = true;
return true;
"""
)


def near(a, b, slack=0.6):
    return a is not None and b is not None and abs(a - b) <= slack


def judge_frame(width, got, short):
    """[(what, ok, seen)] for one page area `width` CSS pixels wide."""
    out = []
    side, start_end = got["sidebar"], got["column"]
    if width > 800:
        before, after = start_end[0] - side[1], got["end"] - start_end[1]
        # The sidebar's own line is 1px, and the column starts on a whole one.
        out.append(
            (
                "the column is in the middle of the space beside the sidebar",
                abs(before - after) <= 2.1,
                f"{before} before, {after} after",
            )
        )
        out.append(
            (
                "the search field starts where the heading does",
                near(got["field"], got["heading"]),
                (got["field"], got["heading"]),
            )
        )
        c = got["chosen"]
        out.append(
            (
                "the chosen entry is as far from both edges of the sidebar",
                c and near(c["l"] - side[0], SIDE) and near(side[1] - c["r"], SIDE),
                c and (c["l"] - side[0], side[1] - c["r"]),
            )
        )
        heights = {round(e[3] - e[2]) for e in got["entries"]}
        out.append(("the entries are all as high", len(heights) == 1, heights))
    else:
        c, m = got["chosen"], got["menu"]
        out.append(
            (
                "the chosen entry is in view",
                c and c["l"] >= m["l"] - 0.6 and c["r"] <= m["r"] + 0.6,
                c and (c["l"], c["r"], m["l"], m["r"]),
            )
        )
        e = got["entries"]
        gaps = sorted({round(b[0] - a[1]) for a, b in zip(e, e[1:], strict=False)})
        out.append(("the entries are evenly apart", gaps == [STRIP_GAP], gaps))
        above, below = e[0][2] - side[2], side[3] - e[0][3]
        out.append(
            (
                "the entries are in the middle of the strip",
                near(above, below, 1.1),
                (above, below),
            )
        )
        out.append(
            (
                "the strip runs as far as the page",
                near(side[1], got["end"]),
                (side[1], got["end"]),
            )
        )
    out.append(("nothing is wider than the window", got["over"][0] <= 0, got["over"]))
    if short:
        out.append(("a short page has nothing to scroll", got["over"][1] <= 0, got["over"]))
    return out


def same_lines(lines):
    """All there, and from one x to one x."""
    ends = {(round(ln["l"]), round(ln["r"])) for ln in lines if ln}
    return all(lines) and len(ends) == 1


def parts_ok(parts):
    return len(parts) > 0 and all(p["type"] == PART_HEADING and p["above"] == 28 for p in parts)


def judge(page, g):
    """[(what, ok, seen)] for one page's numbers at 1280."""
    if page == "protection":
        first = g["lines"][0]
        return [
            ("a line above every row, all as long", same_lines(g["lines"]), g["lines"]),
            (
                "the sentence under the title is clear of the line",
                first and first["y"] - g["above"] >= CLEAR,
                (g["above"], first),
            ),
        ]
    if page == "appearance":
        look, mode = g["lines"][0], g["mode"]
        middle = look and (mode["top"] + look["y"]) / 2
        return [
            ("a line above every row of the cards, all as long", same_lines(g["lines"]), g["lines"]),
            ("Look is clear of its line", look and g["look"] - look["y"] >= CLEAR, (look, g["look"])),
            (
                "Light or dark is in the middle of its row",
                near(mode["y"], middle, 1.1) and near(mode["buttons"], middle, 1.1),
                (mode, middle),
            ),
            ("one style for the titles", all(t == TITLE for t in g["titles"]), g["titles"]),
            ("one style for the second lines", all(t == SECOND for t in g["seconds"]), g["seconds"]),
            (
                "one size for the drop-downs",
                len(g["selects"]) >= 4 and all(s == DROP_DOWN for s in g["selects"]),
                g["selects"],
            ),
        ]
    if page == "system":
        p = g["proxy"]
        return [
            ("a line above every row, all as long", same_lines(g["lines"]), g["lines"]),
            ("the proxy row's words and icon share its middle", near(p["words"], p["icon"], 1.1), p),
            ("the proxy row is as high as a switch's", near(p["height"], g["row"], 1.1), (p["height"], g["row"])),
            ("the proxy row's title is like the others", p["title"] == TITLE, p["title"]),
        ]
    if page == "performance":
        return [
            ("Memory and Speed are headings of parts", parts_ok(g["parts"]), g["parts"]),
            ("No sites added stands under the heading", near(g["note"], g["heading"], 1.1), (g["note"], g["heading"])),
        ]
    if page == "languages":
        return [
            ("Spell check and Translate are headings of parts", parts_ok(g["parts"]), g["parts"]),
            ("Add languages is level with the words beside it", near(g["add"], g["text"], 1.1), (g["add"], g["text"])),
            ("Websites in your languages is a title like the others", g["title"] == TITLE, g["title"]),
        ]
    if page == "autofill":
        return [
            ("Autofill settings is the heading of a part", parts_ok(g["parts"]), g["parts"]),
            (
                "the buttons start and end with the lines",
                all(near(a, b) for a, b in g["chips"]) and near(g["widest"], g["end"]),
                (g["chips"], g["widest"], g["end"]),
            ),
        ]
    if page == "security":
        return [
            ("the page's title is not cut", g["cutTitle"] <= 0, g["cutTitle"]),
            ("the title is 10px from the back button", near(g["gap"], 10, 1.1), g["gap"]),
            ("the headings are as big as on the other pages", all(t == PART_HEADING for t in g["heads"]), g["heads"]),
            ("the lines are all as long", same_lines(g["lines"]), g["lines"]),
            ("Advanced is clear of its line", g["under"] - g["advanced"] >= CLEAR, (g["advanced"], g["under"])),
            ("no line of its own under the DNS field", g["footer"] is None, g["footer"]),
            (
                "the DNS drop-down is like the others and not cut",
                g["select"] in (None, DROP_DOWN) and g["cutSelect"] <= 1,
                (g["select"], g["cutSelect"]),
            ),
            ("Select DNS provider is a title like the others", g["dnsTitle"] in (None, TITLE), g["dnsTitle"]),
        ]
    if page == "content":
        close = [c for c in g["clear"] if c[1] < CLEAR]
        return [
            ("the headings are clear of the lines", len(g["clear"]) >= 2 and not close, g["clear"]),
            ("the arrows stand under each other", len(g["arrows"]) == 1, g["arrows"]),
            (
                "the rows that open have titles like the others",
                g["expand"] and all(t == TITLE for t in g["expand"]),
                g["expand"],
            ),
        ]
    if page == "cookies":
        return [
            ("Add ends where the switch does", near(g["add"]["r"], g["end"]), (g["add"], g["end"])),
            ("Add is level with the words beside it", near(g["add"]["y"], g["text"]["y"], 1.1), (g["add"], g["text"])),
        ]
    if page == "searchEngines":
        return [
            ("the two shortcut choices start where the words do", len(g["radios"]) == 2 and all(near(r, g["page"], 1.1) for r in g["radios"]), (g["radios"], g["page"])),
            ("Shortcut is over its column", near(g["title"], g["value"], 1.1), (g["title"], g["value"])),
            ("the table starts where the page does", near(g["table"], g["page"], 1.1), (g["table"], g["page"])),
        ]
    if page == "people":
        return [
            ("the name is 20px from the picture", near(g["gap"], 20, 1.1), g["gap"]),
            (
                "both rows have the same arrow in the same place",
                g["icons"][0] == g["icons"][1] and near(*g["arrows"]),
                (g["icons"], g["arrows"]),
            ),
        ]
    if page == "defaultBrowser":
        return [("no line floats beside Make default", g["separators"] == 0, g["separators"])]
    if page == "accounts":
        circle, field, button = g["rename"]
        first = g["lines"][0]
        return [
            ("text fields are outlined, with our corners", g["fields"] and all(f == ["1px", "7px"] for f in g["fields"]), g["fields"]),
            (
                "the lines are all as long, from the heading's x",
                same_lines(g["lines"]) and near(first["l"], g["heading"], 1.1),
                (g["lines"], g["heading"]),
            ),
            (
                "the sentence under the title is clear of the line",
                first and first["y"] - g["above"] >= CLEAR,
                (g["above"], first),
            ),
            (
                "renaming: circle, field and buttons share a middle",
                near(circle, field, 1.1) and near(circle, button, 1.1),
                g["rename"],
            ),
            ("renaming: the field is called Name", g["name"] == "Name", g["name"]),
            ("the row being renamed is as high as the others", len(set(g["heights"])) == 1, g["heights"]),
            ("the Other form is clear of the buttons above it", g["form"] >= 16, g["form"]),
        ]
    raise ValueError(page)


# ------------------------------------------------------------- the browser
def size(b, width, height, scale=1.0):
    """The page's own area, in device pixels at `scale`."""
    b._req(
        "POST",
        f"/session/{b.sid}/goog/cdp/execute",
        {
            "cmd": "Emulation.setDeviceMetricsOverride",
            "params": {
                "width": int(width / scale),
                "height": int(height / scale),
                "deviceScaleFactor": scale,
                "mobile": False,
            },
        },
    )


def poll(b, script, seconds=15):
    end = time.time() + seconds
    while True:
        try:
            got = b.run(script)
        except RuntimeError as e:
            got, last = None, str(e)
        else:
            last = ""
        if got or time.time() > end:
            return got, last
        time.sleep(0.3)


def open_page(b, route):
    b.get("chrome://settings/" + route)
    poll(b, FRAME)
    time.sleep(0.8)


def check_frames(b, check):
    """The sidebar, the column and the search field, on a short page, a long
    one and the last entry of the list."""
    for route, short in (("protection", True), ("appearance", False), ("help", True)):
        for width, scale in WIDE + NARROW:
            size(b, width, 800, scale)
            open_page(b, route)
            got, why = poll(b, FRAME)
            css = int(width / scale)
            tag = f"{route}, {width} wide" + (f" at {scale:.0%}" if scale != 1 else "")
            if not got:
                check(f"{tag}: the page loads", False, why)
                continue
            # Only these are short enough for a window 533 high.
            fits = short and scale == 1 and not (route == "protection" and css <= 500)
            for what, ok, seen in judge_frame(css, got, fits):
                check(f"{tag}: {what}", ok, seen)


# A sub-page's head, its first words, and what there is to scroll.
SUBPAGE = (
    HELP
    + r"""
const head = one('#headerLine'), page = one('#container');
if (!head) return null;
const title = head.querySelector('h1'), field = head.querySelector('cr-search-field');
const input = field && shown(field) ? field.shadowRoot.querySelector('#searchInput').shadowRoot.querySelector('#input-container') : null;
// The middle of the title's capitals on its first line, where the eye has it.
const pen = document.createElement('canvas').getContext('2d'), first = document.createRange();
pen.font = getComputedStyle(title).font;
const capital = pen.measureText('H');
first.selectNodeContents(title);
const line1 = first.getClientRects()[0];
const caps = (line1.top + line1.bottom + capital.fontBoundingBoxAscent - capital.fontBoundingBoxDescent - capital.actualBoundingBoxAscent) / 2;
const icon = input && box(field.shadowRoot.querySelector('#searchIcon'));
const texts = all('.secondary, .label, #label, h2, .cr-padded-text').filter(e => e.closest('#headerLine') === null && e.textContent.trim() && box(e).l >= box(head).l && box(e).t > box(head).t + 20).map(e => words(e).t);
return {
  title: words(title).y, caps, back: box(head.querySelector('#closeButton')).y, cut: title.scrollWidth - title.clientWidth,
  below: Math.min(...texts) - words(title).b, over: page.scrollHeight - page.clientHeight,
  shadow: getComputedStyle(one('#scrollableShadow') || document.body).opacity, forced: all('#scrollableShadow.force-on').length,
  field: input && {y: box(input).y, h: input.offsetHeight, l: box(input).l, r: box(input).r, icon: icon.l + 4 - box(input).l, iconOff: icon.y - box(input).y,
    words: box(input.querySelector('input')).l - box(input).l, style: [getComputedStyle(input).borderTopWidth, getComputedStyle(input).borderTopLeftRadius]},
  start: box(head).l + 20, end: box(head).r - 20,
};
"""
)
LAST_LINE = (
    HELP
    + r"""
// The words on the last line of every sentence of two lines or more.
const got = [];
for (const e of all('.secondary, .cr-secondary-text, #sub-label-text')) {
  const n = [...e.childNodes].find(n => n.nodeType === 3 && n.textContent.trim().split(/\s+/).length > 3);
  if (!n) continue;
  const tops = [], r = document.createRange();
  for (const m of n.textContent.matchAll(/\S+/g)) {
    r.setStart(n, m.index); r.setEnd(n, m.index + m[0].length);
    tops.push(Math.round(r.getBoundingClientRect().top));
  }
  if (tops[0] !== tops.at(-1)) got.push([tops.filter(t => t === tops.at(-1)).length, n.textContent.trim().slice(0, 40)]);
}
return got.length ? {least: Math.min(...got.map(g => g[0])), got} : null;
"""
)
MAIN_TITLE = HELP + "const t = one('#header .title'); return t ? words(t).y : null;"
NAMES = (
    HELP
    + r"""
const t = one('#header .title') || one('#title'), e = one('.cr-nav-menu-item[selected]');
return t && e ? [t.textContent.trim(), e.textContent.trim()] : null;
"""
)
LIST_END = (
    HELP
    + r"""
const m = one('settings-menu');
m.scrollTop = 1e6;
const last = all('.cr-nav-menu-item').map(box).sort((a, b) => b.b - a.b)[0];
const got = {end: box(m).b, window: innerHeight, under: innerHeight - last.b, over: m.scrollHeight - m.clientHeight};
m.scrollTop = 0;
return got;
"""
)
IN_VIEW = HELP + "const c = box(one('.cr-nav-menu-item[selected]')), m = box(one('#menu')); return [c.l, c.r, m.l, m.r];"


def check_strip_after_resize(b, check):
    """A page opened in a wide window, then the window made narrow."""
    for route in ("help", "accounts", "downloads", "system"):
        for width in (760, 500):
            size(b, 1280, 800)
            open_page(b, route)
            size(b, width, 800)
            time.sleep(0.6)
            c = b.run(IN_VIEW)
            check(
                f"{route}, 1280 made {width}: the chosen entry is in view",
                c[0] >= c[2] - 0.6 and c[1] <= c[3] + 0.6,
                c,
            )
        # The same window, in two steps.
        size(b, 760, 800)
        time.sleep(0.4)
        size(b, 500, 800)
        time.sleep(0.6)
        c = b.run(IN_VIEW)
        check(
            f"{route}, 760 made 500: the chosen entry is in view",
            c[0] >= c[2] - 0.6 and c[1] <= c[3] + 0.6,
            c,
        )


def check_subpages(b, check):
    size(b, 1280, 800)
    open_page(b, "accessibility")
    main_title, _ = poll(b, MAIN_TITLE)
    for route, short in (("contactInfo", True), ("payments", True), ("security", False), ("cookies", False), ("searchEngines", False)):
        open_page(b, route)
        g, why = poll(b, SUBPAGE)
        if not g:
            check(f"{route}: the sub-page can be measured", False, why)
            continue
        check(
            f"{route}: the title is as high as a main page's, with its arrow",
            near(g["title"], main_title, 1.6) and near(g["caps"], g["back"], 0.8),
            (g["title"], main_title, g["caps"], g["back"]),
        )
        # 17 above a sentence, 34 above a row, which has 18 of its own.
        check(f"{route}: the page starts 14 to 40 under its title", 14 <= g["below"] <= 40, g["below"])
        check(f"{route}: no shadow before anything is scrolled", g["forced"] == 0 and g["shadow"] == "0", (g["forced"], g["shadow"]))
        if short:
            check(f"{route}: nothing to scroll", g["over"] <= 0, g["over"])
        if route in ("cookies", "searchEngines"):
            f = g["field"]
            check(
                f"{route}: its search field is an outlined field on the title's line",
                f and f["style"] == ["1px", "7px"] and f["h"] == 32 and near(f["y"], g["title"], 1.1) and near(f["r"], g["end"], 1.1),
                f,
            )
            check(
                f"{route}: the field's icon is in it, 10 in and level, and the words 8 after it",
                f and near(f["icon"], 10) and near(f["iconOff"], 0) and near(f["words"], 34),
                f,
            )
    for route, width, scale in (("cookies", 500, 1), ("cookies", 1280, 1.5), ("searchEngines", 500, 1), ("searchEngines", 500, 1.5)):
        size(b, width, 800, scale)
        open_page(b, route)
        g, _ = poll(b, SUBPAGE)
        label = f"{route}, {width} wide at {scale:.0%}"
        check(f"{label}: the title is whole beside or over its search field", g and g["cut"] <= 0, g)
        check(f"{label}: the arrow is level with the title's first line", g and near(g["caps"], g["back"], 0.8), g)
        if width == 500:
            check(f"{label}: the field under the title starts with the page", g and g["field"] and near(g["field"]["l"], g["start"]), g)


def check_the_rest(b, check):
    size(b, 1280, 800)
    for route in ("performance", "languages", "downloads", "accounts", "accessibility", "system", "onStartup"):
        open_page(b, route)
        names, _ = poll(b, NAMES)
        check(f"{route}: the page is called what its entry is called", names and names[0] == names[1], names)
    open_page(b, "protection")
    for height in (600, 800):
        size(b, 1280, height)
        time.sleep(0.4)
        g = b.run(LIST_END)
        check(
            f"1280 by {height}: the sidebar's list runs to the window's edge, with 36 under the last entry",
            near(g["end"], g["window"], 1.1) and (g["over"] <= 0 or near(g["under"], 41, 6)),
            g,
        )
    size(b, 500, 800)
    open_page(b, "clearBrowserData")
    d, _ = poll(b, HELP + "const d = all('dialog[open]')[0]; return d ? [box(d).l, innerWidth - box(d).r] : null;")
    check("500 wide: the Delete browsing data dialog is in the window", d and min(d) >= 8 and near(d[0], d[1], 1.1), d)
    for width, scale in ((621, 1), (500, 1), (431, 1), (500, 1.5)):
        size(b, width, 800, scale)
        open_page(b, "manageProfile")
        g, _ = poll(b, HELP + "const c = all('.grid-container'); return c.length ? c.map(e => e.scrollWidth - e.clientWidth) : null;")
        check(f"{width} wide at {scale:.0%}: the colours and pictures of Customize profile fit", g and max(g) <= 0, g)
        g = b.run(HELP + "return [box(one('#nameInput')).r, box(one('.grid-container')).r];")
        check(f"{width} wide at {scale:.0%}: the name field ends with the page", g[0] <= g[1] + 0.6, g)
    # The dialog is open when the window is made narrow.
    size(b, 1280, 800)
    open_page(b, "clearBrowserData")
    poll(b, HELP + "return one('.time-period-chip') ? 1 : null;")
    for width, scale in ((500, 1), (500, 1.5)):
        size(b, width, 800, scale)
        time.sleep(0.6)
        g = b.run(HELP + "const p = one('#timePicker.row'); return [p.scrollWidth - p.clientWidth, all('.time-period-chip').length];")
        check(f"made {width} wide at {scale:.0%}: the dialog's times fit beside each other", g[0] <= 0 and g[1] >= 1, g)
    for width, scale in ((1280, 1), (1280, 1.5), (760, 1)):
        size(b, width, 1400, scale)
        open_page(b, "performance")
        g, _ = poll(b, LAST_LINE)
        check(f"performance, {width} wide at {scale:.0%}: no sentence ends with one word on a line", g and g["least"] >= 2, g)


def check_pages(b, check):
    size(b, 1280, 2600)
    for page, script in PAGES.items():
        open_page(b, page)
        if page == "accounts":
            poll(b, SEED_ACCOUNTS)
            time.sleep(0.6)
        got, why = poll(b, HELP + script, 8)
        if not got:
            check(f"{page}: the page can be measured", False, why)
            continue
        for what, ok, seen in judge(page, got):
            check(f"{page}: {what}", ok, seen)


class Checks:
    def __init__(self):
        self.items = {}

    def __call__(self, name, ok, seen=""):
        self.items[name] = bool(ok)
        print(("PASS: " if ok else "FAIL: ") + name + (f" (saw {str(seen)[:400]})" if not ok else ""))


def main():
    check = Checks()
    with (
        tempfile.TemporaryDirectory(prefix="settings-layout-", ignore_cleanup_errors=True) as profile,
        Browser(user_data_dir=profile, args=["--window-size=1280,800"]) as b,
    ):
        check_frames(b, check)
        check_pages(b, check)
        check_subpages(b, check)
        check_strip_after_resize(b, check)
        check_the_rest(b, check)
    failed = [n for n, ok in check.items.items() if not ok]
    print(f"\n{'FAIL' if failed else 'PASS'}: settings layout, {len(failed)} of {len(check.items)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
