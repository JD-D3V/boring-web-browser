#!/usr/bin/env python3
"""Check reader view.

Reader view used to need a command line switch. It should be on now.
Opens an article through the reader URL and checks our own look is
there: the reading time line, the Aa settings button, the page
colours (the new tab page's in dark), and the short settle-in motion as the article opens (a plain
fade with reduced motion). The title, the text and the Aa button start and
end on the same edges, and the Aa box is as high as what is in it, under
its button.
"""

import hashlib
import sys
import time
import urllib.parse
import uuid

from drive import PROFILE, Browser

# A plain article page that distills cleanly.
ARTICLE = "https://en.wikipedia.org/wiki/Web_browser"


def reader_url(url, title):
    """Build the same reader URL the browser builds for a page.

    The host is a random id, an underscore, then the sha256 of the page
    address. See components/dom_distiller/core/url_utils.cc.
    """
    digest = hashlib.sha256(url.encode()).hexdigest()
    host = str(uuid.uuid4()) + "_" + digest
    query = urllib.parse.urlencode(
        {
            "title": title,
            "time": str(int(time.time() * 1000)),
            "url": url,
        }
    )
    return "chrome-distiller://" + host + "/?" + query


# The column's edges, and the Aa box once it is open. Our own rules, so a
# size that comes from the article never counts.
COLUMN = """
  var box = e => document.querySelector(e).getBoundingClientRect();
  var content = box('#content'), title = box('#title-holder'), aa = box('#settings-toggle');
  return {text: [content.left, content.right], title: [title.left, title.right], aa: [aa.right, aa.bottom]};
"""
AA_BOX = """
  var one = s => document.querySelector(s), box = e => e.getBoundingClientRect();
  var d = box(one('#settings-dialog')), s = box(one('#font-size-selection')), t = box(one('.tickmarks'));
  var tick = [...document.querySelectorAll('.checkmark')].find(e => e.getClientRects().length);
  var c = box(tick.parentElement.querySelector('input')), k = box(tick.firstElementChild);
  var head = box(one('#settings-header h1')), cross = box(one('#close-settings-button'));
  var row = box(one('#settings-fields'));
  return {
    top: d.top, right: d.right, height: d.height,
    cross: (cross.top + cross.bottom - head.top - head.bottom) / 2,
    slider: [s.left - row.left, s.right - row.right],
    arrow: getComputedStyle(one('.font-family-container'), '::after').borderRightStyle,
    under: d.bottom - box(one('.label-container')).bottom,
    heading: getComputedStyle(one('#settings-header h1')).fontSize,
    dots: (t.top + t.bottom - s.top - s.bottom) / 2,
    tick: [(k.left + k.right - c.left - c.right) / 2, (k.top + k.bottom - c.top - c.bottom) / 2],
  };
"""
# The size slider moved as a person moves it.
TEXT_SIZE = """
  var s = document.querySelector('#font-size-selection');
  s.value = arguments[0];
  s.dispatchEvent(new Event('input', {bubbles: true}));
  s.dispatchEvent(new Event('change', {bubbles: true}));
"""


def check_column_and_box(b, failures):
    edges = b.run(COLUMN)
    print("column edges:", edges)
    if any(abs(a - z) > 0.5 for a, z in zip(edges["text"], edges["title"])) or abs(
        edges["aa"][0] - edges["text"][1]
    ) > 0.5:
        failures.append("the title, the text and the Aa button do not share their edges")
    b.run("document.getElementById('settings-toggle').click()")
    time.sleep(0.5)
    got = b.run(AA_BOX)
    print("Aa box:", got)
    b.run("document.getElementById('close-settings-button').click()")
    if got["height"] > 200 or not 8 <= got["under"] <= 20:
        failures.append("the Aa box is higher than what is in it")
    if abs(got["right"] - edges["aa"][0]) > 0.5 or not 0 < got["top"] - edges["aa"][1] <= 16:
        failures.append("the Aa box does not open under its button")
    if got["heading"] != "15px":
        failures.append("the Aa box's heading has the article title's size")
    if abs(got["dots"]) > 0.5:
        failures.append("the size slider's dots are not on its line")
    if any(abs(v) > 0.5 for v in got["tick"]):
        failures.append("the tick is not in the middle of its circle")
    if abs(got["cross"]) > 0.5:
        failures.append("the cross is not on the heading's line")
    if any(abs(v) > 0.5 for v in got["slider"]) or got["arrow"] != "solid":
        failures.append("the slider is not as wide as the row above it, or the arrow is not drawn")


def check_box_at_every_size(b, failures):
    """The column, and the button at its end, get wider with the text. The box
    stands still while the slider is used and is under the button next time."""
    for step in (0, 5, 9, 2):
        b.run("document.getElementById('settings-toggle').click()")
        time.sleep(0.3)
        before = b.run(AA_BOX)["right"]
        b.run(TEXT_SIZE, [step])
        time.sleep(0.3)
        after = b.run(AA_BOX)["right"]
        b.run("document.getElementById('close-settings-button').click()")
        time.sleep(0.2)
        b.run("document.getElementById('settings-toggle').click()")
        time.sleep(0.3)
        again, button = b.run(AA_BOX)["right"], b.run(COLUMN)["aa"][0]
        b.run("document.getElementById('close-settings-button').click()")
        time.sleep(0.2)
        print("text size", step, "box", [before, after, again], "button", button)
        if abs(after - before) > 0.5:
            failures.append(f"the Aa box moves while the text goes to size {step}")
        if abs(again - button) > 0.5:
            failures.append(f"the Aa box does not end with its button at size {step}")


def main():
    failures = []
    with Browser(user_data_dir=PROFILE) as b:
        b.get(ARTICLE)
        time.sleep(3)

        b.get(reader_url(ARTICLE, "Web browser"))
        time.sleep(8)

        title = b.run("return document.title")
        print("reader page title:", title)

        has_aa = b.run("return !!document.querySelector('.boring-aa')")
        read_time = b.run(
            "var e = document.getElementById('boring-read-time');"
            "return e ? e.textContent : ''"
        )
        body_bg = b.run("return getComputedStyle(document.body).backgroundColor")
        width = b.run(
            "var e = document.getElementById('main-content');"
            "return e ? getComputedStyle(e).width : ''"
        )

        motion = b.run(
            "var a = document.querySelector('#main-content article');"
            "if (!a) return {};"
            "var c = getComputedStyle(a);"
            "return {name: c.animationName, duration: c.animationDuration,"
            " opacity: c.opacity,"
            " reduced: matchMedia('(prefers-reduced-motion: reduce)').matches};"
        )

        words = b.run(
            "var e = document.getElementById('content');"
            "return e ? (e.innerText || '').split(/\\s+/).length : 0"
        )

        print("settings button is ours (Aa):", has_aa)
        print("article words pulled out:", words)
        print("reading time:", repr(read_time))
        print("page background:", body_bg)
        print("text column width:", width)
        print("entering motion:", motion)

        check_column_and_box(b, failures)
        check_box_at_every_size(b, failures)

        # The dark theme is picked from the Aa menu. The reader's own
        # script is out of reach from here, so press the menu's option the
        # way a person would and check our colours took over.
        b.run("document.querySelector('input[value=dark]').click()")
        time.sleep(0.5)
        dark_bg = b.run("return getComputedStyle(document.body).backgroundColor")
        dark_link = b.run(
            "var a = document.querySelector('#content a');"
            "return a ? getComputedStyle(a).color : ''"
        )
        print("dark page background:", dark_bg)
        print("dark link colour:", dark_link)
        dark_bar = b.run("return getComputedStyle(document.documentElement).colorScheme")
        b.run("document.querySelector('input[value=light]').click()")

        if not has_aa:
            failures.append("our reader look did not load")
        want = "boring-reader-fade" if motion.get("reduced") else "boring-reader-in"
        if motion.get("name") != want or motion.get("opacity") != "1":
            failures.append("reader view does not settle in as it opens")
        if words < 200:
            failures.append("the article text was not extracted")
        if "minute read" not in read_time:
            failures.append("no reading time shown")
        if dark_bg != "rgb(21, 21, 20)":
            failures.append("the dark theme is not using our colours")
        if dark_link and dark_link != "rgb(155, 152, 255)":
            failures.append("links in the dark theme are not our accent")
        if dark_bar != "dark":
            failures.append("the dark theme's scroll bar is not dark")

    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print("PASS: reader view works and uses our look")
    return 0


if __name__ == "__main__":
    sys.exit(main())
