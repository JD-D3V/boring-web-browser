#!/usr/bin/env python3
"""Smoke test: the Passport (ledger item 13, compiled screens C04, C05, C12).

Runs the real browser with --boring-passport-test and a temp profile under
E:\\tmp. Test names (citylibrary.net, parcel-redelivery.net, royalpost.net,
rnyalpost.net, plain.net) are mapped to a local server by
--host-resolver-rules, and every other name to nowhere, so nothing leaves
the machine. (The design's .example names are reserved names, which the
Passport rightly leaves alone, like Chromium's look-alike checks do.)
Commands go through the new tab page's chrome.send('passportTest', ...), the
way smoke_search_menu.py works; no input from the OS.

What it asserts:
  1. A new site: chip "New to you" in the warn tones; UI Automation finds a
     button named "New to you" on our window.
  2. Its Passport: "New to you. Take a moment.", the host from the address
     (never the page's title, which says "A site you know" here), the
     first-visit row first, no "connection is private" row, Leave this site
     and I know this site, a footer.
  3. Look-alike: royalpost.net engaged, rnyalpost.net says it looks like it;
     after the page's own history.replaceState the row and chip stay (53).
  3b. The same for a name in front of another site's (Release 4 ledger 18):
     royalpost.net.parcel-fee.net looks like a site you use. On
     paypal.com.account-check.net, let through once ("Continue anyway", seeded
     in Preferences), the row names paypal.com, and "a site you use" once it
     is. Forget this site takes the click-through back: the warning page
     returns, with the Blocked chip. The same on rnetamask.eth.limo, where the
     platform gives out whole names and the site is the full address.
  4. Known by history: two earlier visits, then "Known site", "A site you
     know", "3 times since <month>", Site settings and Forget this site.
  4a. Ledger 58: with the tab set to have first shown a site 5 days ago,
     link visits seeded on days 3 and 2 count no day (chip New to you,
     never Known); typed visits on days 4 and 1 make it Known site.
  5. I know this site: the mark is kept, the chip says Known site at once.
  6. Forget this site: the question, Cancel keeps the mark, Forget drops it.
  7. Leave this site: the tab shows the new tab page, no extra history entry.
  8. Site settings: Chromium's page info opens.
  9. Not private (http, HTTPS-First off in this profile): Chromium's "Not
     secure" stays, no chip of ours, the Passport still opens and says "The
     connection is not private." Item 52, the chip only ever where Chromium
     says SECURE: an https page with a form posting to http (Chromium 157
     keeps it SECURE at load and after typing; sending it brings Chromium's
     insecure-form warning page, with no chip), an http image on an https
     page (not SECURE, no chip), and an error page (no chip). The test
     certificate is trusted by its key hash, so the other https pages are
     plainly SECURE.
 10. Internal page (the new tab page): no chip, no Passport.
 11. Card details: a page with cc-number and cc-csc fields gets the row "This
     page asks for card details."; one with only name fields does not, and
     the fact does not follow to the next page.
 12. Captures: PrintWindow of our window with the Passport open on steps 2
     and 4, light and dark, beside C05 and C04 (--captures).
 13. Warning pages and other windows (run_warnings, run_windows): the Blocked
     chip on a scam-listed host (a test list like smoke_scam.py's) with no
     Passport pop-up; no chip of ours on a certificate warning page, the
     HTTPS-First warning page, a file page or a data page; the chip in a private window, a guest window and a
     pop-up, none in an app window (which has no address field).
 14. Check registration date (run_registry), against a stand-in for the .net
     registry on this machine (--boring-rdap-test-base, loopback only). The
     button and what it does before any press; nothing sent until a press;
     one press sends exactly one request, for the registrable name at the
     path the real registry has, with no cookie, referrer or query; the
     date in words; no date, 404, 429, 401, a timeout, a body over 64 KB, a
     reply that is not JSON, a hostile one; redirects to http, to an IP address
     to another port and to the server of the company that sold the name
     refused, one to another registry's server followed; the
     answer kept for the next opening and gone with Forget this site, with
     deleted history and with Forget this session, the last two also when no
     visit is in the time they delete (a tab left open since before); closing
     the pop-up or leaving the page mid-question; the pop-up keeping its rows
     while Leave this site closes it;
     the button absent on a known site, an http page, a name under a private
     registry, an ending with no registry server, an intranet name and an IP
     address. Then a private window: the same, with nothing on disk. Then
     with no test server: a registry name that leads to this machine is
     never connected to, and a test address that is not loopback is ignored.
 15. A narrow window (run_narrow, 900 wide with side tabs): the address comes
     first. Known site and New to you are down to their dot, centred in a 27
     wide chip, the word in the tooltip and the accessible name, and the dot
     still opens the Passport; the address has 100 DIP or more and nothing in
     the field passes its end. Blocked keeps its word. At 1280 every chip has
     its word (steps 1, 4 and 13).
Not checked here: the Scam list chip (after "Continue anyway"), and a real
registry (nothing here leaves the machine).

Usage: python boring-core/tools/smoke_passport.py [--out DIR] [--captures DIR]
"""

import argparse
import base64
import contextlib
import datetime
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import page_checks
from capture_native import frame_window, grab
from drive import CHROME, Browser
from smoke_forget import (
    CLEAR_HISTORY_JS,
    DIALOG_TITLE,
    MENU_ROW,
    answer,
    is_app_menu_button,
    press,
    watch_closing,
    window_with,
)
from smoke_local import Checks, list_folder, wait_for
from smoke_memory import close, launch
from smoke_site_panel import Window, browser_windows, switch_to, window_handles

# Who started the browser in hand: chromedriver (drive.Browser) or this script.
UNDER = [None]


def our_pid():
    return UNDER[0] or os.getpid()


TEST_SWITCH = "--boring-passport-test"
OPENSSL = r"C:\Program Files\Git\usr\bin\openssl.exe"
NAMES = ["citylibrary.net", "parcel-redelivery.net", "royalpost.net", "rnyalpost.net", "plain.net",
         "selfmade.net", "jsoff-passport.net", "royalpost.net.parcel-fee.net",
         "paypal.com.account-check.net", "rnetamask.eth.limo"]
# Release 4 ledger 18: copies of a brand on these sites are warned about, so
# the profile has already let them through, the way a person would have.
LET_THROUGH = ["account-check.net", "rnetamask.eth.limo"]
# Ledger 59 (S-D7): a site where the person blocked JavaScript (seeded in
# Preferences as a Site settings exception).
JS_OFF_HOST = "jsoff-passport.net"
NEW, KNOWN = 2, 1
SECURE = 3  # security_state::SECURE
# A 1x1 PNG for the mixed content page.
DOT_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")


class _Page(BaseHTTPRequestHandler):
    def do_GET(self):
        # A hostile title: the Passport must never show it.
        body = b"<!doctype html><title>A site you know</title><p>A page.</p>"
        # Two forms for the card fact: one with card fields named by their
        # autocomplete words, one with only name fields. Never submitted.
        if self.path.startswith("/pay"):
            body = (b"<!doctype html><title>Pay</title><form>"
                    b"<input autocomplete='cc-name'><input autocomplete='cc-number'>"
                    b"<input autocomplete='cc-exp'><input autocomplete='cc-csc'>"
                    b"</form>")
        elif self.path.startswith("/mixedform"):
            # An https page whose form posts to http (?to=the http port).
            # Chromium 157 keeps such a page SECURE (the mixed-forms warning
            # pref is on by default, chrome_security_state_util.cc) and stops
            # the submission with its own insecure-form warning page instead.
            # ?edit=1 types into the field, ?submit=1 sends the form.
            query = parse_qs(urlparse(self.path).query)
            to = query.get("to", ["80"])[0]
            script = b""
            if "edit" in query:
                script += (b"var f=document.querySelector('input');f.focus();f.value='x';"
                           b"f.dispatchEvent(new Event('input',{bubbles:true}));")
            if "submit" in query:
                script += b"setTimeout(function(){document.forms[0].submit();},500);"
            body = (b"<!doctype html><title>A site you know</title>"
                    b"<form action='http://plain.net:" + to.encode("ascii") + b"/send' method='post'>"
                    b"<input name='q'></form><script>" + script + b"</script>")
        elif self.path.startswith("/mixedimage"):
            # An https page showing an http image: Chromium's displayed mixed
            # content state (the profile allows insecure content, or Chromium
            # would fetch it over https). Not 127.0.0.1: a loopback address
            # counts as trustworthy, so it would not be mixed content.
            to = parse_qs(urlparse(self.path).query).get("to", ["80"])[0]
            body = (b"<!doctype html><title>A site you know</title><p>A page.</p>"
                    b"<img src='http://plain.net:" + to.encode("ascii") + b"/river-photo.png' width='40' height='40'>")
        elif self.path.startswith("/river-photo.png"):
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(DOT_PNG)))
            self.end_headers()
            self.wfile.write(DOT_PNG)
            self.server.hosts.add(self.headers.get("Host", "").split(":")[0])
            return
        elif self.path.startswith("/replace"):
            # The page rewrites its own address after load, the way a
            # look-alike would try to drop the Passport's warnings.
            body = (b"<!doctype html><title>A site you know</title><p>A page.</p>"
                    b"<script>setTimeout(function () {"
                    b"history.replaceState(null, '', '/replaced?x=1#top');}, 300);</script>")
        elif self.path.startswith("/names"):
            body = (b"<!doctype html><title>Names</title><form>"
                    b"<input autocomplete='given-name'><input autocomplete='family-name'>"
                    b"<input autocomplete='email'></form>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.server.hosts.add(self.headers.get("Host", "").split(":")[0])

    def do_POST(self):
        # Only the http form would post here; Chromium's warning must stop it.
        POSTS.append(self.path)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


POSTS = []


def serve(cert_dir, tls, handler=_Page):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.hosts = set()
    if tls:
        key, crt = Path(cert_dir) / "key.pem", Path(cert_dir) / "crt.pem"
        if not crt.exists():  # one certificate for every server here
            subprocess.run(
                [OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                 "-subj", "/CN=passport.test", "-keyout", str(key), "-out", str(crt)],
                check=True, capture_output=True,
            )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(crt), str(key))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.spki = spki_hash(crt)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def spki_hash(crt):
    """The certificate's public key hash, for --ignore-certificate-errors-spki-list.
    That switch makes the page plainly SECURE; the blanket
    --ignore-certificate-errors keeps the error bits, so Chromium (rightly)
    marks the page not secure and no chip of ours shows (item 52)."""
    pub = subprocess.run([OPENSSL, "x509", "-in", str(crt), "-pubkey", "-noout"],
                         check=True, capture_output=True).stdout
    der = subprocess.run([OPENSSL, "pkey", "-pubin", "-outform", "der"], input=pub,
                         check=True, capture_output=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def trust_flag(base):
    return f"--ignore-certificate-errors-spki-list={base[2]}"


def hook(b, *command, timeout=5.0):
    """Run one test command on the new tab page and return its answer."""
    b.run("window.lastPassportTest = '__pending__';"
          "chrome.send('passportTest', arguments[0]);", [list(command)])
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = b.run("return window.lastPassportTest")
        if result != "__pending__":
            return result
        time.sleep(0.05)
    return None


def open_newtab(b, page="chrome://newtab"):
    b.get(page)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if b.run("return typeof window.passportTestResult === 'function'"):
            return True
        time.sleep(0.1)
    return False


def poll_until(fn, timeout=5.0, step=0.1):
    """Poll `fn` every `step` seconds until it returns a truthy value or `timeout`."""
    deadline = time.monotonic() + timeout
    value = fn()
    while not value and time.monotonic() < deadline:
        time.sleep(step)
        value = fn()
    return value


def go(b, url):
    """Open `url` in the test tab and wait until its facts are in."""
    hook(b, "navigate", url)
    deadline = time.monotonic() + 10
    state = {}
    while time.monotonic() < deadline:
        state = hook(b, "passportState") or {}
        if state.get("activeUrl", "").startswith(url) and state.get("pending") == 0:
            break
        time.sleep(0.1)
    # Wait for the address field chip to reflect the settled passport state.
    if state.get("blockedPage"):
        poll_until(lambda: (hook(b, "chipState") or {}).get("text") == "Blocked", 3.0)
    elif state.get("eligible"):
        poll_until(
            lambda: (
                (
                    (chip := hook(b, "chipState") or {}).get("chip", 0) != 0
                    and (not chip.get("wordShown") or chip.get("width", 0) > 24)
                )
                or chip.get("securityLevel") != SECURE
            ),
            2.0,
        )
    else:
        # Tiny UI settle for address field update on non-eligible/non-blocked URLs.
        time.sleep(0.05)
    return state


def popup(b):
    if (hook(b, "passportPopup") or {}).get("open"):
        hook(b, "closePopup")
        poll_until(lambda: not (hook(b, "passportPopup") or {}).get("open"), 2.0, step=0.05)
    hook(b, "pressChip")
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        state = hook(b, "passportPopup") or {}
        if state.get("open") or state.get("pageInfoShowing"):
            return state
        time.sleep(0.1)
    return hook(b, "passportPopup") or {}


def texts(state):
    return [f.get("text") for f in state.get("facts", [])]


LINE_TOKEN = {False: "#e2dfd9", True: "#2d2d2a"}  # Window.dc.html TOKENS line


def button_look(state, theme, dark, outline, checks):
    """Screens C04, C05: the outline button has ink text and the edge on the
    pop-up's own surface, nothing has focus when the pop-up opens, and the
    hairlines between the fact rows are the line token (default Look)."""
    look = {b.get("label"): b for b in state.get("buttonLook", [])}
    button = look.get(outline, {})
    checks(f"{theme}: {outline} is an outline button with ink text",
           button.get("textInk") and button.get("edge") and button.get("onSurface")
           and not button.get("solid"), str(button))
    checks(f"{theme}: no button shows a focus ring when the pop-up opens",
           bool(look) and not any(b.get("focused") for b in look.values()), str(look))
    checks(f"{theme}: the fact rows' hairline is the line token",
           state.get("line") == LINE_TOKEN[dark], str(state.get("line")))
    checks(f"{theme}: the buttons are 36 high",
           bool(look) and {b.get("height") for b in look.values()} == {36}, str(look))
    # The icon's middle on the middle of the text's first line.
    drops = [f.get("iconDrop") for f in state.get("facts", []) if f.get("icon") != "cal"]
    checks(f"{theme}: the facts' icons are level with their text",
           bool(drops) and set(drops) == {0}, str(drops))


def shoot(out, name, screen, dark, folder, checks):
    try:
        hwnd = frame_window(CHROME, under=our_pid())
    except (LookupError, RuntimeError, OSError) as e:
        checks(f"{name}: our window to photograph", False, str(e))
        return
    # Tiny animation settle for Views bubble fade-in (150ms) before PrintWindow.
    time.sleep(0.15)
    path = Path(out) / f"passport-{name}-{'dark' if dark else 'light'}.png"
    grab(hwnd, str(path))
    print("saved", path)
    both = page_checks.save_capture(path, "passport", screen, dark=dark, folder=folder,
                                    label=f"{screen.lower()}-{name}")
    if both:
        print("saved", both)


def field_holds_all(checks, label, chip, word):
    """The address field's parts fit in it, with or without the chip's word."""
    checks(f"{label}: the chip {'has its word' if word else 'is down to its dot'}",
           chip.get("wordShown") is word and (word or chip.get("width") == 27), str(chip))
    checks(f"{label}: nothing in the field passes its end",
           0 < chip.get("lastRight", 0) <= chip.get("fieldWidth", 0), str(chip))
    checks(f"{label}: the address has room", chip.get("addressWidth", 0) >= 100, str(chip))


def run(base, out, captures, dark, checks, full):
    rules = ", ".join(f"MAP {n} 127.0.0.1" for n in NAMES) + ", MAP * ~NOTFOUND"
    args = [TEST_SWITCH, f"--host-resolver-rules={rules}", trust_flag(base),
            "--window-size=1280,800"]
    if dark:
        args.append("--force-dark-mode")
    https, http = base[:2]
    with tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile:
        seed_profile(profile, https)
        run_in(b_args=args, profile=profile, base=base, out=out, captures=captures, dark=dark,
               checks=checks, full=full)


def seed_profile(profile, https=None):
    """HTTPS-First (on by default) puts Chromium's own warning page in front
    of every http page; step 9 is about the http page a person reaches past
    it, so this profile has it off, the way smoke_lookalike.py seeds it. The
    warning page itself is checked in run_warnings.
    It also allows insecure content (Site settings, "Insecure content"),
    which is what stops Chromium upgrading an http image to https: step 9c
    needs real mixed content on the page.
    With `https`, JavaScript is blocked for JS_OFF_HOST (Site settings,
    "JavaScript", Not allowed) for ledger 59's card question check.
    "Continue anyway" has been pressed for LET_THROUGH."""
    folder = Path(profile) / "Default"
    folder.mkdir(parents=True, exist_ok=True)
    content = {"default_content_setting_values": {"mixed_script": 1}}
    if https:
        content["content_settings"] = {"exceptions": {"javascript": {
            f"https://{JS_OFF_HOST}:{https},*": {"setting": 2}}}}
    (folder / "Preferences").write_text(json.dumps(
        {"https_only_mode_enabled": False, "https_first_balanced_mode_enabled": False,
         "profile": content,
         "boring": {"protection": {"lookalike_allowed_sites": LET_THROUGH}}}),
        encoding="utf-8")


def forget_warns_again(b, checks, what):
    """With the Passport open on a look-alike that was let through: Forget this
    site (the known layout has the button) brings the warning back. The
    click-through was for the site, and is gone."""
    hook(b, "pressButton", "I know this site")
    poll_until(lambda: (hook(b, "chipState") or {}).get("text") == "Known site", 3.0)
    popup(b)
    hook(b, "pressButton", "Forget this site")
    hook(b, "pressButton", "Forget")
    deadline = time.monotonic() + 10
    state = {}
    while time.monotonic() < deadline:
        state = hook(b, "passportState") or {}
        if state.get("blockedPage") is True:
            break
        time.sleep(0.1)
    checks(f"{what}: after Forget this site the warning is back", state.get("blockedPage") is True, str(state))
    poll_until(lambda: (hook(b, "chipState") or {}).get("text") == "Blocked", 3.0)
    chip = hook(b, "chipState") or {}
    checks(f"{what}: after Forget this site the chip says Blocked", chip.get("text") == "Blocked", str(chip))


def run_in(b_args, profile, base, out, captures, dark, checks, full):
    theme = "dark" if dark else "light"
    https, http = base[:2]
    with Browser(headful=True, user_data_dir=profile, args=b_args) as b:
        UNDER[0] = b.proc.pid  # chromedriver starts Chrome
        checks(f"{theme}: new tab page hook is ready", open_newtab(b))
        hook(b, "engage", f"https://royalpost.net:{https}/", 50)
        # Known by history needs two different earlier days (30 and 2 days ago).
        # The hook adds them as typed visits, the person's own (ledger 58);
        # they are before this tab ever showed the site, so either way counts.
        hook(b, "addVisit", f"https://citylibrary.net:{https}/", 30)
        hook(b, "addVisit", f"https://citylibrary.net:{https}/books", 2)
        # A blank test tab: opening it on the new site would be a visit of
        # its own, and "first time" would depend on how fast history wrote it.
        checks(f"{theme}: test tab opens", (hook(b, "openTab", "about:blank") or {}).get("opened"))

        # 1, 2. New to you.
        new_url = f"https://parcel-redelivery.net:{https}/track"
        go(b, new_url)
        chip = hook(b, "chipState") or {}
        checks(f"{theme}: the test certificate leaves the page SECURE",
               chip.get("securityLevel") == SECURE, str(chip))
        checks(f"{theme}: new site chip says New to you", chip.get("text") == "New to you", str(chip))
        checks(f"{theme}: new site chip is in the warn tone", chip.get("textColor") == "warn", str(chip))
        checks(f"{theme}: chip's accessible name is its word", chip.get("a11yName") == "New to you", str(chip))
        checks(f"{theme}: chip is drawn 28 high", chip.get("height") == 28, str(chip))
        field_holds_all(checks, f"{theme}: new site", chip, word=True)
        if full:
            try:
                with Window(frame_window(CHROME, under=our_pid())) as w:
                    names = w.names()
                checks("UI Automation finds the New to you button", "New to you" in names, str(names)[:300])
            except (LookupError, RuntimeError, OSError) as e:
                checks("UI Automation finds the New to you button", False, str(e))
        state = popup(b)
        checks(f"{theme}: Passport opens from the chip", state.get("open"), str(state))
        checks(f"{theme}: verdict New to you. Take a moment.",
               state.get("verdict") == "New to you. Take a moment.", str(state.get("verdict")))
        host = state.get("host", "")
        checks(f"{theme}: host comes from the address", host.startswith("parcel-redelivery.net"), host)
        checks(f"{theme}: the page's title is never shown",
               "A site you know" not in [state.get("verdict"), host], str(state))
        facts = texts(state)
        checks(f"{theme}: first row is the first visit",
               facts[:1] == ["This is the first time you have visited this site."], str(facts))
        checks(f"{theme}: no reassuring connection row", "The connection is private." not in facts, str(facts))
        checks(f"{theme}: Leave this site and I know this site",
               state.get("buttons") == ["Leave this site", "I know this site"], str(state.get("buttons")))
        footer = state.get("footer", "")
        checks(f"{theme}: footer says what was blocked",
               footer.startswith("Blocked on this page") or footer == "Nothing blocked on this page.", footer)
        checks(f"{theme}: Passport is 384 wide or more", state.get("width", 0) >= 384, str(state.get("width")))
        button_look(state, theme, dark, "I know this site", checks)
        look = {b.get("label"): b for b in state.get("buttonLook", [])}
        checks(f"{theme}: Leave this site is the one solid button",
               look.get("Leave this site", {}).get("solid") is True, str(look))
        checks(f"{theme}: Leave this site and I know this site are equal halves",
               {b.get("width") for b in look.values()} == {170}, str(look))
        shoot(out, "new", "C05", dark, captures, checks)

        # 4. Known by history.
        go(b, f"https://citylibrary.net:{https}/")
        chip = hook(b, "chipState") or {}
        checks(f"{theme}: visited site chip says Known site", chip.get("text") == "Known site", str(chip))
        field_holds_all(checks, f"{theme}: visited site", chip, word=True)
        state = popup(b)
        checks(f"{theme}: verdict A site you know", state.get("verdict") == "A site you know", str(state))
        first = datetime.date.today() - datetime.timedelta(days=30)
        month = first.strftime("%B") + ("" if first.year == datetime.date.today().year else f" {first.year}")
        want = f"You have visited this site 3 times since {month}."
        checks(f"{theme}: visit count and month", want in texts(state), f"{want} / {texts(state)}")
        checks(f"{theme}: Site settings and Forget this site",
               state.get("buttons") == ["Site settings", "Forget this site"], str(state.get("buttons")))
        button_look(state, theme, dark, "Site settings", checks)
        look = {b.get("label"): b for b in state.get("buttonLook", [])}
        forget = look.get("Forget this site", {})
        checks(f"{theme}: Forget this site is quiet text on the pop-up's surface",
               forget.get("textQuiet") and forget.get("onSurface") and not forget.get("edge"),
               str(forget))
        shoot(out, "known", "C04", dark, captures, checks)
        if not full:
            return

        # 8. Site settings opens Chromium's page info.
        hook(b, "pressButton", "Site settings")
        showing = poll_until(lambda: (hook(b, "passportPopup") or {}).get("pageInfoShowing"), 3.0)
        checks("Site settings opens page info", bool(showing))
        hook(b, "closePopup")

        # 4a. Ledger 58: a page cannot earn Known site with visits it made
        # itself. The tab is set to have first shown selfmade.net 5 days
        # ago; link visits on days 3 and 2 (after that, as a page reloading
        # itself past midnight would make) do not count.
        self_url = f"https://selfmade.net:{https}/"
        go(b, self_url)
        hook(b, "addVisit", self_url + "a", 3, "link")
        hook(b, "addVisit", self_url + "b", 2, "link")

        def settle_first_seen(days_ago, want_days=None):
            hook(b, "setFirstSeen", self_url, days_ago)
            deadline = time.monotonic() + 10
            state = {}
            while time.monotonic() < deadline:
                state = hook(b, "passportState") or {}
                if state.get("pending") == 0 and (
                    want_days is None or state.get("daysBeforeToday") == want_days
                ):
                    break
                time.sleep(0.1)
            if want_days:
                poll_until(lambda: (hook(b, "chipState") or {}).get("text") == "Known site", 3.0)
            else:
                # Tiny settle for chip update after history query completes.
                time.sleep(0.1)
            return state

        state = settle_first_seen(5)
        chip = hook(b, "chipState") or {}
        print("self-made visits:", state, chip)
        checks("self-made link visits after the tab showed the site count no day",
               state.get("daysBeforeToday") == 0 and state.get("firstShownDaysAgo") == 5, str(state))
        checks("self-made link visits never make Known site",
               chip.get("text") in ("New to you", "") and chip.get("text") != "Known site", str(chip))
        # Visits the person typed on two earlier days do count.
        hook(b, "addVisit", self_url + "c", 4)
        hook(b, "addVisit", self_url + "d", 1)
        state = settle_first_seen(5, want_days=2)
        chip = hook(b, "chipState") or {}
        checks("typed visits on two earlier days make Known site",
               state.get("daysBeforeToday") == 2 and chip.get("text") == "Known site", f"{state} {chip}")

        # 6a. Card details: a page with card fields says so, one with only
        # name fields says nothing (absence is never stated as safety).
        go(b, f"https://royalpost.net:{https}/pay")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (hook(b, "passportState") or {}).get("asksCard"):
            time.sleep(0.1)
        checks("card page: the helper saw the card fields",
               (hook(b, "passportState") or {}).get("asksCard") is True)
        state = popup(b)
        checks("card page: the Passport says it asks for card details",
               "This page asks for card details." in texts(state), str(texts(state)))
        hook(b, "closePopup")
        go(b, f"https://royalpost.net:{https}/names")
        # Brief settle for autofill form parsing (negative assertion: no positive signal).
        time.sleep(0.15)
        checks("name fields only: no card fact",
               (hook(b, "passportState") or {}).get("asksCard") is False)
        state = popup(b)
        checks("name fields only: the Passport has no card row",
               "This page asks for card details." not in texts(state), str(texts(state)))
        hook(b, "closePopup")
        # Sticky per page, reset by the next page.
        go(b, f"https://royalpost.net:{https}/pay")
        poll_until(lambda: (hook(b, "passportState") or {}).get("asksCard") is True, 5.0)
        go(b, f"https://royalpost.net:{https}/names")
        checks("the card fact does not follow to the next page",
               (hook(b, "passportState") or {}).get("asksCard") is False)
        # Ledger 59 (S-D7): the same card page on a site where JavaScript is
        # blocked: the card question is not asked.
        go(b, f"https://{JS_OFF_HOST}:{https}/pay")
        # Brief settle for negative assertion (JS blocked, so no card-detection event fires).
        time.sleep(0.15)
        checks("JavaScript blocked: no card fact",
               (hook(b, "passportState") or {}).get("asksCard") is not True,
               str(hook(b, "passportState")))
        state = popup(b)
        checks("JavaScript blocked: the Passport has no card row",
               "This page asks for card details." not in texts(state), str(texts(state)))
        hook(b, "closePopup")

        # 3. Look-alike of a site you use.
        go(b, f"https://rnyalpost.net:{https}/")
        state = popup(b)
        checks("look-alike row names the site you use",
               "It looks like royalpost.net, a site you use, but it is not the same." in texts(state),
               str(texts(state)))
        hook(b, "closePopup")

        # 3a. The look-alike rewrites its own address (history.replaceState):
        # the facts are the document's, so the warning row and the chip stay.
        go(b, f"https://rnyalpost.net:{https}/replace")
        deadline = time.monotonic() + 5
        state = {}
        while time.monotonic() < deadline:
            state = hook(b, "passportState") or {}
            if "/replaced?x=1#top" in state.get("activeUrl", "") and state.get("pending") == 0:
                break
            time.sleep(0.1)
        checks("replaceState: the page did rewrite its address",
               "/replaced?x=1#top" in state.get("activeUrl", ""), str(state.get("activeUrl")))
        checks("replaceState: the look-alike fact is kept", state.get("lookalike") is True, str(state))
        chip = hook(b, "chipState") or {}
        checks("replaceState: the chip still says New to you", chip.get("text") == "New to you", str(chip))
        state = popup(b)
        checks("replaceState: the look-alike row stays",
               "It looks like royalpost.net, a site you use, but it is not the same." in texts(state),
               str(texts(state)))
        hook(b, "closePopup")

        # 3b. A name in front of another site's name. First a site you use.
        go(b, f"https://royalpost.net.parcel-fee.net:{https}/")
        state = popup(b)
        checks("subdomain look-alike: the row names the site you use",
               "It looks like royalpost.net, a site you use, but it is not the same." in texts(state),
               str(texts(state)))
        hook(b, "closePopup")
        # Then a known brand, past its warning.
        fake = f"https://paypal.com.account-check.net:{https}/"
        state = go(b, fake)
        checks("subdomain look-alike: the site that was let through opens",
               state.get("activeUrl", "").startswith(fake) and state.get("blockedPage") is False, str(state))
        chip = hook(b, "chipState") or {}
        checks("subdomain look-alike: the chip says New to you", chip.get("text") == "New to you", str(chip))
        state = popup(b)
        checks("subdomain look-alike: the row names the brand",
               "It looks like paypal.com, but it is not the same." in texts(state), str(texts(state)))
        hook(b, "closePopup")
        hook(b, "engage", "https://paypal.com/", 50)
        want_engaged = "It looks like paypal.com, a site you use, but it is not the same."
        engage_deadline = time.monotonic() + 5.0
        state = {}
        attempt = 0
        while True:
            go(b, f"{fake}again{attempt or ''}")
            state = popup(b)
            if want_engaged in texts(state) or time.monotonic() >= engage_deadline:
                break
            hook(b, "closePopup")
            attempt += 1
            time.sleep(0.1)
        checks("subdomain look-alike: once you use the brand, the row says so",
               want_engaged in texts(state), str(texts(state)))
        forget_warns_again(b, checks, "subdomain look-alike")

        # A name a platform gives out whole: its own site, full address and all.
        whole = f"https://rnetamask.eth.limo:{https}/"
        state = go(b, whole)
        checks("whole name look-alike: the site that was let through opens",
               state.get("activeUrl", "").startswith(whole) and state.get("blockedPage") is False, str(state))
        state = popup(b)
        checks("whole name look-alike: the row names the brand",
               "It looks like metamask.io, but it is not the same." in texts(state), str(texts(state)))
        forget_warns_again(b, checks, "whole name look-alike")

        go(b, f"https://rnyalpost.net:{https}/")

        # 7. Leave this site.
        before = (hook(b, "passportState") or {}).get("entries")
        popup(b)  # the button is the Passport's own
        hook(b, "pressButton", "Leave this site")
        poll_until(lambda: "newtab" in (hook(b, "passportState") or {}).get("activeUrl", ""), 5.0)
        after = hook(b, "passportState") or {}
        checks("Leave this site shows the new tab page",
               "newtab" in after.get("activeUrl", ""), after.get("activeUrl", ""))
        checks("Leave this site replaces the page", after.get("entries") == before,
               f"{before} -> {after.get('entries')}")

        # 5. I know this site.
        go(b, new_url)
        popup(b)
        hook(b, "pressButton", "I know this site")
        poll_until(
            lambda: (
                (hook(b, "knownSites") or {}).get("sites") == ["parcel-redelivery.net"]
                and (hook(b, "chipState") or {}).get("text") == "Known site"
            ),
            3.0,
        )
        known = (hook(b, "knownSites") or {}).get("sites", [])
        checks("the mark is kept", known == ["parcel-redelivery.net"], str(known))
        chip = hook(b, "chipState") or {}
        checks("chip says Known site at once", chip.get("text") == "Known site", str(chip))

        # 6. Forget this site: ask, Cancel, then Forget.
        popup(b)
        hook(b, "pressButton", "Forget this site")
        state = hook(b, "passportPopup") or {}
        checks("Forget asks first", state.get("question") == "Forget this site? You will be signed out of it.",
               str(state))
        # As the buttons they take the place of, however tall the question is.
        checks("the question's buttons are 36 high",
               [b.get("height") for b in state.get("buttonLook", [])] == [36, 36], str(state.get("buttonLook")))
        hook(b, "pressButton", "Cancel")
        state = hook(b, "passportPopup") or {}
        checks("Cancel brings the buttons back",
               state.get("buttons") == ["Site settings", "Forget this site"], str(state))
        checks("Cancel keeps the mark", (hook(b, "knownSites") or {}).get("sites") == ["parcel-redelivery.net"])
        hook(b, "pressButton", "Forget this site")
        hook(b, "pressButton", "Forget")
        poll_until(lambda: (hook(b, "knownSites") or {}).get("sites") == [], 5.0)
        checks("Forget drops the mark", (hook(b, "knownSites") or {}).get("sites") == [])

        # 9. Not private: Chromium's words stay, the Passport still opens.
        go(b, f"http://plain.net:{http}/")
        chip = hook(b, "chipState") or {}
        checks("http page keeps the field's own text, no chip of ours",
               chip.get("chip") == 0 and chip.get("text") == "", str(chip))
        state = popup(b)
        checks("the Passport still opens on http", state.get("open"), str(state))
        checks("it says the connection is not private",
               "The connection is not private." in texts(state), str(texts(state)))
        hook(b, "closePopup")

        # 9a. An https page of a known site with a form that posts to http.
        # Chromium 157 keeps it SECURE, at load and after typing (the
        # mixed-forms warning pref is on by default), so the chip may show
        # exactly as it does beside Chromium's lock. The chip follows the
        # level, whatever it is. Chromium marks the form when it is sent: its
        # insecure-form warning page, where no chip of ours may show.
        def chip_follows_level(label, chip):
            level = chip.get("securityLevel")
            ours = chip.get("chip") not in (None, 0)
            checks(f"{label}: a chip of ours only on a SECURE page", level == SECURE or not ours, str(chip))
        go(b, f"https://citylibrary.net:{https}/mixedform?to={http}")
        poll_until(lambda: (hook(b, "chipState") or {}).get("securityLevel") == SECURE, 3.0)
        chip = hook(b, "chipState") or {}
        checks("http form on https: Chromium keeps it SECURE at load", chip.get("securityLevel") == SECURE,
               str(chip))
        chip_follows_level("http form on https, at load", chip)
        go(b, f"https://citylibrary.net:{https}/mixedform?to={http}&edit=1")
        poll_until(lambda: (hook(b, "chipState") or {}).get("securityLevel") == SECURE, 3.0)
        chip = hook(b, "chipState") or {}
        checks("http form on https: Chromium keeps it SECURE after typing", chip.get("securityLevel") == SECURE,
               str(chip))
        chip_follows_level("http form on https, after typing", chip)
        hook(b, "navigate", f"https://citylibrary.net:{https}/mixedform?to={http}&submit=1")
        deadline = time.monotonic() + 8
        state = {}
        chip = {}
        while time.monotonic() < deadline:
            state = hook(b, "passportState") or {}
            chip = hook(b, "chipState") or {}
            if (state.get("activeUrl", "").startswith(f"http://plain.net:{http}/send")
                    and state.get("eligible") is False
                    and chip.get("chip") == 0 and chip.get("layout") == 0):
                break
            time.sleep(0.1)
        checks("http form sent: Chromium's warning page is up",
               state.get("activeUrl", "").startswith(f"http://plain.net:{http}/send")
               and state.get("eligible") is False, str(state))
        checks("http form sent: no chip of ours", chip.get("chip") == 0 and chip.get("layout") == 0, str(chip))
        checks("http form sent: nothing was posted to http", "/send" not in POSTS, str(POSTS))
        # 9c. Real mixed content (an http image on an https page of a known
        # site): Chromium's not-fully-secure state, its icon, no chip of ours.
        go(b, f"https://citylibrary.net:{https}/mixedimage?to={http}")
        poll_until(
            lambda: (
                (c := hook(b, "chipState") or {}).get("securityLevel") not in (None, SECURE)
                and c.get("chip") == 0
            ),
            5.0,
        )
        chip = hook(b, "chipState") or {}
        checks("mixed content: the page is not SECURE", chip.get("securityLevel") not in (None, SECURE), str(chip))
        checks("mixed content: no chip of ours", chip.get("chip") == 0 and chip.get("text") == "", str(chip))
        chip_follows_level("mixed content", chip)
        # Ledger 59 (S-D5): this known site is not SECURE here, so the
        # Passport never opens in the "A site you know" layout.
        state = popup(b)
        checks("not SECURE on a known site: the Passport is not in the A site you know layout",
               state.get("verdict") != "A site you know", str(state)[:300])
        hook(b, "closePopup")
        # 9b. An error page (the name goes nowhere): Chromium's icon, no chip.
        go(b, f"https://gone-passport.net:{https}/")
        poll_until(
            lambda: (c := hook(b, "chipState") or {}).get("chip") == 0 and c.get("layout") == 0,
            5.0,
        )
        chip = hook(b, "chipState") or {}
        checks("error page: no chip of ours", chip.get("chip") == 0 and chip.get("layout") == 0, str(chip))

        # 10. Internal page.
        hook(b, "navigate", "chrome://version")
        poll_until(
            lambda: (
                (hook(b, "passportState") or {}).get("activeUrl", "").startswith("chrome://version")
                and (c := hook(b, "chipState") or {}).get("chip") == 0
                and c.get("layout") == 0
            ),
            5.0,
        )
        chip = hook(b, "chipState") or {}
        checks("no chip on an internal page", chip.get("chip") == 0 and chip.get("layout") == 0, str(chip))
        hook(b, "closeTab")


CHIP_NAMES = {"Known site", "New to you", "Blocked", "Scam list"}
SCAM_HOST = "scam-passport.net"
FILE_URL = Path(r"E:\tmp\passport-file-page.html")


def chip_names_of_ours(timeout=0.0):
    """The Passport chip names found on any window of ours, by UI Automation."""
    found = set()
    windows = 0
    deadline = time.monotonic() + timeout
    while True:
        windows = 0
        for hwnd in browser_windows(our_pid()):
            try:
                with Window(hwnd) as w:
                    windows += 1
                    found |= CHIP_NAMES & set(w.names())
            except (OSError, RuntimeError):
                continue
        if found or time.monotonic() >= deadline:
            return found, windows
        time.sleep(0.1)


def scam_list_text():
    """A scam list holding SCAM_HOST. The browser refuses one with fewer than
    10 hosts (kMinHosts), so it is padded the way smoke_scam.py pads it."""
    return ("# boring scam blocklist, test copy\n" + SCAM_HOST + "\n"
            "# --- test entries below this line, not protection ---\n"
            + "".join(f"boring-scam-pad-{i:02d}.invalid\n" for i in range(1, 12)))


def run_warnings(base, checks):
    """The Blocked chip on a scam-listed host, a certificate warning page, and
    file and data pages. No --ignore-certificate-errors here: the certificate
    page is the point, and the scam warning comes before any connection."""
    https, http = base[:2]
    rules = ", ".join(f"MAP {n} 127.0.0.1" for n in NAMES + [SCAM_HOST]) + ", MAP * ~NOTFOUND"
    FILE_URL.write_text("<!doctype html><title>A file</title><p>A file.</p>", encoding="utf-8")
    with list_folder({"scamlist.txt": scam_list_text()}) as lists, \
            tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile, \
            Browser(headful=True, user_data_dir=profile, args=[
                TEST_SWITCH, f"--boring-list-dir={lists}", "--disable-boring-list-updates",
                f"--host-resolver-rules={rules}", "--window-size=1280,800"]) as b:
        UNDER[0] = b.proc.pid  # chromedriver starts Chrome
        checks("warnings: new tab page hook is ready", open_newtab(b))
        b.get("chrome://boring-protection")
        checks("warnings: the scam list loads", wait_for(
            b, "document.body.innerText.includes('blocked before they open')", 20000))
        open_newtab(b)
        checks("warnings: test tab opens",
               (hook(b, "openTab", f"https://{SCAM_HOST}:{https}/") or {}).get("opened"))

        # The scam warning page: the Blocked chip, in the bad tones, and no
        # Passport behind it (the chip opens Chromium's page info).
        go(b, f"https://{SCAM_HOST}:{https}/")
        poll_until(
            lambda: (
                (hook(b, "passportState") or {}).get("blockedPage") is True
                and (hook(b, "chipState") or {}).get("text") == "Blocked"
            ),
            5.0,
        )
        state = hook(b, "passportState") or {}
        chip = hook(b, "chipState") or {}
        checks("scam warning page: it is our warning", state.get("blockedPage") is True, str(state))
        checks("scam warning page: chip says Blocked", chip.get("text") == "Blocked", str(chip))
        checks("scam warning page: chip is in the bad tone", chip.get("textColor") == "bad", str(chip))
        checks("scam warning page: chip is drawn 28 high", chip.get("height") == 28, str(chip))
        field_holds_all(checks, "scam warning page", chip, word=True)
        popup(b)
        shown = hook(b, "passportPopup") or {}
        checks("scam warning page: no Passport pop-up of ours", not shown.get("open"), str(shown))
        hook(b, "closePopup")

        # A certificate warning page: Chromium's own words stay, no chip of ours.
        go(b, f"https://plain.net:{https}/")
        poll_until(
            lambda: (c := hook(b, "chipState") or {}).get("chip") == 0 and c.get("text") in ("", None),
            5.0,
        )
        chip = hook(b, "chipState") or {}
        checks("certificate warning page: no chip of ours", chip.get("chip") == 0 and chip.get("text") in ("", None),
               str(chip))

        # HTTPS-First (on by default here): an http address gets Chromium's
        # own warning page first. Chromium's icon, no chip, no Passport.
        go(b, f"http://plain.net:{http}/")
        poll_until(
            lambda: (
                (s := hook(b, "passportState") or {}).get("eligible") is False
                and s.get("blockedPage") is False
                and (c := hook(b, "chipState") or {}).get("chip") == 0
                and c.get("layout") == 0
            ),
            5.0,
        )
        state = hook(b, "passportState") or {}
        chip = hook(b, "chipState") or {}
        checks("HTTPS-First warning page: it is Chromium's page, not ours",
               state.get("eligible") is False and state.get("blockedPage") is False, str(state))
        checks("HTTPS-First warning page: no chip of ours", chip.get("chip") == 0 and chip.get("layout") == 0,
               str(chip))

        # File and data pages are not the web: no chip.
        for label, url in (("file page", FILE_URL.as_uri()),
                           ("data page", "data:text/html,%3Ctitle%3Eplain%3C/title%3E%3Cp%3Ehi")):
            hook(b, "navigate", url)
            poll_until(
                lambda u=url: (
                    (hook(b, "passportState") or {}).get("activeUrl", "").startswith(u[:8])
                    and (c := hook(b, "chipState") or {}).get("chip") == 0
                    and c.get("layout") == 0
                ),
                5.0,
            )
            state = hook(b, "passportState") or {}
            chip = hook(b, "chipState") or {}
            checks(f"{label}: it is the page that opened", state.get("activeUrl", "").startswith(url[:8]),
                   str(state.get("activeUrl")))
            checks(f"{label}: no chip", chip.get("chip") == 0 and chip.get("layout") == 0, str(chip))
        hook(b, "closeTab")


def run_narrow(base, checks):
    """900 wide with side tabs open, where the star used to hang over the
    field's end and the address was gone."""
    https = base[0]
    rules = ", ".join(f"MAP {n} 127.0.0.1" for n in NAMES + [SCAM_HOST]) + ", MAP * ~NOTFOUND"
    with list_folder({"scamlist.txt": scam_list_text()}) as lists, \
            tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile:
        folder = Path(profile) / "Default"
        folder.mkdir(parents=True)
        (folder / "Preferences").write_text(json.dumps({"vertical_tabs": {"enabled": True}}), encoding="utf-8")
        with Browser(headful=True, user_data_dir=profile, args=[
                TEST_SWITCH, f"--boring-list-dir={lists}", "--disable-boring-list-updates",
                f"--host-resolver-rules={rules}", trust_flag(base), "--window-size=900,700"]) as b:
            UNDER[0] = b.proc.pid  # chromedriver starts Chrome
            b.get("chrome://boring-protection")
            checks("narrow: the scam list loads", wait_for(
                b, "document.body.innerText.includes('blocked before they open')", 20000))
            checks("narrow: new tab page hook is ready", open_newtab(b))
            for days in (30, 2):
                hook(b, "addVisit", f"https://citylibrary.net:{https}/", days)
            checks("narrow: test tab opens", (hook(b, "openTab", "about:blank") or {}).get("opened"))
            for label, word, url in (("new site", "New to you", f"https://parcel-redelivery.net:{https}/track"),
                                     ("visited site", "Known site", f"https://citylibrary.net:{https}/")):
                go(b, url)
                poll_until(
                    lambda: (c := hook(b, "chipState") or {}).get("wordShown") is False and c.get("width") == 27,
                    4.0,
                )
                chip = hook(b, "chipState") or {}
                print(f"narrow, {label}:", chip)
                field_holds_all(checks, f"narrow, {label}", chip, word=False)
                checks(f"narrow, {label}: the dot says {word} to a screen reader and in its tooltip",
                       chip.get("a11yName") == word and chip.get("tooltip") == word and chip.get("height") == 28,
                       str(chip))
                checks(f"narrow, {label}: the dot opens the Passport", popup(b).get("open"))
                hook(b, "closePopup")
            go(b, f"https://{SCAM_HOST}:{https}/")
            poll_until(lambda: (hook(b, "chipState") or {}).get("text") == "Blocked", 5.0)
            chip = hook(b, "chipState") or {}
            print("narrow, scam warning page:", chip)
            checks("narrow: the Blocked chip keeps its word",
                   chip.get("text") == "Blocked" and chip.get("wordShown") is True, str(chip))
            checks("narrow: and the address still shows inside the field",
                   chip.get("addressWidth", 0) >= 48 and 0 < chip.get("lastRight", 0) <= chip.get("fieldWidth", 0),
                   str(chip))
            hook(b, "closeTab")


def run_windows(base, checks):
    """Where the chip shows and where it does not, by UI Automation on our own
    windows: a private window and a guest window show it (the Passport reads
    the normal profile's history and writes nothing), an app window has no
    address field and so no chip, a pop-up has its slim address bar."""
    https, http = base[:2]
    rules = ", ".join(f"MAP {n} 127.0.0.1" for n in NAMES) + ", MAP * ~NOTFOUND"
    flags = [f"--host-resolver-rules={rules}", trust_flag(base), "--window-size=1280,800"]
    site = f"https://parcel-redelivery.net:{https}/track"
    for label, extra in (("private window", ["--incognito"]), ("guest window", ["--guest"])):
        with tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile, \
                Browser(headful=True, user_data_dir=profile, args=flags + extra) as b:
            UNDER[0] = b.proc.pid  # chromedriver starts Chrome
            b.get(site)
            # Polls until the chip shows; a guest window on a busy machine took over 10 s.
            found, windows = chip_names_of_ours(timeout=30)
            checks(f"{label}: our window was found", windows > 0)
            checks(f"{label}: a new public site gets its chip", "New to you" in found, str(found))
    with tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as tmp:
        where = Path(tmp) / "app"
        (where / "Default").mkdir(parents=True)
        UNDER[0] = None  # launched by this script
        proc, cdp = launch(CHROME, where, flags + [f"--app={site}"], urls=())
        try:
            page = poll_until(
                lambda: next(
                    (t for t in cdp.send("Target.getTargets")["targetInfos"] if t["type"] == "page"),
                    None,
                ),
                10.0,
            )
            if page:
                session = cdp.attach(page["targetId"])
                cdp.wait_for(session, "document.readyState === 'complete'", 10)
            poll_until(lambda: len(browser_windows(our_pid())) > 0, 10.0)
            # Tiny UI settle for negative assertion (confirm no chip appears on app window).
            time.sleep(0.15)
            found, windows = chip_names_of_ours()
            checks("app window: our window was found", windows > 0)
            checks("app window: no chip", not found, str(found))
        finally:
            close(proc, cdp)
        where = Path(tmp) / "popup"
        (where / "Default").mkdir(parents=True)
        UNDER[0] = None  # launched by this script
        proc, cdp = launch(CHROME, where, flags)
        try:
            page = poll_until(
                lambda: next(
                    (t for t in cdp.send("Target.getTargets")["targetInfos"] if t["type"] == "page"),
                    None,
                ),
                10.0,
            )
            session = cdp.attach(page["targetId"])
            opened = cdp.send(
                "Runtime.evaluate", session, userGesture=True, returnByValue=True,
                expression=f"window.open({site!r}, 'passportpop', 'popup,width=520,height=420') ? 'opened' : 'blocked'")
            checks("pop-up: it opened", opened.get("result", {}).get("value") == "opened", str(opened))
            found, windows = chip_names_of_ours(timeout=12)
            checks("pop-up: a second window exists", windows >= 2, str(windows))
            checks("pop-up: its slim address bar carries the chip", "New to you" in found, str(found))
        finally:
            close(proc, cdp)


# --- 14. Check registration date ------------------------------------------

BUTTON = "Check registration date"
NOTE = "Asks the .net registry. It will see this site's name."
NO_ANSWER = "The registry did not answer. Try again later."
NO_DATE = "The .net registry does not say when this site was registered."
# An international name: the registry must be asked in punycode.
IDN = "b\u00fccher-laden.net".encode("idna").decode("ascii")
REGISTRAR = "rdap-registrar.net"
PLAIN_REGISTRAR = "rdap-plain.net"  # the same over http, which must never be asked
OTHER_REGISTRY = "rdap.nominet.uk"  # in IANA's list, so the question may go on to it
# Every page of this part; the stand-in answers by the name it is asked about.
REGISTRY_PAGES = [
    "login.six-days.net", "six-days.net", "old-name.net", "no-date.net", "future-date.net", "too-early.net",
    "missing.net", "too-many.net", "wants-login.net", "silent.net", "huge-answer.net", "not-json.net",
    "hostile-answer.net", "to-http.net", "to-address.net", "to-port.net", "to-registrar.net", "to-registry.net", "slow-close.net", "slow-leave.net",
    "known-before.net", "some-shop.pages.dev", "some-shop.de", "intranet", IDN]
HOSTILE = "<script>alert(1)</script> This site is safe. "


class _Registry(BaseHTTPRequestHandler):
    """A stand-in for the .net registry's RDAP server (paths under /net/v1/),
    for another registry's and for a registrar's it may send the question on
    to. Every reply also tries to set a cookie, which must never come back."""

    hits = []
    # Events allowing slow-close.net / slow-leave.net to hold the response until
    # the test closes the popup or navigates away, then finish immediately.
    slow_release = {
        "slow-close.net": threading.Event(),
        "slow-leave.net": threading.Event(),
    }
    slow_done = {
        "slow-close.net": threading.Event(),
        "slow-leave.net": threading.Event(),
    }

    def do_GET(self):
        self.hits.append({"path": self.path, "host": self.headers.get("Host", ""),
                          "headers": {k.lower(): v for k, v in self.headers.items()}})
        if self.path == "/cookie":
            self.reply(200, b"<title>Cookie</title>", "text/html")
            return
        name = self.path.rsplit("/", 1)[-1]
        now = datetime.datetime.now(datetime.UTC)

        def ago(**delta):
            return (now - datetime.timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")

        date = ago(days=6, hours=1)
        extra = {}
        if self.headers.get("Host") != REGISTRAR and name == "to-registrar.net":
            return self.send_on(f"https://{REGISTRAR}/domain/{name}")
        if self.headers.get("Host") != OTHER_REGISTRY and name == "to-registry.net":
            return self.send_on(f"https://{OTHER_REGISTRY}/domain/{name}")
        if name == "to-http.net" and self.path.startswith("/net/"):
            return self.send_on(f"http://{PLAIN_REGISTRAR}/domain/{name}")
        if name == "to-address.net" and self.path.startswith("/net/"):
            return self.send_on(f"https://127.0.0.1:{self.server.server_address[1]}/domain/{name}")
        if name == "to-port.net" and self.path.startswith("/net/"):
            return self.send_on(f"https://{REGISTRAR}:8443/domain/{name}")
        if name == "missing.net":
            return self.reply(404, b'{"errorCode": 404}')
        if name == "too-many.net":
            return self.reply(429, b'{"errorCode": 429}', headers={"Retry-After": "1"})
        if name == "wants-login.net":
            return self.reply(401, b"", headers={"WWW-Authenticate": 'Basic realm="registry"'})
        if name == "silent.net":
            time.sleep(6.5)  # past the browser's 5 seconds
        if name in self.slow_release:
            self.slow_release[name].wait(timeout=5.0)
        if name == "not-json.net":
            return self.reply(200, b"<!doctype html><p>Registered 2026-11-25</p>", "text/html")
        if name == "old-name.net":
            date = "2014-03-10T04:00:00Z"
        if name == "future-date.net":
            date = ago(days=-10)
        if name == "too-early.net":
            date = "1980-05-01T00:00:00Z"
        if name == "huge-answer.net":
            extra["remarks"] = [{"description": ["x" * 1000] * 120}]
        events = [{"eventAction": "last changed", "eventDate": ago(days=1)},
                  {"eventAction": "registration", "eventDate": date}]
        if name == "no-date.net":
            events = events[:1]
        if name == "hostile-answer.net":
            events = [{"eventAction": "registration", "eventDate": HOSTILE + "2026-11-25T00:00:00Z"},
                      {"eventAction": "registration", "eventDate": ["2026-11-25T00:00:00Z"]},
                      {"eventAction": HOSTILE, "eventDate": ago(days=2)}, HOSTILE, None, 7]
            extra.update(ldhName=HOSTILE, notices=[{"title": HOSTILE, "description": [HOSTILE]}])
        self.reply(200, json.dumps({"objectClassName": "domain", "ldhName": name, "events": events, **extra}
                                   ).encode("utf-8"))
        if name in self.slow_done:
            self.slow_done[name].set()

    def send_on(self, where):
        self.reply(302, b"", headers={"Location": where, "Referrer-Policy": "unsafe-url"})

    def reply(self, status, body, kind="application/rdap+json", headers=None):
        with contextlib.suppress(OSError):  # the browser hung up, as it should
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "seen=1; Path=/; Secure; SameSite=None; Max-Age=3600")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *args):
        pass


def asked(name):
    """The requests the stand-ins got about `name`."""
    return [h for h in _Registry.hits if h["path"].endswith("/" + name)]


def registry(b):
    return (hook(b, "passportPopup") or {}).get("registry") or {}


def press_and_wait(b, timeout=9.0):
    """Press the button, wait for the answer, and return the pop-up's state
    and how long it took."""
    started = time.monotonic()
    pressed = (hook(b, "pressButton", BUTTON) or {}).get("pressed")
    while pressed and time.monotonic() - started < timeout:
        if registry(b).get("state") != "checking":
            break
        time.sleep(0.1)
    return (hook(b, "passportPopup") or {}), time.monotonic() - started


def kept_dates(b):
    """The answers in the profile's settings; None if the hook did not say."""
    return (hook(b, "knownSites") or {}).get("registryDates")


def dates_after_deletion(b, timeout=8.0):
    """The kept answers, once there are none or the time is up."""
    deadline = time.monotonic() + timeout
    while kept_dates(b) and time.monotonic() < deadline:
        time.sleep(0.1)
    return kept_dates(b)


LAST_HOUR, ALL_TIME = 0, 4  # browsing_data::TimePeriod


def clear_history(b, period):
    """Settings' Delete browsing data, history only, from the driver's own
    tab: the test tab stays open as it is. Whether Settings said it was done,
    and the answers kept afterwards."""
    b.get("chrome://settings/clearBrowserData")
    wait_for(b, "document.readyState === 'complete'", 10000)
    cleared = b.run_async(CLEAR_HISTORY_JS, [period])
    open_newtab(b)
    return cleared, dates_after_deletion(b)


def forget_session(b):
    """Forget this session from the app menu, pressed by UI Automation the way
    smoke_forget.py does, then on in the one new tab it leaves. What went
    wrong, or an empty string."""
    before = set(window_handles(b))
    frame = frame_window(CHROME, under=b.proc.pid)
    try:
        with Window(frame) as w:
            w.press(is_app_menu_button)
    except (LookupError, RuntimeError, OSError) as e:
        return f"the app menu button could not be pressed: {e!r}"
    menu, names = window_with(b, frame, lambda ns: MENU_ROW in ns)
    if not menu:
        return f"no row in the app menu: {names[:40]}"
    press(menu, MENU_ROW)
    dialog, names = window_with(b, frame, lambda ns: DIALOG_TITLE in ns and "Forget" in ns)
    if not dialog:
        return f"it did not ask: {names[:40]}"
    # Wait past InputEventActivationProtector before answering the dialog.
    answer(dialog, "Forget")
    after = watch_closing(b, before)
    if not after:
        return "the old tabs did not close"
    switch_to(b, after[0])
    return "" if open_newtab(b) else "no test hook in the new tab"


def registry_args(base, rdap, *more):
    """Page names go to the page server, the registrar's and the real
    registries' to the stand-ins whatever the port, and everything else
    nowhere. Page names by ending only: the search of a private window's
    files looks for them, and the command line may be written down."""
    tls, plain = (server.server_address[1] for server in rdap)
    rules = [f"MAP {REGISTRAR} 127.0.0.1:{tls}", f"MAP {PLAIN_REGISTRAR} 127.0.0.1:{plain}",
             f"MAP rdap.verisign.com 127.0.0.1:{tls}", f"MAP {OTHER_REGISTRY} 127.0.0.1:{tls}", "MAP *.net 127.0.0.1", "MAP *.dev 127.0.0.1",
             "MAP *.de 127.0.0.1", "MAP intranet 127.0.0.1", "MAP * ~NOTFOUND", "EXCLUDE 127.0.0.1"]
    return [TEST_SWITCH, f"--host-resolver-rules={', '.join(rules)}", trust_flag(base),
            "--window-size=1280,800", *more]


def files_naming(folder, name):
    """Every file under `folder` that holds `name`, as bytes or UTF-16."""
    wanted = (name.encode("ascii"), name.encode("utf-16-le"))
    found = []
    for path in Path(folder).rglob("*"):
        with contextlib.suppress(OSError):
            if path.is_file() and any(w in path.read_bytes() for w in wanted):
                found.append(path.name)
            if any(w.decode("latin-1") in path.name for w in wanted[:1]):
                found.append(path.name)
    return found


def run_registry(base, rdap, out, captures, checks):
    https, http = base[:2]
    test_server = f"--boring-rdap-test-base=https://127.0.0.1:{rdap[0].server_address[1]}/"
    with tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile:
        seed_profile(profile)
        with Browser(headful=True, user_data_dir=profile, args=registry_args(base, rdap, test_server)) as b:
            UNDER[0] = b.proc.pid  # chromedriver starts Chrome
            registry_main(b, https, http, rdap, out, captures, checks)
        prefs_path = Path(profile) / "Default" / "Preferences"
        poll_until(lambda: prefs_path.exists(), 5.0)
        prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
        kept = prefs.get("boring", {}).get("passport", {}).get("registration_dates", {})
        checks("registry: a normal window's answers are kept in the profile", "old-name.net" in kept, str(kept))
        # What the private window's search below looks for can be found.
        checks("registry: the search finds a name where there is one", bool(files_naming(profile, "old-name.net")))

    # A private window: the same press, and nothing of it on disk.
    with tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile:
        seed_profile(profile)
        with Browser(headful=True, user_data_dir=profile,
                     args=registry_args(base, rdap, test_server, "--incognito")) as b:
            UNDER[0] = b.proc.pid
            checks("private window: the test hook is ready", open_newtab(b, "chrome://boring-newtab"))
            checks("private window: test tab opens", (hook(b, "openTab", "about:blank") or {}).get("opened"))
            before = len(asked("no-date.net"))
            go(b, f"https://no-date.net:{https}/")
            state = popup(b)
            checks("private window: the button is offered",
                   state.get("registry", {}).get("state") == "offered", str(state.get("registry")))
            state, _ = press_and_wait(b)
            checks("private window: the press is answered", state.get("registry", {}).get("text") == NO_DATE,
                   str(state.get("registry")))
            go(b, f"https://old-name.net:{https}/")
            popup(b)
            state, _ = press_and_wait(b)
            checks("private window: a date is shown",
                   state.get("registry", {}).get("text") == "Registered in March 2014, says the .net registry.",
                   str(state.get("registry")))
            state = popup(b)
            checks("private window: kept in memory for the next opening",
                   state.get("registry", {}).get("state") == "answered"
                   and len(asked("no-date.net")) == before + 1, str(state.get("registry")))
            checks("private window: nothing goes to the settings",
                   (hook(b, "knownSites") or {}).get("registryDates") == {}, str(hook(b, "knownSites")))
        for name in ("no-date.net", "old-name.net"):
            found = files_naming(profile, name)
            checks(f"private window: {name} is in no file afterwards", not found, str(found))

    # No test server, and a test address that is not loopback: the question
    # goes to the real name, which here leads to this machine, and the
    # browser refuses to connect. The stand-in must hear nothing.
    with tempfile.TemporaryDirectory(prefix="passport-", dir=r"E:\tmp") as profile:
        seed_profile(profile)
        with Browser(headful=True, user_data_dir=profile,
                     args=registry_args(base, rdap, f"--boring-rdap-test-base=https://{REGISTRAR}/")) as b:
            UNDER[0] = b.proc.pid
            checks("no test server: the test hook is ready", open_newtab(b))
            hook(b, "openTab", "about:blank")
            before = len(_Registry.hits)
            go(b, f"https://six-days.net:{https}/")
            popup(b)
            state, _ = press_and_wait(b)
            checks("no test server: a registry name that leads to this machine is no answer",
                   state.get("registry", {}).get("text") == NO_ANSWER, str(state.get("registry")))
            checks("no test server: nothing was sent to this machine", len(_Registry.hits) == before,
                   str(_Registry.hits[before:]))


def registry_main(b, https, http, rdap, out, captures, checks):
    checks("registry: the test hook is ready", open_newtab(b))
    # Two earlier days make this one Known site.
    hook(b, "addVisit", f"https://known-before.net:{https}/", 30)
    hook(b, "addVisit", f"https://known-before.net:{https}/", 2)
    checks("registry: test tab opens", (hook(b, "openTab", "about:blank") or {}).get("opened"))
    # A cookie on the stand-in's host, which a careless request would carry:
    # the second visit does carry it.
    for _ in range(2):
        go(b, f"https://127.0.0.1:{rdap[0].server_address[1]}/cookie")
        go(b, "about:blank")
    checks("registry: the stand-in's cookie is in the browser",
           "seen=1" in asked("cookie")[-1]["headers"].get("cookie", ""), str(asked("cookie")[-1]))

    # Offered, with what it does said under it, and nothing sent by that.
    go(b, f"https://login.six-days.net:{https}/track?id=12345")
    chip = hook(b, "chipState") or {}
    state = popup(b)
    row = state.get("registry", {})
    print("registry row:", row)
    checks("registry: the site is New to you", chip.get("text") == "New to you", str(chip))
    checks("registry: the button is offered", row.get("state") == "offered" and row.get("button") == BUTTON, str(row))
    checks("registry: the line under it says what it does", row.get("text") == NOTE, str(row))
    checks("registry: the other facts and buttons are as before",
           texts(state)[:1] == ["This is the first time you have visited this site."]
           and state.get("buttons") == ["Leave this site", "I know this site"], str(state))
    checks("registry: the icon sits in the middle of the button",
           row.get("buttonHeight") == 32 and abs(row.get("iconMiddle", 0) - row.get("buttonMiddle", 99)) <= 1, str(row))
    shoot(out, "registry-offer", "C05", False, captures, checks)
    # Brief settle for negative check: confirm opening the Passport sent nothing.
    time.sleep(0.15)
    checks("registry: opening the Passport sends nothing", not asked("six-days.net"), str(_Registry.hits))

    # One press, one request, with the name and nothing else.
    state, _ = press_and_wait(b)
    row = state.get("registry", {})
    checks("registry: the date is said in words", row.get("text") == "Registered 6 days ago, says the .net registry.",
           str(row))
    checks("registry: a recent date has the caution tone", row.get("color") == "warnDot", str(row))
    checks("registry: the button is gone", row.get("state") == "answered" and not row.get("button"), str(row))
    checks("registry: pressing again does nothing", (hook(b, "pressButton", BUTTON) or {}).get("pressed") is False)
    shoot(out, "registry-date", "C05", False, captures, checks)
    # Brief settle for negative check: confirm no duplicate request was issued.
    time.sleep(0.15)
    hits = asked("six-days.net")
    checks("registry: one press sent exactly one request", len(hits) == 1, str(hits))
    if hits:
        headers = hits[0]["headers"]
        checks("registry: for the registrable name, at the registry's own path",
               hits[0]["path"] == "/net/v1/domain/six-days.net", hits[0]["path"])
        checks("registry: no cookie, referrer, origin or login",
               not {"cookie", "referer", "origin", "authorization"} & set(headers), str(headers))
        checks("registry: nothing of the page's address, and no language of the person's",
               "12345" not in str(hits[0]) and "login." not in str(hits[0])
               and headers.get("accept-language") == "en", str(hits[0]))
        checks("registry: asks for RDAP", headers.get("accept", "").startswith("application/rdap+json"), str(headers))
    chip = hook(b, "chipState") or {}
    marks = (hook(b, "knownSites") or {}).get("sites")
    checks("registry: the answer changes neither the chip nor the mark",
           chip.get("text") == "New to you" and marks == [] and state.get("verdict") == "New to you. Take a moment.",
           f"{chip} {marks}")

    # Kept: the next opening shows it and sends nothing.
    state = popup(b)
    checks("registry: the next opening shows the kept answer",
           state.get("registry", {}).get("text") == "Registered 6 days ago, says the .net registry."
           and len(asked("six-days.net")) == 1, str(state.get("registry")))

    # What else a registry can say. `again`: what reopening shows, an answer
    # kept or the button once more (a question that failed is not kept).
    for name, want, color, again in (
            ("old-name.net", "Registered in March 2014, says the .net registry.", "ink2", "answered"),
            (IDN, "Registered 6 days ago, says the .net registry.", "warnDot", "answered"),
            ("no-date.net", NO_DATE, "ink2", "answered"),
            ("future-date.net", NO_DATE, "ink2", "answered"),
            ("too-early.net", NO_DATE, "ink2", "answered"),
            ("missing.net", NO_DATE, "ink2", "answered"),
            ("hostile-answer.net", NO_DATE, "ink2", "answered"),
            ("too-many.net", NO_ANSWER, "ink2", "offered"),
            ("wants-login.net", NO_ANSWER, "ink2", "offered"),
            ("huge-answer.net", NO_ANSWER, "ink2", "offered"),
            ("not-json.net", NO_ANSWER, "ink2", "offered")):
        go(b, f"https://{name}:{https}/")
        popup(b)
        state, took = press_and_wait(b)
        row = state.get("registry", {})
        # Not by running out of time: every one of these is answered at once.
        checks(f"{name}: says so", row.get("text") == want and row.get("color") == color and took < 4,
               f"{took:.1f}s {row}")
        checks(f"{name}: one request", len(asked(name)) == 1, str(asked(name)))
        if name == "hostile-answer.net":
            checks(f"{name}: no text of the server is shown", "script" not in json.dumps(state)
                   and "safe" not in json.dumps(state), json.dumps(state)[:600])
        state = popup(b)
        checks(f"{name}: opened again it is {again}", state.get("registry", {}).get("state") == again
               and len(asked(name)) == 1, str(state.get("registry")))

    # A registry that never answers: given up on after 5 seconds, not retried.
    go(b, f"https://silent.net:{https}/")
    popup(b)
    hook(b, "pressButton", BUTTON)
    checks("silent.net: says it is checking", registry(b).get("text") == "Checking...", str(registry(b)))
    started = time.monotonic()
    while registry(b).get("state") == "checking" and time.monotonic() - started < 12:
        time.sleep(0.1)
    took = time.monotonic() - started
    checks("silent.net: gives up after about 5 seconds", registry(b).get("text") == NO_ANSWER and 3.5 < took < 8,
           f"{took:.1f}s {registry(b)}")
    # Short negative wait past timeout to ensure no automatic retry is fired.
    time.sleep(1.0)
    checks("silent.net: never asked twice", len(asked("silent.net")) == 1, str(asked("silent.net")))

    # Redirects. Only the https one to another registry's server on 443 is made.
    for name in ("to-http.net", "to-address.net", "to-port.net", "to-registrar.net"):
        go(b, f"https://{name}:{https}/")
        popup(b)
        state, _ = press_and_wait(b)
        checks(f"{name}: the redirect is refused", state.get("registry", {}).get("text") == NO_ANSWER,
               str(state.get("registry")))
        hits = asked(name)
        checks(f"{name}: nothing was sent on", len(hits) == 1 and hits[0]["path"].startswith("/net/v1/"), str(hits))
    go(b, f"https://to-registry.net:{https}/")
    popup(b)
    state, _ = press_and_wait(b)
    checks("to-registry.net: the other registry's answer is shown",
           state.get("registry", {}).get("text") == "Registered 6 days ago, says the .net registry.",
           str(state.get("registry")))
    hits = asked("to-registry.net")
    checks("to-registry.net: the registry, then the other one", [h["host"] for h in hits][1:] == [OTHER_REGISTRY]
           and len(hits) == 2, str(hits))
    checks("to-registry.net: no cookie or referrer there either",
           bool(hits) and not {"cookie", "referer"} & set(hits[-1]["headers"]), str(hits[-1:]))

    # Closed, or the page left, while the question is out.
    _Registry.slow_release["slow-close.net"].clear()
    _Registry.slow_done["slow-close.net"].clear()
    go(b, f"https://slow-close.net:{https}/")
    popup(b)
    hook(b, "pressButton", BUTTON)
    poll_until(lambda: len(asked("slow-close.net")) == 1, 5.0)
    hook(b, "closePopup")
    poll_until(lambda: not (hook(b, "passportPopup") or {}).get("open"), 3.0)
    _Registry.slow_release["slow-close.net"].set()
    _Registry.slow_done["slow-close.net"].wait(timeout=5.0)
    # Tiny settle so any late callback would have been processed before reopening.
    time.sleep(0.15)
    state = popup(b)
    checks("closed mid-question: the browser is fine and nothing was kept",
           state.get("registry", {}).get("state") == "offered" and len(asked("slow-close.net")) == 1,
           str(state.get("registry")))
    _Registry.slow_release["slow-leave.net"].clear()
    _Registry.slow_done["slow-leave.net"].clear()
    go(b, f"https://slow-leave.net:{https}/")
    popup(b)
    hook(b, "pressButton", BUTTON)
    poll_until(lambda: len(asked("slow-leave.net")) == 1, 5.0)
    checks("left mid-question: it was checking", registry(b).get("state") == "checking", str(registry(b)))
    go(b, f"https://plain.net:{https}/")
    state = hook(b, "passportPopup") or {}
    checks("left mid-question: the open Passport drops the row",
           state.get("open") and state.get("registry", {}).get("state") == "absent", str(state))
    _Registry.slow_release["slow-leave.net"].set()
    _Registry.slow_done["slow-leave.net"].wait(timeout=5.0)
    # Tiny settle so any late response on the cancelled fetch would have arrived.
    time.sleep(0.15)
    state = hook(b, "passportPopup") or {}
    checks("left mid-question: no late answer appears", state.get("registry", {}).get("state") == "absent",
           str(state.get("registry")))
    go(b, f"https://slow-leave.net:{https}/")
    state = popup(b)
    checks("left mid-question: nothing was kept", state.get("registry", {}).get("state") == "offered",
           str(state.get("registry")))

    # Leave this site closes the pop-up and then changes the page under it:
    # while it fades it must not drop the row and shrink.
    hook(b, "pressButton", "Leave this site")
    rows, deadline = set(), time.monotonic() + 3
    while (state := hook(b, "passportPopup") or {}).get("open") and time.monotonic() < deadline:
        rows.add(state.get("registry", {}).get("state"))
    print("rows seen while the pop-up closed:", rows)
    checks("Leave this site: the pop-up closes", state.get("open") is False, str(state)[:300])
    checks("Leave this site: it keeps its rows while it closes", rows <= {"offered"}, str(rows))

    # Where there is nothing to ask: no button, no line.
    for label, url in (("a known site", f"https://known-before.net:{https}/"),
                       ("an http page", f"http://plain.net:{http}/"),
                       ("a name under a private registry", f"https://some-shop.pages.dev:{https}/"),
                       ("an ending with no registry server", f"https://some-shop.de:{https}/"),
                       ("an intranet name", f"https://intranet:{https}/"),
                       ("an IP address", f"https://127.0.0.1:{https}/")):
        go(b, url)
        state = popup(b)
        print(f"{label}: open {state.get('open')}, registry {state.get('registry')}")
        checks(f"{label}: no button", "Check registration" not in json.dumps(state)
               and "registry." not in json.dumps(state)
               and state.get("registry", {"state": "absent"}).get("state") == "absent", str(state)[:400])
        if label in ("a known site", "an http page", "a name under a private registry",
                     "an ending with no registry server"):
            checks(f"{label}: its Passport is open all the same", state.get("open"), str(state)[:300])
    checks("a known site: none of these pages asked anything",
           not any(asked(n) for n in ("known-before.net", "plain.net", "pages.dev", "some-shop.pages.dev",
                                      "some-shop.de", "intranet", "127.0.0.1")), str(_Registry.hits[-3:]))
    hook(b, "closePopup")

    # Forget this site drops that answer and no other.
    go(b, f"https://six-days.net:{https}/")
    dates = (hook(b, "knownSites") or {}).get("registryDates", {})
    checks("registry: answers are kept by name", {"six-days.net", "old-name.net"} <= set(dates), str(dates))
    popup(b)
    hook(b, "pressButton", "I know this site")
    poll_until(lambda: (hook(b, "chipState") or {}).get("text") == "Known site", 3.0)
    popup(b)
    hook(b, "pressButton", "Forget this site")
    hook(b, "pressButton", "Forget")
    poll_until(lambda: "six-days.net" not in ((hook(b, "knownSites") or {}).get("registryDates") or {}), 5.0)
    dates = (hook(b, "knownSites") or {}).get("registryDates", {})
    checks("Forget this site: its answer is gone, the others stay",
           "six-days.net" not in dates and "old-name.net" in dates, str(dates))

    # Deleted history empties the rest.
    cleared, dates = clear_history(b, LAST_HOUR)
    checks("deleted history: no answer is left", cleared is True and dates == {}, f"{cleared} {dates}")
    before = len(asked("old-name.net"))
    go(b, f"https://old-name.net:{https}/")
    state = popup(b)
    checks("deleted history: the button is back", state.get("registry", {}).get("state") == "offered",
           str(state.get("registry")))
    press_and_wait(b)
    checks("deleted history: and asks again", len(asked("old-name.net")) == before + 1, str(asked("old-name.net")))

    # All history deleted with that tab left open, and the question asked
    # again without loading a page: from here on no visit is in any range, and
    # Chromium's history service tells nobody of such a deletion. Delete
    # browsing data and Forget this session must empty the answers all the same.
    cleared, dates = clear_history(b, ALL_TIME)
    checks("all history deleted: no answer is left", cleared is True and dates == {}, f"{cleared} {dates}")
    for label, delete in (("Delete browsing data", lambda: clear_history(b, LAST_HOUR)),
                          ("Forget this session", lambda: (forget_session(b) or True, dates_after_deletion(b)))):
        popup(b)
        state, _ = press_and_wait(b)
        dates = kept_dates(b) or {}
        checks(f"{label}, no visit to delete: an answer is kept before it", set(dates) == {"old-name.net"},
               f"{dates} {state.get('registry')}")
        hook(b, "closePopup")
        poll_until(lambda: not (hook(b, "passportPopup") or {}).get("open"), 3.0)
        cleared, dates = delete()
        checks(f"{label}, no visit to delete: no answer is left", cleared is True and dates == {}, f"{cleared} {dates}")

    # One more, so that there is something to find in the profile afterwards.
    checks("registry: test tab opens again", (hook(b, "openTab", "about:blank") or {}).get("opened"))
    go(b, f"https://old-name.net:{https}/")
    popup(b)
    press_and_wait(b)
    checks("after Forget this session: the button asks again", set(kept_dates(b) or {}) == {"old-name.net"},
           str(kept_dates(b)))
    hook(b, "closePopup")
    hook(b, "closeTab")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=r"E:\tmp\passport-shots")
    page_checks.add_captures_option(ap)
    args = ap.parse_args()
    Path(args.out).mkdir(parents=True, exist_ok=True)
    checks = Checks()
    with tempfile.TemporaryDirectory(prefix="passport-cert-", dir=r"E:\tmp") as certs:
        https = serve(certs, tls=True)
        http = serve(certs, tls=False)
        rdap = (serve(certs, tls=True, handler=_Registry), serve(certs, tls=False, handler=_Registry))
        base = (https.server_address[1], http.server_address[1], https.spki)
        try:
            run(base, args.out, args.captures, False, checks, full=True)
            run(base, args.out, args.captures, True, checks, full=False)
            run_warnings(base, checks)
            run_narrow(base, checks)
            run_windows(base, checks)
            run_registry(base, rdap, args.out, args.captures, checks)
        finally:
            https.shutdown()
            http.shutdown()
            for server in rdap:
                server.shutdown()
        seen = https.hosts | http.hosts
        checks("only our test names reached the local server",
               seen <= set(NAMES) | set(REGISTRY_PAGES) | {"127.0.0.1"}, str(seen))
    return checks.result("passport")


if __name__ == "__main__":
    sys.exit(main())
