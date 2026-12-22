#!/usr/bin/env python3
"""Check the privacy defaults and the pages that show them.

Everything network is local: two small HTTP servers, one on 127.0.0.1
and one on localhost, which the browser treats as two different sites.

  tracking      a link from one site to the other carrying fbclid lands
                without it, and the server never sees it, nor a request
                dressed up as one the person typed; a site linking to
                itself keeps its parameters, and Back returns to that
                page as it was; the Protection switch turns stripping off
  fingerprint   a canvas read twice, in two page loads, differs with the
                noise on and matches with it off
  protection    the Protection page reports HTTPS-first on, WebRTC
                hidden, known scam sites blocked by the scam list, and the
                updater honestly off in a build without an update key
  search        settings lists the browser's search engines and choosing
                one makes it the default, also after a restart; Google is
                offered but is not the default, and choosing it works;
                No Search is not offered

Nothing is contacted: the check reads what the browser's own settings
and Protection page say.
"""

import json
import os
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from drive import Browser, free_port

DEFAULT_DOH_TEMPLATE = "https://dns.quad9.net/dns-query"
RECOMMENDED_WEBRTC_POLICY = "default_public_interface_only"
STRICT_WEBRTC_POLICY = "disable_non_proxied_udp"
VALID_BORING_WEBRTC_POLICIES = frozenset(
    {RECOMMENDED_WEBRTC_POLICY, STRICT_WEBRTC_POLICY}
)

CANVAS_PAGE = """<!doctype html>
<meta charset="utf-8">
<title>canvas</title>
<canvas id="c" width="120" height="40"></canvas>
<script>
  var c = document.getElementById('c');
  var g = c.getContext('2d');
  g.fillStyle = '#1a6b5a';
  g.fillRect(0, 0, 120, 40);
  g.fillStyle = '#ffffff';
  g.font = '16px serif';
  g.fillText('Boring 123', 6, 26);
  var data = g.getImageData(0, 0, 120, 40).data;
  var sum = 0;
  for (var i = 0; i < data.length; i++) sum = (sum * 31 + data[i]) >>> 0;
  document.title = 'sum:' + sum + ':' + g.measureText('Boring 123').width;
</script>
"""


class Recorder(BaseHTTPRequestHandler):
    seen = []
    # Sec-Fetch-Site of each page request, by path.
    fetch_site = {}
    # Set by the loop check: /loop.html without its parameter goes to
    # /hop on the other site, and /hop puts the parameter back. Gives up
    # after a few rounds, so a browser that loops fails the check rather
    # than hanging it.
    loop_hop = ""
    hop_to = ""
    hops = 0

    def do_GET(self):  # noqa: N802
        Recorder.seen.append(self.headers.get("Host", "") + self.path)
        Recorder.fetch_site[self.path] = self.headers.get("Sec-Fetch-Site")
        bounce = {"/loop.html": Recorder.loop_hop, "/hop": Recorder.hop_to}
        if self.path == "/hop":
            Recorder.hops += 1
        if bounce.get(self.path) and Recorder.hops <= 5:
            self.send_response(302)
            self.send_header("Location", bounce[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"<!doctype html><title>landed</title><p>landed"
        if self.path.startswith("/canvas"):
            body = CANVAS_PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # Keeps pages out of the back/forward cache, so going back is a
        # real navigation the browser has to check, not a page restored
        # from memory.
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve(host, port):
    server = ThreadingHTTPServer((host, port), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def set_pref(profile, dotted, value):
    path = os.path.join(profile, "Default", "Preferences")
    with open(path, encoding="utf-8") as f:
        prefs = json.load(f)
    node = prefs
    parts = dotted.split(".")
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value
    with open(path, "w", encoding="utf-8") as f:
        json.dump(prefs, f)


def wait_for(b, script, seconds=10):
    end = time.time() + seconds
    value = None
    while time.time() < end:
        value = b.run(script)
        if value:
            return value
        time.sleep(0.25)
    return value


def follow(b, start, target):
    """Opens start, then navigates from it to target as a link would."""
    b.get(start)
    b.run("location.href = arguments[0]", [target])
    wait_for(b, "return document.title === 'landed'")
    time.sleep(0.5)
    return b.current_url()


def check_tracking(profile, a, b_origin, failures):
    target = b_origin + "/landing.html?fbclid=abc123&keep=1"
    with Browser(user_data_dir=profile) as b:
        Recorder.seen.clear()
        landed = follow(b, a + "/start.html", target)
        print("cross-site link landed on", landed)
        if "fbclid" in landed or "keep=1" not in landed:
            failures.append(f"cross-site fbclid not stripped cleanly: {landed}")
        if any("fbclid" in s for s in Recorder.seen):
            failures.append("the server saw fbclid before it was stripped")
        # The clean request must still say it came from another site, or
        # it gets cookies and trust meant for an address typed by hand.
        site = Recorder.fetch_site.get("/landing.html?keep=1")
        print("cross-site link arrived with Sec-Fetch-Site", site)
        if site != "cross-site":
            failures.append(f"the stripped link arrived as Sec-Fetch-Site {site}")

        same = a + "/landing.html?fbclid=abc123&keep=1"
        landed = follow(b, a + "/start.html", same)
        print("same-site link landed on", landed)
        if "fbclid=abc123" not in landed:
            failures.append(f"a site linking to itself lost its parameters: {landed}")

        # Back to that page goes to it as it was, and stays one step.
        depth = b.run("return history.length")
        b.get(b_origin + "/other.html")
        b.run("history.back()")
        wait_for(b, f"return location.origin === '{a}'")
        time.sleep(0.5)
        back = b.current_url()
        print("back landed on", back)
        if back != landed or b.run("return history.length") != depth + 1:
            failures.append(f"going back was rewritten as a new page: {back}")

        # A site that sends the clean address straight back to one with
        # the parameter gets its parameter, not a page that never loads.
        Recorder.hops = 0
        Recorder.loop_hop = a + "/hop"
        Recorder.hop_to = b_origin + "/loop.html?fbclid=abc123"
        landed_loop = follow(b, a + "/start.html", Recorder.hop_to)
        hops = Recorder.hops
        Recorder.loop_hop = Recorder.hop_to = ""
        print(f"bouncing site landed on {landed_loop} after {hops} hops")
        if hops > 1 or "fbclid" not in landed_loop:
            failures.append(f"stripping went round a redirect loop {hops} times")

    set_pref(profile, "boring.strip_tracking_params", False)
    with Browser(user_data_dir=profile) as b:
        landed = follow(b, a + "/start.html", target)
        print("with stripping off landed on", landed)
        if "fbclid=abc123" not in landed:
            failures.append("turning stripping off did not keep the parameter")

        # Turned back on while that page is still in history: going back
        # returns to it as it was, one step, rather than starting a new
        # page that Back can never get past.
        depth = b.run("return history.length")
        b.get("chrome://boring-protection")
        wait_for(b, "return document.getElementById('strip-params').checked === false")
        b.run("document.getElementById('strip-params').click()")
        time.sleep(0.5)
        b.run("history.back()")
        wait_for(b, f"return location.origin === '{b_origin}'")
        time.sleep(1)
        back = b.current_url()
        print("back after turning it on landed on", back)
        if back != landed or b.run("return history.length") != depth + 1:
            failures.append(f"going back was rewritten as a new page: {back}")
    set_pref(profile, "boring.strip_tracking_params", True)


def canvas_readings(profile, url):
    readings = []
    with Browser(user_data_dir=profile) as b:
        for _ in range(2):
            b.get(url)
            readings.append(
                wait_for(
                    b, "return document.title.startsWith('sum:') && document.title"
                )
            )
    return readings


def check_fingerprint(profile, a, failures):
    url = a + "/canvas.html"
    on = canvas_readings(profile, url)
    print("noise on, two loads:", on)
    if on[0] == on[1]:
        failures.append("fingerprint noise on, but two loads read the same canvas")
    set_pref(profile, "boring.fingerprint_noise", False)
    off = canvas_readings(profile, url)
    print("noise off, two loads:", off)
    if off[0] != off[1]:
        failures.append("fingerprint noise off, but the canvas still changed")
    set_pref(profile, "boring.fingerprint_noise", True)


def check_protection(profile, failures):
    with Browser(user_data_dir=profile) as b:
        b.get("chrome://boring-protection")
        wait_for(
            b,
            "return document.getElementById('https-state').textContent !== 'Starting'",
        )
        wait_for(
            b,
            "return document.getElementById('update-state').textContent !== 'Starting'",
        )
        state = b.run(
            "var t = function(id) { return document.getElementById(id).textContent; };"
            "return {https: t('https-state'), webrtc: t('webrtc-state'),"
            " scam: t('scam-state'), scamDesc: t('scam-desc'),"
            " update: t('update-state'), updateDesc: t('update-desc'),"
            " strip: document.getElementById('strip-params').checked,"
            " noise: document.getElementById('fingerprint').checked}"
        )
    print("protection page:", state)
    if state["https"] != "On":
        failures.append(f"HTTPS-first is not on by default: {state['https']}")
    if state["webrtc"] != "Hidden":
        failures.append(f"WebRTC addresses are not hidden: {state['webrtc']}")
    if state["scam"] != "On" or "blocked before they open" not in state["scamDesc"]:
        failures.append(
            f"known scam sites are not blocked by the scam list: {state['scam']}"
            f" / {state['scamDesc']}"
        )
    if not state["strip"] or not state["noise"]:
        failures.append("tracking stripping or fingerprint noise is not on by default")
    if (
        state["update"] != "Manual"
        or "does not update itself" not in state["updateDesc"]
    ):
        failures.append(f"the updater does not say plainly that it is off: {state}")


def _dotted_get(data: Mapping[str, Any], dotted: str, default: Any = None) -> Any:
    node: Any = data
    for part in dotted.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return default
        node = node[part]
    return node


def verify_doh_ech_preferences(
    local_state: Mapping[str, Any],
    profile_prefs: Mapping[str, Any] | None = None,
) -> list[str]:
    """Offline validator for Local State DoH + ECH settings and WebRTC default.

    Absence of an explicit pref override means Chromium's compiled-in default is
    active (Quad9 secure DoH, ssl.ech_enabled=true, WebRTC
    default_public_interface_only). Explicit overrides that weaken DoH or
    disable ECH are flagged.
    """
    problems: list[str] = []
    doh_mode = _dotted_get(local_state, "dns_over_https.mode")
    if doh_mode is not None and doh_mode != "secure":
        problems.append(f"DoH mode weakened from 'secure' to {doh_mode!r}")

    doh_templates = _dotted_get(local_state, "dns_over_https.templates")
    if doh_templates is not None and (
        not isinstance(doh_templates, str)
        or not doh_templates.strip().startswith("https://")
    ):
        problems.append(f"DoH templates must use HTTPS, got {doh_templates!r}")

    ech_enabled = _dotted_get(local_state, "ssl.ech_enabled")
    if ech_enabled is False:
        problems.append("Encrypted Client Hello (ssl.ech_enabled) is disabled")

    if profile_prefs is not None:
        webrtc = _dotted_get(profile_prefs, "webrtc.ip_handling_policy")
        if webrtc is not None and webrtc not in VALID_BORING_WEBRTC_POLICIES:
            problems.append(
                f"WebRTC IP handling policy {webrtc!r} weakens IP privacy"
            )
    return problems


def verify_doh_ech_source_defaults(core_dir: Path | None = None) -> list[str]:
    """Offline check of Boring Browser's DoH, WebRTC, and ReducedSystemInfo patches."""
    core = core_dir or Path(__file__).resolve().parents[1]
    patch_path = core / "patches" / "159" / "privacy-defaults.patch"
    if not patch_path.is_file():
        return [f"missing privacy-defaults.patch at {patch_path}"]
    text = patch_path.read_text(encoding="utf-8")
    problems: list[str] = []
    if "net::SecureDnsMode::kSecure" not in text:
        problems.append("privacy-defaults.patch does not set SecureDnsMode::kSecure")
    if DEFAULT_DOH_TEMPLATE not in text:
        problems.append(
            f"privacy-defaults.patch does not default DoH template to {DEFAULT_DOH_TEMPLATE}"
        )
    if "kWebRTCIPHandlingDefaultPublicInterfaceOnly" not in text:
        problems.append(
            "privacy-defaults.patch does not default WebRTC to DefaultPublicInterfaceOnly"
        )
    if "kReducedSystemInfo" not in text or "FEATURE_ENABLED_BY_DEFAULT" not in text:
        problems.append(
            "privacy-defaults.patch does not enable kReducedSystemInfo by default"
        )
    return problems


def check_doh_ech_config(profile, failures):
    """Verify DoH, ECH status, and WebRTC default on chrome://boring-protection."""
    source_problems = verify_doh_ech_source_defaults()
    failures.extend(source_problems)

    local_state_path = os.path.join(profile, "Local State")
    prefs_path = os.path.join(profile, "Default", "Preferences")
    local_state = {}
    profile_prefs = {}
    if os.path.isfile(local_state_path):
        with open(local_state_path, encoding="utf-8") as f:
            local_state = json.load(f)
    if os.path.isfile(prefs_path):
        with open(prefs_path, encoding="utf-8") as f:
            profile_prefs = json.load(f)
    failures.extend(verify_doh_ech_preferences(local_state, profile_prefs))

    with Browser(user_data_dir=profile) as b:
        b.get("chrome://boring-protection")
        wait_for(
            b,
            "return !!(document.getElementById('doh-ech-badge') && "
            "document.getElementById('doh-ech-status'))",
        )
        state = b.run(
            "var t = function(id) {"
            "  var n = document.getElementById(id); return n ? n.textContent : '';"
            "};"
            "return {"
            "  dohBadge: t('doh-ech-badge'),"
            "  dohServer: t('doh-ech-server'),"
            "  echStatus: t('doh-ech-status'),"
            "  webrtcDefault: !!(document.getElementById('webrtc-policy-default') && "
            "                    document.getElementById('webrtc-policy-default').checked)"
            "};"
        )
    print("DoH/ECH/WebRTC panel:", state)
    if "Quad9" not in state.get("dohBadge", ""):
        failures.append(f"DoH badge did not report Quad9 secure: {state}")
    if "Active" not in state.get("echStatus", ""):
        failures.append(f"ECH status did not report active: {state}")
    if not state.get("webrtcDefault"):
        failures.append(
            f"WebRTC policy did not default to Recommended (calls compatible): {state}"
        )


def choose_in_settings(b, name):
    """Makes `name` the default the way chrome://settings/search does."""
    b.get("chrome://settings/search")
    return b.run_async(
        "var name = arguments[0], done = arguments[arguments.length - 1];"
        "import('chrome://resources/js/cr.js').then(function(cr) {"
        "  return cr.sendWithPromise('getSearchEnginesList').then("
        "    function(lists) {"
        "      var all = [].concat.apply([], Object.values(lists));"
        "      var e = all.find(function(x) { return x.name === name; });"
        "      if (!e) return done('');"
        "      chrome.send('setDefaultSearchEngine', [e.id, 1, null]);"
        "      done(e.name);"
        "    });"
        "}).catch(function(err) { done('error: ' + err); });",
        [name],
    )


def search_engines(b):
    """The engines chrome://settings/search offers as defaults, and the one
    that is the default now."""
    b.get("chrome://settings/search")
    return b.run_async(
        "var done = arguments[arguments.length - 1];"
        "import('chrome://resources/js/cr.js').then(function(cr) {"
        "  return cr.sendWithPromise('getSearchEnginesList').then("
        "    function(lists) {"
        "      var all = [].concat.apply([], Object.values(lists));"
        "      var d = all.find(function(x) { return x.default; });"
        "      done({names: (lists.defaults || []).map(function(x) {"
        "              return x.name; }),"
        "            every: all.map(function(x) { return x.name; }),"
        "            current: d ? d.name : ''});"
        "    });"
        "}).catch(function(err) { done({names: [], current: 'error: ' + err}); });"
    )


def becomes_default(b, name, timeout=5):
    deadline = time.time() + timeout
    while True:
        current = search_engines(b)["current"]
        if current == name or time.time() > deadline:
            return current
        time.sleep(0.25)


def check_google(profile, failures):
    """Google is offered (google-search.patch) and choosing it in settings
    makes it the default. The new tab page has no search box any more
    (the address bar searches), so settings is where the choice shows."""
    with Browser(user_data_dir=profile) as b:
        state = search_engines(b)
        names = state["names"]
        print("default search engines offered:", names)
        if "Google" not in names:
            failures.append(f"Google is not offered: {names}")
            return
        # ungoogled-chromium's "No Search" leaves the address bar doing
        # nothing; google-search.patch puts Google in its place.
        if "No Search" in state.get("every", names):
            failures.append(f"settings offers No Search as a search engine: {state.get('every')}")
        # check_search may have left Google chosen in this profile; a fresh
        # profile's DuckDuckGo default is smoke_serp's check.
        if choose_in_settings(b, "DuckDuckGo") != "DuckDuckGo":
            failures.append("could not choose DuckDuckGo in settings")
            return
        chosen = choose_in_settings(b, "Google")
        print("chose in settings:", repr(chosen))
        if chosen != "Google":
            failures.append(f"could not choose Google in settings: {chosen!r}")
            return
        after = becomes_default(b, "Google")
        print(f"chose Google -> default is {after!r}")
        if after != "Google":
            failures.append("choosing Google in settings did not make it the default")


def check_search(profile, failures):
    """Settings lists the browser's search engines, choosing one makes it
    the default, and it is still the default in a new run."""
    with Browser(user_data_dir=profile) as b:
        state = search_engines(b)
        if len(state["names"]) < 2:
            failures.append(f"settings lists no search engines to choose from: {state}")
            return
        before = state["current"]
        other = next((n for n in state["names"] if n != before), "")
        chosen = choose_in_settings(b, other) if other else ""
        after = becomes_default(b, other) if chosen else ""
        print(f"search engines: {len(state['names'])}, {before!r} -> {after!r}")
        if not other or after != other:
            failures.append(f"choosing {other!r} did not change the search engine")
            return
    with Browser(user_data_dir=profile) as b:
        kept = search_engines(b)["current"]
        if kept != other:
            failures.append(f"the chosen search engine did not stay the default: {kept!r}")


def main():
    failures = []
    with tempfile.TemporaryDirectory() as root:
        profile = os.path.join(root, "profile")
        port_a, port_b = free_port(), free_port()
        servers = [serve("127.0.0.1", port_a), serve("localhost", port_b)]
        a = f"http://127.0.0.1:{port_a}"
        b_origin = f"http://localhost:{port_b}"
        try:
            check_protection(profile, failures)
            check_doh_ech_config(profile, failures)
            check_tracking(profile, a, b_origin, failures)
            check_fingerprint(profile, a, failures)
            check_search(profile, failures)
            check_google(profile, failures)
        finally:
            for server in servers:
                server.shutdown()

    for failure in failures:
        print("FAIL:", failure)
    if failures:
        return 1
    print(
        "PASS: privacy defaults, tracking stripping, "
        "fingerprint noise and search choice"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
