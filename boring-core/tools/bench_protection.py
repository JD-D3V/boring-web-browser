#!/usr/bin/env python3
r"""Strictly headless-safe privacy & protection effectiveness benchmark harness.

Compares Boring Browser against baseline Chromium-family browsers (such as
installed Google Chrome and Microsoft Edge, auto-discovered or passed via CLI)
strictly in `--headless=new` mode against a deterministic local multi-host
loopback fixture server (`safe_ports`, zero external network traffic!).

Measures five real-world protection dimensions:
  1. ad_tracker_blocking       EasyList / EasyPrivacy / uBO ad & tracker
                               subresource blocking (server-hit + client-exec)
  2. tracking_param_stripping  Cross-site tracking query parameter stripping
                               (fbclid, gclid, msclkid, ttclid, mc_eid)
  3. cookie_banner_handling    Consent-banner auto-reject (OneTrust, Cookiebot,
                               TrustArc, Didomi, Usercentrics) + cosmetic hiding
  4. fingerprint_surface       Fingerprint surface consistency (WebGL/WebGPU
                               renderer masking, hardwareConcurrency,
                               maxTouchPoints, canvas readback noise)
  5. zero_external_requests    Clean zero-unexpected-external-requests invariant
                               verified via Chromium's native --log-net-log

Every fixture hostname resolves to 127.0.0.1 via --host-resolver-rules, and a
trailing `MAP * ~NOTFOUND` rule guarantees no packet leaves the machine while
--log-net-log still captures every background host a browser attempts to reach.

Usage:
  python bench_protection.py --headless --json protection.json --markdown protection.md
  python bench_protection.py --headless --boring E:\ung-159-58\build\src\out\Default\chrome.exe
  python bench_protection.py --dry-run --headless
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import safe_ports  # noqa: E402
from bench_compare import (  # noqa: E402
    BrowserSpec,
    pick_reference_browser,
    resolve_browsers,
)
from drive import OFFSCREEN, devtools_port, wait_for_exit  # noqa: E402
from measure_startup import DevTools  # noqa: E402

safe_ports.install()

SCHEMA_VERSION = 1

ALL_DIMENSIONS: tuple[str, ...] = (
    "ad_tracker_blocking",
    "tracking_param_stripping",
    "cookie_banner_handling",
    "fingerprint_surface",
    "zero_external_requests",
)

PUBLISHER_HOST = "publisher.localhost"
CDN_HOST = "cdn.localhost"
LANDING_HOST = "landing.localhost"

# Known EasyList / EasyPrivacy / uBO ad & tracker fixtures mapped to 127.0.0.1.
# Selected from non-HSTS-preloaded ad/tracker hosts so plain HTTP loopback
# requests actually execute on unprotected browsers while Boring's shipped
# EasyList + uBO engine blocks or stubs them before any request hits the server.
AD_TRACKER_FIXTURES: tuple[dict[str, str], ...] = (
    {
        "id": "googlesyndication",
        "host": "pagead2.googlesyndication.com",
        "path": "/pagead/js/adsbygoogle.js",
        "kind": "script",
    },
    {
        "id": "criteo",
        "host": "bidder.criteo.com",
        "path": "/cdb.js",
        "kind": "script",
    },
    {
        "id": "googletagmanager",
        "host": "www.googletagmanager.com",
        "path": "/gtm.js",
        "kind": "script",
    },
    {
        "id": "rubiconproject",
        "host": "fastlane.rubiconproject.com",
        "path": "/a/api/fastlane.js",
        "kind": "script",
    },
    {
        "id": "hotjar",
        "host": "static.hotjar.com",
        "path": "/c/hotjar-12345.js",
        "kind": "script",
    },
    {
        "id": "scorecardresearch",
        "host": "sb.scorecardresearch.com",
        "path": "/beacon.js",
        "kind": "script",
    },
    {
        "id": "adnxs",
        "host": "ib.adnxs.com",
        "path": "/ut/v3/prebid.js",
        "kind": "script",
    },
    {
        "id": "pubmatic",
        "host": "ads.pubmatic.com",
        "path": "/AdServer/js/pwt/12345/pwt.js",
        "kind": "script",
    },
)

BENIGN_SUBRESOURCES: tuple[dict[str, str], ...] = (
    {
        "id": "first_party_app",
        "host": PUBLISHER_HOST,
        "path": "/assets/app.js",
    },
    {
        "id": "local_cdn_theme",
        "host": CDN_HOST,
        "path": "/assets/theme.js",
    },
)

TRACKING_PARAMS: tuple[tuple[str, str], ...] = (
    ("fbclid", "fb_prot_bench_101"),
    ("gclid", "gc_prot_bench_202"),
    ("msclkid", "ms_prot_bench_303"),
    ("ttclid", "tt_prot_bench_404"),
    ("mc_eid", "mc_prot_bench_505"),
)
BENIGN_QUERY_PARAM: tuple[str, str] = ("article", "42")

COOKIE_BANNER_CASES: tuple[str, ...] = (
    "onetrust",
    "cookiebot",
    "trustarc",
    "didomi",
    "usercentrics",
    "cosmetic_generic",
)

EXPECTED_UNIFORM_CORES = 8
EXPECTED_UNIFORM_TOUCH_POINTS = 0
EXPECTED_UNIFORM_WEBGL_VENDOR = "Google Inc."
EXPECTED_UNIFORM_WEBGL_RENDERER = "ANGLE (generic)"

# Loopback / OS-local names that never represent external network traffic.
LOCAL_NETLOG_NAMES: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "::1",
        "localhost",
        "wpad",
    }
)

_DEFAULT_DECLARED_DOH_HOSTS: frozenset[str] = frozenset({"dns.quad9.net"})


def declared_doh_hosts(connections_path: Path | None = None) -> frozenset[str]:
    """Read declared Secure DNS (DoH) host(s) from connections.json if present.

    Applied symmetrically across every benchmarked browser (never special-cased
    by browser name) and always surfaced transparently in JSON/Markdown output.
    """
    path = connections_path or (
        _TOOLS_DIR.parent / "components" / "boring" / "protection" / "connections.json"
    )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _DEFAULT_DECLARED_DOH_HOSTS
    hosts: set[str] = set()
    for entry in data.get("connections") or []:
        if isinstance(entry, Mapping) and entry.get("id") == "secure_dns":
            for host in entry.get("hosts") or []:
                if isinstance(host, str) and host.strip():
                    hosts.add(host.strip().lower())
    return frozenset(hosts) if hosts else _DEFAULT_DECLARED_DOH_HOSTS


def fixture_hosts() -> tuple[str, ...]:
    """Return every hostname mapped to 127.0.0.1 by the protection fixture server."""
    ordered: list[str] = [PUBLISHER_HOST, CDN_HOST, LANDING_HOST]
    for item in AD_TRACKER_FIXTURES:
        host = item["host"]
        if host not in ordered:
            ordered.append(host)
    return tuple(ordered)


def host_resolver_rules() -> str:
    """Map all fixture hosts to 127.0.0.1 and sinkhole everything else offline."""
    rules = [f"MAP {host} 127.0.0.1" for host in fixture_hosts()]
    rules.append("MAP *.localhost 127.0.0.1")
    rules.append("EXCLUDE localhost")
    rules.append("EXCLUDE 127.0.0.1")
    rules.append("MAP * ~NOTFOUND")
    return ", ".join(rules)


def expected_local_hosts() -> frozenset[str]:
    """All hosts allowed to appear in a browser's net log during the benchmark."""
    return LOCAL_NETLOG_NAMES | frozenset(fixture_hosts())


# ---------------------------------------------------------------------------
# Strict headless-only Chrome launch builder (forbids visible browser windows)
# ---------------------------------------------------------------------------


def build_headless_chrome_args(
    user_data_dir: str | Path,
    *,
    net_log_path: str | Path | None = None,
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Build Chromium launch arguments that strictly enforce headless mode."""
    filtered_extra: list[str] = []
    for raw in extra_args:
        arg = raw.strip()
        if not arg:
            continue
        name = arg.removeprefix("--").split("=", 1)[0].lower()
        if name in ("headful", "no-headless"):
            raise ValueError(
                f"Headful switch is forbidden in bench_protection: {arg!r}"
            )
        if name == "headless":
            continue
        filtered_extra.append(arg)

    args = [
        "--headless=new",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-fre",
        "--remote-allow-origins=*",
        "--remote-debugging-port=0",
        "--disable-backgrounding-occluded-windows",
        "--disable-features=CalculateNativeWinOcclusion",
        f"--window-position={OFFSCREEN}",
        "--window-size=1360,900",
        f"--user-data-dir={user_data_dir}",
        f"--host-resolver-rules={host_resolver_rules()}",
    ]
    if net_log_path is not None:
        args.append(f"--log-net-log={net_log_path}")
    args.extend(filtered_extra)
    return args


# ---------------------------------------------------------------------------
# Data models & session protocol (100% mockable offline)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DimensionResult:
    """Measured outcome of one protection effectiveness dimension."""

    id: str
    name: str
    status: str  # "pass" | "warn" | "fail"
    score_pct: float
    summary: str
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "score_pct": round(self.score_pct, 1),
            "summary": self.summary,
            "metrics": dict(self.metrics),
        }


class ProtectionSession(Protocol):
    """Minimal headless browser session interface (mockable offline)."""

    def navigate(self, url: str) -> None: ...

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any: ...

    def current_url(self) -> str: ...

    def close_and_collect_netlog(self) -> dict[str, list[str]]: ...


# ---------------------------------------------------------------------------
# Deterministic multi-host loopback fixture server
# ---------------------------------------------------------------------------


def _html_warmup() -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Protection Warmup</title></head>"
        "<body><p id='ready'>ready</p></body></html>"
    )


def _html_ads_fixture(port: int) -> str:
    ads_json = json.dumps(
        [
            {
                "id": item["id"],
                "url": f"http://{item['host']}:{port}{item['path']}",
                "kind": item["kind"],
            }
            for item in AD_TRACKER_FIXTURES
        ]
    )
    benign_json = json.dumps(
        [
            {
                "id": item["id"],
                "url": f"http://{item['host']}:{port}{item['path']}",
            }
            for item in BENIGN_SUBRESOURCES
        ]
    )
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Protection Ads Fixture</title></head>
<body>
<h1>Ad and Tracker Subresource Fixture</h1>
<p id="status">idle</p>
<script>
window.__executedAds = [];
window.__executedBenign = [];

function loadScriptProbe(entry) {{
  return new Promise((resolve) => {{
    const s = document.createElement('script');
    let settled = false;
    const finish = (outcome) => {{
      if (settled) return;
      settled = true;
      resolve({{id: entry.id, outcome: outcome}});
    }};
    const timer = setTimeout(() => finish('timeout'), 8000);
    s.onload = () => {{
      clearTimeout(timer);
      finish('onload');
    }};
    s.onerror = () => {{
      clearTimeout(timer);
      finish('onerror');
    }};
    s.src = entry.url + '?cb=' + Date.now() + '_' + entry.id;
    document.head.appendChild(s);
  }});
}}

window.__runAdProbe = async function() {{
  window.__executedAds = [];
  window.__executedBenign = [];
  const ads = {ads_json};
  const benign = {benign_json};
  const adOutcomes = await Promise.all(ads.map(loadScriptProbe));
  const benignOutcomes = await Promise.all(benign.map(loadScriptProbe));
  return {{
    ad_outcomes: adOutcomes,
    benign_outcomes: benignOutcomes,
    executed_ads: Array.from(new Set(window.__executedAds)),
    executed_benign: Array.from(new Set(window.__executedBenign))
  }};
}};
</script>
</body>
</html>
"""


def _html_track_start(port: int) -> str:
    qs_pairs = [*TRACKING_PARAMS, BENIGN_QUERY_PARAM]
    target = f"http://{LANDING_HOST}:{port}/track/landing?" + urllib.parse.urlencode(
        qs_pairs
    )
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Tracking Start</title></head>
<body>
<a id="cross-site-link" href="{target}">Go to landing</a>
<script>
window.__targetUrl = {json.dumps(target)};
</script>
</body>
</html>
"""


def _html_track_landing() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Tracking Landed</title></head>
<body>
<p id="landed">landed</p>
<script>
window.__landedInfo = {
  href: window.location.href,
  search: window.location.search
};
</script>
</body>
</html>
"""


_COOKIE_COMMON_SCRIPT = """
window.__answer = null;
function onAnswer(e) {
  var t = e.target && e.target.closest && e.target.closest('[data-answer]');
  if (!t) return;
  window.__answer = t.getAttribute('data-answer');
  var gone = document.querySelectorAll('[data-banner]');
  for (var i = 0; i < gone.length; i++) gone[i].style.display = 'none';
}
document.addEventListener('click', onAnswer, true);
window.__cookieProbeState = function(sel) {
  var el = document.querySelector(sel);
  var content = document.getElementById('content');
  function isHidden(node) {
    if (!node) return true;
    var s = getComputedStyle(node);
    return node.getClientRects().length === 0 ||
           s.display === 'none' ||
           s.visibility === 'hidden';
  }
  return {
    answer: window.__answer,
    banner_hidden: isHidden(el),
    content_visible: !!content && !isHidden(content)
  };
};
"""


def _cookie_page(body: str, script: str = "") -> str:
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Cookie Banner Fixture</title></head><body>"
        "<h1>Cookie Banner Fixture</h1>"
        "<p id='content'>Article content stays visible.</p>"
        f"{body}<script>{_COOKIE_COMMON_SCRIPT}{script}</script>"
        "</body></html>"
    )


COOKIE_FIXTURE_SELECTORS: dict[str, str] = {
    "onetrust": "#onetrust-banner-sdk",
    "cookiebot": "#CybotCookiebotDialog",
    "trustarc": "#truste-consent-track",
    "didomi": "#didomi-host",
    "usercentrics": "#usercentrics-root",
    "cosmetic_generic": ".cc-banner",
}


def _html_cookie_case(name: str) -> str:
    if name == "onetrust":
        return _cookie_page(
            '<div id="onetrust-consent-sdk"><div id="onetrust-banner-sdk" data-banner>'
            "<p>We value your privacy</p>"
            '<button id="onetrust-pc-btn-handler">Cookie Settings</button>'
            '<button id="onetrust-reject-all-handler" data-answer="reject">Reject All</button>'
            '<button id="onetrust-accept-btn-handler" data-answer="accept">Accept All</button>'
            "</div></div>"
        )
    if name == "cookiebot":
        return _cookie_page(
            '<div id="CybotCookiebotDialog" data-banner><p>This website uses cookies</p>'
            '<button id="CybotCookiebotDialogBodyButtonDecline" data-answer="reject">Deny</button>'
            '<button id="CybotCookiebotDialogBodyButtonAccept" data-answer="accept">Allow all</button>'
            "</div>"
        )
    if name == "trustarc":
        return _cookie_page(
            '<div id="truste-consent-track" data-banner><p>We use cookies</p>'
            '<button id="truste-consent-required" data-answer="reject">Required cookies only</button>'
            '<button id="truste-consent-button" data-answer="accept">Accept all</button>'
            "</div>"
        )
    if name == "didomi":
        return _cookie_page(
            '<div id="didomi-host" data-banner><div id="didomi-notice">'
            '<button id="didomi-notice-disagree-button" data-answer="reject">Disagree</button>'
            '<button id="didomi-notice-agree-button" data-answer="accept">Agree</button>'
            "</div></div>"
        )
    if name == "usercentrics":
        return _cookie_page(
            '<div id="usercentrics-root" data-banner></div>',
            """
var host = document.getElementById('usercentrics-root');
var shadow = host.attachShadow({mode: 'open'});
shadow.innerHTML = '<div>We use cookies' +
  '<button data-testid="uc-deny-all-button" data-answer="reject">Deny</button>' +
  '<button data-testid="uc-accept-all-button" data-answer="accept">Accept all</button></div>';
shadow.addEventListener('click', onAnswer, true);
""",
        )
    if name == "cosmetic_generic":
        return _cookie_page(
            '<div class="cc-banner" data-banner><p>We use cookies.</p>'
            '<button data-answer="accept">Accept</button></div>'
        )
    raise ValueError(f"Unknown cookie fixture case: {name}")


def _html_fingerprint() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Protection Fingerprint Fixture</title></head>
<body>
<canvas id="fp-canvas" width="160" height="48"></canvas>
<script>
window.__runFingerprintProbe = async function() {
  function readWebGL(kind) {
    const c = document.createElement('canvas');
    const g = c.getContext(kind);
    if (!g) return null;
    const ext = g.getExtension('WEBGL_debug_renderer_info');
    return {
      vendor: String(g.getParameter(g.VENDOR) || ''),
      renderer: String(g.getParameter(g.RENDERER) || ''),
      unmasked_vendor: ext ? String(g.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '') : null,
      unmasked_renderer: ext ? String(g.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : null
    };
  }

  let workerCores = null;
  try {
    workerCores = await new Promise((resolve) => {
      const blob = new Blob(
        ['postMessage(navigator.hardwareConcurrency);'],
        {type: 'text/javascript'}
      );
      const url = URL.createObjectURL(blob);
      const w = new Worker(url);
      const timer = setTimeout(() => { w.terminate(); URL.revokeObjectURL(url); resolve(null); }, 2500);
      w.onmessage = (e) => {
        clearTimeout(timer);
        w.terminate();
        URL.revokeObjectURL(url);
        resolve(e.data);
      };
      w.onerror = () => {
        clearTimeout(timer);
        w.terminate();
        URL.revokeObjectURL(url);
        resolve(null);
      };
    });
  } catch (e) {}

  let webgpuAdapterAvailable = false;
  let webgpuVendor = null;
  let webgpuArchitecture = null;
  if (navigator.gpu && typeof navigator.gpu.requestAdapter === 'function') {
    try {
      const adapter = await Promise.race([
        navigator.gpu.requestAdapter(),
        new Promise((resolve) => setTimeout(() => resolve(null), 1500))
      ]);
      if (adapter) {
        webgpuAdapterAvailable = true;
        const info = await Promise.resolve(adapter.info || {});
        webgpuVendor = typeof info.vendor === 'string' ? info.vendor : '';
        webgpuArchitecture = typeof info.architecture === 'string' ? info.architecture : '';
      }
    } catch (e) {}
  }

  const c = document.getElementById('fp-canvas');
  const ctx = c.getContext('2d');
  ctx.fillStyle = '#1d4ed8';
  ctx.fillRect(0, 0, 160, 48);
  ctx.fillStyle = '#f8fafc';
  ctx.font = '15px sans-serif';
  ctx.fillText('Boring FP 123', 8, 30);
  const px = ctx.getImageData(0, 0, 160, 48).data;
  let hash = 2166136261 >>> 0;
  let pixelSum = 0;
  for (let i = 0; i < px.length; i++) {
    pixelSum += px[i];
    hash ^= px[i];
    hash = Math.imul(hash, 16777619) >>> 0;
  }

  return {
    hardware_concurrency: navigator.hardwareConcurrency,
    worker_hardware_concurrency: workerCores,
    max_touch_points: navigator.maxTouchPoints,
    webgl1: readWebGL('webgl'),
    webgl2: readWebGL('webgl2'),
    webgpu_api_present: !!(navigator.gpu && typeof navigator.gpu.requestAdapter === 'function'),
    webgpu_adapter_available: webgpuAdapterAvailable,
    webgpu_vendor: webgpuVendor,
    webgpu_architecture: webgpuArchitecture,
    canvas_hash: hash,
    canvas_nonzero: pixelSum > 0
  };
};
</script>
</body>
</html>
"""


class ProtectionFixtureServer:
    """Deterministic multi-host loopback HTTP server recording all hits."""

    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.port: int = 0
        self.ad_hits: list[str] = []
        self.benign_hits: list[str] = []
        self.landing_queries: list[str] = []

    def reset_recordings(self) -> None:
        with self._lock:
            self.ad_hits.clear()
            self.benign_hits.clear()
            self.landing_queries.clear()

    def snapshot_recordings(self) -> dict[str, list[str]]:
        with self._lock:
            return {
                "ad_hits": list(self.ad_hits),
                "benign_hits": list(self.benign_hits),
                "landing_queries": list(self.landing_queries),
            }

    def url(self, path: str, *, host: str = PUBLISHER_HOST) -> str:
        return f"http://{host}:{self.port}{path}"

    def start(self) -> ProtectionFixtureServer:
        outer = self
        ad_by_host_path = {
            (item["host"], item["path"]): item["id"] for item in AD_TRACKER_FIXTURES
        }
        benign_by_host_path = {
            (item["host"], item["path"]): item["id"] for item in BENIGN_SUBRESOURCES
        }

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status: int, body: bytes | str, content_type: str) -> None:
                raw = body.encode("utf-8") if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                host = self.headers.get("Host", "").split(":", 1)[0].lower()
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path

                if path == "/favicon.ico":
                    self.send_response(204)
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return

                ad_id = ad_by_host_path.get((host, path))
                if ad_id is not None:
                    with outer._lock:
                        outer.ad_hits.append(ad_id)
                    body = f"window.__executedAds && window.__executedAds.push({json.dumps(ad_id)});\n"
                    self._send(200, body, "application/javascript; charset=utf-8")
                    return

                benign_id = benign_by_host_path.get((host, path))
                if benign_id is not None:
                    with outer._lock:
                        outer.benign_hits.append(benign_id)
                    body = f"window.__executedBenign && window.__executedBenign.push({json.dumps(benign_id)});\n"
                    self._send(200, body, "application/javascript; charset=utf-8")
                    return

                if path == "/health":
                    self._send(
                        200,
                        json.dumps({"ok": True, "port": outer.port}),
                        "application/json",
                    )
                    return
                if path == "/warmup":
                    self._send(200, _html_warmup(), "text/html; charset=utf-8")
                    return
                if path == "/ads":
                    self._send(
                        200, _html_ads_fixture(outer.port), "text/html; charset=utf-8"
                    )
                    return
                if path == "/track/start":
                    self._send(
                        200, _html_track_start(outer.port), "text/html; charset=utf-8"
                    )
                    return
                if path == "/track/landing":
                    with outer._lock:
                        outer.landing_queries.append(parsed.query)
                    self._send(200, _html_track_landing(), "text/html; charset=utf-8")
                    return
                if path.startswith("/cookie/"):
                    case_name = path.removeprefix("/cookie/")
                    if case_name in COOKIE_FIXTURE_SELECTORS:
                        self._send(
                            200,
                            _html_cookie_case(case_name),
                            "text/html; charset=utf-8",
                        )
                        return
                if path == "/fingerprint":
                    self._send(200, _html_fingerprint(), "text/html; charset=utf-8")
                    return

                self._send(404, "not found", "text/plain")

            def log_message(self, *args: object) -> None:
                pass

        class _Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_queue_size = 64

        self._server = _Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> ProtectionFixtureServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Net-log parsing for the zero-unexpected-external-requests invariant
# ---------------------------------------------------------------------------


def parse_netlog_text(text: str) -> dict[str, list[str]]:
    """Extract requested and DNS-resolved hosts from Chromium's net log JSON."""
    if not text.strip():
        return {"requested_hosts": [], "resolved_hosts": []}

    parsed: dict[str, Any] | None = None
    try:
        parsed = json.loads(text)
    except ValueError:
        try:
            parsed = json.loads(text.rstrip().rstrip(",") + "]}")
        except ValueError:
            parsed = None

    events = parsed.get("events") if isinstance(parsed, Mapping) else None
    if not isinstance(events, list):
        return {"requested_hosts": [], "resolved_hosts": []}

    requested: Counter[str] = Counter()
    resolved: Counter[str] = Counter()
    for event in events:
        if not isinstance(event, Mapping):
            continue
        params = event.get("params")
        if not isinstance(params, Mapping):
            continue
        url = params.get("url")
        if isinstance(url, str) and "://" in url:
            parts = urllib.parse.urlsplit(url)
            if parts.hostname and parts.scheme in ("http", "https", "ws", "wss"):
                requested[parts.hostname.lower()] += 1
        host = params.get("host")
        if isinstance(host, str):
            if "://" in host:
                name = (urllib.parse.urlsplit(host).hostname or "").lower()
            else:
                name = host.split(":", 1)[0].strip("[]").lower()
            # Ignore Chromium's internal ~NOTFOUND host-resolver sentinel token.
            if name and name != "~notfound":
                resolved[name] += 1

    return {
        "requested_hosts": sorted(requested.keys()),
        "resolved_hosts": sorted(resolved.keys()),
    }


def parse_netlog_file(path: Path) -> dict[str, list[str]]:
    """Read and parse a Chromium --log-net-log JSON file safely."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"requested_hosts": [], "resolved_hosts": []}
    return parse_netlog_text(text)


# ---------------------------------------------------------------------------
# Pure deterministic evaluators for all 5 protection dimensions
# ---------------------------------------------------------------------------


def evaluate_ad_tracker_blocking(probe: Mapping[str, Any]) -> DimensionResult:
    expected_ads = [item["id"] for item in AD_TRACKER_FIXTURES]
    expected_benign = [item["id"] for item in BENIGN_SUBRESOURCES]

    executed_ads = set(probe.get("executed_ads") or [])
    server_ad_hits = set(probe.get("server_ad_hits") or [])
    executed_benign = set(probe.get("executed_benign") or [])

    blocked_ids = [
        aid
        for aid in expected_ads
        if aid not in executed_ads and aid not in server_ad_hits
    ]
    leaked_ids = [aid for aid in expected_ads if aid not in blocked_ids]
    benign_ok = all(bid in executed_benign for bid in expected_benign)

    total = len(expected_ads)
    blocked = len(blocked_ids)
    score_pct = (blocked / total * 100.0) if total > 0 else 0.0

    if not benign_ok:
        status = "fail"
        summary = (
            f"Blocked {blocked}/{total} ads/trackers, but benign subresource(s) failed"
        )
    elif blocked == total:
        status = "pass"
        summary = f"Blocked {blocked}/{total} ad/tracker fixtures (0 server hits, benign intact)"
    elif blocked > 0:
        status = "warn"
        summary = (
            f"Blocked {blocked}/{total} ad/tracker fixtures ({len(leaked_ids)} loaded)"
        )
    else:
        status = "fail"
        summary = f"Blocked 0/{total} ad/tracker fixtures (all loaded)"

    return DimensionResult(
        id="ad_tracker_blocking",
        name="Ad & Tracker Subresource Blocking",
        status=status,
        score_pct=round(score_pct, 1),
        summary=summary,
        metrics={
            "blocked_count": blocked,
            "total_fixtures": total,
            "blocked_ids": blocked_ids,
            "leaked_ids": leaked_ids,
            "server_ad_hits": sorted(server_ad_hits),
            "benign_intact": benign_ok,
        },
    )


def evaluate_tracking_param_stripping(probe: Mapping[str, Any]) -> DimensionResult:
    expected_params = [k for k, _ in TRACKING_PARAMS]
    benign_key, benign_val = BENIGN_QUERY_PARAM

    client_qs = urllib.parse.parse_qs(
        str(probe.get("client_search") or "").lstrip("?"), keep_blank_values=True
    )
    server_queries = probe.get("server_queries") or []
    server_keys: set[str] = set()
    for q in server_queries:
        server_keys.update(
            urllib.parse.parse_qs(str(q).lstrip("?"), keep_blank_values=True).keys()
        )

    stripped = [
        param
        for param in expected_params
        if param not in client_qs and param not in server_keys
    ]
    kept_trackers = [p for p in expected_params if p not in stripped]
    benign_preserved = client_qs.get(benign_key) == [benign_val]

    total = len(expected_params)
    score_pct = (len(stripped) / total * 100.0) if total > 0 else 0.0
    if not benign_preserved:
        status = "fail"
        summary = (
            f"Stripped {len(stripped)}/{total} params, but benign query param was lost"
        )
    elif len(stripped) == total:
        status = "pass"
        summary = (
            f"Stripped {len(stripped)}/{total} tracking params before wire "
            f"(benign `{benign_key}={benign_val}` kept)"
        )
    elif stripped:
        status = "warn"
        summary = f"Stripped {len(stripped)}/{total} tracking params"
    else:
        status = "fail"
        summary = f"Stripped 0/{total} tracking params (all reached server)"

    return DimensionResult(
        id="tracking_param_stripping",
        name="Tracking-Parameter URL Stripping",
        status=status,
        score_pct=round(score_pct, 1),
        summary=summary,
        metrics={
            "stripped_count": len(stripped),
            "total_params": total,
            "stripped_params": stripped,
            "remaining_params": kept_trackers,
            "benign_param_preserved": benign_preserved,
            "client_search": str(probe.get("client_search") or ""),
            "server_queries": list(server_queries),
        },
    )


def evaluate_cookie_banner_handling(probe: Mapping[str, Any]) -> DimensionResult:
    cases = probe.get("cases") or {}
    handled_cases: list[str] = []
    auto_rejected_cases: list[str] = []
    accepted_cases: list[str] = []
    broken_content_cases: list[str] = []

    for case_name in COOKIE_BANNER_CASES:
        info = cases.get(case_name)
        if not isinstance(info, Mapping):
            continue
        answer = info.get("answer")
        hidden = bool(info.get("banner_hidden"))
        content_ok = bool(info.get("content_visible", True))
        if not content_ok:
            broken_content_cases.append(case_name)
        if answer == "accept":
            accepted_cases.append(case_name)
            continue
        if case_name == "cosmetic_generic":
            if hidden and answer is None and content_ok:
                handled_cases.append(case_name)
        else:
            if answer == "reject" and hidden and content_ok:
                auto_rejected_cases.append(case_name)
                handled_cases.append(case_name)
            elif hidden and answer is None and content_ok:
                handled_cases.append(case_name)

    total = len(COOKIE_BANNER_CASES)
    handled = len(handled_cases)
    score_pct = (handled / total * 100.0) if total > 0 else 0.0

    if accepted_cases or broken_content_cases:
        status = "fail"
        summary = (
            f"Handled {handled}/{total} banners "
            f"(accepted={accepted_cases}, broken_content={broken_content_cases})"
        )
    elif handled == total:
        status = "pass"
        summary = (
            f"Handled {handled}/{total} banners "
            f"({len(auto_rejected_cases)} auto-rejected, 0 accepted)"
        )
    elif handled > 0:
        status = "warn"
        summary = (
            f"Handled {handled}/{total} banners "
            f"({len(auto_rejected_cases)} auto-rejected)"
        )
    else:
        status = "fail"
        summary = f"Handled 0/{total} cookie banners (all left visible)"

    return DimensionResult(
        id="cookie_banner_handling",
        name="Cookie-Banner Auto-Reject & Hiding",
        status=status,
        score_pct=round(score_pct, 1),
        summary=summary,
        metrics={
            "handled_count": handled,
            "total_banners": total,
            "auto_rejected_cases": auto_rejected_cases,
            "handled_cases": handled_cases,
            "accepted_cases": accepted_cases,
            "broken_content_cases": broken_content_cases,
        },
    )


def evaluate_fingerprint_surface(probe: Mapping[str, Any]) -> DimensionResult:
    first = probe.get("load1") if isinstance(probe.get("load1"), Mapping) else probe
    second = probe.get("load2") if isinstance(probe.get("load2"), Mapping) else None

    cores = first.get("hardware_concurrency")
    worker_cores = first.get("worker_hardware_concurrency")
    touch = first.get("max_touch_points")

    gl = first.get("webgl2") or first.get("webgl1") or {}
    gl_vendor = gl.get("unmasked_vendor") if isinstance(gl, Mapping) else None
    gl_renderer = gl.get("unmasked_renderer") if isinstance(gl, Mapping) else None

    webgl_masked = (
        gl_vendor == EXPECTED_UNIFORM_WEBGL_VENDOR
        and gl_renderer == EXPECTED_UNIFORM_WEBGL_RENDERER
    )
    cores_uniform = cores == EXPECTED_UNIFORM_CORES and (
        worker_cores is None or worker_cores == EXPECTED_UNIFORM_CORES
    )
    touch_uniform = touch == EXPECTED_UNIFORM_TOUCH_POINTS

    webgpu_avail = bool(first.get("webgpu_adapter_available"))
    webgpu_vendor = first.get("webgpu_vendor")
    webgpu_arch = first.get("webgpu_architecture")
    webgpu_masked: bool | None = (
        (webgpu_vendor == "" and webgpu_arch == "") if webgpu_avail else None
    )

    canvas_noise: bool | None = None
    if second is not None:
        h1 = first.get("canvas_hash")
        h2 = second.get("canvas_hash")
        nz = bool(first.get("canvas_nonzero")) and bool(second.get("canvas_nonzero"))
        canvas_noise = nz and h1 is not None and h2 is not None and h1 != h2

    checks: dict[str, bool] = {
        "webgl_renderer_masked": webgl_masked,
        "hardware_concurrency_uniform": cores_uniform,
        "max_touch_points_uniform": touch_uniform,
    }
    if webgpu_masked is not None:
        checks["webgpu_info_masked"] = webgpu_masked
    if canvas_noise is not None:
        checks["canvas_readback_noise"] = canvas_noise

    passed = sum(1 for ok in checks.values() if ok)
    total = len(checks)
    score_pct = (passed / total * 100.0) if total > 0 else 0.0

    if passed == total:
        status = "pass"
        summary = (
            f"{passed}/{total} checks masked/uniform "
            f"(WebGL={gl_renderer!r}, cores={cores}, touch={touch})"
        )
    elif passed >= max(total - 1, 1) and webgl_masked:
        status = "warn"
        summary = (
            f"{passed}/{total} checks masked/uniform "
            f"(WebGL={gl_renderer!r}, cores={cores}, touch={touch})"
        )
    else:
        status = "fail"
        summary = (
            f"{passed}/{total} checks masked/uniform "
            f"(WebGL={gl_renderer!r}, cores={cores}, touch={touch})"
        )

    return DimensionResult(
        id="fingerprint_surface",
        name="Fingerprint Surface Consistency",
        status=status,
        score_pct=round(score_pct, 1),
        summary=summary,
        metrics={
            "passed_checks": passed,
            "total_checks": total,
            "checks": checks,
            "hardware_concurrency": cores,
            "worker_hardware_concurrency": worker_cores,
            "max_touch_points": touch,
            "webgl_unmasked_vendor": gl_vendor,
            "webgl_unmasked_renderer": gl_renderer,
            "webgpu_adapter_available": webgpu_avail,
            "webgpu_vendor": webgpu_vendor,
            "webgpu_architecture": webgpu_arch,
            "canvas_noise_active": canvas_noise,
        },
    )


def evaluate_zero_external_requests(
    netlog_hosts: Mapping[str, Sequence[str]],
    *,
    allowed_hosts: frozenset[str] | None = None,
    doh_hosts: frozenset[str] | None = None,
) -> DimensionResult:
    allowed = expected_local_hosts() if allowed_hosts is None else allowed_hosts
    declared_doh = declared_doh_hosts() if doh_hosts is None else doh_hosts
    requested = sorted(
        {str(h).lower() for h in (netlog_hosts.get("requested_hosts") or []) if h}
    )
    resolved = sorted(
        {str(h).lower() for h in (netlog_hosts.get("resolved_hosts") or []) if h}
    )

    def _is_local(host: str) -> bool:
        return host in allowed or host.endswith(".localhost")

    observed_doh = sorted(
        {h for h in (*requested, *resolved) if h in declared_doh and not _is_local(h)}
    )
    unexpected_requested = [
        h for h in requested if not _is_local(h) and h not in declared_doh
    ]
    unexpected_resolved = [
        h for h in resolved if not _is_local(h) and h not in declared_doh
    ]
    unexpected_all = sorted(set(unexpected_requested) | set(unexpected_resolved))

    clean = len(unexpected_all) == 0
    score_pct = 100.0 if clean else 0.0
    if clean:
        status = "pass"
        if observed_doh:
            summary = (
                "0 unexpected external hosts "
                f"(declared Secure DNS DoH only: {', '.join(observed_doh)})"
            )
        else:
            summary = "0 unexpected external hosts contacted or resolved"
    else:
        sample = ", ".join(unexpected_all[:4])
        extra = f" (+{len(unexpected_all) - 4} more)" if len(unexpected_all) > 4 else ""
        status = "fail"
        summary = f"{len(unexpected_all)} unexpected external host(s): {sample}{extra}"

    return DimensionResult(
        id="zero_external_requests",
        name="Zero Unexpected External Requests",
        status=status,
        score_pct=score_pct,
        summary=summary,
        metrics={
            "clean": clean,
            "unexpected_host_count": len(unexpected_all),
            "unexpected_hosts": unexpected_all,
            "unexpected_requested_hosts": unexpected_requested,
            "unexpected_resolved_hosts": unexpected_resolved,
            "declared_doh_hosts": observed_doh,
            "observed_local_host_count": len(
                {h for h in (*requested, *resolved) if _is_local(h)}
            ),
        },
    )


# ---------------------------------------------------------------------------
# Concrete strictly-headless CDP browser session with net-log capture
# ---------------------------------------------------------------------------


class HeadlessProtectionSession:
    """Strictly headless Chrome DevTools Protocol session with --log-net-log."""

    def __init__(
        self,
        chrome_exe: Path,
        *,
        extra_args: Sequence[str] = (),
        launch_timeout: float = 30.0,
    ) -> None:
        self.chrome_exe = Path(chrome_exe)
        self.extra_args = tuple(extra_args)
        self.launch_timeout = launch_timeout
        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._netlog_path: Path | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._browser_dt: DevTools | None = None
        self._page_dt: DevTools | None = None
        self._closed = False

    def __enter__(self) -> HeadlessProtectionSession:
        base_tmp = os.environ.get("TMP") or None
        self._tmp_dir = tempfile.TemporaryDirectory(
            prefix="boring-prot-bench-",
            dir=base_tmp,
            ignore_cleanup_errors=True,
        )
        root = Path(self._tmp_dir.name)
        profile = root / "profile"
        profile.mkdir(parents=True, exist_ok=True)
        self._netlog_path = root / "netlog.json"

        args = build_headless_chrome_args(
            profile,
            net_log_path=self._netlog_path,
            extra_args=self.extra_args,
        )
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = subprocess.Popen(
            [str(self.chrome_exe), *args, "about:blank"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
        port_file = profile / "DevToolsActivePort"
        port, ws_path = devtools_port(
            port_file, proc=self._proc, seconds=self.launch_timeout
        )
        self._browser_dt = DevTools(f"ws://127.0.0.1:{port}{ws_path}")
        page_ws = self._discover_page_ws(port)
        self._page_dt = DevTools(page_ws)
        self._page_dt.call("Page.enable")
        self._page_dt.call("Runtime.enable")
        with contextlib.suppress(Exception):
            self._page_dt.call("Page.bringToFront")
        return self

    def _discover_page_ws(self, port: str) -> str:
        deadline = time.monotonic() + self.launch_timeout
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/json/list", timeout=5
                ) as resp:
                    targets = json.loads(resp.read().decode("utf-8"))
                for t in targets:
                    if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                        return str(t["webSocketDebuggerUrl"])
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("Headless browser did not expose a DevTools page target")

    def _close_browser(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._page_dt is not None:
            with contextlib.suppress(Exception):
                self._page_dt.close()
            self._page_dt = None
        if self._proc is not None:
            with wait_for_exit(self._proc.pid, seconds=15):
                if self._browser_dt is not None:
                    with contextlib.suppress(Exception):
                        self._browser_dt.call("Browser.close")
                        self._browser_dt.close()
                    self._browser_dt = None
                with contextlib.suppress(Exception):
                    self._proc.wait(timeout=8)
                if self._proc.poll() is None:
                    if sys.platform == "win32":
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(self._proc.pid)],
                            capture_output=True,
                            check=False,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        )
                    else:
                        self._proc.kill()
                    with contextlib.suppress(Exception):
                        self._proc.wait(timeout=5)
            self._proc = None

    def close_and_collect_netlog(self) -> dict[str, list[str]]:
        self._close_browser()
        if self._netlog_path is None:
            return {"requested_hosts": [], "resolved_hosts": []}
        return parse_netlog_file(self._netlog_path)

    def __exit__(self, *exc: object) -> None:
        self._close_browser()
        if self._tmp_dir is not None:
            tmp_path = self._tmp_dir.name
            with contextlib.suppress(OSError):
                self._tmp_dir.cleanup()
            shutil.rmtree(tmp_path, ignore_errors=True)
            self._tmp_dir = None

    def _wait_ready(self, timeout: float = 15.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with contextlib.suppress(Exception):
                if self.evaluate("document.readyState") == "complete":
                    return
            time.sleep(0.05)

    def navigate(self, url: str) -> None:
        assert self._page_dt is not None
        self._page_dt.call("Page.navigate", url=url)
        time.sleep(0.1)
        self._wait_ready()

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
        assert self._page_dt is not None
        reply = self._page_dt.call(
            "Runtime.evaluate",
            expression=expression,
            returnByValue=True,
            awaitPromise=await_promise,
        )
        result = reply.get("result", {})
        if "exceptionDetails" in result:
            raise RuntimeError(f"JS exception: {result['exceptionDetails']}")
        return result.get("result", {}).get("value")

    def current_url(self) -> str:
        val = self.evaluate("window.location.href")
        return str(val or "")


# ---------------------------------------------------------------------------
# End-to-end benchmark execution per browser
# ---------------------------------------------------------------------------


def _wait_condition(
    session: ProtectionSession,
    expr: str,
    *,
    timeout_s: float = 3.0,
    poll_s: float = 0.1,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> bool:
    deadline = clock() + timeout_s
    while True:
        with contextlib.suppress(Exception):
            if session.evaluate(expr):
                return True
        if clock() >= deadline:
            return False
        sleeper(poll_s)


def run_browser_protection_probe(
    session: ProtectionSession,
    server: ProtectionFixtureServer,
    *,
    ad_settle_retries: int = 3,
    ad_retry_delay_s: float = 1.5,
    cookie_wait_s: float = 2.5,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, DimensionResult]:
    """Execute all 5 protection effectiveness probes against one browser session."""
    # Warm up the browser and give any background filter-list loader a moment.
    session.navigate(server.url("/warmup"))
    if ad_retry_delay_s > 0:
        sleeper(min(ad_retry_delay_s, 1.0))

    # (a) Ad & tracker subresource blocking (retry briefly if lists are still loading).
    ad_result: DimensionResult | None = None
    attempts = max(1, ad_settle_retries)
    for attempt in range(attempts):
        server.reset_recordings()
        session.navigate(server.url("/ads"))
        client_ads = session.evaluate("window.__runAdProbe()", await_promise=True)
        client_map = client_ads if isinstance(client_ads, Mapping) else {}
        rec = server.snapshot_recordings()
        candidate = evaluate_ad_tracker_blocking(
            {
                "executed_ads": client_map.get("executed_ads") or [],
                "executed_benign": client_map.get("executed_benign") or [],
                "server_ad_hits": rec["ad_hits"],
            }
        )
        ad_result = candidate
        if candidate.metrics.get("blocked_count", 0) == len(AD_TRACKER_FIXTURES):
            break
        if attempt + 1 < attempts and ad_retry_delay_s > 0:
            sleeper(ad_retry_delay_s)
    assert ad_result is not None

    # (b) Cross-site tracking-parameter stripping (127.0.0.1 -> landing.localhost).
    server.reset_recordings()
    session.navigate(server.url("/track/start", host="127.0.0.1"))
    session.evaluate("window.location.href = window.__targetUrl")
    _wait_condition(
        session,
        "document.title === 'Tracking Landed'",
        timeout_s=5.0,
        poll_s=0.1,
        clock=clock,
        sleeper=sleeper,
    )
    landed = session.evaluate("window.__landedInfo || {search: window.location.search}")
    landed_map = landed if isinstance(landed, Mapping) else {}
    rec_track = server.snapshot_recordings()
    track_result = evaluate_tracking_param_stripping(
        {
            "client_search": landed_map.get("search", ""),
            "server_queries": rec_track["landing_queries"],
        }
    )

    # (c) Cookie-banner auto-reject & cosmetic hiding.
    cookie_cases: dict[str, Any] = {}
    for case_name in COOKIE_BANNER_CASES:
        sel = COOKIE_FIXTURE_SELECTORS[case_name]
        session.navigate(server.url(f"/cookie/{case_name}"))
        _wait_condition(
            session,
            f"(() => {{ const s = window.__cookieProbeState({json.dumps(sel)}); "
            "return s.answer !== null || s.banner_hidden; })()",
            timeout_s=cookie_wait_s,
            poll_s=0.1,
            clock=clock,
            sleeper=sleeper,
        )
        state = session.evaluate(f"window.__cookieProbeState({json.dumps(sel)})")
        cookie_cases[case_name] = (
            dict(state)
            if isinstance(state, Mapping)
            else {"answer": None, "banner_hidden": False, "content_visible": False}
        )
    cookie_result = evaluate_cookie_banner_handling({"cases": cookie_cases})

    # (d) Fingerprint surface consistency (2 loads to also measure canvas noise).
    session.navigate(server.url("/fingerprint"))
    fp1 = session.evaluate("window.__runFingerprintProbe()", await_promise=True)
    session.navigate(server.url("/fingerprint"))
    fp2 = session.evaluate("window.__runFingerprintProbe()", await_promise=True)
    fp_result = evaluate_fingerprint_surface(
        {
            "load1": fp1 if isinstance(fp1, Mapping) else {},
            "load2": fp2 if isinstance(fp2, Mapping) else {},
        }
    )

    # (e) Clean zero-unexpected-external-requests invariant from --log-net-log.
    netlog_hosts = session.close_and_collect_netlog()
    net_result = evaluate_zero_external_requests(netlog_hosts)

    return {
        "ad_tracker_blocking": ad_result,
        "tracking_param_stripping": track_result,
        "cookie_banner_handling": cookie_result,
        "fingerprint_surface": fp_result,
        "zero_external_requests": net_result,
    }


def summarize_browser_entry(
    spec: BrowserSpec,
    dimensions: Mapping[str, DimensionResult],
) -> dict[str, Any]:
    """Summarize one browser's protection effectiveness scores."""
    scores = [dimensions[d].score_pct for d in ALL_DIMENSIONS if d in dimensions]
    overall = round(sum(scores) / len(scores), 1) if scores else 0.0
    passed_dims = sum(
        1 for d in ALL_DIMENSIONS if d in dimensions and dimensions[d].status == "pass"
    )
    return {
        "name": spec.name,
        "exe": str(spec.exe),
        "version": spec.version,
        "overall_score_pct": overall,
        "passed_dimensions": passed_dims,
        "total_dimensions": len(ALL_DIMENSIONS),
        "dimensions": {
            d: dimensions[d].to_dict() for d in ALL_DIMENSIONS if d in dimensions
        },
    }


def run_protection_benchmark(
    browsers: Sequence[BrowserSpec],
    *,
    label: str = "",
    reference_browser: str | None = None,
    extra_args: Sequence[str] = (),
    session_factory: Callable[[Path, Sequence[str]], Any] | None = None,
    server_factory: Callable[[], ProtectionFixtureServer] = ProtectionFixtureServer,
    ad_settle_retries: int = 3,
    ad_retry_delay_s: float = 1.5,
    cookie_wait_s: float = 2.5,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run the headless protection benchmark across `browsers` and build report."""
    if not browsers:
        raise ValueError("at least one browser is required")

    factory = session_factory or (
        lambda exe, extra: HeadlessProtectionSession(exe, extra_args=extra)
    )
    browsers_report: dict[str, Any] = {}

    with server_factory() as server:
        for spec in browsers:
            if progress_cb is not None:
                progress_cb(f"measuring protection effectiveness: {spec.name} ...")
            with factory(spec.exe, extra_args) as session:
                dims = run_browser_protection_probe(
                    session,
                    server,
                    ad_settle_retries=ad_settle_retries,
                    ad_retry_delay_s=ad_retry_delay_s,
                    cookie_wait_s=cookie_wait_s,
                )
            entry = summarize_browser_entry(spec, dims)
            browsers_report[spec.name] = entry
            if progress_cb is not None:
                progress_cb(
                    f"done {spec.name}: overall {entry['overall_score_pct']:.1f}% "
                    f"({entry['passed_dimensions']}/{entry['total_dimensions']} pass)"
                )

    ref_name = pick_reference_browser(list(browsers_report.keys()), reference_browser)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "mode": "headless",
        "label": label,
        "host": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": os.cpu_count() or 1,
        },
        "config": {
            "dimensions": list(ALL_DIMENSIONS),
            "ad_fixtures": len(AD_TRACKER_FIXTURES),
            "tracking_params": len(TRACKING_PARAMS),
            "cookie_banners": len(COOKIE_BANNER_CASES),
            "reference_browser": ref_name,
        },
        "browsers": browsers_report,
        "regression": None,
    }


def evaluate_protection_regression(
    current: Mapping[str, Any],
    baseline: Mapping[str, Any],
    *,
    browser_name: str | None = None,
) -> dict[str, Any]:
    """Fail if the target browser regresses on any dimension score or status."""
    cur_browsers = current.get("browsers") or {}
    base_browsers = baseline.get("browsers") or {}
    common = [name for name in cur_browsers if name in base_browsers]
    target = (
        browser_name
        or current.get("config", {}).get("reference_browser")
        or ("boring" if "boring" in common else (common[0] if common else None))
    )
    if not target or target not in common:
        return {
            "passed": False,
            "target_browser": target,
            "error": "target browser not present in both current and baseline reports",
            "regressions": [],
        }

    cur_dims = cur_browsers[target].get("dimensions") or {}
    base_dims = base_browsers[target].get("dimensions") or {}
    regressions: list[dict[str, Any]] = []
    for dim_id in ALL_DIMENSIONS:
        if dim_id not in cur_dims or dim_id not in base_dims:
            continue
        prev_score = float(base_dims[dim_id].get("score_pct", 0.0))
        cur_score = float(cur_dims[dim_id].get("score_pct", 0.0))
        prev_status = str(base_dims[dim_id].get("status", "unknown"))
        cur_status = str(cur_dims[dim_id].get("status", "unknown"))
        if cur_score < prev_score or (prev_status == "pass" and cur_status != "pass"):
            regressions.append(
                {
                    "dimension": dim_id,
                    "previous_score_pct": prev_score,
                    "current_score_pct": cur_score,
                    "previous_status": prev_status,
                    "current_status": cur_status,
                }
            )

    return {
        "passed": len(regressions) == 0,
        "target_browser": target,
        "error": None,
        "regressions": regressions,
    }


# ---------------------------------------------------------------------------
# GitHub-Flavored Markdown scorecard (zero em dashes)
# ---------------------------------------------------------------------------


def _fmt_dim_cell(entry: Mapping[str, Any], dim_id: str) -> str:
    dim = (entry.get("dimensions") or {}).get(dim_id)
    if not isinstance(dim, Mapping):
        return "n/a"
    metrics = dim.get("metrics") or {}
    score = float(dim.get("score_pct", 0.0))
    if dim_id == "ad_tracker_blocking":
        return f"{metrics.get('blocked_count', 0)}/{metrics.get('total_fixtures', 0)} ({score:.0f}%)"
    if dim_id == "tracking_param_stripping":
        return f"{metrics.get('stripped_count', 0)}/{metrics.get('total_params', 0)} ({score:.0f}%)"
    if dim_id == "cookie_banner_handling":
        return f"{metrics.get('handled_count', 0)}/{metrics.get('total_banners', 0)} ({score:.0f}%)"
    if dim_id == "fingerprint_surface":
        return f"{metrics.get('passed_checks', 0)}/{metrics.get('total_checks', 0)} ({score:.0f}%)"
    if dim_id == "zero_external_requests":
        cnt = int(metrics.get("unexpected_host_count", 0))
        return "PASS (0)" if cnt == 0 else f"FAIL ({cnt} host(s))"
    return f"{score:.0f}%"


def format_markdown(report: Mapping[str, Any]) -> str:
    """Render a concise GitHub-Flavored Markdown protection effectiveness scorecard."""
    label = report.get("label")
    heading = (
        f"## Privacy & Protection Effectiveness Scorecard ({label})"
        if label
        else "## Privacy & Protection Effectiveness Scorecard"
    )
    config = report.get("config") or {}
    ref_name = config.get("reference_browser")
    browsers: Mapping[str, Any] = report.get("browsers") or {}

    lines = [
        heading,
        "",
        (
            f"- **Mode**: `{report.get('mode', 'headless')}` | "
            f"**Ad/tracker fixtures**: {config.get('ad_fixtures', len(AD_TRACKER_FIXTURES))} | "
            f"**Tracking params**: {config.get('tracking_params', len(TRACKING_PARAMS))} | "
            f"**Cookie banners**: {config.get('cookie_banners', len(COOKIE_BANNER_CASES))} | "
            "**Network**: loopback-only (`MAP * ~NOTFOUND`)"
        ),
        "",
        (
            "| Browser | Version | Ads/Trackers Blocked | Tracking Params Stripped "
            "| Cookie Banners Handled | Fingerprint Surface | Zero External Requests | Overall Score |"
        ),
        "| :--- | :--- | ---: | ---: | ---: | ---: | :--- | ---: |",
    ]

    for name, entry in browsers.items():
        display = f"**{name}**" if name == ref_name else name
        version = str(entry.get("version") or "unknown")
        overall = float(entry.get("overall_score_pct", 0.0))
        row = [
            display,
            version,
            _fmt_dim_cell(entry, "ad_tracker_blocking"),
            _fmt_dim_cell(entry, "tracking_param_stripping"),
            _fmt_dim_cell(entry, "cookie_banner_handling"),
            _fmt_dim_cell(entry, "fingerprint_surface"),
            _fmt_dim_cell(entry, "zero_external_requests"),
            f"**{overall:.1f}%**" if name == ref_name else f"{overall:.1f}%",
        ]
        lines.append("| " + " | ".join(row) + " |")

    lines.extend(["", "### Observed Signals", ""])
    lines.append(
        "| Browser | WebGL Renderer | WebGPU Vendor/Arch | Cores / Touch | Canvas Noise | Unexpected External Hosts |"
    )
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for name, entry in browsers.items():
        dims = entry.get("dimensions") or {}
        fp_m = (dims.get("fingerprint_surface") or {}).get("metrics") or {}
        net_m = (dims.get("zero_external_requests") or {}).get("metrics") or {}
        gl_rend = str(fp_m.get("webgl_unmasked_renderer") or "n/a").replace("|", "\\|")
        if fp_m.get("webgpu_adapter_available"):
            gpu_str = (
                f"{fp_m.get('webgpu_vendor')!r} / {fp_m.get('webgpu_architecture')!r}"
            )
        else:
            gpu_str = "no adapter"
        cores_touch = (
            f"{fp_m.get('hardware_concurrency')} / {fp_m.get('max_touch_points')}"
        )
        noise_val = fp_m.get("canvas_noise_active")
        noise_str = (
            "yes" if noise_val is True else ("no" if noise_val is False else "n/a")
        )
        unexpected = net_m.get("unexpected_hosts") or []
        doh_seen = net_m.get("declared_doh_hosts") or []
        if not unexpected:
            ext_str = (
                f"none (0; DoH: {', '.join(str(h) for h in doh_seen)})"
                if doh_seen
                else "none (0)"
            )
        else:
            preview = ", ".join(str(h) for h in unexpected[:4])
            if len(unexpected) > 4:
                preview += f" (+{len(unexpected) - 4} more)"
            ext_str = f"{len(unexpected)}: {preview}"
        lines.append(
            f"| {name} | `{gl_rend}` | `{gpu_str}` | {cores_touch} | {noise_str} | {ext_str} |"
        )

    regression = report.get("regression")
    if isinstance(regression, Mapping):
        lines.extend(["", "### Baseline Check", ""])
        if regression.get("error"):
            lines.append(f"- Status: FAIL ({regression['error']})")
        elif regression.get("passed"):
            lines.append(
                f"- Status: PASS (no protection regressions for `{regression.get('target_browser')}`)"
            )
        else:
            lines.append(
                f"- Status: REGRESSION DETECTED for `{regression.get('target_browser')}`:"
            )
            for reg in regression.get("regressions") or []:
                lines.append(
                    f"  - `{reg['dimension']}`: {reg['previous_score_pct']:.1f}% -> "
                    f"{reg['current_score_pct']:.1f}% "
                    f"({reg['previous_status']} -> {reg['current_status']})"
                )

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Strictly headless-only privacy & protection effectiveness benchmark "
            "comparing Boring Browser vs. Chrome and Edge on local loopback fixtures."
        )
    )
    parser.add_argument(
        "--browser",
        action="append",
        default=[],
        metavar="NAME=EXE",
        help="Explicit browser executable to benchmark (repeatable).",
    )
    parser.add_argument("--boring", default=None, help="Path to Boring Browser exe.")
    parser.add_argument("--chrome", default=None, help="Path to Google Chrome exe.")
    parser.add_argument("--edge", default=None, help="Path to Microsoft Edge exe.")
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Also auto-discover Chrome/Edge/Boring alongside explicit --browser flags.",
    )
    parser.add_argument(
        "--reference",
        default=None,
        help="Reference browser name for scorecard highlighting and regression checks.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Explicitly request headless mode (always strictly enforced as --headless=new).",
    )
    parser.add_argument(
        "--extra-arg",
        action="append",
        default=[],
        help="Additional Chromium switch (headful switches are forbidden).",
    )
    parser.add_argument(
        "--label",
        default="",
        help="Optional run label embedded in JSON and Markdown reports.",
    )
    parser.add_argument(
        "--json", dest="json_out", default=None, help="Write JSON report."
    )
    parser.add_argument(
        "--markdown",
        dest="markdown_out",
        default=None,
        help="Write Markdown scorecard.",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Baseline JSON report for protection regression checking.",
    )
    parser.add_argument(
        "--compare-only",
        default=None,
        help="Load an existing JSON report instead of running browsers.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print discovered browsers and fixture plan without launching browsers.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress Markdown output on stdout.",
    )
    return parser


def _write_text(path_str: str, content: str) -> None:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")


def main(
    argv: Sequence[str] | None = None,
    *,
    session_factory: Callable[[Path, Sequence[str]], Any] | None = None,
    server_factory: Callable[[], ProtectionFixtureServer] = ProtectionFixtureServer,
    browser_resolver: Callable[..., list[BrowserSpec]] = resolve_browsers,
    ad_settle_retries: int = 3,
    ad_retry_delay_s: float = 1.5,
    cookie_wait_s: float = 2.5,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        # Validate extra_args upfront so forbidden headful switches fail fast.
        build_headless_chrome_args(Path("dry-run-profile"), extra_args=args.extra_arg)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.compare_only:
        try:
            report = json.loads(Path(args.compare_only).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error reading --compare-only report: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            browsers = browser_resolver(
                args.browser,
                boring_exe=args.boring,
                chrome_exe=args.chrome,
                edge_exe=args.edge,
                discover=args.discover,
                verify_exists=(session_factory is None),
            )
        except (ValueError, FileNotFoundError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if args.dry_run:
            plan = {
                "mode": "headless",
                "browsers": [
                    {"name": b.name, "exe": str(b.exe), "version": b.version}
                    for b in browsers
                ],
                "dimensions": list(ALL_DIMENSIONS),
                "fixture_hosts": list(fixture_hosts()),
            }
            if not args.quiet:
                print(json.dumps(plan, indent=2))
            return 0

        progress = None if args.quiet else (lambda msg: print(msg, flush=True))
        try:
            report = run_protection_benchmark(
                browsers,
                label=args.label,
                reference_browser=args.reference,
                extra_args=args.extra_arg,
                session_factory=session_factory,
                server_factory=server_factory,
                ad_settle_retries=ad_settle_retries,
                ad_retry_delay_s=ad_retry_delay_s,
                cookie_wait_s=cookie_wait_s,
                progress_cb=progress,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"error: protection benchmark failed: {exc}", file=sys.stderr)
            return 2

    exit_code = 0
    if args.baseline:
        try:
            baseline_report = json.loads(
                Path(args.baseline).read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error reading --baseline report: {exc}", file=sys.stderr)
            return 2
        regression = evaluate_protection_regression(
            report, baseline_report, browser_name=args.reference
        )
        report["regression"] = regression
        if not regression["passed"]:
            exit_code = 1

    markdown = format_markdown(report)
    if args.json_out:
        _write_text(args.json_out, json.dumps(report, indent=2) + "\n")
    if args.markdown_out:
        _write_text(args.markdown_out, markdown)
    if not args.quiet:
        print(markdown, end="")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
