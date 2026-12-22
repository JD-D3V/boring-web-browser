#!/usr/bin/env python3
r"""Strictly headless Browser API & Anti-Breakage Coherence Suite.

Starts a deterministic local multi-host HTTP server on 127.0.0.1 (using safe
ephemeral ports via safe_ports.py and --host-resolver-rules with MAP * ~NOTFOUND)
and verifies eight critical web-platform coherence invariants inside an isolated
temporary profile with zero external network traffic and zero visible windows:

  1. fingerprint_coherence  navigator.hardwareConcurrency, maxTouchPoints,
                            screen vs outer/innerWidth, Intl.DateTimeFormat,
                            WebGL/WebGPU renderer consistency across main frame,
                            same-origin iframe, and Dedicated Web Worker
  2. canvas_textmetrics     canvas.toDataURL(), getImageData(), measureText()
                            stability and bounded deterministic layout metrics
  3. storage_partitioning   localStorage, sessionStorage, IndexedDB CRUD, and
                            Cache API working on first-party origins while
                            staying isolated across distinct loopback origins
  4. cross_origin_cors      Cross-origin iframe postMessage, MessageChannel,
                            and CORS fetch (simple + preflight) without false
                            blocking
  5. realtime_streams       Server-Sent Events (EventSource) and HTTP/1.1
                            chunked fetch streaming delivering ordered events
  6. wasm_and_crypto        WebAssembly.instantiate + instantiateStreaming and
                            crypto.subtle (AES-GCM + SHA-256) on secure context
  7. history_spa_forms      history.pushState/popstate, FormData multipart
                            upload, and Blob URL.createObjectURL download flow
  8. fonts_css_media        @font-face / document.fonts.ready, matchMedia,
                            CSS Grid/Flex bounding boxes, and zero unhandled
                            pageerror or console errors

Usage:
  python check_site_breakage.py --headless --json report.json --markdown report.md
  python check_site_breakage.py --headless --browser E:\ung-159-58\build\src\out\Default\chrome.exe
  python check_site_breakage.py --list-suites
  python check_site_breakage.py --dry-run
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.parser import BytesParser
from email.policy import default as email_default_policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol

_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import safe_ports  # noqa: E402
from drive import CHROME as DEFAULT_BORING_CHROME  # noqa: E402
from drive import OFFSCREEN, devtools_port, wait_for_exit  # noqa: E402
from measure_startup import DevTools  # noqa: E402

safe_ports.install()

SCHEMA_VERSION = 1

# Distinct loopback origins under .localhost so Chromium treats each as a
# Secure Context (enabling Cache API and crypto.subtle) and HTTPS-Only mode
# leaves plain local HTTP untouched while preserving strict origin isolation.
APP_HOST = "app.test.localhost"
OTHER_HOST = "other.test.localhost"
API_HOST = "api.test.localhost"
FRAME_HOST = "frame.test.localhost"
LOCAL_HOSTS: tuple[str, ...] = (APP_HOST, OTHER_HOST, API_HOST, FRAME_HOST)

ALL_SUITES: tuple[str, ...] = (
    "fingerprint_coherence",
    "canvas_textmetrics",
    "storage_partitioning",
    "cross_origin_cors",
    "realtime_streams",
    "wasm_and_crypto",
    "history_spa_forms",
    "fonts_css_media",
)

SUITE_METADATA: dict[str, tuple[str, str]] = {
    "fingerprint_coherence": (
        "Fingerprint JS Coherence (Main/Iframe/Worker)",
        "Privacy Coherence",
    ),
    "canvas_textmetrics": (
        "Canvas & TextMetrics Stability",
        "Graphics & Layout",
    ),
    "storage_partitioning": (
        "Storage CRUD & Origin Isolation",
        "Storage & Partitioning",
    ),
    "cross_origin_cors": (
        "Cross-Origin Messaging & CORS",
        "Messaging & Network",
    ),
    "realtime_streams": (
        "Real-Time Streams (SSE & Chunked Fetch)",
        "Streaming & Adblock",
    ),
    "wasm_and_crypto": (
        "WebAssembly & Web Crypto (AES-GCM / SHA-256)",
        "Runtime & Security",
    ),
    "history_spa_forms": (
        "History SPA Navigation, Multipart Form & Blob",
        "Navigation & Forms",
    ),
    "fonts_css_media": (
        "Fonts, CSS Media Queries, Layout & Error Hygiene",
        "Rendering & Hygiene",
    ),
}

# Valid minimal WebAssembly module exporting add(i32, i32) -> i32.
MINIMAL_WASM_ADD: bytes = bytes(
    [
        0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,  # magic + version 1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7F, 0x7F, 0x01, 0x7F,  # type (i32,i32)->i32
        0x03, 0x02, 0x01, 0x00,  # func 0 -> type 0
        0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,  # export "add" func 0
        0x0A, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6A, 0x0B,  # code
    ]
)  # fmt: skip

CRYPTO_SHA256_INPUT = "boring-breakage-crypto-v1"
EXPECTED_SHA256_HEX = hashlib.sha256(CRYPTO_SHA256_INPUT.encode("utf-8")).hexdigest()

_FORBIDDEN_HEADFUL_SWITCHES = frozenset({"headful", "no-headless"})
_FORBIDDEN_HEADLESS_VALUES = frozenset({"0", "false", "no", "off", "none"})


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one anti-breakage coherence invariant check."""

    id: str
    name: str
    category: str
    status: str  # "pass" | "fail"
    duration_ms: float
    summary: str
    metrics: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "summary": self.summary,
            "metrics": dict(self.metrics),
            "notes": list(self.notes),
        }


class BreakageSession(Protocol):
    """Minimal strictly-headless browser session interface (mockable offline)."""

    def navigate(self, url: str) -> None: ...

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any: ...

    def drain_errors(self) -> dict[str, list[str]]: ...


# ---------------------------------------------------------------------------
# Strict headless launch builder (never allows headful browser windows)
# ---------------------------------------------------------------------------


def host_resolver_rules() -> str:
    """Map fixture loopback hosts to 127.0.0.1 and sinkhole all external hosts."""
    rules = [f"MAP {host} 127.0.0.1" for host in LOCAL_HOSTS]
    rules.append("MAP *.localhost 127.0.0.1")
    rules.append("EXCLUDE localhost")
    rules.append("EXCLUDE 127.0.0.1")
    rules.append("MAP * ~NOTFOUND")
    return ", ".join(rules)


def build_headless_chrome_args(
    user_data_dir: str | Path,
    *,
    extra_args: Sequence[str] = (),
) -> list[str]:
    """Build Chromium launch arguments that strictly enforce --headless=new."""
    filtered_extra: list[str] = []
    for raw in extra_args:
        arg = raw.strip()
        if not arg:
            continue
        stripped = arg.removeprefix("--")
        name, sep, value = stripped.partition("=")
        name_low = name.lower()
        val_low = value.strip().lower()
        if name_low in _FORBIDDEN_HEADFUL_SWITCHES:
            raise ValueError(
                f"Headful switch is forbidden in check_site_breakage: {arg!r}"
            )
        if name_low == "host-resolver-rules":
            raise ValueError(
                "Overriding host-resolver-rules is forbidden in "
                f"check_site_breakage: {arg!r}"
            )
        if name_low == "headless":
            if sep and val_low in _FORBIDDEN_HEADLESS_VALUES:
                raise ValueError(
                    f"Disabling headless mode is forbidden in check_site_breakage: {arg!r}"
                )
            continue
        filtered_extra.append(arg)

    return [
        "--headless=new",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-fre",
        "--disable-default-apps",
        "--disable-background-networking",
        "--enable-unsafe-swiftshader",
        "--remote-allow-origins=*",
        "--remote-debugging-port=0",
        "--disable-backgrounding-occluded-windows",
        "--disable-features=CalculateNativeWinOcclusion",
        f"--window-position={OFFSCREEN}",
        "--window-size=1280,720",
        f"--user-data-dir={user_data_dir}",
        f"--host-resolver-rules={host_resolver_rules()}",
        *filtered_extra,
    ]


# ---------------------------------------------------------------------------
# Spec-valid minimal TrueType font generator (passes Chromium OTS cleanly)
# ---------------------------------------------------------------------------


def _sfnt_checksum(data: bytes) -> int:
    padded = data + b"\x00" * ((4 - len(data) % 4) % 4)
    total = 0
    for i in range(0, len(padded), 4):
        total = (total + struct.unpack(">I", padded[i : i + 4])[0]) & 0xFFFFFFFF
    return total


def build_minimal_ttf(family_name: str = "BoringTestFont") -> bytes:
    """Build a minimal OTS-compliant TrueType font for deterministic @font-face checks."""
    # Single simple rectangle glyph (4 on-curve points, 1 contour) reused for
    # glyph 0 (.notdef) and glyph 1 (space / 'A').
    glyph_body = bytearray()
    glyph_body += struct.pack(">hhhhh", 1, 50, 0, 550, 700)  # header
    glyph_body += struct.pack(">H", 3)  # endPtsOfContours[0] = 3
    glyph_body += struct.pack(">H", 0)  # instructionLength = 0
    # Flags: P0(dx=+50 byte, dy=0), P1(dx=0, dy=+700 i16),
    #        P2(dx=+500 i16, dy=0), P3(dx=0, dy=-700 i16)
    glyph_body += bytes([0x33, 0x11, 0x21, 0x11])
    glyph_body += struct.pack(">Bh", 50, 500)  # x coordinates
    glyph_body += struct.pack(">hh", 700, -700)  # y coordinates
    while len(glyph_body) % 4 != 0:
        glyph_body.append(0)
    one_glyph = bytes(glyph_body)
    glyf_table = one_glyph + one_glyph
    loca_table = struct.pack(">HHH", 0, len(one_glyph) // 2, len(glyf_table) // 2)

    head_table = struct.pack(
        ">IIIIHHQQhhhhHHhhh",
        0x00010000,  # version
        0x00010000,  # fontRevision
        0,  # checkSumAdjustment (filled after assembly)
        0x5F0F3CF5,  # magicNumber
        0x0003,  # flags
        1000,  # unitsPerEm
        0,  # created
        0,  # modified
        50,  # xMin
        0,  # yMin
        550,  # xMax
        700,  # yMax
        0,  # macStyle
        8,  # lowestRecPPEM
        2,  # fontDirectionHint
        0,  # indexToLocFormat (short)
        0,  # glyphDataFormat
    )

    hhea_table = struct.pack(
        ">IhhhHhhhhhhhhhhhH",
        0x00010000,  # version
        800,  # ascent
        -200,  # descent
        0,  # lineGap
        600,  # advanceWidthMax
        0,  # minLeftSideBearing
        0,  # minRightSideBearing
        550,  # xMaxExtent
        1,  # caretSlopeRise
        0,  # caretSlopeRun
        0,  # caretOffset
        0,
        0,
        0,
        0,
        0,  # metricDataFormat
        2,  # numberOfHMetrics
    )

    maxp_table = struct.pack(
        ">IHHHHHHHHHHHHHH",
        0x00010000,  # version 1.0
        2,  # numGlyphs
        4,  # maxPoints
        1,  # maxContours
        0,
        0,  # composite
        2,  # maxZones
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )

    os2_table = (
        struct.pack(
            ">HhHHHhhhhhhhhhhh",
            4,  # version
            600,  # xAvgCharWidth
            400,  # usWeightClass
            5,  # usWidthClass
            0,  # fsType
            650,
            600,
            0,
            75,  # subscript
            650,
            600,
            0,
            350,  # superscript
            50,
            300,  # strikeout
            0,  # sFamilyClass
        )
        + bytes(10)  # panose
        + struct.pack(">IIII", 1, 0, 0, 0)  # ulUnicodeRange1..4
        + b"BRNG"  # achVendID
        + struct.pack(
            ">HHHhhhHHIIhhHHH",
            0x0040,  # fsSelection REGULAR
            0x0020,  # usFirstCharIndex
            0x005A,  # usLastCharIndex
            800,  # sTypoAscender
            -200,  # sTypoDescender
            0,  # sTypoLineGap
            800,  # usWinAscent
            200,  # usWinDescent
            1,  # ulCodePageRange1
            0,  # ulCodePageRange2
            500,  # sxHeight
            700,  # sCapHeight
            0,  # usDefaultChar
            0x0020,  # usBreakChar
            0,  # usMaxContext
        )
    )

    hmtx_table = struct.pack(">HhHh", 600, 0, 600, 0)

    # cmap format 4 mapping U+0020 (space) and U+0041 ('A') to glyph 1.
    seg_count = 3
    cmap_subtable = struct.pack(
        ">HHHHHHH",
        4,  # format
        14 + seg_count * 8 + 2,  # length
        0,  # language
        seg_count * 2,  # segCountX2
        4,  # searchRange
        1,  # entrySelector
        2,  # rangeShift
    )
    cmap_subtable += struct.pack(">HHH", 0x0020, 0x0041, 0xFFFF)  # endCode
    cmap_subtable += struct.pack(">H", 0)  # reservedPad
    cmap_subtable += struct.pack(">HHH", 0x0020, 0x0041, 0xFFFF)  # startCode
    cmap_subtable += struct.pack(
        ">HHH", (1 - 0x0020) & 0xFFFF, (1 - 0x0041) & 0xFFFF, 1
    )  # idDelta
    cmap_subtable += struct.pack(">HHH", 0, 0, 0)  # idRangeOffset
    cmap_table = (
        struct.pack(">HH", 0, 1) + struct.pack(">HHI", 3, 1, 12) + cmap_subtable
    )

    name_records = [
        (1, family_name),
        (2, "Regular"),
        (3, f"{family_name}-Regular"),
        (4, f"{family_name} Regular"),
        (5, "Version 1.0"),
        (6, f"{family_name}-Regular"),
    ]
    string_storage = bytearray()
    rec_bytes = bytearray()
    for name_id, text in name_records:
        enc = text.encode("utf-16-be")
        rec_bytes += struct.pack(
            ">HHHHHH", 3, 1, 0x0409, name_id, len(enc), len(string_storage)
        )
        string_storage += enc
    name_table = (
        struct.pack(">HHH", 0, len(name_records), 6 + len(rec_bytes))
        + bytes(rec_bytes)
        + bytes(string_storage)
    )

    post_table = struct.pack(">IihhIIIII", 0x00030000, 0, -100, 50, 1, 0, 0, 0, 0)

    tables: list[tuple[bytes, bytes]] = sorted(
        [
            (b"OS/2", os2_table),
            (b"cmap", cmap_table),
            (b"glyf", glyf_table),
            (b"head", head_table),
            (b"hhea", hhea_table),
            (b"hmtx", hmtx_table),
            (b"loca", loca_table),
            (b"maxp", maxp_table),
            (b"name", name_table),
            (b"post", post_table),
        ],
        key=lambda item: item[0],
    )

    num_tables = len(tables)
    search_range = 1
    entry_selector = 0
    while search_range * 2 <= num_tables:
        search_range *= 2
        entry_selector += 1
    search_range *= 16
    range_shift = num_tables * 16 - search_range

    header = struct.pack(
        ">IHHHH", 0x00010000, num_tables, search_range, entry_selector, range_shift
    )
    offset = 12 + num_tables * 16
    directory = bytearray()
    body = bytearray()
    head_offset = 0
    for tag, raw in tables:
        if tag == b"head":
            head_offset = offset
        checksum = _sfnt_checksum(raw)
        directory += struct.pack(">4sIII", tag, checksum, offset, len(raw))
        padded = raw + b"\x00" * ((4 - len(raw) % 4) % 4)
        body += padded
        offset += len(padded)

    font = bytearray(header + directory + body)
    whole_sum = _sfnt_checksum(bytes(font))
    adjust = (0xB1B0AFBA - whole_sum) & 0xFFFFFFFF
    font[head_offset + 8 : head_offset + 12] = struct.pack(">I", adjust)
    return bytes(font)


MINIMAL_TTF_BYTES: bytes = build_minimal_ttf()


# ---------------------------------------------------------------------------
# Deterministic multi-host local HTTP fixture pages & endpoints
# ---------------------------------------------------------------------------


def _error_tracker_snippet() -> str:
    return """
window.__breakageErrors = [];
window.__breakageRejections = [];
window.addEventListener('error', (ev) => {
  window.__breakageErrors.push(String(ev.message || ev.error || 'error'));
});
window.addEventListener('unhandledrejection', (ev) => {
  window.__breakageRejections.push(String(ev.reason || 'unhandledrejection'));
});
"""


def _fp_probe_js() -> str:
    return """
async function collectFpSnapshot() {
  const errors = [];
  const safe = (label, fn) => {
    try {
      return fn();
    } catch (e) {
      errors.push(label + ': ' + String(e));
      return null;
    }
  };
  const hc = safe('hardwareConcurrency', () => navigator.hardwareConcurrency);
  const mtp = safe('maxTouchPoints', () => navigator.maxTouchPoints);
  const scr = safe('screen', () => ({
    width: screen.width,
    height: screen.height,
    availWidth: screen.availWidth,
    availHeight: screen.availHeight,
    colorDepth: screen.colorDepth,
    pixelDepth: screen.pixelDepth
  }));
  const win = safe('window', () => ({
    outerWidth: window.outerWidth,
    outerHeight: window.outerHeight,
    innerWidth: window.innerWidth,
    innerHeight: window.innerHeight,
    devicePixelRatio: window.devicePixelRatio
  }));
  const intl = safe('intl', () => {
    const fmt = new Intl.DateTimeFormat();
    const opts = fmt.resolvedOptions();
    const formatted = new Intl.DateTimeFormat('en-US', {
      timeZone: opts.timeZone
    }).format(new Date(1700000000000));
    return {
      locale: opts.locale,
      timeZone: opts.timeZone,
      calendar: opts.calendar,
      numberingSystem: opts.numberingSystem,
      formatted: formatted
    };
  });
  const webgl = safe('webgl', () => {
    const canvas = document.createElement('canvas');
    canvas.width = 32;
    canvas.height = 32;
    let gl = canvas.getContext('webgl2');
    let kind = 'webgl2';
    if (!gl) {
      gl = canvas.getContext('webgl');
      kind = 'webgl';
    }
    if (!gl) {
      return {available: false, kind: ''};
    }
    const vendor = String(gl.getParameter(gl.VENDOR) || '');
    const renderer = String(gl.getParameter(gl.RENDERER) || '');
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    return {
      available: true,
      kind: kind,
      vendor: vendor,
      renderer: renderer,
      hasDebugExt: !!ext,
      unmaskedVendor: ext ? String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '') : '',
      unmaskedRenderer: ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : ''
    };
  });

  const webgpu = {
    apiPresent: 'gpu' in navigator && !!navigator.gpu &&
      typeof navigator.gpu.requestAdapter === 'function',
    adapterAvailable: false,
    infoValid: true,
    vendor: '',
    architecture: ''
  };
  if (webgpu.apiPresent) {
    try {
      const adapter = await Promise.race([
        navigator.gpu.requestAdapter(),
        new Promise((resolve) => setTimeout(() => resolve(null), 1500))
      ]);
      if (adapter) {
        webgpu.adapterAvailable = true;
        const info = await Promise.resolve(adapter.info);
        const v = info ? info.vendor : '';
        const a = info ? info.architecture : '';
        webgpu.infoValid = (typeof v === 'string' && typeof a === 'string');
        webgpu.vendor = typeof v === 'string' ? v : String(v);
        webgpu.architecture = typeof a === 'string' ? a : String(a);
      }
    } catch (e) {
      errors.push('webgpu: ' + String(e));
      webgpu.infoValid = false;
    }
  }
  return {
    hardwareConcurrency: hc,
    maxTouchPoints: mtp,
    screen: scr,
    window: win,
    intl: intl,
    webgl: webgl,
    webgpu: webgpu,
    errors: errors
  };
}
"""


def _html_fingerprint() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage Fingerprint Coherence</title></head>
<body>
<iframe id="same-origin-frame" src="/fingerprint/iframe" width="240" height="120"></iframe>
<script>
{_error_tracker_snippet()}
{_fp_probe_js()}
window.__runFingerprintProbe = async function() {{
  const main = await collectFpSnapshot();

  const iframe = document.getElementById('same-origin-frame');
  const iframePromise = new Promise((resolve) => {{
    const deadline = setTimeout(() => resolve({{errors: ['iframe timeout']}}), 4000);
    const check = () => {{
      try {{
        if (iframe.contentWindow && iframe.contentWindow.__collectIframeFp) {{
          iframe.contentWindow.__collectIframeFp().then((res) => {{
            clearTimeout(deadline);
            resolve(res);
          }}, (err) => {{
            clearTimeout(deadline);
            resolve({{errors: ['iframe promise rejected: ' + String(err)]}});
          }});
          return;
        }}
      }} catch (e) {{
        clearTimeout(deadline);
        resolve({{errors: ['iframe access error: ' + String(e)]}});
        return;
      }}
      setTimeout(check, 25);
    }};
    check();
  }});

  const workerPromise = new Promise((resolve) => {{
    const timer = setTimeout(() => resolve({{errors: ['worker timeout']}}), 4000);
    try {{
      const w = new Worker('/fingerprint/worker.js');
      w.onmessage = (ev) => {{
        clearTimeout(timer);
        w.terminate();
        resolve(ev.data);
      }};
      w.onerror = (err) => {{
        clearTimeout(timer);
        w.terminate();
        resolve({{errors: ['worker error: ' + String(err.message || err)]}});
      }};
      w.postMessage('probe');
    }} catch (e) {{
      clearTimeout(timer);
      resolve({{errors: ['worker construct error: ' + String(e)]}});
    }}
  }});

  const [iframeRes, workerRes] = await Promise.all([iframePromise, workerPromise]);
  return {{
    main: main,
    iframe: iframeRes,
    worker: workerRes,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_fingerprint_iframe() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Fingerprint Same-Origin Iframe</title></head>
<body>
<script>
{_fp_probe_js()}
window.__collectIframeFp = collectFpSnapshot;
</script>
</body>
</html>
"""


def _js_fingerprint_worker() -> str:
    return """
self.onmessage = async function() {
  const errors = [];
  let hc = null;
  let intl = null;
  let webgl = {available: false, kind: ''};
  let webgpu = {apiPresent: false, adapterAvailable: false, infoValid: true};
  try {
    hc = self.navigator.hardwareConcurrency;
  } catch (e) {
    errors.push('hardwareConcurrency: ' + String(e));
  }
  try {
    const opts = new Intl.DateTimeFormat().resolvedOptions();
    const formatted = new Intl.DateTimeFormat('en-US', {
      timeZone: opts.timeZone
    }).format(new Date(1700000000000));
    intl = {
      locale: opts.locale,
      timeZone: opts.timeZone,
      formatted: formatted
    };
  } catch (e) {
    errors.push('intl: ' + String(e));
  }
  try {
    if (typeof OffscreenCanvas === 'function') {
      const oc = new OffscreenCanvas(32, 32);
      let gl = oc.getContext('webgl2');
      let kind = 'webgl2';
      if (!gl) {
        gl = oc.getContext('webgl');
        kind = 'webgl';
      }
      if (gl) {
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        webgl = {
          available: true,
          kind: kind,
          vendor: String(gl.getParameter(gl.VENDOR) || ''),
          renderer: String(gl.getParameter(gl.RENDERER) || ''),
          hasDebugExt: !!ext,
          unmaskedVendor: ext ? String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '') : '',
          unmaskedRenderer: ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : ''
        };
      }
    }
  } catch (e) {
    errors.push('webgl: ' + String(e));
  }
  try {
    webgpu.apiPresent = !!(self.navigator && self.navigator.gpu &&
      typeof self.navigator.gpu.requestAdapter === 'function');
    if (webgpu.apiPresent) {
      const adapter = await Promise.race([
        self.navigator.gpu.requestAdapter(),
        new Promise((resolve) => setTimeout(() => resolve(null), 1000))
      ]);
      if (adapter) {
        webgpu.adapterAvailable = true;
        const info = await Promise.resolve(adapter.info);
        webgpu.infoValid = !!(info && typeof info.vendor === 'string' &&
          typeof info.architecture === 'string');
      }
    }
  } catch (e) {
    errors.push('webgpu: ' + String(e));
    webgpu.infoValid = false;
  }
  self.postMessage({
    hardwareConcurrency: hc,
    intl: intl,
    webgl: webgl,
    webgpu: webgpu,
    errors: errors
  });
};
"""


def _html_canvas() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage Canvas & TextMetrics</title></head>
<body>
<canvas id="chart" width="240" height="80"></canvas>
<script>
{_error_tracker_snippet()}
window.__runCanvasProbe = function() {{
  const errors = [];
  let dataUrl = '';
  let dataUrlRepeat = '';
  let imageDataLen = 0;
  let solidSample = null;
  let widthsShort = 0;
  let widthsMedium = [];
  let widthsLong = 0;
  let ascentFinite = false;
  let descentFinite = false;
  let offscreenOk = true;

  try {{
    const canvas = document.getElementById('chart');
    const ctx = canvas.getContext('2d');
    if (!ctx) {{
      errors.push('2d context null');
    }} else {{
      ctx.fillStyle = 'rgb(40, 120, 200)';
      ctx.fillRect(0, 0, 240, 80);
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(100, 14, 120, 52);
      ctx.fillStyle = '#111827';
      ctx.font = '16px sans-serif';

      const mShort = ctx.measureText('A');
      widthsShort = mShort.width;
      for (let i = 0; i < 5; i++) {{
        widthsMedium.push(ctx.measureText('Chart Axis 12345').width);
      }}
      const mMed = ctx.measureText('Chart Axis 12345');
      ascentFinite = Number.isFinite(mMed.actualBoundingBoxAscent);
      descentFinite = Number.isFinite(mMed.actualBoundingBoxDescent);
      widthsLong = ctx.measureText('Chart Axis 1234567890 Total').width;

      ctx.fillText('Chart Axis 12345', 106, 44);
      const img = ctx.getImageData(0, 0, 240, 80);
      imageDataLen = img.data.length;

      // Sample solid background rectangle (10, 10, 8x8) to confirm colors are
      // preserved within tiny anti-fingerprinting noise bounds.
      const patch = ctx.getImageData(10, 10, 8, 8).data;
      let r = 0, g = 0, b = 0, a = 0;
      const count = patch.length / 4;
      for (let i = 0; i < patch.length; i += 4) {{
        r += patch[i];
        g += patch[i + 1];
        b += patch[i + 2];
        a += patch[i + 3];
      }}
      solidSample = {{
        r: r / count,
        g: g / count,
        b: b / count,
        a: a / count
      }};

      dataUrl = canvas.toDataURL('image/png');
      dataUrlRepeat = canvas.toDataURL('image/png');
    }}
  }} catch (e) {{
    errors.push('canvas2d: ' + String(e));
  }}

  try {{
    if (typeof OffscreenCanvas === 'function') {{
      const oc = new OffscreenCanvas(64, 32);
      const octx = oc.getContext('2d');
      octx.fillStyle = '#334155';
      octx.fillRect(0, 0, 64, 32);
      const om = octx.measureText('PDF');
      offscreenOk = Number.isFinite(om.width) && om.width > 0;
    }}
  }} catch (e) {{
    errors.push('offscreen: ' + String(e));
    offscreenOk = false;
  }}

  const medMin = widthsMedium.length ? Math.min(...widthsMedium) : 0;
  const medMax = widthsMedium.length ? Math.max(...widthsMedium) : 0;
  return {{
    data_url_png: dataUrl.startsWith('data:image/png;base64,') && dataUrl.length > 100,
    data_url_repeat_png: dataUrlRepeat.startsWith('data:image/png;base64,') && dataUrlRepeat.length > 100,
    data_url_length: dataUrl.length,
    image_data_length: imageDataLen,
    expected_image_data_length: 240 * 80 * 4,
    solid_sample: solidSample,
    width_short: widthsShort,
    width_medium_min: medMin,
    width_medium_max: medMax,
    width_medium_spread: medMax - medMin,
    width_long: widthsLong,
    ascent_finite: ascentFinite,
    descent_finite: descentFinite,
    offscreen_ok: offscreenOk,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_storage() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage Storage & Partitioning</title></head>
<body>
<script>
{_error_tracker_snippet()}
function openDb(dbName) {{
  return new Promise((resolve, reject) => {{
    const req = indexedDB.open(dbName, 1);
    req.onupgradeneeded = () => {{
      const db = req.result;
      if (!db.objectStoreNames.contains('items')) {{
        db.createObjectStore('items', {{keyPath: 'id'}});
      }}
    }};
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  }});
}}

function idbOp(db, mode, fn) {{
  return new Promise((resolve, reject) => {{
    const tx = db.transaction('items', mode);
    const store = tx.objectStore('items');
    let result;
    const req = fn(store);
    req.onsuccess = () => {{ result = req.result; }};
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => resolve(result);
    tx.onerror = () => reject(tx.error);
  }});
}}

window.__runStorageSeedAndCrud = async function() {{
  const errors = [];
  let localOk = false;
  let sessionOk = false;
  let idbOk = false;
  let cacheOk = false;

  try {{
    localStorage.setItem('boring_crud', 'v1');
    const got = localStorage.getItem('boring_crud');
    localStorage.removeItem('boring_crud');
    const gone = localStorage.getItem('boring_crud');
    localStorage.setItem('boring_iso_key', 'app-origin-secret');
    localOk = (got === 'v1' && gone === null);
  }} catch (e) {{
    errors.push('localStorage: ' + String(e));
  }}

  try {{
    sessionStorage.setItem('boring_sess_crud', 's1');
    const got = sessionStorage.getItem('boring_sess_crud');
    sessionStorage.removeItem('boring_sess_crud');
    const gone = sessionStorage.getItem('boring_sess_crud');
    sessionStorage.setItem('boring_iso_sess', 'app-session-secret');
    sessionOk = (got === 's1' && gone === null);
  }} catch (e) {{
    errors.push('sessionStorage: ' + String(e));
  }}

  try {{
    const db = await openDb('boring_breakage_idb');
    await idbOp(db, 'readwrite', (s) => s.put({{id: 'temp', val: 'hello-idb'}}));
    const got = await idbOp(db, 'readonly', (s) => s.get('temp'));
    await idbOp(db, 'readwrite', (s) => s.delete('temp'));
    const gone = await idbOp(db, 'readonly', (s) => s.get('temp'));
    await idbOp(db, 'readwrite', (s) => s.put({{id: 'iso', val: 'app-idb-secret'}}));
    db.close();
    idbOk = !!(got && got.val === 'hello-idb' && gone === undefined);
  }} catch (e) {{
    errors.push('indexedDB: ' + String(e));
  }}

  try {{
    if (typeof caches !== 'undefined' && caches.open) {{
      const cache = await caches.open('boring-breakage-cache');
      await cache.put('/cache-crud', new Response('cached-v1', {{
        headers: {{'Content-Type': 'text/plain'}}
      }}));
      const matched = await cache.match('/cache-crud');
      const text = matched ? await matched.text() : '';
      const deleted = await cache.delete('/cache-crud');
      const afterDel = await cache.match('/cache-crud');
      await cache.put('/cache-iso', new Response('app-cache-secret', {{
        headers: {{'Content-Type': 'text/plain'}}
      }}));
      cacheOk = (text === 'cached-v1' && deleted === true && afterDel === undefined);
    }} else {{
      errors.push('caches API unavailable (isSecureContext=' + window.isSecureContext + ')');
    }}
  }} catch (e) {{
    errors.push('cache: ' + String(e));
  }}

  return {{
    origin: window.location.origin,
    is_secure_context: !!window.isSecureContext,
    local_storage_ok: localOk,
    session_storage_ok: sessionOk,
    indexeddb_ok: idbOk,
    cache_api_ok: cacheOk,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};

window.__runStorageIsolationCheck = async function() {{
  const errors = [];
  let localIsolated = false;
  let sessionIsolated = false;
  let idbIsolated = false;
  let cacheIsolated = false;
  let otherWriteOk = false;

  try {{
    localIsolated = localStorage.getItem('boring_iso_key') === null;
    localStorage.setItem('boring_other_key', 'other-ok');
    otherWriteOk = localStorage.getItem('boring_other_key') === 'other-ok';
  }} catch (e) {{
    errors.push('other localStorage: ' + String(e));
  }}

  try {{
    sessionIsolated = sessionStorage.getItem('boring_iso_sess') === null;
  }} catch (e) {{
    errors.push('other sessionStorage: ' + String(e));
  }}

  try {{
    const db = await openDb('boring_breakage_idb');
    const leaked = await idbOp(db, 'readonly', (s) => s.get('iso'));
    db.close();
    idbIsolated = (leaked === undefined);
  }} catch (e) {{
    errors.push('other indexedDB: ' + String(e));
  }}

  try {{
    if (typeof caches !== 'undefined' && caches.open) {{
      const cache = await caches.open('boring-breakage-cache');
      const leaked = await cache.match('/cache-iso');
      cacheIsolated = (leaked === undefined);
    }} else {{
      errors.push('other caches unavailable');
    }}
  }} catch (e) {{
    errors.push('other cache: ' + String(e));
  }}

  return {{
    origin: window.location.origin,
    is_secure_context: !!window.isSecureContext,
    local_storage_isolated: localIsolated,
    session_storage_isolated: sessionIsolated,
    indexeddb_isolated: idbIsolated,
    cache_api_isolated: cacheIsolated,
    other_write_ok: otherWriteOk,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_cors(port: int) -> str:
    frame_origin = f"http://{FRAME_HOST}:{port}"
    api_origin = f"http://{API_HOST}:{port}"
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage Cross-Origin & CORS</title></head>
<body>
<iframe id="xframe" src="{frame_origin}/cors/iframe" width="200" height="80" onload="this.dataset.loaded='1'"></iframe>
<script>
{_error_tracker_snippet()}
const FRAME_ORIGIN = {json.dumps(frame_origin)};
const API_ORIGIN = {json.dumps(api_origin)};

window.__runCorsProbe = async function() {{
  const errors = [];
  const iframe = document.getElementById('xframe');

  await new Promise((resolve) => {{
    if (iframe.dataset.loaded === '1') {{
      resolve();
      return;
    }}
    iframe.addEventListener('load', () => resolve(), {{once: true}});
    setTimeout(resolve, 1500);
  }});

  // 1. Cross-origin postMessage round-trip.
  const postMessageOk = await new Promise((resolve) => {{
    const timer = setTimeout(() => resolve(false), 3000);
    const handler = (ev) => {{
      if (ev.origin === FRAME_ORIGIN && ev.data && ev.data.type === 'pong') {{
        window.removeEventListener('message', handler);
        clearTimeout(timer);
        resolve(ev.data.nonce === 'pm-nonce-77' && ev.data.from === FRAME_ORIGIN);
      }}
    }};
    window.addEventListener('message', handler);
    iframe.contentWindow.postMessage({{type: 'ping', nonce: 'pm-nonce-77'}}, FRAME_ORIGIN);
  }});

  // 2. Cross-origin MessageChannel transfer + round-trip.
  const messageChannelOk = await new Promise((resolve) => {{
    const timer = setTimeout(() => resolve(false), 3000);
    try {{
      const mc = new MessageChannel();
      mc.port1.onmessage = (ev) => {{
        clearTimeout(timer);
        mc.port1.close();
        resolve(!!(ev.data && ev.data.type === 'channel_pong' &&
          ev.data.token === 'mc-token-88' && ev.data.from === FRAME_ORIGIN));
      }};
      iframe.contentWindow.postMessage(
        {{type: 'channel_init', token: 'mc-token-88'}},
        FRAME_ORIGIN,
        [mc.port2]
      );
    }} catch (e) {{
      clearTimeout(timer);
      errors.push('MessageChannel: ' + String(e));
      resolve(false);
    }}
  }});

  // 3. Simple cross-origin CORS GET fetch.
  let corsGetOk = false;
  try {{
    const r = await fetch(API_ORIGIN + '/api/cors-data', {{mode: 'cors'}});
    const j = await r.json();
    corsGetOk = (r.ok && j && j.ok === true && j.source === 'api');
  }} catch (e) {{
    errors.push('cors GET: ' + String(e));
  }}

  // 4. Preflighted cross-origin CORS POST fetch with custom header.
  let corsPreflightOk = false;
  try {{
    const r = await fetch(API_ORIGIN + '/api/cors-echo', {{
      method: 'POST',
      mode: 'cors',
      headers: {{
        'Content-Type': 'application/json',
        'X-Boring-Check': 'coherence'
      }},
      body: JSON.stringify({{probe: 'cors-post-99'}})
    }});
    const j = await r.json();
    corsPreflightOk = (r.ok && j && j.echo && j.echo.probe === 'cors-post-99' &&
      j.header === 'coherence');
  }} catch (e) {{
    errors.push('cors preflight: ' + String(e));
  }}

  return {{
    postmessage_ok: postMessageOk,
    message_channel_ok: messageChannelOk,
    cors_get_ok: corsGetOk,
    cors_preflight_ok: corsPreflightOk,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_cors_iframe(port: int) -> str:
    app_origin = f"http://{APP_HOST}:{port}"
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Cross-Origin Iframe</title></head>
<body>
<script>
const APP_ORIGIN = {json.dumps(app_origin)};
window.addEventListener('message', (ev) => {{
  if (ev.origin !== APP_ORIGIN || !ev.data) return;
  if (ev.data.type === 'ping') {{
    ev.source.postMessage(
      {{type: 'pong', nonce: ev.data.nonce, from: window.location.origin}},
      ev.origin
    );
  }} else if (ev.data.type === 'channel_init' && ev.ports && ev.ports[0]) {{
    const port = ev.ports[0];
    port.postMessage({{
      type: 'channel_pong',
      token: ev.data.token,
      from: window.location.origin
    }});
  }}
}});
</script>
</body>
</html>
"""


def _html_streams() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage Real-Time Streams</title></head>
<body>
<script>
{_error_tracker_snippet()}
window.__runStreamsProbe = async function() {{
  const errors = [];

  const sseSeqs = await new Promise((resolve) => {{
    const seqs = [];
    const timer = setTimeout(() => {{
      try {{ es.close(); }} catch (e) {{}}
      resolve(seqs);
    }}, 5000);
    let es;
    try {{
      es = new EventSource('/streams/sse');
      es.addEventListener('tick', (ev) => {{
        try {{
          const data = JSON.parse(ev.data);
          seqs.push(data.seq);
        }} catch (e) {{
          errors.push('sse tick parse: ' + String(e));
        }}
      }});
      es.addEventListener('done', (ev) => {{
        try {{
          const data = JSON.parse(ev.data);
          seqs.push(data.seq);
        }} catch (e) {{
          errors.push('sse done parse: ' + String(e));
        }}
        clearTimeout(timer);
        es.close();
        resolve(seqs);
      }});
      es.onerror = () => {{
        if (seqs.length < 4) {{
          errors.push('sse error before completion');
        }}
        clearTimeout(timer);
        es.close();
        resolve(seqs);
      }};
    }} catch (e) {{
      clearTimeout(timer);
      errors.push('EventSource: ' + String(e));
      resolve(seqs);
    }}
  }});

  const chunkSeqs = [];
  let readerReads = 0;
  try {{
    const resp = await fetch('/streams/chunked');
    if (!resp.ok || !resp.body) {{
      errors.push('chunked response unavailable');
    }} else {{
      const reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      while (true) {{
        const {{done, value}} = await reader.read();
        if (done) break;
        readerReads += 1;
        buf += dec.decode(value, {{stream: true}});
        const lines = buf.split('\\n');
        buf = lines.pop() || '';
        for (const line of lines) {{
          if (!line.trim()) continue;
          const obj = JSON.parse(line);
          chunkSeqs.push(obj.chunk);
        }}
      }}
      buf += dec.decode();
      if (buf.trim()) {{
        chunkSeqs.push(JSON.parse(buf.trim()).chunk);
      }}
    }}
  }} catch (e) {{
    errors.push('chunked fetch: ' + String(e));
  }}

  return {{
    sse_events: sseSeqs,
    chunked_events: chunkSeqs,
    reader_reads: readerReads,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_wasm_crypto() -> str:
    wasm_arr = json.dumps(list(MINIMAL_WASM_ADD))
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage WebAssembly & Crypto</title></head>
<body>
<script>
{_error_tracker_snippet()}
const WASM_BYTES = new Uint8Array({wasm_arr});
const SHA_INPUT = {json.dumps(CRYPTO_SHA256_INPUT)};

window.__runWasmCryptoProbe = async function() {{
  const errors = [];
  let wasmInstantiateResult = null;
  let wasmStreamingResult = null;
  let sha256Hex = '';
  let aesRoundtripOk = false;
  let aesCiphertextDiffers = false;

  try {{
    const {{instance}} = await WebAssembly.instantiate(WASM_BYTES);
    wasmInstantiateResult = instance.exports.add(19, 23);
  }} catch (e) {{
    errors.push('wasm instantiate: ' + String(e));
  }}

  try {{
    if (typeof WebAssembly.instantiateStreaming === 'function') {{
      const {{instance}} = await WebAssembly.instantiateStreaming(
        fetch('/assets/add.wasm')
      );
      wasmStreamingResult = instance.exports.add(100, 23);
    }}
  }} catch (e) {{
    errors.push('wasm streaming: ' + String(e));
  }}

  try {{
    const enc = new TextEncoder();
    const digestBuf = await crypto.subtle.digest('SHA-256', enc.encode(SHA_INPUT));
    sha256Hex = Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }} catch (e) {{
    errors.push('sha256: ' + String(e));
  }}

  try {{
    const enc = new TextEncoder();
    const dec = new TextDecoder();
    const plaintext = 'boring-aes-gcm-roundtrip-payload-2026';
    const key = await crypto.subtle.generateKey(
      {{name: 'AES-GCM', length: 256}},
      true,
      ['encrypt', 'decrypt']
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ptBytes = enc.encode(plaintext);
    const ctBuf = await crypto.subtle.encrypt({{name: 'AES-GCM', iv: iv}}, key, ptBytes);
    const ctBytes = new Uint8Array(ctBuf);
    aesCiphertextDiffers = ctBytes.length === ptBytes.length + 16;
    const decBuf = await crypto.subtle.decrypt({{name: 'AES-GCM', iv: iv}}, key, ctBuf);
    aesRoundtripOk = (dec.decode(decBuf) === plaintext);
  }} catch (e) {{
    errors.push('aes-gcm: ' + String(e));
  }}

  return {{
    is_secure_context: !!window.isSecureContext,
    wasm_instantiate_result: wasmInstantiateResult,
    wasm_streaming_result: wasmStreamingResult,
    sha256_hex: sha256Hex,
    aes_gcm_roundtrip_ok: aesRoundtripOk,
    aes_ciphertext_valid: aesCiphertextDiffers,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_spa_forms() -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Breakage SPA History & Forms</title></head>
<body>
<a id="dl-link" href="#">Download</a>
<script>
{_error_tracker_snippet()}
window.__runSpaFormsProbe = async function() {{
  const errors = [];
  let pushStateOk = false;
  let popstateFired = false;
  let popstateView = '';
  let replaceStateOk = false;
  let formUploadOk = false;
  let blobCreateOk = false;
  let blobFetchOk = false;
  let downloadAttrOk = false;

  try {{
    const popPromise = new Promise((resolve) => {{
      const timer = setTimeout(() => resolve(null), 3000);
      window.addEventListener('popstate', (ev) => {{
        clearTimeout(timer);
        resolve({{
          state: ev.state,
          pathname: window.location.pathname,
          search: window.location.search
        }});
      }}, {{once: true}});
    }});

    history.pushState({{view: 'dashboard', step: 1}}, '', '/spa/dashboard?tab=overview');
    const step1Ok = (window.location.pathname === '/spa/dashboard' &&
      window.location.search === '?tab=overview' &&
      history.state && history.state.step === 1);

    history.pushState({{view: 'settings', step: 2}}, '', '/spa/settings');
    const step2Ok = (window.location.pathname === '/spa/settings' &&
      history.state && history.state.step === 2);
    pushStateOk = step1Ok && step2Ok;

    history.back();
    const popped = await popPromise;
    if (popped && popped.state && popped.state.view === 'dashboard' &&
        popped.pathname === '/spa/dashboard') {{
      popstateFired = true;
      popstateView = popped.state.view;
    }}

    history.replaceState({{view: 'replaced', step: 3}}, '', '/spa/replaced');
    replaceStateOk = (window.location.pathname === '/spa/replaced' &&
      history.state && history.state.step === 3);
  }} catch (e) {{
    errors.push('history: ' + String(e));
  }}

  try {{
    const fd = new FormData();
    fd.append('title', 'quarterly-report');
    fd.append('quarter', 'Q4');
    const fileBlob = new Blob(['hello-multipart-payload-42'], {{type: 'text/plain'}});
    fd.append('attachment', fileBlob, 'report.txt');
    const resp = await fetch('/api/upload', {{method: 'POST', body: fd}});
    const data = await resp.json();
    formUploadOk = !!(
      resp.ok &&
      data &&
      data.ok === true &&
      data.multipart === true &&
      data.fields &&
      data.fields.title === 'quarterly-report' &&
      data.fields.quarter === 'Q4' &&
      data.file &&
      data.file.filename === 'report.txt' &&
      data.file.content === 'hello-multipart-payload-42'
    );
  }} catch (e) {{
    errors.push('upload: ' + String(e));
  }}

  try {{
    const dlBlob = new Blob(['boring-download-content-99'], {{
      type: 'text/plain;charset=utf-8'
    }});
    const blobUrl = URL.createObjectURL(dlBlob);
    blobCreateOk = blobUrl.startsWith('blob:' + window.location.origin + '/');
    const a = document.getElementById('dl-link');
    a.href = blobUrl;
    a.download = 'boring-check.txt';
    downloadAttrOk = (a.download === 'boring-check.txt' && a.href === blobUrl);
    const readBack = await (await fetch(blobUrl)).text();
    blobFetchOk = (readBack === 'boring-download-content-99');
    URL.revokeObjectURL(blobUrl);
  }} catch (e) {{
    errors.push('blob: ' + String(e));
  }}

  return {{
    push_state_ok: pushStateOk,
    popstate_fired: popstateFired,
    popstate_view: popstateView,
    replace_state_ok: replaceStateOk,
    form_upload_ok: formUploadOk,
    blob_create_ok: blobCreateOk,
    blob_fetch_ok: blobFetchOk,
    download_attr_ok: downloadAttrOk,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _html_fonts_css() -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Breakage Fonts & CSS Media Queries</title>
<style>
@font-face {{
  font-family: 'BoringTestFont';
  src: url('/assets/test-font.ttf') format('truetype');
  font-weight: 400;
  font-style: normal;
  font-display: block;
}}
body {{
  margin: 0;
  padding: 16px;
}}
#font-sample {{
  font-family: 'BoringTestFont', sans-serif;
  font-size: 20px;
}}
#grid-box {{
  display: grid;
  grid-template-columns: 120px 180px 100px;
  gap: 10px;
  width: 420px;
}}
.gcell {{
  height: 40px;
  box-sizing: border-box;
}}
#flex-box {{
  display: flex;
  flex-direction: row;
  gap: 12px;
  width: 324px;
  margin-top: 12px;
}}
.fcell {{
  flex: 1 1 0;
  height: 36px;
  box-sizing: border-box;
}}
</style>
</head>
<body>
<div id="font-sample">AAAA AAAA</div>
<div id="grid-box">
  <div id="g1" class="gcell">1</div>
  <div id="g2" class="gcell">2</div>
  <div id="g3" class="gcell">3</div>
</div>
<div id="flex-box">
  <div id="f1" class="fcell">A</div>
  <div id="f2" class="fcell">B</div>
  <div id="f3" class="fcell">C</div>
</div>
<script>
{_error_tracker_snippet()}
window.__runFontsCssProbe = async function() {{
  const errors = [];
  let fontLoaded = false;
  let fontCheckOk = false;
  let fontStatus = '';

  try {{
    await document.fonts.load('20px BoringTestFont');
    await document.fonts.ready;
    fontCheckOk = document.fonts.check('20px BoringTestFont');
    for (const face of document.fonts) {{
      const fam = String(face.family || '').replace(/['"]/g, '');
      if (fam === 'BoringTestFont') {{
        fontStatus = face.status;
        if (face.status === 'loaded') {{
          fontLoaded = true;
        }}
      }}
    }}
  }} catch (e) {{
    errors.push('fonts: ' + String(e));
  }}

  let mediaWidthExact = false;
  let mediaHeightExact = false;
  let mediaColorSchemeValid = false;
  let mediaMotionValid = false;
  let mediaOrientationValid = false;
  try {{
    mediaWidthExact = (
      window.matchMedia('(min-width: ' + window.innerWidth + 'px)').matches &&
      !window.matchMedia('(min-width: ' + (window.innerWidth + 1) + 'px)').matches
    );
    mediaHeightExact = (
      window.matchMedia('(min-height: ' + window.innerHeight + 'px)').matches &&
      !window.matchMedia('(min-height: ' + (window.innerHeight + 1) + 'px)').matches
    );
    const dark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    const light = window.matchMedia('(prefers-color-scheme: light)').matches;
    mediaColorSchemeValid = (dark || light) && !(dark && light);
    const red = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const noPref = window.matchMedia('(prefers-reduced-motion: no-preference)').matches;
    mediaMotionValid = (red || noPref) && !(red && noPref);
    const land = window.matchMedia('(orientation: landscape)').matches;
    const port = window.matchMedia('(orientation: portrait)').matches;
    mediaOrientationValid = (land || port) && !(land && port);
  }} catch (e) {{
    errors.push('matchMedia: ' + String(e));
  }}

  const rectOf = (id) => {{
    const r = document.getElementById(id).getBoundingClientRect();
    return {{left: r.left, top: r.top, right: r.right, width: r.width, height: r.height}};
  }};
  const gridRects = [rectOf('g1'), rectOf('g2'), rectOf('g3')];
  const flexRects = [rectOf('f1'), rectOf('f2'), rectOf('f3')];

  return {{
    font_loaded: fontLoaded,
    font_check_ok: fontCheckOk,
    font_status: fontStatus,
    media_width_exact: mediaWidthExact,
    media_height_exact: mediaHeightExact,
    media_color_scheme_valid: mediaColorSchemeValid,
    media_motion_valid: mediaMotionValid,
    media_orientation_valid: mediaOrientationValid,
    grid_rects: gridRects,
    flex_rects: flexRects,
    errors: errors,
    page_errors: window.__breakageErrors.concat(window.__breakageRejections)
  }};
}};
</script>
</body>
</html>
"""


def _parse_multipart_form(
    content_type: str, body: bytes
) -> tuple[dict[str, str], dict[str, Any] | None]:
    """Parse a multipart/form-data payload using the Python standard library."""
    raw_msg = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode() + body
    )
    msg = BytesParser(policy=email_default_policy).parsebytes(raw_msg)
    fields: dict[str, str] = {}
    file_info: dict[str, Any] | None = None
    if not msg.is_multipart():
        return fields, file_info
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        text = payload.decode("utf-8", errors="replace")
        if filename:
            file_info = {
                "name": str(name or ""),
                "filename": str(filename),
                "content": text,
                "size": len(payload),
            }
        elif name:
            fields[str(name)] = text
    return fields, file_info


class BreakageFixtureServer:
    """Deterministic multi-host local HTTP/1.1 fixture server on 127.0.0.1."""

    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def url(self, path: str, *, host: str = APP_HOST) -> str:
        return f"http://{host}:{self.port}{path}"

    def start(self) -> BreakageFixtureServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(
                self,
                status: int,
                body: bytes | str,
                content_type: str,
                extra_headers: Sequence[tuple[str, str]] = (),
            ) -> None:
                raw = body.encode("utf-8") if isinstance(body, str) else body
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                for k, v in extra_headers:
                    self.send_header(k, v)
                self.end_headers()
                if raw:
                    self.wfile.write(raw)

            def _cors_headers(self) -> list[tuple[str, str]]:
                origin = self.headers.get("Origin", "")
                allowed = f"http://{APP_HOST}:{outer.port}"
                if origin == allowed:
                    return [
                        ("Access-Control-Allow-Origin", allowed),
                        ("Vary", "Origin"),
                    ]
                return []

            def do_OPTIONS(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                if path in ("/api/cors-data", "/api/cors-echo"):
                    headers = [
                        *self._cors_headers(),
                        ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
                        (
                            "Access-Control-Allow-Headers",
                            "Content-Type, X-Boring-Check",
                        ),
                    ]
                    self._send(204, b"", "text/plain", extra_headers=headers)
                    return
                self._send(404, "not found", "text/plain")

            def do_GET(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path

                if path == "/health":
                    self._send(
                        200,
                        json.dumps({"ok": True, "port": outer.port}),
                        "application/json",
                    )
                    return
                if path == "/fingerprint":
                    self._send(200, _html_fingerprint(), "text/html; charset=utf-8")
                    return
                if path == "/fingerprint/iframe":
                    self._send(
                        200, _html_fingerprint_iframe(), "text/html; charset=utf-8"
                    )
                    return
                if path == "/fingerprint/worker.js":
                    self._send(
                        200,
                        _js_fingerprint_worker(),
                        "application/javascript; charset=utf-8",
                    )
                    return
                if path == "/canvas":
                    self._send(200, _html_canvas(), "text/html; charset=utf-8")
                    return
                if path == "/storage":
                    self._send(200, _html_storage(), "text/html; charset=utf-8")
                    return
                if path == "/cors":
                    self._send(200, _html_cors(outer.port), "text/html; charset=utf-8")
                    return
                if path == "/cors/iframe":
                    self._send(
                        200, _html_cors_iframe(outer.port), "text/html; charset=utf-8"
                    )
                    return
                if path == "/api/cors-data":
                    self._send(
                        200,
                        json.dumps({"ok": True, "source": "api"}),
                        "application/json",
                        extra_headers=self._cors_headers(),
                    )
                    return
                if path == "/streams":
                    self._send(200, _html_streams(), "text/html; charset=utf-8")
                    return
                if path == "/streams/sse":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for seq in (1, 2, 3, 4):
                        event_name = "done" if seq == 4 else "tick"
                        frame = (
                            f"id: {seq}\nevent: {event_name}\n"
                            f'data: {{"seq": {seq}}}\n\n'
                        ).encode()
                        self.wfile.write(frame)
                        self.wfile.flush()
                        time.sleep(0.02)
                    return
                if path == "/streams/chunked":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    for idx in (1, 2, 3, 4, 5):
                        chunk = f'{{"chunk": {idx}}}\n'.encode()
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                        self.wfile.write(chunk + b"\r\n")
                        self.wfile.flush()
                        time.sleep(0.02)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return
                if path == "/wasm-crypto":
                    self._send(200, _html_wasm_crypto(), "text/html; charset=utf-8")
                    return
                if path == "/assets/add.wasm":
                    self._send(200, MINIMAL_WASM_ADD, "application/wasm")
                    return
                if path == "/spa" or path.startswith("/spa/"):
                    self._send(200, _html_spa_forms(), "text/html; charset=utf-8")
                    return
                if path == "/fonts-css":
                    self._send(200, _html_fonts_css(), "text/html; charset=utf-8")
                    return
                if path == "/assets/test-font.ttf":
                    self._send(200, MINIMAL_TTF_BYTES, "font/ttf")
                    return
                self._send(404, "not found", "text/plain")

            def do_POST(self) -> None:  # noqa: N802
                path = urllib.parse.urlsplit(self.path).path
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""

                if path == "/api/cors-echo":
                    try:
                        parsed = json.loads(body.decode("utf-8"))
                    except ValueError:
                        parsed = {}
                    self._send(
                        200,
                        json.dumps(
                            {
                                "ok": True,
                                "echo": parsed,
                                "header": self.headers.get("X-Boring-Check", ""),
                            }
                        ),
                        "application/json",
                        extra_headers=self._cors_headers(),
                    )
                    return

                if path == "/api/upload":
                    ctype = self.headers.get("Content-Type", "")
                    is_mp = ctype.lower().startswith("multipart/form-data")
                    fields, file_info = _parse_multipart_form(ctype, body)
                    self._send(
                        200,
                        json.dumps(
                            {
                                "ok": is_mp and bool(fields) and file_info is not None,
                                "multipart": is_mp,
                                "fields": fields,
                                "file": file_info,
                            }
                        ),
                        "application/json",
                    )
                    return

                self._send(404, "not found", "text/plain")

            def log_message(self, *args: object) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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

    def __enter__(self) -> BreakageFixtureServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Pure deterministic evaluators for all 8 coherence checks
# ---------------------------------------------------------------------------


def _is_finite_number(val: Any) -> bool:
    return (
        isinstance(val, (int, float))
        and not isinstance(val, bool)
        and math.isfinite(val)
    )


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def evaluate_fingerprint_coherence(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["fingerprint_coherence"]
    main = probe.get("main") if isinstance(probe.get("main"), Mapping) else {}
    iframe = probe.get("iframe") if isinstance(probe.get("iframe"), Mapping) else {}
    worker = probe.get("worker") if isinstance(probe.get("worker"), Mapping) else {}

    errors: list[str] = []
    for ctx_name, ctx in (("main", main), ("iframe", iframe), ("worker", worker)):
        for err in ctx.get("errors") or []:
            errors.append(f"{ctx_name}: {err}")
    for err in probe.get("page_errors") or []:
        errors.append(f"pageerror: {err}")

    hc_main = main.get("hardwareConcurrency")
    hc_iframe = iframe.get("hardwareConcurrency")
    hc_worker = worker.get("hardwareConcurrency")
    hc_ok = _is_pos_int(hc_main) and hc_main == hc_iframe and hc_main == hc_worker

    mtp_main = main.get("maxTouchPoints")
    mtp_iframe = iframe.get("maxTouchPoints")
    mtp_ok = _is_nonneg_int(mtp_main) and mtp_main == mtp_iframe

    scr_m = main.get("screen") if isinstance(main.get("screen"), Mapping) else {}
    scr_i = iframe.get("screen") if isinstance(iframe.get("screen"), Mapping) else {}
    win_m = main.get("window") if isinstance(main.get("window"), Mapping) else {}

    screen_keys = ("width", "height", "availWidth", "availHeight")
    screen_valid = all(_is_pos_int(scr_m.get(k)) for k in screen_keys) and (
        scr_m.get("availWidth", 0) <= scr_m.get("width", 0)
        and scr_m.get("availHeight", 0) <= scr_m.get("height", 0)
    )
    screen_matches_iframe = all(scr_m.get(k) == scr_i.get(k) for k in screen_keys)

    win_valid = (
        all(
            _is_finite_number(win_m.get(k)) and float(win_m[k]) > 0
            for k in ("innerWidth", "innerHeight", "outerWidth", "outerHeight")
        )
        and float(win_m.get("outerWidth", 0)) >= float(win_m.get("innerWidth", 0))
        and float(win_m.get("outerHeight", 0)) >= float(win_m.get("innerHeight", 0))
        and screen_valid
        and float(win_m.get("innerWidth", 0)) <= float(scr_m.get("width", 0))
        and float(win_m.get("innerHeight", 0)) <= float(scr_m.get("height", 0))
    )
    screen_ok = screen_valid and screen_matches_iframe and win_valid

    intl_m = main.get("intl") if isinstance(main.get("intl"), Mapping) else {}
    intl_i = iframe.get("intl") if isinstance(iframe.get("intl"), Mapping) else {}
    intl_w = worker.get("intl") if isinstance(worker.get("intl"), Mapping) else {}
    intl_ok = (
        isinstance(intl_m.get("locale"), str)
        and bool(intl_m.get("locale"))
        and isinstance(intl_m.get("timeZone"), str)
        and bool(intl_m.get("timeZone"))
        and isinstance(intl_m.get("formatted"), str)
        and bool(intl_m.get("formatted"))
        and intl_m.get("timeZone") == intl_i.get("timeZone") == intl_w.get("timeZone")
        and intl_m.get("locale") == intl_i.get("locale") == intl_w.get("locale")
    )

    gl_m = main.get("webgl") if isinstance(main.get("webgl"), Mapping) else {}
    gl_i = iframe.get("webgl") if isinstance(iframe.get("webgl"), Mapping) else {}
    gl_w = worker.get("webgl") if isinstance(worker.get("webgl"), Mapping) else {}

    webgl_notes: list[str] = []
    if gl_m.get("available"):
        webgl_ok = (
            bool(gl_i.get("available"))
            and bool(gl_m.get("vendor"))
            and bool(gl_m.get("renderer"))
            and gl_m.get("vendor") == gl_i.get("vendor")
            and gl_m.get("renderer") == gl_i.get("renderer")
            and gl_m.get("unmaskedVendor") == gl_i.get("unmaskedVendor")
            and gl_m.get("unmaskedRenderer") == gl_i.get("unmaskedRenderer")
        )
        if gl_w.get("available"):
            webgl_ok = webgl_ok and (
                gl_m.get("vendor") == gl_w.get("vendor")
                and gl_m.get("renderer") == gl_w.get("renderer")
                and gl_m.get("unmaskedVendor") == gl_w.get("unmaskedVendor")
                and gl_m.get("unmaskedRenderer") == gl_w.get("unmaskedRenderer")
            )
    else:
        webgl_ok = not bool(gl_i.get("available"))
        webgl_notes.append(
            "WebGL context unavailable in headless renderer; verified no throws"
        )

    gpu_m = main.get("webgpu") if isinstance(main.get("webgpu"), Mapping) else {}
    gpu_i = iframe.get("webgpu") if isinstance(iframe.get("webgpu"), Mapping) else {}
    gpu_w = worker.get("webgpu") if isinstance(worker.get("webgpu"), Mapping) else {}
    webgpu_ok = (
        bool(gpu_m.get("infoValid", True))
        and bool(gpu_i.get("infoValid", True))
        and bool(gpu_w.get("infoValid", True))
    )
    if gpu_m.get("adapterAvailable") and gpu_i.get("adapterAvailable"):
        webgpu_ok = webgpu_ok and (
            gpu_m.get("vendor") == gpu_i.get("vendor")
            and gpu_m.get("architecture") == gpu_i.get("architecture")
        )

    checks = {
        "zero_errors": len(errors) == 0,
        "hardware_concurrency_coherent": hc_ok,
        "max_touch_points_coherent": mtp_ok,
        "screen_window_coherent": screen_ok,
        "intl_datetime_coherent": intl_ok,
        "webgl_coherent": webgl_ok,
        "webgpu_coherent": webgpu_ok,
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        renderer_label = gl_m.get("unmaskedRenderer") or gl_m.get("renderer") or "n/a"
        summary = (
            f"Coherent across main/iframe/worker "
            f"(cores={hc_main}, touch={mtp_main}, "
            f"screen={scr_m.get('width')}x{scr_m.get('height')}, "
            f"tz={intl_m.get('timeZone')}, webgl={renderer_label})"
        )
        status = "pass"
    else:
        summary = "Fingerprint coherence failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="fingerprint_coherence",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            **checks,
            "hardware_concurrency": hc_main,
            "max_touch_points": mtp_main,
            "screen_size": f"{scr_m.get('width', 0)}x{scr_m.get('height', 0)}",
            "inner_size": f"{win_m.get('innerWidth', 0)}x{win_m.get('innerHeight', 0)}",
            "time_zone": intl_m.get("timeZone", ""),
            "webgl_available": bool(gl_m.get("available")),
            "webgl_unmasked_renderer": gl_m.get("unmaskedRenderer", ""),
            "webgpu_adapter_available": bool(gpu_m.get("adapterAvailable")),
            "errors": errors,
        },
        notes=webgl_notes,
    )


def evaluate_canvas_textmetrics(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["canvas_textmetrics"]
    errors = list(probe.get("errors") or []) + list(probe.get("page_errors") or [])
    sample = (
        probe.get("solid_sample")
        if isinstance(probe.get("solid_sample"), Mapping)
        else {}
    )
    # Expected solid background is rgb(40, 120, 200), a=255. Allow bounded
    # anti-fingerprinting pixel noise (+/- 12 per channel) while catching blank
    # or corrupted readbacks.
    color_ok = (
        all(_is_finite_number(sample.get(ch)) for ch in ("r", "g", "b", "a"))
        and abs(float(sample["r"]) - 40.0) <= 12.0
        and abs(float(sample["g"]) - 120.0) <= 12.0
        and abs(float(sample["b"]) - 200.0) <= 12.0
        and float(sample["a"]) >= 240.0
    )

    w_short = probe.get("width_short")
    w_med_min = probe.get("width_medium_min")
    w_med_max = probe.get("width_medium_max")
    w_spread = probe.get("width_medium_spread")
    w_long = probe.get("width_long")

    metrics_monotonic = (
        all(
            _is_finite_number(v)
            for v in (w_short, w_med_min, w_med_max, w_spread, w_long)
        )
        and 0 < float(w_short) < float(w_med_min) <= float(w_med_max) < float(w_long)
        and 0.0 <= float(w_spread) <= 1.0
    )

    checks = {
        "zero_errors": len(errors) == 0,
        "to_data_url_ok": bool(probe.get("data_url_png"))
        and bool(probe.get("data_url_repeat_png")),
        "get_image_data_ok": (
            probe.get("image_data_length") == probe.get("expected_image_data_length")
            and int(probe.get("image_data_length") or 0) > 0
            and color_ok
        ),
        "measure_text_stable": (
            metrics_monotonic
            and bool(probe.get("ascent_finite"))
            and bool(probe.get("descent_finite"))
        ),
        "offscreen_ok": bool(probe.get("offscreen_ok", True)),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            f"Canvas toDataURL ({probe.get('data_url_length', 0)} chars), "
            f"getImageData, and measureText passed "
            f"(spread={float(w_spread):.3f}px)"
        )
        status = "pass"
    else:
        summary = "Canvas / TextMetrics failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="canvas_textmetrics",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            **checks,
            "data_url_length": int(probe.get("data_url_length") or 0),
            "width_short": w_short,
            "width_medium_min": w_med_min,
            "width_medium_max": w_med_max,
            "width_medium_spread": w_spread,
            "width_long": w_long,
            "errors": errors,
        },
    )


def evaluate_storage_partitioning(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["storage_partitioning"]
    app = probe.get("app") if isinstance(probe.get("app"), Mapping) else {}
    other = probe.get("other") if isinstance(probe.get("other"), Mapping) else {}
    errors = (
        list(app.get("errors") or [])
        + list(app.get("page_errors") or [])
        + list(other.get("errors") or [])
        + list(other.get("page_errors") or [])
    )

    distinct_origins = (
        bool(app.get("origin"))
        and bool(other.get("origin"))
        and app.get("origin") != other.get("origin")
    )
    checks = {
        "zero_errors": len(errors) == 0,
        "distinct_origins": distinct_origins,
        "local_storage_crud": bool(app.get("local_storage_ok")),
        "session_storage_crud": bool(app.get("session_storage_ok")),
        "indexeddb_crud": bool(app.get("indexeddb_ok")),
        "cache_api_crud": bool(app.get("cache_api_ok")),
        "local_storage_isolated": bool(other.get("local_storage_isolated")),
        "session_storage_isolated": bool(other.get("session_storage_isolated")),
        "indexeddb_isolated": bool(other.get("indexeddb_isolated")),
        "cache_api_isolated": bool(other.get("cache_api_isolated")),
        "other_origin_writable": bool(other.get("other_write_ok")),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            "localStorage, sessionStorage, IndexedDB, and Cache API CRUD + "
            f"origin isolation passed ({APP_HOST} vs {OTHER_HOST})"
        )
        status = "pass"
    else:
        summary = "Storage / partitioning failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="storage_partitioning",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            **checks,
            "app_origin": app.get("origin", ""),
            "other_origin": other.get("origin", ""),
            "errors": errors,
        },
    )


def evaluate_cross_origin_cors(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["cross_origin_cors"]
    errors = list(probe.get("errors") or []) + list(probe.get("page_errors") or [])
    checks = {
        "zero_errors": len(errors) == 0,
        "postmessage_ok": bool(probe.get("postmessage_ok")),
        "message_channel_ok": bool(probe.get("message_channel_ok")),
        "cors_get_ok": bool(probe.get("cors_get_ok")),
        "cors_preflight_ok": bool(probe.get("cors_preflight_ok")),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            "Cross-origin iframe postMessage, MessageChannel, and CORS GET/POST "
            "preflight passed"
        )
        status = "pass"
    else:
        summary = "Cross-origin / CORS failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="cross_origin_cors",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={**checks, "errors": errors},
    )


def evaluate_realtime_streams(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["realtime_streams"]
    errors = list(probe.get("errors") or []) + list(probe.get("page_errors") or [])
    sse_events = list(probe.get("sse_events") or [])
    chunked_events = list(probe.get("chunked_events") or [])
    reader_reads = int(probe.get("reader_reads") or 0)

    checks = {
        "zero_errors": len(errors) == 0,
        "sse_ordered": sse_events == [1, 2, 3, 4],
        "chunked_ordered": chunked_events == [1, 2, 3, 4, 5],
        "stream_reader_active": reader_reads >= 1,
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            f"SSE ({len(sse_events)} ordered events) and chunked fetch "
            f"({len(chunked_events)} ordered chunks, {reader_reads} reads) passed"
        )
        status = "pass"
    else:
        summary = "Real-time stream failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="realtime_streams",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            **checks,
            "sse_events": sse_events,
            "chunked_events": chunked_events,
            "reader_reads": reader_reads,
            "errors": errors,
        },
    )


def evaluate_wasm_and_crypto(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["wasm_and_crypto"]
    errors = list(probe.get("errors") or []) + list(probe.get("page_errors") or [])
    checks = {
        "zero_errors": len(errors) == 0,
        "is_secure_context": bool(probe.get("is_secure_context")),
        "wasm_instantiate_ok": probe.get("wasm_instantiate_result") == 42,
        "wasm_streaming_ok": probe.get("wasm_streaming_result") == 123,
        "sha256_matches": probe.get("sha256_hex") == EXPECTED_SHA256_HEX,
        "aes_gcm_roundtrip_ok": (
            bool(probe.get("aes_gcm_roundtrip_ok"))
            and bool(probe.get("aes_ciphertext_valid"))
        ),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            "WebAssembly instantiate/streaming (add=42/123) and crypto.subtle "
            "(AES-GCM + SHA-256) passed"
        )
        status = "pass"
    else:
        summary = "WebAssembly / Crypto failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="wasm_and_crypto",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            **checks,
            "wasm_instantiate_result": probe.get("wasm_instantiate_result"),
            "wasm_streaming_result": probe.get("wasm_streaming_result"),
            "sha256_prefix": str(probe.get("sha256_hex") or "")[:16],
            "errors": errors,
        },
    )


def evaluate_history_spa_forms(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["history_spa_forms"]
    errors = list(probe.get("errors") or []) + list(probe.get("page_errors") or [])
    checks = {
        "zero_errors": len(errors) == 0,
        "push_state_ok": bool(probe.get("push_state_ok")),
        "popstate_fired": bool(probe.get("popstate_fired")),
        "replace_state_ok": bool(probe.get("replace_state_ok")),
        "form_upload_ok": bool(probe.get("form_upload_ok")),
        "blob_download_ok": (
            bool(probe.get("blob_create_ok"))
            and bool(probe.get("blob_fetch_ok"))
            and bool(probe.get("download_attr_ok"))
        ),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            "history.pushState/popstate/replaceState, multipart FormData upload, "
            "and Blob URL round-trip passed"
        )
        status = "pass"
    else:
        summary = "SPA / Forms / Blob failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="history_spa_forms",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={**checks, "errors": errors},
    )


def _check_grid_rects(rects: Any) -> bool:
    if not isinstance(rects, list) or len(rects) != 3:
        return False
    expected_widths = (120.0, 180.0, 100.0)
    for rect, want_w in zip(rects, expected_widths, strict=True):
        if not isinstance(rect, Mapping):
            return False
        if not all(
            _is_finite_number(rect.get(k))
            for k in ("left", "top", "right", "width", "height")
        ):
            return False
        if abs(float(rect["width"]) - want_w) > 1.5:
            return False
        if abs(float(rect["height"]) - 40.0) > 1.5:
            return False
    top0 = float(rects[0]["top"])
    if any(abs(float(r["top"]) - top0) > 1.5 for r in rects[1:]):
        return False
    gap1 = float(rects[1]["left"]) - float(rects[0]["right"])
    gap2 = float(rects[2]["left"]) - float(rects[1]["right"])
    return abs(gap1 - 10.0) <= 1.5 and abs(gap2 - 10.0) <= 1.5


def _check_flex_rects(rects: Any) -> bool:
    if not isinstance(rects, list) or len(rects) != 3:
        return False
    for rect in rects:
        if not isinstance(rect, Mapping):
            return False
        if not all(
            _is_finite_number(rect.get(k))
            for k in ("left", "top", "right", "width", "height")
        ):
            return False
        if abs(float(rect["width"]) - 100.0) > 1.5:
            return False
        if abs(float(rect["height"]) - 36.0) > 1.5:
            return False
    top0 = float(rects[0]["top"])
    if any(abs(float(r["top"]) - top0) > 1.5 for r in rects[1:]):
        return False
    gap1 = float(rects[1]["left"]) - float(rects[0]["right"])
    gap2 = float(rects[2]["left"]) - float(rects[1]["right"])
    return abs(gap1 - 12.0) <= 1.5 and abs(gap2 - 12.0) <= 1.5


def evaluate_fonts_css_media(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["fonts_css_media"]
    page_errors = list(probe.get("page_errors") or []) + list(
        probe.get("cdp_page_errors") or []
    )
    console_errors = list(probe.get("cdp_console_errors") or [])
    probe_errors = list(probe.get("errors") or [])

    grid_ok = _check_grid_rects(probe.get("grid_rects"))
    flex_ok = _check_flex_rects(probe.get("flex_rects"))

    checks = {
        "font_loaded": bool(probe.get("font_loaded"))
        and bool(probe.get("font_check_ok")),
        "match_media_exact": (
            bool(probe.get("media_width_exact"))
            and bool(probe.get("media_height_exact"))
            and bool(probe.get("media_color_scheme_valid"))
            and bool(probe.get("media_motion_valid"))
            and bool(probe.get("media_orientation_valid"))
        ),
        "css_grid_layout_ok": grid_ok,
        "css_flex_layout_ok": flex_ok,
        "zero_page_errors": len(page_errors) == 0 and len(probe_errors) == 0,
        "zero_console_errors": len(console_errors) == 0,
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        summary = (
            "@font-face loaded, matchMedia exact, CSS Grid/Flex geometry verified, "
            "0 page/console errors"
        )
        status = "pass"
    else:
        summary = "Fonts / CSS / Error hygiene failures: " + ", ".join(failed)
        status = "fail"

    return CheckResult(
        id="fonts_css_media",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            **checks,
            "font_status": probe.get("font_status", ""),
            "page_error_count": len(page_errors),
            "console_error_count": len(console_errors),
            "page_errors": page_errors,
            "console_errors": console_errors,
            "errors": probe_errors,
        },
    )


# ---------------------------------------------------------------------------
# Suite runners (execute against BreakageSession + BreakageFixtureServer)
# ---------------------------------------------------------------------------


def _run_fingerprint_coherence(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/fingerprint"))
    data = session.evaluate("window.__runFingerprintProbe()", await_promise=True)
    return evaluate_fingerprint_coherence(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_canvas_textmetrics(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/canvas"))
    data = session.evaluate("window.__runCanvasProbe()")
    return evaluate_canvas_textmetrics(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_storage_partitioning(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/storage", host=APP_HOST))
    app_data = session.evaluate("window.__runStorageSeedAndCrud()", await_promise=True)
    session.navigate(server.url("/storage", host=OTHER_HOST))
    other_data = session.evaluate(
        "window.__runStorageIsolationCheck()", await_promise=True
    )
    return evaluate_storage_partitioning(
        {
            "app": app_data if isinstance(app_data, Mapping) else {},
            "other": other_data if isinstance(other_data, Mapping) else {},
        },
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_cross_origin_cors(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/cors", host=APP_HOST))
    data = session.evaluate("window.__runCorsProbe()", await_promise=True)
    return evaluate_cross_origin_cors(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_realtime_streams(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/streams"))
    data = session.evaluate("window.__runStreamsProbe()", await_promise=True)
    return evaluate_realtime_streams(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_wasm_and_crypto(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/wasm-crypto"))
    data = session.evaluate("window.__runWasmCryptoProbe()", await_promise=True)
    return evaluate_wasm_and_crypto(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_history_spa_forms(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/spa"))
    data = session.evaluate("window.__runSpaFormsProbe()", await_promise=True)
    return evaluate_history_spa_forms(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_fonts_css_media(
    session: BreakageSession, server: BreakageFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.drain_errors()
    session.navigate(server.url("/fonts-css"))
    data = session.evaluate("window.__runFontsCssProbe()", await_promise=True)
    cdp_errors = session.drain_errors()
    merged: dict[str, Any] = dict(data) if isinstance(data, Mapping) else {}
    merged["cdp_page_errors"] = list(cdp_errors.get("page_errors") or [])
    merged["cdp_console_errors"] = list(cdp_errors.get("console_errors") or [])
    return evaluate_fonts_css_media(
        merged,
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


# ---------------------------------------------------------------------------
# Concrete Headless CDP Session (captures CDP pageerror + console.error)
# ---------------------------------------------------------------------------


class EventRecordingDevTools(DevTools):
    """DevTools WebSocket client that retains async CDP events during calls."""

    def __init__(self, ws_url: str, *, timeout: float = 30.0) -> None:
        super().__init__(ws_url)
        self.sock.settimeout(timeout)
        self.events: list[dict[str, Any]] = []

    def call(self, method: str, **params: Any) -> dict[str, Any]:
        self.next_id += 1
        self._send(json.dumps({"id": self.next_id, "method": method, "params": params}))
        while True:
            reply = json.loads(self._read_message())
            if reply.get("id") == self.next_id:
                return reply
            if "method" in reply:
                self.events.append(reply)


def extract_cdp_errors(events: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    """Extract unhandled page exceptions and console/log errors from CDP events."""
    page_errors: list[str] = []
    console_errors: list[str] = []
    for ev in events:
        method = ev.get("method")
        params = ev.get("params") if isinstance(ev.get("params"), Mapping) else {}
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails")
            if isinstance(details, Mapping):
                exc_obj = details.get("exception")
                desc = (
                    exc_obj.get("description") if isinstance(exc_obj, Mapping) else None
                )
                text = desc or details.get("text") or "Runtime.exceptionThrown"
                page_errors.append(str(text))
            else:
                page_errors.append("Runtime.exceptionThrown")
        elif method == "Runtime.consoleAPICalled":
            if params.get("type") == "error":
                args = params.get("args") or []
                parts = []
                for arg in args:
                    if isinstance(arg, Mapping):
                        parts.append(
                            str(arg.get("value") or arg.get("description") or "")
                        )
                console_errors.append(
                    " ".join(p for p in parts if p) or "console.error"
                )
        elif method == "Log.entryAdded":
            entry = params.get("entry")
            if isinstance(entry, Mapping) and entry.get("level") == "error":
                text = str(entry.get("text") or "Log.entryAdded error")
                # Ignore synthetic favicon 404s if Chromium ever requests one.
                if "favicon.ico" not in text:
                    console_errors.append(text)
    return {"page_errors": page_errors, "console_errors": console_errors}


class HeadlessCdpSession:
    """Strictly headless Chrome DevTools Protocol browser session."""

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
        self._proc: subprocess.Popen[bytes] | None = None
        self._browser_dt: EventRecordingDevTools | None = None
        self._page_dt: EventRecordingDevTools | None = None

    def __enter__(self) -> HeadlessCdpSession:
        base_tmp = os.environ.get("TMP") or None
        self._tmp_dir = tempfile.TemporaryDirectory(
            prefix="boring-breakage-profile-",
            dir=base_tmp,
            ignore_cleanup_errors=True,
        )
        try:
            profile = Path(self._tmp_dir.name)
            args = build_headless_chrome_args(profile, extra_args=self.extra_args)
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
            self._browser_dt = EventRecordingDevTools(f"ws://127.0.0.1:{port}{ws_path}")

            page_ws = self._discover_page_ws(port)
            self._page_dt = EventRecordingDevTools(page_ws)
            self._page_dt.call("Page.enable")
            self._page_dt.call("Runtime.enable")
            with contextlib.suppress(Exception):
                self._page_dt.call("Log.enable")
            self._page_dt.events.clear()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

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

    def __exit__(self, *exc: object) -> None:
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
        if self._tmp_dir is not None:
            tmp_path = self._tmp_dir.name
            with contextlib.suppress(OSError):
                self._tmp_dir.cleanup()
            shutil.rmtree(tmp_path, ignore_errors=True)
            self._tmp_dir = None

    def _wait_document_ready(
        self, expected_url: str | None = None, timeout: float = 15.0
    ) -> None:
        expected_origin = ""
        expected_path = ""
        if expected_url:
            parsed = urllib.parse.urlsplit(expected_url)
            if parsed.scheme and parsed.netloc:
                expected_origin = f"{parsed.scheme}://{parsed.netloc}".lower()
                expected_path = parsed.path or "/"

        deadline = time.monotonic() + timeout
        last_state: Any = None
        while time.monotonic() < deadline:
            try:
                state = self.evaluate(
                    "({readyState: document.readyState, "
                    "origin: window.location.origin, "
                    "pathname: window.location.pathname})"
                )
            except Exception as exc:
                last_state = f"error: {exc}"
                time.sleep(0.05)
                continue

            last_state = state
            if isinstance(state, Mapping) and state.get("readyState") == "complete":
                if not expected_origin:
                    return
                cur_origin = str(state.get("origin") or "").lower()
                cur_path = str(state.get("pathname") or "/")
                if cur_origin == expected_origin and cur_path == expected_path:
                    return
            time.sleep(0.05)

        target_desc = expected_url or "document"
        raise TimeoutError(
            f"Timed out waiting for navigation to {target_desc} "
            f"(last state: {last_state!r})"
        )

    def navigate(self, url: str) -> None:
        assert self._page_dt is not None
        self._page_dt.call("Page.navigate", url=url)
        time.sleep(0.05)
        self._wait_document_ready(expected_url=url)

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

    def drain_errors(self) -> dict[str, list[str]]:
        assert self._page_dt is not None
        events = list(self._page_dt.events)
        self._page_dt.events.clear()
        return extract_cdp_errors(events)


# ---------------------------------------------------------------------------
# Suite orchestration, reporting, and baseline comparison
# ---------------------------------------------------------------------------


def parse_suites(raw_suites: Sequence[str] | None) -> tuple[str, ...]:
    """Parse CLI --suite arguments into a deduplicated canonical tuple."""
    if not raw_suites:
        return ALL_SUITES
    requested: set[str] = set()
    for token in raw_suites:
        for item in token.split(","):
            name = item.strip().lower()
            if not name:
                continue
            if name == "all":
                return ALL_SUITES
            if name not in SUITE_METADATA:
                valid = ", ".join(ALL_SUITES)
                raise ValueError(f"Unknown suite {name!r}. Valid suites: {valid}")
            requested.add(name)
    if not requested:
        return ALL_SUITES
    return tuple(s for s in ALL_SUITES if s in requested)


def run_breakage_suite(
    session: BreakageSession,
    server: BreakageFixtureServer,
    suites: Sequence[str] = ALL_SUITES,
) -> list[CheckResult]:
    """Execute selected anti-breakage coherence checks against session and server."""
    runners: dict[
        str, Callable[[BreakageSession, BreakageFixtureServer], CheckResult]
    ] = {
        "fingerprint_coherence": _run_fingerprint_coherence,
        "canvas_textmetrics": _run_canvas_textmetrics,
        "storage_partitioning": _run_storage_partitioning,
        "cross_origin_cors": _run_cross_origin_cors,
        "realtime_streams": _run_realtime_streams,
        "wasm_and_crypto": _run_wasm_and_crypto,
        "history_spa_forms": _run_history_spa_forms,
        "fonts_css_media": _run_fonts_css_media,
    }
    results: list[CheckResult] = []
    for suite_id in suites:
        t0 = time.monotonic()
        if suite_id not in runners:
            raise ValueError(f"Unknown suite: {suite_id}")
        try:
            res = runners[suite_id](session, server)
        except Exception as exc:
            name, category = SUITE_METADATA[suite_id]
            res = CheckResult(
                id=suite_id,
                name=name,
                category=category,
                status="fail",
                duration_ms=(time.monotonic() - t0) * 1000.0,
                summary=f"Check raised {type(exc).__name__}: {exc}",
            )
        results.append(res)
    return results


def build_report(
    results: Sequence[CheckResult],
    *,
    browser_exe: str = "",
    label: str = "",
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic machine-readable JSON anti-breakage report."""
    passed = sum(1 for r in results if r.status == "pass")
    failed = sum(1 for r in results if r.status != "pass")
    total = len(results)
    pass_rate = round((passed / total) * 100.0, 1) if total > 0 else 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at or datetime.now(UTC).isoformat(),
        "mode": "headless",
        "label": label,
        "browser": {
            "exe": browser_exe,
            "platform": sys.platform,
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "summary": {
            "total": total,
            "passed": passed,
            "failed": failed,
            "pass_rate_pct": pass_rate,
            "overall_ok": failed == 0 and total > 0,
        },
        "checks": [r.to_dict() for r in results],
    }


def compare_against_baseline(
    current: Mapping[str, Any], baseline: Mapping[str, Any]
) -> dict[str, Any]:
    """Compare a current report against a baseline report for regressions."""
    base_by_id = {
        c["id"]: c.get("status", "unknown")
        for c in baseline.get("checks", [])
        if isinstance(c, Mapping) and "id" in c
    }
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []
    for c in current.get("checks", []):
        cid = c["id"]
        cur_status = c.get("status", "unknown")
        prev_status = base_by_id.get(cid)
        if prev_status == "pass" and cur_status != "pass":
            regressions.append(
                {
                    "id": cid,
                    "previous": str(prev_status),
                    "current": str(cur_status),
                    "summary": str(c.get("summary", "")),
                }
            )
        elif prev_status == "fail" and cur_status == "pass":
            improvements.append(
                {
                    "id": cid,
                    "previous": str(prev_status),
                    "current": str(cur_status),
                }
            )
    return {
        "ok": len(regressions) == 0,
        "regressions": regressions,
        "improvements": improvements,
    }


def render_markdown(
    report: Mapping[str, Any],
    *,
    baseline_diff: Mapping[str, Any] | None = None,
) -> str:
    """Render a concise GitHub-Flavored Markdown table (zero em dashes)."""
    summary = report.get("summary", {})
    lines = [
        "# Browser API & Anti-Breakage Coherence Suite",
        "",
        f"- Mode: `{report.get('mode', 'headless')}`",
    ]
    if report.get("label"):
        lines.append(f"- Label: {report['label']}")
    lines.extend(
        [
            f"- Result: {summary.get('passed', 0)}/{summary.get('total', 0)} passed, "
            f"{summary.get('failed', 0)} failed "
            f"({summary.get('pass_rate_pct', 0.0)}% pass rate)",
            "",
            "| Check | Category | Status | Duration (ms) | Summary |",
            "| --- | --- | --- | ---: | --- |",
        ]
    )
    for chk in report.get("checks", []):
        status_badge = str(chk.get("status", "")).upper()
        summary_cell = str(chk.get("summary", "")).replace("|", "\\|")
        lines.append(
            f"| `{chk.get('id', '')}` ({chk.get('name', '')}) | "
            f"{chk.get('category', '')} | **{status_badge}** | "
            f"{chk.get('duration_ms', 0):.1f} | {summary_cell} |"
        )

    notes_lines: list[str] = []
    for chk in report.get("checks", []):
        for note in chk.get("notes", []):
            notes_lines.append(f"- `{chk['id']}`: {note}")
    if notes_lines:
        lines.extend(["", "## Notes", "", *notes_lines])

    if baseline_diff is not None:
        lines.extend(["", "## Baseline Comparison", ""])
        regs = baseline_diff.get("regressions", [])
        imps = baseline_diff.get("improvements", [])
        if regs:
            lines.append(f"- Regressions ({len(regs)}):")
            for reg in regs:
                lines.append(
                    f"  - `{reg['id']}`: {reg['previous']} -> {reg['current']} "
                    f"({reg['summary']})"
                )
        else:
            lines.append("- Regressions: none")
        if imps:
            lines.append(f"- Improvements ({len(imps)}):")
            for imp in imps:
                lines.append(
                    f"  - `{imp['id']}`: {imp['previous']} -> {imp['current']}"
                )

    lines.append("")
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description=(
            "Strictly headless Browser API & Anti-Breakage Coherence Suite "
            "(zero external network traffic, zero visible windows)."
        )
    )
    ap.add_argument(
        "--headless",
        action="store_true",
        default=True,
        help="Enforce strict --headless=new execution (always enabled).",
    )
    ap.add_argument(
        "--headful",
        action="store_true",
        default=False,
        help=argparse.SUPPRESS,
    )
    ap.add_argument(
        "--no-headless",
        dest="no_headless",
        action="store_true",
        default=False,
        help=argparse.SUPPRESS,
    )
    ap.add_argument(
        "--browser",
        default=os.environ.get("BORING_EXE", DEFAULT_BORING_CHROME),
        help="Path to Chromium / Boring Browser executable.",
    )
    ap.add_argument(
        "--suite",
        action="append",
        help="Comma-separated check IDs to run (default: all 8).",
    )
    ap.add_argument(
        "--list-suites",
        action="store_true",
        help="Print available anti-breakage check IDs and exit.",
    )
    ap.add_argument(
        "--label",
        default="",
        help="Optional run label recorded in the JSON and Markdown reports.",
    )
    ap.add_argument(
        "--json",
        dest="json_out",
        type=Path,
        default=None,
        help="Write machine-readable JSON report to this file path.",
    )
    ap.add_argument(
        "--markdown",
        dest="md_out",
        type=Path,
        default=None,
        help="Write Markdown table report to this file path.",
    )
    ap.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Compare against a prior JSON report and fail on any regression.",
    )
    ap.add_argument(
        "--extra-arg",
        action="append",
        default=[],
        help="Additional Chromium switch (headful switches are forbidden).",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and print planned checks without launching a browser.",
    )
    return ap.parse_args(argv)


def main(
    argv: Sequence[str] | None = None,
    *,
    session_factory: Callable[[Path, Sequence[str]], Any] | None = None,
    server_factory: Callable[[], BreakageFixtureServer] = BreakageFixtureServer,
) -> int:
    opts = parse_args(argv)
    if opts.headful or opts.no_headless:
        print(
            "error: headful mode is forbidden in check_site_breakage "
            "(strictly --headless=new only)",
            file=sys.stderr,
        )
        return 2

    if opts.list_suites:
        for sid in ALL_SUITES:
            name, category = SUITE_METADATA[sid]
            print(f"{sid}\t{category}\t{name}")
        return 0

    try:
        suites = parse_suites(opts.suite)
        build_headless_chrome_args(Path("dry-run-profile"), extra_args=opts.extra_arg)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if opts.dry_run:
        print(
            json.dumps(
                {
                    "mode": "headless",
                    "browser": str(opts.browser),
                    "suites": list(suites),
                    "local_hosts": list(LOCAL_HOSTS),
                    "host_resolver_rules": host_resolver_rules(),
                },
                indent=2,
            )
        )
        return 0

    chrome_path = Path(opts.browser)
    if session_factory is None and not chrome_path.is_file():
        print(f"error: browser binary not found: {chrome_path}", file=sys.stderr)
        return 2

    factory = session_factory or (
        lambda exe, extra: HeadlessCdpSession(exe, extra_args=extra)
    )

    with server_factory() as server, factory(chrome_path, opts.extra_arg) as session:
        results = run_breakage_suite(session, server, suites=suites)

    report = build_report(results, browser_exe=str(chrome_path), label=opts.label)

    baseline_diff: dict[str, Any] | None = None
    if opts.baseline is not None:
        baseline_data = json.loads(opts.baseline.read_text(encoding="utf-8"))
        baseline_diff = compare_against_baseline(report, baseline_data)
        report["baseline_comparison"] = baseline_diff

    md = render_markdown(report, baseline_diff=baseline_diff)

    if opts.json_out is not None:
        opts.json_out.parent.mkdir(parents=True, exist_ok=True)
        opts.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if opts.md_out is not None:
        opts.md_out.parent.mkdir(parents=True, exist_ok=True)
        opts.md_out.write_text(md, encoding="utf-8")

    print(md)

    if not report["summary"]["overall_ok"]:
        return 1
    if baseline_diff is not None and not baseline_diff["ok"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
