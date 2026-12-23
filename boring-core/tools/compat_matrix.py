#!/usr/bin/env python3
r"""Strictly headless-safe website compatibility & daily-driver workflow harness.

Starts a deterministic local multi-host HTTP server on 127.0.0.1 (using safe
ephemeral ports via safe_ports.py) and exercises seven everyday web workflows
inside a temporary profile with zero external network calls and zero visible
browser windows:

  1. media_codecs          HTML5 video/audio codec & MSE capability probe
  2. pdf_print             PDF generation / print-to-PDF check
  3. oauth_cookies         OAuth / popup-redirect & SameSite cookie flow
  4. clipboard_a11y        Clipboard & keyboard navigation accessibility
  5. webauthn_passkey      WebAuthn / passkey API presence
  6. graphics_fingerprint  WebGPU / Canvas / WebGL rendering under fingerprint
                           protections
  7. session_discard       Session storage & tab-discard recovery
  8. webrtc_privacy        Local WebRTC RTCPeerConnection SDP/ICE negotiation
                           and RFC 1918 private IP leak check
  9. webrtc_loopback       Local in-page RTCPeerConnection A<->B loopback ICE,
                           DataChannel round-trip, synthetic MediaStream, and
                           candidate-type / RFC 1918 leak check
 10. gpu_video_decode      MediaCapabilities decodingInfo() probe across H.264,
                           VP9, AV1, HEVC plus WebGL/WebGPU adapter report
 11. gpu_resilience        Optional WebGL / software fallback & context-loss
                           resilience probe (--suite gpu_resilience)

Outputs:
  - Machine-readable JSON report (--json)
  - GitHub-Flavored Markdown compatibility matrix (stdout and --markdown)
  - Optional --baseline <prev.json> regression gate exiting non-zero on
    any check regressing to fail.

Usage:
  python compat_matrix.py --json compat.json --markdown compat.md
  python compat_matrix.py --suite media_codecs,pdf_print,oauth_cookies
  python compat_matrix.py --list-suites
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import ipaddress
import json
import os
import platform
import re
import shutil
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
from http.cookies import SimpleCookie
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

APP_HOST = "app.boring-compat.localhost"
IDP_HOST = "idp.boring-compat.localhost"
CDN_HOST = "cdn.boring-compat.localhost"
LOCAL_HOSTS: tuple[str, ...] = (APP_HOST, IDP_HOST, CDN_HOST)

ALL_SUITES: tuple[str, ...] = (
    "media_codecs",
    "pdf_print",
    "oauth_cookies",
    "clipboard_a11y",
    "webauthn_passkey",
    "graphics_fingerprint",
    "session_discard",
    "webrtc_privacy",
    "webrtc_loopback",
    "gpu_video_decode",
)

GPU_RESILIENCE_SUITE = "gpu_resilience"
OPTIONAL_SUITES: tuple[str, ...] = (GPU_RESILIENCE_SUITE,)
AVAILABLE_SUITES: tuple[str, ...] = (*ALL_SUITES, *OPTIONAL_SUITES)

SUITE_METADATA: dict[str, tuple[str, str]] = {
    "media_codecs": ("HTML5 Media Codecs & MSE", "Media"),
    "pdf_print": ("PDF Generation / Print-to-PDF", "Documents"),
    "oauth_cookies": ("OAuth Popup/Redirect & SameSite Cookies", "Auth & Sessions"),
    "clipboard_a11y": ("Clipboard & Keyboard Accessibility", "Accessibility"),
    "webauthn_passkey": ("WebAuthn / Passkey API Presence", "Auth & Security"),
    "graphics_fingerprint": (
        "Canvas / WebGL / WebGPU Under Fingerprint Noise",
        "Graphics & Privacy",
    ),
    "session_discard": ("Session Storage & Tab-Discard Recovery", "Reliability"),
    "webrtc_privacy": (
        "WebRTC SDP/ICE Negotiation & Local IP Leak Check",
        "Comms & Privacy",
    ),
    "webrtc_loopback": (
        "WebRTC Loopback ICE, DataChannel & Synthetic MediaStream",
        "Comms & Privacy",
    ),
    "gpu_video_decode": (
        "GPU Video Decode (MediaCapabilities) & Graphics Adapter",
        "Media & Graphics",
    ),
    "gpu_resilience": (
        "WebGL / Software Fallback & Graphics Resilience",
        "Graphics & Reliability",
    ),
}

_PDF_VERSION_RE = re.compile(rb"^%PDF-(\d+\.\d+)")
_WIDE_CAP_RE = re.compile(r"kDrmPlaybackAvailable\s*=\s*(true|false)\s*;")


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one compatibility workflow probe."""

    id: str
    name: str
    category: str
    status: str  # "pass" | "warn" | "fail" | "skip"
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


class CompatSession(Protocol):
    """Minimal headless browser session interface (mockable offline)."""

    def navigate(self, url: str) -> None: ...

    def reload(self) -> None: ...

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any: ...

    def print_to_pdf(self) -> str: ...

    def grant_permissions(self, origin: str, permissions: Sequence[str]) -> None: ...

    def dispatch_key(self, key: str, *, code: str = "", key_code: int = 0) -> None: ...

    def dispatch_click(self, x: float, y: float) -> None: ...


# ---------------------------------------------------------------------------
# Strict headless launch builder (never allows headful browser windows)
# ---------------------------------------------------------------------------


def host_resolver_rules() -> str:
    return ", ".join(f"MAP {host} 127.0.0.1" for host in LOCAL_HOSTS)


def build_headless_chrome_args(
    user_data_dir: str | Path,
    *,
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
            raise ValueError(f"Headful switch is forbidden in compat_matrix: {arg!r}")
        if name == "headless":
            continue
        filtered_extra.append(arg)

    return [
        "--headless=new",
        "--no-first-run",
        "--disable-fre",
        "--disable-default-apps",
        "--disable-background-networking",
        "--remote-allow-origins=*",
        "--remote-debugging-port=0",
        "--disable-backgrounding-occluded-windows",
        "--disable-features=CalculateNativeWinOcclusion",
        f"--window-position={OFFSCREEN}",
        "--window-size=1360,900",
        f"--user-data-dir={user_data_dir}",
        f"--host-resolver-rules={host_resolver_rules()}",
        *filtered_extra,
    ]


def declared_drm_available(capabilities_path: Path | None = None) -> bool | None:
    """Read kDrmPlaybackAvailable from boring_capabilities.h if present."""
    path = capabilities_path or (
        _TOOLS_DIR.parent / "components" / "boring" / "core" / "boring_capabilities.h"
    )
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    match = _WIDE_CAP_RE.search(text)
    if not match:
        return None
    return match.group(1) == "true"


# ---------------------------------------------------------------------------
# Deterministic local multi-host HTTP fixture server
# ---------------------------------------------------------------------------


def _html_media() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat Media</title></head>
<body>
<video id="v" muted playsinline></video>
<audio id="a"></audio>
<script>
window.__compatRunMediaProbe = async function() {
  const v = document.getElementById('v');
  const a = document.getElementById('a');
  const videoTypes = {
    vp9: 'video/webm; codecs="vp9"',
    vp8: 'video/webm; codecs="vp8"',
    av1: 'video/mp4; codecs="av01.0.04M.08"',
    h264: 'video/mp4; codecs="avc1.42E01E"'
  };
  const audioTypes = {
    opus: 'audio/webm; codecs="opus"',
    vorbis: 'audio/ogg; codecs="vorbis"',
    flac: 'audio/flac',
    wav: 'audio/wav',
    aac: 'audio/mp4; codecs="mp4a.40.2"'
  };
  const videoCanPlay = {};
  for (const [k, mime] of Object.entries(videoTypes)) {
    videoCanPlay[k] = v.canPlayType(mime);
  }
  const audioCanPlay = {};
  for (const [k, mime] of Object.entries(audioTypes)) {
    audioCanPlay[k] = a.canPlayType(mime);
  }
  const mseAvailable = typeof window.MediaSource === 'function' &&
                       typeof MediaSource.isTypeSupported === 'function';
  const mse = {
    vp9: mseAvailable ? MediaSource.isTypeSupported(videoTypes.vp9) : false,
    vp8: mseAvailable ? MediaSource.isTypeSupported(videoTypes.vp8) : false,
    opus: mseAvailable ? MediaSource.isTypeSupported(audioTypes.opus) : false,
    h264: mseAvailable ? MediaSource.isTypeSupported(videoTypes.h264) : false
  };
  const audioContextAvailable =
      typeof (window.AudioContext || window.webkitAudioContext) === 'function';
  const emeApiPresent =
      typeof navigator.requestMediaKeySystemAccess === 'function';
  let widevineAvailable = false;
  let clearKeyAvailable = false;
  if (emeApiPresent) {
    try {
      await navigator.requestMediaKeySystemAccess('org.w3.clearkey', [{
        initDataTypes: ['keyids'],
        videoCapabilities: [{contentType: 'video/webm; codecs="vp8"'}]
      }]);
      clearKeyAvailable = true;
    } catch (e) {}
    try {
      await navigator.requestMediaKeySystemAccess('com.widevine.alpha', [{
        initDataTypes: ['cenc'],
        videoCapabilities: [{contentType: 'video/mp4; codecs="avc1.42E01E"'}]
      }]);
      widevineAvailable = true;
    } catch (e) {}
  }
  return {
    video_can_play: videoCanPlay,
    audio_can_play: audioCanPlay,
    media_source_supported: mseAvailable,
    mse: mse,
    audio_context_available: audioContextAvailable,
    eme_api_present: emeApiPresent,
    clearkey_available: clearKeyAvailable,
    widevine_available: widevineAvailable
  };
};
</script>
</body>
</html>
"""


def _html_pdf() -> str:
    return """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Compat Print to PDF</title>
<style>
@page { size: letter; margin: 16mm; }
body { font-family: sans-serif; color: #111; }
table { border-collapse: collapse; width: 100%; }
td, th { border: 1px solid #999; padding: 6px; }
</style>
</head>
<body>
<h1>Boring Compatibility Print Fixture</h1>
<p id="marker">BORING_COMPAT_PDF_OK</p>
<table>
  <tr><th>Workflow</th><th>Status</th></tr>
  <tr><td>PDF Export</td><td>Ready</td></tr>
</table>
</body>
</html>
"""


def _html_oauth_start(port: int) -> str:
    redirect_uri = urllib.parse.quote(
        f"http://{APP_HOST}:{port}/oauth/callback", safe=""
    )
    idp_base = f"http://{IDP_HOST}:{port}/oauth/authorize"
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat OAuth Start</title></head>
<body>
<h1>OAuth Relying Party</h1>
<a id="oauth-redirect" href="{idp_base}?client_id=boring_compat&state=state_ok_42&mode=redirect&redirect_uri={redirect_uri}">Sign in via redirect</a>
<button id="oauth-popup" type="button">Sign in via popup</button>
<script>
window.__popupResult = null;
window.addEventListener('message', function(ev) {{
  if (ev.origin === window.location.origin && ev.data && ev.data.type === 'oauth_done') {{
    window.__popupResult = ev.data;
  }}
}});
document.getElementById('oauth-popup').addEventListener('click', function() {{
  window.open(
    '{idp_base}?client_id=boring_compat&state=state_ok_42&mode=popup&redirect_uri={redirect_uri}',
    'boring_oauth_popup',
    'width=480,height=560'
  );
}});
</script>
</body>
</html>
"""


def _html_oauth_callback(
    *,
    code: str,
    state: str,
    mode: str,
    lax_cookie_sent: bool,
    app_origin: str,
) -> str:
    payload = json.dumps(
        {
            "type": "oauth_done",
            "ok": code == "auth_code_99" and state == "state_ok_42",
            "code": code,
            "state": state,
            "mode": mode,
            "samesite_lax_sent_on_redirect": lax_cookie_sent,
        }
    )
    target = json.dumps(app_origin)
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat OAuth Callback</title></head>
<body>
<div id="callback-status">done</div>
<script>
window.__oauthCallback = {payload};
if ({json.dumps(mode)} === 'popup' && window.opener) {{
  window.opener.postMessage(window.__oauthCallback, {target});
  window.close();
}}
</script>
</body>
</html>
"""


def _html_a11y() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat A11y & Clipboard</title></head>
<body>
<a id="skip-link" href="#main-content">Skip to main content</a>
<nav aria-label="Primary">
  <button id="btn-toggle" type="button" aria-expanded="false">Toggle menu</button>
  <button id="btn-open-dialog" type="button">Open dialog</button>
</nav>
<main id="main-content">
  <input id="text-field" type="text" aria-label="Note input" value="hello">
  <div id="live-status" aria-live="polite"></div>
  <div id="modal-dialog" role="dialog" aria-modal="true" hidden>
    <button id="btn-close-dialog" type="button">Close</button>
  </div>
</main>
<script>
const toggle = document.getElementById('btn-toggle');
const openBtn = document.getElementById('btn-open-dialog');
const dialog = document.getElementById('modal-dialog');
const closeBtn = document.getElementById('btn-close-dialog');
const live = document.getElementById('live-status');
toggle.addEventListener('click', () => {
  const next = toggle.getAttribute('aria-expanded') !== 'true';
  toggle.setAttribute('aria-expanded', String(next));
  live.textContent = next ? 'Expanded' : 'Collapsed';
});
openBtn.addEventListener('click', () => {
  dialog.hidden = false;
  closeBtn.focus();
});
function closeDialog() {
  if (!dialog.hidden) {
    dialog.hidden = true;
    openBtn.focus();
  }
}
closeBtn.addEventListener('click', closeDialog);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    closeDialog();
  }
});
window.__compatTestClipboard = async function() {
  const apiPresent = !!(navigator.clipboard &&
      typeof navigator.clipboard.writeText === 'function' &&
      typeof navigator.clipboard.readText === 'function');
  let asyncRoundtrip = false;
  let asyncError = '';
  if (apiPresent) {
    try {
      await navigator.clipboard.writeText('boring-compat-clip-42');
      const back = await navigator.clipboard.readText();
      asyncRoundtrip = (back === 'boring-compat-clip-42');
    } catch (e) {
      asyncError = String(e && e.name ? e.name : e);
    }
  }
  let eventHandled = false;
  try {
    const dt = new DataTransfer();
    dt.setData('text/plain', 'boring-event-clip');
    const ev = new ClipboardEvent('paste', {clipboardData: dt, cancelable: true});
    document.addEventListener('paste', (e) => {
      eventHandled = e.clipboardData && e.clipboardData.getData('text/plain') === 'boring-event-clip';
    }, {once: true});
    document.dispatchEvent(ev);
  } catch (e) {}
  return {
    clipboard_api_present: apiPresent,
    clipboard_async_roundtrip: asyncRoundtrip,
    clipboard_event_roundtrip: eventHandled,
    clipboard_error: asyncError
  };
};
</script>
</body>
</html>
"""


def _html_webauthn() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat WebAuthn</title></head>
<body>
<script>
window.__compatRunWebAuthnProbe = async function() {
  const secure = !!window.isSecureContext;
  const pkc = typeof window.PublicKeyCredential === 'function';
  const credsCreate = !!(navigator.credentials && typeof navigator.credentials.create === 'function');
  const credsGet = !!(navigator.credentials && typeof navigator.credentials.get === 'function');
  let uvpaaResolved = false;
  let uvpaaValue = null;
  let conditionalResolved = false;
  let conditionalValue = null;
  let abortErrorName = '';

  if (pkc && typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
    try {
      uvpaaValue = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      uvpaaResolved = (typeof uvpaaValue === 'boolean');
    } catch (e) {}
  }
  if (pkc && typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
    try {
      conditionalValue = await PublicKeyCredential.isConditionalMediationAvailable();
      conditionalResolved = (typeof conditionalValue === 'boolean');
    } catch (e) {}
  }
  if (pkc && credsGet) {
    try {
      const ac = new AbortController();
      ac.abort();
      await navigator.credentials.get({
        signal: ac.signal,
        publicKey: {
          challenge: new Uint8Array([1, 2, 3, 4]),
          timeout: 1000,
          rpId: window.location.hostname,
          allowCredentials: []
        }
      });
    } catch (e) {
      abortErrorName = e && e.name ? String(e.name) : String(e);
    }
  }
  return {
    is_secure_context: secure,
    public_key_credential_present: pkc,
    credentials_create_present: credsCreate,
    credentials_get_present: credsGet,
    uvpaa_resolved: uvpaaResolved,
    uvpaa_value: uvpaaValue,
    conditional_mediation_resolved: conditionalResolved,
    conditional_mediation_value: conditionalValue,
    abort_signal_handled: abortErrorName === 'AbortError',
    abort_error_name: abortErrorName
  };
};
</script>
</body>
</html>
"""


def _html_graphics() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat Graphics</title></head>
<body>
<canvas id="c2d" width="120" height="60"></canvas>
<canvas id="cgl" width="64" height="64"></canvas>
<script>
window.__compatRunGraphicsProbe = async function() {
  let canvas2dOk = false;
  let canvasNonzeroPixels = false;
  let canvasDataUrlPng = false;
  let canvasMeasureTextPositive = false;
  let canvasError = '';
  try {
    const c = document.getElementById('c2d');
    const ctx = c.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#4f46e5';
      ctx.fillRect(0, 0, 120, 60);
      ctx.fillStyle = '#ffffff';
      ctx.font = '14px sans-serif';
      const metrics = ctx.measureText('Boring Compat');
      canvasMeasureTextPositive = metrics && metrics.width > 0;
      ctx.fillText('Boring Compat', 8, 32);
      const px = ctx.getImageData(10, 10, 4, 4).data;
      let sum = 0;
      for (let i = 0; i < px.length; i++) sum += px[i];
      canvasNonzeroPixels = sum > 0;
      const url = c.toDataURL('image/png');
      canvasDataUrlPng = url.startsWith('data:image/png;base64,') && url.length > 64;
      canvas2dOk = true;
    }
  } catch (e) {
    canvasError = String(e);
  }

  let webglContextCreated = false;
  let webglKind = '';
  let webglDrawOk = false;
  let webglRenderer = '';
  try {
    const glc = document.getElementById('cgl');
    let gl = glc.getContext('webgl2');
    if (gl) {
      webglKind = 'webgl2';
    } else {
      gl = glc.getContext('webgl');
      if (gl) webglKind = 'webgl';
    }
    if (gl) {
      webglContextCreated = true;
      webglRenderer = String(gl.getParameter(gl.RENDERER) || '');
      gl.clearColor(0.25, 0.5, 0.75, 1.0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      const out = new Uint8Array(4);
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, out);
      webglDrawOk = out[3] > 0 && (out[0] > 0 || out[1] > 0 || out[2] > 0);
    }
  } catch (e) {}

  const webgpuApiPresent = 'gpu' in navigator && !!navigator.gpu &&
      typeof navigator.gpu.requestAdapter === 'function';
  let webgpuAdapterAvailable = false;
  if (webgpuApiPresent) {
    try {
      const adapter = await Promise.race([
        navigator.gpu.requestAdapter(),
        new Promise((resolve) => setTimeout(() => resolve(null), 1500))
      ]);
      webgpuAdapterAvailable = !!adapter;
    } catch (e) {}
  }

  return {
    canvas_2d_ok: canvas2dOk,
    canvas_nonzero_pixels: canvasNonzeroPixels,
    canvas_data_url_png: canvasDataUrlPng,
    canvas_measure_text_positive: canvasMeasureTextPositive,
    canvas_error: canvasError,
    webgl_context_created: webglContextCreated,
    webgl_kind: webglKind,
    webgl_draw_ok: webglDrawOk,
    webgl_renderer: webglRenderer,
    webgpu_api_present: webgpuApiPresent,
    webgpu_adapter_available: webgpuAdapterAvailable
  };
};
</script>
</body>
</html>
"""


def _html_session() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat Session</title></head>
<body>
<input id="draft" type="text" value="">
<script>
const draftEl = document.getElementById('draft');
function restoreDraft() {
  const saved = sessionStorage.getItem('boring_draft');
  if (saved !== null) {
    draftEl.value = saved;
  }
}
function persistDraft(reason) {
  sessionStorage.setItem('boring_draft', draftEl.value);
  sessionStorage.setItem('boring_last_lifecycle', reason);
}
window.addEventListener('pagehide', () => persistDraft('pagehide'));
document.addEventListener('freeze', () => persistDraft('freeze'));
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    persistDraft('visibilitychange');
  }
});
restoreDraft();

window.__compatSeedSession = function() {
  sessionStorage.setItem('boring_session_key', 'sess-val-101');
  localStorage.setItem('boring_local_key', 'local-val-202');
  history.replaceState({step: 'seeded', token: 'hist-303'}, '', window.location.href);
  draftEl.value = 'unsaved-draft-404';
  document.dispatchEvent(new Event('freeze'));
  return true;
};
window.__compatReadSession = function() {
  return {
    session_val: sessionStorage.getItem('boring_session_key'),
    local_val: localStorage.getItem('boring_local_key'),
    history_token: history.state ? history.state.token : null,
    draft_val: draftEl.value,
    last_lifecycle: sessionStorage.getItem('boring_last_lifecycle') || ''
  };
};
</script>
</body>
</html>
"""


def _html_session_other() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat Session Other</title></head>
<body><p>Other page</p></body>
</html>
"""


def _html_webrtc() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat WebRTC Privacy</title></head>
<body>
<script>
window.__compatRunWebRtcProbe = async function() {
  const present = typeof window.RTCPeerConnection === 'function';
  if (!present) {
    return {
      rtc_peer_connection_present: false,
      offer_answer_ok: false,
      ice_gathering_completed: false,
      data_channel_opened: false,
      candidates: [],
      offer_sdp: '',
      answer_sdp: '',
      error: 'RTCPeerConnection missing'
    };
  }
  const candidates = [];
  let offerAnswerOk = false;
  let iceComplete = false;
  let dataChannelOpened = false;
  let offerSdp = '';
  let answerSdp = '';
  let error = '';
  let pc1 = null;
  let pc2 = null;
  try {
    pc1 = new RTCPeerConnection({iceServers: []});
    pc2 = new RTCPeerConnection({iceServers: []});
    const dc1 = pc1.createDataChannel('boring-compat-webrtc');
    dc1.onopen = () => { dataChannelOpened = true; };
    pc2.ondatachannel = (ev) => {
      if (ev.channel) {
        ev.channel.onopen = () => { dataChannelOpened = true; };
      }
    };
    const gather1 = new Promise((resolve) => {
      pc1.onicegatheringstatechange = () => {
        if (pc1.iceGatheringState === 'complete') resolve(true);
      };
      pc1.onicecandidate = (ev) => {
        if (ev.candidate && ev.candidate.candidate) {
          candidates.push(String(ev.candidate.candidate));
          pc2.addIceCandidate(ev.candidate).catch(() => {});
        } else if (!ev.candidate) {
          resolve(true);
        }
      };
    });
    const gather2 = new Promise((resolve) => {
      pc2.onicegatheringstatechange = () => {
        if (pc2.iceGatheringState === 'complete') resolve(true);
      };
      pc2.onicecandidate = (ev) => {
        if (ev.candidate && ev.candidate.candidate) {
          candidates.push(String(ev.candidate.candidate));
          pc1.addIceCandidate(ev.candidate).catch(() => {});
        } else if (!ev.candidate) {
          resolve(true);
        }
      };
    });
    const offer = await pc1.createOffer();
    await pc1.setLocalDescription(offer);
    await pc2.setRemoteDescription(offer);
    const answer = await pc2.createAnswer();
    await pc2.setLocalDescription(answer);
    await pc1.setRemoteDescription(answer);
    offerAnswerOk = true;

    const gathered = await Promise.race([
      Promise.all([gather1, gather2]).then(() => true),
      new Promise((resolve) => setTimeout(() => resolve(false), 3000))
    ]);
    iceComplete = !!gathered ||
      (pc1.iceGatheringState === 'complete' && pc2.iceGatheringState === 'complete');
    offerSdp = (pc1.localDescription && pc1.localDescription.sdp) || '';
    answerSdp = (pc2.localDescription && pc2.localDescription.sdp) || '';
  } catch (e) {
    error = String(e && e.message ? e.message : e);
  } finally {
    try { if (pc1) pc1.close(); } catch (e) {}
    try { if (pc2) pc2.close(); } catch (e) {}
  }
  return {
    rtc_peer_connection_present: present,
    offer_answer_ok: offerAnswerOk,
    ice_gathering_completed: iceComplete,
    data_channel_opened: dataChannelOpened,
    candidates: candidates,
    offer_sdp: offerSdp,
    answer_sdp: answerSdp,
    error: error
  };
};
</script>
</body>
</html>
"""


def _html_webrtc_loopback() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat WebRTC Loopback</title></head>
<body>
<canvas id="rtc-canvas" width="64" height="64"></canvas>
<script>
window.__compatRunWebRtcLoopbackProbe = async function() {
  const present = typeof window.RTCPeerConnection === 'function';
  if (!present) {
    return {
      rtc_peer_connection_present: false,
      offer_answer_ok: false,
      ice_connection_state: 'unsupported',
      ice_connected: false,
      ice_gathering_completed: false,
      data_channel_opened: false,
      data_channel_roundtrip_ok: false,
      synthetic_video_track_added: false,
      synthetic_audio_track_added: false,
      remote_tracks_received: 0,
      candidates: [],
      offer_sdp: '',
      answer_sdp: '',
      error: 'RTCPeerConnection missing'
    };
  }
  const candidates = [];
  let offerAnswerOk = false;
  let iceConnected = false;
  let iceState = 'new';
  let iceComplete = false;
  let dcOpened = false;
  let dcRoundtripOk = false;
  let synthVideoAdded = false;
  let synthAudioAdded = false;
  let remoteTracks = 0;
  let offerSdp = '';
  let answerSdp = '';
  let error = '';
  let pcA = null;
  let pcB = null;
  let drawTimer = null;
  let audioCtx = null;
  const localTracks = [];

  try {
    pcA = new RTCPeerConnection({iceServers: []});
    pcB = new RTCPeerConnection({iceServers: []});

    // Build a purely synthetic MediaStream (canvas + WebAudio) with zero camera/mic access.
    const canvas = document.getElementById('rtc-canvas');
    const ctx2d = canvas.getContext('2d');
    let frame = 0;
    const paint = () => {
      if (!ctx2d) return;
      ctx2d.fillStyle = '#4f46e5';
      ctx2d.fillRect(0, 0, 64, 64);
      ctx2d.fillStyle = '#ffffff';
      ctx2d.fillRect((frame * 4) % 56, 20, 8, 24);
      frame++;
    };
    paint();
    drawTimer = setInterval(paint, 100);

    if (typeof canvas.captureStream === 'function') {
      const vStream = canvas.captureStream(10);
      for (const track of vStream.getVideoTracks()) {
        localTracks.push(track);
        pcA.addTrack(track, vStream);
        synthVideoAdded = true;
      }
    }

    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (typeof AudioCtx === 'function') {
      try {
        audioCtx = new AudioCtx();
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        gain.gain.value = 0.0;
        const dest = audioCtx.createMediaStreamDestination();
        osc.connect(gain);
        gain.connect(dest);
        osc.start();
        for (const track of dest.stream.getAudioTracks()) {
          localTracks.push(track);
          pcA.addTrack(track, dest.stream);
          synthAudioAdded = true;
        }
      } catch (e) {}
    }

    pcB.ontrack = () => {
      remoteTracks++;
    };

    let resolveDcDone;
    const dcDone = new Promise((r) => { resolveDcDone = r; });
    const dcA = pcA.createDataChannel('boring-loopback-dc');
    dcA.onopen = () => {
      dcOpened = true;
      try { dcA.send('boring-ping'); } catch (e) {}
    };
    dcA.onmessage = (ev) => {
      if (ev.data === 'boring-pong') {
        dcRoundtripOk = true;
        resolveDcDone(true);
      }
    };
    pcB.ondatachannel = (ev) => {
      if (!ev.channel) return;
      ev.channel.onopen = () => { dcOpened = true; };
      ev.channel.onmessage = (msg) => {
        if (msg.data === 'boring-ping') {
          try { ev.channel.send('boring-pong'); } catch (e) {}
        }
      };
    };

    let resolveIceDone;
    const iceDone = new Promise((r) => { resolveIceDone = r; });
    const checkIce = () => {
      const sA = pcA.iceConnectionState;
      const sB = pcB.iceConnectionState;
      iceState = sA;
      if (sA === 'connected' || sA === 'completed' ||
          sB === 'connected' || sB === 'completed' ||
          pcA.connectionState === 'connected') {
        iceConnected = true;
        iceState = (sA === 'connected' || sA === 'completed') ? sA : 'connected';
        resolveIceDone(true);
      }
    };
    pcA.oniceconnectionstatechange = checkIce;
    pcB.oniceconnectionstatechange = checkIce;
    pcA.onconnectionstatechange = checkIce;
    pcB.onconnectionstatechange = checkIce;

    const gatherA = new Promise((resolve) => {
      pcA.onicecandidate = (ev) => {
        if (ev.candidate && ev.candidate.candidate) {
          candidates.push(String(ev.candidate.candidate));
          pcB.addIceCandidate(ev.candidate).catch(() => {});
        } else if (!ev.candidate) {
          resolve(true);
        }
      };
    });
    const gatherB = new Promise((resolve) => {
      pcB.onicecandidate = (ev) => {
        if (ev.candidate && ev.candidate.candidate) {
          candidates.push(String(ev.candidate.candidate));
          pcA.addIceCandidate(ev.candidate).catch(() => {});
        } else if (!ev.candidate) {
          resolve(true);
        }
      };
    });

    const offer = await pcA.createOffer();
    await pcA.setLocalDescription(offer);
    await pcB.setRemoteDescription(offer);
    const answer = await pcB.createAnswer();
    await pcB.setLocalDescription(answer);
    await pcA.setRemoteDescription(answer);
    offerAnswerOk = true;

    await Promise.race([
      Promise.all([iceDone, dcDone, gatherA, gatherB]),
      new Promise((resolve) => setTimeout(resolve, 4000))
    ]);
    checkIce();
    iceComplete = (pcA.iceGatheringState === 'complete' &&
                   pcB.iceGatheringState === 'complete');
    offerSdp = (pcA.localDescription && pcA.localDescription.sdp) || '';
    answerSdp = (pcB.localDescription && pcB.localDescription.sdp) || '';
  } catch (e) {
    error = String(e && e.message ? e.message : e);
  } finally {
    if (drawTimer !== null) clearInterval(drawTimer);
    for (const t of localTracks) {
      try { t.stop(); } catch (e) {}
    }
    try { if (audioCtx) await audioCtx.close(); } catch (e) {}
    try { if (pcA) pcA.close(); } catch (e) {}
    try { if (pcB) pcB.close(); } catch (e) {}
  }

  return {
    rtc_peer_connection_present: present,
    offer_answer_ok: offerAnswerOk,
    ice_connection_state: iceState,
    ice_connected: iceConnected,
    ice_gathering_completed: iceComplete,
    data_channel_opened: dcOpened,
    data_channel_roundtrip_ok: dcRoundtripOk,
    synthetic_video_track_added: synthVideoAdded,
    synthetic_audio_track_added: synthAudioAdded,
    remote_tracks_received: remoteTracks,
    candidates: candidates,
    offer_sdp: offerSdp,
    answer_sdp: answerSdp,
    error: error
  };
};
</script>
</body>
</html>
"""


def _html_gpu_video_decode() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat GPU Video Decode</title></head>
<body>
<canvas id="gpu-gl" width="32" height="32"></canvas>
<script>
window.__compatRunGpuVideoDecodeProbe = async function() {
  const mcPresent = !!(navigator.mediaCapabilities &&
      typeof navigator.mediaCapabilities.decodingInfo === 'function');
  const targets = {
    h264: 'video/mp4; codecs="avc1.640028"',
    vp9: 'video/webm; codecs="vp09.00.41.08"',
    av1: 'video/mp4; codecs="av01.0.08M.08"',
    hevc: 'video/mp4; codecs="hvc1.1.6.L120.90"'
  };
  const codecs = {};
  if (mcPresent) {
    for (const [key, contentType] of Object.entries(targets)) {
      try {
        const info = await navigator.mediaCapabilities.decodingInfo({
          type: 'file',
          video: {
            contentType: contentType,
            width: 1920,
            height: 1080,
            bitrate: 5000000,
            framerate: 30
          }
        });
        codecs[key] = {
          supported: !!(info && info.supported),
          smooth: !!(info && info.smooth),
          powerEfficient: !!(info && info.powerEfficient)
        };
      } catch (e) {
        codecs[key] = {
          supported: false,
          smooth: false,
          powerEfficient: false,
          error: String(e && e.message ? e.message : e)
        };
      }
    }
  }

  let webglAvailable = false;
  let webglKind = '';
  let webglVendor = '';
  let webglRenderer = '';
  try {
    const glCanvas = document.getElementById('gpu-gl');
    let gl = glCanvas.getContext('webgl2');
    if (gl) {
      webglKind = 'webgl2';
    } else {
      gl = glCanvas.getContext('webgl');
      if (gl) webglKind = 'webgl';
    }
    if (gl) {
      webglAvailable = true;
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        webglVendor = String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || '');
        webglRenderer = String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || '');
      }
      if (!webglVendor) webglVendor = String(gl.getParameter(gl.VENDOR) || '');
      if (!webglRenderer) webglRenderer = String(gl.getParameter(gl.RENDERER) || '');
    }
  } catch (e) {}

  const webgpuApiPresent = 'gpu' in navigator && !!navigator.gpu &&
      typeof navigator.gpu.requestAdapter === 'function';
  let webgpuAdapterAvailable = false;
  let webgpuAdapterInfo = {
    vendor: '',
    architecture: '',
    device: '',
    description: '',
    is_fallback_adapter: false
  };
  if (webgpuApiPresent) {
    try {
      const adapter = await Promise.race([
        navigator.gpu.requestAdapter(),
        new Promise((resolve) => setTimeout(() => resolve(null), 1500))
      ]);
      if (adapter) {
        webgpuAdapterAvailable = true;
        const info = adapter.info || {};
        webgpuAdapterInfo = {
          vendor: String(info.vendor || ''),
          architecture: String(info.architecture || ''),
          device: String(info.device || ''),
          description: String(info.description || ''),
          is_fallback_adapter: !!adapter.isFallbackAdapter
        };
      }
    } catch (e) {}
  }

  return {
    media_capabilities_api_present: mcPresent,
    codecs: codecs,
    webgl_available: webglAvailable,
    webgl_kind: webglKind,
    webgl_vendor: webglVendor,
    webgl_renderer: webglRenderer,
    webgpu_api_present: webgpuApiPresent,
    webgpu_adapter_available: webgpuAdapterAvailable,
    webgpu_adapter_info: webgpuAdapterInfo
  };
};
</script>
</body>
</html>
"""


def _html_gpu_resilience() -> str:
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Compat GPU Resilience</title></head>
<body>
<canvas id="res-2d" width="96" height="48"></canvas>
<canvas id="res-gl2" width="48" height="48"></canvas>
<canvas id="res-gl1" width="48" height="48"></canvas>
<script>
window.__compatRunGpuResilienceProbe = async function() {
  let canvas2dOk = false;
  let canvasError = '';
  try {
    const c2 = document.getElementById('res-2d');
    const ctx = c2.getContext('2d');
    if (ctx) {
      ctx.fillStyle = '#3b82f6';
      ctx.fillRect(0, 0, 96, 48);
      const px = ctx.getImageData(12, 12, 4, 4).data;
      let sum = 0;
      for (let i = 0; i < px.length; i++) sum += px[i];
      canvas2dOk = sum > 0;
    }
  } catch (e) {
    canvasError = String(e && e.message ? e.message : e);
  }

  function probeGl(canvasId, kind) {
    let created = false;
    let drawOk = false;
    let vendor = '';
    let renderer = '';
    let contextLostHandled = false;
    let error = '';
    try {
      const c = document.getElementById(canvasId);
      const gl = c.getContext(kind);
      if (gl) {
        created = true;
        const dbg = gl.getExtension('WEBGL_debug_renderer_info');
        if (dbg) {
          vendor = String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || '');
          renderer = String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || '');
        }
        if (!vendor) vendor = String(gl.getParameter(gl.VENDOR) || '');
        if (!renderer) renderer = String(gl.getParameter(gl.RENDERER) || '');
        gl.clearColor(0.2, 0.6, 0.4, 1.0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        const px = new Uint8Array(4);
        gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
        drawOk = px[3] > 0 && (px[0] > 0 || px[1] > 0 || px[2] > 0);
        const loseExt = gl.getExtension('WEBGL_lose_context');
        if (loseExt) {
          c.addEventListener('webglcontextlost', (ev) => {
            ev.preventDefault();
            contextLostHandled = true;
          }, {once: true});
          loseExt.loseContext();
          try { loseExt.restoreContext(); } catch (e) {}
        }
      }
    } catch (e) {
      error = String(e && e.message ? e.message : e);
    }
    return {created, drawOk, vendor, renderer, contextLostHandled, error};
  }

  const gl2 = probeGl('res-gl2', 'webgl2');
  const gl1 = probeGl('res-gl1', 'webgl');

  const webgpuApiPresent = 'gpu' in navigator && !!navigator.gpu &&
      typeof navigator.gpu.requestAdapter === 'function';
  let webgpuAdapterAvailable = false;
  let webgpuAdapterInfo = {};
  if (webgpuApiPresent) {
    try {
      const adapter = await Promise.race([
        navigator.gpu.requestAdapter(),
        new Promise((resolve) => setTimeout(() => resolve(null), 1500))
      ]);
      if (adapter) {
        webgpuAdapterAvailable = true;
        const info = adapter.info || {};
        webgpuAdapterInfo = {
          vendor: String(info.vendor || ''),
          architecture: String(info.architecture || ''),
          device: String(info.device || ''),
          description: String(info.description || ''),
          is_fallback_adapter: !!adapter.isFallbackAdapter
        };
      }
    } catch (e) {}
  }

  return {
    canvas_2d_ok: canvas2dOk,
    canvas_error: canvasError,
    webgl2_ok: gl2.created && gl2.drawOk,
    webgl1_ok: gl1.created && gl1.drawOk,
    webgl_available: (gl2.created && gl2.drawOk) || (gl1.created && gl1.drawOk),
    webgl_vendor: gl2.vendor || gl1.vendor,
    webgl_renderer: gl2.renderer || gl1.renderer,
    webgl_context_lost_handled: gl2.contextLostHandled || gl1.contextLostHandled,
    webgpu_api_present: webgpuApiPresent,
    webgpu_adapter_available: webgpuAdapterAvailable,
    webgpu_adapter_info: webgpuAdapterInfo
  };
};
</script>
</body>
</html>
"""


class CompatFixtureServer:
    """Deterministic multi-host local HTTP fixture server on 127.0.0.1."""

    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def url(self, path: str, *, host: str = APP_HOST) -> str:
        return f"http://{host}:{self.port}{path}"

    def start(self) -> CompatFixtureServer:
        outer = self

        class Handler(BaseHTTPRequestHandler):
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
                for k, v in extra_headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _cookies(self) -> dict[str, str]:
                jar: SimpleCookie[str] = SimpleCookie()
                raw = self.headers.get("Cookie")
                if raw:
                    jar.load(raw)
                return {k: m.value for k, m in jar.items()}

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                query = urllib.parse.parse_qs(parsed.query)
                cookies = self._cookies()

                if path == "/health":
                    self._send(
                        200,
                        json.dumps({"ok": True, "port": outer.port}),
                        "application/json",
                    )
                    return
                if path == "/media":
                    self._send(200, _html_media(), "text/html; charset=utf-8")
                    return
                if path == "/pdf":
                    self._send(200, _html_pdf(), "text/html; charset=utf-8")
                    return
                if path == "/oauth/start":
                    self._send(
                        200,
                        _html_oauth_start(outer.port),
                        "text/html; charset=utf-8",
                        extra_headers=[
                            (
                                "Set-Cookie",
                                "boring_csrf=state_ok_42; Path=/; SameSite=Lax",
                            )
                        ],
                    )
                    return
                if path == "/oauth/authorize":
                    state = query.get("state", [""])[0]
                    mode = query.get("mode", ["redirect"])[0]
                    redirect_uri = query.get("redirect_uri", [""])[0]
                    parsed_red = urllib.parse.urlsplit(redirect_uri)
                    expected_netloc = f"{APP_HOST}:{outer.port}"
                    if (
                        parsed_red.scheme != "http"
                        or parsed_red.netloc != expected_netloc
                        or parsed_red.path != "/oauth/callback"
                    ):
                        self._send(400, "invalid redirect_uri", "text/plain")
                        return
                    loc = f"{redirect_uri}?" + urllib.parse.urlencode(
                        {"code": "auth_code_99", "state": state, "mode": mode}
                    )
                    self._send(
                        302,
                        "",
                        "text/plain",
                        extra_headers=[
                            (
                                "Set-Cookie",
                                "idp_session=idp_logged_in; Path=/; SameSite=Lax; HttpOnly",
                            ),
                            ("Location", loc),
                        ],
                    )
                    return
                if path == "/oauth/callback":
                    code = query.get("code", [""])[0]
                    state = query.get("state", [""])[0]
                    mode = query.get("mode", ["redirect"])[0]
                    lax_sent = cookies.get("boring_csrf") == "state_ok_42"
                    self._send(
                        200,
                        _html_oauth_callback(
                            code=code,
                            state=state,
                            mode=mode,
                            lax_cookie_sent=lax_sent,
                            app_origin=f"http://{APP_HOST}:{outer.port}",
                        ),
                        "text/html; charset=utf-8",
                        extra_headers=[
                            (
                                "Set-Cookie",
                                "boring_session=sess_77; Path=/; SameSite=Lax",
                            ),
                            (
                                "Set-Cookie",
                                "boring_strict=strict_88; Path=/; SameSite=Strict",
                            ),
                        ],
                    )
                    return
                if path == "/oauth/whoami":
                    self._send(
                        200,
                        json.dumps(
                            {
                                "boring_csrf": cookies.get("boring_csrf"),
                                "boring_session": cookies.get("boring_session"),
                                "boring_strict": cookies.get("boring_strict"),
                            }
                        ),
                        "application/json",
                    )
                    return
                if path == "/a11y":
                    self._send(200, _html_a11y(), "text/html; charset=utf-8")
                    return
                if path == "/webauthn":
                    self._send(200, _html_webauthn(), "text/html; charset=utf-8")
                    return
                if path == "/graphics":
                    self._send(200, _html_graphics(), "text/html; charset=utf-8")
                    return
                if path == "/session":
                    self._send(200, _html_session(), "text/html; charset=utf-8")
                    return
                if path == "/session/other":
                    self._send(200, _html_session_other(), "text/html; charset=utf-8")
                    return
                if path == "/webrtc":
                    self._send(200, _html_webrtc(), "text/html; charset=utf-8")
                    return
                if path == "/webrtc/loopback":
                    self._send(200, _html_webrtc_loopback(), "text/html; charset=utf-8")
                    return
                if path == "/gpu/video-decode":
                    self._send(
                        200, _html_gpu_video_decode(), "text/html; charset=utf-8"
                    )
                    return
                if path == "/gpu/resilience":
                    self._send(200, _html_gpu_resilience(), "text/html; charset=utf-8")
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

    def __enter__(self) -> CompatFixtureServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Pure deterministic evaluators for all 7 workflow checks
# ---------------------------------------------------------------------------


def evaluate_media_codecs(
    probe: Mapping[str, Any],
    *,
    duration_ms: float = 0.0,
    drm_declared: bool | None = None,
) -> CheckResult:
    name, category = SUITE_METADATA["media_codecs"]
    video = probe.get("video_can_play") or {}
    audio = probe.get("audio_can_play") or {}
    mse = probe.get("mse") or {}
    mse_ok = bool(probe.get("media_source_supported"))

    open_video_ok = bool(video.get("vp9") or video.get("vp8"))
    open_audio_ok = bool(audio.get("opus") or audio.get("vorbis"))
    mse_open_ok = (
        mse_ok and bool(mse.get("vp9") or mse.get("vp8")) and bool(mse.get("opus"))
    )

    notes: list[str] = []
    if not video.get("h264"):
        notes.append("H.264 not reported by canPlayType (proprietary codec build flag)")
    if drm_declared is False and not probe.get("widevine_available"):
        notes.append(
            "Widevine CDM absent as expected (kDrmPlaybackAvailable=false); "
            "Edge handoff helper covers DRM fallback"
        )
    elif drm_declared is False and probe.get("widevine_available"):
        notes.append(
            "Widevine responded despite kDrmPlaybackAvailable=false; verify packaging"
        )

    passed = open_video_ok and open_audio_ok and mse_open_ok
    if passed:
        summary = "Open video/audio codecs (VP9/VP8/Opus) and MSE supported"
        status = "pass"
    else:
        missing = []
        if not open_video_ok:
            missing.append("open video codecs")
        if not open_audio_ok:
            missing.append("open audio codecs")
        if not mse_open_ok:
            missing.append("MediaSource Extensions")
        summary = "Missing required media capabilities: " + ", ".join(missing)
        status = "fail"

    return CheckResult(
        id="media_codecs",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "video_can_play": dict(video),
            "audio_can_play": dict(audio),
            "media_source_supported": mse_ok,
            "mse": dict(mse),
            "audio_context_available": bool(probe.get("audio_context_available")),
            "eme_api_present": bool(probe.get("eme_api_present")),
            "clearkey_available": bool(probe.get("clearkey_available")),
            "widevine_available": bool(probe.get("widevine_available")),
        },
        notes=notes,
    )


def evaluate_pdf_print(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["pdf_print"]
    b64 = probe.get("pdf_base64")
    if not isinstance(b64, str) or not b64:
        return CheckResult(
            id="pdf_print",
            name=name,
            category=category,
            status="fail",
            duration_ms=duration_ms,
            summary="Print-to-PDF returned no PDF payload",
            metrics={"byte_length": 0},
        )
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception as exc:
        return CheckResult(
            id="pdf_print",
            name=name,
            category=category,
            status="fail",
            duration_ms=duration_ms,
            summary=f"Print-to-PDF base64 decode failed: {exc}",
            metrics={"byte_length": 0},
        )

    ver_match = _PDF_VERSION_RE.match(raw)
    has_header = ver_match is not None
    pdf_version = ver_match.group(1).decode("ascii") if ver_match else ""
    has_eof = b"%%EOF" in raw[-1024:]
    has_page = b"/Type /Page" in raw or b"/Type/Page" in raw
    size_ok = len(raw) >= 256

    ok = has_header and has_eof and has_page and size_ok
    if ok:
        summary = f"Generated valid PDF {pdf_version} ({len(raw)} bytes)"
        status = "pass"
    else:
        reasons = []
        if not has_header:
            reasons.append("missing %PDF- header")
        if not has_eof:
            reasons.append("missing %%EOF trailer")
        if not has_page:
            reasons.append("missing /Type /Page object")
        if not size_ok:
            reasons.append(f"payload too small ({len(raw)} bytes)")
        summary = "Invalid PDF output: " + ", ".join(reasons)
        status = "fail"

    return CheckResult(
        id="pdf_print",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "byte_length": len(raw),
            "pdf_version": pdf_version,
            "has_header": has_header,
            "has_eof": has_eof,
            "has_page_object": has_page,
        },
    )


def evaluate_oauth_cookies(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["oauth_cookies"]
    checks = {
        "state_matched": bool(probe.get("state_matched")),
        "code_received": bool(probe.get("code_received")),
        "samesite_lax_sent_on_redirect": bool(
            probe.get("samesite_lax_sent_on_redirect")
        ),
        "samesite_lax_persisted": bool(probe.get("samesite_lax_persisted")),
        "samesite_strict_persisted": bool(probe.get("samesite_strict_persisted")),
        "popup_postmessage_ok": bool(probe.get("popup_postmessage_ok")),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        return CheckResult(
            id="oauth_cookies",
            name=name,
            category=category,
            status="pass",
            duration_ms=duration_ms,
            summary="OAuth redirect, popup postMessage, and SameSite Lax/Strict cookies passed",
            metrics=checks,
        )
    return CheckResult(
        id="oauth_cookies",
        name=name,
        category=category,
        status="fail",
        duration_ms=duration_ms,
        summary="OAuth / cookie flow failed: " + ", ".join(failed),
        metrics=checks,
    )


def evaluate_clipboard_a11y(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["clipboard_a11y"]
    focus_ok = bool(probe.get("focus_order_ok"))
    aria_ok = bool(probe.get("aria_toggle_ok"))
    esc_ok = bool(probe.get("escape_restores_focus"))
    clip_api = bool(probe.get("clipboard_api_present"))
    clip_async = bool(probe.get("clipboard_async_roundtrip"))
    clip_event = bool(probe.get("clipboard_event_roundtrip"))
    clip_ok = clip_api and (clip_async or clip_event)

    notes: list[str] = []
    if clip_api and not clip_async and clip_event:
        notes.append(
            "Async clipboard readText restricted in headless context; "
            "ClipboardEvent paste round-trip succeeded"
        )

    failures = []
    if not focus_ok:
        failures.append("Tab focus traversal")
    if not aria_ok:
        failures.append("ARIA expanded toggle")
    if not esc_ok:
        failures.append("Escape dialog focus restoration")
    if not clip_ok:
        failures.append("Clipboard API/event handling")

    if not failures:
        status = "pass"
        summary = (
            "Keyboard focus, ARIA toggle, Escape focus restore, and Clipboard passed"
        )
    else:
        status = "fail"
        summary = "Accessibility / clipboard failures: " + ", ".join(failures)

    return CheckResult(
        id="clipboard_a11y",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "focus_order_ok": focus_ok,
            "aria_toggle_ok": aria_ok,
            "escape_restores_focus": esc_ok,
            "clipboard_api_present": clip_api,
            "clipboard_async_roundtrip": clip_async,
            "clipboard_event_roundtrip": clip_event,
        },
        notes=notes,
    )


def evaluate_webauthn_passkey(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["webauthn_passkey"]
    required = {
        "is_secure_context": bool(probe.get("is_secure_context")),
        "public_key_credential_present": bool(
            probe.get("public_key_credential_present")
        ),
        "credentials_create_present": bool(probe.get("credentials_create_present")),
        "credentials_get_present": bool(probe.get("credentials_get_present")),
        "uvpaa_resolved": bool(probe.get("uvpaa_resolved")),
        "abort_signal_handled": bool(probe.get("abort_signal_handled")),
    }
    missing = [k for k, ok in required.items() if not ok]
    metrics = {
        **required,
        "uvpaa_value": probe.get("uvpaa_value"),
        "conditional_mediation_resolved": bool(
            probe.get("conditional_mediation_resolved")
        ),
        "conditional_mediation_value": probe.get("conditional_mediation_value"),
        "abort_error_name": probe.get("abort_error_name", ""),
    }
    if not missing:
        return CheckResult(
            id="webauthn_passkey",
            name=name,
            category=category,
            status="pass",
            duration_ms=duration_ms,
            summary="WebAuthn PublicKeyCredential API, UVPAA query, and AbortController wired",
            metrics=metrics,
        )
    return CheckResult(
        id="webauthn_passkey",
        name=name,
        category=category,
        status="fail",
        duration_ms=duration_ms,
        summary="WebAuthn API check failed: " + ", ".join(missing),
        metrics=metrics,
    )


def evaluate_graphics_fingerprint(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["graphics_fingerprint"]
    canvas_ok = (
        bool(probe.get("canvas_2d_ok"))
        and bool(probe.get("canvas_nonzero_pixels"))
        and bool(probe.get("canvas_data_url_png"))
        and bool(probe.get("canvas_measure_text_positive"))
    )
    webgl_ok = bool(probe.get("webgl_context_created")) and bool(
        probe.get("webgl_draw_ok")
    )
    webgpu_api = bool(probe.get("webgpu_api_present"))
    webgpu_adapter = bool(probe.get("webgpu_adapter_available"))

    notes: list[str] = []
    if not webgpu_adapter:
        notes.append(
            "WebGPU physical adapter unavailable in headless software session "
            f"(navigator.gpu present={webgpu_api})"
        )

    if not canvas_ok:
        status = "fail"
        summary = (
            "Canvas 2D rendering or pixel readback failed under fingerprint protections"
        )
    elif not webgl_ok:
        status = "warn"
        summary = (
            "Canvas 2D passed; WebGL context/draw unavailable in headless renderer"
        )
        notes.append("WebGL unavailable in software/headless mode without GPU adapter")
    else:
        status = "pass"
        summary = (
            f"Canvas 2D and {probe.get('webgl_kind') or 'WebGL'} rendered cleanly "
            f"(WebGPU API={webgpu_api})"
        )

    return CheckResult(
        id="graphics_fingerprint",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "canvas_2d_ok": bool(probe.get("canvas_2d_ok")),
            "canvas_nonzero_pixels": bool(probe.get("canvas_nonzero_pixels")),
            "canvas_data_url_png": bool(probe.get("canvas_data_url_png")),
            "canvas_measure_text_positive": bool(
                probe.get("canvas_measure_text_positive")
            ),
            "webgl_context_created": bool(probe.get("webgl_context_created")),
            "webgl_kind": probe.get("webgl_kind", ""),
            "webgl_draw_ok": bool(probe.get("webgl_draw_ok")),
            "webgl_renderer": probe.get("webgl_renderer", ""),
            "webgpu_api_present": webgpu_api,
            "webgpu_adapter_available": webgpu_adapter,
        },
        notes=notes,
    )


def evaluate_session_discard(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["session_discard"]
    checks = {
        "session_storage_survived_reload": bool(
            probe.get("session_storage_survived_reload")
        ),
        "local_storage_survived_reload": bool(
            probe.get("local_storage_survived_reload")
        ),
        "history_state_survived_reload": bool(
            probe.get("history_state_survived_reload")
        ),
        "back_nav_session_survived": bool(probe.get("back_nav_session_survived")),
        "discard_draft_recovered": bool(probe.get("discard_draft_recovered")),
    }
    failed = [k for k, ok in checks.items() if not ok]
    if not failed:
        return CheckResult(
            id="session_discard",
            name=name,
            category=category,
            status="pass",
            duration_ms=duration_ms,
            summary="sessionStorage, localStorage, history.state, back-nav, and discard draft recovery passed",
            metrics=checks,
        )
    return CheckResult(
        id="session_discard",
        name=name,
        category=category,
        status="fail",
        duration_ms=duration_ms,
        summary="Session / discard recovery failed: " + ", ".join(failed),
        metrics=checks,
    )


_RFC1918_AND_LOCAL_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),
)
_LOCAL_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
)
_SDP_CANDIDATE_RE = re.compile(
    r"(?:^|\s)(?:a=)?candidate:\S+\s+\d+\s+\S+\s+\d+\s+([^\s]+)\s+\d+",
    re.IGNORECASE,
)
_SDP_CONN_RE = re.compile(
    r"^c=IN\s+IP[46]\s+([^\s/]+)",
    re.IGNORECASE,
)


def _is_leaked_private_ip(raw_addr: str) -> str | None:
    """Return canonical IP if raw_addr is a leaked local/LAN address, else None."""
    cleaned = raw_addr.strip().strip("[]").split("%", 1)[0]
    if not cleaned or cleaned.lower().endswith(".local"):
        return None
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if ip.is_unspecified or ip.is_loopback:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
        if ip.is_unspecified or ip.is_loopback:
            return None
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in _RFC1918_AND_LOCAL_V4_NETS):
            return str(ip)
        return None
    if any(ip in net for net in _LOCAL_V6_NETS):
        return str(ip)
    return None


def extract_leaked_local_ips(
    candidates: Sequence[str] = (),
    *sdp_blocks: str,
) -> list[str]:
    """Extract sorted unique RFC 1918 / link-local / ULA IPs from ICE/SDP text."""
    leaked: set[str] = set()
    for raw_cand in candidates:
        if not isinstance(raw_cand, str):
            continue
        for match in _SDP_CANDIDATE_RE.finditer(raw_cand):
            hit = _is_leaked_private_ip(match.group(1))
            if hit:
                leaked.add(hit)
    for sdp in sdp_blocks:
        if not isinstance(sdp, str):
            continue
        for raw_line in sdp.splitlines():
            line = raw_line.strip()
            for match in _SDP_CANDIDATE_RE.finditer(line):
                hit = _is_leaked_private_ip(match.group(1))
                if hit:
                    leaked.add(hit)
            conn_match = _SDP_CONN_RE.match(line)
            if conn_match:
                hit = _is_leaked_private_ip(conn_match.group(1))
                if hit:
                    leaked.add(hit)
    return sorted(leaked)


def evaluate_webrtc_privacy(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["webrtc_privacy"]
    rtc_present = bool(probe.get("rtc_peer_connection_present"))
    offer_answer_ok = bool(probe.get("offer_answer_ok"))
    ice_complete = bool(probe.get("ice_gathering_completed"))
    data_channel_opened = bool(probe.get("data_channel_opened"))
    raw_candidates = probe.get("candidates")
    candidates = (
        [str(c) for c in raw_candidates] if isinstance(raw_candidates, list) else []
    )
    offer_sdp = str(probe.get("offer_sdp") or "")
    answer_sdp = str(probe.get("answer_sdp") or "")
    leaked_ips = extract_leaked_local_ips(candidates, offer_sdp, answer_sdp)
    mdns_candidates = sum(1 for c in candidates if ".local" in c.lower())

    failures: list[str] = []
    if not rtc_present:
        failures.append("RTCPeerConnection API missing")
    if not offer_answer_ok:
        failures.append("SDP offer/answer negotiation failed")
    if not ice_complete:
        failures.append("ICE gathering did not complete")
    if leaked_ips:
        failures.append("leaked local IP(s): " + ", ".join(leaked_ips))

    notes: list[str] = []
    if mdns_candidates > 0:
        notes.append(
            f"Observed {mdns_candidates} mDNS (.local) obfuscated candidate(s)"
        )
    if probe.get("error"):
        notes.append(f"WebRTC probe error: {probe['error']}")

    if not failures:
        status = "pass"
        summary = (
            "WebRTC SDP/ICE negotiation succeeded with 0 RFC 1918/local IP leaks "
            f"({len(candidates)} candidate(s) inspected)"
        )
    else:
        status = "fail"
        summary = "WebRTC privacy/compat check failed: " + "; ".join(failures)

    return CheckResult(
        id="webrtc_privacy",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "rtc_peer_connection_present": rtc_present,
            "offer_answer_ok": offer_answer_ok,
            "ice_gathering_completed": ice_complete,
            "data_channel_opened": data_channel_opened,
            "candidate_count": len(candidates),
            "mdns_candidate_count": mdns_candidates,
            "leaked_local_ips": leaked_ips,
        },
        notes=notes,
    )


_CANDIDATE_TYPE_RE = re.compile(r"\btyp\s+([a-z0-9_-]+)\b", re.IGNORECASE)
_SOFTWARE_GPU_MARKERS: tuple[str, ...] = (
    "swiftshader",
    "llvmpipe",
    "software rasterizer",
    "microsoft basic render driver",
    "mesa offscreen",
    "subzero",
    "softpipe",
    "lavapipe",
)
_HARDWARE_GPU_MARKERS: tuple[str, ...] = (
    "direct3d11",
    "d3d11",
    "d3d12",
    "nvidia",
    "geforce",
    "quadro",
    "rtx",
    "amd",
    "radeon",
    "intel",
    "iris",
    "uhd",
    "arc",
    "qualcomm",
    "adreno",
    "apple",
    "metal",
    "vulkan",
)


def parse_webrtc_candidate_types(candidates: Sequence[str]) -> dict[str, int]:
    """Count ICE candidate types (host, srflx, prflx, relay) from candidate lines."""
    counts: dict[str, int] = {}
    for raw in candidates:
        if not isinstance(raw, str):
            continue
        match = _CANDIDATE_TYPE_RE.search(raw)
        if match:
            ctype = match.group(1).lower()
            counts[ctype] = counts.get(ctype, 0) + 1
    return counts


def evaluate_webrtc_loopback(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["webrtc_loopback"]
    rtc_present = bool(probe.get("rtc_peer_connection_present"))
    offer_answer_ok = bool(probe.get("offer_answer_ok"))
    ice_state = str(probe.get("ice_connection_state") or "unknown")
    ice_connected = bool(probe.get("ice_connected")) or ice_state in (
        "connected",
        "completed",
    )
    ice_complete = bool(probe.get("ice_gathering_completed"))
    dc_opened = bool(probe.get("data_channel_opened"))
    dc_roundtrip = bool(probe.get("data_channel_roundtrip_ok"))
    synth_video = bool(probe.get("synthetic_video_track_added"))
    synth_audio = bool(probe.get("synthetic_audio_track_added"))
    remote_tracks = int(probe.get("remote_tracks_received") or 0)

    raw_candidates = probe.get("candidates")
    candidates = (
        [str(c) for c in raw_candidates] if isinstance(raw_candidates, list) else []
    )
    offer_sdp = str(probe.get("offer_sdp") or "")
    answer_sdp = str(probe.get("answer_sdp") or "")
    candidate_types = parse_webrtc_candidate_types(candidates)
    leaked_ips = extract_leaked_local_ips(candidates, offer_sdp, answer_sdp)
    mdns_candidates = sum(1 for c in candidates if ".local" in c.lower())

    failures: list[str] = []
    if not rtc_present:
        failures.append("RTCPeerConnection API missing")
    if not offer_answer_ok:
        failures.append("SDP offer/answer negotiation failed")
    if not ice_connected:
        failures.append(f"ICE did not reach connected state (state={ice_state})")
    if not dc_opened or not dc_roundtrip:
        failures.append("DataChannel loopback ping/pong failed")
    if not (synth_video or synth_audio):
        failures.append("synthetic MediaStream track creation failed")
    if remote_tracks < 1:
        failures.append("peer B received 0 synthetic remote MediaStream tracks")
    if leaked_ips:
        failures.append("leaked RFC 1918/local IP(s): " + ", ".join(leaked_ips))

    notes: list[str] = []
    if mdns_candidates > 0:
        notes.append(
            f"Observed {mdns_candidates} mDNS (.local) obfuscated candidate(s)"
        )
    if candidate_types:
        summary_types = ", ".join(
            f"{k}={v}" for k, v in sorted(candidate_types.items())
        )
        notes.append(f"Candidate types: {summary_types}")
    if probe.get("error"):
        notes.append(f"WebRTC loopback error: {probe['error']}")

    if not failures:
        status = "pass"
        summary = (
            f"WebRTC A<->B loopback ICE={ice_state}, DataChannel round-trip, "
            f"synthetic MediaStream ({remote_tracks} track(s)), 0 private IP leaks"
        )
    else:
        status = "fail"
        summary = "WebRTC loopback check failed: " + "; ".join(failures)

    return CheckResult(
        id="webrtc_loopback",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "rtc_peer_connection_present": rtc_present,
            "offer_answer_ok": offer_answer_ok,
            "ice_connection_state": ice_state,
            "ice_connected": ice_connected,
            "ice_gathering_completed": ice_complete,
            "data_channel_opened": dc_opened,
            "data_channel_roundtrip_ok": dc_roundtrip,
            "synthetic_video_track_added": synth_video,
            "synthetic_audio_track_added": synth_audio,
            "remote_tracks_received": remote_tracks,
            "candidate_count": len(candidates),
            "candidate_types": candidate_types,
            "mdns_candidate_count": mdns_candidates,
            "leaked_local_ips": leaked_ips,
        },
        notes=notes,
    )


def classify_gpu_backend(
    webgl_vendor: str,
    webgl_renderer: str,
    webgpu_info: Mapping[str, Any] | None = None,
) -> str:
    """Classify graphics backend cleanly as hardware, software, or unknown."""
    wgpu = webgpu_info if isinstance(webgpu_info, Mapping) else {}
    combined = " ".join(
        [
            webgl_vendor or "",
            webgl_renderer or "",
            str(wgpu.get("vendor") or ""),
            str(wgpu.get("architecture") or ""),
            str(wgpu.get("device") or ""),
            str(wgpu.get("description") or ""),
        ]
    ).lower()

    if wgpu.get("is_fallback_adapter"):
        return "software"
    if any(marker in combined for marker in _SOFTWARE_GPU_MARKERS):
        return "software"
    if any(marker in combined for marker in _HARDWARE_GPU_MARKERS):
        return "hardware"
    return "unknown"


def evaluate_gpu_video_decode(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    name, category = SUITE_METADATA["gpu_video_decode"]
    mc_present = bool(probe.get("media_capabilities_api_present"))
    raw_codecs = probe.get("codecs")
    codecs_map = raw_codecs if isinstance(raw_codecs, Mapping) else {}

    normalized_codecs: dict[str, dict[str, bool]] = {}
    for codec_id in ("h264", "vp9", "av1", "hevc"):
        entry = codecs_map.get(codec_id)
        entry_map = entry if isinstance(entry, Mapping) else {}
        normalized_codecs[codec_id] = {
            "supported": bool(entry_map.get("supported")),
            "smooth": bool(entry_map.get("smooth")),
            "powerEfficient": bool(entry_map.get("powerEfficient")),
        }

    supported_codecs = [k for k, v in normalized_codecs.items() if v["supported"]]
    power_efficient_codecs = [
        k for k, v in normalized_codecs.items() if v["powerEfficient"]
    ]
    open_supported = (
        normalized_codecs["vp9"]["supported"] or normalized_codecs["av1"]["supported"]
    )

    webgl_available = bool(probe.get("webgl_available"))
    webgl_vendor = str(probe.get("webgl_vendor") or "")
    webgl_renderer = str(probe.get("webgl_renderer") or "")
    webgpu_api = bool(probe.get("webgpu_api_present"))
    webgpu_adapter = bool(probe.get("webgpu_adapter_available"))
    raw_wgpu_info = probe.get("webgpu_adapter_info")
    wgpu_info = dict(raw_wgpu_info) if isinstance(raw_wgpu_info, Mapping) else {}

    gpu_backend = classify_gpu_backend(webgl_vendor, webgl_renderer, wgpu_info)

    notes: list[str] = []
    if gpu_backend == "software":
        renderer_label = webgl_renderer or "headless software fallback"
        notes.append(
            f"Headless software graphics backend detected ({renderer_label}); "
            "hardware D3D11/ANGLE powerEfficient flags require a physical GPU"
        )
    elif gpu_backend == "hardware":
        notes.append(
            f"Hardware graphics backend detected ({webgl_renderer or wgpu_info.get('description') or 'GPU'})"
        )
    else:
        notes.append("Graphics adapter vendor/renderer unavailable in headless session")

    for proprietary in ("h264", "hevc"):
        if not normalized_codecs[proprietary]["supported"]:
            notes.append(
                f"{proprietary.upper()} not reported supported (build flag / OS codec dependent)"
            )

    if not mc_present:
        status = "fail"
        summary = "navigator.mediaCapabilities.decodingInfo() API missing"
    elif not open_supported:
        status = "fail"
        summary = "No open video decode codecs (VP9/AV1) reported supported by MediaCapabilities"
    else:
        status = "pass"
        pe_desc = (
            ", ".join(power_efficient_codecs) if power_efficient_codecs else "none"
        )
        summary = (
            f"MediaCapabilities decode ({gpu_backend} backend): "
            f"supported=[{', '.join(supported_codecs)}], "
            f"powerEfficient=[{pe_desc}]"
        )

    return CheckResult(
        id="gpu_video_decode",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "media_capabilities_api_present": mc_present,
            "codecs": normalized_codecs,
            "supported_codecs": supported_codecs,
            "power_efficient_codecs": power_efficient_codecs,
            "gpu_backend": gpu_backend,
            "webgl_available": webgl_available,
            "webgl_kind": str(probe.get("webgl_kind") or ""),
            "webgl_vendor": webgl_vendor,
            "webgl_renderer": webgl_renderer,
            "webgpu_api_present": webgpu_api,
            "webgpu_adapter_available": webgpu_adapter,
            "webgpu_adapter_info": wgpu_info,
        },
        notes=notes,
    )


def evaluate_gpu_resilience(
    probe: Mapping[str, Any], *, duration_ms: float = 0.0
) -> CheckResult:
    """Classify WebGL, Canvas 2D fallback, and software-rendering resilience."""
    name, category = SUITE_METADATA["gpu_resilience"]
    canvas_2d_ok = bool(probe.get("canvas_2d_ok"))
    webgl1_ok = bool(probe.get("webgl1_ok"))
    webgl2_ok = bool(probe.get("webgl2_ok"))
    webgl_available = bool(probe.get("webgl_available")) or webgl1_ok or webgl2_ok
    webgl_vendor = str(probe.get("webgl_vendor") or "")
    webgl_renderer = str(probe.get("webgl_renderer") or "")
    ctx_lost_handled = bool(probe.get("webgl_context_lost_handled"))
    webgpu_api = bool(probe.get("webgpu_api_present"))
    webgpu_adapter = bool(probe.get("webgpu_adapter_available"))
    raw_wgpu_info = probe.get("webgpu_adapter_info")
    wgpu_info = dict(raw_wgpu_info) if isinstance(raw_wgpu_info, Mapping) else {}

    gpu_backend = classify_gpu_backend(webgl_vendor, webgl_renderer, wgpu_info)
    notes: list[str] = []

    if not canvas_2d_ok:
        status = "fail"
        resilience_mode = "broken"
        summary = "Canvas 2D fallback rendering failed; page rendering is unhealthy"
        if probe.get("canvas_error"):
            notes.append(f"Canvas 2D error: {probe['canvas_error']}")
    elif not webgl_available:
        status = "warn"
        resilience_mode = "webgl_unavailable"
        summary = (
            "Canvas 2D fallback passed; WebGL unavailable "
            "(expected on VM/RDP or headless builds with enable_swiftshader=false)"
        )
        notes.append(
            "Enable 3D GPU pass-through, update GPU drivers, or check "
            "chrome://boring-protection Graphics diagnostics for WebGL support"
        )
    elif gpu_backend == "software":
        status = "pass"
        resilience_mode = "software_fallback"
        summary = (
            f"Canvas 2D and WebGL passed via software fallback "
            f"({webgl_renderer or 'software renderer'})"
        )
        notes.append(
            "Software WebGL fallback active; physical GPU provides higher frame rates"
        )
    else:
        status = "pass"
        resilience_mode = "hardware_accelerated"
        gl_label = "WebGL2" if webgl2_ok else "WebGL1"
        summary = (
            f"Canvas 2D and {gl_label} passed on {gpu_backend} graphics backend "
            f"(WebGPU adapter={webgpu_adapter})"
        )

    if webgl_available and ctx_lost_handled:
        notes.append("WEBGL_lose_context event handled cleanly without crash")

    return CheckResult(
        id="gpu_resilience",
        name=name,
        category=category,
        status=status,
        duration_ms=duration_ms,
        summary=summary,
        metrics={
            "canvas_2d_ok": canvas_2d_ok,
            "webgl1_ok": webgl1_ok,
            "webgl2_ok": webgl2_ok,
            "webgl_available": webgl_available,
            "webgl_context_lost_handled": ctx_lost_handled,
            "gpu_backend": gpu_backend,
            "resilience_mode": resilience_mode,
            "webgl_vendor": webgl_vendor,
            "webgl_renderer": webgl_renderer,
            "webgpu_api_present": webgpu_api,
            "webgpu_adapter_available": webgpu_adapter,
            "webgpu_adapter_info": wgpu_info,
        },
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Workflow runners (execute against CompatSession + CompatFixtureServer)
# ---------------------------------------------------------------------------


def _run_media_codecs(
    session: CompatSession, server: CompatFixtureServer, drm_declared: bool | None
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/media"))
    data = session.evaluate("window.__compatRunMediaProbe()", await_promise=True)
    return evaluate_media_codecs(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
        drm_declared=drm_declared,
    )


def _run_pdf_print(session: CompatSession, server: CompatFixtureServer) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/pdf"))
    pdf_b64 = session.print_to_pdf()
    return evaluate_pdf_print(
        {"pdf_base64": pdf_b64},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_oauth_cookies(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    # 1. Start at relying party (sets SameSite=Lax CSRF cookie).
    session.navigate(server.url("/oauth/start"))
    # 2. Trigger popup OAuth flow via a trusted mouse click on the button's
    # bounding box (synthetic JS .click() lacks user activation and is blocked
    # by the popup blocker) and wait for postMessage from the popup callback.
    popup_rect = session.evaluate(
        """(() => {
          const el = document.getElementById('oauth-popup');
          if (!el) return null;
          el.scrollIntoView({block: 'center', inline: 'center'});
          const r = el.getBoundingClientRect();
          return {x: r.left + r.width / 2, y: r.top + r.height / 2};
        })()"""
    )
    if (
        isinstance(popup_rect, Mapping)
        and isinstance(popup_rect.get("x"), (int, float))
        and isinstance(popup_rect.get("y"), (int, float))
    ):
        session.dispatch_click(float(popup_rect["x"]), float(popup_rect["y"]))
    popup_res = session.evaluate(
        """(async () => {
          const deadline = Date.now() + 5000;
          while (!window.__popupResult && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 50));
          }
          return window.__popupResult;
        })()""",
        await_promise=True,
    )
    # 3. Trigger top-level cross-site redirect flow through IDP back to APP.
    session.navigate(server.url("/oauth/start"))
    redirect_href = session.evaluate("document.getElementById('oauth-redirect').href")
    if isinstance(redirect_href, str) and redirect_href:
        session.navigate(redirect_href)
    cb = session.evaluate("window.__oauthCallback || {}")
    whoami = session.evaluate(
        """(async () => {
          const r = await fetch('/oauth/whoami', {credentials: 'include'});
          return await r.json();
        })()""",
        await_promise=True,
    )
    cb_map = cb if isinstance(cb, Mapping) else {}
    who_map = whoami if isinstance(whoami, Mapping) else {}
    pop_map = popup_res if isinstance(popup_res, Mapping) else {}

    probe = {
        "state_matched": cb_map.get("state") == "state_ok_42",
        "code_received": cb_map.get("code") == "auth_code_99",
        "samesite_lax_sent_on_redirect": bool(
            cb_map.get("samesite_lax_sent_on_redirect")
        ),
        "samesite_lax_persisted": who_map.get("boring_session") == "sess_77",
        "samesite_strict_persisted": who_map.get("boring_strict") == "strict_88",
        "popup_postmessage_ok": bool(pop_map.get("ok")),
    }
    return evaluate_oauth_cookies(probe, duration_ms=(time.monotonic() - t0) * 1000.0)


def _run_clipboard_a11y(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    origin = f"http://{APP_HOST}:{server.port}"
    with contextlib.suppress(Exception):
        session.grant_permissions(
            origin, ["clipboardReadWrite", "clipboardSanitizedWrite"]
        )
    session.navigate(server.url("/a11y"))

    # Focus first link, Tab through interactive controls, toggle ARIA, test Escape dialog.
    session.evaluate("document.getElementById('skip-link').focus()")
    focused_ids: list[str] = []
    for _ in range(3):
        session.dispatch_key("Tab", code="Tab", key_code=9)
        fid = session.evaluate(
            "document.activeElement ? document.activeElement.id : ''"
        )
        focused_ids.append(str(fid or ""))

    session.evaluate("document.getElementById('btn-toggle').focus()")
    session.dispatch_key("Enter", code="Enter", key_code=13)
    expanded_enter = session.evaluate(
        "document.getElementById('btn-toggle').getAttribute('aria-expanded')"
    )
    session.dispatch_key(" ", code="Space", key_code=32)
    expanded_space = session.evaluate(
        "document.getElementById('btn-toggle').getAttribute('aria-expanded')"
    )

    session.evaluate("document.getElementById('btn-open-dialog').click()")
    dialog_open_focus = session.evaluate(
        "document.activeElement ? document.activeElement.id : ''"
    )
    session.dispatch_key("Escape", code="Escape", key_code=27)
    after_esc = session.evaluate(
        "({hidden: document.getElementById('modal-dialog').hidden, "
        "active: document.activeElement ? document.activeElement.id : ''})"
    )
    after_esc_map = after_esc if isinstance(after_esc, Mapping) else {}

    clip = session.evaluate("window.__compatTestClipboard()", await_promise=True)
    clip_map = clip if isinstance(clip, Mapping) else {}

    probe = {
        "focus_order_ok": focused_ids
        == ["btn-toggle", "btn-open-dialog", "text-field"],
        "aria_toggle_ok": expanded_enter == "true" and expanded_space == "false",
        "escape_restores_focus": (
            dialog_open_focus == "btn-close-dialog"
            and bool(after_esc_map.get("hidden"))
            and after_esc_map.get("active") == "btn-open-dialog"
        ),
        "clipboard_api_present": bool(clip_map.get("clipboard_api_present")),
        "clipboard_async_roundtrip": bool(clip_map.get("clipboard_async_roundtrip")),
        "clipboard_event_roundtrip": bool(clip_map.get("clipboard_event_roundtrip")),
    }
    return evaluate_clipboard_a11y(probe, duration_ms=(time.monotonic() - t0) * 1000.0)


def _run_webauthn_passkey(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/webauthn"))
    data = session.evaluate("window.__compatRunWebAuthnProbe()", await_promise=True)
    return evaluate_webauthn_passkey(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_graphics_fingerprint(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/graphics"))
    data = session.evaluate("window.__compatRunGraphicsProbe()", await_promise=True)
    return evaluate_graphics_fingerprint(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_session_discard(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/session"))
    session.evaluate("window.__compatSeedSession()")
    session.reload()
    after_reload = session.evaluate("window.__compatReadSession()")
    reload_map = after_reload if isinstance(after_reload, Mapping) else {}

    # Navigate away and go back to confirm sessionStorage & draft recovery.
    session.navigate(server.url("/session/other"))
    session.evaluate("history.back()")
    time.sleep(0.2)
    after_back = session.evaluate("window.__compatReadSession()")
    back_map = after_back if isinstance(after_back, Mapping) else {}

    probe = {
        "session_storage_survived_reload": reload_map.get("session_val")
        == "sess-val-101",
        "local_storage_survived_reload": reload_map.get("local_val") == "local-val-202",
        "history_state_survived_reload": reload_map.get("history_token") == "hist-303",
        "back_nav_session_survived": back_map.get("session_val") == "sess-val-101",
        "discard_draft_recovered": (
            reload_map.get("draft_val") == "unsaved-draft-404"
            and back_map.get("draft_val") == "unsaved-draft-404"
        ),
    }
    return evaluate_session_discard(probe, duration_ms=(time.monotonic() - t0) * 1000.0)


def _run_webrtc_privacy(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/webrtc"))
    data = session.evaluate("window.__compatRunWebRtcProbe()", await_promise=True)
    return evaluate_webrtc_privacy(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_webrtc_loopback(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/webrtc/loopback"))
    data = session.evaluate(
        "window.__compatRunWebRtcLoopbackProbe()", await_promise=True
    )
    return evaluate_webrtc_loopback(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_gpu_video_decode(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/gpu/video-decode"))
    data = session.evaluate(
        "window.__compatRunGpuVideoDecodeProbe()", await_promise=True
    )
    return evaluate_gpu_video_decode(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


def _run_gpu_resilience(
    session: CompatSession, server: CompatFixtureServer
) -> CheckResult:
    t0 = time.monotonic()
    session.navigate(server.url("/gpu/resilience"))
    data = session.evaluate(
        "window.__compatRunGpuResilienceProbe()", await_promise=True
    )
    return evaluate_gpu_resilience(
        data if isinstance(data, Mapping) else {},
        duration_ms=(time.monotonic() - t0) * 1000.0,
    )


# ---------------------------------------------------------------------------
# Concrete Headless CDP Session (only used when running against a real binary)
# ---------------------------------------------------------------------------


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
        self._browser_dt: DevTools | None = None
        self._page_dt: DevTools | None = None

    def __enter__(self) -> HeadlessCdpSession:
        base_tmp = os.environ.get("TMP") or None
        self._tmp_dir = tempfile.TemporaryDirectory(
            prefix="boring-compat-profile-",
            dir=base_tmp,
            ignore_cleanup_errors=True,
        )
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
        self._browser_dt = DevTools(f"ws://127.0.0.1:{port}{ws_path}")

        # Attach to the first page target via /json/list.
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

    def _wait_document_ready(self, timeout: float = 15.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = self.evaluate("document.readyState")
            if state == "complete":
                return
            time.sleep(0.05)

    def navigate(self, url: str) -> None:
        assert self._page_dt is not None
        self._page_dt.call("Page.navigate", url=url)
        time.sleep(0.1)
        self._wait_document_ready()

    def reload(self) -> None:
        assert self._page_dt is not None
        self._page_dt.call("Page.reload")
        time.sleep(0.1)
        self._wait_document_ready()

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

    def print_to_pdf(self) -> str:
        assert self._page_dt is not None
        reply = self._page_dt.call("Page.printToPDF", printBackground=True)
        return str(reply.get("result", {}).get("data", ""))

    def grant_permissions(self, origin: str, permissions: Sequence[str]) -> None:
        assert self._browser_dt is not None
        self._browser_dt.call(
            "Browser.grantPermissions", origin=origin, permissions=list(permissions)
        )

    def dispatch_key(self, key: str, *, code: str = "", key_code: int = 0) -> None:
        assert self._page_dt is not None
        base: dict[str, Any] = {"key": key}
        if code:
            base["code"] = code
        if key_code:
            base["windowsVirtualKeyCode"] = key_code
            base["nativeVirtualKeyCode"] = key_code

        char_text = ""
        if key == "Enter":
            char_text = "\r"
        elif key in (" ", "Space"):
            char_text = " "

        self._page_dt.call("Input.dispatchKeyEvent", type="keyDown", **base)
        if char_text:
            self._page_dt.call(
                "Input.dispatchKeyEvent",
                type="char",
                text=char_text,
                unmodifiedText=char_text,
                **base,
            )
        self._page_dt.call("Input.dispatchKeyEvent", type="keyUp", **base)

    def dispatch_click(self, x: float, y: float) -> None:
        assert self._page_dt is not None
        self._page_dt.call("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)
        self._page_dt.call(
            "Input.dispatchMouseEvent",
            type="mousePressed",
            x=x,
            y=y,
            button="left",
            buttons=1,
            clickCount=1,
        )
        self._page_dt.call(
            "Input.dispatchMouseEvent",
            type="mouseReleased",
            x=x,
            y=y,
            button="left",
            buttons=0,
            clickCount=1,
        )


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
                valid = ", ".join(AVAILABLE_SUITES)
                raise ValueError(f"Unknown suite {name!r}. Valid suites: {valid}")
            requested.add(name)
    if not requested:
        return ALL_SUITES
    return tuple(s for s in AVAILABLE_SUITES if s in requested)


def run_compat_suite(
    session: CompatSession,
    server: CompatFixtureServer,
    suites: Sequence[str] = ALL_SUITES,
    *,
    drm_declared: bool | None = None,
) -> list[CheckResult]:
    """Execute the selected compatibility checks against |session| and |server|."""
    results: list[CheckResult] = []
    for suite_id in suites:
        t0 = time.monotonic()
        try:
            if suite_id == "media_codecs":
                res = _run_media_codecs(session, server, drm_declared)
            elif suite_id == "pdf_print":
                res = _run_pdf_print(session, server)
            elif suite_id == "oauth_cookies":
                res = _run_oauth_cookies(session, server)
            elif suite_id == "clipboard_a11y":
                res = _run_clipboard_a11y(session, server)
            elif suite_id == "webauthn_passkey":
                res = _run_webauthn_passkey(session, server)
            elif suite_id == "graphics_fingerprint":
                res = _run_graphics_fingerprint(session, server)
            elif suite_id == "session_discard":
                res = _run_session_discard(session, server)
            elif suite_id == "webrtc_privacy":
                res = _run_webrtc_privacy(session, server)
            elif suite_id == "webrtc_loopback":
                res = _run_webrtc_loopback(session, server)
            elif suite_id == "gpu_video_decode":
                res = _run_gpu_video_decode(session, server)
            elif suite_id == "gpu_resilience":
                res = _run_gpu_resilience(session, server)
            else:
                raise ValueError(f"Unknown suite: {suite_id}")
        except Exception as exc:
            name, category = SUITE_METADATA[suite_id]
            res = CheckResult(
                id=suite_id,
                name=name,
                category=category,
                status="fail",
                duration_ms=(time.monotonic() - t0) * 1000.0,
                summary=f"Workflow raised {type(exc).__name__}: {exc}",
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
    """Build a deterministic machine-readable JSON compatibility report."""
    counts = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    total = len(results)
    executed = total - counts["skip"]
    pass_rate = round((counts["pass"] / executed) * 100.0, 1) if executed > 0 else 0.0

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
            "passed": counts["pass"],
            "warned": counts["warn"],
            "failed": counts["fail"],
            "skipped": counts["skip"],
            "pass_rate_pct": pass_rate,
            "overall_ok": counts["fail"] == 0,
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
        if prev_status in ("pass", "warn") and cur_status == "fail":
            regressions.append(
                {
                    "id": cid,
                    "previous": str(prev_status),
                    "current": str(cur_status),
                    "summary": str(c.get("summary", "")),
                }
            )
        elif prev_status == "fail" and cur_status in ("pass", "warn"):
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
    """Render a clean GitHub-Flavored Markdown compatibility matrix (no em dashes)."""
    summary = report.get("summary", {})
    lines = [
        "# Website Compatibility & Daily-Driver Matrix",
        "",
        f"- Mode: `{report.get('mode', 'headless')}`",
    ]
    if report.get("label"):
        lines.append(f"- Label: {report['label']}")
    lines.extend(
        [
            f"- Result: {summary.get('passed', 0)} passed, "
            f"{summary.get('warned', 0)} warned, "
            f"{summary.get('failed', 0)} failed, "
            f"{summary.get('skipped', 0)} skipped "
            f"({summary.get('pass_rate_pct', 0.0)}% pass rate)",
            "",
            "| Workflow | Category | Status | Duration (ms) | Summary |",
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
            "Strictly headless-safe website compatibility & daily-driver "
            "workflow harness."
        )
    )
    ap.add_argument(
        "--browser",
        default=os.environ.get("BORING_EXE", DEFAULT_BORING_CHROME),
        help="Path to Chromium / Boring Browser executable.",
    )
    ap.add_argument(
        "--suite",
        action="append",
        help="Comma-separated workflow IDs to run (default: all).",
    )
    ap.add_argument(
        "--list-suites",
        action="store_true",
        help="Print available workflow suite IDs and exit.",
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
        help="Write Markdown matrix report to this file path.",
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
        help="Validate configuration and print planned suites without launching a browser.",
    )
    return ap.parse_args(argv)


def main(
    argv: Sequence[str] | None = None,
    *,
    session_factory: Callable[[Path, Sequence[str]], Any] | None = None,
    server_factory: Callable[[], CompatFixtureServer] = CompatFixtureServer,
) -> int:
    opts = parse_args(argv)
    if opts.list_suites:
        for sid in AVAILABLE_SUITES:
            name, category = SUITE_METADATA[sid]
            print(f"{sid}\t{category}\t{name}")
        return 0

    try:
        suites = parse_suites(opts.suite)
        # Validate extra_args upfront so forbidden headful flags fail fast.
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
                },
                indent=2,
            )
        )
        return 0

    chrome_path = Path(opts.browser)
    if session_factory is None and not chrome_path.is_file():
        print(f"error: browser binary not found: {chrome_path}", file=sys.stderr)
        return 2

    drm_decl = declared_drm_available()
    factory = session_factory or (
        lambda exe, extra: HeadlessCdpSession(exe, extra_args=extra)
    )

    with server_factory() as server, factory(chrome_path, opts.extra_arg) as session:
        results = run_compat_suite(
            session, server, suites=suites, drm_declared=drm_decl
        )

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
