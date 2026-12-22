#!/usr/bin/env python3
"""100% offline mocked unit tests for boring-core/tools/compat_matrix.py.

Never launches any real browser binary or makes external network requests.
Tests:
  - Strict headless-only Chrome launch flags (forbids headful switches)
  - Real local CompatFixtureServer HTTP routes (media, pdf, OAuth multi-host
    redirect + SameSite cookies, a11y, webauthn, graphics, session) via
    urllib against 127.0.0.1 only
  - All 7 workflow evaluators (pass, warn, fail edge cases)
  - End-to-end mocked CompatSession execution across all 7 workflows
  - Deterministic JSON + GitHub-Flavored Markdown report generation (zero em dashes)
  - Baseline regression detection & CLI exit codes (--list-suites, --dry-run,
    --json, --markdown, --baseline)

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_compat_matrix.py
"""

from __future__ import annotations

import base64
import contextlib
import http.cookiejar
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import compat_matrix as cm  # noqa: E402

SAMPLE_VALID_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
    + b"% "
    + (b"BORING_COMPAT_PDF_OK " * 12)
    + b"\n%%EOF\n"
)
SAMPLE_VALID_PDF_B64 = base64.b64encode(SAMPLE_VALID_PDF).decode("ascii")


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-compat-test-", dir=base)


class MockCompatSession:
    """Deterministic in-memory mock of CompatSession for 100% offline testing."""

    def __init__(
        self,
        *,
        fail_media: bool = False,
        fail_pdf: bool = False,
        fail_oauth: bool = False,
        warn_webgl: bool = False,
        leak_webrtc_ip: bool = False,
        fail_webrtc_loopback: bool = False,
        gpu_hardware: bool = False,
        fail_gpu_decode: bool = False,
    ) -> None:
        self.fail_media = fail_media
        self.fail_pdf = fail_pdf
        self.fail_oauth = fail_oauth
        self.warn_webgl = warn_webgl
        self.leak_webrtc_ip = leak_webrtc_ip
        self.fail_webrtc_loopback = fail_webrtc_loopback
        self.gpu_hardware = gpu_hardware
        self.fail_gpu_decode = fail_gpu_decode
        self.navigated: list[str] = []
        self.reloads = 0
        self.keys: list[str] = []
        self.clicks: list[tuple[float, float]] = []
        self.granted: list[tuple[str, tuple[str, ...]]] = []
        self.current_url = ""
        self._tab_index = -1
        self._expanded = False
        self._dialog_open = False
        self._active_id = ""
        self._session_seeded = False
        self._popup_clicked = False

    def __enter__(self) -> MockCompatSession:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def navigate(self, url: str) -> None:
        self.current_url = url
        self.navigated.append(url)
        self._tab_index = -1
        self._expanded = False
        self._dialog_open = False

    def reload(self) -> None:
        self.reloads += 1

    def grant_permissions(self, origin: str, permissions: Any) -> None:
        self.granted.append((origin, tuple(permissions)))

    def dispatch_key(self, key: str, *, code: str = "", key_code: int = 0) -> None:
        self.keys.append(key)
        if key == "Tab":
            order = ["btn-toggle", "btn-open-dialog", "text-field"]
            self._tab_index = min(self._tab_index + 1, len(order) - 1)
            self._active_id = order[self._tab_index]
        elif key in ("Enter", " ", "Space") and self._active_id == "btn-toggle":
            self._expanded = not self._expanded
        elif key == "Escape" and self._dialog_open:
            self._dialog_open = False
            self._active_id = "btn-open-dialog"

    def dispatch_click(self, x: float, y: float) -> None:
        self.clicks.append((x, y))
        if "/oauth/start" in self.current_url:
            self._popup_clicked = True

    def print_to_pdf(self) -> str:
        return "not-a-pdf" if self.fail_pdf else SAMPLE_VALID_PDF_B64

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
        if "__compatRunMediaProbe" in expression:
            return {
                "video_can_play": {
                    "vp9": "" if self.fail_media else "probably",
                    "vp8": "" if self.fail_media else "probably",
                    "av1": "probably",
                    "h264": "",
                },
                "audio_can_play": {
                    "opus": "probably",
                    "vorbis": "probably",
                    "flac": "probably",
                    "wav": "probably",
                    "aac": "",
                },
                "media_source_supported": not self.fail_media,
                "mse": {
                    "vp9": not self.fail_media,
                    "vp8": not self.fail_media,
                    "opus": True,
                    "h264": False,
                },
                "audio_context_available": True,
                "eme_api_present": True,
                "clearkey_available": True,
                "widevine_available": False,
            }
        if "oauth-popup" in expression and "getBoundingClientRect" in expression:
            return {"x": 160.0, "y": 80.0}
        if "__popupResult" in expression:
            return {
                "type": "oauth_done",
                "ok": self._popup_clicked and not self.fail_oauth,
            }
        if "oauth-redirect" in expression:
            parsed = urllib.parse.urlsplit(self.current_url)
            return (
                f"http://{cm.IDP_HOST}:{parsed.port}/oauth/authorize?state=state_ok_42"
            )
        if "__oauthCallback" in expression:
            return {
                "code": "auth_code_99",
                "state": "state_ok_42",
                "samesite_lax_sent_on_redirect": not self.fail_oauth,
            }
        if "/oauth/whoami" in expression:
            return {
                "boring_csrf": "state_ok_42",
                "boring_session": "sess_77",
                "boring_strict": "strict_88",
            }
        if "skip-link" in expression:
            self._active_id = "skip-link"
            return None
        if "btn-toggle').focus()" in expression:
            self._active_id = "btn-toggle"
            return None
        if "aria-expanded" in expression:
            return "true" if self._expanded else "false"
        if "btn-open-dialog').click()" in expression:
            self._dialog_open = True
            self._active_id = "btn-close-dialog"
            return None
        if "modal-dialog" in expression:
            return {"hidden": not self._dialog_open, "active": self._active_id}
        if "document.activeElement" in expression:
            return self._active_id
        if "__compatTestClipboard" in expression:
            return {
                "clipboard_api_present": True,
                "clipboard_async_roundtrip": True,
                "clipboard_event_roundtrip": True,
            }
        if "__compatRunWebAuthnProbe" in expression:
            return {
                "is_secure_context": True,
                "public_key_credential_present": True,
                "credentials_create_present": True,
                "credentials_get_present": True,
                "uvpaa_resolved": True,
                "uvpaa_value": False,
                "conditional_mediation_resolved": True,
                "conditional_mediation_value": True,
                "abort_signal_handled": True,
                "abort_error_name": "AbortError",
            }
        if "__compatRunGraphicsProbe" in expression:
            return {
                "canvas_2d_ok": True,
                "canvas_nonzero_pixels": True,
                "canvas_data_url_png": True,
                "canvas_measure_text_positive": True,
                "webgl_context_created": not self.warn_webgl,
                "webgl_kind": "" if self.warn_webgl else "webgl2",
                "webgl_draw_ok": not self.warn_webgl,
                "webgl_renderer": "" if self.warn_webgl else "SwiftShader",
                "webgpu_api_present": True,
                "webgpu_adapter_available": False,
            }
        if "__compatSeedSession" in expression:
            self._session_seeded = True
            return True
        if "__compatReadSession" in expression:
            return {
                "session_val": "sess-val-101" if self._session_seeded else None,
                "local_val": "local-val-202" if self._session_seeded else None,
                "history_token": "hist-303" if self._session_seeded else None,
                "draft_val": "unsaved-draft-404" if self._session_seeded else "",
                "pagehide_fired": True,
            }
        if "history.back()" in expression:
            return None
        if "__compatRunWebRtcLoopbackProbe" in expression:
            cands = [
                "candidate:1 1 udp 2122260223 a1b2c3d4-0000-4000-8000-000000000001.local 54321 typ host",
                "candidate:2 1 udp 2122194687 127.0.0.1 54322 typ host",
            ]
            if self.leak_webrtc_ip:
                cands.append("candidate:3 1 udp 2122129151 192.168.1.42 54323 typ host")
            return {
                "rtc_peer_connection_present": True,
                "offer_answer_ok": True,
                "ice_connection_state": (
                    "failed" if self.fail_webrtc_loopback else "connected"
                ),
                "ice_connected": not self.fail_webrtc_loopback,
                "ice_gathering_completed": True,
                "data_channel_opened": not self.fail_webrtc_loopback,
                "data_channel_roundtrip_ok": not self.fail_webrtc_loopback,
                "synthetic_video_track_added": True,
                "synthetic_audio_track_added": True,
                "remote_tracks_received": 0 if self.fail_webrtc_loopback else 2,
                "candidates": cands,
                "offer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                "answer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                "error": "",
            }
        if "__compatRunGpuVideoDecodeProbe" in expression:
            if self.fail_gpu_decode:
                return {
                    "media_capabilities_api_present": True,
                    "codecs": {
                        "h264": {
                            "supported": False,
                            "smooth": False,
                            "powerEfficient": False,
                        },
                        "vp9": {
                            "supported": False,
                            "smooth": False,
                            "powerEfficient": False,
                        },
                        "av1": {
                            "supported": False,
                            "smooth": False,
                            "powerEfficient": False,
                        },
                        "hevc": {
                            "supported": False,
                            "smooth": False,
                            "powerEfficient": False,
                        },
                    },
                    "webgl_available": False,
                    "webgl_kind": "",
                    "webgl_vendor": "",
                    "webgl_renderer": "",
                    "webgpu_api_present": False,
                    "webgpu_adapter_available": False,
                    "webgpu_adapter_info": {},
                }
            if self.gpu_hardware:
                return {
                    "media_capabilities_api_present": True,
                    "codecs": {
                        "h264": {
                            "supported": True,
                            "smooth": True,
                            "powerEfficient": True,
                        },
                        "vp9": {
                            "supported": True,
                            "smooth": True,
                            "powerEfficient": True,
                        },
                        "av1": {
                            "supported": True,
                            "smooth": True,
                            "powerEfficient": True,
                        },
                        "hevc": {
                            "supported": True,
                            "smooth": True,
                            "powerEfficient": False,
                        },
                    },
                    "webgl_available": True,
                    "webgl_kind": "webgl2",
                    "webgl_vendor": "Google Inc. (NVIDIA)",
                    "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                    "webgpu_api_present": True,
                    "webgpu_adapter_available": True,
                    "webgpu_adapter_info": {
                        "vendor": "nvidia",
                        "architecture": "ada",
                        "device": "rtx-4070",
                        "description": "D3D11 NVIDIA GeForce RTX 4070",
                        "is_fallback_adapter": False,
                    },
                }
            return {
                "media_capabilities_api_present": True,
                "codecs": {
                    "h264": {
                        "supported": False,
                        "smooth": False,
                        "powerEfficient": False,
                    },
                    "vp9": {"supported": True, "smooth": True, "powerEfficient": False},
                    "av1": {"supported": True, "smooth": True, "powerEfficient": False},
                    "hevc": {
                        "supported": False,
                        "smooth": False,
                        "powerEfficient": False,
                    },
                },
                "webgl_available": True,
                "webgl_kind": "webgl2",
                "webgl_vendor": "Google Inc. (Google)",
                "webgl_renderer": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)",
                "webgpu_api_present": True,
                "webgpu_adapter_available": False,
                "webgpu_adapter_info": {},
            }
        if "__compatRunWebRtcProbe" in expression:
            cands = [
                "candidate:1 1 udp 2122260223 a1b2c3d4-0000-4000-8000-000000000001.local 54321 typ host",
                "candidate:2 1 udp 2122194687 127.0.0.1 54322 typ host",
            ]
            if self.leak_webrtc_ip:
                cands.append("candidate:3 1 udp 2122129151 192.168.1.42 54323 typ host")
            return {
                "rtc_peer_connection_present": True,
                "offer_answer_ok": True,
                "ice_gathering_completed": True,
                "data_channel_opened": True,
                "candidates": cands,
                "offer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                "answer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                "error": "",
            }
        return None


class HeadlessGuardTest(unittest.TestCase):
    def test_enforces_headless_new_and_offscreen_position(self) -> None:
        args = cm.build_headless_chrome_args(
            Path("tmp-profile"), extra_args=("--headless=old", "--mute-audio")
        )
        self.assertIn("--headless=new", args)
        self.assertNotIn("--headless=old", args)
        self.assertIn("--mute-audio", args)
        self.assertTrue(any(a.startswith("--window-position=") for a in args))
        self.assertTrue(any(a.startswith("--host-resolver-rules=") for a in args))

    def test_no_em_dashes_in_compat_matrix_source(self) -> None:
        text = (TOOLS / "compat_matrix.py").read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)

    def test_rejects_headful_switches(self) -> None:
        for bad in ("--headful", "--no-headless", "--HEADFUL=1"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                cm.build_headless_chrome_args(Path("tmp-profile"), extra_args=(bad,))

    def test_cdp_input_dispatch_key_and_click_events(self) -> None:
        class _FakePageDt:
            def __init__(self) -> None:
                self.calls: list[tuple[str, dict[str, Any]]] = []

            def call(self, method: str, **params: Any) -> dict[str, Any]:
                self.calls.append((method, params))
                return {"result": {}}

        session = cm.HeadlessCdpSession(Path("mock-chrome.exe"))
        fake_dt = _FakePageDt()
        session._page_dt = fake_dt  # type: ignore[assignment]

        # Enter sends keyDown -> char(\r) -> keyUp with windowsVirtualKeyCode=13.
        session.dispatch_key("Enter", code="Enter", key_code=13)
        enter_types = [
            p["type"] for m, p in fake_dt.calls if m == "Input.dispatchKeyEvent"
        ]
        self.assertEqual(enter_types, ["keyDown", "char", "keyUp"])
        self.assertEqual(fake_dt.calls[0][1]["windowsVirtualKeyCode"], 13)
        self.assertEqual(fake_dt.calls[1][1]["text"], "\r")
        self.assertEqual(fake_dt.calls[1][1]["unmodifiedText"], "\r")

        # Space sends keyDown -> char(" ") -> keyUp with windowsVirtualKeyCode=32.
        fake_dt.calls.clear()
        session.dispatch_key(" ", code="Space", key_code=32)
        space_types = [
            p["type"] for m, p in fake_dt.calls if m == "Input.dispatchKeyEvent"
        ]
        self.assertEqual(space_types, ["keyDown", "char", "keyUp"])
        self.assertEqual(fake_dt.calls[1][1]["text"], " ")
        self.assertEqual(fake_dt.calls[0][1]["windowsVirtualKeyCode"], 32)

        # Tab sends keyDown -> keyUp without a char event.
        fake_dt.calls.clear()
        session.dispatch_key("Tab", code="Tab", key_code=9)
        tab_types = [
            p["type"] for m, p in fake_dt.calls if m == "Input.dispatchKeyEvent"
        ]
        self.assertEqual(tab_types, ["keyDown", "keyUp"])

        # Click dispatches mouseMoved -> mousePressed -> mouseReleased with left button.
        fake_dt.calls.clear()
        session.dispatch_click(123.5, 45.25)
        mouse_events = [p for m, p in fake_dt.calls if m == "Input.dispatchMouseEvent"]
        self.assertEqual(
            [e["type"] for e in mouse_events],
            ["mouseMoved", "mousePressed", "mouseReleased"],
        )
        self.assertEqual(mouse_events[1]["x"], 123.5)
        self.assertEqual(mouse_events[1]["y"], 45.25)
        self.assertEqual(mouse_events[1]["button"], "left")
        self.assertEqual(mouse_events[1]["clickCount"], 1)
        self.assertEqual(mouse_events[2]["button"], "left")


class LocalFixtureServerTest(unittest.TestCase):
    def test_serves_all_deterministic_workflow_fixtures_on_loopback(self) -> None:
        with cm.CompatFixtureServer() as server:
            self.assertGreater(server.port, 0)
            base = f"http://127.0.0.1:{server.port}"

            # Health & static workflow fixtures.
            with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            for path, needle in (
                ("/media", "__compatRunMediaProbe"),
                ("/pdf", "BORING_COMPAT_PDF_OK"),
                ("/a11y", "__compatTestClipboard"),
                ("/webauthn", "__compatRunWebAuthnProbe"),
                ("/graphics", "__compatRunGraphicsProbe"),
                ("/session", "__compatSeedSession"),
                ("/session/other", "Other page"),
                ("/webrtc", "__compatRunWebRtcProbe"),
                ("/webrtc/loopback", "__compatRunWebRtcLoopbackProbe"),
                ("/gpu/video-decode", "__compatRunGpuVideoDecodeProbe"),
            ):
                with (
                    self.subTest(path=path),
                    urllib.request.urlopen(f"{base}{path}", timeout=5) as resp,
                ):
                    body = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn(needle, body)

            # OAuth start -> authorize (302) -> callback -> whoami cookies.
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args: Any, **kwargs: Any) -> Any:
                    return None

            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(jar), NoRedirect()
            )
            with opener.open(f"{base}/oauth/start", timeout=5) as r1:
                self.assertEqual(r1.status, 200)
                set_cookie = r1.headers.get("Set-Cookie", "")
                self.assertIn("boring_csrf=state_ok_42", set_cookie)
                self.assertIn("SameSite=Lax", set_cookie)

            red_uri = urllib.parse.quote(
                f"http://{cm.APP_HOST}:{server.port}/oauth/callback", safe=""
            )
            auth_url = (
                f"{base}/oauth/authorize?client_id=boring_compat"
                f"&state=state_ok_42&mode=redirect&redirect_uri={red_uri}"
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(auth_url, timeout=5)
            self.assertEqual(ctx.exception.code, 302)
            loc = ctx.exception.headers.get("Location", "")
            self.assertIn("code=auth_code_99", loc)
            self.assertIn("state=state_ok_42", loc)

            # Reject arbitrary open redirect target on /oauth/authorize.
            evil = urllib.parse.quote("https://evil.example.com/steal", safe="")
            with self.assertRaises(urllib.error.HTTPError) as evil_ctx:
                opener.open(
                    f"{base}/oauth/authorize?state=x&redirect_uri={evil}", timeout=5
                )
            self.assertEqual(evil_ctx.exception.code, 400)

            # Callback sets Lax + Strict cookies; whoami echoes them back.
            cb_url = (
                f"{base}/oauth/callback?code=auth_code_99&state=state_ok_42"
                "&mode=redirect"
            )
            req = urllib.request.Request(
                cb_url, headers={"Cookie": "boring_csrf=state_ok_42"}
            )
            with opener.open(req, timeout=5) as r_cb:
                cb_body = r_cb.read().decode("utf-8")
                self.assertIn('"samesite_lax_sent_on_redirect": true', cb_body)
                cookies_hdr = r_cb.headers.get_all("Set-Cookie") or []
                self.assertTrue(any("SameSite=Lax" in c for c in cookies_hdr))
                self.assertTrue(any("SameSite=Strict" in c for c in cookies_hdr))


class EvaluatorsTest(unittest.TestCase):
    def test_media_codecs_evaluator_pass_and_fail(self) -> None:
        ok = cm.evaluate_media_codecs(
            {
                "video_can_play": {"vp9": "probably", "vp8": "probably", "h264": ""},
                "audio_can_play": {"opus": "probably", "vorbis": "probably"},
                "media_source_supported": True,
                "mse": {"vp9": True, "vp8": True, "opus": True},
                "widevine_available": False,
            },
            drm_declared=False,
        )
        self.assertEqual(ok.status, "pass")
        self.assertTrue(any("Widevine CDM absent" in n for n in ok.notes))

        bad = cm.evaluate_media_codecs(
            {
                "video_can_play": {"vp9": "", "vp8": ""},
                "audio_can_play": {"opus": ""},
                "media_source_supported": False,
                "mse": {},
            }
        )
        self.assertEqual(bad.status, "fail")

    def test_pdf_print_evaluator_validates_structure(self) -> None:
        self.assertEqual(
            cm.evaluate_pdf_print({"pdf_base64": SAMPLE_VALID_PDF_B64}).status, "pass"
        )
        self.assertEqual(cm.evaluate_pdf_print({"pdf_base64": ""}).status, "fail")
        self.assertEqual(
            cm.evaluate_pdf_print({"pdf_base64": "!!!not-base64!!!"}).status, "fail"
        )
        bad_hdr = base64.b64encode(b"<html>not pdf</html>" * 20).decode("ascii")
        self.assertEqual(cm.evaluate_pdf_print({"pdf_base64": bad_hdr}).status, "fail")

    def test_graphics_evaluator_distinguishes_pass_warn_fail(self) -> None:
        base = {
            "canvas_2d_ok": True,
            "canvas_nonzero_pixels": True,
            "canvas_data_url_png": True,
            "canvas_measure_text_positive": True,
            "webgl_context_created": True,
            "webgl_kind": "webgl2",
            "webgl_draw_ok": True,
            "webgpu_api_present": True,
            "webgpu_adapter_available": False,
        }
        self.assertEqual(cm.evaluate_graphics_fingerprint(base).status, "pass")
        warn_case = {**base, "webgl_context_created": False, "webgl_draw_ok": False}
        self.assertEqual(cm.evaluate_graphics_fingerprint(warn_case).status, "warn")
        fail_case = {**base, "canvas_nonzero_pixels": False}
        self.assertEqual(cm.evaluate_graphics_fingerprint(fail_case).status, "fail")

    def test_oauth_a11y_webauthn_and_session_evaluators_fail_on_missing_signals(
        self,
    ) -> None:
        self.assertEqual(
            cm.evaluate_oauth_cookies({"state_matched": True}).status, "fail"
        )
        self.assertEqual(
            cm.evaluate_clipboard_a11y(
                {
                    "focus_order_ok": True,
                    "aria_toggle_ok": True,
                    "escape_restores_focus": True,
                    "clipboard_api_present": True,
                    "clipboard_async_roundtrip": False,
                    "clipboard_event_roundtrip": True,
                }
            ).status,
            "pass",
        )
        self.assertEqual(
            cm.evaluate_webauthn_passkey(
                {"is_secure_context": True, "public_key_credential_present": False}
            ).status,
            "fail",
        )
        self.assertEqual(
            cm.evaluate_session_discard(
                {"session_storage_survived_reload": True}
            ).status,
            "fail",
        )
        self.assertEqual(
            cm.evaluate_webrtc_privacy(
                {
                    "rtc_peer_connection_present": True,
                    "offer_answer_ok": True,
                    "ice_gathering_completed": True,
                    "candidates": [
                        "candidate:1 1 udp 2122260223 abc.local 50000 typ host",
                        "candidate:2 1 udp 2122194687 127.0.0.1 50001 typ host",
                    ],
                    "offer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                    "answer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                }
            ).status,
            "pass",
        )
        self.assertEqual(
            cm.evaluate_webrtc_privacy(
                {
                    "rtc_peer_connection_present": True,
                    "offer_answer_ok": True,
                    "ice_gathering_completed": True,
                    "candidates": [
                        "candidate:1 1 udp 2122260223 192.168.1.42 50000 typ host"
                    ],
                    "offer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                    "answer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                }
            ).status,
            "fail",
        )

    def test_webrtc_loopback_evaluator_and_candidate_types(self) -> None:
        cands = [
            "candidate:1 1 udp 2122260223 abc.local 50000 typ host",
            "candidate:2 1 udp 2122194687 127.0.0.1 50001 typ host",
            "candidate:3 1 udp 1686052607 203.0.113.5 50002 typ srflx raddr 0.0.0.0 rport 0",
        ]
        self.assertEqual(
            cm.parse_webrtc_candidate_types(cands), {"host": 2, "srflx": 1}
        )

        clean = cm.evaluate_webrtc_loopback(
            {
                "rtc_peer_connection_present": True,
                "offer_answer_ok": True,
                "ice_connection_state": "connected",
                "ice_connected": True,
                "ice_gathering_completed": True,
                "data_channel_opened": True,
                "data_channel_roundtrip_ok": True,
                "synthetic_video_track_added": True,
                "synthetic_audio_track_added": True,
                "remote_tracks_received": 2,
                "candidates": cands,
                "offer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
                "answer_sdp": "v=0\r\nc=IN IP4 0.0.0.0\r\n",
            }
        )
        self.assertEqual(clean.status, "pass")
        self.assertEqual(clean.metrics["candidate_types"], {"host": 2, "srflx": 1})
        self.assertEqual(clean.metrics["leaked_local_ips"], [])

        # Private RFC 1918 host candidate leak must fail.
        leaked = cm.evaluate_webrtc_loopback(
            {
                "rtc_peer_connection_present": True,
                "offer_answer_ok": True,
                "ice_connection_state": "connected",
                "ice_connected": True,
                "data_channel_opened": True,
                "data_channel_roundtrip_ok": True,
                "synthetic_video_track_added": True,
                "remote_tracks_received": 1,
                "candidates": ["candidate:1 1 udp 2122260223 10.0.0.9 50000 typ host"],
                "offer_sdp": "",
                "answer_sdp": "",
            }
        )
        self.assertEqual(leaked.status, "fail")
        self.assertIn("10.0.0.9", leaked.metrics["leaked_local_ips"])

        # Failure to reach ICE connected must fail.
        disconnected = cm.evaluate_webrtc_loopback(
            {
                "rtc_peer_connection_present": True,
                "offer_answer_ok": True,
                "ice_connection_state": "checking",
                "ice_connected": False,
                "data_channel_opened": False,
                "data_channel_roundtrip_ok": False,
                "synthetic_video_track_added": True,
                "remote_tracks_received": 1,
                "candidates": [],
            }
        )
        self.assertEqual(disconnected.status, "fail")

    def test_gpu_video_decode_distinguishes_hardware_vs_headless_software(self) -> None:
        self.assertEqual(
            cm.classify_gpu_backend(
                "Google Inc. (NVIDIA)",
                "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
            ),
            "hardware",
        )
        self.assertEqual(
            cm.classify_gpu_backend(
                "Google Inc. (Google)",
                "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)))",
            ),
            "software",
        )
        self.assertEqual(
            cm.classify_gpu_backend(
                "Microsoft",
                "Microsoft Basic Render Driver",
                {"is_fallback_adapter": True},
            ),
            "software",
        )
        self.assertEqual(cm.classify_gpu_backend("", "", {}), "unknown")

        # Headless software fallback with VP9/AV1 supported must pass (no CI false-fail).
        sw = cm.evaluate_gpu_video_decode(
            {
                "media_capabilities_api_present": True,
                "codecs": {
                    "h264": {
                        "supported": False,
                        "smooth": False,
                        "powerEfficient": False,
                    },
                    "vp9": {"supported": True, "smooth": True, "powerEfficient": False},
                    "av1": {"supported": True, "smooth": True, "powerEfficient": False},
                    "hevc": {
                        "supported": False,
                        "smooth": False,
                        "powerEfficient": False,
                    },
                },
                "webgl_available": True,
                "webgl_kind": "webgl2",
                "webgl_vendor": "Google Inc. (Google)",
                "webgl_renderer": "Google SwiftShader",
                "webgpu_api_present": True,
                "webgpu_adapter_available": False,
            }
        )
        self.assertEqual(sw.status, "pass")
        self.assertEqual(sw.metrics["gpu_backend"], "software")
        self.assertTrue(
            any("Headless software graphics backend" in n for n in sw.notes)
        )

        # Hardware D3D11/ANGLE session reports hardware backend + powerEfficient codecs.
        hw = cm.evaluate_gpu_video_decode(
            {
                "media_capabilities_api_present": True,
                "codecs": {
                    "h264": {"supported": True, "smooth": True, "powerEfficient": True},
                    "vp9": {"supported": True, "smooth": True, "powerEfficient": True},
                    "av1": {"supported": True, "smooth": True, "powerEfficient": True},
                    "hevc": {
                        "supported": True,
                        "smooth": True,
                        "powerEfficient": False,
                    },
                },
                "webgl_available": True,
                "webgl_kind": "webgl2",
                "webgl_vendor": "Google Inc. (AMD)",
                "webgl_renderer": "ANGLE (AMD, Radeon RX 7800 XT Direct3D11 vs_5_0 ps_5_0, D3D11)",
                "webgpu_api_present": True,
                "webgpu_adapter_available": True,
                "webgpu_adapter_info": {"vendor": "amd", "is_fallback_adapter": False},
            }
        )
        self.assertEqual(hw.status, "pass")
        self.assertEqual(hw.metrics["gpu_backend"], "hardware")
        self.assertEqual(hw.metrics["power_efficient_codecs"], ["h264", "vp9", "av1"])

        # Missing API or zero open codecs supported must fail.
        self.assertEqual(
            cm.evaluate_gpu_video_decode(
                {"media_capabilities_api_present": False, "codecs": {}}
            ).status,
            "fail",
        )
        self.assertEqual(
            cm.evaluate_gpu_video_decode(
                {
                    "media_capabilities_api_present": True,
                    "codecs": {
                        "h264": {"supported": False},
                        "vp9": {"supported": False},
                        "av1": {"supported": False},
                        "hevc": {"supported": False},
                    },
                }
            ).status,
            "fail",
        )


class EndToEndMockedCliTest(unittest.TestCase):
    def test_cli_list_suites_and_dry_run(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cm.main(["--list-suites"])
        self.assertEqual(rc, 0)
        for sid in cm.ALL_SUITES:
            self.assertIn(sid, buf.getvalue())

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = cm.main(["--dry-run", "--suite", "media_codecs,pdf_print"])
        self.assertEqual(rc2, 0)
        plan = json.loads(buf2.getvalue())
        self.assertEqual(plan["mode"], "headless")
        self.assertEqual(plan["suites"], ["media_codecs", "pdf_print"])

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_bad = cm.main(["--dry-run", "--extra-arg=--headful"])
        self.assertEqual(rc_bad, 2)

    def test_full_mocked_run_json_markdown_and_baseline_regression(self) -> None:
        with make_temp_dir() as tmp:
            tmp_path = Path(tmp)
            base_json = tmp_path / "baseline.json"
            base_md = tmp_path / "baseline.md"

            # 1. Clean passing run across all 10 workflows.
            out1 = io.StringIO()
            with contextlib.redirect_stdout(out1):
                rc1 = cm.main(
                    [
                        "--browser",
                        "mock-chrome.exe",
                        "--label",
                        "wave14-clean",
                        "--json",
                        str(base_json),
                        "--markdown",
                        str(base_md),
                    ],
                    session_factory=lambda _exe, _extra: MockCompatSession(),
                )
            self.assertEqual(rc1, 0)
            report1 = json.loads(base_json.read_text(encoding="utf-8"))
            self.assertEqual(report1["schema_version"], cm.SCHEMA_VERSION)
            self.assertEqual(report1["mode"], "headless")
            self.assertEqual(report1["summary"]["total"], 10)
            self.assertEqual(report1["summary"]["passed"], 10)
            self.assertEqual(report1["summary"]["failed"], 0)
            self.assertTrue(report1["summary"]["overall_ok"])

            md_text = base_md.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", md_text)
            self.assertIn("| Workflow | Category | Status |", md_text)
            for sid in cm.ALL_SUITES:
                self.assertIn(f"`{sid}`", md_text)

            # 2. Regression run (PDF fails) against baseline exits 1 and reports regression.
            reg_json = tmp_path / "reg.json"
            reg_md = tmp_path / "reg.md"
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = cm.main(
                    [
                        "--browser",
                        "mock-chrome.exe",
                        "--baseline",
                        str(base_json),
                        "--json",
                        str(reg_json),
                        "--markdown",
                        str(reg_md),
                    ],
                    session_factory=lambda _exe, _extra: MockCompatSession(
                        fail_pdf=True, warn_webgl=True
                    ),
                )
            self.assertEqual(rc2, 1)
            report2 = json.loads(reg_json.read_text(encoding="utf-8"))
            self.assertEqual(report2["summary"]["failed"], 1)
            self.assertEqual(report2["summary"]["warned"], 1)
            self.assertFalse(report2["baseline_comparison"]["ok"])
            self.assertEqual(
                [r["id"] for r in report2["baseline_comparison"]["regressions"]],
                ["pdf_print"],
            )
            self.assertIn("Regressions (1)", reg_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
