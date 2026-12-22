#!/usr/bin/env python3
"""100% offline mocked unit tests for boring-core/tools/check_site_breakage.py.

Never launches any real browser binary or makes external network requests.
Tests:
  - Strict --headless=new Chrome launch flags (forbids all headful switches)
  - Host resolver rules with MAP * ~NOTFOUND sinkhole
  - Minimal WebAssembly and OTS-compliant TrueType binary fixtures
  - Real local BreakageFixtureServer HTTP routes (all 8 check pages, CORS
    simple + preflight, SSE, chunked NDJSON, multipart upload, WASM & TTF
    assets) over 127.0.0.1 only
  - All 8 pure evaluators (pass and targeted failure edge cases)
  - CDP error extraction (pageerror, console.error, Log.entryAdded)
  - End-to-end mocked BreakageSession execution across all 8 checks
  - Deterministic JSON + GitHub-Flavored Markdown output (zero em dashes)
  - Baseline regression detection & CLI exit codes

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_site_breakage.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_site_breakage as sb  # noqa: E402


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-breakage-test-", dir=base)


def _sample_fp_snapshot(
    *,
    cores: int = 8,
    touch: int = 0,
    screen_w: int = 1366,
    screen_h: int = 768,
    inner_w: int = 1280,
    inner_h: int = 720,
    tz: str = "UTC",
    locale: str = "en-US",
    renderer: str = "ANGLE (generic)",
    vendor: str = "Google Inc.",
    webgl_available: bool = True,
) -> dict[str, Any]:
    return {
        "hardwareConcurrency": cores,
        "maxTouchPoints": touch,
        "screen": {
            "width": screen_w,
            "height": screen_h,
            "availWidth": screen_w,
            "availHeight": screen_h,
            "colorDepth": 24,
            "pixelDepth": 24,
        },
        "window": {
            "outerWidth": inner_w,
            "outerHeight": inner_h,
            "innerWidth": inner_w,
            "innerHeight": inner_h,
            "devicePixelRatio": 1,
        },
        "intl": {
            "locale": locale,
            "timeZone": tz,
            "calendar": "gregory",
            "numberingSystem": "latn",
            "formatted": "11/14/2023",
        },
        "webgl": (
            {
                "available": True,
                "kind": "webgl2",
                "vendor": "WebKit",
                "renderer": "WebKit WebGL",
                "hasDebugExt": True,
                "unmaskedVendor": vendor,
                "unmaskedRenderer": renderer,
            }
            if webgl_available
            else {"available": False, "kind": ""}
        ),
        "webgpu": {
            "apiPresent": True,
            "adapterAvailable": False,
            "infoValid": True,
            "vendor": "",
            "architecture": "",
        },
        "errors": [],
    }


def _sample_grid_rects() -> list[dict[str, float]]:
    return [
        {"left": 16.0, "top": 40.0, "right": 136.0, "width": 120.0, "height": 40.0},
        {"left": 146.0, "top": 40.0, "right": 326.0, "width": 180.0, "height": 40.0},
        {"left": 336.0, "top": 40.0, "right": 436.0, "width": 100.0, "height": 40.0},
    ]


def _sample_flex_rects() -> list[dict[str, float]]:
    return [
        {"left": 16.0, "top": 92.0, "right": 116.0, "width": 100.0, "height": 36.0},
        {"left": 128.0, "top": 92.0, "right": 228.0, "width": 100.0, "height": 36.0},
        {"left": 240.0, "top": 92.0, "right": 340.0, "width": 100.0, "height": 36.0},
    ]


class MockBreakageSession:
    """Deterministic in-memory mock of BreakageSession for 100% offline testing."""

    def __init__(
        self,
        *,
        fail_storage_iso: bool = False,
        fail_console_error: bool = False,
        raise_on_wasm: bool = False,
    ) -> None:
        self.fail_storage_iso = fail_storage_iso
        self.fail_console_error = fail_console_error
        self.raise_on_wasm = raise_on_wasm
        self.navigated: list[str] = []
        self.current_url = ""

    def __enter__(self) -> MockBreakageSession:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def navigate(self, url: str) -> None:
        self.current_url = url
        self.navigated.append(url)

    def drain_errors(self) -> dict[str, list[str]]:
        if self.fail_console_error and "/fonts-css" in self.current_url:
            return {"page_errors": [], "console_errors": ["Simulated console error"]}
        return {"page_errors": [], "console_errors": []}

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
        if "__runFingerprintProbe" in expression:
            snap = _sample_fp_snapshot()
            return {
                "main": snap,
                "iframe": _sample_fp_snapshot(),
                "worker": {
                    "hardwareConcurrency": 8,
                    "intl": {
                        "locale": "en-US",
                        "timeZone": "UTC",
                        "formatted": "11/14/2023",
                    },
                    "webgl": snap["webgl"],
                    "webgpu": {
                        "apiPresent": True,
                        "adapterAvailable": False,
                        "infoValid": True,
                    },
                    "errors": [],
                },
                "page_errors": [],
            }
        if "__runCanvasProbe" in expression:
            return {
                "data_url_png": True,
                "data_url_repeat_png": True,
                "data_url_length": 1480,
                "image_data_length": 240 * 80 * 4,
                "expected_image_data_length": 240 * 80 * 4,
                "solid_sample": {"r": 40.5, "g": 119.5, "b": 200.0, "a": 255.0},
                "width_short": 10.5,
                "width_medium_min": 124.2,
                "width_medium_max": 124.2,
                "width_medium_spread": 0.0,
                "width_long": 212.8,
                "ascent_finite": True,
                "descent_finite": True,
                "offscreen_ok": True,
                "errors": [],
                "page_errors": [],
            }
        if "__runStorageSeedAndCrud" in expression:
            return {
                "origin": f"http://{sb.APP_HOST}:12345",
                "is_secure_context": True,
                "local_storage_ok": True,
                "session_storage_ok": True,
                "indexeddb_ok": True,
                "cache_api_ok": True,
                "errors": [],
                "page_errors": [],
            }
        if "__runStorageIsolationCheck" in expression:
            return {
                "origin": f"http://{sb.OTHER_HOST}:12345",
                "is_secure_context": True,
                "local_storage_isolated": not self.fail_storage_iso,
                "session_storage_isolated": True,
                "indexeddb_isolated": True,
                "cache_api_isolated": True,
                "other_write_ok": True,
                "errors": [],
                "page_errors": [],
            }
        if "__runCorsProbe" in expression:
            return {
                "postmessage_ok": True,
                "message_channel_ok": True,
                "cors_get_ok": True,
                "cors_preflight_ok": True,
                "errors": [],
                "page_errors": [],
            }
        if "__runStreamsProbe" in expression:
            return {
                "sse_events": [1, 2, 3, 4],
                "chunked_events": [1, 2, 3, 4, 5],
                "reader_reads": 5,
                "errors": [],
                "page_errors": [],
            }
        if "__runWasmCryptoProbe" in expression:
            if self.raise_on_wasm:
                raise RuntimeError("simulated wasm timeout")
            return {
                "is_secure_context": True,
                "wasm_instantiate_result": 42,
                "wasm_streaming_result": 123,
                "sha256_hex": sb.EXPECTED_SHA256_HEX,
                "aes_gcm_roundtrip_ok": True,
                "aes_ciphertext_valid": True,
                "errors": [],
                "page_errors": [],
            }
        if "__runSpaFormsProbe" in expression:
            return {
                "push_state_ok": True,
                "popstate_fired": True,
                "popstate_view": "dashboard",
                "replace_state_ok": True,
                "form_upload_ok": True,
                "blob_create_ok": True,
                "blob_fetch_ok": True,
                "download_attr_ok": True,
                "errors": [],
                "page_errors": [],
            }
        if "__runFontsCssProbe" in expression:
            return {
                "font_loaded": True,
                "font_check_ok": True,
                "font_status": "loaded",
                "media_width_exact": True,
                "media_height_exact": True,
                "media_color_scheme_valid": True,
                "media_motion_valid": True,
                "media_orientation_valid": True,
                "grid_rects": _sample_grid_rects(),
                "flex_rects": _sample_flex_rects(),
                "errors": [],
                "page_errors": [],
            }
        return None


class HeadlessGuardAndAssetsTest(unittest.TestCase):
    def test_enforces_headless_new_and_map_notfound(self) -> None:
        args = sb.build_headless_chrome_args(
            Path("tmp-profile"),
            extra_args=("--headless=old", "--headless", "--mute-audio"),
        )
        self.assertIn("--headless=new", args)
        self.assertNotIn("--headless=old", args)
        self.assertNotIn("--headless", args)
        self.assertIn("--mute-audio", args)
        self.assertTrue(any(a.startswith("--window-position=") for a in args))
        resolver = next(a for a in args if a.startswith("--host-resolver-rules="))
        self.assertIn("MAP * ~NOTFOUND", resolver)
        self.assertIn(f"MAP {sb.APP_HOST} 127.0.0.1", resolver)
        self.assertIn(f"MAP {sb.OTHER_HOST} 127.0.0.1", resolver)

    def test_rejects_all_headful_switches(self) -> None:
        forbidden = (
            "--headful",
            "--no-headless",
            "--HEADFUL=1",
            "--headless=false",
            "--headless=0",
            "--headless=off",
            "--headless=none",
        )
        for bad in forbidden:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sb.build_headless_chrome_args(Path("tmp-profile"), extra_args=(bad,))

    def test_rejects_host_resolver_rules_override(self) -> None:
        for bad in (
            "--host-resolver-rules=MAP * 127.0.0.1",
            "--HOST-RESOLVER-RULES=MAP example.com 1.2.3.4",
            "--host-resolver-rules",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sb.build_headless_chrome_args(Path("tmp-profile"), extra_args=(bad,))

    def test_is_finite_number_rejects_infinities_nan_and_booleans(self) -> None:
        for bad in (float("inf"), float("-inf"), float("nan"), True, False, None, "1"):
            with self.subTest(bad=bad):
                self.assertFalse(sb._is_finite_number(bad))
        for good in (0, 1, -5, 3.14):
            with self.subTest(good=good):
                self.assertTrue(sb._is_finite_number(good))

    def test_headless_cdp_session_enter_cleans_up_on_startup_failure(self) -> None:
        class _FakeProc:
            def __init__(self) -> None:
                self.pid = 999999
                self.killed = False
                self._exited = False

            def poll(self) -> int | None:
                return 0 if self._exited else None

            def wait(self, timeout: float | None = None) -> int:
                self._exited = True
                return 0

            def kill(self) -> None:
                self.killed = True
                self._exited = True

        fake_proc = _FakeProc()
        created_profiles: list[Path] = []
        orig_mkdtemp = tempfile.TemporaryDirectory

        def _tracking_tmp(*args: Any, **kwargs: Any) -> Any:
            td = orig_mkdtemp(*args, **kwargs)
            created_profiles.append(Path(td.name))
            return td

        session = sb.HeadlessCdpSession(Path("mock-chrome.exe"))
        with (
            mock.patch.object(
                sb.tempfile, "TemporaryDirectory", side_effect=_tracking_tmp
            ),
            mock.patch.object(sb.subprocess, "Popen", return_value=fake_proc),
            mock.patch.object(
                sb, "devtools_port", side_effect=RuntimeError("startup boom")
            ),
            mock.patch.object(
                sb,
                "wait_for_exit",
                side_effect=lambda *_a, **_kw: contextlib.nullcontext(),
            ),
            self.assertRaisesRegex(RuntimeError, "startup boom"),
        ):
            session.__enter__()

        self.assertTrue(fake_proc._exited)
        self.assertIsNone(session._proc)
        self.assertIsNone(session._tmp_dir)
        self.assertEqual(len(created_profiles), 1)
        self.assertFalse(created_profiles[0].exists())

    def test_wait_document_ready_waits_for_target_origin_and_raises_on_timeout(
        self,
    ) -> None:
        class _FakePageDt:
            def __init__(self, responses: list[Any]) -> None:
                self.responses = list(responses)
                self.calls: list[tuple[str, dict[str, Any]]] = []

            def call(self, method: str, **params: Any) -> dict[str, Any]:
                self.calls.append((method, params))
                if method == "Page.navigate":
                    return {"result": {"frameId": "f1"}}
                if not self.responses:
                    return {
                        "result": {
                            "result": {
                                "value": {
                                    "readyState": "complete",
                                    "origin": f"http://{sb.APP_HOST}:1234",
                                    "pathname": "/storage",
                                }
                            }
                        }
                    }
                nxt = self.responses.pop(0)
                if isinstance(nxt, Exception):
                    raise nxt
                return {"result": {"result": {"value": nxt}}}

        target_url = f"http://{sb.OTHER_HOST}:1234/storage"
        session = sb.HeadlessCdpSession(Path("mock-chrome.exe"))
        session._page_dt = _FakePageDt(
            [
                # Stale old origin still reporting readyState="complete".
                {
                    "readyState": "complete",
                    "origin": f"http://{sb.APP_HOST}:1234",
                    "pathname": "/storage",
                },
                # Transient execution context destroyed during commit.
                RuntimeError("Execution context was destroyed"),
                # New origin still loading.
                {
                    "readyState": "interactive",
                    "origin": f"http://{sb.OTHER_HOST}:1234",
                    "pathname": "/storage",
                },
                # New origin fully committed and complete.
                {
                    "readyState": "complete",
                    "origin": f"http://{sb.OTHER_HOST}:1234",
                    "pathname": "/storage",
                },
            ]
        )  # type: ignore[assignment]

        with mock.patch.object(sb.time, "sleep"):
            session.navigate(target_url)

        self.assertEqual(session._page_dt.calls[0][0], "Page.navigate")
        self.assertEqual(len(session._page_dt.calls), 5)

        # Timeout case: stuck on old origin must raise TimeoutError.
        stuck_session = sb.HeadlessCdpSession(Path("mock-chrome.exe"))
        stuck_session._page_dt = _FakePageDt([])  # type: ignore[assignment]
        with self.assertRaises(TimeoutError):
            stuck_session._wait_document_ready(expected_url=target_url, timeout=0.05)

    def test_no_em_dashes_in_source(self) -> None:
        text = (TOOLS / "check_site_breakage.py").read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)

    def test_minimal_wasm_and_ttf_binaries_are_valid(self) -> None:
        self.assertTrue(sb.MINIMAL_WASM_ADD.startswith(b"\x00asm\x01\x00\x00\x00"))
        self.assertGreater(len(sb.MINIMAL_WASM_ADD), 30)

        ttf = sb.MINIMAL_TTF_BYTES
        sfnt_ver, num_tables = struct.unpack(">IH", ttf[:6])
        self.assertEqual(sfnt_ver, 0x00010000)
        self.assertEqual(num_tables, 10)
        # Whole-font checksum must match the OpenType specification constant.
        self.assertEqual(sb._sfnt_checksum(ttf), 0xB1B0AFBA)
        # Verify required sfnt table sizes (especially post v3.0 = 32 bytes).
        table_sizes: dict[bytes, int] = {}
        for idx in range(num_tables):
            off = 12 + idx * 16
            tag, _csum, _toff, tlen = struct.unpack(">4sIII", ttf[off : off + 16])
            table_sizes[tag] = tlen
        self.assertEqual(table_sizes[b"head"], 54)
        self.assertEqual(table_sizes[b"hhea"], 36)
        self.assertEqual(table_sizes[b"maxp"], 32)
        self.assertEqual(table_sizes[b"OS/2"], 96)
        self.assertEqual(table_sizes[b"post"], 32)

    def test_headless_cdp_session_drains_and_clears_recorded_events(self) -> None:
        class _FakePageDt:
            def __init__(self) -> None:
                self.events = [
                    {
                        "method": "Runtime.consoleAPICalled",
                        "params": {"type": "error", "args": [{"value": "err1"}]},
                    }
                ]

        session = sb.HeadlessCdpSession(Path("mock-chrome.exe"))
        session._page_dt = _FakePageDt()  # type: ignore[assignment]
        first = session.drain_errors()
        self.assertEqual(first["console_errors"], ["err1"])
        second = session.drain_errors()
        self.assertEqual(second, {"page_errors": [], "console_errors": []})

    def test_extract_cdp_errors_filters_correctly(self) -> None:
        events = [
            {
                "method": "Runtime.exceptionThrown",
                "params": {
                    "exceptionDetails": {
                        "text": "Uncaught",
                        "exception": {"description": "ReferenceError: boom"},
                    }
                },
            },
            {
                "method": "Runtime.consoleAPICalled",
                "params": {"type": "log", "args": [{"value": "harmless"}]},
            },
            {
                "method": "Runtime.consoleAPICalled",
                "params": {"type": "error", "args": [{"value": "bad font"}]},
            },
            {
                "method": "Log.entryAdded",
                "params": {
                    "entry": {
                        "level": "error",
                        "text": "Failed to load resource: /favicon.ico",
                    }
                },
            },
            {
                "method": "Log.entryAdded",
                "params": {
                    "entry": {
                        "level": "error",
                        "text": "OTS parsing error: invalid table",
                    }
                },
            },
        ]
        parsed = sb.extract_cdp_errors(events)
        self.assertEqual(parsed["page_errors"], ["ReferenceError: boom"])
        self.assertEqual(
            parsed["console_errors"],
            ["bad font", "OTS parsing error: invalid table"],
        )


class LocalFixtureServerTest(unittest.TestCase):
    def test_serves_all_deterministic_routes_over_loopback(self) -> None:
        with sb.BreakageFixtureServer() as server:
            self.assertGreater(server.port, 0)
            base = f"http://127.0.0.1:{server.port}"

            with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            for path, needle in (
                ("/fingerprint", "__runFingerprintProbe"),
                ("/fingerprint/iframe", "__collectIframeFp"),
                ("/fingerprint/worker.js", "hardwareConcurrency"),
                ("/canvas", "__runCanvasProbe"),
                ("/storage", "__runStorageSeedAndCrud"),
                ("/cors", "__runCorsProbe"),
                ("/cors/iframe", "channel_pong"),
                ("/streams", "__runStreamsProbe"),
                ("/wasm-crypto", "__runWasmCryptoProbe"),
                ("/spa", "__runSpaFormsProbe"),
                ("/spa/dashboard", "__runSpaFormsProbe"),
                ("/fonts-css", "__runFontsCssProbe"),
            ):
                with (
                    self.subTest(path=path),
                    urllib.request.urlopen(f"{base}{path}", timeout=5) as resp,
                ):
                    self.assertEqual(resp.status, 200)
                    self.assertIn(needle, resp.read().decode("utf-8"))

            # Binary assets: WASM & TTF.
            with urllib.request.urlopen(f"{base}/assets/add.wasm", timeout=5) as resp:
                self.assertEqual(resp.headers.get("Content-Type"), "application/wasm")
                self.assertEqual(resp.read(), sb.MINIMAL_WASM_ADD)

            with urllib.request.urlopen(
                f"{base}/assets/test-font.ttf", timeout=5
            ) as resp:
                self.assertEqual(resp.headers.get("Content-Type"), "font/ttf")
                self.assertEqual(resp.read(), sb.MINIMAL_TTF_BYTES)

            # CORS simple GET + preflight OPTIONS + POST echo.
            app_origin = f"http://{sb.APP_HOST}:{server.port}"
            cors_req = urllib.request.Request(
                f"{base}/api/cors-data", headers={"Origin": app_origin}
            )
            with urllib.request.urlopen(cors_req, timeout=5) as resp:
                self.assertEqual(
                    resp.headers.get("Access-Control-Allow-Origin"), app_origin
                )
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["ok"], True)

            # Unlisted origin does not receive ACAO header.
            bad_cors = urllib.request.Request(
                f"{base}/api/cors-data", headers={"Origin": "http://evil.example"}
            )
            with urllib.request.urlopen(bad_cors, timeout=5) as resp:
                self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))

            opt_req = urllib.request.Request(
                f"{base}/api/cors-echo",
                method="OPTIONS",
                headers={"Origin": app_origin},
            )
            with urllib.request.urlopen(opt_req, timeout=5) as resp:
                self.assertEqual(resp.status, 204)
                self.assertEqual(
                    resp.headers.get("Access-Control-Allow-Origin"), app_origin
                )
                self.assertIn(
                    "X-Boring-Check",
                    resp.headers.get("Access-Control-Allow-Headers", ""),
                )

            post_req = urllib.request.Request(
                f"{base}/api/cors-echo",
                method="POST",
                data=json.dumps({"probe": "cors-post-99"}).encode("utf-8"),
                headers={
                    "Origin": app_origin,
                    "Content-Type": "application/json",
                    "X-Boring-Check": "coherence",
                },
            )
            with urllib.request.urlopen(post_req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["echo"]["probe"], "cors-post-99")
                self.assertEqual(body["header"], "coherence")

            # SSE stream.
            with urllib.request.urlopen(f"{base}/streams/sse", timeout=5) as resp:
                self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
                sse_text = resp.read().decode("utf-8")
                self.assertIn("event: tick", sse_text)
                self.assertIn("event: done", sse_text)
                self.assertIn('{"seq": 4}', sse_text)

            # Chunked NDJSON stream.
            with urllib.request.urlopen(f"{base}/streams/chunked", timeout=5) as resp:
                lines = [
                    json.loads(line)
                    for line in resp.read().decode("utf-8").splitlines()
                    if line.strip()
                ]
                self.assertEqual([x["chunk"] for x in lines], [1, 2, 3, 4, 5])

            # Multipart FormData upload.
            boundary = "----BoringTestBoundary77"
            mp_body = (
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="title"\r\n\r\n'
                "quarterly-report\r\n"
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="attachment"; filename="report.txt"\r\n'
                "Content-Type: text/plain\r\n\r\n"
                "hello-multipart-payload-42\r\n"
                f"--{boundary}--\r\n"
            ).encode()
            up_req = urllib.request.Request(
                f"{base}/api/upload",
                method="POST",
                data=mp_body,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            )
            with urllib.request.urlopen(up_req, timeout=5) as resp:
                up_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(up_data["ok"])
                self.assertEqual(up_data["fields"]["title"], "quarterly-report")
                self.assertEqual(up_data["file"]["filename"], "report.txt")
                self.assertEqual(
                    up_data["file"]["content"], "hello-multipart-payload-42"
                )

            # Unknown path returns 404.
            with self.assertRaises(urllib.error.HTTPError) as not_found:
                urllib.request.urlopen(f"{base}/does-not-exist", timeout=5)
            self.assertEqual(not_found.exception.code, 404)


class EvaluatorsTest(unittest.TestCase):
    def test_fingerprint_coherence_pass_and_mismatch_failures(self) -> None:
        base_snap = _sample_fp_snapshot()
        ok_probe = {
            "main": base_snap,
            "iframe": _sample_fp_snapshot(),
            "worker": {
                "hardwareConcurrency": 8,
                "intl": {
                    "locale": "en-US",
                    "timeZone": "UTC",
                    "formatted": "11/14/2023",
                },
                "webgl": base_snap["webgl"],
                "webgpu": {
                    "apiPresent": True,
                    "adapterAvailable": False,
                    "infoValid": True,
                },
                "errors": [],
            },
            "page_errors": [],
        }
        self.assertEqual(sb.evaluate_fingerprint_coherence(ok_probe).status, "pass")

        # Worker core-count contradiction must fail.
        bad_worker = {
            **ok_probe,
            "worker": {**ok_probe["worker"], "hardwareConcurrency": 16},
        }
        res_worker = sb.evaluate_fingerprint_coherence(bad_worker)
        self.assertEqual(res_worker.status, "fail")
        self.assertFalse(res_worker.metrics["hardware_concurrency_coherent"])

        # Screen smaller than innerWidth must fail.
        bad_screen = {
            **ok_probe,
            "main": _sample_fp_snapshot(screen_w=1024, inner_w=1280),
            "iframe": _sample_fp_snapshot(screen_w=1024, inner_w=1280),
        }
        self.assertEqual(sb.evaluate_fingerprint_coherence(bad_screen).status, "fail")

        # WebGL unavailable across both frames passes with note (no throws).
        no_gl = {
            "main": _sample_fp_snapshot(webgl_available=False),
            "iframe": _sample_fp_snapshot(webgl_available=False),
            "worker": {
                **ok_probe["worker"],
                "webgl": {"available": False, "kind": ""},
            },
            "page_errors": [],
        }
        res_no_gl = sb.evaluate_fingerprint_coherence(no_gl)
        self.assertEqual(res_no_gl.status, "pass")
        self.assertTrue(res_no_gl.notes)

    def test_canvas_textmetrics_pass_and_failure_cases(self) -> None:
        ok = {
            "data_url_png": True,
            "data_url_repeat_png": True,
            "data_url_length": 1200,
            "image_data_length": 240 * 80 * 4,
            "expected_image_data_length": 240 * 80 * 4,
            "solid_sample": {"r": 41.0, "g": 119.0, "b": 201.0, "a": 255.0},
            "width_short": 10.0,
            "width_medium_min": 120.0,
            "width_medium_max": 120.2,
            "width_medium_spread": 0.2,
            "width_long": 210.0,
            "ascent_finite": True,
            "descent_finite": True,
            "offscreen_ok": True,
            "errors": [],
            "page_errors": [],
        }
        self.assertEqual(sb.evaluate_canvas_textmetrics(ok).status, "pass")

        # Corrupted / blank pixel readback fails.
        blank = {**ok, "solid_sample": {"r": 0.0, "g": 0.0, "b": 0.0, "a": 0.0}}
        self.assertEqual(sb.evaluate_canvas_textmetrics(blank).status, "fail")

        # Unbounded measureText jitter or +/-inf width fails.
        jitter = {**ok, "width_medium_spread": 5.5}
        self.assertEqual(sb.evaluate_canvas_textmetrics(jitter).status, "fail")
        inf_width = {**ok, "width_long": float("inf")}
        self.assertEqual(sb.evaluate_canvas_textmetrics(inf_width).status, "fail")

    def test_storage_partitioning_pass_and_leak_failure(self) -> None:
        ok = {
            "app": {
                "origin": f"http://{sb.APP_HOST}:9000",
                "local_storage_ok": True,
                "session_storage_ok": True,
                "indexeddb_ok": True,
                "cache_api_ok": True,
                "errors": [],
                "page_errors": [],
            },
            "other": {
                "origin": f"http://{sb.OTHER_HOST}:9000",
                "local_storage_isolated": True,
                "session_storage_isolated": True,
                "indexeddb_isolated": True,
                "cache_api_isolated": True,
                "other_write_ok": True,
                "errors": [],
                "page_errors": [],
            },
        }
        self.assertEqual(sb.evaluate_storage_partitioning(ok).status, "pass")

        leaked = {
            **ok,
            "other": {**ok["other"], "indexeddb_isolated": False},
        }
        self.assertEqual(sb.evaluate_storage_partitioning(leaked).status, "fail")

    def test_cors_streams_wasm_spa_and_fonts_evaluators(self) -> None:
        # Cross-origin & CORS.
        self.assertEqual(
            sb.evaluate_cross_origin_cors(
                {
                    "postmessage_ok": True,
                    "message_channel_ok": True,
                    "cors_get_ok": True,
                    "cors_preflight_ok": False,
                }
            ).status,
            "fail",
        )

        # Real-time streams (out of order must fail).
        self.assertEqual(
            sb.evaluate_realtime_streams(
                {
                    "sse_events": [1, 3, 2, 4],
                    "chunked_events": [1, 2, 3, 4, 5],
                    "reader_reads": 5,
                }
            ).status,
            "fail",
        )

        # WASM & Crypto (wrong SHA-256 fails).
        self.assertEqual(
            sb.evaluate_wasm_and_crypto(
                {
                    "is_secure_context": True,
                    "wasm_instantiate_result": 42,
                    "wasm_streaming_result": 123,
                    "sha256_hex": "0" * 64,
                    "aes_gcm_roundtrip_ok": True,
                    "aes_ciphertext_valid": True,
                }
            ).status,
            "fail",
        )

        # History / SPA / Forms (missing popstate fails).
        self.assertEqual(
            sb.evaluate_history_spa_forms(
                {
                    "push_state_ok": True,
                    "popstate_fired": False,
                    "replace_state_ok": True,
                    "form_upload_ok": True,
                    "blob_create_ok": True,
                    "blob_fetch_ok": True,
                    "download_attr_ok": True,
                }
            ).status,
            "fail",
        )

        # Fonts / CSS / Error hygiene (console error or grid drift fails).
        base_fonts = {
            "font_loaded": True,
            "font_check_ok": True,
            "font_status": "loaded",
            "media_width_exact": True,
            "media_height_exact": True,
            "media_color_scheme_valid": True,
            "media_motion_valid": True,
            "media_orientation_valid": True,
            "grid_rects": _sample_grid_rects(),
            "flex_rects": _sample_flex_rects(),
            "errors": [],
            "page_errors": [],
            "cdp_page_errors": [],
            "cdp_console_errors": [],
        }
        self.assertEqual(sb.evaluate_fonts_css_media(base_fonts).status, "pass")
        self.assertEqual(
            sb.evaluate_fonts_css_media(
                {**base_fonts, "cdp_console_errors": ["OTS error"]}
            ).status,
            "fail",
        )
        bad_grid = list(_sample_grid_rects())
        bad_grid[1] = {**bad_grid[1], "width": 50.0}
        self.assertEqual(
            sb.evaluate_fonts_css_media({**base_fonts, "grid_rects": bad_grid}).status,
            "fail",
        )


class EndToEndMockedCliTest(unittest.TestCase):
    def test_cli_list_suites_dry_run_and_headful_rejection(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sb.main(["--list-suites"])
        self.assertEqual(rc, 0)
        for sid in sb.ALL_SUITES:
            self.assertIn(sid, buf.getvalue())

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = sb.main(
                [
                    "--headless",
                    "--dry-run",
                    "--suite",
                    "fingerprint_coherence,wasm_and_crypto",
                ]
            )
        self.assertEqual(rc2, 0)
        plan = json.loads(buf2.getvalue())
        self.assertEqual(plan["mode"], "headless")
        self.assertEqual(plan["suites"], ["fingerprint_coherence", "wasm_and_crypto"])
        self.assertIn("MAP * ~NOTFOUND", plan["host_resolver_rules"])

        for bad_argv in (
            ["--headful", "--dry-run"],
            ["--no-headless", "--dry-run"],
            ["--dry-run", "--extra-arg=--headful"],
            ["--dry-run", "--extra-arg=--headless=false"],
            ["--dry-run", "--extra-arg=--host-resolver-rules=MAP * 127.0.0.1"],
            ["--dry-run", "--suite", "nonexistent_suite"],
        ):
            err = io.StringIO()
            with self.subTest(argv=bad_argv), contextlib.redirect_stderr(err):
                self.assertEqual(sb.main(bad_argv), 2)

    def test_full_mocked_8_of_8_pass_and_regression_detection(self) -> None:
        with make_temp_dir() as tmp:
            tmp_path = Path(tmp)
            base_json = tmp_path / "base.json"
            base_md = tmp_path / "base.md"

            out1 = io.StringIO()
            with contextlib.redirect_stdout(out1):
                rc1 = sb.main(
                    [
                        "--headless",
                        "--browser",
                        "mock-chrome.exe",
                        "--label",
                        "wave7-mock-clean",
                        "--json",
                        str(base_json),
                        "--markdown",
                        str(base_md),
                    ],
                    session_factory=lambda _exe, _extra: MockBreakageSession(),
                )
            self.assertEqual(rc1, 0)
            rep1 = json.loads(base_json.read_text(encoding="utf-8"))
            self.assertEqual(rep1["schema_version"], sb.SCHEMA_VERSION)
            self.assertEqual(rep1["mode"], "headless")
            self.assertEqual(rep1["summary"]["total"], 8)
            self.assertEqual(rep1["summary"]["passed"], 8)
            self.assertEqual(rep1["summary"]["failed"], 0)
            self.assertTrue(rep1["summary"]["overall_ok"])

            md_text = base_md.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", md_text)
            self.assertIn("| Check | Category | Status |", md_text)
            for sid in sb.ALL_SUITES:
                self.assertIn(f"`{sid}`", md_text)

            # Regression run: storage leak + console error + exception in wasm check.
            reg_json = tmp_path / "reg.json"
            reg_md = tmp_path / "reg.md"
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                rc2 = sb.main(
                    [
                        "--headless",
                        "--browser",
                        "mock-chrome.exe",
                        "--baseline",
                        str(base_json),
                        "--json",
                        str(reg_json),
                        "--markdown",
                        str(reg_md),
                    ],
                    session_factory=lambda _exe, _extra: MockBreakageSession(
                        fail_storage_iso=True,
                        fail_console_error=True,
                        raise_on_wasm=True,
                    ),
                )
            self.assertEqual(rc2, 1)
            rep2 = json.loads(reg_json.read_text(encoding="utf-8"))
            self.assertEqual(rep2["summary"]["passed"], 5)
            self.assertEqual(rep2["summary"]["failed"], 3)
            self.assertFalse(rep2["summary"]["overall_ok"])
            self.assertFalse(rep2["baseline_comparison"]["ok"])
            self.assertEqual(
                [r["id"] for r in rep2["baseline_comparison"]["regressions"]],
                ["storage_partitioning", "wasm_and_crypto", "fonts_css_media"],
            )
            self.assertIn("Regressions (3)", reg_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
