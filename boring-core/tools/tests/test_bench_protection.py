#!/usr/bin/env python3
"""100% offline mocked unit tests for boring-core/tools/bench_protection.py.

Never launches any real browser binary or makes external network requests.
Tests:
  - Strict headless-only Chrome launch flags (forbids headful switches,
    enforces --headless=new, --host-resolver-rules with MAP * ~NOTFOUND,
    and --log-net-log)
  - Real local ProtectionFixtureServer HTTP routes (ads, benign scripts,
    tracking start/landing, all 6 cookie banners, fingerprint fixture) on
    127.0.0.1 using safe_ports
  - Net-log parsing (valid JSON and truncated-tail repair)
  - All 5 protection dimension evaluators (pass, warn, fail edge cases)
  - End-to-end mocked ProtectionSession execution comparing Boring vs Chrome
  - Deterministic JSON + GitHub-Flavored Markdown scorecard (zero em dashes)
  - Baseline regression detection and CLI exit codes

Usage:
  TMP=E:/tmp TEMP=E:/tmp pytest -n auto boring-core/tools/tests/test_bench_protection.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import bench_compare as bc  # noqa: E402
import bench_protection as bp  # noqa: E402
import safe_ports  # noqa: E402


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-prot-test-", dir=base)


class MockProtectionSession:
    """Deterministic in-memory mock of ProtectionSession for offline tests."""

    def __init__(
        self,
        server: bp.ProtectionFixtureServer | None = None,
        *,
        protected: bool = True,
        unexpected_hosts: list[str] | None = None,
    ) -> None:
        self.server = server
        self.protected = protected
        self.unexpected_hosts = list(unexpected_hosts or [])
        self.navigated: list[str] = []
        self.current = ""
        self._fp_loads = 0
        self._landed_search = ""

    def __enter__(self) -> MockProtectionSession:
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def navigate(self, url: str) -> None:
        self.current = url
        self.navigated.append(url)

    def current_url(self) -> str:
        return self.current

    def evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
        if "__runAdProbe" in expression:
            benign = [item["id"] for item in bp.BENIGN_SUBRESOURCES]
            if self.protected:
                return {"executed_ads": [], "executed_benign": benign}
            ads = [item["id"] for item in bp.AD_TRACKER_FIXTURES]
            if self.server is not None:
                self.server.ad_hits.extend(ads)
            return {"executed_ads": ads, "executed_benign": benign}

        if "window.__targetUrl" in expression:
            benign_k, benign_v = bp.BENIGN_QUERY_PARAM
            if self.protected:
                self._landed_search = f"?{benign_k}={benign_v}"
                if self.server is not None:
                    self.server.landing_queries.append(f"{benign_k}={benign_v}")
            else:
                q = urllib.parse.urlencode([*bp.TRACKING_PARAMS, bp.BENIGN_QUERY_PARAM])
                self._landed_search = f"?{q}"
                if self.server is not None:
                    self.server.landing_queries.append(q)
            self.current = (
                f"http://{bp.LANDING_HOST}:9999/track/landing{self._landed_search}"
            )
            return None

        if "Tracking Landed" in expression:
            return True

        if "__landedInfo" in expression:
            return {"href": self.current, "search": self._landed_search}

        if "__cookieProbeState" in expression:
            if "return s.answer !== null" in expression:
                return self.protected
            if not self.protected:
                return {
                    "answer": None,
                    "banner_hidden": False,
                    "content_visible": True,
                }
            if ".cc-banner" in expression:
                return {
                    "answer": None,
                    "banner_hidden": True,
                    "content_visible": True,
                }
            return {
                "answer": "reject",
                "banner_hidden": True,
                "content_visible": True,
            }

        if "__runFingerprintProbe" in expression:
            self._fp_loads += 1
            if self.protected:
                return {
                    "hardware_concurrency": bp.EXPECTED_UNIFORM_CORES,
                    "worker_hardware_concurrency": bp.EXPECTED_UNIFORM_CORES,
                    "max_touch_points": bp.EXPECTED_UNIFORM_TOUCH_POINTS,
                    "webgl1": {
                        "unmasked_vendor": bp.EXPECTED_UNIFORM_WEBGL_VENDOR,
                        "unmasked_renderer": bp.EXPECTED_UNIFORM_WEBGL_RENDERER,
                    },
                    "webgl2": {
                        "unmasked_vendor": bp.EXPECTED_UNIFORM_WEBGL_VENDOR,
                        "unmasked_renderer": bp.EXPECTED_UNIFORM_WEBGL_RENDERER,
                    },
                    "webgpu_api_present": True,
                    "webgpu_adapter_available": True,
                    "webgpu_vendor": "",
                    "webgpu_architecture": "",
                    "canvas_hash": 1000 + self._fp_loads,
                    "canvas_nonzero": True,
                }
            return {
                "hardware_concurrency": 16,
                "worker_hardware_concurrency": 16,
                "max_touch_points": 0,
                "webgl1": {
                    "unmasked_vendor": "Google Inc. (NVIDIA)",
                    "unmasked_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090)",
                },
                "webgl2": {
                    "unmasked_vendor": "Google Inc. (NVIDIA)",
                    "unmasked_renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090)",
                },
                "webgpu_api_present": True,
                "webgpu_adapter_available": True,
                "webgpu_vendor": "nvidia",
                "webgpu_architecture": "ada",
                "canvas_hash": 999999,
                "canvas_nonzero": True,
            }

        return None

    def close_and_collect_netlog(self) -> dict[str, list[str]]:
        return {
            "requested_hosts": [bp.PUBLISHER_HOST, *self.unexpected_hosts],
            "resolved_hosts": [bp.PUBLISHER_HOST, *self.unexpected_hosts],
        }


class HeadlessAndHygieneTest(unittest.TestCase):
    def test_enforces_headless_new_sinkhole_and_netlog(self) -> None:
        args = bp.build_headless_chrome_args(
            Path("tmp-profile"),
            net_log_path=Path("tmp-netlog.json"),
            extra_args=("--headless=old", "--mute-audio"),
        )
        self.assertIn("--headless=new", args)
        self.assertNotIn("--headless=old", args)
        self.assertIn("--mute-audio", args)
        self.assertIn("--log-net-log=tmp-netlog.json", args)
        rules_arg = next(a for a in args if a.startswith("--host-resolver-rules="))
        self.assertIn("MAP * ~NOTFOUND", rules_arg)
        self.assertIn(f"MAP {bp.PUBLISHER_HOST} 127.0.0.1", rules_arg)

    def test_rejects_headful_switches(self) -> None:
        for bad in ("--headful", "--no-headless", "--HEADFUL=1"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bp.build_headless_chrome_args(Path("tmp-profile"), extra_args=(bad,))

    def test_no_em_dashes_in_source(self) -> None:
        text = (TOOLS / "bench_protection.py").read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)


class FixtureServerAndNetlogTest(unittest.TestCase):
    def test_serves_all_protection_fixtures_and_records_hits(self) -> None:
        with bp.ProtectionFixtureServer() as server:
            self.assertGreater(server.port, 0)
            self.assertFalse(safe_ports.is_restricted(server.port))
            base = f"http://127.0.0.1:{server.port}"

            with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(json.loads(r.read().decode("utf-8"))["ok"])

            for path, needle in (
                ("/warmup", "Protection Warmup"),
                ("/ads", "__runAdProbe"),
                ("/track/start", "__targetUrl"),
                ("/fingerprint", "__runFingerprintProbe"),
                ("/cookie/onetrust", "onetrust-reject-all-handler"),
                ("/cookie/cookiebot", "CybotCookiebotDialogBodyButtonDecline"),
                ("/cookie/trustarc", "truste-consent-required"),
                ("/cookie/didomi", "didomi-notice-disagree-button"),
                ("/cookie/usercentrics", "uc-deny-all-button"),
                ("/cookie/cosmetic_generic", "cc-banner"),
            ):
                with (
                    self.subTest(path=path),
                    urllib.request.urlopen(f"{base}{path}", timeout=5) as resp,
                ):
                    self.assertEqual(resp.status, 200)
                    self.assertIn(needle, resp.read().decode("utf-8"))

            # Simulated ad script request with Host header records an ad hit.
            ad = bp.AD_TRACKER_FIXTURES[0]
            req = urllib.request.Request(
                f"{base}{ad['path']}", headers={"Host": f"{ad['host']}:{server.port}"}
            )
            with urllib.request.urlopen(req, timeout=5) as r_ad:
                self.assertEqual(r_ad.status, 200)
                self.assertIn(ad["id"], r_ad.read().decode("utf-8"))

            # Simulated benign script request records a benign hit.
            ben = bp.BENIGN_SUBRESOURCES[0]
            req_b = urllib.request.Request(
                f"{base}{ben['path']}", headers={"Host": f"{ben['host']}:{server.port}"}
            )
            with urllib.request.urlopen(req_b, timeout=5) as r_ben:
                self.assertEqual(r_ben.status, 200)
                self.assertIn(ben["id"], r_ben.read().decode("utf-8"))

            # Simulated landing query records the raw query string.
            with urllib.request.urlopen(
                f"{base}/track/landing?fbclid=xyz&article=42", timeout=5
            ) as r_land:
                self.assertEqual(r_land.status, 200)

            rec = server.snapshot_recordings()
            self.assertEqual(rec["ad_hits"], [ad["id"]])
            self.assertEqual(rec["benign_hits"], [ben["id"]])
            self.assertEqual(rec["landing_queries"], ["fbclid=xyz&article=42"])

            server.reset_recordings()
            self.assertEqual(server.snapshot_recordings()["ad_hits"], [])

    def test_parse_netlog_valid_and_truncated_tail_repair(self) -> None:
        complete = json.dumps(
            {
                "events": [
                    {
                        "params": {
                            "url": "https://update.googleapis.com/service/update2"
                        }
                    },
                    {"params": {"url": "chrome://settings/"}},
                    {"params": {"host": "edge.microsoft.com:443"}},
                    {"params": {"host": "https://dns.quad9.net/dns-query"}},
                    {"params": {"host": "~NOTFOUND"}},
                ]
            }
        )
        got = bp.parse_netlog_text(complete)
        self.assertEqual(got["requested_hosts"], ["update.googleapis.com"])
        self.assertEqual(got["resolved_hosts"], ["dns.quad9.net", "edge.microsoft.com"])

        # Truncated net log (missing closing "]}") is repaired cleanly.
        truncated = (
            '{"events":[{"params":{"url":"https://telemetry.example.net/ping"}},'
            '{"params":{"host":"accounts.google.com:443"}},'
        )
        got_trunc = bp.parse_netlog_text(truncated)
        self.assertEqual(got_trunc["requested_hosts"], ["telemetry.example.net"])
        self.assertEqual(got_trunc["resolved_hosts"], ["accounts.google.com"])
        self.assertEqual(
            bp.parse_netlog_text(""), {"requested_hosts": [], "resolved_hosts": []}
        )


class EvaluatorsTest(unittest.TestCase):
    def test_ad_tracker_blocking_pass_warn_and_fail(self) -> None:
        benign = [b["id"] for b in bp.BENIGN_SUBRESOURCES]
        all_ads = [a["id"] for a in bp.AD_TRACKER_FIXTURES]

        ok = bp.evaluate_ad_tracker_blocking(
            {"executed_ads": [], "server_ad_hits": [], "executed_benign": benign}
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.score_pct, 100.0)

        partial = bp.evaluate_ad_tracker_blocking(
            {
                "executed_ads": [all_ads[0]],
                "server_ad_hits": [all_ads[0]],
                "executed_benign": benign,
            }
        )
        self.assertEqual(partial.status, "warn")
        self.assertLess(partial.score_pct, 100.0)

        none_blocked = bp.evaluate_ad_tracker_blocking(
            {
                "executed_ads": all_ads,
                "server_ad_hits": all_ads,
                "executed_benign": benign,
            }
        )
        self.assertEqual(none_blocked.status, "fail")
        self.assertEqual(none_blocked.score_pct, 0.0)

        broken_benign = bp.evaluate_ad_tracker_blocking(
            {"executed_ads": [], "server_ad_hits": [], "executed_benign": []}
        )
        self.assertEqual(broken_benign.status, "fail")

    def test_tracking_param_stripping_evaluator(self) -> None:
        ok = bp.evaluate_tracking_param_stripping(
            {"client_search": "?article=42", "server_queries": ["article=42"]}
        )
        self.assertEqual(ok.status, "pass")
        self.assertEqual(ok.score_pct, 100.0)

        # Leaking to the server fails even if client stripped later.
        leaked_wire = bp.evaluate_tracking_param_stripping(
            {
                "client_search": "?article=42",
                "server_queries": ["fbclid=123&article=42"],
            }
        )
        self.assertEqual(leaked_wire.status, "warn")
        self.assertIn("fbclid", leaked_wire.metrics["remaining_params"])

        raw_q = urllib.parse.urlencode([*bp.TRACKING_PARAMS, bp.BENIGN_QUERY_PARAM])
        none_stripped = bp.evaluate_tracking_param_stripping(
            {"client_search": f"?{raw_q}", "server_queries": [raw_q]}
        )
        self.assertEqual(none_stripped.status, "fail")
        self.assertEqual(none_stripped.score_pct, 0.0)

    def test_cookie_banner_evaluator(self) -> None:
        good_cases = {
            name: {
                "answer": None if name == "cosmetic_generic" else "reject",
                "banner_hidden": True,
                "content_visible": True,
            }
            for name in bp.COOKIE_BANNER_CASES
        }
        res_ok = bp.evaluate_cookie_banner_handling({"cases": good_cases})
        self.assertEqual(res_ok.status, "pass")
        self.assertEqual(res_ok.score_pct, 100.0)

        # Auto-accepting any banner is an immediate failure.
        bad_accept = {
            **good_cases,
            "onetrust": {
                "answer": "accept",
                "banner_hidden": True,
                "content_visible": True,
            },
        }
        res_bad = bp.evaluate_cookie_banner_handling({"cases": bad_accept})
        self.assertEqual(res_bad.status, "fail")
        self.assertEqual(res_bad.metrics["accepted_cases"], ["onetrust"])

    def test_fingerprint_and_zero_external_evaluators(self) -> None:
        good_fp = bp.evaluate_fingerprint_surface(
            {
                "load1": {
                    "hardware_concurrency": 8,
                    "worker_hardware_concurrency": 8,
                    "max_touch_points": 0,
                    "webgl2": {
                        "unmasked_vendor": "Google Inc.",
                        "unmasked_renderer": "ANGLE (generic)",
                    },
                    "webgpu_adapter_available": True,
                    "webgpu_vendor": "",
                    "webgpu_architecture": "",
                    "canvas_hash": 111,
                    "canvas_nonzero": True,
                },
                "load2": {"canvas_hash": 222, "canvas_nonzero": True},
            }
        )
        self.assertEqual(good_fp.status, "pass")
        self.assertEqual(good_fp.score_pct, 100.0)

        leaky_fp = bp.evaluate_fingerprint_surface(
            {
                "load1": {
                    "hardware_concurrency": 16,
                    "worker_hardware_concurrency": 16,
                    "max_touch_points": 0,
                    "webgl2": {
                        "unmasked_vendor": "Google Inc. (NVIDIA)",
                        "unmasked_renderer": "ANGLE (NVIDIA RTX)",
                    },
                    "webgpu_adapter_available": True,
                    "webgpu_vendor": "nvidia",
                    "webgpu_architecture": "ada",
                    "canvas_hash": 555,
                    "canvas_nonzero": True,
                },
                "load2": {"canvas_hash": 555, "canvas_nonzero": True},
            }
        )
        self.assertEqual(leaky_fp.status, "fail")
        self.assertEqual(leaky_fp.metrics["passed_checks"], 1)

        clean_net = bp.evaluate_zero_external_requests(
            {
                "requested_hosts": [bp.PUBLISHER_HOST, "127.0.0.1", "dns.quad9.net"],
                "resolved_hosts": [bp.LANDING_HOST, "localhost", "dns.quad9.net"],
            }
        )
        self.assertEqual(clean_net.status, "pass")
        self.assertEqual(clean_net.score_pct, 100.0)
        self.assertEqual(clean_net.metrics["declared_doh_hosts"], ["dns.quad9.net"])

        noisy_net = bp.evaluate_zero_external_requests(
            {
                "requested_hosts": [bp.PUBLISHER_HOST, "update.googleapis.com"],
                "resolved_hosts": ["edge.microsoft.com"],
            }
        )
        self.assertEqual(noisy_net.status, "fail")
        self.assertEqual(noisy_net.metrics["unexpected_host_count"], 2)


class EndToEndMockedCliTest(unittest.TestCase):
    def test_dry_run_and_headful_rejection(self) -> None:
        fake_browsers = [
            bc.BrowserSpec("boring", Path("boring.exe"), "159.0.8154.58"),
            bc.BrowserSpec("chrome", Path("chrome.exe"), "159.0.8154.110"),
        ]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bp.main(
                ["--dry-run", "--headless"],
                browser_resolver=lambda *_a, **_kw: fake_browsers,
            )
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["mode"], "headless")
        self.assertEqual(plan["dimensions"], list(bp.ALL_DIMENSIONS))

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc_bad = bp.main(["--dry-run", "--extra-arg=--headful"])
        self.assertEqual(rc_bad, 2)

    def test_full_mocked_comparison_scorecard_and_regression(self) -> None:
        fake_browsers = [
            bc.BrowserSpec("boring", Path("boring.exe"), "159.0.8154.58"),
            bc.BrowserSpec("chrome", Path("chrome.exe"), "159.0.8154.110"),
        ]

        with make_temp_dir() as tmp:
            tmp_path = Path(tmp)
            base_json = tmp_path / "prot-base.json"
            base_md = tmp_path / "prot-base.md"

            shared_server: dict[str, bp.ProtectionFixtureServer] = {}

            def make_server() -> bp.ProtectionFixtureServer:
                srv = bp.ProtectionFixtureServer()
                shared_server["srv"] = srv
                return srv

            def make_session(exe: Path, _extra: Any) -> MockProtectionSession:
                is_boring = exe.stem == "boring"
                return MockProtectionSession(
                    shared_server.get("srv"),
                    protected=is_boring,
                    unexpected_hosts=[] if is_boring else ["update.googleapis.com"],
                )

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = bp.main(
                    [
                        "--headless",
                        "--label",
                        "r5-mock",
                        "--json",
                        str(base_json),
                        "--markdown",
                        str(base_md),
                    ],
                    session_factory=make_session,
                    server_factory=make_server,
                    browser_resolver=lambda *_a, **_kw: fake_browsers,
                    ad_settle_retries=1,
                    ad_retry_delay_s=0.0,
                    cookie_wait_s=0.0,
                )
            self.assertEqual(rc, 0)
            report = json.loads(base_json.read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "headless")
            self.assertEqual(report["browsers"]["boring"]["overall_score_pct"], 100.0)
            self.assertEqual(report["browsers"]["boring"]["passed_dimensions"], 5)
            self.assertLess(report["browsers"]["chrome"]["overall_score_pct"], 20.0)

            md = base_md.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", md)
            self.assertIn("Privacy & Protection Effectiveness Scorecard (r5-mock)", md)
            self.assertIn("| **boring** | 159.0.8154.58 | 8/8 (100%)", md)
            self.assertIn("PASS (0)", md)
            self.assertIn("FAIL (1 host(s))", md)
            self.assertIn("ANGLE (generic)", md)

            # Regression run: Boring loses protection -> exits 1 with regression list.
            reg_json = tmp_path / "prot-reg.json"
            reg_md = tmp_path / "prot-reg.md"
            with contextlib.redirect_stdout(io.StringIO()):
                rc_reg = bp.main(
                    [
                        "--headless",
                        "--baseline",
                        str(base_json),
                        "--json",
                        str(reg_json),
                        "--markdown",
                        str(reg_md),
                    ],
                    session_factory=lambda _exe, _extra: MockProtectionSession(
                        shared_server.get("srv"),
                        protected=False,
                        unexpected_hosts=["telemetry.example.com"],
                    ),
                    server_factory=make_server,
                    browser_resolver=lambda *_a, **_kw: [fake_browsers[0]],
                    ad_settle_retries=1,
                    ad_retry_delay_s=0.0,
                    cookie_wait_s=0.0,
                )
            self.assertEqual(rc_reg, 1)
            reg_report = json.loads(reg_json.read_text(encoding="utf-8"))
            self.assertFalse(reg_report["regression"]["passed"])
            self.assertEqual(len(reg_report["regression"]["regressions"]), 5)
            self.assertIn("REGRESSION DETECTED", reg_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
