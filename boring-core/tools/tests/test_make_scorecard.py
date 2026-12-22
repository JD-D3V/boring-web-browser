#!/usr/bin/env python3
"""Deterministic offline unit tests for make_scorecard.py, signpath-verify.yml,
and updated Release 6 portfolio documentation.

Never launches a browser binary or makes external network requests.

Usage:
  pytest -n auto boring-core/tools/tests/test_make_scorecard.py
"""

from __future__ import annotations

import contextlib
import copy
import html.parser
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - bare CI test runner without PyYAML
    yaml = None

TOOLS = Path(__file__).resolve().parents[1]
REPO = Path(__file__).resolve().parents[3]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import make_scorecard as ms  # noqa: E402

EM_DASH_RE = re.compile(
    r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014|\\xe2\\x80\\x94)",
    re.IGNORECASE,
)


def _stats(val: float, *, p95: float | None = None, n: int = 3) -> dict[str, Any]:
    hi = p95 if p95 is not None else val
    samples = [val] * (n - 1) + [hi] if n > 1 else [val]
    return {
        "n": n,
        "median": val,
        "p95": hi,
        "min": min(samples),
        "max": max(samples),
        "mean": round(sum(samples) / len(samples), 3),
        "samples": samples,
    }


def _sample_perf(
    *,
    tabs: int = 50,
    boring_cold: float = 1000.0,
    chrome_cold: float = 1010.0,
    boring_warm: float = 700.0,
    chrome_warm: float = 710.0,
    boring_commit: float = 1200.0,
    chrome_commit: float = 1250.0,
    boring_ws: float = 700.0,
    chrome_ws: float = 710.0,
    boring_cpu: float = 0.25,
    chrome_cpu: float = 0.30,
    include_chrome: bool = True,
    include_edge: bool = True,
    include_workload: bool = True,
    suites: list[str] | None = None,
) -> dict[str, Any]:
    chosen_suites = (
        list(suites)
        if suites is not None
        else [
            "cold_startup",
            "warm_startup",
            "memory",
            "idle_cpu",
            *(["workload"] if include_workload else []),
        ]
    )

    def _browser(
        name: str,
        exe: str,
        version: str,
        cold: float,
        warm: float,
        commit: float,
        ws: float,
        cpu: float,
        wl_ms: float,
        wl_ops: float,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {"name": name, "exe": exe, "version": version}
        if "cold_startup" in chosen_suites:
            entry["cold_startup"] = {"startup_ms": _stats(cold, p95=cold * 1.05)}
        if "warm_startup" in chosen_suites:
            entry["warm_startup"] = {"startup_ms": _stats(warm, p95=warm * 1.05)}
        if "memory" in chosen_suites:
            entry["memory"] = {
                "tabs": tabs,
                "private_commit_mb": _stats(commit, p95=commit * 1.02),
                "private_working_set_mb": _stats(ws, p95=ws * 1.02),
                "mb_per_tab_commit": _stats(round(commit / tabs, 2)),
            }
        if "idle_cpu" in chosen_suites:
            entry["idle_cpu"] = {
                "tabs": tabs,
                "window_seconds": 10.0,
                "idle_cpu_pct": _stats(cpu, p95=min(100.0, cpu * 1.1)),
            }
        if "workload" in chosen_suites:
            entry["workload"] = {
                "workload_ms": _stats(wl_ms, p95=wl_ms * 1.04),
                "ops_per_sec": _stats(wl_ops, p95=wl_ops * 1.02),
            }
        return entry

    browsers: dict[str, Any] = {
        "boring": _browser(
            "boring",
            r"E:\secret-build-tree\out\Default\chrome.exe",
            "159.0.8154.112",
            boring_cold,
            boring_warm,
            boring_commit,
            boring_ws,
            boring_cpu,
            240.0,
            135000.0,
        )
    }
    if include_chrome:
        browsers["chrome"] = _browser(
            "chrome",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "159.0.8154.110",
            chrome_cold,
            chrome_warm,
            chrome_commit,
            chrome_ws,
            chrome_cpu,
            250.0,
            130000.0,
        )
    if include_edge:
        browsers["edge"] = _browser(
            "edge",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            "159.0.4402.72",
            chrome_cold * 1.06,
            chrome_warm * 1.12,
            chrome_commit * 1.25,
            chrome_ws * 1.30,
            1.8,
            235.0,
            140000.0,
        )

    return {
        "schema_version": 1,
        "generated_at": "2026-12-22T01:56:39+00:00",
        "label": "test-perf",
        "host": {
            "platform": "win32",
            "machine": "AMD64",
            "python": "3.12.10",
            "logical_cpus": 16,
        },
        "config": {
            "suites": chosen_suites,
            "cold_runs": 3,
            "warm_runs": 3,
            "memory_runs": 3,
            "workload_runs": 3,
            "tabs": tabs,
            "cpu_window_seconds": 10.0,
            "headless": True,
            "reference_browser": "boring",
        },
        "browsers": browsers,
    }


def _sample_protection(
    *,
    boring_ads_blocked: int = 8,
    boring_unexpected_hosts: list[str] | None = None,
) -> dict[str, Any]:
    unexpected = list(boring_unexpected_hosts or [])
    ad_score = round((boring_ads_blocked / 8) * 100.0, 1)
    ad_status = "pass" if boring_ads_blocked == 8 else "fail"
    net_clean = len(unexpected) == 0
    net_score = 100.0 if net_clean else 0.0
    net_status = "pass" if net_clean else "fail"

    boring_dims = {
        "ad_tracker_blocking": {
            "id": "ad_tracker_blocking",
            "name": "Ad & Tracker Subresource Blocking",
            "status": ad_status,
            "score_pct": ad_score,
            "summary": f"Blocked {boring_ads_blocked}/8 ad/tracker fixtures",
            "metrics": {"blocked_count": boring_ads_blocked, "total_fixtures": 8},
        },
        "tracking_param_stripping": {
            "id": "tracking_param_stripping",
            "name": "Tracking-Parameter URL Stripping",
            "status": "pass",
            "score_pct": 100.0,
            "summary": "Stripped 5/5 tracking params",
            "metrics": {"stripped_count": 5, "total_params": 5},
        },
        "cookie_banner_handling": {
            "id": "cookie_banner_handling",
            "name": "Cookie-Banner Auto-Reject & Hiding",
            "status": "pass",
            "score_pct": 100.0,
            "summary": "Handled 6/6 banners",
            "metrics": {"handled_count": 6, "total_banners": 6},
        },
        "fingerprint_surface": {
            "id": "fingerprint_surface",
            "name": "Fingerprint Surface Consistency",
            "status": "pass",
            "score_pct": 100.0,
            "summary": "5/5 checks masked",
            "metrics": {
                "passed_checks": 5,
                "total_checks": 5,
                "hardware_concurrency": 8,
                "max_touch_points": 0,
                "webgl_unmasked_renderer": "ANGLE (generic)",
                "webgpu_adapter_available": True,
                "webgpu_vendor": "",
                "webgpu_architecture": "",
                "canvas_noise_active": True,
            },
        },
        "zero_external_requests": {
            "id": "zero_external_requests",
            "name": "Zero Unexpected External Requests",
            "status": net_status,
            "score_pct": net_score,
            "summary": f"{len(unexpected)} unexpected external hosts",
            "metrics": {
                "clean": net_clean,
                "unexpected_host_count": len(unexpected),
                "unexpected_hosts": unexpected,
                "declared_doh_hosts": [],
            },
        },
    }
    b_passed = sum(1 for d in boring_dims.values() if d["status"] == "pass")
    b_overall = round(sum(d["score_pct"] for d in boring_dims.values()) / 5.0, 1)

    chrome_dims = {
        "ad_tracker_blocking": {
            "id": "ad_tracker_blocking",
            "name": "Ad & Tracker Subresource Blocking",
            "status": "fail",
            "score_pct": 0.0,
            "summary": "Blocked 0/8",
            "metrics": {"blocked_count": 0, "total_fixtures": 8},
        },
        "tracking_param_stripping": {
            "id": "tracking_param_stripping",
            "name": "Tracking-Parameter URL Stripping",
            "status": "fail",
            "score_pct": 0.0,
            "summary": "Stripped 0/5",
            "metrics": {"stripped_count": 0, "total_params": 5},
        },
        "cookie_banner_handling": {
            "id": "cookie_banner_handling",
            "name": "Cookie-Banner Auto-Reject & Hiding",
            "status": "fail",
            "score_pct": 0.0,
            "summary": "Handled 0/6",
            "metrics": {"handled_count": 0, "total_banners": 6},
        },
        "fingerprint_surface": {
            "id": "fingerprint_surface",
            "name": "Fingerprint Surface Consistency",
            "status": "fail",
            "score_pct": 20.0,
            "summary": "1/5 checks",
            "metrics": {
                "passed_checks": 1,
                "total_checks": 5,
                "hardware_concurrency": 16,
                "max_touch_points": 0,
                "webgl_unmasked_renderer": "ANGLE (NVIDIA)",
                "webgpu_adapter_available": True,
                "webgpu_vendor": "nvidia",
                "webgpu_architecture": "ampere",
                "canvas_noise_active": False,
            },
        },
        "zero_external_requests": {
            "id": "zero_external_requests",
            "name": "Zero Unexpected External Requests",
            "status": "fail",
            "score_pct": 0.0,
            "summary": "2 unexpected hosts",
            "metrics": {
                "clean": False,
                "unexpected_host_count": 2,
                "unexpected_hosts": ["accounts.google.com", "update.googleapis.com"],
                "declared_doh_hosts": [],
            },
        },
    }

    return {
        "schema_version": 1,
        "generated_at": "2026-12-22T01:47:11+00:00",
        "mode": "headless",
        "label": "test-protection",
        "host": {
            "platform": "win32",
            "machine": "AMD64",
            "python": "3.12.10",
            "logical_cpus": 16,
        },
        "config": {
            "dimensions": list(ms.REQUIRED_PROTECTION_DIMENSIONS),
            "ad_fixtures": 8,
            "tracking_params": 5,
            "cookie_banners": 6,
            "reference_browser": "boring",
        },
        "browsers": {
            "boring": {
                "name": "boring",
                "exe": r"E:\secret-build-tree\out\Default\chrome.exe",
                "version": "159.0.8154.112",
                "overall_score_pct": b_overall,
                "passed_dimensions": b_passed,
                "total_dimensions": 5,
                "dimensions": boring_dims,
            },
            "chrome": {
                "name": "chrome",
                "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "version": "159.0.8154.110",
                "overall_score_pct": 4.0,
                "passed_dimensions": 0,
                "total_dimensions": 5,
                "dimensions": chrome_dims,
            },
        },
    }


def _sample_compat(*, statuses: tuple[str, ...] = ("pass",) * 7) -> dict[str, Any]:
    ids = (
        ("media_codecs", "HTML5 Media Codecs & MSE", "Media"),
        ("pdf_print", "PDF Generation / Print-to-PDF", "Documents"),
        ("oauth_cookies", "OAuth Popup/Redirect & SameSite Cookies", "Auth & Sessions"),
        ("clipboard_a11y", "Clipboard & Keyboard Accessibility", "Accessibility"),
        ("webauthn_passkey", "WebAuthn / Passkey API Presence", "Auth & Security"),
        ("graphics_fingerprint", "Canvas / WebGL / WebGPU", "Graphics & Privacy"),
        ("session_discard", "Session Storage & Tab-Discard Recovery", "Reliability"),
    )
    checks: list[dict[str, Any]] = []
    counts = {"pass": 0, "warn": 0, "fail": 0, "skip": 0}
    for (cid, name, cat), st in zip(ids, statuses, strict=True):
        counts[st] += 1
        checks.append(
            {
                "id": cid,
                "name": name,
                "category": cat,
                "status": st,
                "duration_ms": 250.0,
                "summary": f"{cid} {st}",
                "notes": (
                    [
                        "Widevine CDM absent as expected; Edge handoff covers DRM fallback"
                    ]
                    if cid == "media_codecs"
                    else []
                ),
            }
        )
    total = len(checks)
    executed = total - counts["skip"]
    pass_rate = round((counts["pass"] / executed) * 100.0, 1) if executed > 0 else 0.0
    return {
        "schema_version": 1,
        "generated_at": "2026-12-22T01:20:43+00:00",
        "mode": "headless",
        "label": "test-compat",
        "browser": {
            "exe": r"E:\secret-build-tree\out\Default\chrome.exe",
            "platform": "win32",
            "machine": "AMD64",
            "python": "3.12.10",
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
        "checks": checks,
    }


class ScorecardValidationTest(unittest.TestCase):
    def test_valid_artifacts_pass_all_validators(self) -> None:
        perf = ms.validate_perf_report(_sample_perf())
        prot = ms.validate_protection_report(_sample_protection())
        compat = ms.validate_compat_report(_sample_compat())
        self.assertEqual(perf["config"]["tabs"], 50)
        self.assertEqual(prot["browsers"]["boring"]["overall_score_pct"], 100.0)
        self.assertEqual(compat["summary"]["passed"], 7)

    def test_rejects_wrong_or_bool_schema_version(self) -> None:
        for bad_ver in (None, 2, 0, "1", True, False):
            perf = _sample_perf()
            if bad_ver is None:
                perf.pop("schema_version")
            else:
                perf["schema_version"] = bad_ver
            with (
                self.subTest(bad_ver=bad_ver),
                self.assertRaises(ms.SchemaValidationError),
            ):
                ms.validate_perf_report(perf)

    def test_rejects_zero_samples_and_non_finite_perf_numbers(self) -> None:
        empty_perf = _sample_perf()
        empty_perf["browsers"]["boring"]["cold_startup"]["startup_ms"] = {
            "n": 0,
            "median": None,
            "p95": None,
            "min": None,
            "max": None,
            "mean": None,
            "samples": [],
        }
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_perf_report(empty_perf)

        for bad_num in (float("nan"), float("inf"), float("-inf"), -1.0, True, "123"):
            bad = _sample_perf()
            bad["browsers"]["boring"]["warm_startup"]["startup_ms"]["median"] = bad_num
            with (
                self.subTest(bad_num=bad_num),
                self.assertRaises(ms.SchemaValidationError),
            ):
                ms.validate_perf_report(bad)

    def test_rejects_sample_length_and_bound_inconsistencies(self) -> None:
        bad_len = _sample_perf()
        bad_len["browsers"]["boring"]["cold_startup"]["startup_ms"]["samples"] = [
            1000.0
        ]
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_perf_report(bad_len)

        bad_bounds = _sample_perf()
        bad_bounds["browsers"]["boring"]["cold_startup"]["startup_ms"]["min"] = 2000.0
        bad_bounds["browsers"]["boring"]["cold_startup"]["startup_ms"]["max"] = 1000.0
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_perf_report(bad_bounds)

    def test_rejects_missing_target_browser_and_key_mismatch(self) -> None:
        no_boring = _sample_perf()
        no_boring["browsers"].pop("boring")
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_perf_report(no_boring)

        mismatch = _sample_perf()
        mismatch["browsers"]["boring"]["name"] = "wrong"
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_perf_report(mismatch)

    def test_rejects_tampered_protection_summary_or_host_count(self) -> None:
        bad_score = _sample_protection(boring_ads_blocked=4)
        bad_score["browsers"]["boring"]["overall_score_pct"] = 100.0
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_protection_report(bad_score)

        bad_clean = _sample_protection(boring_unexpected_hosts=["evil.example"])
        bad_clean["browsers"]["boring"]["dimensions"]["zero_external_requests"][
            "metrics"
        ]["clean"] = True
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_protection_report(bad_clean)

        bad_len = _sample_protection(boring_unexpected_hosts=["evil.example"])
        bad_len["browsers"]["boring"]["dimensions"]["zero_external_requests"][
            "metrics"
        ]["unexpected_host_count"] = 0
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_protection_report(bad_len)

        missing_dim = _sample_protection()
        missing_dim["browsers"]["boring"]["dimensions"].pop("zero_external_requests")
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_protection_report(missing_dim)

    def test_rejects_tampered_compat_summary_or_duplicate_ids(self) -> None:
        bad_total = _sample_compat()
        bad_total["summary"]["total"] = 8
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_compat_report(bad_total)

        bad_passed = _sample_compat(
            statuses=("pass", "pass", "pass", "pass", "pass", "pass", "fail")
        )
        bad_passed["summary"]["overall_ok"] = True
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_compat_report(bad_passed)

        dup = _sample_compat()
        dup["checks"][1]["id"] = dup["checks"][0]["id"]
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_compat_report(dup)


class ScorecardEvaluationAndRenderTest(unittest.TestCase):
    def test_all_phase0_targets_pass(self) -> None:
        scorecard = ms.evaluate_scorecard(
            ms.validate_perf_report(_sample_perf(tabs=50)),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(_sample_compat()),
            generated_at="2026-12-22T02:30:00+00:00",
        )
        self.assertEqual(scorecard["verdict"], "PASS")
        self.assertEqual(scorecard["summary"]["passed"], 8)
        self.assertEqual(scorecard["summary"]["failed"], 0)
        self.assertEqual(scorecard["summary"]["not_measured"], 0)

        md = ms.render_markdown(scorecard)
        html_out = ms.render_html(scorecard)
        self.assertIn("50-tab private commit vs Chrome", md)
        self.assertIn("VERDICT: PASS", html_out)
        self.assertNotIn("secret-build-tree", md)
        self.assertNotIn("secret-build-tree", html_out)
        self.assertIsNone(EM_DASH_RE.search(md))
        self.assertIsNone(EM_DASH_RE.search(html_out))

    def test_honest_failure_on_warm_startup_and_exact_boundaries(self) -> None:
        perf = _sample_perf(
            tabs=25,
            boring_cold=1589.0,
            chrome_cold=1585.0,  # +0.25% -> pass
            boring_warm=1162.5,
            chrome_warm=873.5,  # +33.09% -> fail
            boring_commit=860.7,
            chrome_commit=875.6,  # -1.70% -> pass
            boring_ws=463.7,
            chrome_ws=456.8,  # +1.51% -> pass
            boring_cpu=0.13,  # < 1.0% -> pass
        )
        sc = ms.evaluate_scorecard(
            ms.validate_perf_report(perf),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(_sample_compat()),
        )
        self.assertEqual(sc["verdict"], "FAIL")
        self.assertEqual(sc["summary"]["passed"], 7)
        self.assertEqual(sc["summary"]["failed"], 1)
        by_id = {ev["id"]: ev for ev in sc["evaluations"]}
        self.assertEqual(by_id["cold_startup_vs_chrome"]["status"], "pass")
        self.assertEqual(by_id["warm_startup_vs_chrome"]["status"], "fail")
        self.assertIn("+33.09%", by_id["warm_startup_vs_chrome"]["measured"])
        self.assertEqual(by_id["memory_commit_vs_chrome"]["status"], "pass")
        self.assertIn("25-tab", by_id["memory_commit_vs_chrome"]["name"])
        self.assertEqual(by_id["idle_cpu"]["status"], "pass")

        # Idle CPU must be strictly < 1.0% (1.0% fails, 0.99% passes)
        cpu_eq = ms.evaluate_scorecard(
            ms.validate_perf_report(_sample_perf(boring_cpu=1.0)),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(_sample_compat()),
        )
        cpu_by_id = {ev["id"]: ev for ev in cpu_eq["evaluations"]}
        self.assertEqual(cpu_by_id["idle_cpu"]["status"], "fail")

    def test_missing_chrome_baseline_never_fabricates_metrics(self) -> None:
        perf = _sample_perf(include_chrome=False, include_edge=False)
        sc = ms.evaluate_scorecard(
            ms.validate_perf_report(perf),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(_sample_compat()),
        )
        self.assertEqual(sc["verdict"], "INCOMPLETE")
        by_id = {ev["id"]: ev for ev in sc["evaluations"]}
        for rel_id in (
            "cold_startup_vs_chrome",
            "warm_startup_vs_chrome",
            "memory_commit_vs_chrome",
            "memory_working_set_vs_chrome",
        ):
            self.assertEqual(by_id[rel_id]["status"], "not_measured")
            self.assertIn("no chrome baseline", by_id[rel_id]["measured"])
        self.assertEqual(by_id["idle_cpu"]["status"], "pass")

    def test_compat_warn_or_skip_fails_100pct_target(self) -> None:
        warn_compat = _sample_compat(
            statuses=("pass", "pass", "pass", "pass", "pass", "pass", "warn")
        )
        sc = ms.evaluate_scorecard(
            ms.validate_perf_report(_sample_perf()),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(warn_compat),
        )
        by_id = {ev["id"]: ev for ev in sc["evaluations"]}
        self.assertEqual(by_id["compat_pass_rate"]["status"], "fail")

    def test_unexpected_external_host_fails_protection_and_host_target(self) -> None:
        prot = _sample_protection(boring_unexpected_hosts=["telemetry.evil.example"])
        sc = ms.evaluate_scorecard(
            ms.validate_perf_report(_sample_perf()),
            ms.validate_protection_report(prot),
            ms.validate_compat_report(_sample_compat()),
        )
        by_id = {ev["id"]: ev for ev in sc["evaluations"]}
        self.assertEqual(by_id["protection_overall"]["status"], "fail")
        self.assertEqual(by_id["zero_unexpected_external_hosts"]["status"], "fail")
        self.assertIn(
            "telemetry.evil.example", by_id["zero_unexpected_external_hosts"]["detail"]
        )

    def test_html_strictly_escapes_xss_and_has_zero_external_assets(self) -> None:
        xss_script = "<script>alert('xss')</script>"
        xss_attr = '" onmouseover="alert(2)'
        xss_img = "<img src=x onerror=alert(3)>"

        perf = _sample_perf()
        perf["label"] = f"label {xss_script}"
        perf["browsers"]["boring"]["version"] = f"159.0 {xss_attr}"

        prot = _sample_protection(boring_unexpected_hosts=[f"bad.{xss_img}.example"])
        compat = _sample_compat()
        compat["checks"][0]["summary"] = f"pipe | cell\nline2 {xss_script}"
        compat["checks"][0]["notes"] = [f"note {xss_img}"]

        sc = ms.evaluate_scorecard(
            ms.validate_perf_report(perf),
            ms.validate_protection_report(prot),
            ms.validate_compat_report(compat),
            title=f"Title {xss_script}",
            label=f"Run {xss_attr}",
        )
        html_out = ms.render_html(sc)
        md_out = ms.render_markdown(sc)

        # Parse HTML tokens strictly to confirm zero injected tags, event attrs, or assets.
        class _AuditParser(html.parser.HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.tags: list[str] = []
                self.attrs: list[tuple[str, str, str | None]] = []

            def handle_starttag(
                self, tag: str, attrs: list[tuple[str, str | None]]
            ) -> None:
                self.tags.append(tag.lower())
                for k, v in attrs:
                    self.attrs.append((tag.lower(), k.lower(), v))

        parser = _AuditParser()
        parser.feed(html_out)
        for forbidden_tag in ("script", "img", "iframe", "link", "object", "embed"):
            self.assertNotIn(forbidden_tag, parser.tags)
        for tag, attr_name, _attr_val in parser.attrs:
            self.assertFalse(
                attr_name.startswith("on"),
                f"unexpected event attribute {attr_name!r} on <{tag}>",
            )
            self.assertNotIn(
                attr_name,
                ("src", "href"),
                f"unexpected external asset attribute {attr_name!r} on <{tag}>",
            )

        # Zero raw tag tokens; escaped text is preserved safely.
        self.assertNotIn("<script>", html_out.lower())
        self.assertNotIn("<img ", html_out.lower())
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", html_out)
        self.assertIn("&quot; onmouseover=&quot;alert(2)", html_out)
        self.assertIn("&lt;img src=x onerror=alert(3)&gt;", html_out)
        # Strict CSP and zero external assets
        self.assertIn("Content-Security-Policy", html_out)
        self.assertIn("default-src 'none'", html_out)
        self.assertNotIn("http://", html_out.lower())
        self.assertNotIn("https://", html_out.lower())
        self.assertNotIn("@import", html_out.lower())
        self.assertNotIn("url(", html_out.lower())
        # Markdown cell escaping keeps pipe and newlines intact
        self.assertIn(r"pipe \| cell line2", md_out)


class ScorecardCliTest(unittest.TestCase):
    def _write_json(self, directory: Path, name: str, data: Any) -> Path:
        path = directory / name
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path

    def test_cli_full_generation_and_fail_on_miss_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            perf_p = self._write_json(root, "perf.json", _sample_perf())
            prot_p = self._write_json(root, "prot.json", _sample_protection())
            compat_p = self._write_json(root, "compat.json", _sample_compat())
            md_out = root / "out" / "scorecard.md"
            html_out = root / "out" / "scorecard.html"
            json_out = root / "out" / "scorecard.json"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = ms.main(
                    [
                        "--perf",
                        str(perf_p),
                        "--protection",
                        str(prot_p),
                        "--compat",
                        str(compat_p),
                        "--markdown",
                        str(md_out),
                        "--html",
                        str(html_out),
                        "--json",
                        str(json_out),
                        "--fail-on-miss",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(md_out.is_file())
            self.assertTrue(html_out.is_file())
            self.assertTrue(json_out.is_file())
            parsed = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(parsed["verdict"], "PASS")
            self.assertEqual(buf.getvalue(), md_out.read_text(encoding="utf-8"))

            # Now test a target miss: exit 0 without --fail-on-miss, exit 1 with it
            slow_perf = self._write_json(
                root,
                "perf_slow.json",
                _sample_perf(boring_warm=1200.0, chrome_warm=700.0),
            )
            rc_report = ms.main(
                [
                    "--perf",
                    str(slow_perf),
                    "--protection",
                    str(prot_p),
                    "--compat",
                    str(compat_p),
                    "--quiet",
                ]
            )
            self.assertEqual(rc_report, 0)

            rc_gate = ms.main(
                [
                    "--perf",
                    str(slow_perf),
                    "--protection",
                    str(prot_p),
                    "--compat",
                    str(compat_p),
                    "--fail-on-miss",
                    "--quiet",
                ]
            )
            self.assertEqual(rc_gate, 1)

    def test_cli_rejects_missing_or_malformed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            compat_p = self._write_json(root, "compat.json", _sample_compat())
            bad_json = root / "bad.json"
            bad_json.write_text("{not valid json", encoding="utf-8")

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_empty = ms.main([])
            self.assertEqual(rc_empty, 2)

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_missing_flag = ms.main(["--compat", str(compat_p), "--quiet"])
            self.assertEqual(rc_missing_flag, 2)
            self.assertIn("--perf", err.getvalue())
            self.assertIn("--protection", err.getvalue())

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_missing_file = ms.main(
                    [
                        "--perf",
                        str(root / "missing.json"),
                        "--protection",
                        str(root / "missing2.json"),
                        "--compat",
                        str(compat_p),
                        "--quiet",
                    ]
                )
            self.assertEqual(rc_missing_file, 2)

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_bad_json = ms.main(
                    [
                        "--perf",
                        str(bad_json),
                        "--allow-partial",
                        "--quiet",
                    ]
                )
            self.assertEqual(rc_bad_json, 2)
            self.assertIn("malformed JSON", err.getvalue())

    def test_cli_allow_partial_marks_incomplete_without_fabricating(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            compat_p = self._write_json(root, "compat.json", _sample_compat())
            json_out = root / "partial.json"
            rc = ms.main(
                [
                    "--compat",
                    str(compat_p),
                    "--allow-partial",
                    "--json",
                    str(json_out),
                    "--quiet",
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(data["verdict"], "INCOMPLETE")
            self.assertEqual(data["summary"]["passed"], 1)
            self.assertEqual(data["summary"]["not_measured"], 7)

            rc_gate = ms.main(
                [
                    "--compat",
                    str(compat_p),
                    "--allow-partial",
                    "--fail-on-miss",
                    "--quiet",
                ]
            )
            self.assertEqual(rc_gate, 1)


class SignPathWorkflowAndDocsContractTest(unittest.TestCase):
    def test_signpath_verify_workflow_yaml_and_least_privilege(self) -> None:
        wf_path = REPO / ".github" / "workflows" / "signpath-verify.yml"
        self.assertTrue(wf_path.is_file(), f"missing workflow: {wf_path}")
        raw = wf_path.read_text(encoding="utf-8")
        self.assertIsNone(
            EM_DASH_RE.search(raw), "workflow must contain zero em dashes"
        )

        if yaml is not None:
            parsed = yaml.safe_load(raw)
            self.assertIsInstance(parsed, dict)
            self.assertEqual(
                parsed.get("permissions"),
                {"contents": "read", "attestations": "read"},
            )
            # YAML 1.1 parses bare 'on' key as True
            triggers = parsed.get(True) or parsed.get("on")
            self.assertIsInstance(triggers, dict)
            self.assertIn("workflow_dispatch", triggers)
            self.assertIn("release", triggers)
            self.assertIn("published", triggers["release"].get("types", []))

            jobs = parsed.get("jobs", {})
            self.assertIn("verify", jobs)
            job = jobs["verify"]
            self.assertEqual(job.get("runs-on"), "windows-latest")
            self.assertNotIn("permissions", job)

            # Ensure zero unsafe direct ${{ inputs.* }} or ${{ github.event.* }} inside run blocks
            all_runs: list[str] = []
            for step in job.get("steps", []):
                run_body = step.get("run")
                if isinstance(run_body, str):
                    all_runs.append(run_body)
                    self.assertNotRegex(
                        run_body,
                        r"\$\{\{\s*(?:inputs|github\.event)\.",
                        "Avoid direct expression interpolation in run scripts; pass via env:",
                    )
            combined = "\n".join(all_runs)
        else:
            self.assertIn("contents: read", raw)
            self.assertIn("attestations: read", raw)
            self.assertNotIn(": write", raw)
            self.assertIn("runs-on: windows-latest", raw)
            combined = raw

        self.assertIn("SHA256SUMS.txt", combined)
        self.assertIn("Get-FileHash", combined)
        self.assertIn("gh attestation verify", combined)
        self.assertIn("Get-AuthenticodeSignature", combined)
        self.assertIn("GITHUB_STEP_SUMMARY", combined)
        # Fail-closed binary inspection guards for portable zip and overall signatures
        self.assertIn("$extractedBins.Count -eq 0", combined)
        self.assertIn("-not $extractedBins.Contains('chrome.exe')", combined)
        self.assertIn("$sigResults.Count -eq 0", combined)
        self.assertIn("NO_BINARIES_INSPECTED", combined)

    def test_docs_and_scorecard_tool_have_zero_em_dashes_and_honest_scope(self) -> None:
        arch = (REPO / "docs" / "portfolio" / "ARCHITECTURE.md").read_text(
            encoding="utf-8"
        )
        limits = (REPO / "docs" / "portfolio" / "LIMITATIONS.md").read_text(
            encoding="utf-8"
        )
        tool_src = (TOOLS / "make_scorecard.py").read_text(encoding="utf-8")

        for name, text in (
            ("ARCHITECTURE.md", arch),
            ("LIMITATIONS.md", limits),
            ("make_scorecard.py", tool_src),
        ):
            with self.subTest(file=name):
                self.assertGreater(len(text.strip()), 0)
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash found in {name}")

        # Verify ARCHITECTURE.md covers expanded Release 6 modular layers
        for needle in (
            "build_config.py",
            "ScamHostIndex",
            "phishdestroy-content",
            "risk_explainer",
            "notification_guard",
            "qr_url_guard",
            "chromium_profile_rules",
            "folder_sync_service",
            "bergamot_bridge.js",
            "drm_handoff",
            "WorkspaceController",
            "screenshot",
            "make_scorecard.py",
            "signpath-verify.yml",
        ):
            with self.subTest(arch_needle=needle):
                self.assertIn(needle, arch)

        # Verify LIMITATIONS.md distinguishes shipped Release 5 vs staged Release 6
        for needle in (
            "159.0.8154.58",
            "159.0.8154.112",
            "SignPath",
            "Widevine",
            "Windows x64 only",
            "security audit",
            "Solo maintainer",
        ):
            with self.subTest(limits_needle=needle):
                self.assertIn(needle, limits)

        # Ensure deep-copy mutation test stays isolated (sanity)
        base = _sample_perf()
        cloned = copy.deepcopy(base)
        self.assertEqual(base, cloned)


if __name__ == "__main__":
    unittest.main()
