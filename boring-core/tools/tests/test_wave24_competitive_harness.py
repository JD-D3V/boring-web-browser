#!/usr/bin/env python3
"""Wave 24F offline verification tests for competitive benchmark harness,
11-vector Scam Corpus v4 + real C++20/Node.js runner, and 4-pillar Release 6
scorecard.

Never launches visible browser windows and never makes external network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp pytest -n auto boring-core/tools/tests/test_wave24_competitive_harness.py
"""

from __future__ import annotations

import contextlib
import copy
import html.parser
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent

for _p in (str(TOOLS), str(TESTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bench_compare as bc  # noqa: E402
import bench_scam as bs  # noqa: E402
import make_scorecard as ms  # noqa: E402

EM_DASH_RE = re.compile(
    "(?:"
    + chr(0x2014)
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;"
    + "|"
    + "\\\\"
    + "u"
    + "2014)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)


def _temp_base() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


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


def _sample_perf() -> dict[str, Any]:
    def _entry(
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
        return {
            "name": name,
            "exe": exe,
            "version": version,
            "cold_startup": {"startup_ms": _stats(cold, p95=cold * 1.05)},
            "warm_startup": {"startup_ms": _stats(warm, p95=warm * 1.05)},
            "memory": {
                "tabs": 50,
                "private_commit_mb": _stats(commit, p95=commit * 1.02),
                "private_working_set_mb": _stats(ws, p95=ws * 1.02),
                "mb_per_tab_commit": _stats(round(commit / 50, 2)),
            },
            "idle_cpu": {
                "tabs": 50,
                "window_seconds": 10.0,
                "idle_cpu_pct": _stats(cpu, p95=min(100.0, cpu * 1.1)),
            },
            "workload": {
                "workload_ms": _stats(wl_ms, p95=wl_ms * 1.04),
                "ops_per_sec": _stats(wl_ops, p95=wl_ops * 1.02),
            },
        }

    return {
        "schema_version": 1,
        "generated_at": "2026-12-24T01:00:00+00:00",
        "label": "r6-vs-chrome",
        "host": {
            "platform": "win32",
            "machine": "AMD64",
            "python": "3.12.10",
            "logical_cpus": 16,
        },
        "config": {
            "suites": [
                "cold_startup",
                "warm_startup",
                "memory",
                "idle_cpu",
                "workload",
            ],
            "cold_runs": 5,
            "warm_runs": 5,
            "memory_runs": 3,
            "workload_runs": 3,
            "tabs": 50,
            "cpu_window_seconds": 10.0,
            "headless": True,
            "reference_browser": "boring",
            "preset": "r6-vs-chrome",
        },
        "browsers": {
            "boring": _entry(
                "boring",
                r"E:\build\chrome.exe",
                "159.0.8154.112",
                980.0,
                690.0,
                1180.0,
                690.0,
                0.22,
                220.0,
                142000.0,
            ),
            "chrome": _entry(
                "chrome",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "159.0.8154.110",
                1010.0,
                710.0,
                1250.0,
                710.0,
                0.35,
                245.0,
                130000.0,
            ),
        },
    }


def _sample_protection() -> dict[str, Any]:
    def _dim(
        did: str, name: str, score: float, status: str, summary: str, metrics: dict
    ) -> dict:
        return {
            "id": did,
            "name": name,
            "status": status,
            "score_pct": score,
            "summary": summary,
            "metrics": metrics,
        }

    boring_dims = {
        "ad_tracker_blocking": _dim(
            "ad_tracker_blocking",
            "Ads / Trackers",
            100.0,
            "pass",
            "8/8",
            {"blocked_count": 8, "total_fixtures": 8},
        ),
        "tracking_param_stripping": _dim(
            "tracking_param_stripping",
            "Tracking Params",
            100.0,
            "pass",
            "5/5",
            {"stripped_count": 5, "total_params": 5},
        ),
        "cookie_banner_handling": _dim(
            "cookie_banner_handling",
            "Cookie Banners",
            100.0,
            "pass",
            "6/6",
            {"handled_count": 6, "total_banners": 6},
        ),
        "fingerprint_surface": _dim(
            "fingerprint_surface",
            "Fingerprint Surface",
            100.0,
            "pass",
            "5/5",
            {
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
        ),
        "zero_external_requests": _dim(
            "zero_external_requests",
            "Zero External Requests",
            100.0,
            "pass",
            "0 hosts",
            {
                "clean": True,
                "unexpected_host_count": 0,
                "unexpected_hosts": [],
                "declared_doh_hosts": [],
            },
        ),
    }
    return {
        "schema_version": 1,
        "generated_at": "2026-12-24T01:00:00+00:00",
        "mode": "headless",
        "label": "r6-prot",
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
        },
        "browsers": {
            "boring": {
                "name": "boring",
                "exe": r"E:\build\chrome.exe",
                "version": "159.0.8154.112",
                "overall_score_pct": 100.0,
                "passed_dimensions": 5,
                "total_dimensions": 5,
                "dimensions": boring_dims,
            }
        },
    }


def _sample_compat() -> dict[str, Any]:
    checks = [
        {
            "id": f"check_{i}",
            "name": f"Workflow {i}",
            "category": "Core",
            "status": "pass",
            "duration_ms": 120.0,
            "summary": "ok",
            "notes": [],
        }
        for i in range(7)
    ]
    return {
        "schema_version": 1,
        "generated_at": "2026-12-24T01:00:00+00:00",
        "mode": "headless",
        "label": "r6-compat",
        "browser": {
            "exe": r"E:\build\chrome.exe",
            "platform": "win32",
            "machine": "AMD64",
            "python": "3.12.10",
        },
        "summary": {
            "total": 7,
            "passed": 7,
            "warned": 0,
            "failed": 0,
            "skipped": 0,
            "pass_rate_pct": 100.0,
            "overall_ok": True,
        },
        "checks": checks,
    }


class BenchCompareCompetitiveDiscoveryAndPresetTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="w24f-bc-", dir=_temp_base())
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _make_fake_browser(self, exe: Path, version: str) -> Path:
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_bytes(b"MZ")
        (exe.parent / version).mkdir(exist_ok=True)
        return exe

    def test_brave_and_vivaldi_windows_auto_discovery_all_install_roots(self) -> None:
        missing_upstream = self.root / "NO_UPSTREAM"

        # Case 1: ProgramFiles / ProgramFiles(x86) / LOCALAPPDATA mix
        pf = self.root / "pf"
        pf86 = self.root / "pf86"
        local = self.root / "local"

        boring = self._make_fake_browser(
            local / "BoringBrowser" / "Application" / "chrome.exe", "159.0.8154.112"
        )
        chrome = self._make_fake_browser(
            pf / "Google" / "Chrome" / "Application" / "chrome.exe", "159.0.8154.110"
        )
        edge = self._make_fake_browser(
            pf86 / "Microsoft" / "Edge" / "Application" / "msedge.exe", "159.0.4402.72"
        )
        brave = self._make_fake_browser(
            pf / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
            "159.1.77.95",
        )
        vivaldi = self._make_fake_browser(
            local / "Vivaldi" / "Application" / "vivaldi.exe", "7.3.3635.11"
        )

        env = {
            "ProgramFiles": str(pf),
            "ProgramFiles(x86)": str(pf86),
            "LOCALAPPDATA": str(local),
        }

        cands = bc.candidate_browser_paths(
            env, which=lambda _n: None, upstream_version_path=missing_upstream
        )
        self.assertIn("brave", cands)
        self.assertIn("vivaldi", cands)
        self.assertEqual(
            cands["brave"],
            [
                pf / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
                pf86 / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
                local / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
            ],
        )
        self.assertEqual(
            cands["vivaldi"],
            [
                pf / "Vivaldi" / "Application" / "vivaldi.exe",
                pf86 / "Vivaldi" / "Application" / "vivaldi.exe",
                local / "Vivaldi" / "Application" / "vivaldi.exe",
            ],
        )

        found = bc.discover_browsers(
            env, which=lambda _n: None, upstream_version_path=missing_upstream
        )
        self.assertEqual(
            [b.name for b in found],
            ["boring", "chrome", "edge", "brave", "vivaldi"],
        )
        by_name = {b.name: b for b in found}
        self.assertEqual(by_name["boring"].exe, boring)
        self.assertEqual(by_name["chrome"].exe, chrome)
        self.assertEqual(by_name["edge"].exe, edge)
        self.assertEqual(by_name["brave"].exe, brave)
        self.assertEqual(by_name["brave"].version, "159.1.77.95")
        self.assertEqual(by_name["vivaldi"].exe, vivaldi)
        self.assertEqual(by_name["vivaldi"].version, "7.3.3635.11")

        # Case 2: Brave in ProgramFiles(x86) and Vivaldi in ProgramFiles + shortcut overrides
        pf2 = self.root / "pf2"
        pf86_2 = self.root / "pf86_2"
        local2 = self.root / "local2"
        brave_x86 = self._make_fake_browser(
            pf86_2 / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe",
            "159.1.77.90",
        )
        vivaldi_pf = self._make_fake_browser(
            pf2 / "Vivaldi" / "Application" / "vivaldi.exe", "7.3.3635.9"
        )
        env2 = {
            "ProgramFiles": str(pf2),
            "ProgramFiles(x86)": str(pf86_2),
            "LOCALAPPDATA": str(local2),
        }
        found2 = bc.discover_browsers(
            env2, which=lambda _n: None, upstream_version_path=missing_upstream
        )
        self.assertEqual([b.name for b in found2], ["brave", "vivaldi"])
        self.assertEqual(found2[0].exe, brave_x86)
        self.assertEqual(found2[1].exe, vivaldi_pf)

        # --brave and --vivaldi override discovered binaries cleanly
        custom_brave = self._make_fake_browser(
            self.root / "custom_brave" / "brave.exe", "159.2.0.1"
        )
        custom_vivaldi = self._make_fake_browser(
            self.root / "custom_vivaldi" / "vivaldi.exe", "7.4.0.1"
        )
        overridden = bc.resolve_browsers(
            [],
            brave_exe=str(custom_brave),
            vivaldi_exe=str(custom_vivaldi),
            env=env,
            which=lambda _n: None,
            upstream_version_path=missing_upstream,
        )
        by_over = {b.name: b for b in overridden}
        self.assertEqual(by_over["brave"].exe, custom_brave)
        self.assertEqual(by_over["vivaldi"].exe, custom_vivaldi)

    def test_preset_r6_vs_chrome_configures_head_to_head_and_respects_overrides(
        self,
    ) -> None:
        all_five = [
            bc.BrowserSpec("boring", Path(r"E:\fake\boring.exe"), "159.0.8154.112"),
            bc.BrowserSpec("chrome", Path(r"C:\fake\chrome.exe"), "159.0.8154.110"),
            bc.BrowserSpec("edge", Path(r"C:\fake\msedge.exe"), "159.0.4402.72"),
            bc.BrowserSpec("brave", Path(r"C:\fake\brave.exe"), "159.1.77.95"),
            bc.BrowserSpec("vivaldi", Path(r"C:\fake\vivaldi.exe"), "7.3.3635.11"),
        ]

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = bc.main(
                ["--preset", "r6-vs-chrome", "--headless", "--dry-run"],
                browser_resolver=lambda *_a, **_kw: list(all_five),
            )
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["preset"], "r6-vs-chrome")
        self.assertEqual(plan["reference_browser"], "boring")
        self.assertEqual(plan["label"], "r6-vs-chrome")
        self.assertEqual(plan["tabs"], 50)
        self.assertEqual(plan["cold_runs"], 5)
        self.assertEqual(plan["warm_runs"], 5)
        self.assertEqual(plan["memory_runs"], 3)
        self.assertEqual(plan["workload_runs"], 3)
        self.assertEqual(
            plan["suites"],
            ["cold_startup", "warm_startup", "memory", "idle_cpu", "workload"],
        )
        # Head-to-head preset narrows auto-discovered fleet to boring vs chrome.
        self.assertEqual([b["name"] for b in plan["browsers"]], ["boring", "chrome"])

        # Explicit overrides win over preset defaults.
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = bc.main(
                [
                    "--preset",
                    "r6-vs-chrome",
                    "--tabs",
                    "25",
                    "--cold-runs",
                    "2",
                    "--label",
                    "custom-r6",
                    "--brave",
                    r"C:\fake\brave.exe",
                    "--headless",
                    "--dry-run",
                ],
                browser_resolver=lambda *_a, **_kw: list(all_five),
            )
        self.assertEqual(rc2, 0)
        plan2 = json.loads(buf2.getvalue())
        self.assertEqual(plan2["tabs"], 25)
        self.assertEqual(plan2["cold_runs"], 2)
        self.assertEqual(plan2["label"], "custom-r6")
        # Passing --brave opts into full fleet rather than narrowing to boring+chrome.
        self.assertEqual(
            [b["name"] for b in plan2["browsers"]],
            ["boring", "chrome", "edge", "brave", "vivaldi"],
        )

        # Runner execution embeds preset in report config.
        captured_cfg: list[bc.BenchConfig] = []

        def fake_runner(browsers, config, **_kw):
            captured_cfg.append(config)
            rep = _sample_perf()
            rep["config"]["preset"] = config.preset
            return rep

        json_out = self.root / "r6_perf.json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc3 = bc.main(
                [
                    "--preset",
                    "r6-vs-chrome",
                    "--headless",
                    "--json",
                    str(json_out),
                ],
                runner=fake_runner,
                browser_resolver=lambda *_a, **_kw: list(all_five),
            )
        self.assertEqual(rc3, 0)
        self.assertEqual(captured_cfg[0].preset, "r6-vs-chrome")
        self.assertEqual(
            captured_cfg[0].suites,
            (*bc.ALL_SUITES, bc.WORKLOAD_SUITE),
        )
        self.assertEqual(
            json.loads(json_out.read_text(encoding="utf-8"))["config"]["preset"],
            "r6-vs-chrome",
        )


class BenchScamEndToEndAndScorecard4PillarTest(unittest.TestCase):
    real_scam_report: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory(
            prefix="w24f-scam-e2e-", dir=_temp_base()
        ) as td:
            root = Path(td)
            json_out = root / "scam_v4_report.json"
            md_out = root / "scam_v4_report.md"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = bs.main(
                    [
                        "--json",
                        str(json_out),
                        "--markdown",
                        str(md_out),
                        "--label",
                        "wave24f-e2e",
                    ]
                )
            if rc != 0:
                raise AssertionError(f"bench_scam.py exited {rc}:\n{buf.getvalue()}")
            cls.real_scam_report = json.loads(json_out.read_text(encoding="utf-8"))
            cls.real_scam_md = md_out.read_text(encoding="utf-8")

    def test_real_bench_scam_offline_11_vectors_recall_and_zero_fp(self) -> None:
        rep = self.real_scam_report
        self.assertEqual(rep["schema_version"], 1)
        self.assertEqual(rep["mode"], "offline-local-detectors")
        self.assertEqual(rep["label"], "wave24f-e2e")
        self.assertEqual(rep["corpus"]["file"], "scam_v4_corpus.json")
        self.assertEqual(rep["corpus"]["vector_count"], 11)
        self.assertEqual(len(rep["vectors"]), 11)

        # Verify real local compiler and Node.js were actually executed.
        self.assertTrue(rep["detectors"]["cpp_compiler"])
        self.assertTrue(rep["detectors"]["node_version"].startswith("v"))
        self.assertEqual(len(rep["detectors"]["compiled_sources"]), 8)

        summary = rep["summary"]
        self.assertEqual(summary["total_vectors"], 11)
        self.assertEqual(summary["evaluated_vectors"], 11)
        self.assertGreaterEqual(summary["total_scam"], 350)
        self.assertGreaterEqual(summary["total_benign"], 1400)
        self.assertGreaterEqual(rep["recall_pct"], 95.0)
        self.assertEqual(rep["fp_pct"], 0.0)
        self.assertLess(rep["fp_pct"], 0.1)
        self.assertGreaterEqual(rep["adversarial_pass_rate_pct"], 95.0)
        self.assertTrue(rep["passed"])
        self.assertTrue(summary["passed"])

        # Per-vector confusion matrices sum cleanly to summary totals.
        self.assertEqual(
            sum(v["confusion_matrix"]["tp"] for v in rep["vectors"].values()),
            summary["tp"],
        )
        self.assertEqual(
            sum(v["confusion_matrix"]["fn"] for v in rep["vectors"].values()),
            summary["fn"],
        )
        self.assertEqual(
            sum(v["confusion_matrix"]["fp"] for v in rep["vectors"].values()),
            summary["fp"],
        )
        self.assertEqual(
            sum(v["confusion_matrix"]["tn"] for v in rep["vectors"].values()),
            summary["tn"],
        )
        for vid, vec in rep["vectors"].items():
            with self.subTest(vector=vid):
                self.assertEqual(vec["id"], vid)
                self.assertGreaterEqual(vec["recall_pct"], 95.0, vec)
                self.assertEqual(vec["fp_pct"], 0.0, vec)
                self.assertEqual(vec["false_positive_ids"], [], vec)

        # Capabilities are honestly reported (available or gracefully skipped).
        caps = rep["capabilities"]
        for cap_name in ("wallet_seed_guard", "clickfix_v2_shell", "toll_tax_smishing"):
            self.assertIn(cap_name, caps)
            self.assertIsInstance(caps[cap_name]["available"], bool)

        self.assertIsNone(EM_DASH_RE.search(self.real_scam_md))
        self.assertIn("Scam Shield Offline Benchmark (wave24f-e2e)", self.real_scam_md)

    def test_graceful_wave24_v5_capability_detection_for_merged_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w24f-cap-", dir=_temp_base()) as td:
            fake_core = Path(td)
            scam = fake_core / "components" / "boring" / "scam"
            guards = fake_core / "components" / "boring" / "guards"
            scam.mkdir(parents=True)
            guards.mkdir(parents=True)

            # Empty tree -> all optional v5 capabilities False.
            caps_empty = bs.detect_wave24_capabilities(fake_core)
            self.assertFalse(caps_empty["wallet_seed_guard"]["available"])
            self.assertFalse(caps_empty["clickfix_v2_shell"]["available"])
            self.assertFalse(caps_empty["toll_tax_smishing"]["available"])

            # Populated Wave 24A + 24B tree -> all optional v5 capabilities True.
            (scam / "wallet_seed_guard.h").write_text("// header\n", encoding="utf-8")
            (scam / "wallet_seed_detect.js").write_text(
                "(() => ({}))();\n", encoding="utf-8"
            )
            (guards / "shell_command.cc").write_text(
                "// ms-msdt: search-ms: odbcconf\n", encoding="utf-8"
            )
            (scam / "lookalike_brands.inc").write_text(
                '{"ezpass", "ezpass.com"}, {"sunpass", "sunpass.com"}, {"fastrak", "fastrak.org"}\n',
                encoding="utf-8",
            )
            caps_full = bs.detect_wave24_capabilities(fake_core)
            self.assertTrue(caps_full["wallet_seed_guard"]["available"])
            self.assertTrue(caps_full["clickfix_v2_shell"]["available"])
            self.assertTrue(caps_full["toll_tax_smishing"]["available"])

    def test_bench_scam_rejects_malformed_and_incomplete_corpus_json(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="w24f-badcorpus-", dir=_temp_base()
        ) as td:
            root = Path(td)
            malformed = root / "bad.json"
            malformed.write_text("{not valid json", encoding="utf-8")

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_mal = bs.main(["--corpus", str(malformed), "--quiet"])
            self.assertEqual(rc_mal, 2)
            self.assertIn("malformed JSON", err.getvalue())

            missing_vecs = root / "incomplete.json"
            missing_vecs.write_text(
                json.dumps({"schema_version": 1, "vectors": {"1_phone_scam": {}}}),
                encoding="utf-8",
            )
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc_inc = bs.main(["--corpus", str(missing_vecs), "--quiet"])
            self.assertEqual(rc_inc, 2)
            self.assertIn("missing required vector", err2.getvalue())

            wrong_ver = root / "v99.json"
            wrong_ver.write_text(
                json.dumps({"schema_version": 99, "vectors": {}}), encoding="utf-8"
            )
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(bs.main(["--corpus", str(wrong_ver), "--quiet"]), 2)

            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    bs.main(["--corpus", str(root / "does_not_exist.json"), "--quiet"]),
                    2,
                )
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(bs.main(["--max-fp-pct", "0", "--quiet"]), 2)

    def test_scorecard_3pillar_and_4pillar_with_real_scam_artifact(self) -> None:
        perf = _sample_perf()
        prot = _sample_protection()
        compat = _sample_compat()
        scam = copy.deepcopy(self.real_scam_report)

        # 3-pillar remains 100% backwards-compatible (8 targets, no Scam section).
        sc3 = ms.evaluate_scorecard(
            ms.validate_perf_report(perf),
            ms.validate_protection_report(prot),
            ms.validate_compat_report(compat),
        )
        self.assertEqual(sc3["verdict"], "PASS")
        self.assertEqual(sc3["summary"]["total_targets"], 8)
        self.assertIsNone(sc3["scam"])
        md3 = ms.render_markdown(sc3)
        html3 = ms.render_html(sc3)
        self.assertNotIn("## Scam Shield Effectiveness", md3)
        self.assertNotIn("Scam Shield Effectiveness", html3)

        # 4-pillar CLI end-to-end with real bench_scam output.
        with tempfile.TemporaryDirectory(prefix="w24f-sc4-", dir=_temp_base()) as td:
            root = Path(td)
            perf_p = root / "perf.json"
            prot_p = root / "prot.json"
            compat_p = root / "compat.json"
            scam_p = root / "scam.json"
            md_out = root / "scorecard_r6.md"
            html_out = root / "scorecard_r6.html"
            json_out = root / "scorecard_r6.json"

            perf_p.write_text(json.dumps(perf), encoding="utf-8")
            prot_p.write_text(json.dumps(prot), encoding="utf-8")
            compat_p.write_text(json.dumps(compat), encoding="utf-8")
            scam_p.write_text(json.dumps(scam), encoding="utf-8")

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
                        "--scam",
                        str(scam_p),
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
            sc4 = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(sc4["verdict"], "PASS")
            self.assertEqual(sc4["summary"]["total_targets"], 10)
            self.assertEqual(sc4["summary"]["passed"], 10)
            self.assertEqual(sc4["summary"]["failed"], 0)
            self.assertIn("scam", sc4["provenance"])

            md4 = md_out.read_text(encoding="utf-8")
            html4 = html_out.read_text(encoding="utf-8")
            self.assertIn("## Scam Shield Effectiveness", md4)
            self.assertIn("Scam Shield recall", md4)
            self.assertIn("Scam Shield false-positive rate", md4)
            self.assertIn("11_adversarial_evasion_and_v5", md4)
            self.assertIn("Scam Shield Effectiveness", html4)
            self.assertIn("11_adversarial_evasion_and_v5", html4)
            self.assertIsNone(EM_DASH_RE.search(md4))
            self.assertIsNone(EM_DASH_RE.search(html4))

    def test_scorecard_scam_thresholds_and_tamper_rejection(self) -> None:
        base_scam = copy.deepcopy(self.real_scam_report)
        validated = ms.validate_scam_report(base_scam)
        self.assertEqual(validated["summary"]["total_vectors"], 11)

        # Tampered recall_pct -> SchemaValidationError
        bad_recall = copy.deepcopy(base_scam)
        bad_recall["summary"]["recall_pct"] = 50.0
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_scam_report(bad_recall)

        # Tampered confusion matrix sum -> SchemaValidationError
        bad_cm = copy.deepcopy(base_scam)
        bad_cm["vectors"]["1_phone_scam"]["confusion_matrix"]["tp"] += 1
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_scam_report(bad_cm)

        # Tampered top-level mirror -> SchemaValidationError
        bad_top = copy.deepcopy(base_scam)
        bad_top["fp_pct"] = 9.9
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_scam_report(bad_top)

        # Bool schema_version -> SchemaValidationError
        bad_ver = copy.deepcopy(base_scam)
        bad_ver["schema_version"] = True
        with self.assertRaises(ms.SchemaValidationError):
            ms.validate_scam_report(bad_ver)

        # Strict FP boundary: 0.1% fails (< 0.1% required!)
        scam_fp_boundary = copy.deepcopy(base_scam)
        v1 = scam_fp_boundary["vectors"]["1_phone_scam"]
        # Make exact 1 FP out of 1000 total benign (0.1000%) by building minimal 1-vector report
        fp_01_report = {
            "schema_version": 1,
            "generated_at": "2026-12-24T01:00:00+00:00",
            "mode": "offline-local-detectors",
            "label": "boundary",
            "corpus": {
                "file": "scam_v4_corpus.json",
                "schema_version": 1,
                "vector_count": 1,
            },
            "thresholds": {"min_recall_pct": 95.0, "max_fp_pct": 0.1},
            "summary": {
                "total_vectors": 1,
                "evaluated_vectors": 1,
                "total_scam": 100,
                "total_benign": 1000,
                "tp": 95,
                "fn": 5,
                "fp": 1,
                "tn": 999,
                "recall_pct": 95.0,
                "fp_pct": 0.1,
                "adversarial_total": 10,
                "adversarial_passed": 10,
                "adversarial_pass_rate_pct": 100.0,
                "skipped_capability_cases": 0,
                "passed": False,
            },
            "recall_pct": 95.0,
            "fp_pct": 0.1,
            "adversarial_pass_rate_pct": 100.0,
            "passed": False,
            "vectors": {
                "1_phone_scam": {
                    "id": "1_phone_scam",
                    "name": v1["name"],
                    "engine": "node",
                    "confusion_matrix": {"tp": 95, "fn": 5, "fp": 1, "tn": 999},
                    "scam_total": 100,
                    "benign_total": 1000,
                    "recall_pct": 95.0,
                    "fp_pct": 0.1,
                    "skipped_cases": 0,
                }
            },
        }
        sc_boundary = ms.evaluate_scorecard(
            ms.validate_perf_report(_sample_perf()),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(_sample_compat()),
            scam=ms.validate_scam_report(fp_01_report),
        )
        by_id = {ev["id"]: ev for ev in sc_boundary["evaluations"]}
        self.assertEqual(by_id["scam_shield_recall"]["status"], "pass")
        self.assertEqual(by_id["scam_shield_false_positive_rate"]["status"], "fail")
        self.assertEqual(sc_boundary["verdict"], "FAIL")

    def test_scorecard_4pillar_html_xss_escaping_and_zero_external_assets(self) -> None:
        xss_script = "<script>alert('scam-xss')</script>"
        xss_img = "<img src=x onerror=alert(9)>"
        xss_attr = '" onmouseover="alert(8)'

        scam = copy.deepcopy(self.real_scam_report)
        scam["label"] = f"scam {xss_script}"
        scam["corpus"]["file"] = f"corpus_{xss_attr}.json"
        scam["vectors"]["1_phone_scam"]["name"] = f"Phone | Trap\n{xss_img}"
        scam["capabilities"]["wallet_seed_guard"]["detail"] = f"detail {xss_script}"

        sc4 = ms.evaluate_scorecard(
            ms.validate_perf_report(_sample_perf()),
            ms.validate_protection_report(_sample_protection()),
            ms.validate_compat_report(_sample_compat()),
            scam=ms.validate_scam_report(scam),
        )
        html_out = ms.render_html(sc4)
        md_out = ms.render_markdown(sc4)

        class _StrictHtmlAudit(html.parser.HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self.tags: list[str] = []
                self.attrs: list[tuple[str, str]] = []

            def handle_starttag(
                self, tag: str, attrs: list[tuple[str, str | None]]
            ) -> None:
                self.tags.append(tag.lower())
                for k, _v in attrs:
                    self.attrs.append((tag.lower(), k.lower()))

        parser = _StrictHtmlAudit()
        parser.feed(html_out)
        for bad_tag in ("script", "img", "iframe", "link", "object", "embed"):
            self.assertNotIn(bad_tag, parser.tags)
        for tag, attr in parser.attrs:
            self.assertFalse(attr.startswith("on"), f"event attr {attr} on <{tag}>")
            self.assertNotIn(attr, ("src", "href"), f"asset attr {attr} on <{tag}>")

        self.assertNotIn("<script>", html_out.lower())
        self.assertNotIn("<img ", html_out.lower())
        self.assertIn(
            "&lt;script&gt;alert(&#x27;scam-xss&#x27;)&lt;/script&gt;", html_out
        )
        self.assertIn("&lt;img src=x onerror=alert(9)&gt;", html_out)
        self.assertIn("Content-Security-Policy", html_out)
        self.assertIn("default-src 'none'", html_out)
        self.assertNotIn("http://", html_out.lower())
        self.assertNotIn("https://", html_out.lower())
        self.assertIsNone(EM_DASH_RE.search(html_out))
        self.assertIsNone(EM_DASH_RE.search(md_out))
        self.assertIn(r"Phone \| Trap", md_out)


class Wave24FHygieneContractTest(unittest.TestCase):
    def test_owned_files_hygiene_zero_em_dash_bom_zero_byte_forbidden_words(
        self,
    ) -> None:
        owned = (
            TOOLS / "bench_scam.py",
            TOOLS / "testdata" / "scam_v4_corpus.json",
            TOOLS / "bench_compare.py",
            TOOLS / "make_scorecard.py",
            Path(__file__),
        )
        for path in owned:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"zero-byte {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"forbidden word in {path}"
                )


if __name__ == "__main__":
    unittest.main()
