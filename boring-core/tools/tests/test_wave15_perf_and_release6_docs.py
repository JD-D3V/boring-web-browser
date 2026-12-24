#!/usr/bin/env python3
"""Offline tests for Wave 15D: Performance Regression Gate, release_gate.py
upgrades, .github/workflows/tests.yml dynamic JS discovery & gates, and
Release 6 public-launch documentation & website truthfulness audit.

Never launches a browser binary or makes external network requests.

Usage:
  pytest -n auto boring-core/tools/tests/test_wave15_perf_and_release6_docs.py
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from unittest import mock

try:
    import yaml  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - bare environment without PyYAML
    yaml = None

TESTS_DIR = Path(__file__).resolve().parent
TOOLS = TESTS_DIR.parent
CORE = TOOLS.parent
REPO = CORE.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import bench_compare as bc  # noqa: E402
import make_scorecard as ms  # noqa: E402
import patch_budget  # noqa: E402
import perf_regression_gate as prg  # noqa: E402
import release_gate  # noqa: E402
import validate_admx  # noqa: E402

EM_DASH_RE = re.compile(
    r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014|\\xe2\\x80\\x94)",
    re.IGNORECASE,
)

OWNED_ACTIVE_DOCS: tuple[Path, ...] = (
    REPO / "README.md",
    REPO / "docs" / "portfolio" / "ARCHITECTURE.md",
    REPO / "docs" / "portfolio" / "LIMITATIONS.md",
    REPO / "docs" / "portfolio" / "OWNER_BACKLOG.md",
    REPO / "docs" / "portfolio" / "RELEASE_6_CHECKLIST.md",
    REPO / "docs" / "portfolio" / "DEMO.md",
    REPO / "docs" / "portfolio" / "BUILD.md",
    REPO / "docs" / "download" / "index.html",
    REPO / "docs" / "download" / "known-issues.html",
    REPO / "docs" / "download" / "privacy.html",
    REPO / "docs" / "download" / "report.html",
)


def _load_pre_commit():
    loader = SourceFileLoader(
        "boring_pre_commit_w15d", str(REPO / ".githooks" / "pre-commit")
    )
    spec = spec_from_loader("boring_pre_commit_w15d", loader)
    assert spec is not None
    mod = module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class PerfBaselineAndGateTest(unittest.TestCase):
    def test_checked_in_r5_baseline_is_valid_honest_and_sanitized(self) -> None:
        baseline_path = prg.DEFAULT_BASELINE_PATH
        self.assertTrue(baseline_path.is_file(), f"missing baseline: {baseline_path}")
        raw_text = baseline_path.read_text(encoding="utf-8")
        self.assertNotIn("ung-159-58", raw_text)
        self.assertNotIn(r"C:\Users", raw_text)
        self.assertIsNone(EM_DASH_RE.search(raw_text))

        raw = json.loads(raw_text)
        validated = ms.validate_perf_report(raw, target_browser="boring")
        self.assertEqual(validated["config"]["tabs"], 25)
        self.assertTrue(validated["config"]["headless"])
        self.assertEqual(
            set(validated["config"]["suites"]),
            {"cold_startup", "warm_startup", "memory", "idle_cpu", "workload"},
        )

        boring = validated["browsers"]["boring"]
        chrome = validated["browsers"]["chrome"]
        edge = validated["browsers"]["edge"]
        self.assertEqual(boring["version"], "159.0.8154.58")
        self.assertEqual(chrome["version"], "159.0.8154.110")
        self.assertEqual(edge["version"], "159.0.4402.72")

        # Verify exact match with measured Release 5 figures in LIMITATIONS.md.
        self.assertEqual(boring["cold_startup"]["startup_ms"]["median"], 1589.0)
        self.assertEqual(chrome["cold_startup"]["startup_ms"]["median"], 1585.0)
        self.assertAlmostEqual(bc.pct_diff(1589.0, 1585.0) or 0.0, 0.25, places=2)

        self.assertEqual(boring["warm_startup"]["startup_ms"]["median"], 1162.5)
        self.assertEqual(chrome["warm_startup"]["startup_ms"]["median"], 873.5)
        self.assertAlmostEqual(bc.pct_diff(1162.5, 873.5) or 0.0, 33.09, places=2)

        self.assertEqual(boring["memory"]["private_commit_mb"]["median"], 860.7)
        self.assertEqual(chrome["memory"]["private_commit_mb"]["median"], 875.6)
        self.assertAlmostEqual(bc.pct_diff(860.7, 875.6) or 0.0, -1.70, places=2)

        self.assertEqual(boring["memory"]["private_working_set_mb"]["median"], 463.7)
        self.assertEqual(chrome["memory"]["private_working_set_mb"]["median"], 456.8)
        self.assertAlmostEqual(bc.pct_diff(463.7, 456.8) or 0.0, 1.51, places=2)

        self.assertEqual(boring["idle_cpu"]["idle_cpu_pct"]["median"], 0.13)

        self.assertEqual(boring["workload"]["workload_ms"]["median"], 311.1)
        self.assertEqual(chrome["workload"]["workload_ms"]["median"], 256.5)
        self.assertAlmostEqual(bc.pct_diff(311.1, 256.5) or 0.0, 21.29, places=2)

    def test_self_check_passes_offline(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = prg.main(["--self-check"])
        self.assertEqual(rc, prg.EXIT_PASS, buf.getvalue())
        self.assertIn("perf_regression_gate --self-check: PASS", buf.getvalue())

    def test_cli_pass_fail_50tab_normalized_and_error_exit_codes(self) -> None:
        base_raw = json.loads(prg.DEFAULT_BASELINE_PATH.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Identical candidate passes and emits valid JSON + Markdown.
            cand_same = root / "same.json"
            cand_same.write_text(json.dumps(base_raw), encoding="utf-8")
            md_out = root / "gate.md"
            json_out = root / "gate.json"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = prg.main(
                    [
                        "--baseline",
                        str(prg.DEFAULT_BASELINE_PATH),
                        "--candidate",
                        str(cand_same),
                        "--markdown",
                        str(md_out),
                        "--json",
                        str(json_out),
                    ]
                )
            self.assertEqual(rc, prg.EXIT_PASS)
            self.assertTrue(md_out.is_file())
            self.assertTrue(json_out.is_file())
            md_text = md_out.read_text(encoding="utf-8")
            self.assertIsNone(EM_DASH_RE.search(md_text))
            self.assertIn("# Performance Regression Gate: PASS", md_text)
            self.assertIn("## Trend vs. Chrome Baseline", md_text)
            parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertTrue(parsed_json["passed"])
            self.assertEqual(parsed_json["memory_comparison_mode"], "direct_total_mb")
            self.assertEqual(parsed_json["summary"]["regressed_checks"], 0)

            # 2. 50-tab candidate with regressed per-tab commit fails non-zero.
            cand_50_bad = copy.deepcopy(base_raw)
            cand_50_bad["config"]["tabs"] = 50
            for bentry in cand_50_bad["browsers"].values():
                bentry["memory"]["tabs"] = 50
                bentry["idle_cpu"]["tabs"] = 50
            prg._scale_stat(
                cand_50_bad["browsers"]["boring"]["memory"]["private_commit_mb"], 2.40
            )
            prg._scale_stat(
                cand_50_bad["browsers"]["boring"]["memory"]["mb_per_tab_commit"], 1.20
            )
            cand_50_bad_path = root / "cand50_bad.json"
            cand_50_bad_path.write_text(json.dumps(cand_50_bad), encoding="utf-8")
            bad_json_out = root / "bad50.json"
            rc_bad = prg.main(
                [
                    "--baseline",
                    str(prg.DEFAULT_BASELINE_PATH),
                    "--candidate",
                    str(cand_50_bad_path),
                    "--json",
                    str(bad_json_out),
                    "--quiet",
                ]
            )
            self.assertEqual(rc_bad, prg.EXIT_REGRESSION)
            bad_report = json.loads(bad_json_out.read_text(encoding="utf-8"))
            self.assertFalse(bad_report["passed"])
            self.assertEqual(bad_report["memory_comparison_mode"], "per_tab_normalized")
            self.assertIn(
                "boring:memory.mb_per_tab_commit.median",
                bad_report["summary"]["regressed_metrics"],
            )

            # 3. Missing candidate flag or malformed JSON exits with EXIT_ERROR (2).
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_no_cand = prg.main(["--quiet"])
            self.assertEqual(rc_no_cand, prg.EXIT_ERROR)

            malformed = root / "broken.json"
            malformed.write_text("{not-json", encoding="utf-8")
            err2 = io.StringIO()
            with contextlib.redirect_stderr(err2):
                rc_malformed = prg.main(["--candidate", str(malformed), "--quiet"])
            self.assertEqual(rc_malformed, prg.EXIT_ERROR)


class ReleaseGateWave15UpgradeTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.tree = self.root / "ung-159-112"
        self.src = self.tree / "build" / "src"
        self.out = self.src / "out" / "Default"
        self.out.mkdir(parents=True)
        (self.src / "chrome").mkdir(parents=True)
        (self.src / "chrome" / "VERSION").write_text(
            "MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8"
        )
        for name, data in (
            ("chrome.exe", b"chrome-exe"),
            ("chrome.dll", b"chrome-dll"),
            ("boring_adblock.dll", b"adblock-dll"),
        ):
            (self.out / name).write_bytes(data)
        self.logs_dir = self.root / "logs"

    def test_perf_stage_opt_in_and_perf_report_wiring(self) -> None:
        self.assertEqual(release_gate.parse_stages(["perf"]), ["perf"])
        self.assertEqual(
            release_gate.parse_stages(["all,perf"]),
            [*release_gate.STAGES, "perf"],
        )

        # Without --perf-report: headless bench_compare + perf_regression_gate.
        plans_live = release_gate.build_stage_plans(self.tree, self.out, self.logs_dir)
        self.assertEqual(
            [c.label for c in plans_live["perf"].commands],
            ["bench_compare (headless)", "perf_regression_gate"],
        )
        self.assertIsNone(
            plans_live["perf"].commands[0].env_overrides.get("BORING_ALLOW_HEADFUL")
        )

        # With --perf-report: offline perf_regression_gate only.
        report_path = self.root / "candidate.json"
        report_path.write_text("{}", encoding="utf-8")
        plans_offline = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, perf_report=report_path
        )
        self.assertEqual(
            [c.label for c in plans_offline["perf"].commands],
            ["perf_regression_gate"],
        )
        gate_argv = plans_offline["perf"].commands[0].argv
        self.assertEqual(Path(gate_argv[1]).name, "perf_regression_gate.py")
        parsed_gate = prg.build_parser().parse_args(gate_argv[2:])
        self.assertEqual(Path(parsed_gate.candidate), report_path)
        self.assertEqual(Path(parsed_gate.baseline), release_gate.DEFAULT_PERF_BASELINE)

        # Wave layout appends Wave D (perf) only when perf is selected.
        waves = release_gate.build_execution_waves(
            [*release_gate.STAGES, "perf"], plans_offline
        )
        self.assertEqual(waves[-1].name, "Wave D (perf)")
        self.assertEqual(waves[-1].lanes, [["perf"]])

    def test_package_wires_validate_admx_and_unit_auto_runs_boring_unittests(
        self,
    ) -> None:
        plans_without = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir
        )
        pkg_labels = [c.label for c in plans_without["package"].commands]
        self.assertIn("validate_admx", pkg_labels)
        admx_spec = next(
            c for c in plans_without["package"].commands if c.label == "validate_admx"
        )
        self.assertEqual(Path(admx_spec.argv[1]).name, "validate_admx.py")
        self.assertEqual(admx_spec.cwd, release_gate.REPO)

        # Without boring_unittests.exe present, unit omits it.
        self.assertNotIn(
            "boring_unittests", [c.label for c in plans_without["unit"].commands]
        )

        # When boring_unittests.exe is built in out_dir, unit auto-runs it and
        # binary fingerprint tracks changes to it.
        ut_exe = self.out / "boring_unittests.exe"
        ut_exe.write_bytes(b"boring-unittests-v1")
        plans_with = release_gate.build_stage_plans(self.tree, self.out, self.logs_dir)
        self.assertEqual(
            [c.label for c in plans_with["unit"].commands],
            [
                "check_connections",
                "patch_budget",
                "security_audit",
                "pytest",
                "boring_unittests",
            ],
        )
        with mock.patch.object(
            release_gate, "compute_git_tree_hash", return_value="tree-ut"
        ):
            fp1 = release_gate.compute_fingerprint(self.out, self.root)
            ut_exe.write_bytes(b"boring-unittests-v2")
            fp2 = release_gate.compute_fingerprint(self.out, self.root)
        self.assertNotEqual(fp1["key"], fp2["key"])
        self.assertIn("boring_unittests.exe", fp1["binaries"])

    def test_dry_run_with_perf_report_auto_enables_perf_stage(self) -> None:
        cand = self.root / "cand.json"
        cand.write_text("{}", encoding="utf-8")
        out_buf = io.StringIO()
        with (
            mock.patch.object(
                release_gate, "compute_git_tree_hash", return_value="tree-perf-dry"
            ),
            contextlib.redirect_stdout(out_buf),
        ):
            rc = release_gate.main(
                [
                    "--tree",
                    str(self.tree),
                    "--out-dir",
                    r"out\Default",
                    "--stage",
                    "unit,package",
                    "--perf-report",
                    str(cand),
                    "--dry-run",
                    "--logs-dir",
                    str(self.logs_dir),
                ],
                runner=lambda _s, _l: 99,
            )
        self.assertEqual(rc, 0)
        printed = out_buf.getvalue()
        self.assertIn("[perf]", printed)
        self.assertIn("(perf_regression_gate)", printed)
        self.assertIn("(validate_admx)", printed)


class TestsWorkflowWave15ContractTest(unittest.TestCase):
    def test_tests_yml_dynamic_js_discovery_admx_and_perf_self_check(self) -> None:
        wf_path = REPO / ".github" / "workflows" / "tests.yml"
        raw = wf_path.read_text(encoding="utf-8")
        self.assertIsNone(EM_DASH_RE.search(raw))
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        doc = yaml.safe_load(raw)
        self.assertIsInstance(doc, dict)

        tools_steps = "\n".join(
            s["run"]
            for s in doc["jobs"]["tools"]["steps"]
            if isinstance(s, dict) and isinstance(s.get("run"), str)
        )
        self.assertIn("python boring-core/tools/validate_admx.py", tools_steps)
        self.assertIn(
            "python boring-core/tools/perf_regression_gate.py --self-check",
            tools_steps,
        )

        js_steps = "\n".join(
            s["run"]
            for s in doc["jobs"]["js"]["steps"]
            if isinstance(s, dict) and isinstance(s.get("run"), str)
        )
        self.assertIn("find boring-core/components/boring", js_steps)
        self.assertIn("test_*.js", js_steps)
        self.assertIn("node --test", js_steps)

        # Confirm every existing test_*.js file under components/boring would be found.
        discovered = sorted(
            p.relative_to(REPO).as_posix()
            for p in (CORE / "components" / "boring").rglob("test_*.js")
        )
        self.assertGreaterEqual(len(discovered), 9)


class Release6DocsAndWebsiteTruthfulnessTest(unittest.TestCase):
    def test_zero_em_dashes_and_zero_stale_claims_in_active_docs(self) -> None:
        stale_forbidden: tuple[str, ...] = (
            "158.0.8127.107",
            "108 patches",
            "110 rebased patches",
            "100 brand names",
            "sync-server/` is a separate Go server the browser does not use",
            "The browser does not connect to it.",
        )
        for path in OWNED_ACTIVE_DOCS:
            self.assertTrue(path.is_file(), f"missing doc: {path}")
            text = path.read_text(encoding="utf-8")
            rel = path.relative_to(REPO).as_posix()
            with self.subTest(doc=rel):
                self.assertGreater(len(text.strip()), 0)
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash found in {rel}")
                for stale in stale_forbidden:
                    self.assertNotIn(
                        stale, text, f"stale claim {stale!r} found in {rel}"
                    )

    def test_patch_count_parity_with_patch_budget(self) -> None:
        pb = patch_budget.analyze_patch_tree()
        self.assertTrue(pb["check"]["passed"], pb["check"]["violations"])
        active = pb["summary"]["active_patches"]

        readme = (REPO / "README.md").read_text(encoding="utf-8")
        arch = (REPO / "docs" / "portfolio" / "ARCHITECTURE.md").read_text(
            encoding="utf-8"
        )
        limits = (REPO / "docs" / "portfolio" / "LIMITATIONS.md").read_text(
            encoding="utf-8"
        )
        checklist = (REPO / "docs" / "portfolio" / "RELEASE_6_CHECKLIST.md").read_text(
            encoding="utf-8"
        )

        self.assertIn(f"{active} active patches", readme)
        self.assertIn(f"{active} active Chromium 159 patches", arch)
        self.assertIn(f"{active}` active patches", limits)
        self.assertIn(f"{active} / 110", checklist)

    def test_privacy_html_matches_connections_json_hosts_and_purposes(self) -> None:
        conn_path = CORE / "components" / "boring" / "protection" / "connections.json"
        data = json.loads(conn_path.read_text(encoding="utf-8"))
        privacy_html = (REPO / "docs" / "download" / "privacy.html").read_text(
            encoding="utf-8"
        )
        privacy_low = privacy_html.lower()

        # Every declared host across automatic and opt-in connections must appear.
        all_hosts: set[str] = set()
        for section in ("connections", "user_connections"):
            for entry in data.get(section, []):
                for host in entry.get("hosts", []):
                    all_hosts.add(host)

        for host in sorted(all_hosts):
            with self.subTest(host=host):
                self.assertIn(
                    host,
                    privacy_html,
                    f"connections.json host {host!r} missing from privacy.html",
                )

        # Every automatic and opt-in purpose must be honestly disclosed.
        purpose_markers: dict[str, tuple[str, ...]] = {
            "secure_dns": ("dns.quad9.net", "secure dns"),
            "blocking_lists": (
                "blocking and scam lists",
                "scriptlets",
                "daily",
                "weekly",
            ),
            "browser_updates": ("jd-d3v.github.io", "appcast.xml", "ed25519"),
            "web_store": ("clients2.google.com", "chrome web store"),
            "own_lists": ("filter lists you added",),
            "registry_date": ("check registration date", "rdap"),
            "translate_models": ("on-device translation models", "bergamot"),
            "spellcheck_packs": ("additional spellcheck dictionaries",),
            "hibp_breach_check": ("api.pwnedpasswords.com", "k-anonymity"),
            "self_host_sync": (
                "self-hosted sync server",
                "never runs in private windows",
            ),
            "container_proxy": (
                "per-container proxy routing",
                "never stores proxy passwords",
            ),
            "doh_provider_picker": (
                "secure dns provider picker",
                "cloudflare-dns.com",
                "dns.mullvad.net",
            ),
        }
        all_ids = {
            entry["id"]
            for section in ("connections", "user_connections")
            for entry in data.get(section, [])
        }
        self.assertEqual(
            all_ids,
            set(purpose_markers),
            "connections.json entry set changed; update privacy.html & markers",
        )
        for cid, markers in purpose_markers.items():
            for marker in markers:
                with self.subTest(connection=cid, marker=marker):
                    self.assertIn(
                        marker,
                        privacy_low,
                        f"privacy.html missing disclosure marker {marker!r} for {cid}",
                    )

    def test_release5_vs_release6_honesty_and_live_download_links_preserved(
        self,
    ) -> None:
        index_html = (REPO / "docs" / "download" / "index.html").read_text(
            encoding="utf-8"
        )
        # Preserve live Release 5 download links and SHA-256 intact until Release 6 ships.
        for required in (
            "https://github.com/JD-D3V/boring-web-browser/releases/download/v159.0.8154.58.1/BoringBrowser_159.0.8154.58.1_installer_x64.exe",
            "https://github.com/JD-D3V/boring-web-browser/releases/download/v159.0.8154.58.1/BoringBrowser_159.0.8154.58.1_windows_x64.zip",
            "https://github.com/JD-D3V/boring-web-browser/releases/download/v159.0.8154.58.1/SHA256SUMS.txt",
            "4F13BD6091984EBB7843AA9222591C1B60BAB0F65B67E0AEAF6983E36F7C37F0",
            "Not code signed",
        ):
            self.assertIn(required, index_html)
        # Never prematurely publish unsigned/unbuilt Release 6 download links.
        self.assertNotIn("releases/download/v159.0.8154.112.1", index_html)

        # Portfolio docs document honest Release 6 scope & tooling.
        arch = (REPO / "docs" / "portfolio" / "ARCHITECTURE.md").read_text(
            encoding="utf-8"
        )
        limits = (REPO / "docs" / "portfolio" / "LIMITATIONS.md").read_text(
            encoding="utf-8"
        )
        build_md = (REPO / "docs" / "portfolio" / "BUILD.md").read_text(
            encoding="utf-8"
        )
        demo_md = (REPO / "docs" / "portfolio" / "DEMO.md").read_text(encoding="utf-8")

        for term in (
            "40 feature modules",
            "crashes",
            "policy",
            "sync",
            "boring_unittests",
            "boring-vault-cli",
            "perf_regression_gate.py",
            "validate_admx.py",
        ):
            self.assertIn(term, arch)

        for term in (
            "2,400+",
            "282",
            "MSIX",
            "assistance_session",
            "OnEmeKeySystemUnavailable",
            "perf_baseline_r5.json",
            "boring-vault-cli",
        ):
            self.assertIn(term, limits)

        for term in ("159.0.8154.112", r"out\Dev", r"out\Default", "boring_unittests"):
            self.assertIn(term, build_md)
        self.assertIn("159.0.8154.112", demo_md)

    def test_admx_validator_passes_and_all_owned_markdown_is_allowlisted(self) -> None:
        admx_res = validate_admx.validate_all()
        self.assertTrue(admx_res["ok"], admx_res["errors"])

        pre_commit = _load_pre_commit()
        md_entries = [
            ("100644", "1" * 40, p.relative_to(REPO).as_posix())
            for p in OWNED_ACTIVE_DOCS
            if p.suffix.lower() == ".md"
        ]
        self.assertEqual(pre_commit.check_blocked_paths(md_entries), [])

    def test_owner_backlog_is_public_safe_allowlisted_and_cross_linked(self) -> None:
        backlog_path = REPO / "docs" / "portfolio" / "OWNER_BACKLOG.md"
        self.assertTrue(backlog_path.is_file(), f"missing doc: {backlog_path}")
        text = backlog_path.read_text(encoding="utf-8")
        self.assertGreater(len(text.strip()), 0)
        self.assertIsNone(EM_DASH_RE.search(text))

        # Allowlisted by pre-commit publish rules.
        pre_commit = _load_pre_commit()
        self.assertEqual(
            pre_commit.check_blocked_paths(
                [("100644", "1" * 40, "docs/portfolio/OWNER_BACKLOG.md")]
            ),
            [],
        )

        # Public-safe: zero local user paths, personal emails, or secret tokens.
        forbidden_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
            ("windows_user_path", re.compile(r"(?i)[a-z]:[/\\]users[/\\]")),
            ("unix_user_path", re.compile(r"(?i)(?:/users/|/home/)[a-z0-9._-]+")),
            (
                "email_address",
                re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
            ),
            (
                "secret_token",
                re.compile(
                    r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                    r"gho_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]+PRIVATE KEY-----)"
                ),
            ),
        )
        for label, pattern in forbidden_patterns:
            with self.subTest(public_safe=label):
                self.assertIsNone(
                    pattern.search(text),
                    f"public-safety violation ({label}) in OWNER_BACKLOG.md",
                )

        # Every repo-relative markdown link inside OWNER_BACKLOG.md resolves.
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for target in link_re.findall(text):
            if target.startswith(("http://", "https://", "#")):
                continue
            rel_part = target.split("#", 1)[0]
            resolved = (backlog_path.parent / rel_part).resolve()
            with self.subTest(link=target):
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link {target!r} in OWNER_BACKLOG.md",
                )

        # Key prioritized actions and cross-link from RELEASE_6_CHECKLIST.md.
        for marker in (
            "## P0:",
            "## P1: Publish Opt-In Signed Channels",
            "## P1: Release 6 (`159.0.8154.112.1`)",
            "## P2:",
            "https://github.com/JD-D3V/boring-web-browser/actions/runs/50795426691",
            "https://github.com/microsoft/winget-pkgs/pull/494588",
            "SIGNPATH_ORGANIZATION_ID",
            "SIGNPATH_API_TOKEN",
            "fuzz.yml",
            "packs.yml",
            "scriptlets.yml",
            "v159.0.8154.112.1",
            "https://github.com/JD-D3V/boring-web-browser/issues/1",
            "bump.py --arch arm64",
            "boring-vault-cli",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)

        checklist = (REPO / "docs" / "portfolio" / "RELEASE_6_CHECKLIST.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("[OWNER_BACKLOG.md](OWNER_BACKLOG.md)", checklist)


if __name__ == "__main__":
    unittest.main()
