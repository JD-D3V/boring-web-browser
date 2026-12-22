#!/usr/bin/env python3
"""Unit tests for boring-core/tools/release_gate.py and CI workflow gate contracts."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import yaml  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - bare environment without PyYAML
    yaml = None

TOOLS = Path(__file__).resolve().parents[1]
REPO = Path(__file__).resolve().parents[3]
WORKFLOWS = REPO / ".github" / "workflows"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_site_breakage  # noqa: E402
import compat_matrix  # noqa: E402
import patch_budget  # noqa: E402
import release_gate  # noqa: E402
import security_audit  # noqa: E402

EXPECTED_JS_TEST_SUITES: tuple[str, ...] = (
    "boring-core/components/boring/scam/phone/test_phone_scam_detect.js",
    "boring-core/components/boring/translate/test_dom_translator.js",
    "boring-core/components/boring/translate/test_bergamot_bridge.js",
    "boring-core/components/boring/screenshot/test_region_selector.js",
    "boring-core/components/boring/media/test_pip_controls.js",
    "boring-core/components/boring/reader/test_reader_ergonomics.js",
)


class ReleaseGateTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.tree = self.root / "ung-158-107"
        self.src = self.tree / "build" / "src"
        self.out = self.src / "out" / "Default"
        self.out.mkdir(parents=True)
        (self.src / "chrome").mkdir(parents=True)
        (self.src / "chrome" / "VERSION").write_text(
            "MAJOR=158\nMINOR=0\nBUILD=8127\nPATCH=107\n", encoding="utf-8"
        )
        for name, data in (
            ("chrome.exe", b"chrome-exe-v1"),
            ("chrome.dll", b"chrome-dll-v1"),
            ("boring_adblock.dll", b"adblock-dll-v1"),
        ):
            (self.out / name).write_bytes(data)
        self.state_file = self.out / release_gate.STATE_FILENAME
        self.logs_dir = self.root / "logs"

    def test_parse_stages(self):
        self.assertEqual(release_gate.parse_stages(None), list(release_gate.STAGES))
        self.assertEqual(release_gate.parse_stages(["all"]), list(release_gate.STAGES))
        self.assertEqual(
            release_gate.parse_stages(["net,unit", "headless"]),
            ["unit", "headless", "net"],
        )
        with self.assertRaises(ValueError):
            release_gate.parse_stages(["bogus"])

    def test_fingerprint_changes_when_binary_or_git_tree_changes(self):
        with mock.patch.object(
            release_gate, "compute_git_tree_hash", return_value="tree-aaa"
        ):
            fp1 = release_gate.compute_fingerprint(self.out, self.root)
            (self.out / "chrome.dll").write_bytes(b"chrome-dll-v2")
            fp2 = release_gate.compute_fingerprint(self.out, self.root)
        with mock.patch.object(
            release_gate, "compute_git_tree_hash", return_value="tree-bbb"
        ):
            fp3 = release_gate.compute_fingerprint(self.out, self.root)

        self.assertNotEqual(fp1["key"], fp2["key"])
        self.assertNotEqual(fp2["key"], fp3["key"])
        self.assertIsNotNone(fp1["binaries"]["chrome.exe"])
        self.assertIsNotNone(fp1["binaries"]["boring_adblock.dll"])

    def test_no_overlap_between_headless_window_and_net_stages(self):
        plans = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, jobs=10, net_seconds=90
        )
        # Headless explicitly unsets BORING_ALLOW_HEADFUL and uses --jobs 8.
        headless_spec = plans["headless"].commands[0]
        self.assertIn("BORING_ALLOW_HEADFUL", headless_spec.env_overrides)
        self.assertIsNone(headless_spec.env_overrides["BORING_ALLOW_HEADFUL"])
        self.assertIn("--jobs", headless_spec.argv)
        self.assertEqual(
            headless_spec.argv[headless_spec.argv.index("--jobs") + 1], "8"
        )
        env = release_gate.apply_env_overrides(
            {"BORING_ALLOW_HEADFUL": "1"}, headless_spec.env_overrides
        )
        self.assertNotIn("BORING_ALLOW_HEADFUL", env)

        # Window skips 4-net-audit so net runs once.
        window_spec = plans["window"].commands[0]
        self.assertIn("--skip", window_spec.argv)
        self.assertIn("4-net-audit", window_spec.argv)

        # Net runs net_audit.py --all --seconds 90 --jobs 8.
        net_spec = plans["net"].commands[0]
        self.assertIn("--all", net_spec.argv)
        self.assertIn("90", net_spec.argv)
        self.assertIn("--jobs", net_spec.argv)
        self.assertEqual(net_spec.argv[net_spec.argv.index("--jobs") + 1], "8")

    def test_dry_run_prints_plan_without_executing_or_writing_state(self):
        calls: list[str] = []

        def fake_runner(spec, _log):
            calls.append(spec.label)
            return 0

        out_buf = io.StringIO()
        with (
            mock.patch.object(
                release_gate, "compute_git_tree_hash", return_value="tree-dry"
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
                    "all",
                    "--dry-run",
                    "--logs-dir",
                    str(self.logs_dir),
                ],
                runner=fake_runner,
            )

        self.assertEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertFalse(self.state_file.exists())
        printed = out_buf.getvalue()
        self.assertIn("Dry run plan", printed)
        for stage in release_gate.STAGES:
            self.assertIn(f"[{stage}]", printed)

    def test_caching_resumes_skips_and_invalidates_on_binary_change_or_force(self):
        calls: list[str] = []

        def fake_runner(spec, _log):
            calls.append(spec.label)
            return 0

        common_argv = [
            "--tree",
            str(self.tree),
            "--out-dir",
            r"out\Default",
            "--stage",
            "unit,headless,net",
            "--logs-dir",
            str(self.logs_dir),
        ]

        with mock.patch.object(
            release_gate, "compute_git_tree_hash", return_value="tree-v1"
        ):
            # 1. Cold run executes all 3 stages and writes release-gate-state.json.
            with contextlib.redirect_stdout(io.StringIO()):
                rc = release_gate.main(common_argv, runner=fake_runner)
            self.assertEqual(rc, 0)
            self.assertTrue(self.state_file.is_file())
            first_call_count = len(calls)
            self.assertGreater(first_call_count, 0)

            saved = json.loads(self.state_file.read_text(encoding="utf-8"))
            for stage in ("unit", "headless", "net"):
                self.assertEqual(saved["stages"][stage]["status"], "pass")

            # 2. Second run with unchanged binaries + git tree skips every stage.
            calls.clear()
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = release_gate.main(common_argv, runner=fake_runner)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, [])
            self.assertIn("CACHED", out_buf.getvalue())

            # 3. --force ignores cache and re-runs all selected stages.
            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                rc = release_gate.main([*common_argv, "--force"], runner=fake_runner)
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), first_call_count)

            # 4. Changing boring_adblock.dll invalidates cache without --force.
            (self.out / "boring_adblock.dll").write_bytes(b"adblock-dll-v2")
            calls.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                rc = release_gate.main(common_argv, runner=fake_runner)
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), first_call_count)

    def test_failed_stage_is_not_cached_and_earlier_passes_resume(self):
        fail_headless = True
        ran: list[str] = []

        def fake_runner(spec, _log):
            ran.append(spec.label)
            if fail_headless and "smoke_all" in spec.label:
                return 1
            return 0

        argv = [
            "--tree",
            str(self.tree),
            "--out-dir",
            r"out\Default",
            "--stage",
            "unit,headless,net",
            "--logs-dir",
            str(self.logs_dir),
        ]
        with mock.patch.object(
            release_gate, "compute_git_tree_hash", return_value="tree-fail"
        ):
            with contextlib.redirect_stdout(io.StringIO()):
                rc1 = release_gate.main(argv, runner=fake_runner)
            self.assertEqual(rc1, 1)
            self.assertIn("pytest", ran)
            self.assertIn("smoke_all (headless)", ran)
            self.assertNotIn("net_audit", ran)

            # Resume after fixing headless: unit is CACHED, headless & net run.
            fail_headless = False
            ran.clear()
            with contextlib.redirect_stdout(io.StringIO()):
                rc2 = release_gate.main(argv, runner=fake_runner)
            self.assertEqual(rc2, 0)
            self.assertNotIn("pytest", ran)
            self.assertIn("smoke_all (headless)", ran)
            self.assertIn("net_audit", ran)

    def test_look_does_not_auto_trigger_legacy_capture_without_flag(self):
        fake_repo = self.root / "fake-repo"
        look107 = fake_repo / ".workflow" / "scratch" / "r4" / "build" / "look107"
        look107.mkdir(parents=True)
        (look107 / "measure_native.py").write_text("# fake\n", encoding="utf-8")
        (look107 / "pages_look.py").write_text("# fake\n", encoding="utf-8")

        with (
            mock.patch.object(release_gate, "REPO", fake_repo),
            mock.patch.object(release_gate, "HERE", fake_repo / "tools"),
        ):
            self.assertIsNone(release_gate.find_look_dir())
            self.assertEqual(release_gate.find_look_dir(with_capture=True), look107)
            self.assertEqual(release_gate.find_look_dir(str(look107)), look107)

        plans_default = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, look_dir=None
        )
        self.assertEqual(
            [c.label for c in plans_default["look"].commands], ["icon_identity"]
        )

        plans_capture = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, look_dir=look107
        )
        labels = [c.label for c in plans_capture["look"].commands]
        self.assertIn("icon_identity", labels)
        self.assertIn("measure_native", labels)

    def test_execution_waves_layout_and_headful_look_isolation(self):
        plans_default = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, look_dir=None
        )
        waves = release_gate.build_execution_waves(
            list(release_gate.STAGES), plans_default
        )
        self.assertEqual(
            [(w.name, w.lanes) for w in waves],
            [
                ("Wave A", [["unit", "look"], ["headless"]]),
                ("Wave B", [["window"]]),
                ("Wave C", [["net"], ["package"]]),
            ],
        )

        # Single stage runs in a single serial lane.
        single = release_gate.build_execution_waves(["unit"], plans_default)
        self.assertEqual([(w.name, w.lanes) for w in single], [("Wave A", [["unit"]])])

        # --serial flattens every stage into its own wave.
        serial_waves = release_gate.build_execution_waves(
            list(release_gate.STAGES), plans_default, serial=True
        )
        self.assertEqual(
            [w.lanes for w in serial_waves], [[[s]] for s in release_gate.STAGES]
        )

        # When look includes headful capture, it moves out of Wave A into its own serial wave.
        look_dir = self.root / "look107"
        look_dir.mkdir()
        (look_dir / "measure_native.py").write_text("# fake\n", encoding="utf-8")
        plans_capture = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, look_dir=look_dir
        )
        waves_cap = release_gate.build_execution_waves(
            list(release_gate.STAGES), plans_capture
        )
        self.assertEqual(
            [(w.name, w.lanes) for w in waves_cap],
            [
                ("Wave A", [["unit"], ["headless"]]),
                ("Wave B", [["window"]]),
                ("Wave B (look capture)", [["look"]]),
                ("Wave C", [["net"], ["package"]]),
            ],
        )

    def test_parallel_waves_overlap_wave_a_and_wave_c_and_keep_window_exclusive(self):
        import threading
        import time

        # Seed dummy artifacts so package stage completes check_package.
        (self.tree / "build" / "boring_windows_x64.zip").write_bytes(b"zip")
        (self.tree / "build" / "boring_installer_x64.exe").write_bytes(b"exe")

        lock = threading.Lock()
        active_labels: set[str] = set()
        concurrent_pairs: set[frozenset[str]] = set()
        window_saw_peers = False

        def fake_runner(spec, _log):
            nonlocal window_saw_peers
            with lock:
                for other in active_labels:
                    concurrent_pairs.add(frozenset((spec.label, other)))
                if "run_window_pass" in spec.label and active_labels:
                    window_saw_peers = True
                active_labels.add(spec.label)
            time.sleep(0.06)
            with lock:
                if "run_window_pass" in spec.label and len(active_labels) > 1:
                    window_saw_peers = True
                active_labels.discard(spec.label)
            return 0

        with (
            mock.patch.object(
                release_gate, "compute_git_tree_hash", return_value="tree-waves"
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = release_gate.main(
                [
                    "--tree",
                    str(self.tree),
                    "--out-dir",
                    r"out\Default",
                    "--stage",
                    "all",
                    "--logs-dir",
                    str(self.logs_dir),
                ],
                runner=fake_runner,
            )

        self.assertEqual(rc, 0)
        self.assertFalse(window_saw_peers)
        # Wave A overlapped unit/look with headless.
        self.assertTrue(
            any("smoke_all (headless)" in pair for pair in concurrent_pairs),
            concurrent_pairs,
        )
        # Wave C overlapped net with package.
        self.assertTrue(
            any("net_audit" in pair for pair in concurrent_pairs),
            concurrent_pairs,
        )
        saved = json.loads(self.state_file.read_text(encoding="utf-8"))
        for stage in release_gate.STAGES:
            self.assertEqual(saved["stages"][stage]["status"], "pass")

    def test_unit_stage_wires_patch_budget_and_security_audit(self):
        plans = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, jobs=8, net_seconds=90
        )
        unit_cmds = plans["unit"].commands
        self.assertEqual(
            [c.label for c in unit_cmds],
            ["check_connections", "patch_budget", "security_audit", "pytest"],
        )

        by_label = {c.label: c for c in unit_cmds}

        budget_spec = by_label["patch_budget"]
        self.assertEqual(Path(budget_spec.argv[1]).name, "patch_budget.py")
        self.assertEqual(budget_spec.argv[2:], ["--check"])
        self.assertEqual(budget_spec.cwd, release_gate.REPO)
        parsed_budget = patch_budget.build_parser().parse_args(budget_spec.argv[2:])
        self.assertTrue(parsed_budget.check)

        audit_spec = by_label["security_audit"]
        self.assertEqual(Path(audit_spec.argv[1]).name, "security_audit.py")
        self.assertEqual(audit_spec.cwd, release_gate.REPO)
        self.assertNotIn("--strict", audit_spec.argv)
        parsed_audit = security_audit.build_parser().parse_args(audit_spec.argv[2:])
        self.assertEqual(parsed_audit.out_dir, self.out)
        self.assertEqual(parsed_audit.repo, release_gate.REPO)
        self.assertEqual(
            parsed_audit.json_out, str(self.logs_dir / "security-audit.json")
        )
        self.assertEqual(parsed_audit.markdown_out, "-")
        self.assertFalse(parsed_audit.strict)

    def test_headless_stage_wires_compat_matrix_and_site_breakage_strictly_headless(
        self,
    ):
        plans = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, jobs=8, net_seconds=90
        )
        headless_cmds = plans["headless"].commands
        self.assertEqual(
            [c.label for c in headless_cmds],
            [
                "smoke_all (headless)",
                "compat_matrix (headless)",
                "check_site_breakage (headless)",
            ],
        )
        self.assertFalse(release_gate._stage_uses_headful(plans["headless"]))

        # Every headless command must strip BORING_ALLOW_HEADFUL using its own env copy.
        env_ids = set()
        for spec in headless_cmds:
            with self.subTest(command=spec.label):
                self.assertIn("BORING_ALLOW_HEADFUL", spec.env_overrides)
                self.assertIsNone(spec.env_overrides["BORING_ALLOW_HEADFUL"])
                applied = release_gate.apply_env_overrides(
                    {"BORING_ALLOW_HEADFUL": "1"}, spec.env_overrides
                )
                self.assertNotIn("BORING_ALLOW_HEADFUL", applied)
                env_ids.add(id(spec.env_overrides))
        self.assertEqual(len(env_ids), len(headless_cmds))

        by_label = {c.label: c for c in headless_cmds}

        compat_spec = by_label["compat_matrix (headless)"]
        self.assertEqual(Path(compat_spec.argv[1]).name, "compat_matrix.py")
        self.assertNotIn("--headful", compat_spec.argv)
        self.assertNotIn("--no-headless", compat_spec.argv)
        parsed_compat = compat_matrix.parse_args(compat_spec.argv[2:])
        self.assertEqual(Path(parsed_compat.browser), self.out / "chrome.exe")
        self.assertEqual(parsed_compat.json_out, self.logs_dir / "compat-matrix.json")
        self.assertEqual(parsed_compat.md_out, self.logs_dir / "compat-matrix.md")

        breakage_spec = by_label["check_site_breakage (headless)"]
        self.assertEqual(Path(breakage_spec.argv[1]).name, "check_site_breakage.py")
        self.assertIn("--headless", breakage_spec.argv)
        self.assertNotIn("--headful", breakage_spec.argv)
        self.assertNotIn("--no-headless", breakage_spec.argv)
        parsed_breakage = check_site_breakage.parse_args(breakage_spec.argv[2:])
        self.assertTrue(parsed_breakage.headless)
        self.assertFalse(parsed_breakage.headful)
        self.assertFalse(parsed_breakage.no_headless)
        self.assertEqual(Path(parsed_breakage.browser), self.out / "chrome.exe")
        self.assertEqual(parsed_breakage.json_out, self.logs_dir / "site-breakage.json")
        self.assertEqual(parsed_breakage.md_out, self.logs_dir / "site-breakage.md")

    def test_dry_run_displays_all_new_gate_commands(self):
        out_buf = io.StringIO()
        with (
            mock.patch.object(
                release_gate, "compute_git_tree_hash", return_value="tree-dry-new"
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
                    "all",
                    "--dry-run",
                    "--logs-dir",
                    str(self.logs_dir),
                ],
                runner=lambda _s, _l: 99,
            )
        self.assertEqual(rc, 0)
        printed = out_buf.getvalue()
        for expected in (
            "(patch_budget)",
            "patch_budget.py --check",
            "(security_audit)",
            "security_audit.py --out-dir",
            "(compat_matrix (headless))",
            "compat_matrix.py --browser",
            "(check_site_breakage (headless))",
            "check_site_breakage.py --headless --browser",
        ):
            self.assertIn(expected, printed)

    def test_new_unit_gate_failures_propagate_short_circuit_and_resume(self):
        cases = (
            ("patch_budget", ["security_audit", "pytest"]),
            ("security_audit", ["pytest"]),
        )
        for failing_label, skipped_after in cases:
            with self.subTest(failing_gate=failing_label):
                state_path = self.root / f"state-{failing_label}.json"
                fail_state = {"fail": True}
                ran: list[str] = []

                def fake_runner(
                    spec,
                    _log,
                    *,
                    target=failing_label,
                    log=ran,
                    flag=fail_state,
                ):
                    log.append(spec.label)
                    if flag["fail"] and spec.label == target:
                        return 1
                    return 0

                argv = [
                    "--tree",
                    str(self.tree),
                    "--out-dir",
                    r"out\Default",
                    "--stage",
                    "unit,net",
                    "--state-file",
                    str(state_path),
                    "--logs-dir",
                    str(self.logs_dir / failing_label),
                ]
                with mock.patch.object(
                    release_gate, "compute_git_tree_hash", return_value="tree-unit-fail"
                ):
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc1 = release_gate.main(argv, runner=fake_runner)
                    self.assertEqual(rc1, 1)
                    self.assertIn("check_connections", ran)
                    self.assertIn(failing_label, ran)
                    for skipped in skipped_after:
                        self.assertNotIn(skipped, ran)
                    self.assertNotIn("net_audit", ran)

                    saved1 = json.loads(state_path.read_text(encoding="utf-8"))
                    self.assertEqual(saved1["stages"]["unit"]["status"], "fail")
                    self.assertEqual(saved1["stages"]["unit"]["exit_code"], 1)
                    self.assertNotIn("net", saved1["stages"])

                    # Fixing the failing gate re-runs unit cleanly and proceeds to net.
                    fail_state["fail"] = False
                    ran.clear()
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc2 = release_gate.main(argv, runner=fake_runner)
                    self.assertEqual(rc2, 0)
                    self.assertEqual(
                        ran,
                        [
                            "check_connections",
                            "patch_budget",
                            "security_audit",
                            "pytest",
                            "net_audit",
                        ],
                    )
                    saved2 = json.loads(state_path.read_text(encoding="utf-8"))
                    self.assertEqual(saved2["stages"]["unit"]["status"], "pass")
                    self.assertEqual(saved2["stages"]["net"]["status"], "pass")

    def test_new_headless_gate_failures_propagate_and_preserve_unit_cache(self):
        cases = (
            ("compat_matrix (headless)", ["check_site_breakage (headless)"]),
            ("check_site_breakage (headless)", []),
        )
        for idx, (failing_label, skipped_after) in enumerate(cases):
            with self.subTest(failing_gate=failing_label):
                state_path = self.root / f"state-headless-{idx}.json"
                fail_state = {"fail": True}
                ran: list[str] = []

                def fake_runner(
                    spec,
                    _log,
                    *,
                    target=failing_label,
                    log=ran,
                    flag=fail_state,
                ):
                    log.append(spec.label)
                    if flag["fail"] and spec.label == target:
                        return 1
                    return 0

                argv = [
                    "--tree",
                    str(self.tree),
                    "--out-dir",
                    r"out\Default",
                    "--stage",
                    "unit,headless,net",
                    "--state-file",
                    str(state_path),
                    "--logs-dir",
                    str(self.logs_dir / f"headless-{idx}"),
                ]
                with mock.patch.object(
                    release_gate, "compute_git_tree_hash", return_value="tree-hl-fail"
                ):
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc1 = release_gate.main(argv, runner=fake_runner)
                    self.assertEqual(rc1, 1)
                    self.assertIn("patch_budget", ran)
                    self.assertIn("security_audit", ran)
                    self.assertIn("smoke_all (headless)", ran)
                    self.assertIn(failing_label, ran)
                    for skipped in skipped_after:
                        self.assertNotIn(skipped, ran)
                    self.assertNotIn("net_audit", ran)

                    saved1 = json.loads(state_path.read_text(encoding="utf-8"))
                    self.assertEqual(saved1["stages"]["unit"]["status"], "pass")
                    self.assertEqual(saved1["stages"]["headless"]["status"], "fail")
                    self.assertNotIn("net", saved1["stages"])

                    # Resuming skips cached unit and runs all headless gates + net.
                    fail_state["fail"] = False
                    ran.clear()
                    with contextlib.redirect_stdout(io.StringIO()):
                        rc2 = release_gate.main(argv, runner=fake_runner)
                    self.assertEqual(rc2, 0)
                    self.assertNotIn("patch_budget", ran)
                    self.assertNotIn("security_audit", ran)
                    self.assertNotIn("pytest", ran)
                    self.assertEqual(
                        ran,
                        [
                            "smoke_all (headless)",
                            "compat_matrix (headless)",
                            "check_site_breakage (headless)",
                            "net_audit",
                        ],
                    )
                    saved2 = json.loads(state_path.read_text(encoding="utf-8"))
                    self.assertEqual(saved2["stages"]["headless"]["status"], "pass")
                    self.assertEqual(saved2["stages"]["net"]["status"], "pass")

    def test_keep_going_runs_other_waves_after_security_audit_failure(self):
        ran: list[str] = []

        def fake_runner(spec, _log):
            ran.append(spec.label)
            return 1 if spec.label == "security_audit" else 0

        argv = [
            "--tree",
            str(self.tree),
            "--out-dir",
            r"out\Default",
            "--stage",
            "unit,headless,net",
            "--keep-going",
            "--logs-dir",
            str(self.logs_dir),
        ]
        with (
            mock.patch.object(
                release_gate, "compute_git_tree_hash", return_value="tree-kg"
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = release_gate.main(argv, runner=fake_runner)

        self.assertEqual(rc, 1)
        self.assertIn("security_audit", ran)
        self.assertNotIn("pytest", ran)
        self.assertIn("compat_matrix (headless)", ran)
        self.assertIn("check_site_breakage (headless)", ran)
        self.assertIn("net_audit", ran)
        saved = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["stages"]["unit"]["status"], "fail")
        self.assertEqual(saved["stages"]["headless"]["status"], "pass")
        self.assertEqual(saved["stages"]["net"]["status"], "pass")


class CIWorkflowContractTest(unittest.TestCase):
    """Offline YAML contract checks for .github/workflows/{tests.yml,lint.yml}."""

    @classmethod
    def _load_workflow(cls, filename: str) -> tuple[str, dict]:
        path = WORKFLOWS / filename
        if not path.is_file():
            raise AssertionError(f"missing workflow file: {path}")
        raw = path.read_text(encoding="utf-8")
        if yaml is None:
            raise unittest.SkipTest("PyYAML is required for YAML contract validation")
        parsed = yaml.safe_load(raw)
        if not isinstance(parsed, dict):
            raise AssertionError(f"workflow {filename} did not parse to a YAML mapping")
        return raw, parsed

    @staticmethod
    def _step_runs(job: dict) -> list[str]:
        return [
            step["run"]
            for step in job.get("steps", [])
            if isinstance(step, dict) and isinstance(step.get("run"), str)
        ]

    def test_workflows_parse_cleanly_and_keep_least_privilege_permissions(self):
        for filename in ("tests.yml", "lint.yml"):
            with self.subTest(workflow=filename):
                raw, doc = self._load_workflow(filename)
                self.assertNotIn("\u2014", raw)
                self.assertIn("name", doc)
                # PyYAML (YAML 1.1) parses unquoted `on:` as boolean True.
                triggers = doc.get("on") if "on" in doc else doc.get(True)
                self.assertIsInstance(triggers, dict)
                for event in ("push", "pull_request", "workflow_dispatch"):
                    self.assertIn(event, triggers)

                self.assertEqual(doc.get("permissions"), {"contents": "read"})
                jobs = doc.get("jobs", {})
                self.assertIsInstance(jobs, dict)
                self.assertTrue(jobs)
                for job_id, job in jobs.items():
                    with self.subTest(job=job_id):
                        job_perms = job.get("permissions")
                        if job_perms is not None:
                            self.assertIsInstance(job_perms, dict)
                            for scope, level in job_perms.items():
                                self.assertNotEqual(
                                    level,
                                    "write",
                                    f"{filename}:{job_id} must not grant {scope}: write",
                                )

    def test_tests_workflow_wires_budget_security_js_rust_and_go_gates(self):
        _, doc = self._load_workflow("tests.yml")
        jobs = doc["jobs"]

        # 1. Windows tools job: connections + patch budget + strict security audit + pytest.
        tools = jobs["tools"]
        self.assertEqual(tools["strategy"]["matrix"]["os"], ["windows-latest"])
        tools_runs = self._step_runs(tools)
        tools_joined = "\n".join(tools_runs)
        self.assertIn("pytest", tools_joined)
        self.assertIn("pytest-xdist", tools_joined)
        self.assertIn("pyyaml", tools_joined)
        self.assertIn("python boring-core/tools/check_connections.py", tools_joined)
        self.assertIn("python boring-core/tools/patch_budget.py --check", tools_joined)
        self.assertIn(
            "python boring-core/tools/security_audit.py --repo . --strict",
            tools_joined,
        )
        self.assertIn("pytest -n auto boring-core/tools/tests -v", tools_joined)

        # 2. Dedicated Node.js job covering all 6 isolated-world test suites.
        js_job = jobs["js"]
        self.assertEqual(js_job["runs-on"], "ubuntu-latest")
        uses = [
            step.get("uses", "")
            for step in js_job.get("steps", [])
            if isinstance(step, dict)
        ]
        self.assertTrue(
            any(u.startswith("actions/setup-node@") for u in uses),
            f"expected actions/setup-node in js job steps: {uses}",
        )
        js_runs = "\n".join(self._step_runs(js_job))
        self.assertIn("node --test", js_runs)
        for rel_suite in EXPECTED_JS_TEST_SUITES:
            with self.subTest(js_suite=rel_suite):
                self.assertIn(rel_suite, js_runs)
                self.assertTrue(
                    (REPO / rel_suite).is_file(),
                    f"referenced JS test suite missing on disk: {rel_suite}",
                )

        # 3. Rust engine test job preserved on ubuntu-latest with --locked.
        rust_job = jobs["rust"]
        self.assertEqual(rust_job["runs-on"], "ubuntu-latest")
        self.assertEqual(
            rust_job["defaults"]["run"]["working-directory"], "boring-core/rust"
        )
        self.assertIn("cargo test --locked", "\n".join(self._step_runs(rust_job)))

        # 4. Go sync-server job on ubuntu-latest and windows-latest with vet + -race.
        go_job = jobs["go"]
        self.assertEqual(go_job["defaults"]["run"]["working-directory"], "sync-server")
        go_matrix_os = go_job["strategy"]["matrix"]["os"]
        self.assertIn("ubuntu-latest", go_matrix_os)
        self.assertIn("windows-latest", go_matrix_os)
        go_runs = "\n".join(self._step_runs(go_job))
        self.assertIn("go vet ./...", go_runs)
        self.assertIn("go test -race -count=1 ./...", go_runs)
        race_steps = [
            s
            for s in go_job.get("steps", [])
            if isinstance(s, dict)
            and isinstance(s.get("run"), str)
            and "go test -race -count=1 ./..." in s["run"]
        ]
        self.assertEqual(len(race_steps), 1)
        self.assertEqual(race_steps[0].get("env", {}).get("CGO_ENABLED"), "1")

    def test_lint_workflow_wires_policy_gates_go_vet_and_preserves_linters(self):
        _, doc = self._load_workflow("lint.yml")
        jobs = doc["jobs"]

        # Existing pinned linters preserved on ubuntu-latest.
        self.assertEqual(jobs["cpp"]["runs-on"], "ubuntu-latest")
        self.assertIn("clang-format==23.1.0", "\n".join(self._step_runs(jobs["cpp"])))

        self.assertEqual(jobs["rust"]["runs-on"], "ubuntu-latest")
        rust_runs = "\n".join(self._step_runs(jobs["rust"]))
        self.assertIn("cargo fmt --check", rust_runs)
        self.assertIn("cargo clippy --all-targets -- -D warnings", rust_runs)

        go_job = jobs["go"]
        self.assertEqual(go_job["runs-on"], "ubuntu-latest")
        self.assertIn("go vet ./...", "\n".join(self._step_runs(go_job)))
        go_uses = [
            step.get("uses", "")
            for step in go_job.get("steps", [])
            if isinstance(step, dict)
        ]
        self.assertTrue(
            any(u.startswith("golangci/golangci-lint-action@") for u in go_uses)
        )

        py_job = jobs["python"]
        self.assertEqual(py_job["runs-on"], "ubuntu-latest")
        py_runs = "\n".join(self._step_runs(py_job))
        self.assertIn("ruff==0.16.5", py_runs)
        self.assertIn("ruff format --check .", py_runs)
        self.assertIn("ruff check .", py_runs)

        # Policy gate job enforces patch budget ceiling + strict security audit.
        policy = jobs["policy"]
        self.assertEqual(policy["runs-on"], "ubuntu-latest")
        policy_runs = "\n".join(self._step_runs(policy))
        self.assertIn("python boring-core/tools/patch_budget.py --check", policy_runs)
        self.assertIn(
            "python boring-core/tools/security_audit.py --repo . --strict",
            policy_runs,
        )


if __name__ == "__main__":
    unittest.main()
