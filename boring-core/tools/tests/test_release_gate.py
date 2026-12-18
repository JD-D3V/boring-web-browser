#!/usr/bin/env python3
"""Unit tests for boring-core/tools/release_gate.py."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import release_gate  # noqa: E402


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
            [w.lanes for w in serial_waves], [[ [s] ] for s in release_gate.STAGES]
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


if __name__ == "__main__":
    unittest.main()
