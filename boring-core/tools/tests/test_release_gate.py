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
        # Headless explicitly unsets BORING_ALLOW_HEADFUL.
        headless_spec = plans["headless"].commands[0]
        self.assertIn("BORING_ALLOW_HEADFUL", headless_spec.env_overrides)
        self.assertIsNone(headless_spec.env_overrides["BORING_ALLOW_HEADFUL"])
        env = release_gate.apply_env_overrides(
            {"BORING_ALLOW_HEADFUL": "1"}, headless_spec.env_overrides
        )
        self.assertNotIn("BORING_ALLOW_HEADFUL", env)

        # Window skips 4-net-audit so net runs once.
        window_spec = plans["window"].commands[0]
        self.assertIn("--skip", window_spec.argv)
        self.assertIn("4-net-audit", window_spec.argv)

        # Net runs net_audit.py --all --seconds 90.
        net_spec = plans["net"].commands[0]
        self.assertIn("--all", net_spec.argv)
        self.assertIn("90", net_spec.argv)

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


if __name__ == "__main__":
    unittest.main()
