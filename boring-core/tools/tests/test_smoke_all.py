#!/usr/bin/env python3
"""Tests for smoke_all.py, impact_map.json, and smoke_scam_guards.py safety."""

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import smoke_all  # noqa: E402
import smoke_scam_guards  # noqa: E402


class SmokeAllListsEverythingTest(unittest.TestCase):
    def test_every_smoke_file_is_listed_or_left_out(self):
        on_disk = {p.name for p in TOOLS.glob("smoke_*.py")}
        listed = {script for _, script in smoke_all.CHECKS}
        self.assertEqual(on_disk - listed - set(smoke_all.LEFT_OUT), set())

    def test_every_listed_check_exists(self):
        for _, script in smoke_all.CHECKS:
            self.assertTrue((TOOLS / script).exists(), script)

    def test_no_check_is_listed_twice_or_also_left_out(self):
        scripts = [script for _, script in smoke_all.CHECKS]
        self.assertEqual(len(scripts), len(set(scripts)))
        self.assertEqual(set(scripts) & set(smoke_all.LEFT_OUT), set())

    def test_left_out_files_have_a_reason(self):
        for name, reason in smoke_all.LEFT_OUT.items():
            self.assertTrue(reason.strip(), name)


class HeadlessDefaultAndCliTest(unittest.TestCase):
    def test_default_is_headless_only_and_strips_allow_headful(self):
        args = smoke_all.parse_args([])
        self.assertFalse(args.include_headful)
        self.assertFalse(args.native_only)
        self.assertEqual(smoke_all.effective_jobs(args), 8)

        env = smoke_all.build_child_env(
            Path("E:/tmp/fake-out"),
            None,
            include_headful=False,
            native_only=False,
            base_env={"BORING_ALLOW_HEADFUL": "1", "PATH": "x"},
        )
        self.assertNotIn("BORING_ALLOW_HEADFUL", env)

    def test_include_headful_and_native_only_force_jobs_1_and_preserve_env(self):
        for flag in ("--include-headful", "--native-only"):
            args = smoke_all.parse_args([flag, "--jobs", "8"])
            self.assertEqual(smoke_all.effective_jobs(args), 1)
        args_serial = smoke_all.parse_args(["--serial", "--jobs", "6"])
        self.assertEqual(smoke_all.effective_jobs(args_serial), 1)

        env = smoke_all.build_child_env(
            Path("E:/tmp/fake-out"),
            None,
            include_headful=True,
            native_only=False,
            base_env={"BORING_ALLOW_HEADFUL": "1"},
        )
        self.assertEqual(env.get("BORING_ALLOW_HEADFUL"), "1")

    def test_default_run_skips_native_checks_and_strips_env_for_hybrid_checks(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"BORING_ALLOW_HEADFUL": "1"}),
            mock.patch.object(
                smoke_all,
                "CHECKS",
                [
                    ("native check", "smoke_tabs.py"),
                    ("hybrid check", "smoke_colours.py"),
                    ("headless check", "smoke_scam.py"),
                ],
            ),
            mock.patch.object(smoke_all.subprocess, "run") as run,
        ):
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            rc = smoke_all.main(["--out-dir", tmp, "--serial"])
            self.assertEqual(rc, 0)
            scripts_run = [Path(c.args[0][1]).name for c in run.call_args_list]
            self.assertEqual(scripts_run, ["smoke_colours.py", "smoke_scam.py"])
            for call in run.call_args_list:
                self.assertNotIn("BORING_ALLOW_HEADFUL", call.kwargs["env"])

    def test_include_headful_without_env_reports_blocked_and_returns_1(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {}, clear=False),
            mock.patch.object(
                smoke_all,
                "CHECKS",
                [
                    ("native check", "smoke_tabs.py"),
                    ("headless check", "smoke_scam.py"),
                ],
            ),
            mock.patch.object(smoke_all.subprocess, "run") as run,
        ):
            os.environ.pop("BORING_ALLOW_HEADFUL", None)
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            rc = smoke_all.main(["--include-headful", "--out-dir", tmp])
            self.assertEqual(rc, 1)
            run.assert_called_once()
            self.assertTrue(run.call_args.args[0][1].endswith("smoke_scam.py"))

    def test_only_selector_matches_csv_short_names_and_stems(self):
        picked = smoke_all.select_only_smokes(["scam,smoke_adblock", "sandbox.py"])
        self.assertEqual(
            picked, ["smoke_sandbox.py", "smoke_adblock.py", "smoke_scam.py"]
        )
        with self.assertRaises(ValueError):
            smoke_all.select_only_smokes(["does_not_exist_xyz"])

    def test_failed_only_reads_and_updates_failures_file(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                smoke_all,
                "CHECKS",
                [
                    ("a", "smoke_scam.py"),
                    ("b", "smoke_adblock.py"),
                ],
            ),
            mock.patch.object(smoke_all.subprocess, "run") as run,
        ):
            def side_effect(cmd, **kwargs):
                name = Path(cmd[1]).name
                return mock.Mock(
                    returncode=1 if name == "smoke_adblock.py" else 0,
                    stdout="",
                    stderr="",
                )

            run.side_effect = side_effect
            rc = smoke_all.main(["--out-dir", tmp, "--serial"])
            self.assertEqual(rc, 1)
            failures = smoke_all.load_failures(Path(tmp))
            self.assertEqual(failures, ["smoke_adblock.py"])

            # Now --failed-only runs only smoke_adblock.py; once it passes, list clears.
            run.reset_mock()
            run.side_effect = None
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")
            rc2 = smoke_all.main(["--out-dir", tmp, "--failed-only", "--serial"])
            self.assertEqual(rc2, 0)
            self.assertEqual(
                [Path(c.args[0][1]).name for c in run.call_args_list],
                ["smoke_adblock.py"],
            )
            self.assertEqual(smoke_all.load_failures(Path(tmp)), [])

    def test_parallel_execution_runs_headless_checks_concurrently(self):
        active = 0
        peak = 0
        lock = threading.Lock()

        def fake_run(cmd, **kwargs):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return mock.Mock(returncode=0, stdout="ok", stderr="")

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                smoke_all,
                "CHECKS",
                [
                    ("a", "smoke_scam.py"),
                    ("b", "smoke_adblock.py"),
                    ("c", "smoke_cosmetic.py"),
                    ("d", "smoke_scriptlet.py"),
                ],
            ),
            mock.patch.object(smoke_all.subprocess, "run", side_effect=fake_run),
        ):
            rc = smoke_all.main(["--out-dir", tmp, "--jobs", "4"])
            self.assertEqual(rc, 0)
            self.assertGreaterEqual(peak, 2)

    def test_lpt_scheduling_uses_cold_hints_and_prior_proof_durations(self):
        items = [
            ("fast1", "smoke_scam.py"),
            ("adblock", "smoke_adblock.py"),
            ("fast2", "smoke_about.py"),
            ("colours", "smoke_colours.py"),
            ("layout", "smoke_settings_layout.py"),
            ("phone", "smoke_phone_banner.py"),
            ("lists", "smoke_lists.py"),
            ("cookies", "smoke_cookies.py"),
            ("folder", "smoke_folder_copy.py"),
            ("guards", "smoke_scam_guards.py"),
        ]
        # Cold run: uses DEFAULT_SLOW_HINTS descending, preserving order on ties.
        cold = [s for _, s in smoke_all.schedule_lpt(items)]
        self.assertEqual(
            cold,
            [
                "smoke_phone_banner.py",
                "smoke_colours.py",
                "smoke_settings_layout.py",
                "smoke_lists.py",
                "smoke_folder_copy.py",
                "smoke_cookies.py",
                "smoke_scam_guards.py",
                "smoke_adblock.py",
                "smoke_scam.py",
                "smoke_about.py",
            ],
        )

        # Prior proof-state durations override defaults (even after binary rebuild).
        prior_state = {
            "stamp": {"binaries": {"chrome.exe": "old-sha"}},
            "checks": {
                "headless": {
                    "smoke_about.py": {"seconds": 120.0},
                    "smoke_scam.py": {"seconds": 80.0},
                }
            },
        }
        durations = smoke_all.extract_prior_durations(prior_state, "headless")
        warm = [s for _, s in smoke_all.schedule_lpt(items, durations)]
        self.assertEqual(warm[0], "smoke_about.py")
        self.assertEqual(warm[1], "smoke_phone_banner.py")
        self.assertEqual(warm[4], "smoke_scam.py")


class ProofCacheTest(unittest.TestCase):
    def _seed_binaries(self, out_dir: Path, payload: bytes = b"bin-v1"):
        (out_dir / "chrome.exe").write_bytes(payload)
        (out_dir / "chrome.dll").write_bytes(payload + b"-dll")
        (out_dir / "boring_adblock.dll").write_bytes(payload + b"-ab")

    def test_proof_cache_skips_passed_checks_until_binary_changes_or_force(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                smoke_all,
                "CHECKS",
                [
                    ("scam", "smoke_scam.py"),
                    ("adblock", "smoke_adblock.py"),
                ],
            ),
            mock.patch.object(smoke_all.subprocess, "run") as run,
        ):
            out_dir = Path(tmp)
            self._seed_binaries(out_dir, b"v1")
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")

            # First run executes both and writes proof-state.json.
            self.assertEqual(smoke_all.main(["--out-dir", tmp, "--serial"]), 0)
            self.assertEqual(run.call_count, 2)
            self.assertTrue((out_dir / smoke_all.PROOF_FILE).is_file())

            # Second run with same binaries skips both from cache.
            run.reset_mock()
            self.assertEqual(smoke_all.main(["--out-dir", tmp, "--serial"]), 0)
            self.assertEqual(run.call_count, 0)

            # --force bypasses cache and runs both again.
            self.assertEqual(
                smoke_all.main(["--out-dir", tmp, "--serial", "--force"]), 0
            )
            self.assertEqual(run.call_count, 2)

            # Updating chrome.dll invalidates cache.
            run.reset_mock()
            (out_dir / "chrome.dll").write_bytes(b"v2-relinked")
            self.assertEqual(smoke_all.main(["--out-dir", tmp, "--serial"]), 0)
            self.assertEqual(run.call_count, 2)

    def test_headless_cache_does_not_satisfy_headful_mode(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"BORING_ALLOW_HEADFUL": "1"}),
            mock.patch.object(
                smoke_all, "CHECKS", [("colours", "smoke_colours.py")]
            ),
            mock.patch.object(smoke_all.subprocess, "run") as run,
        ):
            out_dir = Path(tmp)
            self._seed_binaries(out_dir, b"v1")
            run.return_value = mock.Mock(returncode=0, stdout="", stderr="")

            self.assertEqual(smoke_all.main(["--out-dir", tmp, "--serial"]), 0)
            self.assertEqual(run.call_count, 1)

            # Headful mode must NOT treat a headless pass of a hybrid check as cached.
            run.reset_mock()
            self.assertEqual(
                smoke_all.main(["--out-dir", tmp, "--include-headful"]), 0
            )
            self.assertEqual(run.call_count, 1)


class ImpactMapTest(unittest.TestCase):
    def test_impact_map_json_is_valid_and_references_known_smokes(self):
        data = smoke_all.load_impact_map()
        known = {script for _, script in smoke_all.CHECKS}
        self.assertIn("smoke_sandbox.py", data["always_run"])
        for rule in data["mappings"]:
            self.assertTrue("prefix" in rule or "glob" in rule, rule)
            self.assertTrue(rule["smokes"], rule)
            for script in rule["smokes"]:
                self.assertIn(script, known, f"unknown smoke in impact_map.json: {script}")

    def test_changed_selection_targets_affected_smokes_and_keeps_sandbox(self):
        impact = smoke_all.load_impact_map()
        picked = smoke_all.select_changed_smokes(
            ["boring-core/components/boring/reader/reader_mode.cc"], impact
        )
        self.assertEqual(picked, ["smoke_sandbox.py", "smoke_reader.py"])

    def test_changed_selection_direct_smoke_edit_and_fallback_all(self):
        impact = smoke_all.load_impact_map()
        direct = smoke_all.select_changed_smokes(
            ["boring-core/tools/smoke_passwords.py"], impact
        )
        self.assertEqual(direct, ["smoke_sandbox.py", "smoke_passwords.py"])

        core_edit = smoke_all.select_changed_smokes(
            ["boring-core/components/boring/core/boring_prefs.cc"], impact
        )
        self.assertEqual(len(core_edit), len(smoke_all.CHECKS))

        unmapped = smoke_all.select_changed_smokes(
            ["boring-core/components/boring/brand_new_feature/foo.cc"], impact
        )
        self.assertEqual(len(unmapped), len(smoke_all.CHECKS))

    def test_changed_selection_patch_glob_matches_versioned_patches(self):
        impact = smoke_all.load_impact_map()
        picked = smoke_all.select_changed_smokes(
            ["boring-core/patches/158/cui-colours.patch"], impact
        )
        self.assertIn("smoke_sandbox.py", picked)
        self.assertIn("smoke_colours.py", picked)
        self.assertLess(len(picked), 10)


class ScamGuardsClipboardSafetyTest(unittest.TestCase):
    def test_default_remote_page_does_not_touch_real_clipboard(self):
        args = smoke_scam_guards.parse_args([])
        self.assertFalse(args.real_clipboard)

        fake_session = mock.MagicMock()
        fake_session.__enter__.return_value = fake_session
        fake_session.bars.return_value = [smoke_scam_guards.ASK]
        fake_session.saved.return_value = []

        checks = {}
        with (
            mock.patch.object(smoke_scam_guards, "Session", return_value=fake_session),
            mock.patch.object(smoke_scam_guards.time, "sleep"),
            mock.patch.object(smoke_scam_guards, "clipboard_snapshot") as snap,
            mock.patch.object(smoke_scam_guards, "clipboard_restore") as restore,
        ):
            smoke_scam_guards.remote_page(12345, checks, real_clipboard=False)

        snap.assert_not_called()
        restore.assert_not_called()
        fake_session.copy_on.assert_not_called()
        self.assertTrue(checks["not localhost: the question bar shows"])
        self.assertTrue(checks["not localhost: nothing answers the bar"])

    def test_real_clipboard_flag_enables_snapshot_and_restore(self):
        args = smoke_scam_guards.parse_args(["--real-clipboard"])
        self.assertTrue(args.real_clipboard)

        fake_session = mock.MagicMock()
        fake_session.__enter__.return_value = fake_session
        fake_session.bars.return_value = [
            smoke_scam_guards.ASK,
            smoke_scam_guards.NOTICE,
        ]
        fake_session.saved.return_value = []
        fake_session.copies.return_value = []

        checks = {}
        with (
            mock.patch.object(smoke_scam_guards, "Session", return_value=fake_session),
            mock.patch.object(smoke_scam_guards.time, "sleep"),
            mock.patch.object(
                smoke_scam_guards, "clipboard_snapshot", return_value=[]
            ) as snap,
            mock.patch.object(smoke_scam_guards, "clipboard_restore") as restore,
            mock.patch.object(smoke_scam_guards, "steady", return_value=True),
        ):
            smoke_scam_guards.remote_page(12345, checks, real_clipboard=True)

        snap.assert_called_once()
        restore.assert_called_once_with([])
        fake_session.copy_on.assert_called_once_with("exec")
        self.assertTrue(checks["not localhost: the real ClickFix bar shows"])
        self.assertTrue(checks["not localhost: the clipboard switch logs nothing"])


if __name__ == "__main__":
    unittest.main()
