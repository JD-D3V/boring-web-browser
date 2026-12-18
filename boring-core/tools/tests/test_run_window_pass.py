#!/usr/bin/env python3
"""Tests for run_window_pass.py coverage and internal deduplication."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import run_window_pass  # noqa: E402
import smoke_all  # noqa: E402
import smoke_apps_rows  # noqa: E402
import smoke_colours  # noqa: E402
import smoke_takeover  # noqa: E402

OUT = Path("E:/tmp/r4-window-pass-unit-test")


class WindowPassDeduplicationAndCoverageTest(unittest.TestCase):
    def setUp(self):
        self.steps = run_window_pass.build_steps(OUT, 90)
        self.by_id = {s.id: s for s in self.steps}

    def test_hybrid_steps_pass_headful_only_and_are_in_argparse_tools(self):
        for step_id, script_name in (
            ("2-takeover", "smoke_takeover.py"),
            ("3-apps-rows", "smoke_apps_rows.py"),
            ("3b-colours", "smoke_colours.py"),
        ):
            with self.subTest(step_id):
                self.assertIn(step_id, self.by_id)
                step = self.by_id[step_id]
                self.assertEqual(len(step.commands), 1)
                self.assertEqual(Path(step.commands[0][0]).name, script_name)
                self.assertIn("--headful-only", step.commands[0])
                self.assertIn(script_name, run_window_pass.ARGPARSE_TOOLS)
        self.assertIn("--captures", self.by_id["3b-colours"].commands[0])

    def test_redundant_app_menu_steps_removed_while_light_dark_and_height_kept(self):
        self.assertNotIn("1e-app-menu", self.by_id)
        self.assertNotIn("5d-app-menu", self.by_id)
        self.assertIn("1l-app-menu-finish", self.by_id)
        cmds = self.by_id["1l-app-menu-finish"].commands
        self.assertEqual(len(cmds), 2)
        self.assertEqual(Path(cmds[0][0]).name, "smoke_app_menu.py")
        self.assertNotIn("--dark", cmds[0])
        self.assertIn("--captures", cmds[0])
        self.assertEqual(Path(cmds[1][0]).name, "smoke_app_menu.py")
        self.assertIn("--dark", cmds[1])
        self.assertIn("--captures", cmds[1])

    def test_sweep_skips_sleep_when_no_leftovers(self):
        with (
            mock.patch.object(run_window_pass, "processes_under", return_value=[]),
            mock.patch.object(run_window_pass.subprocess, "run") as run_mock,
            mock.patch.object(run_window_pass.time, "sleep") as sleep_mock,
        ):
            self.assertEqual(run_window_pass.sweep(OUT), 0)
            run_mock.assert_not_called()
            sleep_mock.assert_not_called()

        with (
            mock.patch.object(
                run_window_pass,
                "processes_under",
                return_value=[(4321, r"E:\ung-158-107\chrome.exe")],
            ),
            mock.patch.object(run_window_pass.subprocess, "run") as run_mock,
            mock.patch.object(run_window_pass.time, "sleep") as sleep_mock,
        ):
            self.assertEqual(run_window_pass.sweep(OUT), 1)
            run_mock.assert_called_once()
            sleep_mock.assert_called_once_with(1.0)

    def test_site_panel_merged_with_both_light_and_dark_coverage(self):
        self.assertNotIn("5g-site-panel-dark", self.by_id)
        cmds = self.by_id["1c-site-panel"].commands
        self.assertEqual(len(cmds), 2)
        self.assertEqual(Path(cmds[0][0]).name, "smoke_site_panel.py")
        self.assertNotIn("--dark", cmds[0])
        self.assertIn("--shots", cmds[0])
        self.assertEqual(Path(cmds[1][0]).name, "smoke_site_panel.py")
        self.assertIn("--dark", cmds[1])
        self.assertIn("--shots", cmds[1])

    def test_forget_merged_with_both_light_and_dark_coverage(self):
        self.assertNotIn("5h-forget-dark", self.by_id)
        cmds = self.by_id["1e-forget"].commands
        self.assertEqual(len(cmds), 2)
        self.assertEqual(Path(cmds[0][0]).name, "smoke_forget.py")
        self.assertNotIn("--dark", cmds[0])
        self.assertIn("--shots", cmds[0])
        self.assertEqual(Path(cmds[1][0]).name, "smoke_forget.py")
        self.assertIn("--dark", cmds[1])
        self.assertIn("--shots", cmds[1])

    def test_all_native_and_headful_hybrid_checks_remain_covered(self):
        planned = {Path(argv[0]).name for s in self.steps for argv in s.commands}
        self.assertEqual(smoke_all.NATIVE_CHECKS - planned, set())
        for name in (
            "smoke_takeover.py",
            "smoke_apps_rows.py",
            "smoke_colours.py",
            "net_audit.py",
        ):
            self.assertIn(name, planned)

    def test_ids_are_unique(self):
        ids = [s.id for s in self.steps]
        self.assertEqual(len(ids), len(set(ids)))


class HybridHeadfulOnlyFlagTest(unittest.TestCase):
    def test_headful_only_requires_allow_headful_env(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BORING_ALLOW_HEADFUL", None)
            for mod in (smoke_colours, smoke_takeover, smoke_apps_rows):
                with self.subTest(mod.__name__), self.assertRaises(RuntimeError):
                    mod.main(["--headful-only"])

    def test_smoke_colours_headful_only_skips_headless_subtests(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"BORING_ALLOW_HEADFUL": "1"}),
            mock.patch.object(smoke_colours, "OUT", Path(tmp)),
            mock.patch.object(smoke_colours, "check_look") as m_look,
            mock.patch.object(smoke_colours, "check_accent") as m_accent,
            mock.patch.object(smoke_colours, "check_dusk_always_dark") as m_dusk,
            mock.patch.object(smoke_colours, "check_old_state") as m_old,
            mock.patch.object(smoke_colours, "check_live") as m_live,
            mock.patch.object(smoke_colours, "check_accent_live") as m_accent_live,
            mock.patch.object(
                smoke_colours,
                "check_side_panel",
                side_effect=lambda checks: checks.__setitem__("side", (True, "ok")),
            ) as m_panel,
            mock.patch.object(smoke_colours, "capture") as m_capture,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = smoke_colours.main(["--headful-only", "--captures", tmp])
        self.assertEqual(rc, 0)
        m_look.assert_not_called()
        m_accent.assert_not_called()
        m_dusk.assert_not_called()
        m_old.assert_not_called()
        m_live.assert_not_called()
        m_accent_live.assert_not_called()
        m_panel.assert_called_once()
        self.assertEqual(m_capture.call_count, 6)

    def test_smoke_apps_rows_headful_only_skips_headless_subtests(self):
        with (
            mock.patch.dict(os.environ, {"BORING_ALLOW_HEADFUL": "1"}),
            mock.patch.object(smoke_apps_rows, "_run_headless_checks") as m_headless,
            mock.patch.object(smoke_apps_rows, "native_remove_answers") as m_native,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = smoke_apps_rows.main(["--headful-only"])
        self.assertEqual(rc, 0)
        m_headless.assert_not_called()
        m_native.assert_called_once()

    def test_smoke_takeover_headful_only_skips_headless_subtests(self):
        fake_browser = mock.MagicMock()
        fake_browser.sid = "s1"
        fake_browser.current_url.return_value = smoke_takeover.GET_ME_OUT
        fake_browser.run.side_effect = [
            True,  # Get me out page loads
            "Your computer is fine. Close this tab",  # innerText
            False,  # fullscreen is gone
        ]
        fake_tab = mock.MagicMock()
        fake_tab.handles.return_value = ["h1", "h2"]
        fake_tab.window_state.return_value = "fullscreen"
        fake_tab.take_alert.return_value = None
        fake_srv = mock.MagicMock()
        fake_srv.server_address = ("127.0.0.1", 12345)

        with (
            mock.patch.dict(os.environ, {"BORING_ALLOW_HEADFUL": "1"}),
            mock.patch.object(smoke_takeover, "serve", return_value=fake_srv),
            mock.patch.object(smoke_takeover, "Browser", return_value=fake_browser),
            mock.patch.object(smoke_takeover, "Tab", return_value=fake_tab),
            mock.patch.object(smoke_takeover, "esc_leaves") as m_esc,
            mock.patch.object(smoke_takeover, "check_dialog_loop") as m_dlg,
            mock.patch.object(smoke_takeover, "check_leave_trap") as m_trap,
            mock.patch.object(smoke_takeover, "check_after_trip") as m_after,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = smoke_takeover.main(["--headful-only"])

        self.assertEqual(rc, 0)
        m_esc.assert_not_called()
        m_dlg.assert_not_called()
        m_trap.assert_not_called()
        m_after.assert_called_once()
        # Verify check_after_trip ran with real=True
        self.assertTrue(m_after.call_args.args[4])


if __name__ == "__main__":
    unittest.main()
