#!/usr/bin/env python3
"""Tests for run_window_pass.py coverage and internal deduplication."""

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import run_window_pass  # noqa: E402
import smoke_all  # noqa: E402

OUT = Path("E:/tmp/r4-window-pass-unit-test")


class WindowPassDeduplicationAndCoverageTest(unittest.TestCase):
    def setUp(self):
        self.steps = run_window_pass.build_steps(OUT, 90)
        self.by_id = {s.id: s for s in self.steps}

    def test_colours_headful_step_is_present_and_in_argparse_tools(self):
        self.assertIn("3b-colours", self.by_id)
        step = self.by_id["3b-colours"]
        self.assertEqual(len(step.commands), 1)
        self.assertEqual(Path(step.commands[0][0]).name, "smoke_colours.py")
        self.assertIn("--captures", step.commands[0])
        self.assertIn("smoke_colours.py", run_window_pass.ARGPARSE_TOOLS)

    def test_redundant_app_menu_step_removed_while_light_dark_and_height_kept(self):
        self.assertNotIn("1e-app-menu", self.by_id)
        self.assertIn("1l-app-menu-finish", self.by_id)
        cmds = self.by_id["1l-app-menu-finish"].commands
        self.assertEqual(len(cmds), 2)
        self.assertEqual(Path(cmds[0][0]).name, "smoke_app_menu.py")
        self.assertNotIn("--dark", cmds[0])
        self.assertEqual(Path(cmds[1][0]).name, "smoke_app_menu.py")
        self.assertIn("--dark", cmds[1])

        # capture_app_menu.py (--expect-height 667) remains in 5d-app-menu for both themes.
        self.assertIn("5d-app-menu", self.by_id)
        cap_cmds = self.by_id["5d-app-menu"].commands
        self.assertEqual(len(cap_cmds), 2)
        for cmd in cap_cmds:
            self.assertEqual(Path(cmd[0]).name, "capture_app_menu.py")
            self.assertIn("--expect-height", cmd)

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


if __name__ == "__main__":
    unittest.main()
