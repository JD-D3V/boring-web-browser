#!/usr/bin/env python3
"""drive.Browser.quit() comes back when the browser and the processes it
started are gone, so a test can remove the profile it used. No browser here:
Python stands in for it.

Usage:
  python -m unittest boring-core/tools/tests/test_drive_quit.py -v
"""

import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import drive  # noqa: E402

CHILD = "import time; time.sleep(60)"
# Starts one process, says its number, and ends when told to.
PARENT = (
    "import subprocess, sys; "
    f"p = subprocess.Popen([sys.executable, '-c', {CHILD!r}], "
    "stdin=-3, stdout=-3, stderr=-3); "  # -3: DEVNULL
    "print(p.pid, flush=True); sys.stdin.read(1)"
)


@unittest.skipUnless(sys.platform == "win32", "Windows processes")
class WaitForExitTests(unittest.TestCase):
    def start(self):
        parent = subprocess.Popen(
            [sys.executable, "-c", PARENT],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(parent.stdout.close)
        self.addCleanup(parent.wait)
        self.addCleanup(parent.kill)
        return parent, int(parent.stdout.readline())

    def tell(self, parent):
        parent.stdin.close()
        parent.wait(30)

    def end(self, pid):
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)

    def test_finds_what_a_process_started(self):
        parent, child = self.start()
        self.addCleanup(self.end, child)
        self.assertIn(child, drive.children_of(parent.pid))
        self.assertNotIn(parent.pid, drive.children_of(parent.pid))
        self.tell(parent)

    def test_comes_back_when_all_of_them_have_ended(self):
        parent, child = self.start()
        began = time.monotonic()
        with drive.wait_for_exit(parent.pid, 30):
            self.tell(parent)
            self.assertIsNotNone(parent.poll())
            subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import os, time; time.sleep(1.5); "
                    f"os.system('taskkill /F /PID {child} >nul 2>&1')",
                ]
            ).wait(30)
        self.assertGreater(time.monotonic() - began, 1.4)
        self.assertLess(time.monotonic() - began, 29)

    def test_gives_up_in_the_end(self):
        parent, child = self.start()
        self.addCleanup(self.end, child)
        began = time.monotonic()
        with drive.wait_for_exit(parent.pid, 1):
            pass
        self.assertGreater(time.monotonic() - began, 0.9)
        self.tell(parent)

    def test_without_a_number_there_is_nothing_to_wait_for(self):
        with drive.wait_for_exit(None):
            pass


if __name__ == "__main__":
    unittest.main()
