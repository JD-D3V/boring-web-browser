#!/usr/bin/env python3
"""measure_memory.py without a browser: which processes it counts, how it
adds them up, and that the pages it opens stay on this machine.

Usage:
  python -m unittest boring-core/tools/tests/test_measure_memory.py -v
"""

import sys
import unittest
from pathlib import Path
from unittest import mock

CORE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(CORE / "tools"))


@unittest.skipUnless(sys.platform == "win32", "measure_memory reads Windows processes")
class MeasureMemoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import measure_memory

        cls.mm = measure_memory

    def test_every_process_under_the_browser_is_counted_once(self):
        tree = {1: [2, 3], 2: [4], 3: [], 4: [2]}
        with mock.patch.object(self.mm, "children_of", lambda pid: tree.get(pid, [])):
            self.assertEqual(sorted(self.mm.process_tree(1)), [1, 2, 3, 4])

    def test_the_sums_and_what_could_not_be_read(self):
        mb = self.mm.MB
        memory = {1: (100 * mb, 150 * mb), 2: (50 * mb, 80 * mb), 3: None}
        with (
            mock.patch.object(self.mm, "process_tree", lambda pid: [1, 2, 3]),
            mock.patch.object(self.mm, "memory_of", lambda pid: memory[pid]),
        ):
            got = self.mm.read_memory(1)
        self.assertEqual(
            got,
            {
                "private_working_set_mb": 150.0,
                "private_commit_mb": 230.0,
                "processes": 2,
                "unread": 1,
            },
        )

    def test_without_the_working_set_it_says_so(self):
        mb = self.mm.MB
        with (
            mock.patch.object(self.mm, "process_tree", lambda pid: [1]),
            mock.patch.object(self.mm, "memory_of", lambda pid: (None, 10 * mb)),
        ):
            got = self.mm.read_memory(1)
        self.assertIsNone(got["private_working_set_mb"])
        self.assertEqual(got["private_commit_mb"], 10.0)

    def test_this_process_can_be_read(self):
        import os

        working, commit = self.mm.memory_of(os.getpid())
        self.assertGreater(commit, 0)
        self.assertTrue(working is None or working > 0)

    def test_the_pages_load_nothing_from_elsewhere(self):
        for page in self.mm.PAGES.values():
            self.assertNotIn("http", page)
            self.assertNotIn("src=", page)
        self.assertEqual(set(self.mm.PAGES), set(self.mm.TITLES))
        for path, title in self.mm.TITLES.items():
            self.assertIn(f"<title>{title}</title>", self.mm.PAGES[path])


if __name__ == "__main__":
    unittest.main()
