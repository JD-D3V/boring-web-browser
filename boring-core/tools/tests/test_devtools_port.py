"""drive.devtools_port reads DevToolsActivePort the way a busy machine needs.

smoke_all on the .107 build, with the machine at full load: smoke_toolbar
read the file while Chromium renamed it into place, got PermissionError,
stopped, and left its browser running."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import drive  # noqa: E402


class FakeProc:
    def __init__(self, ended=False):
        self.ended = ended
        self.killed = False

    def poll(self):
        return 0 if self.ended else None

    def kill(self):
        self.killed = True


class DevtoolsPortTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(dir=os.environ.get("TMP")))
        self.file = self.dir / "DevToolsActivePort"

    def test_refused_then_half_then_whole(self):
        answers = [
            PermissionError(13, "denied"),
            "",
            "9222\n",
            "9222\n/devtools/browser/x\n",
        ]

        def read_text(self_path, *a, **k):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        with (
            mock.patch.object(Path, "read_text", read_text),
            mock.patch.object(drive.time, "sleep"),
        ):
            got = drive.devtools_port(self.file, FakeProc(), 60)
        self.assertEqual(got, ("9222", "/devtools/browser/x"))
        self.assertEqual(answers, [])

    def test_missing_file_waits(self):
        self.file.write_text("1234\n/devtools/browser/y\n", encoding="utf-8")
        self.assertEqual(
            drive.devtools_port(self.file, FakeProc(), 5),
            ("1234", "/devtools/browser/y"),
        )

    def test_browser_ended_is_killed_and_raises(self):
        proc = FakeProc(ended=True)
        with self.assertRaises(RuntimeError):
            drive.devtools_port(self.file, proc, 60)
        self.assertTrue(proc.killed)

    def test_timeout_kills(self):
        proc = FakeProc()
        with self.assertRaises(RuntimeError):
            drive.devtools_port(self.file, proc, 0)
        self.assertTrue(proc.killed)

    def test_launchers_use_it(self):
        tools = Path(drive.__file__).parent
        for name in (
            "smoke_memory.py",
            "smoke_tabs.py",
            "smoke_session_copies.py",
            "measure_startup.py",
            "measure_memory.py",
        ):
            text = (tools / name).read_text(encoding="utf-8")
            with self.subTest(name):
                self.assertIn("devtools_port(port_file, proc", text)
                self.assertNotIn("port_file.read_text()", text)


if __name__ == "__main__":
    unittest.main()
