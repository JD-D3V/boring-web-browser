#!/usr/bin/env python3
"""The wait the smoke tests share (smoke_local.wait_for) looks more than once.

It used to poll inside the page with eval. The browser's own pages refuse
eval from a timer, so on chrome://boring-protection only the first look
counted: a wait for a list still loading sat out its timeout and said it had
never loaded, and the smoke failed or passed by how quick the machine was.

Usage: python -m unittest tools.tests.test_wait_for (from boring-core)
"""

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import smoke_local  # noqa: E402

CONDITION = "document.getElementById('ads-state').textContent === 'On'"


class Page:
    """Answers each look in turn, the last answer again and again. It has no
    run_async, so a wait that leaves a script in the page fails here."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.scripts = []

    def run(self, script, args=None):
        self.scripts.append(script)
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


class WaitFor(unittest.TestCase):
    def test_a_page_that_gets_there_later_is_seen(self):
        page = Page(False, False, True)
        self.assertIs(smoke_local.wait_for(page, CONDITION, 10000), True)
        self.assertEqual(len(page.scripts), 3)

    def test_a_page_that_never_gets_there_is_false_at_the_timeout(self):
        page = Page(False)
        self.assertIs(smoke_local.wait_for(page, CONDITION, 250), False)
        self.assertGreater(len(page.scripts), 1)

    def test_the_condition_is_in_the_script_and_not_given_to_eval(self):
        page = Page(True)
        smoke_local.wait_for(page, CONDITION, 250)
        (script,) = page.scripts
        self.assertIn(f"return !!({CONDITION});", script)
        self.assertNotIn("eval", script)
        # An element that is not there yet throws, which is "not yet".
        self.assertIn("catch (e) { return false; }", script)


if __name__ == "__main__":
    unittest.main()
