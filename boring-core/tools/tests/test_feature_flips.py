"""feature_flips.py reads Blink's runtime features too, and bump.py's flips
record lists every changed default, marking the ones that touch us.

Review of the 158.0.8127.88 to .107 bump: DragThresholdRequiresMouseMovement
went from "stable" to "test" in runtime_enabled_features.json5. The reader
only knew BASE_FEATURE, and the record kept only flips that touch us, so
nothing showed it."""

import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bump  # noqa: E402
import feature_flips  # noqa: E402
from newest_set import TREE  # noqa: E402

JSON5 = """{
  // status: {"Android": "stable", "Win": "experimental"},
  parameters: {
    status: {
      valid_values: ["stable", "experimental", "test"],
    },
  },
  data: [
    {
      // See https://crbug.com/1 { not a brace }
      name: "Plain",
      status: "stable",
    },
    {
      name: "Tested",
      status: "test"
    },
    {
      name: "NoStatus",
    },
    {
      name: "ByPlatform",
      status: {"Android": "stable", "Win": "experimental"},
    },
    {
      name: "ByDefault",
      status: {"Android": "", "default": "stable"},
    },
    {
      name: "BaseOn",
      status: "test",
      base_feature_status: "enabled",
      depends_on: ["Plain"],
    },
    {
      name: "BaseOff",
      status: "stable",
      base_feature_status: "disabled",
    },
  ],
}
"""


def tree_with(text):
    root = tempfile.mkdtemp(dir=os.environ.get("TMP"))
    path = Path(root) / feature_flips.BLINK_JSON5
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")
    return root


class BlinkFeaturesTest(unittest.TestCase):
    def test_states_on_windows(self):
        rows = feature_flips.blink_features(tree_with(JSON5))
        states = {r["name"]: r["state"] for r in rows}
        self.assertEqual(
            states,
            {
                "Plain": "ENABLED",
                "Tested": "DISABLED",
                "NoStatus": "DISABLED",
                "ByPlatform": "DISABLED",
                "ByDefault": "ENABLED",
                "BaseOn": "ENABLED",
                "BaseOff": "DISABLED",
            },
        )
        plain = next(r for r in rows if r["name"] == "Plain")
        self.assertEqual(plain["line"], 11)  # the line with its name
        self.assertEqual(plain["file"], feature_flips.BLINK_JSON5)

    def test_stable_to_test_is_on_to_off(self):
        old = feature_flips.blink_features(tree_with(JSON5))
        new = feature_flips.blink_features(
            tree_with(
                JSON5.replace(
                    'name: "Plain",\n      status: "stable"',
                    'name: "Plain",\n      status: "test"',
                )
            )
        )
        changes = feature_flips.compare(old, new)
        self.assertEqual([r["name"] for r in changes["on_to_off"]], ["Plain"])

    def test_no_file_no_rows(self):
        self.assertEqual(
            feature_flips.blink_features(tempfile.gettempdir() + "/no-such-tree"), []
        )

    def test_comment_strings_kept(self):
        code = feature_flips.json5_code('a: "x // y", // gone\n/* b\n c */ d')
        self.assertIn('"x // y"', code)
        self.assertNotIn("gone", code)
        self.assertEqual(code.count("\n"), 2)

    @unittest.skipUnless(
        (TREE / feature_flips.BLINK_JSON5).exists(), "no source tree (BORING_SRC)"
    )
    def test_real_tree(self):
        states = {
            r["name"]: r["state"] for r in feature_flips.blink_features(str(TREE))
        }
        self.assertGreater(len(states), 1000)
        # The two names feature-defaults.patch keeps off and bump.py called GONE.
        self.assertEqual(states.get("InstallElement"), "ENABLED")
        self.assertEqual(states.get("WebAppInstallation"), "ENABLED")
        self.assertIn("DragThresholdRequiresMouseMovement", states)


class FlipsRecordTest(unittest.TestCase):
    def run_flips(self, changes):
        out = Path(tempfile.mkdtemp(dir=os.environ.get("TMP")))
        ours = ["chrome/browser/ui/views/frame/browser_view.cc"]
        src = out / "src"
        f = src / ours[0]
        f.parent.mkdir(parents=True)
        f.write_text(
            "if (base::FeatureList::IsEnabled(kUsedByUs)) {}\n", encoding="utf-8"
        )
        self_ = types.SimpleNamespace(
            prev_src=out / "old",
            src=src,
            dir=out,
            set="158",
            our_files=lambda: ours,
        )
        with (
            mock.patch.object(feature_flips, "run", return_value=([], None, "")),
            mock.patch.object(feature_flips, "compare", return_value=changes),
        ):
            summary = bump.Bump.do_flips(self_)
        return summary, (out / "flips.txt").read_text(encoding="utf-8")

    def row(self, name, file="cc/base/features.cc"):
        return {"name": name, "ident": "k" + name, "file": file, "line": 7}

    def test_every_flip_is_written_and_ours_marked(self):
        changes = {
            "off_to_on": [self.row("UsedByUs")],
            "on_to_off": [
                self.row("SendEarlyFinalBeginMainFrame"),
                self.row(
                    "DragThresholdRequiresMouseMovement", feature_flips.BLINK_JSON5
                ),
            ],
            "new_on": [self.row("PaymentHandlerPageInfoThemeColor")],
            "new_off": [self.row("GlicBrowserCommandFallback")],
            "removed": [],
        }
        summary, text = self.run_flips(changes)
        self.assertIn("5 flips, 1 touch", summary)
        lines = text.splitlines()
        for name in (
            "UsedByUs",
            "SendEarlyFinalBeginMainFrame",
            "DragThresholdRequiresMouseMovement",
            "PaymentHandlerPageInfoThemeColor",
            "GlicBrowserCommandFallback",
        ):
            self.assertTrue([x for x in lines if f" {name} " in x], name)
        used = next(x for x in lines if " UsedByUs " in x)
        self.assertIn(
            "TOUCHES US: used in chrome/browser/ui/views/frame/browser_view.cc", used
        )
        drag = next(x for x in lines if "DragThreshold" in x)
        self.assertTrue(drag.startswith("on_to_off"))
        self.assertNotIn("TOUCHES US", drag)

    def test_flip_touches(self):
        row = self.row("Thing", "chrome/browser/ui/thing.cc")
        self.assertEqual(bump.flip_touches(row, {}, set()), ["defined in UI code"])
        row = self.row("Thing", "net/base/x.cc")
        self.assertEqual(bump.flip_touches(row, {"a.cc": "kThingy"}, set()), [])
        self.assertEqual(
            bump.flip_touches(row, {"a.cc": "kThing)"}, {"net/base"}),
            ["defined next to a file we patch", "used in a.cc"],
        )


if __name__ == "__main__":
    unittest.main()
