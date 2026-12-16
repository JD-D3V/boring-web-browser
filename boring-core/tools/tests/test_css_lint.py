"""Every stylesheet the series changes passes Chromium's own style check.

The check is a build step (lint_css in ui/webui/resources/tools/
build_webui.gni), so ninja stops at a stylesheet that fails it. Here the
newest series goes onto Chromium's originals in a scratch folder, and the
tree's own stylelint reads what comes out. Skips without the tree or its
originals.
"""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from newest_set import PATCHES, TREE, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pristine  # noqa: E402

NODE = TREE / "third_party/node/win/node.exe"
STYLELINT = TREE / "third_party/node/node_modules/stylelint/bin/stylelint.mjs"
CONFIG = TREE / "ui/webui/resources/tools/stylelint.config_base.mjs"
PREPROCESS = TREE / "tools/grit/preprocess_if_expr.py"
STORE = Path(pristine.store_for(str(TREE)))
# What the build hands the preprocessor, as far as a stylesheet asks it.
DEFINES = ("_google_chrome=false", "toolkit_views=true", "is_official_build=true")


def stylesheets(text):
    """(path, the patch makes it) for every .css in a patch."""
    lines = text.splitlines()
    return [
        (line[6:].strip(), lines[i - 1].strip() == "--- /dev/null")
        for i, line in enumerate(lines)
        if line.startswith("+++ b/") and line.strip().endswith(".css")
    ]


def patched(into):
    """Puts every stylesheet of the series into a folder, as the build gets it."""
    names = (PATCHES / "series").read_text(encoding="utf-8").splitlines()
    found = set()
    env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(into.parent))
    for name in (n.strip() for n in names if n.strip() and not n.startswith("#")):
        sheets = stylesheets(patch(name).read_text(encoding="utf-8"))
        for rel, made in sheets:
            if rel not in found and not made:
                kept = STORE / rel if (STORE / rel).exists() else TREE / rel
                (into / rel).parent.mkdir(parents=True, exist_ok=True)
                (into / rel).write_bytes(kept.read_bytes().replace(b"\r\n", b"\n"))
            found.add(rel)
        if sheets:
            done = subprocess.run(
                ["git", "apply", "--whitespace=nowarn", "--include=*.css", patch(name)],
                cwd=into,
                env=env,
                capture_output=True,
                text=True,
            )
            if done.returncode:
                raise AssertionError(f"{name} does not apply: {done.stderr}")
    return sorted(found)


def lint(folder, sheets):
    """Chromium's check on files of a folder, the <if expr> blocks worked out
    for Windows as the build does it. Returns what stylelint says."""
    # -B: no bytecode in the source tree.
    worked = subprocess.run(
        [sys.executable, "-B", PREPROCESS, "--in-folder", folder]
        + ["--out-folder", folder / "out", "-t", "win32", "-E", "gen"]
        + [arg for define in DEFINES for arg in ("-D", define)]
        + ["--in-files", *sheets],
        cwd=folder,
        capture_output=True,
        text=True,
    )
    if worked.returncode:
        raise AssertionError(worked.stderr)
    return subprocess.run(
        [NODE, STYLELINT, "--no-color", "--config", CONFIG, *sheets],
        cwd=folder / "out",
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


@unittest.skipUnless(
    all(p.exists() for p in (NODE, STYLELINT, CONFIG, PREPROCESS, STORE)),
    "needs the Chromium tree of the newest patch set and its originals",
)
class CssLintTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.folder = Path(scratch.name).resolve() / "src"
        self.folder.mkdir()

    def test_the_series_passes_chromiums_style_check(self):
        sheets = patched(self.folder)
        self.assertGreater(len(sheets), 20)
        said = lint(self.folder, sheets)
        self.assertEqual(said.returncode, 0, said.stdout + said.stderr)

    def test_the_check_sees_a_second_rule_for_the_same_selector(self):
        # One rule in an <if expr> block and one outside it: what stopped the
        # Languages page (ui-align-settings.patch).
        (self.folder / "a.css").write_text(
            '.a {\n  color: red;\n}\n\n<if expr="is_win">\n.a {\n  top: 0;\n}\n</if>\n',
            encoding="utf-8",
        )
        said = lint(self.folder, ["a.css"])
        self.assertNotEqual(said.returncode, 0)
        self.assertIn("no-duplicate-selectors", said.stdout + said.stderr)


if __name__ == "__main__":
    unittest.main()
