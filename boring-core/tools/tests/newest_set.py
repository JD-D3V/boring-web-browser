"""Which copy of a patch the next build gets.

A Chromium version's own copies live in patches/<major>/, and what is not
there comes from patches/. The tests read the newest set, so a port to a
newer Chromium is what they check without anyone editing them. TREE is the
source tree that goes with the set; a test that reads it skips without one.
"""

import os
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
PATCHES = CORE / "patches"
NEWEST = max((p.name for p in PATCHES.iterdir() if p.name.isdigit()), key=int)
SET = PATCHES / NEWEST


def _default_tree():
    """Source tree matching NEWEST from UPSTREAM_VERSION '# tree', else 159 default."""
    version_file = CORE / "UPSTREAM_VERSION"
    if version_file.is_file():
        major = None
        tree = None
        for line in version_file.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("# tree "):
                tree = stripped[len("# tree ") :].strip()
            elif stripped and not stripped.startswith("#") and major is None:
                major = stripped.split(".", 1)[0]
        if tree and (major is None or major == NEWEST):
            return Path(tree) / "build" / "src"
    return Path(r"E:\ung-159-58\build\src")


TREE = Path(os.environ.get("BORING_SRC") or _default_tree())


def patch(name):
    """The newest set's copy of a patch, or the shared one."""
    return SET / name if (SET / name).exists() else PATCHES / name
