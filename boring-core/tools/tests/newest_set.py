"""Which copy of a patch the next build gets.

A Chromium version's own copies live in patches/<major>/, and what is not
there comes from patches/. The tests read the newest set, so a port to a
newer Chromium is what they check without anyone editing them. TREE is the
source tree that goes with the set; a test that reads it skips without one.
"""

import os
import sys
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
TOOLS = CORE / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import build_config  # noqa: E402

PATCHES = CORE / "patches"
NEWEST = max((p.name for p in PATCHES.iterdir() if p.name.isdigit()), key=int)
SET = PATCHES / NEWEST


def _default_tree():
    """Source tree matching NEWEST from UPSTREAM_VERSION '# tree'."""
    version_file = CORE / "UPSTREAM_VERSION"
    try:
        _, _, major, tree = build_config.parse_upstream_version(version_file)
    except build_config.ConfigError:
        return build_config.src_dir(use_env=False)
    if tree and major == NEWEST:
        return Path(build_config.join_tree(tree, "build", "src"))
    return build_config.src_dir(use_env=False)


TREE = Path(os.environ.get("BORING_SRC") or _default_tree())


def patch(name):
    """The newest set's copy of a patch, or the shared one."""
    return SET / name if (SET / name).exists() else PATCHES / name
