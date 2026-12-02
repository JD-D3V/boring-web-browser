"""Which copy of a patch the next build gets.

A Chromium version's own copies live in patches/<major>/, and what is not
there comes from patches/. The tests read the newest set, so a port to a
newer Chromium is what they check without anyone editing them.
"""

from pathlib import Path

PATCHES = Path(__file__).resolve().parents[2] / "patches"
NEWEST = max((p.name for p in PATCHES.iterdir() if p.name.isdigit()), key=int)
SET = PATCHES / NEWEST


def patch(name):
    """The newest set's copy of a patch, or the shared one."""
    return SET / name if (SET / name).exists() else PATCHES / name
