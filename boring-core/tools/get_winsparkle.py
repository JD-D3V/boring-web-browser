#!/usr/bin/env python3
"""Fetch the WinSparkle release the browser updater is built against.

WinSparkle (https://winsparkle.org, MIT) is the Windows port of Sparkle.
The browser loads WinSparkle.dll from beside chrome.dll to check the
update feed, download a new installer, check its EdDSA signature against
our key, and run it. See components/boring/update.

The release zip is pinned by SHA-256, so a changed or replaced download
is refused rather than shipped. Moving to a newer WinSparkle means
changing VERSION and SHA256 here together, after reading its NEWS.

What lands in boring-core/third_party/winsparkle (not in git):
  x64/WinSparkle.dll      x64 build, staged into the tree by apply.py
  arm64/WinSparkle.dll    ARM64 build, staged when apply.py --arch arm64 runs
  WinSparkle.dll          legacy flat x64 copy for older callers
  winsparkle-tool.exe     signs installers and makes keys, release use only
  NOTICES-WinSparkle.txt  its licence and the ones it carries (expat,
                          OpenSSL), shipped beside chrome.exe

Usage:
  python get_winsparkle.py
  python get_winsparkle.py --arch arm64
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import sys
import urllib.request
import zipfile

VERSION = "0.9.4"
SHA256 = "6037df37fc263bd1650a1c4949681a9d40ffe991d01f35892a406cb5d103c976"
URL = (
    "https://github.com/vslavik/winsparkle/releases/download/"
    f"v{VERSION}/WinSparkle-{VERSION}.zip"
)

CORE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(CORE, "third_party", "winsparkle")

SUPPORTED_ARCHES = ("x64", "arm64")
DEFAULT_ARCH = "x64"

# Inside the zip, under WinSparkle-<version>/.
DLL_BY_ARCH: dict[str, str] = {
    "x64": "x64/Release/WinSparkle.dll",
    "arm64": "ARM64/Release/WinSparkle.dll",
}
DLL = DLL_BY_ARCH["x64"]
TOOL = "bin/winsparkle-tool.exe"
LICENCES = ["COPYING", "COPYING.expat"]


class WinSparkleError(RuntimeError):
    """Raised when the WinSparkle archive is invalid or lacks requested arch."""


def normalize_arch(raw: str | None) -> str:
    cleaned = (raw or DEFAULT_ARCH).strip().lower()
    if cleaned not in SUPPORTED_ARCHES:
        raise WinSparkleError(
            f"unsupported arch {raw!r}; expected one of {', '.join(SUPPORTED_ARCHES)}"
        )
    return cleaned


def resolve_dll_member(archive: zipfile.ZipFile, arch: str) -> str:
    """Locate the WinSparkle.dll entry for arch inside the upstream release zip."""
    arch = normalize_arch(arch)
    expected = f"WinSparkle-{VERSION}/{DLL_BY_ARCH[arch]}"
    names = archive.namelist()
    if expected in names:
        return expected
    by_lower = {name.lower(): name for name in names}
    if expected.lower() in by_lower:
        return by_lower[expected.lower()]
    available = sorted(
        name for name in names if name.lower().endswith("/winsparkle.dll")
    )
    avail_text = ", ".join(available) if available else "none"
    raise WinSparkleError(
        f"WinSparkle-{VERSION}.zip does not contain {expected} for --arch {arch} "
        f"(available DLLs: {avail_text})"
    )


def fetch(out_dir: str = OUT) -> bytes:
    cached = os.path.join(out_dir, f"WinSparkle-{VERSION}.zip")
    if os.path.exists(cached):
        with open(cached, "rb") as f:
            data = f.read()
    else:
        print("downloading", URL)
        with urllib.request.urlopen(URL, timeout=120) as response:
            data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        raise WinSparkleError(
            f"WinSparkle zip hash {digest} is not the pinned {SHA256}, refusing it"
        )
    os.makedirs(out_dir, exist_ok=True)
    if not os.path.exists(cached):
        with open(cached, "wb") as f:
            f.write(data)
    return data


def extract_winsparkle(
    data: bytes, *, out_dir: str = OUT, arch: str = DEFAULT_ARCH
) -> dict[str, str]:
    """Extract WinSparkle.dll for arch, winsparkle-tool.exe, and notices."""
    arch = normalize_arch(arch)
    os.makedirs(out_dir, exist_ok=True)
    root = f"WinSparkle-{VERSION}/"

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        dll_member = resolve_dll_member(archive, arch)
        dll_bytes = archive.read(dll_member)
        tool_bytes = archive.read(root + TOOL)

        arch_dir = os.path.join(out_dir, arch)
        os.makedirs(arch_dir, exist_ok=True)
        dll_out = os.path.join(arch_dir, "WinSparkle.dll")
        with open(dll_out, "wb") as f:
            f.write(dll_bytes)
        print("wrote", os.path.join(arch, "WinSparkle.dll"))

        if arch == "x64":
            legacy_out = os.path.join(out_dir, "WinSparkle.dll")
            with open(legacy_out, "wb") as f:
                f.write(dll_bytes)
            print("wrote WinSparkle.dll")

        tool_out = os.path.join(out_dir, "winsparkle-tool.exe")
        with open(tool_out, "wb") as f:
            f.write(tool_bytes)
        print("wrote winsparkle-tool.exe")

        parts = [
            f"WinSparkle {VERSION}, https://winsparkle.org/\n"
            "Used by Boring Browser to check for and install updates.\n"
        ]
        for licence in LICENCES:
            parts.append(f"\n==== {licence} ====\n\n")
            parts.append(archive.read(root + licence).decode("utf-8"))
        notices_out = os.path.join(out_dir, "NOTICES-WinSparkle.txt")
        with open(notices_out, "w", encoding="utf-8", newline="\n") as f:
            f.write("".join(parts))
        print("wrote NOTICES-WinSparkle.txt")

    return {
        "dll": dll_out,
        "tool": tool_out,
        "notices": notices_out,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Fetch pinned WinSparkle binaries for x64 or arm64."
    )
    ap.add_argument(
        "--arch",
        choices=SUPPORTED_ARCHES,
        default=DEFAULT_ARCH,
        help="target Windows architecture (default: x64)",
    )
    ap.add_argument(
        "--out",
        default=OUT,
        help="output directory (default: boring-core/third_party/winsparkle)",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        data = fetch(out_dir=args.out)
        extract_winsparkle(data, out_dir=args.out, arch=args.arch)
    except (WinSparkleError, KeyError, zipfile.BadZipFile, OSError) as error:
        print(f"get_winsparkle: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
