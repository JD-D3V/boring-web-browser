#!/usr/bin/env python3
"""Offline runtime probes, ISO/IEC 18004 QR verification, fuzzer smoke, and
Chromium 159 clang-cl /Zs /WX verification for Wave 21C:
  1. Encrypted .bbackup portable profile backup/restore (profile_backup.{h,cc}):
     BSYNC01 + scrypt/AES-256-GCM default, distinct AAD
     "boring-profile-backup-v1", strict passphrase minimum, zero-on-free
     cleansing, <= 32 MiB cap, strict schema & unknown/dangerous key rejection,
     path traversal rejection, side-effect-free Dry-Run Preview, and
     Rollback-Safe Restore (refused unconditionally in OTR).
  2. Opt-in self-host sync auto-scheduler (self_host_sync_scheduler.{h,cc} +
     self_host_sync_client.{h,cc}): default OFF, interval clamped [5, 1440] min
     (default 30), exponential backoff 5m -> 15m -> 60m -> 240m, immediate pause
     on birthday_mismatch / conflict / wipe-guard / auth / GPO / OTR, and
     FolderSyncService::io_task_runner() serialization.
  3. Zero-network offline pairing bundle (BORING-PAIR-V1) & ISO/IEC 18004 QR
     Code Version 1-10 deterministic numeric SVG generator (pairing_qr.{h,cc}).
  4. Standalone + libFuzzer fuzz_profile_backup.cc harness.

100% offline: never mutates E:\\ung-159-112, never opens browser windows, and
never makes network connections.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave21_backup_and_sync_auto.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
PATCHES_DIR = CORE / "patches"

FOLDER_COPY = BORING / "folder_copy"
SYNC_DIR = BORING / "sync"
FUZZ_DIR = TOOLS / "fuzz"

BACKUP_H = FOLDER_COPY / "profile_backup.h"
BACKUP_CC = FOLDER_COPY / "profile_backup.cc"
FOLDER_COPY_GN = FOLDER_COPY / "BUILD.gn"
CRYPTO_CC = FOLDER_COPY / "folder_sync_crypto.cc"

SCHEDULER_H = SYNC_DIR / "self_host_sync_scheduler.h"
SCHEDULER_CC = SYNC_DIR / "self_host_sync_scheduler.cc"
PAIRING_H = SYNC_DIR / "pairing_qr.h"
PAIRING_CC = SYNC_DIR / "pairing_qr.cc"
SYNC_CLIENT_H = SYNC_DIR / "self_host_sync_client.h"
SYNC_CLIENT_CC = SYNC_DIR / "self_host_sync_client.cc"
SYNC_CONFIG_CC = SYNC_DIR / "self_host_sync_config.cc"
SYNC_GN = SYNC_DIR / "BUILD.gn"
FUZZ_BACKUP_CC = FUZZ_DIR / "fuzz_profile_backup.cc"

OWNED_FILES = (
    BACKUP_H,
    BACKUP_CC,
    FOLDER_COPY_GN,
    SCHEDULER_H,
    SCHEDULER_CC,
    PAIRING_H,
    PAIRING_CC,
    SYNC_CLIENT_H,
    SYNC_CLIENT_CC,
    SYNC_GN,
    FUZZ_BACKUP_CC,
)

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402

EM_DASH_RE = re.compile(
    r"\u2014|&mdash;|&#8212;|&#x2014;",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)


def make_temp_dir(prefix: str = "w21c-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def write_cached_probe_src(name: str, code: str) -> Path:
    cdir = _probe_cache.cache_dir()
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]
    path = cdir / f"{name}_{digest}.cc"
    if not path.is_file() or path.read_text(encoding="utf-8") != code:
        path.write_text(code, encoding="utf-8", newline="\n")
    return path


def compile_with_chromium_159(
    src: Path, like_obj: str
) -> subprocess.CompletedProcess[str]:
    if not (CHROMIUM_159_OUT / "build.ninja").is_file():
        raise unittest.SkipTest("Read-only Chromium 159 build tree not present")
    if not CHROMIUM_159_CLANG_CL.is_file():
        raise unittest.SkipTest("Chromium 159 clang-cl.exe not present")

    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)

    if CHROMIUM_159_FALLBACK_GEN.is_dir():
        chained: list[str] = []
        for a in cmd:
            chained.append(a)
            if a in ("-Igen", "/Igen"):
                chained.append(f"-I{CHROMIUM_159_FALLBACK_GEN.as_posix()}")
            elif a.startswith(("-Igen/", "/Igen/")):
                chained.append(f"-I{(CHROMIUM_159_FALLBACK_GEN / a[6:]).as_posix()}")
        cmd = chained

    cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
    cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
    cmd.extend(["/Zs", "/WX"])
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )


def extract_gn_target_block(gn_text: str, header: str) -> str:
    start = gn_text.index(header)
    brace = gn_text.index("{", start)
    depth = 0
    for idx in range(brace, len(gn_text)):
        ch = gn_text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return gn_text[start : idx + 1]
    raise AssertionError(f"Unclosed GN block for {header}")


# ---------------------------------------------------------------------------
# Independent Pure-Python ISO/IEC 18004 QR Decoder & Spec Validator (V1..V10)
# ---------------------------------------------------------------------------

_QR_SPECS: dict[tuple[int, str], tuple[int, int, int]] = {
    (1, "L"): (26, 7, 1),
    (1, "M"): (26, 10, 1),
    (1, "Q"): (26, 13, 1),
    (1, "H"): (26, 17, 1),
    (2, "L"): (44, 10, 1),
    (2, "M"): (44, 16, 1),
    (2, "Q"): (44, 22, 1),
    (2, "H"): (44, 28, 1),
    (3, "L"): (70, 15, 1),
    (3, "M"): (70, 26, 1),
    (3, "Q"): (70, 18, 2),
    (3, "H"): (70, 22, 2),
    (4, "L"): (100, 20, 1),
    (4, "M"): (100, 18, 2),
    (4, "Q"): (100, 26, 2),
    (4, "H"): (100, 16, 4),
    (5, "L"): (134, 26, 1),
    (5, "M"): (134, 24, 2),
    (5, "Q"): (134, 18, 4),
    (5, "H"): (134, 22, 4),
    (6, "L"): (172, 18, 2),
    (6, "M"): (172, 16, 4),
    (6, "Q"): (172, 24, 4),
    (6, "H"): (172, 28, 4),
    (7, "L"): (196, 20, 2),
    (7, "M"): (196, 18, 4),
    (7, "Q"): (196, 18, 6),
    (7, "H"): (196, 26, 5),
    (8, "L"): (242, 24, 2),
    (8, "M"): (242, 22, 4),
    (8, "Q"): (242, 22, 6),
    (8, "H"): (242, 26, 6),
    (9, "L"): (292, 30, 2),
    (9, "M"): (292, 22, 5),
    (9, "Q"): (292, 20, 8),
    (9, "H"): (292, 24, 8),
    (10, "L"): (346, 18, 4),
    (10, "M"): (346, 26, 5),
    (10, "Q"): (346, 24, 8),
    (10, "H"): (346, 28, 8),
}

_ALIGN_COORDS: dict[int, list[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}

_ALNUM_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def _gf256_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return res


def _gf256_pow(base: int, exp: int) -> int:
    res = 1
    for _ in range(exp):
        res = _gf256_mul(res, base)
    return res


def _rs_eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in coeffs:
        acc = _gf256_mul(acc, x) ^ c
    return acc


def _mask_fn(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    if mask == 7:
        return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    raise ValueError(f"bad mask {mask}")


def decode_and_verify_iso18004_qr(grid: list[list[int]]) -> tuple[int, str, int, bytes]:
    """Independently validates ISO/IEC 18004 finder, timing, alignment, format,
    version BCH, Reed-Solomon syndromes over GF(256), and decodes payload."""
    size = len(grid)
    assert size >= 21 and (size - 17) % 4 == 0, f"Invalid QR size {size}"
    version = (size - 17) // 4
    assert 1 <= version <= 10, f"Unsupported QR version {version}"

    # 1. Verify 3 finder patterns + 1-module white separators.
    for top_r, top_c in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top_r + dr, top_c + dc
                if 0 <= r < size and 0 <= c < size:
                    dist = max(abs(dr - 3), abs(dc - 3))
                    expected = 1 if (dist != 2 and dist != 4) else 0
                    assert grid[r][c] == expected, (
                        f"Finder mismatch at ({r},{c}) for V{version}"
                    )

    # 2. Verify timing patterns.
    for i in range(8, size - 8):
        exp = 1 if i % 2 == 0 else 0
        assert grid[6][i] == exp, f"Row timing mismatch at (6,{i})"
        assert grid[i][6] == exp, f"Col timing mismatch at ({i},6)"

    # 3. Verify fixed dark module.
    assert grid[size - 8][8] == 1, "Dark module must be 1"

    # 4. Verify alignment patterns (V2..V10).
    coords = _ALIGN_COORDS[version]
    for cy in coords:
        for cx in coords:
            if (
                (cy == 6 and cx == 6)
                or (cy == 6 and cx == coords[-1])
                or (cy == coords[-1] and cx == 6)
            ):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    exp = 1 if max(abs(dr), abs(dc)) != 1 else 0
                    assert grid[cy + dr][cx + dc] == exp, (
                        f"Alignment mismatch at ({cy + dr},{cx + dc})"
                    )

    # 5. Verify both copies of 18-bit BCH(18, 6) version info (V7..V10).
    if version >= 7:
        rem = version << 12
        for i in range(5, -1, -1):
            if rem & (1 << (i + 12)):
                rem ^= 0x1F25 << i
        expected_ver = (version << 12) | rem
        v1 = 0
        v2 = 0
        for i in range(18):
            a = i // 3
            b = size - 11 + (i % 3)
            v1 |= grid[a][b] << i
            v2 |= grid[b][a] << i
        assert v1 == expected_ver and v2 == expected_ver, (
            f"Version BCH mismatch: got {v1:#x}/{v2:#x}, expected {expected_ver:#x}"
        )

    # 6. Verify both copies of 15-bit BCH(15, 5) format info.
    c1_coords = [
        (8, 0),
        (8, 1),
        (8, 2),
        (8, 3),
        (8, 4),
        (8, 5),
        (8, 7),
        (8, 8),
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    ]
    fmt1 = 0
    for idx, (r, c) in enumerate(c1_coords):
        fmt1 |= grid[r][c] << (14 - idx)
    fmt2 = 0
    for i in range(7):
        fmt2 |= grid[size - 1 - i][8] << (14 - i)
    for i in range(8):
        fmt2 |= grid[8][size - 8 + i] << (7 - i)
    assert fmt1 == fmt2, f"Format copies differ: {fmt1:#06x} vs {fmt2:#06x}"

    unmasked_fmt = fmt1 ^ 0x5412
    data5 = unmasked_fmt >> 10
    rem = data5 << 10
    for i in range(4, -1, -1):
        if rem & (1 << (i + 10)):
            rem ^= 0x537 << i
    assert ((data5 << 10) | rem) == unmasked_fmt, "Format BCH check failed"
    ec_code = (data5 >> 3) & 3
    mask = data5 & 7
    ecc_map = {1: "L", 0: "M", 3: "Q", 2: "H"}
    ecc_level = ecc_map[ec_code]

    # 7. Mark function modules, unmask data modules, extract interleaved codewords.
    is_fn = [[False] * size for _ in range(size)]
    for r in range(9):
        for c in range(9):
            is_fn[r][c] = True
    for r in range(9):
        for c in range(size - 8, size):
            is_fn[r][c] = True
    for r in range(size - 8, size):
        for c in range(9):
            is_fn[r][c] = True
    for i in range(size):
        is_fn[6][i] = True
        is_fn[i][6] = True
    for cy in coords:
        for cx in coords:
            if (
                (cy == 6 and cx == 6)
                or (cy == 6 and cx == coords[-1])
                or (cy == coords[-1] and cx == 6)
            ):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    is_fn[cy + dr][cx + dc] = True
    if version >= 7:
        for r in range(6):
            for c in range(size - 11, size - 8):
                is_fn[r][c] = True
                is_fn[c][r] = True

    bits: list[int] = []
    going_up = True
    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for step in range(size):
            r = (size - 1 - step) if going_up else step
            for dx in (0, 1):
                c = right - dx
                if is_fn[r][c]:
                    continue
                val = grid[r][c] ^ (1 if _mask_fn(mask, r, c) else 0)
                bits.append(val)
        going_up = not going_up
        right -= 2

    total_cw, ec_len, num_blocks = _QR_SPECS[(version, ecc_level)]
    assert len(bits) // 8 == total_cw
    codewords = [
        sum(bits[i * 8 + b] << (7 - b) for b in range(8)) for i in range(total_cw)
    ]

    # 8. De-interleave blocks and verify Reed-Solomon syndromes == 0 for EVERY block!
    num_long = total_cw % num_blocks
    num_short = num_blocks - num_long
    short_data = (total_cw // num_blocks) - ec_len
    long_data = short_data + (1 if num_long > 0 else 0)
    data_blocks: list[list[int]] = [[] for _ in range(num_blocks)]
    ecc_blocks: list[list[int]] = [[] for _ in range(num_blocks)]
    pos = 0
    for col in range(long_data):
        for blk in range(num_blocks):
            limit = short_data if blk < num_short else short_data + 1
            if col < limit:
                data_blocks[blk].append(codewords[pos])
                pos += 1
    for _col in range(ec_len):
        for blk in range(num_blocks):
            ecc_blocks[blk].append(codewords[pos])
            pos += 1
    assert pos == total_cw

    for blk in range(num_blocks):
        full_block = data_blocks[blk] + ecc_blocks[blk]
        for root_exp in range(ec_len):
            syndrome = _rs_eval_poly(full_block, _gf256_pow(2, root_exp))
            assert syndrome == 0, (
                f"RS syndrome != 0 for V{version}-{ecc_level} block {blk} "
                f"root alpha^{root_exp}"
            )

    # 9. Decode Alphanumeric (0010) or Byte (0100) bitstream.
    stream: list[int] = []
    for blk in data_blocks:
        for b in blk:
            for sh in range(7, -1, -1):
                stream.append((b >> sh) & 1)

    def take(n: int) -> int:
        nonlocal bit_pos
        v = 0
        for _ in range(n):
            v = (v << 1) | stream[bit_pos]
            bit_pos += 1
        return v

    bit_pos = 0
    mode = take(4)
    if mode == 0x2:
        count = take(9 if version <= 9 else 11)
        chars: list[str] = []
        for _ in range(count // 2):
            pair = take(11)
            chars.append(_ALNUM_CHARS[pair // 45])
            chars.append(_ALNUM_CHARS[pair % 45])
        if count % 2 == 1:
            chars.append(_ALNUM_CHARS[take(6)])
        payload = "".join(chars).encode("ascii")
    elif mode == 0x4:
        count = take(8 if version <= 9 else 16)
        payload = bytes(take(8) for _ in range(count))
    else:
        raise AssertionError(f"Unexpected QR mode {mode:#x}")
    return version, ecc_level, mask, payload


def parse_qr_svg_to_grid(svg: str, module_px: int, quiet_zone: int) -> list[list[int]]:
    """Strictly verifies numeric <svg>/<rect> output and reconstructs the grid."""
    assert svg.startswith("<svg ") and svg.endswith("</svg>")
    low = svg.lower()
    for bad in ("<script", "javascript:", "onload", "onclick", "href=", "<foreign"):
        assert bad not in low, f"Forbidden SVG token {bad!r}"

    # Ensure only <svg ...>, <rect .../>, and </svg> tags exist.
    tags = re.findall(r"<[^>]+>", svg)
    assert tags[0].startswith("<svg ") and tags[-1] == "</svg>"
    for tag in tags[1:-1]:
        assert tag.startswith("<rect ") and tag.endswith("/>"), f"Unexpected tag {tag}"

    vb = re.search(r'viewBox="0 0 (\d+) (\d+)"', tags[0])
    assert vb is not None and vb.group(1) == vb.group(2)
    total_px = int(vb.group(1))
    assert total_px % module_px == 0
    size = (total_px // module_px) - 2 * quiet_zone
    grid = [[0] * size for _ in range(size)]

    rect_re = re.compile(
        r'^<rect x="(\d+)" y="(\d+)" width="(\d+)" height="(\d+)" fill="(#[0-9a-f]{6})"/>$'
    )
    for idx, tag in enumerate(tags[1:-1]):
        m = rect_re.match(tag)
        assert m is not None, f"Non-numeric rect tag: {tag}"
        x, y, w, h, fill = (
            int(m.group(1)),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            m.group(5),
        )
        if idx == 0:
            assert (x, y, w, h, fill) == (0, 0, total_px, total_px, "#ffffff")
            continue
        assert fill == "#000000"
        assert h == module_px and w % module_px == 0
        assert x % module_px == 0 and y % module_px == 0
        r = (y // module_px) - quiet_zone
        c0 = (x // module_px) - quiet_zone
        run = w // module_px
        assert 0 <= r < size and c0 >= 0 and c0 + run <= size
        for c in range(c0, c0 + run):
            grid[r][c] = 1
    return grid


# ---------------------------------------------------------------------------
# C++20 Runtime Probes
# ---------------------------------------------------------------------------

PROFILE_BACKUP_PROBE_CPP = r"""
#include <cassert>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/profile_backup.h"

using namespace boring::folder_copy;

namespace {

EncryptOptions FastTestEncryptOptions() {
  EncryptOptions opts;
  opts.kdf = KdfAlgorithm::kPbkdf2HmacSha256;
  opts.cipher = AeadAlgorithm::kAes256Gcm;
  opts.pbkdf2_iterations = kMinPbkdf2Iterations;
  return opts;
}

std::string ReadTextFile(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  assert(in.good());
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

void WriteTextFile(const std::filesystem::path& p, const std::string& content) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  assert(out.good());
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
  assert(out.good());
}

ProfileBackupManifest MakeSampleManifest() {
  ProfileBackupManifest m;
  m.schema_version = kProfileBackupSchemaVersion;
  m.created_at_ms = 1766500000123LL;
  m.browser_version = "159.0.8154.112";

  m.bookmarks.push_back(
      {"bm-1", "https://docs.example.invalid/guide", "Guide", "bar/Dev", 0});
  m.bookmarks.push_back(
      {"bm-2", "http://127.0.0.1:8080/local", "Local App", "other", 1});

  m.settings["boring.adblock.level"] = "1";
  m.settings["boring.protection.stop_takeovers"] = "true";
  m.settings["boring.appearance.look"] = "\"slate\"";

  BackupContainer c1;
  c1.id = "ctr-work";
  c1.name = "Work Container";
  c1.color = "indigo";
  c1.icon = "briefcase";
  c1.proxy_mode = "socks5";
  c1.proxy_host = "127.0.0.1";
  c1.proxy_port = 1080;
  c1.proxy_bypass_rules = {"localhost", "127.0.0.1"};
  c1.site_rules = {"work.example.invalid", "git.example.invalid"};
  m.containers.push_back(std::move(c1));

  m.workspaces.push_back({"ws-default", "Personal", "blue", "home", true});
  m.workspaces.push_back({"ws-work", "Work", "teal", "briefcase", false});

  m.shortcuts.push_back({"toggle_command_palette", "Ctrl+Shift+P"});
  m.shortcuts.push_back({"auto_group_tabs", "Alt+Shift+G"});

  m.reader_prefs = {true, "serif", 20, 1.75, 700, "sepia", 1.15};

  m.filters.custom_rules = {"||tracker.example.invalid^",
                            "news.example.invalid##.banner"};
  m.filters.user_list_urls = {"https://lists.example.invalid/custom.txt"};

  m.per_site_lists.blocking_off_sites = {"trusted.example.invalid"};
  m.per_site_lists.fingerprint_allowlist = {"canvas-app.example.invalid"};
  m.per_site_lists.lna_allowlist = {"router.local"};
  m.per_site_lists.ephemeral_sites = {"ephemeral.example.invalid"};
  m.per_site_lists.ephemeral_keep_sites = {"keep.example.invalid"};
  m.per_site_lists.never_sleep_sites = {"mail.example.invalid",
                                        "chat.example.invalid"};

  m.local_files.push_back(
      {"boring_containers.json",
       "{\"schema_version\":1,\"containers\":[{\"id\":\"ctr-work\"}]}"});
  m.local_files.push_back(
      {"boring_workspaces.json",
       "{\"schema_version\":1,\"workspaces\":[{\"id\":\"ws-work\"}]}"});
  m.local_files.push_back(
      {"boring_shortcuts.json",
       "{\"schema_version\":1,\"overrides\":{\"auto_group_tabs\":\"Alt+Shift+G\"}}"});
  m.local_files.push_back(
      {"boring_reader_prefs.json",
       "{\"schema_version\":1,\"theme\":\"sepia\",\"font_size_px\":20}"});
  return m;
}

}  // namespace

int main(int argc, char** argv) {
  assert(argc == 2);
  namespace fs = std::filesystem;
  const fs::path root = fs::path(argv[1]);

  // 1. Default production crypto options: BSYNC01 + scrypt + AES-256-GCM.
  const EncryptOptions prod_opts = DefaultProfileBackupEncryptOptions();
  assert(prod_opts.kdf == KdfAlgorithm::kScrypt);
  assert(prod_opts.cipher == AeadAlgorithm::kAes256Gcm);
  assert(prod_opts.scrypt_log2_n == kDefaultScryptLog2N);
  assert(prod_opts.scrypt_r == kDefaultScryptR);
  assert(prod_opts.scrypt_p == kDefaultScryptP);

  // 2. Strict passphrase minimum check (>= 10 chars, <= 4096, no NUL).
  assert(ValidateBackupPassphrase("") == BackupError::kWeakPassphrase);
  assert(ValidateBackupPassphrase("123456789") == BackupError::kWeakPassphrase);
  assert(ValidateBackupPassphrase(std::string_view("12345\067890", 11)) ==
         BackupError::kWeakPassphrase);
  assert(ValidateBackupPassphrase(std::string(kMaxPassphraseBytes + 1, 'a')) ==
         BackupError::kPassphraseTooLong);
  assert(ValidateBackupPassphrase("correct-backup-pass-21c") ==
         BackupError::kOk);

  const ProfileBackupManifest manifest = MakeSampleManifest();
  const std::string passphrase = "correct-backup-pass-21c";

  // 3. Refused unconditionally in OTR mode.
  const BackupCreateResult otr_create = CreateProfileBackup(
      manifest, passphrase, FastTestEncryptOptions(),
      /*is_off_the_record=*/true);
  assert(otr_create.error == BackupError::kOffTheRecordRefused);
  assert(otr_create.archive_bytes.empty());

  // 4. Create encrypted .bbackup archive (BSYNC01 magic, zero plaintext leak).
  const fs::path bbackup_file = root / "portable.bbackup";
  const BackupCreateResult exported = ExportProfileBackupFile(
      bbackup_file.string(), manifest, passphrase, FastTestEncryptOptions(),
      /*is_off_the_record=*/false);
  assert(exported.ok());
  assert(fs::is_regular_file(bbackup_file));
  assert(exported.archive_bytes.size() >= kMinEnvelopeSize);
  assert(std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(),
                    exported.archive_bytes.begin()));
  const std::string raw_cipher(
      reinterpret_cast<const char*>(exported.archive_bytes.data()),
      exported.archive_bytes.size());
  assert(raw_cipher.find("docs.example.invalid") == std::string::npos);
  assert(raw_cipher.find("Work Container") == std::string::npos);
  assert(raw_cipher.find(passphrase) == std::string::npos);

  // 5. Wrong passphrase rejection.
  const BackupPreviewResult wrong_pass =
      PreviewProfileBackupFile(bbackup_file.string(), "wrong-passphrase-9999");
  assert(wrong_pass.error == BackupError::kWrongPassphraseOrTampered);

  // 6. Tamper rejection (header bit flip, ciphertext bit flip, tag flip, trunc).
  {
    std::vector<uint8_t> tampered = exported.archive_bytes;
    tampered[25] ^= 0x01u;  // Salt byte inside authenticated header
    assert(PreviewProfileBackup(tampered, passphrase).error ==
           BackupError::kWrongPassphraseOrTampered);

    tampered = exported.archive_bytes;
    tampered[kEnvelopeHeaderSize + 4] ^= 0x80u;  // Ciphertext byte
    assert(PreviewProfileBackup(tampered, passphrase).error ==
           BackupError::kWrongPassphraseOrTampered);

    tampered = exported.archive_bytes;
    tampered.back() ^= 0x01u;  // AEAD auth tag byte
    assert(PreviewProfileBackup(tampered, passphrase).error ==
           BackupError::kWrongPassphraseOrTampered);

    tampered.resize(kEnvelopeHeaderSize - 4);
    assert(PreviewProfileBackup(tampered, passphrase).error ==
           BackupError::kInvalidFraming);
  }

  // 7. Distinct AAD isolation: sync vault AAD cannot decrypt as .bbackup!
  {
    std::string ser;
    assert(SerializeProfileBackupManifest(manifest, &ser) == BackupError::kOk);
    const EncryptResult wrong_aad = EncryptSnapshot(
        ser, passphrase, FastTestEncryptOptions(), "boring-folder-sync-vault-v1");
    assert(wrong_aad.ok());
    assert(PreviewProfileBackup(wrong_aad.envelope, passphrase).error ==
           BackupError::kWrongPassphraseOrTampered);
  }

  // 8. Dry-run preview returns exact counts without modifying disk.
  const fs::path profile_dir = root / "profile";
  fs::create_directories(profile_dir);
  WriteTextFile(profile_dir / "boring_containers.json",
                "{\"sentinel\":\"orig-containers\"}");
  WriteTextFile(profile_dir / "boring_workspaces.json",
                "{\"sentinel\":\"orig-workspaces\"}");

  const BackupPreviewResult preview =
      PreviewProfileBackupFile(bbackup_file.string(), passphrase);
  assert(preview.ok());
  assert(preview.schema_version == 1u);
  assert(preview.counts.bookmarks == 2u);
  assert(preview.counts.settings == 3u);
  assert(preview.counts.containers == 1u);
  assert(preview.counts.container_site_rules == 2u);
  assert(preview.counts.workspaces == 2u);
  assert(preview.counts.shortcuts == 2u);
  assert(preview.counts.has_reader_prefs);
  assert(preview.counts.custom_rules == 2u);
  assert(preview.counts.user_list_urls == 1u);
  assert(preview.counts.per_site_blocking_off == 1u);
  assert(preview.counts.per_site_fingerprint_allowlist == 1u);
  assert(preview.counts.per_site_lna_allowlist == 1u);
  assert(preview.counts.per_site_ephemeral == 1u);
  assert(preview.counts.per_site_ephemeral_keep == 1u);
  assert(preview.counts.per_site_never_sleep == 2u);
  assert(preview.counts.total_per_site_entries() == 7u);
  assert(preview.counts.local_files == 4u);
  assert(ReadTextFile(profile_dir / "boring_containers.json") ==
         "{\"sentinel\":\"orig-containers\"}");
  assert(!fs::exists(profile_dir / "boring_shortcuts.json"));

  // 9. Restore refused unconditionally in OTR mode.
  {
    RestoreProfileOptions otr_opts;
    otr_opts.profile_dir_utf8 = profile_dir.string();
    otr_opts.is_off_the_record = true;
    const BackupRestoreResult otr_res = RestoreProfileBackupFile(
        bbackup_file.string(), passphrase, otr_opts);
    assert(otr_res.error == BackupError::kOffTheRecordRefused);
    assert(ReadTextFile(profile_dir / "boring_containers.json") ==
           "{\"sentinel\":\"orig-containers\"}");
    assert(!fs::exists(profile_dir / "boring_shortcuts.json"));
  }

  // 10. Rollback-Safe Restore on mid-write failure (file index 2 fails after
  //     overwriting files 0 and 1).
  {
    RestoreProfileOptions rb_opts;
    rb_opts.profile_dir_utf8 = profile_dir.string();
    rb_opts.is_off_the_record = false;
    rb_opts.before_write_hook_for_testing = [](size_t idx,
                                               std::string_view /*name*/) {
      return idx != 2u;  // Fail on 3rd file (boring_shortcuts.json)
    };
    const BackupRestoreResult rb_res = RestoreProfileBackupFile(
        bbackup_file.string(), passphrase, rb_opts);
    assert(rb_res.error == BackupError::kRestoreRolledBack);
    assert(rb_res.rolled_back);
    assert(rb_res.rollback_succeeded);
    assert(ReadTextFile(profile_dir / "boring_containers.json") ==
           "{\"sentinel\":\"orig-containers\"}");
    assert(ReadTextFile(profile_dir / "boring_workspaces.json") ==
           "{\"sentinel\":\"orig-workspaces\"}");
    assert(!fs::exists(profile_dir / "boring_shortcuts.json"));
    assert(!fs::exists(profile_dir / "boring_reader_prefs.json"));
    for (const auto& entry : fs::directory_iterator(profile_dir)) {
      const std::string name = entry.path().filename().string();
      assert(name.find(".bbackup-rollback.") == std::string::npos);
    }
  }

  // 11. Rollback-Safe Restore when apply_profile_hook fails after all 4 files
  //     were written (both overwritten AND newly created files must roll back!).
  {
    RestoreProfileOptions hook_opts;
    hook_opts.profile_dir_utf8 = profile_dir.string();
    hook_opts.apply_profile_hook = [](const ProfileBackupManifest&) {
      return false;
    };
    const BackupRestoreResult hook_res = RestoreProfileBackupFile(
        bbackup_file.string(), passphrase, hook_opts);
    assert(hook_res.error == BackupError::kRestoreRolledBack);
    assert(hook_res.rolled_back);
    assert(hook_res.rollback_succeeded);
    assert(ReadTextFile(profile_dir / "boring_containers.json") ==
           "{\"sentinel\":\"orig-containers\"}");
    assert(ReadTextFile(profile_dir / "boring_workspaces.json") ==
           "{\"sentinel\":\"orig-workspaces\"}");
    assert(!fs::exists(profile_dir / "boring_shortcuts.json"));
    assert(!fs::exists(profile_dir / "boring_reader_prefs.json"));
  }

  // 12. Clean Restore commits all 4 local files and matches original manifest.
  {
    bool hook_called = false;
    RestoreProfileOptions ok_opts;
    ok_opts.profile_dir_utf8 = profile_dir.string();
    ok_opts.apply_profile_hook = [&](const ProfileBackupManifest& applied) {
      hook_called = true;
      return applied == manifest;
    };
    const BackupRestoreResult ok_res = RestoreProfileBackupFile(
        bbackup_file.string(), passphrase, ok_opts);
    assert(ok_res.ok());
    assert(!ok_res.rolled_back);
    assert(hook_called);
    assert(ok_res.files_written == 4u);
    assert(ok_res.manifest == manifest);
    assert(ReadTextFile(profile_dir / "boring_containers.json") ==
           manifest.local_files[0].content_json);
    assert(ReadTextFile(profile_dir / "boring_shortcuts.json") ==
           manifest.local_files[2].content_json);
    for (const auto& entry : fs::directory_iterator(profile_dir)) {
      const std::string name = entry.path().filename().string();
      assert(name.find(".bbackup-rollback.") == std::string::npos);
    }
  }

  // 13. Strict schema version, dangerous/unknown key, path traversal, and
  //     32 MiB cap rejection.
  assert(ParseProfileBackupManifest("{\"schema_version\":0}").error ==
         BackupError::kUnsupportedSchemaVersion);
  assert(ParseProfileBackupManifest("{\"schema_version\":2}").error ==
         BackupError::kUnsupportedSchemaVersion);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"cookies\":[{\"name\":\"sid\"}]}")
             .error == BackupError::kForbiddenOrUnknownKey);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"passwords\":[{\"u\":\"a\"}]}")
             .error == BackupError::kForbiddenOrUnknownKey);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"history\":[\"https://example.invalid\"]}")
             .error == BackupError::kForbiddenOrUnknownKey);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"settings\":{\"boring.secret_token\":\"x\"}}")
             .error == BackupError::kForbiddenOrUnknownKey);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"containers\":[{\"id\":\"c\",\"name\":\"N\","
             "\"cookies\":[]}]}")
             .error == BackupError::kForbiddenOrUnknownKey);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"local_files\":[{\"filename\":\"../Cookies\","
             "\"content_json\":\"{}\"}]}")
             .error == BackupError::kPathTraversalRejected);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"local_files\":[{\"filename\":\"Login Data\","
             "\"content_json\":\"{}\"}]}")
             .error == BackupError::kPathTraversalRejected);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"local_files\":[{\"filename\":"
             "\"boring_containers.json\",\"content_json\":"
             "\"{\\\"cookies\\\":\\\"sid=1\\\"}\"}]}")
             .error == BackupError::kForbiddenOrUnknownKey);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"bookmarks\":[{\"id\":\"1\",\"url\":"
             "\"https://example.invalid/\",\"title\":\"T\",\"folder_path\":"
             "\"../escape\",\"position\":0}]}")
             .error == BackupError::kPathTraversalRejected);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"bookmarks\":[{\"id\":\"1\",\"url\":"
             "\"javascript:alert(1)\",\"title\":\"X\",\"folder_path\":\"bar\","
             "\"position\":0}]}")
             .error == BackupError::kInvalidSectionData);
  assert(ParseProfileBackupManifest(
             "{\"schema_version\":1,\"filters\":{\"user_list_urls\":["
             "\"http://insecure.example.invalid/list.txt\"]}}")
             .error == BackupError::kInvalidSectionData);

  // Oversized manifest (> 32 MiB) strictly rejected.
  {
    std::string huge(kMaxBackupManifestBytes + 1u, ' ');
    assert(ParseProfileBackupManifest(huge).error ==
           BackupError::kManifestTooLarge);
  }

  // 14. Multi-chunk BBKP01 framing (> 16 MiB and <= 32 MiB) round-trip +
  //     chunk-swap tamper rejection!
  {
    ProfileBackupManifest big_m;
    big_m.schema_version = 1;
    // Create ~17 MiB manifest via bounded custom rules (10000 x ~1800 bytes).
    const std::string pad_rule =
        "||ad-" + std::string(1750, 'x') + ".example.invalid^";
    big_m.filters.custom_rules.assign(10000u, pad_rule);
    const BackupCreateResult big_enc = CreateProfileBackup(
        big_m, passphrase, FastTestEncryptOptions(), false);
    assert(big_enc.ok());
    BackupError f_err = BackupError::kOk;
    auto f_info = ParseProfileBackupFraming(big_enc.archive_bytes, &f_err);
    assert(f_info.has_value());
    assert(f_info->is_chunked);
    assert(f_info->chunk_count == 2u);
    assert(f_info->declared_plaintext_bytes > kMaxSnapshotPlaintextBytes);
    assert(f_info->declared_plaintext_bytes <= kMaxBackupManifestBytes);

    const BackupPreviewResult big_prev =
        PreviewProfileBackup(big_enc.archive_bytes, passphrase);
    assert(big_prev.ok());
    assert(big_prev.counts.custom_rules == 10000u);

    // Swapping chunk 0 and chunk 1 MUST fail AEAD auth (index bound in AAD).
    std::vector<uint8_t> swapped(big_enc.archive_bytes.begin(),
                                 big_enc.archive_bytes.begin() +
                                     kBackupChunkHeaderSize);
    auto append_chunk = [&](std::span<const uint8_t> ch) {
      const uint32_t len = static_cast<uint32_t>(ch.size());
      swapped.push_back(static_cast<uint8_t>((len >> 24) & 0xffu));
      swapped.push_back(static_cast<uint8_t>((len >> 16) & 0xffu));
      swapped.push_back(static_cast<uint8_t>((len >> 8) & 0xffu));
      swapped.push_back(static_cast<uint8_t>(len & 0xffu));
      swapped.insert(swapped.end(), ch.begin(), ch.end());
    };
    append_chunk(f_info->envelope_chunks[1]);
    append_chunk(f_info->envelope_chunks[0]);
    assert(PreviewProfileBackup(swapped, passphrase).error ==
           BackupError::kWrongPassphraseOrTampered);
  }

  std::cout << "WAVE21C_PROFILE_BACKUP_PROBE_OK\n";
  return 0;
}
"""


SCHEDULER_PROBE_CPP = r"""
#include <cassert>
#include <iostream>
#include <string>

#include "components/boring/sync/self_host_sync_scheduler.h"

using namespace boring::sync;

int main() {
  // 1. Default state is OFF (zero default network traffic).
  AutoSyncSchedulerStateMachine sm;
  assert(!kDefaultAutoSyncEnabled);
  assert(!sm.status().enabled);
  assert(sm.status().state == AutoSyncState::kDisabled);
  assert(sm.status().interval_minutes == 30);
  assert(sm.status().next_delay_minutes == 0);
  assert(!sm.should_arm_timer());
  assert(!sm.CanDispatchTick(/*is_otr=*/false, /*is_policy_blocked=*/false));
  assert(!sm.Resume(/*explicit_user_click=*/true, false, false));

  // 2. Interval clamping strictly [5, 1440].
  assert(ClampAutoSyncIntervalMinutes(-100) == 5);
  assert(ClampAutoSyncIntervalMinutes(0) == 5);
  assert(ClampAutoSyncIntervalMinutes(4) == 5);
  assert(ClampAutoSyncIntervalMinutes(5) == 5);
  assert(ClampAutoSyncIntervalMinutes(30) == 30);
  assert(ClampAutoSyncIntervalMinutes(1440) == 1440);
  assert(ClampAutoSyncIntervalMinutes(1441) == 1440);
  assert(ClampAutoSyncIntervalMinutes(999999) == 1440);

  // 3. Backoff schedule strictly 5m -> 15m -> 60m -> 240m (capped at 240m).
  assert(ComputeAutoSyncBackoffMinutes(1) == 5);
  assert(ComputeAutoSyncBackoffMinutes(2) == 15);
  assert(ComputeAutoSyncBackoffMinutes(3) == 60);
  assert(ComputeAutoSyncBackoffMinutes(4) == 240);
  assert(ComputeAutoSyncBackoffMinutes(5) == 240);
  assert(ComputeAutoSyncBackoffMinutes(99) == 240);

  // 4. OTR and GPO refusal on Configure().
  {
    AutoSyncScheduleConfig cfg{true, 15};
    AutoSyncStatus st_otr = sm.Configure(cfg, /*otr=*/true, /*gpo=*/false);
    assert(!st_otr.enabled);
    assert(st_otr.state == AutoSyncState::kPaused);
    assert(st_otr.pause_reason == AutoSyncPauseReason::kOffTheRecord);
    assert(!sm.should_arm_timer());

    AutoSyncStatus st_gpo = sm.Configure(cfg, /*otr=*/false, /*gpo=*/true);
    assert(!st_gpo.enabled);
    assert(st_gpo.state == AutoSyncState::kPaused);
    assert(st_gpo.pause_reason == AutoSyncPauseReason::kPolicyDisabled);
    assert(!sm.should_arm_timer());
  }

  // 5. Opt-in enable + exponential backoff + reset on success.
  AutoSyncStatus st_on =
      sm.Configure(AutoSyncScheduleConfig{true, 2}, false, false);
  assert(st_on.enabled);
  assert(st_on.interval_minutes == 5);  // clamped from 2 -> 5
  assert(st_on.state == AutoSyncState::kScheduled);
  assert(st_on.next_delay_minutes == 5);
  assert(sm.should_arm_timer());

  const int expected_backoff[5] = {5, 15, 60, 240, 240};
  for (int i = 0; i < 5; ++i) {
    assert(sm.BeginScheduledRun(1000 + i * 100, false, false));
    assert(sm.status().state == AutoSyncState::kRunning);
    AutoSyncStatus fail_st = sm.RecordOutcome(
        AutoSyncOutcomeKind::kTransientFailure, 1050 + i * 100);
    assert(fail_st.state == AutoSyncState::kBackoffScheduled);
    assert(fail_st.consecutive_failures == static_cast<uint32_t>(i + 1));
    assert(fail_st.next_delay_minutes == expected_backoff[i]);
    assert(sm.should_arm_timer());
  }

  // Configure custom 45m interval, succeed -> backoff resets to 0 & next=45m.
  st_on = sm.Configure(AutoSyncScheduleConfig{true, 45}, false, false);
  assert(st_on.next_delay_minutes == 45);
  assert(sm.BeginScheduledRun(2000, false, false));
  AutoSyncStatus ok_st = sm.RecordOutcome(AutoSyncOutcomeKind::kSuccess, 2100);
  assert(ok_st.state == AutoSyncState::kScheduled);
  assert(ok_st.consecutive_failures == 0u);
  assert(ok_st.completed_cycles == 1u);
  assert(ok_st.next_delay_minutes == 45);

  // 6. Immediate pause on birthday_mismatch, conflict, wipe_guard, auth_error.
  const struct {
    AutoSyncOutcomeKind outcome;
    AutoSyncPauseReason expected_reason;
  } kPauseCases[] = {
      {AutoSyncOutcomeKind::kBirthdayMismatch,
       AutoSyncPauseReason::kBirthdayMismatch},
      {AutoSyncOutcomeKind::kConflictDetected,
       AutoSyncPauseReason::kConflictDetected},
      {AutoSyncOutcomeKind::kWipeGuardTriggered,
       AutoSyncPauseReason::kWipeGuardTriggered},
      {AutoSyncOutcomeKind::kAuthRejected, AutoSyncPauseReason::kAuthRejected},
  };
  for (const auto& tc : kPauseCases) {
    assert(sm.BeginScheduledRun(3000, false, false));
    AutoSyncStatus paused = sm.RecordOutcome(tc.outcome, 3010);
    assert(paused.state == AutoSyncState::kPaused);
    assert(paused.pause_reason == tc.expected_reason);
    assert(paused.next_delay_minutes == 0);
    assert(!sm.should_arm_timer());
    assert(!sm.CanDispatchTick(false, false));

    // Resume rejected without explicit click, in OTR, or under GPO.
    assert(!sm.Resume(/*explicit_click=*/false, false, false));
    assert(!sm.Resume(/*explicit_click=*/true, /*otr=*/true, false));
    assert(!sm.Resume(/*explicit_click=*/true, false, /*gpo=*/true));
    // Explicit user resume restores scheduling.
    assert(sm.Resume(/*explicit_click=*/true, false, false));
    assert(sm.status().state == AutoSyncState::kScheduled);
    assert(sm.status().pause_reason == AutoSyncPauseReason::kNone);
    assert(sm.should_arm_timer());
  }

  // 7. Pause while kRunning MUST stay kPaused across in-flight completion
  //    (both kSuccess and kTransientFailure) until explicit user Resume().
  assert(sm.BeginScheduledRun(3500, false, false));
  assert(sm.status().state == AutoSyncState::kRunning);
  AutoSyncStatus user_paused = sm.Pause(AutoSyncPauseReason::kUserPaused);
  assert(user_paused.state == AutoSyncState::kPaused);
  assert(!sm.should_arm_timer());

  AutoSyncStatus after_ok = sm.RecordOutcome(AutoSyncOutcomeKind::kSuccess, 3510);
  assert(after_ok.state == AutoSyncState::kPaused);
  assert(after_ok.pause_reason == AutoSyncPauseReason::kUserPaused);
  assert(after_ok.next_delay_minutes == 0);
  assert(!sm.should_arm_timer());

  AutoSyncStatus after_fail =
      sm.RecordOutcome(AutoSyncOutcomeKind::kTransientFailure, 3520);
  assert(after_fail.state == AutoSyncState::kPaused);
  assert(after_fail.pause_reason == AutoSyncPauseReason::kUserPaused);
  assert(after_fail.next_delay_minutes == 0);
  assert(!sm.should_arm_timer());

  assert(!sm.Resume(/*explicit_click=*/false, false, false));
  assert(sm.Resume(/*explicit_click=*/true, false, false));
  assert(sm.status().state == AutoSyncState::kScheduled);
  assert(sm.should_arm_timer());

  // 8. Mid-flight GPO block pauses immediately on tick dispatch.
  assert(!sm.BeginScheduledRun(4000, false, /*gpo=*/true));
  assert(sm.status().state == AutoSyncState::kPaused);
  assert(sm.status().pause_reason == AutoSyncPauseReason::kPolicyDisabled);
  assert(!sm.status().enabled);

  // 9. Disable returns cleanly to kDisabled.
  AutoSyncStatus off = sm.Disable();
  assert(!off.enabled);
  assert(off.state == AutoSyncState::kDisabled);
  assert(!sm.should_arm_timer());

  std::cout << "WAVE21C_SYNC_SCHEDULER_PROBE_OK\n";
  return 0;
}
"""


PAIRING_QR_PROBE_CPP = r"""
#include <cassert>
#include <iostream>
#include <span>
#include <string>
#include <vector>

#include "components/boring/sync/pairing_qr.h"

using namespace boring::sync;

namespace {

void PrintJsonString(const std::string& s) {
  std::cout << '"';
  for (unsigned char c : s) {
    if (c == '"') {
      std::cout << "\\\"";
    } else if (c == '\\') {
      std::cout << "\\\\";
    } else if (c == '\n') {
      std::cout << "\\n";
    } else {
      std::cout << static_cast<char>(c);
    }
  }
  std::cout << '"';
}

void PrintMatrixJson(const std::string& label,
                     const std::string& payload,
                     const QrMatrix& m,
                     const std::string& svg) {
  std::cout << "{\"label\":";
  PrintJsonString(label);
  std::cout << ",\"payload\":";
  PrintJsonString(payload);
  std::cout << ",\"version\":" << m.version << ",\"size\":" << m.size
            << ",\"mask\":" << m.mask
            << ",\"alnum\":" << (m.used_alphanumeric_mode ? "true" : "false")
            << ",\"modules\":\"";
  for (uint8_t b : m.modules) {
    std::cout << (b ? '1' : '0');
  }
  std::cout << "\",\"svg\":";
  PrintJsonString(svg);
  std::cout << "}\n";
}

}  // namespace

int main() {
  const std::string fp = ComputeKeyFingerprintHex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>("boring-vault-key-v1"), 19u));
  assert(fp.size() == 64u);

  // 1. Default pairing bundle NEVER embeds raw auth token even if populated.
  PairingBundleInput safe_in;
  safe_in.server_url = "https://sync.myhome.example:8443/v1/command/";
  safe_in.vault_id = "vault-home-01";
  safe_in.key_fingerprint = fp;
  safe_in.include_ephemeral_token = false;
  safe_in.ephemeral_token = "should-never-appear-in-bundle-123456";

  const PairingQrSvgResult res1 = BuildPairingQrSvg(safe_in, 4, 4);
  const PairingQrSvgResult res2 = BuildPairingQrSvg(safe_in, 4, 4);
  assert(res1.ok() && res2.ok());
  assert(res1.bundle_text == res2.bundle_text);
  assert(res1.matrix == res2.matrix);
  assert(res1.svg == res2.svg);
  assert(!res1.includes_ephemeral_token);
  assert(res1.bundle_text.starts_with(kPairingBundlePrefix));
  assert(res1.bundle_text.find("should-never-appear") == std::string::npos);

  const PairingDecodeResult dec_safe = DecodePairingBundle(res1.bundle_text);
  assert(dec_safe.ok());
  assert(dec_safe.version == 1u);
  assert(dec_safe.server_url == "https://sync.myhome.example:8443");
  assert(dec_safe.vault_id == "vault-home-01");
  assert(dec_safe.key_fingerprint == fp);
  assert(!dec_safe.includes_ephemeral_token);
  assert(dec_safe.ephemeral_token.empty());

  // 2. Explicit token opt-in REQUIRES short-lived warning acknowledgement +
  //    positive expiration timestamp + valid token.
  PairingBundleInput tok_in = safe_in;
  tok_in.include_ephemeral_token = true;
  tok_in.acknowledged_short_lived_warning = false;
  tok_in.ephemeral_token = "short-lived-token-21c-9999";
  tok_in.token_expires_at_ms = 1766509999000LL;
  assert(EncodePairingBundle(tok_in).error ==
         PairingError::kTokenWarningNotAcknowledged);

  tok_in.acknowledged_short_lived_warning = true;
  tok_in.token_expires_at_ms = 0;
  assert(EncodePairingBundle(tok_in).error ==
         PairingError::kInvalidTokenExpiry);

  tok_in.token_expires_at_ms = 1766509999000LL;
  tok_in.ephemeral_token = "too-short";
  assert(EncodePairingBundle(tok_in).error ==
         PairingError::kInvalidEphemeralToken);

  tok_in.ephemeral_token = "short-lived-token-21c-9999";
  const PairingQrSvgResult tok_res = BuildPairingQrSvg(tok_in, 4, 4);
  assert(tok_res.ok());
  assert(tok_res.includes_ephemeral_token);
  assert(!tok_res.warning_message.empty());
  const PairingDecodeResult dec_tok = DecodePairingBundle(tok_res.bundle_text);
  assert(dec_tok.ok());
  assert(dec_tok.includes_ephemeral_token);
  assert(dec_tok.short_lived_warning);
  assert(dec_tok.ephemeral_token == "short-lived-token-21c-9999");
  assert(dec_tok.token_expires_at_ms == 1766509999000LL);

  // 3. Reject blocked Google domains, non-loopback http, bad vault ID/fp.
  {
    PairingBundleInput bad = safe_in;
    bad.server_url = "https://sync.google.com";
    assert(EncodePairingBundle(bad).error == PairingError::kInvalidServerUrl);

    bad.server_url = "http://remote.example.invalid";
    assert(EncodePairingBundle(bad).error == PairingError::kInvalidServerUrl);

    bad.server_url = "http://127.0.0.1:8080";
    assert(EncodePairingBundle(bad).ok());

    bad.vault_id = "../evil";
    assert(EncodePairingBundle(bad).error == PairingError::kInvalidVaultId);

    bad.vault_id = "ok-vault";
    bad.key_fingerprint = "not-hex-at-all!!";
    assert(EncodePairingBundle(bad).error ==
           PairingError::kInvalidKeyFingerprint);
  }

  // 4. Emit real QR matrices across Versions 1..10 (Alphanumeric & Byte modes)
  //    for independent Python ISO/IEC 18004 full decoding + RS verification!
  PrintMatrixJson("pairing_no_token", res1.bundle_text, res1.matrix, res1.svg);
  PrintMatrixJson("pairing_with_token", tok_res.bundle_text, tok_res.matrix,
                  tok_res.svg);

  // Exercise exact version ladder V1..V10 (Alphanumeric & Byte, L/M/Q/H).
  const std::vector<std::pair<std::string, QrEccLevel>> samples = {
      {"HELLO WORLD 123", QrEccLevel::kMedium},           // V1 Alnum (M)
      {"hello byte", QrEccLevel::kHigh},                  // V2 Byte (H)
      {std::string(30, 'A'), QrEccLevel::kMedium},        // V2 Alnum (M)
      {std::string(45, 'B'), QrEccLevel::kQuartile},      // V3 Alnum (Q)
      {std::string(80, 'C'), QrEccLevel::kMedium},        // V4 Alnum (M)
      {std::string(110, 'D'), QrEccLevel::kMedium},       // V5 Alnum (M)
      {std::string(140, 'E'), QrEccLevel::kMedium},       // V6 Alnum (M)
      {std::string(170, 'F'), QrEccLevel::kMedium},       // V7 Alnum (ver BCH!)
      {std::string(205, 'G'), QrEccLevel::kMedium},       // V8 Alnum (ver BCH!)
      {std::string(245, 'H'), QrEccLevel::kMedium},       // V9 Alnum (ver BCH!)
      {std::string(295, 'J'), QrEccLevel::kMedium},       // V10 Alnum (ver BCH!)
      {std::string(250, 'a'), QrEccLevel::kLow},          // V10 Byte (16-bit len!)
  };
  for (size_t i = 0; i < samples.size(); ++i) {
    const QrGenerateResult qr =
        GenerateQrMatrix(samples[i].first, samples[i].second, false);
    assert(qr.ok());
    const std::string svg = RenderQrSvg(qr.matrix, 4, 4);
    PrintMatrixJson("sample_" + std::to_string(i), samples[i].first, qr.matrix,
                    svg);
  }

  // Oversized payload > V10 capacity cleanly rejected.
  assert(GenerateQrMatrix(std::string(500, 'a'), QrEccLevel::kLow, false)
             .error == PairingError::kQrPayloadTooLarge);
  assert(GenerateQrMatrix("", QrEccLevel::kMedium, false).error ==
         PairingError::kQrPayloadEmpty);

  return 0;
}
"""


class Wave21CHygieneBudgetAndBuildGnTest(unittest.TestCase):
    def test_hygiene_gn_format_pure_targets_and_patch_budget(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                )

        # 0 patches modified; patch budget passes cleanly.
        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(report["summary"]["total_hunks"], 1052)

        # connections.json clean.
        self.assertEqual(check_connections.check(CORE), [])

        # Pure C++20 GN targets must have zero //chrome/ or //content/ deps.
        fc_gn = FOLDER_COPY_GN.read_text(encoding="utf-8")
        pb_block = extract_gn_target_block(fc_gn, 'source_set("profile_backup")')
        self.assertNotIn("//chrome/", pb_block)
        self.assertNotIn("//content/", pb_block)
        self.assertIn('"profile_backup.cc"', pb_block)
        self.assertIn('"profile_backup.h"', pb_block)

        sync_gn = SYNC_GN.read_text(encoding="utf-8")
        qr_block = extract_gn_target_block(sync_gn, 'source_set("pairing_qr")')
        self.assertNotIn("//chrome/", qr_block)
        self.assertNotIn("//content/", qr_block)
        self.assertIn('"pairing_qr.cc"', qr_block)
        self.assertIn('"pairing_qr.h"', qr_block)
        self.assertIn('"self_host_sync_scheduler.cc"', sync_gn)
        self.assertIn('"self_host_sync_scheduler.h"', sync_gn)

        # Source contracts on crypto cleansing, scheduler timer/io_task_runner,
        # and manual explicit_user_click safety.
        pb_cc = BACKUP_CC.read_text(encoding="utf-8")
        self.assertIn("OPENSSL_cleanse(", pb_cc)
        self.assertIn("SecureZeroMemory(", pb_cc)
        self.assertIn("KdfAlgorithm::kScrypt", pb_cc)
        self.assertIn("AeadAlgorithm::kAes256Gcm", pb_cc)
        self.assertIn(
            '"boring-profile-backup-v1"', BACKUP_H.read_text(encoding="utf-8")
        )

        sched_h = SCHEDULER_H.read_text(encoding="utf-8")
        sched_cc = SCHEDULER_CC.read_text(encoding="utf-8")
        self.assertIn("base::RetainingOneShotTimer", sched_h)
        self.assertIn("kDefaultAutoSyncEnabled = false", sched_h)
        self.assertIn("io_task_runner()", sched_cc)

        client_cc = SYNC_CLIENT_CC.read_text(encoding="utf-8")
        self.assertIn("ConfigureAutoSync(", client_cc)
        self.assertIn("DisableAutoSync(", client_cc)
        self.assertIn("ResumeAutoSync(", client_cc)
        self.assertIn(
            "scheduler_->status().state != AutoSyncState::kRunning", client_cc
        )
        self.assertIn("http_status == 409", client_cc)
        self.assertIn("res.conflict_paused = true;", client_cc)
        self.assertIn(
            "out.auth_error = (dec.error == folder_copy::CryptoError::kAuthFailed);",
            client_cc,
        )
        self.assertIn("res.auth_error = outcome.auth_error;", client_cc)
        self.assertNotIn("https://", client_cc)
        self.assertNotIn("http://", client_cc)
        self.assertNotIn("base::ThreadPool::PostTask(", client_cc)
        self.assertNotIn("base::ThreadPool::PostTaskAndReplyWithResult(", client_cc)

        # gn format --dry-run rc=0 on both modified BUILD.gn files.
        if CHROMIUM_159_GN.is_file():
            for gn_path in (FOLDER_COPY_GN, SYNC_GN):
                with self.subTest(gn=gn_path.relative_to(CORE).as_posix()):
                    res = subprocess.run(
                        [str(CHROMIUM_159_GN), "format", "--dry-run", str(gn_path)],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(
                        res.returncode,
                        0,
                        f"gn format --dry-run failed on {gn_path}: {res.stdout}{res.stderr}",
                    )


class Wave21CRuntimeProbesTest(unittest.TestCase):
    def test_profile_backup_encrypt_preview_tamper_and_rollback_restore_probe(
        self,
    ) -> None:
        probe_src = write_cached_probe_src(
            "wave21c_profile_backup_probe", PROFILE_BACKUP_PROBE_CPP
        )
        exe = _probe_cache.build_probe(
            "wave21c_profile_backup_probe",
            [probe_src, BACKUP_CC, CRYPTO_CC],
            include_dirs=[CORE],
            extra_flags=("/WX", "/DBORING_FOLDER_SYNC_STANDALONE"),
        )
        with make_temp_dir("w21c-backup-") as td:
            done = subprocess.run(
                [exe, td], capture_output=True, text=True, timeout=120
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("WAVE21C_PROFILE_BACKUP_PROBE_OK", done.stdout)

    def test_sync_scheduler_backoff_gpo_otr_and_conflict_pause_probe(self) -> None:
        probe_src = write_cached_probe_src(
            "wave21c_sync_scheduler_probe", SCHEDULER_PROBE_CPP
        )
        exe = _probe_cache.build_probe(
            "wave21c_sync_scheduler_probe",
            [probe_src, SCHEDULER_CC],
            include_dirs=[CORE],
            extra_flags=("/WX", "/DBORING_SYNC_SCHEDULER_STANDALONE"),
        )
        done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
        self.assertIn("WAVE21C_SYNC_SCHEDULER_PROBE_OK", done.stdout)

    def test_pairing_qr_bundle_and_iso18004_v1_to_v10_full_decode_probe(self) -> None:
        probe_src = write_cached_probe_src(
            "wave21c_pairing_qr_probe", PAIRING_QR_PROBE_CPP
        )
        exe = _probe_cache.build_probe(
            "wave21c_pairing_qr_probe",
            [probe_src, PAIRING_CC, SYNC_CONFIG_CC],
            include_dirs=[CORE],
            extra_flags=("/WX",),
        )
        done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)

        rows = [json.loads(ln) for ln in done.stdout.splitlines() if ln.strip()]
        self.assertGreaterEqual(len(rows), 14)

        seen_versions: set[int] = set()
        for row in rows:
            with self.subTest(sample=row["label"], version=row["version"]):
                size = row["size"]
                mods = row["modules"]
                self.assertEqual(len(mods), size * size)
                grid = [
                    [1 if mods[r * size + c] == "1" else 0 for c in range(size)]
                    for r in range(size)
                ]
                ver, _ecc, mask, decoded_bytes = decode_and_verify_iso18004_qr(grid)
                self.assertEqual(ver, row["version"])
                self.assertEqual(mask, row["mask"])
                self.assertEqual(decoded_bytes, row["payload"].encode("utf-8"))
                seen_versions.add(ver)

                # Reconstruct the matrix from the numeric SVG <rect> elements
                # and verify 100% module equality!
                svg_grid = parse_qr_svg_to_grid(row["svg"], module_px=4, quiet_zone=4)
                self.assertEqual(svg_grid, grid)

        # Confirm every single QR Version 1 through 10 was generated & decoded!
        self.assertEqual(seen_versions, set(range(1, 11)))


class Wave21CFuzzerAndChromium159SyntaxTest(unittest.TestCase):
    def test_standalone_and_libfuzzer_fuzz_profile_backup(self) -> None:
        fuzz_sources = [
            FUZZ_BACKUP_CC,
            BACKUP_CC,
            CRYPTO_CC,
            PAIRING_CC,
            SYNC_CONFIG_CC,
        ]
        # 1. Standalone /W3 /WX compile + bounded deterministic smoke run.
        exe = _probe_cache.build_probe(
            "fuzz_profile_backup_test",
            fuzz_sources,
            include_dirs=[CORE],
            extra_flags=(
                "/WX",
                "/DBORING_FOLDER_SYNC_STANDALONE",
                "/DBORING_FUZZ_STANDALONE",
            ),
        )
        run = subprocess.run(
            [exe, "--iters=1500"], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(run.returncode, 0, run.stdout + "\n" + run.stderr)
        self.assertIn("fuzz_profile_backup: OK", run.stdout)

        # 2. libFuzzer mode (/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION).
        if CHROMIUM_159_CLANG_CL.is_file():
            vcvars = _probe_cache.find_vcvars()
            if vcvars:
                env, _cl = _probe_cache._vcvars_env(vcvars)
                lf_cmd = [
                    str(CHROMIUM_159_CLANG_CL),
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/W4",
                    "/WX",
                    "/Zs",
                    "/DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                    "/DBORING_FOLDER_SYNC_STANDALONE",
                    f"/I{CORE}",
                    str(FUZZ_BACKUP_CC),
                    str(BACKUP_CC),
                    str(PAIRING_CC),
                    str(SYNC_CONFIG_CC),
                ]
                lf = subprocess.run(
                    lf_cmd, env=env, capture_output=True, text=True, timeout=120
                )
                self.assertEqual(
                    lf.returncode,
                    0,
                    f"libFuzzer clang-cl /Zs /W4 /WX failed:\n{lf.stdout}\n{lf.stderr}",
                )

    def test_chromium_159_clang_cl_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")

        like_obj = (
            "obj/components/boring/folder_copy/folder_copy/folder_sync_service.obj"
        )
        for src in (BACKUP_CC, SCHEDULER_CC, PAIRING_CC, SYNC_CLIENT_CC):
            with self.subTest(source=src.name):
                res = compile_with_chromium_159(src, like_obj)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
