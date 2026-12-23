#!/usr/bin/env python3
"""Offline unit tests, compiled C++20 runtime probes, Node.js QR decoder tests,
pristine Chromium 159 patch apply + gn format checks, and read-only Chromium 159
clang-cl /Zs /WX verification for Wave 21A: Live On-Page Offline QR Code
Destination Inspector.

Covers:
  1. Pure offline JS QR decoder (`qr_decoder.js`) + `node --test test_qr_decoder.js`.
  2. Pure C++20 `DecodeQrFromGrayscale` + `InspectDecodedQrPayload` +
     `FormatQrPayloadForDisplay` (`qr_inspector.{h,cc}`) with synthetic QR
     matrices (clean URL, phishing lookalike, scam blocklist, dangerous OS and
     web schemes including javascript:/data:/file:/ms-msdt:/search-ms:/cmd:/
     powershell:, shorteners, raw IP/IDN spoofs, Wi-Fi/tel/payment/UPI/crypto,
     non-QR noise rejection, and strict bounds/overflow safety).
  3. Safe destination preview bubble (`boring_qr_preview_bubble.{h,cc}`):
     lifetime safety (`delegate_` before `widget_`, `CLIENT_OWNS_WIDGET`,
     `RegisterBrowserDidClose`, `WebContentsObserver`, `WeakPtr`), OTR-safe
     clipboard (`MarkAsOffTheRecord`), tracking-param stripping, and disabled /
     extra-confirmed opening for Dangerous destinations.
  4. `protection-menu.patch` (LF-only, 0 CR bytes, `IDC_CONTENT_CONTEXT_BORING_INSPECT_QR
     50253`, `"Inspect QR code safely"` in `AppendImageItems`, clean apply on
     pristine Chromium 159.0.8154.112).
  5. `gn format --dry-run` on `guards/BUILD.gn` and Chromium 159 `clang-cl /Zs /WX`
     on `qr_inspector.cc`, `boring_qr_preview_bubble.cc`, and patched
     `render_view_context_menu.cc`.

100% offline: never mutates E:\\ung-159-112, never opens browser windows, and
never makes external network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave21_qr_inspector.py
"""

from __future__ import annotations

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
PATCHES_159 = CORE / "patches" / "159"

GUARDS_DIR = CORE / "components" / "boring" / "guards"
SCAM_DIR = CORE / "components" / "boring" / "scam"
VIEWS_BORING_DIR = (
    CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
)

QR_DECODER_JS = GUARDS_DIR / "qr_decoder.js"
TEST_QR_DECODER_JS = GUARDS_DIR / "test_qr_decoder.js"
QR_INSPECTOR_H = GUARDS_DIR / "qr_inspector.h"
QR_INSPECTOR_CC = GUARDS_DIR / "qr_inspector.cc"
QR_URL_GUARD_CC = GUARDS_DIR / "qr_url_guard.cc"
LOOKALIKE_CC = SCAM_DIR / "lookalike_brands.cc"
GUARDS_BUILD_GN = GUARDS_DIR / "BUILD.gn"
EMBED_SCRIPTS_PY = CORE / "components" / "boring" / "assistance" / "embed_scripts.py"

QR_BUBBLE_H = VIEWS_BORING_DIR / "boring_qr_preview_bubble.h"
QR_BUBBLE_CC = VIEWS_BORING_DIR / "boring_qr_preview_bubble.cc"
PROTECTION_MENU_PATCH = PATCHES_159 / "protection-menu.patch"

OWNED_FILES = (
    QR_DECODER_JS,
    TEST_QR_DECODER_JS,
    QR_INSPECTOR_H,
    QR_INSPECTOR_CC,
    GUARDS_BUILD_GN,
    QR_BUBBLE_H,
    QR_BUBBLE_CC,
    PROTECTION_MENU_PATCH,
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

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import patch_budget  # noqa: E402

EM_DASH_RE = re.compile(
    "(?:"
    + "\u2014"
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)
HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def make_temp_dir(prefix: str = "w21a-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def verify_hunk_counts(patch_text: str, label: str) -> int:
    hunks: list[tuple[str, list[str]]] = []
    in_hunk = False
    for line in patch_text.splitlines():
        if line.startswith(("diff --git ", "--- ", "+++ ")):
            in_hunk = False
            continue
        if line.startswith("@@ "):
            hunks.append((line, []))
            in_hunk = True
            continue
        if in_hunk and not line.startswith("\\"):
            hunks[-1][1].append(line)
    if not hunks:
        raise AssertionError(f"{label}: zero hunks")
    for header, lines in hunks:
        m = HUNK_HEAD_RE.match(header)
        if not m:
            raise AssertionError(f"{label}: invalid hunk header {header!r}")
        exp_old = 1 if m.group(2) is None else int(m.group(2))
        exp_new = 1 if m.group(4) is None else int(m.group(4))
        got_old = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
        got_new = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
        if (got_old, got_new) != (exp_old, exp_new):
            raise AssertionError(
                f"{label}: hunk count mismatch for {header!r}: "
                f"expected ({exp_old}, {exp_new}), got ({got_old}, {got_new})"
            )
    return len(hunks)


def compile_with_chromium_159(
    src: Path, like_obj: str, extra_includes: tuple[Path, ...] = ()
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
        for arg in cmd:
            chained.append(arg)
            if arg in ("-Igen", "/Igen"):
                chained.append(f"-I{CHROMIUM_159_FALLBACK_GEN.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                chained.append(f"-I{(CHROMIUM_159_FALLBACK_GEN / arg[6:]).as_posix()}")
        cmd = chained

    insert_at = 1
    for inc in extra_includes:
        cmd.insert(insert_at, f"-I{inc.resolve().as_posix()}")
        insert_at += 1
    cmd.insert(insert_at, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
    cmd.insert(insert_at + 1, f"-I{CORE.resolve().as_posix()}")
    cmd.extend(["/Zs", "/WX"])
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        timeout=180,
    )


def prepare_pristine_and_apply(tdp: Path, files: list[str]) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tdp, check=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=tdp, check=True)

    for rel in files:
        dst = tdp / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((CHROMIUM_159_SRC / rel).read_bytes().replace(b"\r\n", b"\n"))

    prep_series = subprocess.check_output(
        ["git", "show", "b80db38:boring-core/patches/series"],
        cwd=REPO,
        text=True,
        timeout=30,
    )
    prep_names = [
        ln.strip()
        for ln in prep_series.splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    prep_patches: list[tuple[str, bytes]] = []
    for pname in prep_names:
        for cand in (
            f"boring-core/patches/159/{pname}",
            f"boring-core/patches/{pname}",
        ):
            r = subprocess.run(
                ["git", "show", f"b80db38:{cand}"],
                cwd=REPO,
                capture_output=True,
                timeout=30,
            )
            if r.returncode == 0:
                if any(f.encode() in r.stdout for f in files):
                    prep_patches.append((cand, r.stdout.replace(b"\r\n", b"\n")))
                break

    inc_args = [f"--include={f}" for f in files]
    for cand, raw in reversed(prep_patches):
        rev = subprocess.run(
            ["git", "apply", "-R", *inc_args],
            input=raw,
            cwd=tdp,
            capture_output=True,
            timeout=30,
        )
        if rev.returncode != 0:
            raise AssertionError(
                f"Failed to reverse {cand}: {rev.stderr.decode('utf-8', 'replace')}"
            )

    chk = subprocess.run(
        [
            "git",
            "apply",
            "--check",
            *inc_args,
            str(PROTECTION_MENU_PATCH.resolve()),
        ],
        cwd=tdp,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if chk.returncode != 0:
        raise AssertionError(
            f"protection-menu.patch --check failed:\n{chk.stdout}\n{chk.stderr}"
        )
    ap = subprocess.run(
        ["git", "apply", *inc_args, str(PROTECTION_MENU_PATCH.resolve())],
        cwd=tdp,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if ap.returncode != 0:
        raise AssertionError(
            f"protection-menu.patch apply failed:\n{ap.stdout}\n{ap.stderr}"
        )


CPP20_QR_PROBE_SRC = r"""
#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/guards/qr_inspector.h"
#include "components/boring/guards/qr_url_guard.h"

namespace {

#define CHECK_TRUE(cond)                                                 \
  do {                                                                   \
    if (!(cond)) {                                                       \
      std::cerr << "FAIL line " << __LINE__ << ": " #cond << "\n";       \
      return 1;                                                          \
    }                                                                    \
  } while (0)

#define CHECK_EQ(actual, expected)                                       \
  do {                                                                   \
    const auto _a = (actual);                                            \
    const auto _e = (expected);                                          \
    if (_a != _e) {                                                      \
      std::cerr << "FAIL line " << __LINE__ << ": got '" << _a           \
                << "' expected '" << _e << "'\n";                        \
      return 1;                                                          \
    }                                                                    \
  } while (0)

// Compact ISO/IEC 18004 V1-V4 byte-mode QR encoder for runtime probe testing.
struct EncGf {
  std::array<uint8_t, 512> exp{};
  std::array<uint8_t, 256> log{};
  EncGf() {
    int x = 1;
    for (int i = 0; i < 255; ++i) {
      exp[i] = static_cast<uint8_t>(x);
      log[x] = static_cast<uint8_t>(i);
      x <<= 1;
      if (x & 0x100) x ^= 0x11D;
    }
    for (int i = 255; i < 512; ++i) exp[i] = exp[i - 255];
  }
  uint8_t Mul(uint8_t a, uint8_t b) const {
    return (a == 0 || b == 0) ? 0 : exp[log[a] + log[b]];
  }
};

std::vector<uint8_t> RsEncode(const std::vector<uint8_t>& data, int ec_count) {
  static const EncGf gf;
  std::vector<uint8_t> gen = {1};
  for (int i = 0; i < ec_count; ++i) {
    std::vector<uint8_t> next(gen.size() + 1, 0);
    const uint8_t root = gf.exp[i];
    for (size_t j = 0; j < gen.size(); ++j) {
      next[j] ^= gen[j];
      next[j + 1] ^= gf.Mul(gen[j], root);
    }
    gen = std::move(next);
  }
  std::vector<uint8_t> rem(static_cast<size_t>(ec_count), 0);
  for (uint8_t byte : data) {
    const uint8_t factor = byte ^ rem[0];
    for (int j = 0; j + 1 < ec_count; ++j) rem[j] = rem[j + 1];
    rem[ec_count - 1] = 0;
    for (int j = 0; j < ec_count; ++j) {
      rem[j] ^= gf.Mul(gen[j + 1], factor);
    }
  }
  return rem;
}

bool MaskPred(int mask, int r, int c) {
  switch (mask) {
    case 0: return ((r + c) & 1) == 0;
    case 1: return (r & 1) == 0;
    case 2: return (c % 3) == 0;
    case 3: return ((r + c) % 3) == 0;
    case 4: return (((r / 2) + (c / 3)) & 1) == 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) == 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) == 0;
    case 7: return ((((r + c) & 1) + ((r * c) % 3)) & 1) == 0;
    default: return false;
  }
}

struct QrImage {
  std::vector<uint8_t> gray;
  int width = 0;
  int height = 0;
  int dim = 0;
  std::vector<uint8_t> modules;
};

QrImage EncodeSyntheticQr(std::string_view text,
                          int version,
                          int ec_index,
                          int mask,
                          int scale = 4,
                          int quiet = 4,
                          int rotate_deg = 0,
                          bool invert = false,
                          bool inject_errors = false) {
  // EC specs for V1..V4 (ec_index: 0=L, 1=M, 2=Q, 3=H).
  constexpr int kSpecs[5][4][3] = {
      {{0, 0, 0}, {0, 0, 0}, {0, 0, 0}, {0, 0, 0}},
      {{26, 7, 1}, {26, 10, 1}, {26, 13, 1}, {26, 17, 1}},
      {{44, 10, 1}, {44, 16, 1}, {44, 22, 1}, {44, 28, 1}},
      {{70, 15, 1}, {70, 26, 1}, {70, 18, 2}, {70, 22, 2}},
      {{100, 20, 1}, {100, 18, 2}, {100, 26, 2}, {100, 16, 4}},
  };
  constexpr int kEcFmt[4] = {1, 0, 3, 2};
  const int total_cw = kSpecs[version][ec_index][0];
  const int ec_per_block = kSpecs[version][ec_index][1];
  const int num_blocks = kSpecs[version][ec_index][2];
  const int total_data_cw = total_cw - ec_per_block * num_blocks;

  std::vector<uint8_t> bits;
  auto push_bits = [&](uint32_t val, int n) {
    for (int i = n - 1; i >= 0; --i) bits.push_back((val >> i) & 1U);
  };
  push_bits(0b0100, 4);
  push_bits(static_cast<uint32_t>(text.size()), 8);
  for (unsigned char c : text) push_bits(c, 8);
  const size_t max_bits = static_cast<size_t>(total_data_cw) * 8U;
  const int term = static_cast<int>(std::min<size_t>(4, max_bits - bits.size()));
  push_bits(0, term);
  while (bits.size() % 8 != 0) bits.push_back(0);

  std::vector<uint8_t> data_cw;
  for (size_t i = 0; i < bits.size(); i += 8) {
    uint8_t b = 0;
    for (size_t j = 0; j < 8; ++j) b = static_cast<uint8_t>((b << 1) | bits[i + j]);
    data_cw.push_back(b);
  }
  const uint8_t pads[2] = {0xEC, 0x11};
  size_t pi = 0;
  while (data_cw.size() < static_cast<size_t>(total_data_cw)) {
    data_cw.push_back(pads[pi++ & 1]);
  }

  const int dpb = total_data_cw / num_blocks;
  std::vector<std::vector<uint8_t>> dblocks, eblocks;
  for (int b = 0; b < num_blocks; ++b) {
    std::vector<uint8_t> slice(data_cw.begin() + b * dpb,
                               data_cw.begin() + (b + 1) * dpb);
    eblocks.push_back(RsEncode(slice, ec_per_block));
    dblocks.push_back(std::move(slice));
  }
  std::vector<uint8_t> inter;
  for (int i = 0; i < dpb; ++i)
    for (int b = 0; b < num_blocks; ++b) inter.push_back(dblocks[b][i]);
  for (int i = 0; i < ec_per_block; ++i)
    for (int b = 0; b < num_blocks; ++b) inter.push_back(eblocks[b][i]);

  const int dim = 17 + 4 * version;
  std::vector<uint8_t> mat(dim * dim, 0);
  std::vector<uint8_t> fn(dim * dim, 0);
  auto set_fn = [&](int r, int c, bool dark) {
    if (r < 0 || r >= dim || c < 0 || c >= dim) return;
    mat[r * dim + c] = dark ? 1 : 0;
    fn[r * dim + c] = 1;
  };
  auto place_finder = [&](int top, int left) {
    for (int dr = -1; dr <= 7; ++dr) {
      for (int dc = -1; dc <= 7; ++dc) {
        const bool border = dr == -1 || dr == 7 || dc == -1 || dc == 7;
        const bool outer = dr == 0 || dr == 6 || dc == 0 || dc == 6;
        const bool inner = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        set_fn(top + dr, left + dc, !border && (outer || inner));
      }
    }
  };
  place_finder(0, 0);
  place_finder(0, dim - 7);
  place_finder(dim - 7, 0);
  for (int i = 8; i < dim - 8; ++i) {
    set_fn(6, i, (i & 1) == 0);
    set_fn(i, 6, (i & 1) == 0);
  }
  if (version >= 2) {
    const int center = dim - 7;
    for (int dr = -2; dr <= 2; ++dr) {
      for (int dc = -2; dc <= 2; ++dc) {
        set_fn(center + dr, center + dc, std::max(std::abs(dr), std::abs(dc)) != 1);
      }
    }
  }
  for (int i = 0; i <= 8; ++i) {
    if (i != 6) {
      fn[8 * dim + i] = 1;
      fn[i * dim + 8] = 1;
    }
  }
  for (int i = 0; i < 8; ++i) {
    fn[8 * dim + (dim - 1 - i)] = 1;
    fn[(dim - 1 - i) * dim + 8] = 1;
  }
  set_fn(4 * version + 9, 8, true);

  size_t bit_idx = 0;
  bool upward = true;
  for (int right_col = dim - 1; right_col >= 1; right_col -= 2) {
    if (right_col == 6) right_col = 5;
    for (int vert = 0; vert < dim; ++vert) {
      const int r = upward ? (dim - 1 - vert) : vert;
      for (int dx = 0; dx < 2; ++dx) {
        const int c = right_col - dx;
        if (fn[r * dim + c]) continue;
        uint8_t bit = 0;
        if (bit_idx < inter.size() * 8U) {
          bit = (inter[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1U;
          ++bit_idx;
        }
        if (MaskPred(mask, r, c)) bit ^= 1U;
        mat[r * dim + c] = bit;
      }
    }
    upward = !upward;
  }

  const uint16_t fmt_data = static_cast<uint16_t>((kEcFmt[ec_index] << 3) | mask);
  uint16_t rem = static_cast<uint16_t>(fmt_data << 10);
  for (int b = 14; b >= 10; --b) {
    if ((rem >> b) & 1U) rem ^= static_cast<uint16_t>(0x537U << (b - 10));
  }
  const uint16_t fmt = static_cast<uint16_t>(((fmt_data << 10) | rem) ^ 0x5412U);
  constexpr int kPC[15][2] = {
      {8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
      {7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
  };
  for (int i = 0; i < 15; ++i) {
    mat[kPC[i][0] * dim + kPC[i][1]] = (fmt >> (14 - i)) & 1U;
  }
  for (int i = 0; i < 7; ++i) {
    mat[(dim - 1 - i) * dim + 8] = (fmt >> (14 - i)) & 1U;
  }
  for (int i = 0; i < 8; ++i) {
    mat[8 * dim + (dim - 8 + i)] = (fmt >> (7 - i)) & 1U;
  }

  if (inject_errors) {
    mat[12 * dim + 12] ^= 1U;
    mat[14 * dim + 15] ^= 1U;
    mat[16 * dim + 11] ^= 1U;
  }

  const int total_mod = dim + 2 * quiet;
  const int w = total_mod * scale;
  const int h = total_mod * scale;
  std::vector<uint8_t> gray(static_cast<size_t>(w) * static_cast<size_t>(h), 248);
  for (int y = 0; y < h; ++y) {
    const int mr0 = (y / scale) - quiet;
    for (int x = 0; x < w; ++x) {
      const int mc0 = (x / scale) - quiet;
      int mr = mr0;
      int mc = mc0;
      if (rotate_deg == 90) {
        mr = dim - 1 - mc0;
        mc = mr0;
      } else if (rotate_deg == 180) {
        mr = dim - 1 - mr0;
        mc = dim - 1 - mc0;
      } else if (rotate_deg == 270) {
        mr = mc0;
        mc = dim - 1 - mr0;
      }
      bool dark = (mr >= 0 && mr < dim && mc >= 0 && mc < dim) &&
                  (mat[mr * dim + mc] == 1);
      if (invert) dark = !dark;
      gray[static_cast<size_t>(y) * static_cast<size_t>(w) + static_cast<size_t>(x)] =
          dark ? 14 : 246;
    }
  }
  return {std::move(gray), w, h, dim, std::move(mat)};
}

bool HasNoEmDash(const boring::guards::QrInspectionResult& res) {
  const std::string em = "\xE2\x80\x94";
  if (res.summary.find(em) != std::string::npos) return false;
  if (res.display_payload.find(em) != std::string::npos) return false;
  for (const auto& r : res.reasons) {
    if (r.find(em) != std::string::npos) return false;
  }
  return true;
}

}  // namespace

int main() {
  using namespace boring::guards;

  // 1. End-to-end synthetic QR matrix decode + inspect: Clean HTTPS URL (V4-M).
  {
    const std::string url = "https://github.com/JD-D3V/boring-web-browser";
    const QrImage img = EncodeSyntheticQr(url, /*version=*/4, /*ec=*/1, /*mask=*/3, 4, 4);
    const QrDecodeResult dec = DecodeQrFromGrayscale(img.gray, img.width, img.height);
    CHECK_TRUE(dec.ok);
    CHECK_EQ(dec.payload, url);
    CHECK_EQ(dec.version, 4);

    const QrInspectionResult ins = InspectDecodedQrPayload(dec.payload);
    CHECK_TRUE(ins.verdict == QrRiskVerdict::kSafe);
    CHECK_EQ(ins.verdict_label, std::string("Safe"));
    CHECK_TRUE(ins.payload_kind == QrPayloadKind::kWebUrl);
    CHECK_TRUE(ins.is_navigable_web_url);
    CHECK_TRUE(ins.open_allowed);
    CHECK_TRUE(!ins.requires_extra_confirm);
    CHECK_TRUE(!ins.open_blocked);
    CHECK_TRUE(HasNoEmDash(ins));
  }

  // 2. End-to-end synthetic QR decode + inspect: Phishing lookalike URL (V2-M).
  {
    const std::string url = "https://paypa1.com/login";
    const QrImage img = EncodeSyntheticQr(url, /*version=*/2, /*ec=*/1, /*mask=*/5, 5, 4);
    const QrDecodeResult dec = DecodeQrFromGrayscale(img.gray, img.width, img.height);
    CHECK_TRUE(dec.ok);
    CHECK_EQ(dec.payload, url);

    const QrInspectionResult ins = InspectDecodedQrPayload(dec.payload);
    CHECK_TRUE(ins.verdict == QrRiskVerdict::kDangerous);
    CHECK_EQ(ins.verdict_label, std::string("Dangerous"));
    CHECK_EQ(ins.lookalike_brand, std::string("paypal.com"));
    CHECK_TRUE(ins.requires_extra_confirm);
    CHECK_TRUE(!ins.open_blocked);
    CHECK_TRUE(HasNoEmDash(ins));
  }

  // 3. End-to-end synthetic QR decode + inspect: javascript: and ms-msdt: payloads.
  {
    const std::string js = "javascript:alert(1)";
    const QrImage img1 = EncodeSyntheticQr(js, /*version=*/2, /*ec=*/2, /*mask=*/2, 4, 4);
    const QrDecodeResult d1 = DecodeQrFromGrayscale(img1.gray, img1.width, img1.height);
    CHECK_TRUE(d1.ok);
    CHECK_EQ(d1.payload, js);
    const QrInspectionResult ins1 = InspectDecodedQrPayload(d1.payload);
    CHECK_TRUE(ins1.verdict == QrRiskVerdict::kDangerous);
    CHECK_TRUE(ins1.payload_kind == QrPayloadKind::kDangerousScheme);
    CHECK_TRUE(ins1.open_blocked);
    CHECK_TRUE(!ins1.open_allowed);
    CHECK_TRUE(HasNoEmDash(ins1));

    const std::string msdt = "ms-msdt:/id PCWDiag";
    const QrImage img2 = EncodeSyntheticQr(msdt, /*version=*/2, /*ec=*/1, /*mask=*/6, 4, 4);
    const QrDecodeResult d2 = DecodeQrFromGrayscale(img2.gray, img2.width, img2.height);
    CHECK_TRUE(d2.ok);
    CHECK_EQ(d2.payload, msdt);
    const QrInspectionResult ins2 = InspectDecodedQrPayload(d2.payload);
    CHECK_TRUE(ins2.verdict == QrRiskVerdict::kDangerous);
    CHECK_TRUE(ins2.payload_kind == QrPayloadKind::kDangerousScheme);
    CHECK_TRUE(ins2.open_blocked);
    CHECK_TRUE(!ins2.open_allowed);
    CHECK_TRUE(HasNoEmDash(ins2));

    // Additional dangerous schemes (including control-char obfuscation).
    const char* extra_dangerous[] = {
        "data:text/html,<h1>phish</h1>",
        "file:///C:/Windows/System32/cmd.exe",
        "search-ms:query=invoice&crumb=location:\\\\evil\\share",
        "cmd:/c whoami",
        "powershell:-EncodedCommand AAAA",
        "  ms-\nmsdt:/id PCWDiagnostic",
    };
    for (const char* p : extra_dangerous) {
      const QrInspectionResult r = InspectDecodedQrPayload(p);
      CHECK_TRUE(r.verdict == QrRiskVerdict::kDangerous);
      CHECK_TRUE(r.open_blocked);
      CHECK_TRUE(!r.open_allowed);
      CHECK_TRUE(HasNoEmDash(r));
    }
  }

  // 4. End-to-end synthetic QR decode + inspect: Shortener (V1-L).
  {
    const std::string short_url = "https://bit.ly/3x";
    const QrImage img = EncodeSyntheticQr(short_url, /*version=*/1, /*ec=*/0, /*mask=*/1, 4, 4);
    const QrDecodeResult dec = DecodeQrFromGrayscale(img.gray, img.width, img.height);
    CHECK_TRUE(dec.ok);
    CHECK_EQ(dec.payload, short_url);
    const QrInspectionResult ins = InspectDecodedQrPayload(dec.payload);
    CHECK_TRUE(ins.verdict == QrRiskVerdict::kCaution);
    CHECK_EQ(ins.verdict_label, std::string("Caution"));
    CHECK_TRUE((ins.url_risk_flags &
                static_cast<uint32_t>(DestinationRiskFlag::kUrlShortener)) != 0);
    CHECK_TRUE(ins.open_allowed);
    CHECK_TRUE(!ins.requires_extra_confirm);
    CHECK_TRUE(HasNoEmDash(ins));
  }

  // 5. Scam blocklist match, raw IP, punycode IDN spoof, HTTP vs localhost.
  {
    QrInspectionContext scam_ctx;
    scam_ctx.scam_list_matched = true;
    const QrInspectionResult scam_res =
        InspectDecodedQrPayload("https://listed-phish.invalid/login", scam_ctx);
    CHECK_TRUE(scam_res.verdict == QrRiskVerdict::kDangerous);
    CHECK_TRUE(scam_res.requires_extra_confirm);
    CHECK_TRUE(HasNoEmDash(scam_res));

    const QrInspectionResult ip_res =
        InspectDecodedQrPayload("http://198.51.100.5/login");
    CHECK_TRUE(ip_res.verdict == QrRiskVerdict::kDangerous);
    CHECK_TRUE(ip_res.requires_extra_confirm);

    const QrInspectionResult idn_res =
        InspectDecodedQrPayload("https://xn--80ak6aa92e.com/");
    CHECK_TRUE(idn_res.verdict == QrRiskVerdict::kDangerous);
    CHECK_TRUE(idn_res.requires_extra_confirm);

    const QrInspectionResult http_res =
        InspectDecodedQrPayload("http://example.invalid/article");
    CHECK_TRUE(http_res.verdict == QrRiskVerdict::kCaution);

    const QrInspectionResult local_res =
        InspectDecodedQrPayload("http://localhost:3000/docs");
    CHECK_TRUE(local_res.verdict == QrRiskVerdict::kSafe);

    // Open-redirect wrapped lookalike brand must escalate to Dangerous with
    // extra confirmation (never downgraded to Caution).
    const QrInspectionResult redir_lookalike = InspectDecodedQrPayload(
        "https://redirect.invalid/go?url=https://paypa1-verify.invalid/login");
    CHECK_TRUE(redir_lookalike.verdict == QrRiskVerdict::kDangerous);
    CHECK_EQ(redir_lookalike.lookalike_brand, std::string("paypal.com"));
    CHECK_TRUE(redir_lookalike.requires_extra_confirm);
    CHECK_TRUE(HasNoEmDash(redir_lookalike));

    // Open-redirect wrapped dangerous Windows scheme must escalate to Dangerous.
    const QrInspectionResult redir_os_scheme = InspectDecodedQrPayload(
        "https://redirect.invalid/go?url=ms-msdt:/id%20PCWDiagnostic");
    CHECK_TRUE(redir_os_scheme.verdict == QrRiskVerdict::kDangerous);
    CHECK_TRUE((redir_os_scheme.url_risk_flags &
                static_cast<uint32_t>(DestinationRiskFlag::kDangerousScheme)) != 0);
    CHECK_TRUE(redir_os_scheme.requires_extra_confirm);
    CHECK_TRUE(HasNoEmDash(redir_os_scheme));

    // Control characters inside HTTP(S) URLs must be stripped from raw_payload
    // so downstream clipboard stripping never leaks raw tab/CR/LF bytes.
    const QrInspectionResult ctrl_url = InspectDecodedQrPayload(
        "  https://safe.invalid/\t?utm_source=qr\r\n  ");
    CHECK_EQ(ctrl_url.raw_payload,
             std::string("https://safe.invalid/?utm_source=qr"));
    CHECK_TRUE(ctrl_url.raw_payload.find('\t') == std::string::npos);
    CHECK_TRUE(ctrl_url.raw_payload.find('\r') == std::string::npos);
    CHECK_TRUE(ctrl_url.raw_payload.find('\n') == std::string::npos);
  }

  // 6. Non-URL QR payload classification (Wi-Fi, tel, UPI/EMV payment, crypto,
  //    contact, plain text, empty).
  {
    const auto wpa = InspectDecodedQrPayload("WIFI:T:WPA;S:GuestNet;P:secret;;");
    CHECK_TRUE(wpa.payload_kind == QrPayloadKind::kWifiConfig);
    CHECK_TRUE(wpa.verdict == QrRiskVerdict::kSafe);
    CHECK_TRUE(!wpa.open_allowed);
    CHECK_TRUE(HasNoEmDash(wpa));

    const auto open_wifi = InspectDecodedQrPayload("WIFI:T:nopass;S:Airport;;");
    CHECK_TRUE(open_wifi.payload_kind == QrPayloadKind::kWifiConfig);
    CHECK_TRUE(open_wifi.verdict == QrRiskVerdict::kCaution);

    const auto tel = InspectDecodedQrPayload("tel:+18005550199");
    CHECK_TRUE(tel.payload_kind == QrPayloadKind::kPhoneCall);
    CHECK_TRUE(tel.verdict == QrRiskVerdict::kCaution);
    CHECK_TRUE(!tel.open_allowed);

    const auto upi = InspectDecodedQrPayload("upi://pay?pa=shop@upi&am=250");
    CHECK_TRUE(upi.payload_kind == QrPayloadKind::kPaymentOrUpi);
    CHECK_TRUE(upi.verdict == QrRiskVerdict::kCaution);

    const auto emv = InspectDecodedQrPayload("00020101021126360014A0000006770101116304ABCD");
    CHECK_TRUE(emv.payload_kind == QrPayloadKind::kPaymentOrUpi);
    CHECK_TRUE(emv.verdict == QrRiskVerdict::kCaution);

    const auto btc = InspectDecodedQrPayload("bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
    CHECK_TRUE(btc.payload_kind == QrPayloadKind::kCryptoAddress);
    CHECK_TRUE(btc.verdict == QrRiskVerdict::kCaution);

    const auto vcard = InspectDecodedQrPayload("BEGIN:VCARD\nFN:Jane\nEND:VCARD");
    CHECK_TRUE(vcard.payload_kind == QrPayloadKind::kContactOrEvent);
    CHECK_TRUE(vcard.verdict == QrRiskVerdict::kSafe);

    const auto plain = InspectDecodedQrPayload("Table 14 order token");
    CHECK_TRUE(plain.payload_kind == QrPayloadKind::kPlainText);
    CHECK_TRUE(plain.verdict == QrRiskVerdict::kSafe);

    const auto empty = InspectDecodedQrPayload("   ");
    CHECK_TRUE(empty.payload_kind == QrPayloadKind::kEmpty);
    CHECK_TRUE(empty.verdict == QrRiskVerdict::kCaution);
  }

  // 7. Rotated, inverted, RS error recovery, and non-zero stride decoding.
  {
    const std::string payload = "https://rs.invalid/ok";
    for (int deg : {90, 180, 270}) {
      const QrImage img = EncodeSyntheticQr(payload, 2, 1, 4, 4, 4, deg, false, false);
      const QrDecodeResult d = DecodeQrFromGrayscale(img.gray, img.width, img.height);
      CHECK_TRUE(d.ok);
      CHECK_EQ(d.payload, payload);
    }
    const QrImage inv = EncodeSyntheticQr(payload, 2, 1, 4, 4, 4, 0, true, false);
    const QrDecodeResult di = DecodeQrFromGrayscale(inv.gray, inv.width, inv.height);
    CHECK_TRUE(di.ok);
    CHECK_EQ(di.payload, payload);

    const QrImage dmg = EncodeSyntheticQr(payload, 2, 1, 4, 4, 4, 0, false, true);
    const QrDecodeResult dd = DecodeQrFromGrayscale(dmg.gray, dmg.width, dmg.height);
    CHECK_TRUE(dd.ok);
    CHECK_EQ(dd.payload, payload);

    // Padded row stride > width.
    const int padded_stride = dmg.width + 17;
    std::vector<uint8_t> strided(static_cast<size_t>(padded_stride) * dmg.height, 99);
    for (int y = 0; y < dmg.height; ++y) {
      std::copy(dmg.gray.begin() + y * dmg.width,
                dmg.gray.begin() + (y + 1) * dmg.width,
                strided.begin() + y * padded_stride);
    }
    const QrDecodeResult ds = DecodeQrFromGrayscale(
        strided.data(), dmg.width, dmg.height, padded_stride);
    CHECK_TRUE(ds.ok);
    CHECK_EQ(ds.payload, payload);
  }

  // 8. Non-QR noise rejection and malformed/oversized bounds safety.
  {
    std::vector<uint8_t> white(100 * 100, 255);
    CHECK_TRUE(!DecodeQrFromGrayscale(white, 100, 100).ok);

    std::vector<uint8_t> noise(100 * 100, 0);
    uint32_t seed = 0xDEADBEEF;
    for (auto& px : noise) {
      seed = seed * 1664525U + 1013904223U;
      px = static_cast<uint8_t>(seed >> 24);
    }
    CHECK_TRUE(!DecodeQrFromGrayscale(noise, 100, 100).ok);

    CHECK_TRUE(!DecodeQrFromGrayscale(nullptr, 100, 100).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(white.data(), 0, 100).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(white.data(), -5, 100).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(white.data(), 20, 20).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(white.data(), 2049, 2049).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(white.data(), std::numeric_limits<int>::max(),
                                      std::numeric_limits<int>::max()).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(white.data(), 100, 100, 50).ok);
    CHECK_TRUE(!DecodeQrFromGrayscale(std::vector<uint8_t>(10), 100, 100).ok);
  }

  // 9. Display truncation & bidi/control sanitization.
  {
    std::string hostile = "https://safe.invalid/\xE2\x80\xAE" "evil\n\tpath";
    const std::string cleaned = FormatQrPayloadForDisplay(hostile, 24);
    CHECK_TRUE(cleaned.find("\xE2\x80\xAE") == std::string::npos);
    CHECK_TRUE(cleaned.find('\n') == std::string::npos);
    CHECK_TRUE(cleaned.size() <= 27);
    CHECK_TRUE(cleaned.ends_with("..."));
  }

  std::cout << "W21A_QR_INSPECTOR_PROBE_OK\n";
  return 0;
}
"""


class QrInspectorCpp20ProbeTest(unittest.TestCase):
    def test_compiled_cpp20_runtime_probe(self) -> None:
        with make_temp_dir("w21a-probe-") as td:
            probe_cc = Path(td) / "w21a_qr_inspector_probe.cc"
            probe_cc.write_text(CPP20_QR_PROBE_SRC, encoding="utf-8")
            exe = _probe_cache.build_probe(
                "w21a_qr_inspector_probe",
                [probe_cc, QR_INSPECTOR_CC, QR_URL_GUARD_CC, LOOKALIKE_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("W21A_QR_INSPECTOR_PROBE_OK", done.stdout)


class QrDecoderNodeTest(unittest.TestCase):
    def test_node_qr_decoder_unit_tests(self) -> None:
        done = subprocess.run(
            ["node", "--test", str(TEST_QR_DECODER_JS)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"node --test failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class QrInspectorContractsAndHygieneTest(unittest.TestCase):
    def test_hygiene_no_bom_no_em_dash_no_forbidden_word_no_passport_sites(
        self,
    ) -> None:
        for path in (*OWNED_FILES, Path(__file__)):
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
            )
            if path != Path(__file__):
                self.assertNotIn("kPassportKnownSites", text, str(path))

    def test_qr_inspector_is_pure_cpp20_without_chrome_or_content_deps(self) -> None:
        for path in (QR_INSPECTOR_H, QR_INSPECTOR_CC):
            text = path.read_text(encoding="utf-8")
            for m in re.finditer(r'^\s*#\s*include\s+"([^"]+)"', text, re.MULTILINE):
                inc = m.group(1)
                self.assertFalse(inc.startswith("chrome/"), f"{path.name}: {inc}")
                self.assertFalse(inc.startswith("content/"), f"{path.name}: {inc}")
                self.assertFalse(inc.startswith("base/"), f"{path.name}: {inc}")

        gn_text = GUARDS_BUILD_GN.read_text(encoding="utf-8")
        for needle in (
            '"qr_inspector.cc",',
            '"qr_inspector.h",',
            'action("qr_scripts")',
            '"qr_decoder.js"',
            "qr_decoder_scripts.h",
            "kQrDecoderScript=",
        ):
            self.assertIn(needle, gn_text, needle)

    def test_bubble_lifetime_otr_and_danger_guard_contracts(self) -> None:
        h_text = QR_BUBBLE_H.read_text(encoding="utf-8")
        cc_text = QR_BUBBLE_CC.read_text(encoding="utf-8")

        # `delegate_` MUST be declared before `widget_` so delegate outlives
        # CLIENT_OWNS_WIDGET Widget on teardown.
        self.assertLess(
            h_text.index("std::unique_ptr<views::BubbleDialogDelegate> delegate_;"),
            h_text.index("std::unique_ptr<views::Widget> widget_;"),
            "delegate_ must be declared before widget_",
        )

        for needle in (
            "RegisterBrowserDidClose(",
            "RegisterActiveTabDidChange(",
            "WebContentsDestroyed()",
            "PrimaryPageChanged(",
            "views::BubbleDialogDelegate::CreateBubble(",
            "MarkAsOffTheRecord()",
            "boring::StripTrackingParamsForCopy(",
            "boring::ScamService::GetInstance()",
            "boring::guards::InspectDecodedQrPayload(",
            "boring::guards::DecodeQrFromGrayscale(",
            "CopyFromSurface(",
            "ExecuteJavaScriptInIsolatedWorld(",
            "ISOLATED_WORLD_ID_CHROME_INTERNAL",
            'u"Open link"',
            'u"Open anyway"',
            'u"Copy clean link"',
            'u"Cancel"',
            "open_btn->SetEnabled(false)",
            "danger_confirm_armed_",
            "frame == contents->GetPrimaryMainFrame()",
            "frame->GetView()",
            "frame_view != main_view",
            "inspection.embedded_target",
            "scam->IsListed(embedded_url)",
        ):
            self.assertIn(needle, cc_text, needle)

        # Zero network fetch APIs in QR bubble or decoder.
        for forbidden in (
            "SimpleURLLoader",
            "URLLoaderFactory",
            "fetch(",
            "XMLHttpRequest",
        ):
            self.assertNotIn(forbidden, cc_text)
            self.assertNotIn(forbidden, QR_DECODER_JS.read_text(encoding="utf-8"))

    def test_embed_scripts_generates_qr_decoder_header(self) -> None:
        with make_temp_dir("w21a-embed-") as td:
            out_h = Path(td) / "qr_decoder_scripts.h"
            res = subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(out_h),
                    f"kQrDecoderScript={QR_DECODER_JS}",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            text = out_h.read_text(encoding="utf-8")
            self.assertIn("inline constexpr char kQrDecoderScript[]", text)
            self.assertIn("inspectImageAtPoint", text)

    def test_protection_menu_patch_lf_only_budget_and_idc_50253(self) -> None:
        raw = PROTECTION_MENU_PATCH.read_bytes()
        self.assertEqual(raw.count(b"\r"), 0, "CR bytes found in protection-menu.patch")
        text = raw.decode("utf-8")
        verify_hunk_counts(text, PROTECTION_MENU_PATCH.name)

        for needle in (
            "+#define IDC_CONTENT_CONTEXT_BORING_INSPECT_QR 50253",
            '+      "../ui/views/boring/boring_qr_preview_bubble.cc",',
            '+      "../ui/views/boring/boring_qr_preview_bubble.h",',
            '+      "//components/boring/guards",',
            '+      "//components/boring/scam",',
            '+#include "chrome/browser/ui/views/boring/boring_qr_preview_bubble.h"',
            "+    menu_model_.AddItem(IDC_CONTENT_CONTEXT_BORING_INSPECT_QR,",
            '+                        u"Inspect QR code safely");',
            "+  void BoringInspectQrCode();",
            "+  BoringQrPreviewBubble::InspectImageAtPoint(",
        ):
            self.assertIn(needle, text, needle)

        # Ensure IDC 50253 does not collide with any Chromium or Boring IDC.
        if (CHROMIUM_159_SRC / "chrome/app/chrome_command_ids.h").is_file():
            cr_ids = (CHROMIUM_159_SRC / "chrome/app/chrome_command_ids.h").read_text(
                encoding="utf-8", errors="replace"
            )
            self.assertIsNone(
                re.search(r"^\s*#define\s+IDC_\w+\s+50253\b", cr_ids, re.M)
            )

        boring_50253 = []
        for p in sorted(PATCHES_159.glob("*.patch")):
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^\+\s*#define\s+(IDC_\w+)\s+50253\b", ln)
                if m:
                    boring_50253.append((p.name, m.group(1)))
        self.assertEqual(
            boring_50253,
            [("protection-menu.patch", "IDC_CONTENT_CONTEXT_BORING_INSPECT_QR")],
        )

        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(report["summary"]["total_hunks"], 1055)


class PristinePatchApplyAndClang159Test(unittest.TestCase):
    def test_pristine_patch_apply_and_gn_format(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest("Read-only Chromium 159 source tree not present")

        files = [
            "chrome/app/chrome_command_ids.h",
            "chrome/browser/renderer_context_menu/BUILD.gn",
            "chrome/browser/renderer_context_menu/render_view_context_menu.h",
            "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
        ]
        with make_temp_dir("w21a-apply-") as td:
            tdp = Path(td)
            prepare_pristine_and_apply(tdp, files)

            if CHROMIUM_159_GN.is_file():
                res = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--dry-run", str(GUARDS_BUILD_GN)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"gn format --dry-run failed on guards/BUILD.gn:\n{res.stdout}\n{res.stderr}",
                )
                rcm_gn = tdp / "chrome/browser/renderer_context_menu/BUILD.gn"
                res_parse = subprocess.run(
                    [str(CHROMIUM_159_GN), "format", "--dump-tree=text", str(rcm_gn)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    res_parse.returncode,
                    0,
                    f"gn format parse failed on renderer_context_menu/BUILD.gn:\n"
                    f"{res_parse.stdout}\n{res_parse.stderr}",
                )

    def test_chromium_159_clang_cl_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")

        # 1. Pure C++20 qr_inspector.cc
        res_insp = compile_with_chromium_159(
            QR_INSPECTOR_CC,
            "obj/components/boring/guards/guards/qr_url_guard.obj",
        )
        self.assertEqual(
            res_insp.returncode,
            0,
            f"clang-cl /Zs /WX failed on qr_inspector.cc:\n"
            f"STDOUT:\n{res_insp.stdout}\nSTDERR:\n{res_insp.stderr}",
        )

        # 2. boring_qr_preview_bubble.cc (with generated qr_decoder_scripts.h)
        #    and patched render_view_context_menu.cc
        files = [
            "chrome/app/chrome_command_ids.h",
            "chrome/browser/renderer_context_menu/BUILD.gn",
            "chrome/browser/renderer_context_menu/render_view_context_menu.h",
            "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
        ]
        with make_temp_dir("w21a-clang-") as td:
            tdp = Path(td)
            prepare_pristine_and_apply(tdp, files)

            gen_hdr = tdp / "components/boring/guards/qr_decoder_scripts.h"
            gen_hdr.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(gen_hdr),
                    f"kQrDecoderScript={QR_DECODER_JS}",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

            targets = (
                (
                    QR_BUBBLE_CC,
                    "obj/chrome/browser/renderer_context_menu/impl/render_view_context_menu.obj",
                ),
                (
                    tdp
                    / "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
                    "obj/chrome/browser/renderer_context_menu/impl/render_view_context_menu.obj",
                ),
            )
            for src, like_obj in targets:
                with self.subTest(source=src.name):
                    res = compile_with_chromium_159(
                        src, like_obj, extra_includes=(tdp,)
                    )
                    self.assertEqual(
                        res.returncode,
                        0,
                        f"clang-cl /Zs /WX failed on {src.name}:\n"
                        f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
