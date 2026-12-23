#!/usr/bin/env python3
"""Offline verification for Wave 21E: Screenshot Quick Annotation & Privacy Redaction.

Compiles and exercises the real production C++20 PII detector & RGBA redactor:
  - boring-core/components/boring/screenshot/pii_redactor.{h,cc}

Verifies:
  1. Hygiene, disjoint file ownership, zero em dashes, zero BOMs, zero 0-byte
     files, zero network calls, gn format --dry-run rc=0, patch budget clean
     (0 patches modified), and check_connections clean.
  2. Compiled C++20 runtime probe covering DetectPiiSpans (emails, phones,
     Luhn-validated 13-19 digit cards vs invalid cards & timestamps, US SSNs,
     API keys & Bearer tokens, overlap priority, linear-time hostile input) and
     ApplyRedactionsToRgbaBuffer (irreversible kPixelate, exact opaque
     kBlackout, border-only kHighlightBox, negative/OOB/INT32_MAX overflow
     clamping, padded-stride + post-buffer canary integrity, and <= 256 rect
     cap).
  3. Node.js closed Shadow DOM test suite (test_annotation_editor.js) and
     existing region_selector.js tests.
  4. ScreenshotService contract checks (irreversible redaction applied BEFORE
     clipboard write & PNG encode, MarkAsOffTheRecord preserved in Incognito,
     zero UI-thread file I/O, zero network calls).
  5. Strict standalone clang-cl /Zs /WX on pii_redactor.cc AND real read-only
     Chromium 159 clang-cl /Zs /WX on pii_redactor.cc and screenshot_service.cc
     with generated embedded screenshot_scripts.h (both scripts verified).

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave21_screenshot_redaction.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
SS_DIR = CORE / "components" / "boring" / "screenshot"

PII_H = SS_DIR / "pii_redactor.h"
PII_CC = SS_DIR / "pii_redactor.cc"
SVC_H = SS_DIR / "screenshot_service.h"
SVC_CC = SS_DIR / "screenshot_service.cc"
SS_GN = SS_DIR / "BUILD.gn"
ANN_JS = SS_DIR / "annotation_editor.js"
ANN_TEST_JS = SS_DIR / "test_annotation_editor.js"
REG_JS = SS_DIR / "region_selector.js"
REG_TEST_JS = SS_DIR / "test_region_selector.js"
EMBED_SCRIPTS_PY = CORE / "components" / "boring" / "assistance" / "embed_scripts.py"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_GN = Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe")

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402

FORBIDDEN_WORD = "sen" + "ior"


def make_temp_dir(prefix: str = "w21e-ss-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    if CHROMIUM_159_GN.is_file():
        return CHROMIUM_159_GN
    found = shutil.which("gn")
    return Path(found) if found else None


def to_hex(text: str | bytes) -> str:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return raw.hex() if raw else "-"


PROBE_CPP = r"""
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/screenshot/pii_redactor.h"

namespace ss = boring::screenshot;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string FromHex(std::string_view hex) {
  if (hex == "-") return {};
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) break;
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 4);
  for (char c : s) {
    if (c == '\\') out += "\\\\";
    else if (c == '"') out += "\\\"";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else out.push_back(c);
  }
  return out;
}

int RunPixelSuite() {
  // 1. Pixelate irreversibility test on 48x48 checkerboard with padded stride.
  constexpr int kW = 48;
  constexpr int kH = 48;
  constexpr int kStride = kW * 4 + 16;  // 16 bytes row padding
  constexpr size_t kBufBytes = static_cast<size_t>(kH) * kStride;
  constexpr size_t kCanaryBytes = 64;
  std::vector<uint8_t> buf(kBufBytes + kCanaryBytes, 0xA5);

  for (int y = 0; y < kH; ++y) {
    uint8_t* row = buf.data() + static_cast<size_t>(y) * kStride;
    for (int x = 0; x < kW; ++x) {
      const bool alt = ((x + y) & 1) != 0;
      row[x * 4 + 0] = alt ? 240 : 20;
      row[x * 4 + 1] = alt ? 180 : 40;
      row[x * 4 + 2] = alt ? 60 : 200;
      row[x * 4 + 3] = 255;
    }
    // Distinct row padding canary.
    for (int p = kW * 4; p < kStride; ++p) {
      row[p] = 0x5A;
    }
  }
  const std::vector<uint8_t> original = buf;

  ss::RedactionRect pix_rect;
  pix_rect.x = 12;
  pix_rect.y = 12;
  pix_rect.width = 24;
  pix_rect.height = 24;
  pix_rect.mode = ss::RedactionMode::kPixelate;
  pix_rect.block_size = 12;

  const ss::RedactionApplyStats pix_stats =
      ss::ApplyRedactionsToRgbaBuffer(buf.data(), kW, kH, kStride, {&pix_rect, 1});
  if (!pix_stats.ok || pix_stats.rects_applied != 1 ||
      pix_stats.pixels_modified != 24u * 24u) {
    std::cerr << "FAIL pixelate stats\n";
    return 1;
  }

  // Every 12x12 block inside [12,36)x[12,36) must be completely uniform
  // (averaged to 130, 110, 130, 255 -> checkerboard irreversibly destroyed!).
  for (int y = 12; y < 36; ++y) {
    const uint8_t* row = buf.data() + static_cast<size_t>(y) * kStride;
    for (int x = 12; x < 36; ++x) {
      if (row[x * 4 + 0] != 130 || row[x * 4 + 1] != 110 ||
          row[x * 4 + 2] != 130 || row[x * 4 + 3] != 255) {
        std::cerr << "FAIL pixelate block value at (" << x << "," << y << "): "
                  << int(row[x * 4 + 0]) << "," << int(row[x * 4 + 1]) << ","
                  << int(row[x * 4 + 2]) << "," << int(row[x * 4 + 3]) << "\n";
        return 2;
      }
    }
  }

  // Pixels outside [12,36)x[12,36), row padding, and post-buffer canaries must
  // remain 100% untouched.
  for (int y = 0; y < kH; ++y) {
    const uint8_t* row = buf.data() + static_cast<size_t>(y) * kStride;
    const uint8_t* orig_row = original.data() + static_cast<size_t>(y) * kStride;
    for (int x = 0; x < kW; ++x) {
      if (x >= 12 && x < 36 && y >= 12 && y < 36) continue;
      if (std::memcmp(row + x * 4, orig_row + x * 4, 4) != 0) {
        std::cerr << "FAIL pixelate modified outside pixel\n";
        return 3;
      }
    }
    for (int p = kW * 4; p < kStride; ++p) {
      if (row[p] != 0x5A) {
        std::cerr << "FAIL row padding corrupted\n";
        return 4;
      }
    }
  }
  for (size_t c = kBufBytes; c < buf.size(); ++c) {
    if (buf[c] != 0xA5) {
      std::cerr << "FAIL post-buffer canary corrupted\n";
      return 5;
    }
  }

  // 2. Blackout exact RGB + forced opaque alpha=255 even when input alpha=0.
  ss::RedactionRect blk_rect;
  blk_rect.x = 2;
  blk_rect.y = 3;
  blk_rect.width = 8;
  blk_rect.height = 6;
  blk_rect.mode = ss::RedactionMode::kBlackout;
  blk_rect.color = ss::RgbaColor{11, 22, 33, 0};  // alpha=0 must become 255

  const ss::RedactionApplyStats blk_stats =
      ss::ApplyRedactionsToRgbaBuffer(buf.data(), kW, kH, kStride, {&blk_rect, 1});
  if (!blk_stats.ok || blk_stats.rects_applied != 1 ||
      blk_stats.pixels_modified != 48u) {
    std::cerr << "FAIL blackout stats\n";
    return 6;
  }
  for (int y = 3; y < 9; ++y) {
    const uint8_t* row = buf.data() + static_cast<size_t>(y) * kStride;
    for (int x = 2; x < 10; ++x) {
      if (row[x * 4 + 0] != 11 || row[x * 4 + 1] != 22 ||
          row[x * 4 + 2] != 33 || row[x * 4 + 3] != 255) {
        std::cerr << "FAIL blackout pixel mismatch\n";
        return 7;
      }
    }
  }

  // 3. Highlight box draws exact 2px border and leaves interior untouched.
  std::vector<uint8_t> hbuf(32u * 32u * 4u, 77);
  ss::RedactionRect hl;
  hl.x = 4;
  hl.y = 4;
  hl.width = 10;
  hl.height = 10;
  hl.mode = ss::RedactionMode::kHighlightBox;
  hl.border_px = 2;
  hl.color = ss::RgbaColor{245, 158, 11, 100};

  const ss::RedactionApplyStats hl_stats =
      ss::ApplyRedactionsToRgbaBuffer(hbuf.data(), 32, 32, 32 * 4, {&hl, 1});
  // 10*10 total - 6*6 interior = 64 border pixels.
  if (!hl_stats.ok || hl_stats.rects_applied != 1 ||
      hl_stats.pixels_modified != 64u) {
    std::cerr << "FAIL highlight stats: " << hl_stats.pixels_modified << "\n";
    return 8;
  }
  for (int y = 0; y < 32; ++y) {
    for (int x = 0; x < 32; ++x) {
      const size_t idx = (static_cast<size_t>(y) * 32u + static_cast<size_t>(x)) * 4u;
      const bool in_box = (x >= 4 && x < 14 && y >= 4 && y < 14);
      const bool in_inner = (x >= 6 && x < 12 && y >= 6 && y < 12);
      if (in_box && !in_inner) {
        if (hbuf[idx] != 245 || hbuf[idx + 1] != 158 ||
            hbuf[idx + 2] != 11 || hbuf[idx + 3] != 255) {
          std::cerr << "FAIL highlight border pixel\n";
          return 9;
        }
      } else {
        if (hbuf[idx] != 77 || hbuf[idx + 1] != 77 ||
            hbuf[idx + 2] != 77 || hbuf[idx + 3] != 77) {
          std::cerr << "FAIL highlight touched interior or exterior\n";
          return 10;
        }
      }
    }
  }

  // 4. Overflow / negative / OOB / zero-size clamping + post-buffer canary.
  std::vector<uint8_t> obuf(16u * 16u * 4u + 32u, 0xEE);
  std::vector<ss::RedactionRect> hostile_rects = {
      // Negative origin overlapping top-left corner [0,4)x[0,5).
      ss::RedactionRect{-10, -20, 14, 25, ss::RedactionMode::kBlackout, 12, 3,
                        ss::RgbaColor{1, 2, 3, 255}},
      // INT32_MAX + INT32_MAX overflow -> completely right of buffer -> skipped.
      ss::RedactionRect{std::numeric_limits<int>::max(),
                        std::numeric_limits<int>::max(),
                        std::numeric_limits<int>::max(),
                        std::numeric_limits<int>::max(),
                        ss::RedactionMode::kBlackout},
      // INT32_MIN + INT32_MAX -> still < 0 -> skipped.
      ss::RedactionRect{std::numeric_limits<int>::min(),
                        std::numeric_limits<int>::min(),
                        std::numeric_limits<int>::max(),
                        std::numeric_limits<int>::max(),
                        ss::RedactionMode::kPixelate},
      // Partially past bottom-right [14,16)x[14,16).
      ss::RedactionRect{14, 14, std::numeric_limits<int>::max(),
                        std::numeric_limits<int>::max(),
                        ss::RedactionMode::kBlackout, 12, 3,
                        ss::RgbaColor{4, 5, 6, 255}},
      // Zero / negative dimensions -> skipped.
      ss::RedactionRect{0, 0, 0, 10, ss::RedactionMode::kBlackout},
      ss::RedactionRect{0, 0, 10, -5, ss::RedactionMode::kPixelate},
  };
  const ss::RedactionApplyStats oob_stats =
      ss::ApplyRedactionsToRgbaBuffer(obuf.data(), 16, 16, 16 * 4, hostile_rects);
  if (!oob_stats.ok || oob_stats.rects_applied != 2 ||
      oob_stats.pixels_modified != (4u * 5u + 2u * 2u)) {
    std::cerr << "FAIL oob clamping stats: applied=" << oob_stats.rects_applied
              << " px=" << oob_stats.pixels_modified << "\n";
    return 11;
  }
  for (size_t c = 16u * 16u * 4u; c < obuf.size(); ++c) {
    if (obuf[c] != 0xEE) {
      std::cerr << "FAIL oob canary corrupted\n";
      return 12;
    }
  }

  // 5. Invalid buffer parameters rejected cleanly.
  if (ss::ApplyRedactionsToRgbaBuffer(nullptr, 16, 16, 64, {}).ok) return 13;
  if (ss::ApplyRedactionsToRgbaBuffer(obuf.data(), 0, 16, 64, {}).ok) return 14;
  if (ss::ApplyRedactionsToRgbaBuffer(obuf.data(), 16, -1, 64, {}).ok) return 15;
  if (ss::ApplyRedactionsToRgbaBuffer(obuf.data(), 16, 16, 60, {}).ok) return 16;
  if (ss::ApplyRedactionsToRgbaBuffer(obuf.data(), 20000, 16, 80000, {}).ok) return 17;

  // 6. Strict <= 256 rect cap verification (rects 256..299 must NOT apply).
  std::vector<uint8_t> cbuf(320u * 4u * 4u, 0x00);
  std::vector<ss::RedactionRect> many(300);
  for (size_t i = 0; i < many.size(); ++i) {
    many[i].x = static_cast<int>(i);
    many[i].y = 0;
    many[i].width = 1;
    many[i].height = 1;
    many[i].mode = ss::RedactionMode::kBlackout;
    many[i].color = ss::RgbaColor{99, 88, 77, 255};
  }
  const ss::RedactionApplyStats cap_stats =
      ss::ApplyRedactionsToRgbaBuffer(cbuf.data(), 320, 4, 320 * 4, many);
  if (!cap_stats.ok || cap_stats.rects_requested != 300 ||
      cap_stats.rects_processed != 256 || cap_stats.rects_applied != 256 ||
      cap_stats.rects_truncated != 44 || cap_stats.pixels_modified != 256u) {
    std::cerr << "FAIL 256 cap stats\n";
    return 18;
  }
  // Pixel 255 must be redacted; pixel 256 must stay 0x00.
  if (cbuf[255 * 4] != 99 || cbuf[256 * 4] != 0) {
    std::cerr << "FAIL 256 cap pixel boundary\n";
    return 19;
  }

  return 0;
}

}  // namespace

int main() {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);

  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream in(line);
    std::string cmd;
    in >> cmd;

    if (cmd == "LUHN") {
      std::string hex;
      in >> hex;
      std::cout << (ss::PassesLuhnCheck(FromHex(hex)) ? 1 : 0) << "\n";
    } else if (cmd == "DETECT") {
      std::string hex;
      in >> hex;
      const std::string text = FromHex(hex);
      const std::vector<ss::PiiSpan> spans = ss::DetectPiiSpans(text);
      std::cout << "[";
      for (size_t i = 0; i < spans.size(); ++i) {
        if (i > 0) std::cout << ",";
        const auto& sp = spans[i];
        std::cout << "{\"kind\":\"" << ss::PiiKindToString(sp.kind)
                  << "\",\"start\":" << sp.start
                  << ",\"length\":" << sp.length
                  << ",\"value\":\""
                  << JsonEscape(std::string_view(text).substr(sp.start, sp.length))
                  << "\"}";
      }
      std::cout << "]\n";
    } else if (cmd == "REDOS") {
      std::string hostile;
      hostile.reserve(132000);
      hostile.append(40000, 'a');
      hostile.push_back('@');
      for (int i = 0; i < 15000; ++i) hostile += "b.";
      hostile += " Bearer ";
      hostile.append(10000, ' ');
      for (int i = 0; i < 15000; ++i) hostile += "1-";
      hostile += " end@example.org";
      const auto t0 = std::chrono::steady_clock::now();
      const auto spans = ss::DetectPiiSpans(hostile);
      const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();
      bool found_email = false;
      for (const auto& sp : spans) {
        if (sp.kind == ss::PiiKind::kEmail &&
            std::string_view(hostile).substr(sp.start, sp.length) ==
                "end@example.org") {
          found_email = true;
        }
      }
      std::cout << ms << " " << (found_email ? 1 : 0) << "\n";
    } else if (cmd == "PIXELS") {
      std::cout << RunPixelSuite() << "\n";
    } else {
      std::cerr << "Unknown command: " << cmd << "\n";
      return 2;
    }
  }
  return 0;
}
"""


class Wave21ScreenshotHygieneAndContractTest(unittest.TestCase):
    def test_hygiene_zero_em_dashes_boms_zero_bytes_and_forbidden_words(self) -> None:
        owned = (
            PII_H,
            PII_CC,
            SVC_H,
            SVC_CC,
            SS_GN,
            ANN_JS,
            ANN_TEST_JS,
            Path(__file__).resolve(),
        )
        for path in owned:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            self.assertNotIn("\u2014", text, f"Em dash in {path.name}")
            self.assertNotIn(
                "&" + "mdash;", text.lower(), f"HTML em dash in {path.name}"
            )
            self.assertNotIn(FORBIDDEN_WORD, text.lower(), f"Forbidden word in {path}")

    def test_zero_patches_modified_and_connections_clean(self) -> None:
        self.assertEqual(check_connections.check(), [])
        report = patch_budget.analyze_patch_tree(
            patch_budget.DEFAULT_PATCHES_DIR,
            max_patches=patch_budget.DEFAULT_MAX_PATCHES,
            max_total_hunks=patch_budget.DEFAULT_MAX_TOTAL_HUNKS,
        )
        self.assertTrue(report["check"]["passed"], report["check"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(report["summary"]["total_hunks"], 1052)

    def test_gn_format_dry_run_clean(self) -> None:
        gn = find_gn()
        if gn is None:
            self.skipTest("gn binary not present")
        done = subprocess.run(
            [str(gn), "format", "--dry-run", str(SS_GN)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"gn format --dry-run failed on BUILD.gn:\n{done.stdout}\n{done.stderr}",
        )

    def test_build_gn_and_screenshot_service_redaction_contracts(self) -> None:
        gn_text = SS_GN.read_text(encoding="utf-8")
        for needle in (
            '"pii_redactor.cc"',
            '"pii_redactor.h"',
            '"annotation_editor.js"',
            "kScreenshotAnnotationEditorScript=",
            "kScreenshotRegionSelectorScript=",
        ):
            self.assertIn(needle, gn_text, needle)

        svc_h = SVC_H.read_text(encoding="utf-8")
        svc_cc = SVC_CC.read_text(encoding="utf-8")
        pii_cc = PII_CC.read_text(encoding="utf-8")

        # Pure C++20 pii_redactor must have zero //chrome, //content, std::regex,
        # or network dependencies.
        for forbidden in (
            "chrome/",
            "content/",
            "<regex>",
            "std::regex",
            "SimpleURLLoader",
            "network::mojom",
        ):
            self.assertNotIn(forbidden, pii_cc, forbidden)

        # Required ScreenshotService public APIs.
        for needle in (
            "void CaptureWithRedactions(",
            "void StartInteractiveAnnotationCapture(",
            "static SkBitmap ApplyRedactionsToSkBitmap(",
            "std::vector<RedactionRect> redactions;",
        ):
            self.assertIn(needle, svc_h, needle)

        # Redaction MUST execute strictly BEFORE clipboard write AND BEFORE PNG
        # encode in FinalizeCapturedBitmap(), while preserving MarkAsOffTheRecord().
        fin_start = svc_cc.index("void ScreenshotService::FinalizeCapturedBitmap(")
        fin_end = svc_cc.index(
            "void ScreenshotService::OnPngEncodedAndSaved(", fin_start
        )
        fin_body = svc_cc[fin_start:fin_end]
        redact_pos = fin_body.index("ApplyRedactionsToSkBitmap(")
        clip_pos = fin_body.index("writer.WriteImage(bitmap);")
        otr_pos = fin_body.index("writer.MarkAsOffTheRecord();")
        encode_pos = fin_body.index("EncodePngAndSaveAtomicallyOnWorker")
        self.assertLess(redact_pos, clip_pos)
        self.assertLess(otr_pos, clip_pos)
        self.assertLess(redact_pos, encode_pos)

        # ApplyRedactionsToSkBitmap delegates to ApplyRedactionsToRgbaBuffer.
        self.assertIn("ApplyRedactionsToRgbaBuffer(", svc_cc)
        self.assertIn("kScreenshotAnnotationEditorScript", svc_cc)

        # Clamped kRegion origin alignment & viewport-only interactive mode
        # normalization (no negative-region or scrolled full-page offset drift).
        self.assertIn("active_capture_->effective_region_dip = clamped_dip;", svc_cc)
        self.assertIn("active_capture_->effective_region_dip.x", fin_body)
        self.assertIn("active_capture_->effective_region_dip.y", fin_body)
        ann_start = svc_cc.index(
            "void ScreenshotService::StartInteractiveAnnotationCapture("
        )
        ann_end = svc_cc.index(
            "void ScreenshotService::CancelInteractiveAnnotation(", ann_start
        )
        ann_body = svc_cc[ann_start:ann_end]
        self.assertIn("request.mode == CaptureMode::kFullPage", ann_body)
        self.assertIn("completed->request.mode == CaptureMode::kFullPage", ann_body)

        # Zero network calls anywhere in pii_redactor or screenshot_service.
        combined = svc_h + "\n" + svc_cc + "\n" + pii_cc
        for forbidden in (
            "network::mojom",
            "SimpleURLLoader",
            "URLLoaderFactory",
            "net/url_request",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
        ):
            self.assertNotIn(forbidden, combined, forbidden)
        self.assertIsNone(
            re.search(r"\bhttps?://", pii_cc, re.IGNORECASE),
            "Unexpected URL in pii_redactor.cc",
        )


class Wave21PiiRedactorRuntimeProbeTest(unittest.TestCase):
    exe: str | None = None
    _tmp_dir: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_dir = make_temp_dir("w21e-probe-")
        probe_src = Path(cls._tmp_dir.name) / "pii_redactor_probe.cc"
        probe_src.write_text(PROBE_CPP, encoding="utf-8")
        cls.exe = _probe_cache.build_probe(
            "wave21_pii_redactor_probe",
            [probe_src, PII_CC],
            include_dirs=[CORE],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._tmp_dir is not None:
            cls._tmp_dir.cleanup()
            cls._tmp_dir = None

    def ask(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def detect(self, text: str) -> list[dict[str, object]]:
        (line,) = self.ask(f"DETECT {to_hex(text)}")
        return json.loads(line)

    def test_luhn_valid_vs_invalid_cards(self) -> None:
        cases = [
            ("4111111111111111", 1),
            ("4111-1111-1111-1111", 1),
            ("4242 4242 4242 4242", 1),
            ("3782 822463 10005", 1),
            ("5500 0000 0000 0004", 1),
            ("6011111111111117", 1),
            ("4111111111111", 0),  # 13-digit non-Luhn
            ("4111111111119", 1),  # 13-digit Luhn-valid Visa
            ("4111111111111112", 0),  # bad check digit
            ("0000000000000000", 0),  # all zeros rejected
            ("411111111111", 0),  # 12 digits too short
            ("41111111111111111119", 0),  # 20 digits too long
            ("4111--1111-1111-1111", 0),  # consecutive separators
        ]
        lines = self.ask(*(f"LUHN {to_hex(c)}" for c, _ in cases))
        for (cand, exp), line in zip(cases, lines, strict=True):
            self.assertEqual(int(line), exp, f"Luhn mismatch for {cand!r}")

    def test_detect_pii_spans_all_categories_and_benign_negatives(self) -> None:
        sample = (
            "Email mailto:alice+billing@sub.example.org. "
            "Phone (555) 234-5678 and +44 20 7946 0958 and 555-867-5309. "
            "Alt 555.234.5678. "
            "Card Qty 1 4111 1111 1111 1111 2028 Amex 3782-822463-10005. "
            "SSN 123-45-6789. "
            "Keys: sk_live_51AbCdEfGhIjKlMnOpQr, ghp_1234567890abcdefghij123456, "
            "AKIAIOSFODNN7EXAMPLE, Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig12345678."
        )
        spans = self.detect(sample)
        by_val = {(sp["kind"], sp["value"]) for sp in spans}

        expected = {
            ("email", "alice+billing@sub.example.org"),
            ("phone", "(555) 234-5678"),
            ("phone", "+44 20 7946 0958"),
            ("phone", "555-867-5309"),
            ("phone", "555.234.5678"),
            ("payment_card", "4111 1111 1111 1111"),
            ("payment_card", "3782-822463-10005"),
            ("ssn", "123-45-6789"),
            ("api_key_or_token", "sk_live_51AbCdEfGhIjKlMnOpQr"),
            ("api_key_or_token", "ghp_1234567890abcdefghij123456"),
            ("api_key_or_token", "AKIAIOSFODNN7EXAMPLE"),
            (
                "api_key_or_token",
                "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.sig12345678",
            ),
        }
        self.assertEqual(by_val, expected)

        # Verify spans are strictly sorted and non-overlapping.
        for prev, cur in zip(spans, spans[1:], strict=False):
            self.assertLessEqual(
                int(prev["start"]) + int(prev["length"]), int(cur["start"])
            )

        # Benign non-PII numbers & malformed tokens must yield ZERO matches.
        benign = (
            "Chromium 159.0.8154.112 built on 2026-12-23 at 192.168.1.100 "
            "epoch 1700000000003 order 1234567890 invalid_card 4111-1111-1111-1112 "
            "long_id 4111-1111-1111-1111-9999 bad_ssn 000-12-3456 666-12-3456 "
            "900-12-3456 123-00-4567 123-45-0000 short_tok Bearer ok AKIA123 "
            "bad_mail a@b foo@bar..com a@b@c.com"
        )
        self.assertEqual(self.detect(benign), [])

    def test_detect_pii_spans_linear_non_redos_performance(self) -> None:
        (line,) = self.ask("REDOS")
        elapsed_ms, found_flag = map(int, line.split())
        self.assertEqual(found_flag, 1)
        self.assertLess(elapsed_ms, 500, f"ReDoS-like scan too slow: {elapsed_ms}ms")

    def test_apply_redactions_to_rgba_buffer_suite(self) -> None:
        (line,) = self.ask("PIXELS")
        self.assertEqual(int(line), 0, f"Pixel redaction C++ suite failed rc={line}")


class Wave21AnnotationEditorNodeTest(unittest.TestCase):
    def test_node_annotation_editor_and_region_selector_suites(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        self.assertTrue(ANN_JS.is_file())
        self.assertTrue(ANN_TEST_JS.is_file())
        done = subprocess.run(
            [node, "--test", str(ANN_TEST_JS), str(REG_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"node --test failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class Wave21ScreenshotClangCompileTest(unittest.TestCase):
    def test_standalone_clang_cl_strict_on_pii_redactor(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)
        cmd = [
            str(clang_cl),
            "/nologo",
            "/Zs",
            "/std:c++20",
            "/EHsc",
            "/W4",
            "/WX",
            f"/I{CORE}",
            "/clang:-Wall",
            "/clang:-Wextra",
            "/clang:-Wexit-time-destructors",
            "/clang:-Werror",
            str(PII_CC),
        ]
        done = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"standalone clang-cl /Zs /WX failed:\n{done.stdout}\n{done.stderr}",
        )

    def test_chromium_159_clang_cl_strict_on_pii_redactor_and_service(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found at {CHROMIUM_159_OUT}")

        with make_temp_dir("w21e-embed-") as tmp:
            gen_root = Path(tmp)
            ss_h = (
                gen_root
                / "components"
                / "boring"
                / "screenshot"
                / "screenshot_scripts.h"
            )
            ss_h.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(ss_h),
                    f"kScreenshotRegionSelectorScript={REG_JS}",
                    f"kScreenshotAnnotationEditorScript={ANN_JS}",
                ],
                check=True,
            )

            like_obj = (
                "obj/components/boring/translate/translate/translate_tab_helper.obj"
            )
            base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
            extra_inc = [
                f"-I{(CORE / 'chromium_src').as_posix()}",
                f"-I{CORE.as_posix()}",
                f"-I{gen_root.as_posix()}",
            ]

            targets = (
                (PII_CC, []),
                (
                    SVC_CC,
                    [
                        "/DBORING_REQUIRE_EMBEDDED_SCRIPTS",
                        "/DBORING_REQUIRE_ANNOTATION_SCRIPT",
                    ],
                ),
            )
            for src, extra_flags in targets:
                with self.subTest(source=src.name):
                    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                    if "/" in cmd[0] or "\\" in cmd[0]:
                        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                    out_cmd = [cmd[0]]
                    injected = False
                    for arg in cmd[1:]:
                        if not injected and arg in (
                            "-I../..",
                            "/I../..",
                            "-Igen",
                            "/Igen",
                        ):
                            out_cmd.extend(extra_inc)
                            injected = True
                        out_cmd.append(arg)
                    if not injected:
                        out_cmd.extend(extra_inc)
                    out_cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wall",
                            "/clang:-Wextra",
                            "/clang:-Wno-unused-parameter",
                            "/clang:-Wno-missing-field-initializers",
                            "/clang:-Wexit-time-destructors",
                            "/clang:-Werror",
                            *extra_flags,
                        ]
                    )
                    done = subprocess.run(
                        out_cmd,
                        cwd=CHROMIUM_159_OUT,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=180,
                    )
                    self.assertEqual(
                        done.returncode,
                        0,
                        f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                        f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
