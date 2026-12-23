#!/usr/bin/env python3
r"""Wave 22C security, OTR, GPO, DoH IPv6 SSRF, Extension Auditor, Download
Inspector, Tracking Params, Shields Panel, Command Palette & Shelf Hardening
tests.

Compiles and executes real production C++20 modules directly:
  - components/boring/privacy/doh_providers.cc
  - components/boring/privacy/tracking_params.cc
  - components/boring/webstore/extension_auditor.cc (+ webstore_integrity.cc)
  - components/boring/downloads/binary_inspector.cc
  - components/boring/guards/download_guard.cc
  - components/boring/command_palette/command_palette_model.cc

Also verifies:
  - Privacy bridge OS parental-control management_mode() wiring
  - webstore/BUILD.gn public_deps + gn format --dry-run rc=0
  - BoringShelfView pre-existing download observation, detached Quarantine
    item->Remove(), IsTransient()/IsInsecure() filter alignment, and
    DownloadItem::GetHash() reuse + BoringSSL SHA-NI fast path
  - Shields Panel / Core Prefs OTR guards, GPO enforcement on
    BoringEphemeralGlobal & BoringAdblockLevel, JS CONTENT_SETTING_ALLOW when
    global default is BLOCK, and relaxed_sites_ clearing
  - Command Palette OTR container hiding, HTTP(S)-only kContainerOpen,
    TYPE_DEVTOOLS/TYPE_POPUP filtering, 80 ms debounced history preserving
    selected item ID & URL path tokens, Workspace Strip menu cancel on rebuild,
    targeted workspace RAM summary, and non-English (N heavy) tooltip
  - Strict read-only Chromium 159 clang-cl /Zs /WX across all 14 modified C++
    translation units
  - Hygiene: zero em dashes, zero BOMs, zero zero-byte files, zero forbidden
    word, active_patches <= 74 (Wave 22A compatible), check_connections clean

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave22_security_hardening.py
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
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
CHROMIUM_SRC = CORE / "chromium_src"

DOH_CC = BORING / "privacy" / "doh_providers.cc"
TRACKING_H = BORING / "privacy" / "tracking_params.h"
TRACKING_CC = BORING / "privacy" / "tracking_params.cc"
PRIVACY_BRIDGE_CC = CHROMIUM_SRC / "chrome" / "browser" / "boring" / "privacy_bridge.cc"

AUDITOR_H = BORING / "webstore" / "extension_auditor.h"
AUDITOR_CC = BORING / "webstore" / "extension_auditor.cc"
INTEGRITY_CC = BORING / "webstore" / "webstore_integrity.cc"
WEBSTORE_GN = BORING / "webstore" / "BUILD.gn"

BINARY_H = BORING / "downloads" / "binary_inspector.h"
BINARY_CC = BORING / "downloads" / "binary_inspector.cc"
ARCHIVE_CC = BORING / "downloads" / "archive_inspector.cc"
HYGIENE_CC = BORING / "downloads" / "download_hygiene.cc"
DOWNLOAD_GUARD_CC = BORING / "guards" / "download_guard.cc"

SHELF_DIR = (
    CHROMIUM_SRC / "chrome" / "browser" / "ui" / "views" / "side_panel" / "boring_shelf"
)
SHELF_DATA_H = SHELF_DIR / "shelf_data.h"
SHELF_DATA_CC = SHELF_DIR / "shelf_data.cc"
SHELF_VIEW_H = SHELF_DIR / "boring_shelf_view.h"
SHELF_VIEW_CC = SHELF_DIR / "boring_shelf_view.cc"

BUTTON_H = (
    CHROMIUM_SRC
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "toolbar"
    / "boring_protection_button.h"
)
BUTTON_CC = (
    CHROMIUM_SRC
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "toolbar"
    / "boring_protection_button.cc"
)
BORING_PREFS_H = BORING / "core" / "boring_prefs.h"
BORING_PREFS_CC = BORING / "core" / "boring_prefs.cc"
NEVER_SLEEP_CC = BORING / "performance" / "never_sleep_sites.cc"

PALETTE_MODEL_CC = BORING / "command_palette" / "command_palette_model.cc"
VIEWS_BORING = CHROMIUM_SRC / "chrome" / "browser" / "ui" / "views" / "boring"
POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"
STRIP_H = VIEWS_BORING / "boring_workspace_strip.h"
STRIP_CC = VIEWS_BORING / "boring_workspace_strip.cc"

OWNED_FILES = (
    DOH_CC,
    PRIVACY_BRIDGE_CC,
    TRACKING_H,
    TRACKING_CC,
    AUDITOR_H,
    AUDITOR_CC,
    WEBSTORE_GN,
    BINARY_H,
    BINARY_CC,
    DOWNLOAD_GUARD_CC,
    SHELF_DATA_H,
    SHELF_DATA_CC,
    SHELF_VIEW_H,
    SHELF_VIEW_CC,
    BUTTON_H,
    BUTTON_CC,
    BORING_PREFS_H,
    BORING_PREFS_CC,
    NEVER_SLEEP_CC,
    PALETTE_MODEL_CC,
    POPUP_H,
    POPUP_CC,
    STRIP_H,
    STRIP_CC,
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
CHROMIUM_159_GN_CANDIDATES = (
    CHROMIUM_159_OUT / "gn.exe",
    Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe"),
    CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
)

for p in (str(TESTS), str(TOOLS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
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


def temp_root() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


def find_gn() -> Path | None:
    for cand in CHROMIUM_159_GN_CANDIDATES:
        if cand.is_file():
            return cand
    found = shutil.which("gn")
    return Path(found) if found else None


def extract_cpp_function(source: str, signature_prefix: str) -> str:
    start = source.index(signature_prefix)
    brace_open = source.index("{", start)
    depth = 0
    for idx in range(brace_open, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : idx + 1]
    raise AssertionError(f"Unclosed brace for {signature_prefix}")


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}_{os.getpid()}.tmp"
        tmp_path.write_text(source, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            if not probe_path.is_file():
                raise
    return probe_path


LNK_CLSID = bytes(
    [
        0x01,
        0x14,
        0x02,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0xC0,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x46,
    ]
)

CFBF_MAGIC = bytes([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])


def build_synthetic_lnk(
    *,
    local_path: str = "",
    working_dir: str = "",
    arguments: str = "",
    icon_location: str = "",
    show_command: int = 1,
) -> bytes:
    flags = 0x00000080  # IsUnicode
    if local_path:
        flags |= 0x00000002  # HasLinkInfo
    if working_dir:
        flags |= 0x00000010
    if arguments:
        flags |= 0x00000020
    if icon_location:
        flags |= 0x00000040

    hdr = bytearray(76)
    struct.pack_into("<I", hdr, 0, 0x0000004C)
    hdr[4:20] = LNK_CLSID
    struct.pack_into("<I", hdr, 20, flags)
    struct.pack_into("<I", hdr, 60, show_command)
    out = bytearray(hdr)

    if local_path:
        base_hdr_size = 28
        body = bytearray(local_path.encode("ascii") + b"\x00")
        suffix_off = base_hdr_size + len(body)
        body.extend(b"\x00")
        info_size = base_hdr_size + len(body)
        out.extend(
            struct.pack(
                "<IIIIIII",
                info_size,
                base_hdr_size,
                0x00000001,
                0,
                base_hdr_size,
                0,
                suffix_off,
            )
        )
        out.extend(body)

    def append_u16(val: str) -> None:
        raw = val.encode("utf-16le")
        out.extend(struct.pack("<H", len(raw) // 2))
        out.extend(raw)

    if working_dir:
        append_u16(working_dir)
    if arguments:
        append_u16(arguments)
    if icon_location:
        append_u16(icon_location)

    out.extend(struct.pack("<I", 0))
    return bytes(out)


def build_synthetic_pe(pe64: bool = True) -> bytes:
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_off + 4, 0x8664 if pe64 else 0x014C)
    opt_size = 240 if pe64 else 224
    struct.pack_into("<H", buf, pe_off + 20, opt_size)
    opt_off = pe_off + 24
    struct.pack_into("<H", buf, opt_off, 0x020B if pe64 else 0x010B)
    num_rva_off = opt_off + (108 if pe64 else 92)
    struct.pack_into("<I", buf, num_rva_off, 16)
    return bytes(buf)


STUB_GURL_H = r"""
#pragma once
#include <cctype>
#include <string>
#include <string_view>

class GURL {
 public:
  struct Replacements {
    bool clear_query = false;
    bool set_query = false;
    std::string query;
    void ClearQuery() { clear_query = true; set_query = false; }
    void SetQueryStr(std::string_view q) {
      set_query = true;
      clear_query = false;
      query.assign(q);
    }
  };

  GURL() = default;
  explicit GURL(std::string_view raw) : spec_(raw) { Parse(); }

  bool is_valid() const { return valid_; }
  bool SchemeIsHTTPOrHTTPS() const { return scheme_ == "http" || scheme_ == "https"; }
  bool has_query() const { return has_query_; }
  std::string_view query() const { return query_; }
  std::string_view host() const { return host_; }
  const std::string& spec() const { return spec_; }

  bool DomainIs(std::string_view domain) const {
    if (host_ == domain) return true;
    return host_.size() > domain.size() &&
           host_[host_.size() - domain.size() - 1] == '.' &&
           host_.compare(host_.size() - domain.size(), domain.size(), domain) == 0;
  }

  GURL ReplaceComponents(const Replacements& r) const {
    std::string out = prefix_;
    if (r.set_query) {
      out.push_back('?');
      out.append(r.query);
    } else if (!r.clear_query && has_query_) {
      out.push_back('?');
      out.append(query_);
    }
    out.append(fragment_);
    return GURL(out);
  }

 private:
  void Parse() {
    const size_t sep = spec_.find("://");
    if (sep == std::string::npos || sep == 0) return;
    scheme_ = spec_.substr(0, sep);
    for (char& c : scheme_) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    valid_ = true;
    const size_t hash = spec_.find('#', sep + 3);
    std::string_view before_hash =
        hash == std::string::npos ? std::string_view(spec_)
                                  : std::string_view(spec_).substr(0, hash);
    if (hash != std::string::npos) {
      fragment_ = spec_.substr(hash);
    }
    const size_t q = before_hash.find('?', sep + 3);
    if (q != std::string::npos) {
      has_query_ = true;
      prefix_ = std::string(before_hash.substr(0, q));
      query_ = std::string(before_hash.substr(q + 1));
    } else {
      prefix_ = std::string(before_hash);
    }
    const size_t auth_end = before_hash.find_first_of("/?", sep + 3);
    std::string_view auth = auth_end == std::string_view::npos
                                ? before_hash.substr(sep + 3)
                                : before_hash.substr(sep + 3, auth_end - (sep + 3));
    const size_t at = auth.rfind('@');
    if (at != std::string_view::npos) auth.remove_prefix(at + 1);
    const size_t colon = auth.find(':');
    if (colon != std::string_view::npos) auth = auth.substr(0, colon);
    host_.assign(auth);
    for (char& c : host_) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }

  std::string spec_;
  std::string scheme_;
  std::string host_;
  std::string prefix_;
  std::string query_;
  std::string fragment_;
  bool valid_ = false;
  bool has_query_ = false;
};
"""

STUB_FIXED_FLAT_SET_H = r"""
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>

namespace base {
struct sorted_unique_t {};
inline constexpr sorted_unique_t sorted_unique{};

template <typename T, size_t N>
class FixedFlatSet {
 public:
  constexpr explicit FixedFlatSet(const std::array<T, N>& items) : items_(items) {}
  bool contains(const T& key) const {
    return std::binary_search(items_.begin(), items_.end(), key);
  }
 private:
  std::array<T, N> items_;
};

template <typename T, size_t N>
constexpr FixedFlatSet<T, N> MakeFixedFlatSet(sorted_unique_t, const T (&arr)[N]) {
  std::array<T, N> out{};
  for (size_t i = 0; i < N; ++i) out[i] = arr[i];
  return FixedFlatSet<T, N>(out);
}
}  // namespace base
"""

STUB_FIXED_FLAT_MAP_H = r"""
#pragma once
#include <array>
#include <cstddef>
#include <utility>

namespace base {
template <typename K, typename V, size_t N>
class FixedFlatMap {
 public:
  using Entry = std::pair<K, V>;
  constexpr explicit FixedFlatMap(const std::array<Entry, N>& items) : items_(items) {}
  auto end() const { return items_.end(); }
  auto find(const K& key) const {
    for (auto it = items_.begin(); it != items_.end(); ++it) {
      if (it->first == key) return it;
    }
    return items_.end();
  }
 private:
  std::array<Entry, N> items_;
};

template <typename K, typename V, size_t N>
constexpr FixedFlatMap<K, V, N> MakeFixedFlatMap(const std::pair<K, V> (&arr)[N]) {
  std::array<std::pair<K, V>, N> out{};
  for (size_t i = 0; i < N; ++i) out[i] = arr[i];
  return FixedFlatMap<K, V, N>(out);
}
}  // namespace base
"""

STUB_STRING_SPLIT_H = r"""
#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace base {
enum WhitespaceHandling { KEEP_WHITESPACE, TRIM_WHITESPACE };
enum SplitResult { SPLIT_WANT_ALL, SPLIT_WANT_NONEMPTY };

inline std::vector<std::string_view> SplitStringPiece(
    std::string_view input,
    std::string_view separators,
    WhitespaceHandling,
    SplitResult result_type) {
  std::vector<std::string_view> out;
  size_t pos = 0;
  while (pos <= input.size()) {
    const size_t sep = input.find(separators, pos);
    std::string_view part = (sep == std::string_view::npos)
                                ? input.substr(pos)
                                : input.substr(pos, sep - pos);
    if (result_type == SPLIT_WANT_ALL || !part.empty()) {
      out.push_back(part);
    }
    if (sep == std::string_view::npos) break;
    pos = sep + separators.size();
  }
  return out;
}
}  // namespace base
"""

STUB_STRING_UTIL_H = r"""
#pragma once
#include <string>
#include <string_view>
#include <vector>

namespace base {
inline std::string JoinString(const std::vector<std::string_view>& parts,
                              std::string_view sep) {
  std::string out;
  for (size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) out.append(sep);
    out.append(parts[i]);
  }
  return out;
}
}  // namespace base
"""

STUB_RCD_H = r"""
#pragma once
#include "url/gurl.h"

namespace net::registry_controlled_domains {
enum PrivateRegistryFilter { INCLUDE_PRIVATE_REGISTRIES };
inline bool SameDomainOrHost(const GURL& a, const GURL& b, PrivateRegistryFilter) {
  return a.host() == b.host();
}
}  // namespace net::registry_controlled_domains
"""


W22C_PROBE_SOURCE = r"""
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/downloads/binary_inspector.h"
#include "components/boring/guards/download_guard.h"
#include "components/boring/privacy/doh_providers.h"
#include "components/boring/privacy/tracking_params.h"
#include "components/boring/webstore/extension_auditor.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

std::vector<uint8_t> HexDecode(std::string_view hex) {
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return {};
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

void TestDohIpv6Ssrf() {
  const char* blocked[] = {
      "https://[::127.0.0.1]/dns-query",
      "https://[::169.254.169.254]/dns-query",
      "https://[::ffff:0:127.0.0.1]/dns-query",
      "https://[::ffff:0:169.254.169.254]/dns-query",
      "https://[::ffff:127.0.0.1]/dns-query",
      "https://[::ffff:1.1.1.1]/dns-query",
      "https://[64:ff9b::127.0.0.1]/dns-query",
      "https://[64:ff9b::1.1.1.1]/dns-query",
      "https://[2002:7f00:0001::]/dns-query",
      "https://[2002:a9fe:a9fe::]/dns-query",
      "https://[2002:c0a8:0101::]/dns-query",
      "https://[2002:0a00:0001::]/dns-query",
      "https://[2001::1]/dns-query",
      "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/dns-query",
      "https://[2001:db8::1]/dns-query",
      "https://[2001:2::1]/dns-query",
      "https://[2001:10::1]/dns-query",
      "https://[2001:1f:ffff::1]/dns-query",
      "https://[100::1]/dns-query",
      "https://[::]/dns-query",
      "https://[::1]/dns-query",
      "https://[fc00::1]/dns-query",
      "https://[fd12:3456::1]/dns-query",
      "https://[fe80::1]/dns-query",
      "https://[fec0::1]/dns-query",
      "https://[ff02::1]/dns-query",
      "https://[4000::1]/dns-query",
  };
  for (const char* bad : blocked) {
    const auto r = boring::ValidateCustomDohTemplate(bad);
    if (r.valid || r.error != boring::DohTemplateError::kPrivateOrLoopbackHost) {
      std::cerr << "FAIL DoH SSRF not blocked: " << bad << "\n";
      ++g_failures;
    }
  }

  const char* allowed[] = {
      "https://[2620:fe::fe]/dns-query",
      "https://[2606:4700:4700::1111]/dns-query{?dns}",
      "https://[2001:4860:4860::8888]/dns-query",
      "https://[2a07:a8c0::]/dns-query",
      "https://[2002:0101:0101::]/dns-query",
  };
  for (const char* good : allowed) {
    const auto r = boring::ValidateCustomDohTemplate(good);
    if (!r.valid) {
      std::cerr << "FAIL valid Global Unicast IPv6 rejected: " << good << "\n";
      ++g_failures;
    }
  }
}

void TestTrackingParamsHardening() {
  using boring::StripTrackingParams;
  using boring::StripTrackingParamsForCopy;

  // 1. Domain-scoped 'si' (YouTube & Spotify stripped, unrelated domain kept).
  CHECK(StripTrackingParamsForCopy("https://www.youtube.com/watch?v=1&si=abc") ==
        "https://www.youtube.com/watch?v=1");
  CHECK(StripTrackingParamsForCopy("https://youtu.be/abc?si=123") ==
        "https://youtu.be/abc");
  CHECK(StripTrackingParamsForCopy("https://open.spotify.com/track/7?si=xyz") ==
        "https://open.spotify.com/track/7");
  CHECK(StripTrackingParamsForCopy("https://example.com/item?si=123") ==
        "https://example.com/item?si=123");

  {
    const auto nav_sp =
        StripTrackingParams(GURL("https://open.spotify.com/track/7?SI=xyz"));
    CHECK(nav_sp.has_value() &&
          nav_sp->spec() == "https://open.spotify.com/track/7");
    CHECK(!StripTrackingParams(GURL("https://example.com/item?si=123"))
               .has_value());
  }

  // 2. Domain-scoped 'ei' / 'ved' (Google domains only; lookalikes preserved).
  CHECK(StripTrackingParamsForCopy(
            "https://www.google.com/search?q=boring&ei=e1&ved=v1") ==
        "https://www.google.com/search?q=boring");
  CHECK(StripTrackingParamsForCopy(
            "https://maps.google.co.uk/search?q=tea&EI=e1&VED=v1") ==
        "https://maps.google.co.uk/search?q=tea");
  CHECK(StripTrackingParamsForCopy(
            "https://example.com/search?q=1&ei=keep&ved=keep") ==
        "https://example.com/search?q=1&ei=keep&ved=keep");
  CHECK(StripTrackingParamsForCopy(
            "https://notgoogle.com/search?ei=keep&ved=keep") ==
        "https://notgoogle.com/search?ei=keep&ved=keep");
  CHECK(StripTrackingParamsForCopy(
            "https://google.com.evil.org/search?ei=keep&ved=keep") ==
        "https://google.com.evil.org/search?ei=keep&ved=keep");

  {
    const auto nav_g = StripTrackingParams(
        GURL("https://www.google.de/search?q=test&ved=abc&ei=def"));
    CHECK(nav_g.has_value() &&
          nav_g->spec() == "https://www.google.de/search?q=test");
    CHECK(!StripTrackingParams(GURL("https://example.com/search?ei=1&ved=2"))
               .has_value());
  }

  // 3. Conditional /unsubscribe and emailWebview exemptions unified in both.
  CHECK(StripTrackingParamsForCopy(
            "https://mail.example.com/unsubscribe?ck_subscriber_id=42&mkt_tok=m1") ==
        "https://mail.example.com/unsubscribe?ck_subscriber_id=42&mkt_tok=m1");
  CHECK(StripTrackingParamsForCopy(
            "https://mail.example.com/Unsubscribe?CK_SUBSCRIBER_ID=42&MKT_TOK=m1") ==
        "https://mail.example.com/Unsubscribe?CK_SUBSCRIBER_ID=42&MKT_TOK=m1");
  CHECK(StripTrackingParamsForCopy(
            "https://mail.example.com/promo?ck_subscriber_id=42&mkt_tok=m1&id=7") ==
        "https://mail.example.com/promo?id=7");
  CHECK(!StripTrackingParams(
             GURL("https://mail.example.com/unsubscribe?ck_subscriber_id=42&mkt_tok=m1"))
             .has_value());
  {
    const auto nav_promo = StripTrackingParams(
        GURL("https://mail.example.com/promo?CK_SUBSCRIBER_ID=42&MKT_TOK=m1&id=7"));
    CHECK(nav_promo.has_value() &&
          nav_promo->spec() == "https://mail.example.com/promo?id=7");
  }

  // 4. Case-insensitive keys and empty-value tracking params in navigation & copy.
  {
    const auto nav_upper =
        StripTrackingParams(GURL("https://example.com/post?FBCLID=1&id=5"));
    CHECK(nav_upper.has_value() &&
          nav_upper->spec() == "https://example.com/post?id=5");
    const auto nav_empty =
        StripTrackingParams(GURL("https://example.com/post?fbclid="));
    CHECK(nav_empty.has_value() &&
          nav_empty->spec() == "https://example.com/post");
    const auto nav_empty_mid =
        StripTrackingParams(GURL("https://example.com/post?fbclid=&id=5&keep="));
    CHECK(nav_empty_mid.has_value() &&
          nav_empty_mid->spec() == "https://example.com/post?id=5&keep=");
    CHECK(StripTrackingParamsForCopy("https://example.com/post?FBCLID=") ==
          "https://example.com/post");
    CHECK(StripTrackingParamsForCopy(
              "https://example.com/post?fbclid=&id=5&keep=") ==
          "https://example.com/post?id=5&keep=");
  }
}

void TestExtensionAuditorEvasionAndOffWebstore() {
  using namespace boring::webstore;

  // 1. 512 benign http://000..511 hosts before https://*/* must NOT evade!
  {
    ExtensionAuditInput in;
    in.extension_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    in.extension_name = "Lexicographical Evasion";
    in.install_source = ExtensionInstallSource::kInternal;
    in.from_webstore = true;
    in.active_api_permissions = {"cookies"};
    for (int i = 0; i < 512; ++i) {
      std::ostringstream os;
      os << "http://host";
      if (i < 10) os << "00";
      else if (i < 100) os << "0";
      os << i << ".example.test/*";
      in.active_host_permissions.push_back(os.str());
    }
    in.active_host_permissions.push_back("https://*/*");

    const auto r = AuditInstalledExtension(in);
    CHECK(r.has_broad_host_access);
    CHECK(r.has_high_risk_combo);
    CHECK(r.risk_level == ExtensionRiskLevel::kHigh);
    bool saw_combo = false;
    for (const auto& f : r.findings) {
      if (f.code == ExtensionAuditReasonCode::kHighRiskBroadHostsAndCookies) {
        saw_combo = true;
      }
    }
    CHECK(saw_combo);

    // Also verify post-update escalation catches broad host hidden past 512.
    in.has_granted_permissions = true;
    in.granted_api_permissions = {"cookies"};
    in.granted_host_permissions.assign(
        in.active_host_permissions.begin(),
        in.active_host_permissions.begin() + 512);
    const auto r_esc = AuditInstalledExtension(in);
    CHECK(r_esc.has_permission_escalation);
    CHECK(r_esc.escalation_report.has_high_risk_escalation);
  }

  // 2. Hard DoS cap 4096 stays bounded without crashing.
  {
    ExtensionAuditInput in;
    in.extension_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    in.extension_name = "Huge Manifest";
    in.install_source = ExtensionInstallSource::kInternal;
    in.from_webstore = true;
    for (int i = 0; i < 4500; ++i) {
      in.active_host_permissions.push_back("https://site" + std::to_string(i) +
                                           ".example.test/*");
    }
    const auto r = AuditInstalledExtension(in);
    CHECK(!r.has_broad_host_access);
    CHECK(r.risk_level == ExtensionRiskLevel::kLow);
  }

  // 3. kInternal && !from_webstore emits kOffWebstoreInstall caution (+25).
  {
    ExtensionAuditInput in;
    in.extension_id = "cccccccccccccccccccccccccccccccc";
    in.extension_name = "Off Store CRX";
    in.install_source = ExtensionInstallSource::kInternal;
    in.from_webstore = false;
    in.active_api_permissions = {"storage"};
    const auto r = AuditInstalledExtension(in);
    CHECK(r.risk_level == ExtensionRiskLevel::kCaution);
    CHECK(r.risk_score == 25);
    bool saw_off_store = false;
    for (const auto& f : r.findings) {
      if (f.code == ExtensionAuditReasonCode::kOffWebstoreInstall) {
        saw_off_store = true;
      }
    }
    CHECK(saw_off_store);
    CHECK(std::string_view(ExtensionAuditReasonCodeToString(
              ExtensionAuditReasonCode::kOffWebstoreInstall)) ==
          "off_webstore_install");
  }
}

void TestCommandPaletteHistoryPathTokens() {
  namespace cp = boring::command_palette;
  cp::CommandPaletteModel model;

  cp::HistoryEntry h1;
  h1.url = "https://docs.rust-lang.org/book/ch04-01-what-is-ownership.html";
  h1.title = "Memory Guide";
  h1.visit_count = 3;
  h1.last_visit_ms = 5000;
  CHECK(model.AddHistoryEntry(h1));

  const cp::SearchResponse r1 = model.Search("ch04");
  CHECK(!r1.results.empty());
  CHECK(r1.results.front().item.kind == cp::ItemKind::kHistory);

  cp::HistoryEntry h_cred;
  h_cred.url =
      "https://alice:hunter2@vault.example.net/reports/quarterly?token=secret999#frag";
  h_cred.title = "Quarterly Summary";
  h_cred.visit_count = 2;
  h_cred.last_visit_ms = 6000;
  CHECK(model.AddHistoryEntry(h_cred));
  std::string err;
  CHECK(model.CheckInvariants(&err));

  const cp::SearchResponse r_path = model.Search("quarterly");
  CHECK(!r_path.results.empty());
  CHECK(r_path.results.front().item.host == "vault.example.net");

  for (const char* secret : {"alice", "hunter2", "secret999", "frag"}) {
    const cp::SearchResponse r_sec = model.Search(secret);
    CHECK(r_sec.results.empty());
  }
}

}  // namespace

int main(int argc, char** argv) {
  TestDohIpv6Ssrf();
  TestTrackingParamsHardening();
  TestExtensionAuditorEvasionAndOffWebstore();
  TestCommandPaletteHistoryPathTokens();

  // File-based Binary Inspector + Download Guard probes passed via stdin.
  std::string line;
  while (std::getline(std::cin, line)) {
    if (line.empty()) continue;
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;
    if (cmd == "INSPECT_LNK_HEX") {
      std::string hex;
      iss >> hex;
      auto raw = HexDecode(hex);
      auto rep = boring::downloads::InspectShellLinkBytes(raw);
      std::cout << boring::downloads::BinaryRiskLevelToString(rep.risk_level)
                << "|" << rep.findings.size() << "|"
                << (rep.findings.empty() ? "" : rep.findings[0]) << "\n";
    } else if (cmd == "INSPECT_FILE_PATH") {
      std::string path_str;
      std::getline(iss >> std::ws, path_str);
      std::filesystem::path p(
          std::u8string_view(reinterpret_cast<const char8_t*>(path_str.data()),
                             path_str.size()));
      auto rep = boring::downloads::InspectBinaryFile(p, false);
      std::cout << boring::downloads::BinaryFileKindToString(rep.kind) << "|"
                << boring::downloads::BinaryRiskLevelToString(rep.risk_level)
                << "|" << (rep.extension_mismatch ? "1" : "0") << "\n";
    } else if (cmd == "GUARD_PATH") {
      std::string path_str;
      std::getline(iss >> std::ws, path_str);
      std::filesystem::path p(
          std::u8string_view(reinterpret_cast<const char8_t*>(path_str.data()),
                             path_str.size()));
      auto rep = boring::guards::InspectAndSanitizeCompletedDownload(
          p, /*is_network_download=*/true, /*apply_motw_hygiene=*/false,
          /*inspect_archive=*/true, /*looks_like_scam=*/false);
      std::cout << (rep.should_warn ? "1" : "0") << "|"
                << (rep.is_dangerous ? "1" : "0") << "|" << rep.warning_message
                << "\n";
    }
  }

  if (g_failures == 0) {
    std::cout << "W22C_PROBE_OK\n";
    return 0;
  }
  return 1;
}
"""


class Wave22CompiledRuntimeProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory(prefix="w22c-stubs-", dir=temp_root())
        stubs = Path(cls._td.name)
        stub_files = {
            "url/gurl.h": STUB_GURL_H,
            "base/containers/fixed_flat_set.h": STUB_FIXED_FLAT_SET_H,
            "base/containers/fixed_flat_map.h": STUB_FIXED_FLAT_MAP_H,
            "base/strings/string_split.h": STUB_STRING_SPLIT_H,
            "base/strings/string_util.h": STUB_STRING_UTIL_H,
            "net/base/registry_controlled_domains/registry_controlled_domain.h": STUB_RCD_H,
        }
        for rel, content in stub_files.items():
            target = stubs / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        probe_cc = materialize_probe("w22c_security_probe", W22C_PROBE_SOURCE)
        cls.exe = _probe_cache.build_probe(
            "w22c_security_probe",
            [
                probe_cc,
                DOH_CC,
                TRACKING_CC,
                AUDITOR_CC,
                INTEGRITY_CC,
                BINARY_CC,
                DOWNLOAD_GUARD_CC,
                ARCHIVE_CC,
                HYGIENE_CC,
                PALETTE_MODEL_CC,
            ],
            include_dirs=[stubs, CORE],
            extra_flags=(
                "/DBORING_DOWNLOAD_GUARD_STANDALONE",
                "/DBORING_DOWNLOAD_GUARD_WITH_BINARY_INSPECTOR",
            ),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def test_runtime_security_probes_all_pass(self) -> None:
        assert self.exe is not None

        ext_unc_lnk = build_synthetic_lnk(
            local_path=r"\\?\UNC\evil.com\share\a.exe",
        )
        dev_unc_lnk = build_synthetic_lnk(
            arguments=r"\\.\unc\192.0.2.15\drop\loader.dll",
        )
        local_ext_lnk = build_synthetic_lnk(
            local_path=r"\\?\C:\Program Files\MyApp\app.exe",
            working_dir=r"\\?\C:\Program Files\MyApp",
        )
        workdir_unc_lnk = build_synthetic_lnk(
            local_path=r"C:\Program Files\MyApp\app.exe",
            working_dir=r"\\evil.invalid\webdav",
        )
        icon_http_lnk = build_synthetic_lnk(
            local_path=r"C:\Program Files\MyApp\app.exe",
            icon_location="https://cdn.evil.invalid/favicon.ico",
        )
        disguised_lnk = build_synthetic_lnk(
            local_path=r"C:\Windows\System32\powershell.exe",
            arguments="-w hidden -enc SQBFAFgA",
            show_command=7,
        )

        with tempfile.TemporaryDirectory(prefix="w22c-files-", dir=temp_root()) as td:
            root = Path(td)
            normal_msi = root / "installer.msi"
            normal_msi.write_bytes(CFBF_MAGIC + b"\x00" * 512)

            double_ext_msi = root / "invoice.pdf.msi"
            double_ext_msi.write_bytes(CFBF_MAGIC + b"\x00" * 512)

            bad_msi = root / "corrupt.msi"
            bad_msi.write_bytes(b"NOT_CFBF" + b"\x00" * 128)

            disguised_pdf_pe = root / "invoice.pdf"
            disguised_pdf_pe.write_bytes(build_synthetic_pe(pe64=True))

            disguised_pdf_lnk = root / "statement.pdf"
            disguised_pdf_lnk.write_bytes(disguised_lnk)

            mz_plain_text = root / "notes.txt"
            mz_plain_text.write_bytes(b"MZ is just two plain ASCII letters " * 4)

            benign_pdf = root / "report.pdf"
            benign_pdf.write_bytes(b"%PDF-1.7\n" + b"0" * 256)

            cmds = [
                f"INSPECT_LNK_HEX {ext_unc_lnk.hex()}",
                f"INSPECT_LNK_HEX {dev_unc_lnk.hex()}",
                f"INSPECT_LNK_HEX {local_ext_lnk.hex()}",
                f"INSPECT_LNK_HEX {workdir_unc_lnk.hex()}",
                f"INSPECT_LNK_HEX {icon_http_lnk.hex()}",
                f"INSPECT_FILE_PATH {normal_msi}",
                f"INSPECT_FILE_PATH {double_ext_msi}",
                f"INSPECT_FILE_PATH {bad_msi}",
                f"GUARD_PATH {normal_msi}",
                f"GUARD_PATH {double_ext_msi}",
                f"GUARD_PATH {disguised_pdf_pe}",
                f"GUARD_PATH {disguised_pdf_lnk}",
                f"GUARD_PATH {mz_plain_text}",
                f"GUARD_PATH {benign_pdf}",
            ]

            done = subprocess.run(
                [self.exe],
                input="\n".join(cmds) + "\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"W22C probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            lines = done.stdout.splitlines()
            self.assertEqual(lines[-1], "W22C_PROBE_OK", done.stdout)

            # LNK probes
            self.assertTrue(lines[0].startswith("dangerous|"), lines[0])
            self.assertIn("unc", lines[0].lower())
            self.assertTrue(lines[1].startswith("dangerous|"), lines[1])
            self.assertIn("unc", lines[1].lower())
            self.assertTrue(lines[2].startswith("safe|0|"), lines[2])
            self.assertTrue(lines[3].startswith("dangerous|"), lines[3])
            self.assertIn("working directory", lines[3].lower())
            self.assertTrue(lines[4].startswith("dangerous|"), lines[4])
            self.assertIn("icon location", lines[4].lower())

            # CFBF .msi probes
            self.assertEqual(lines[5], "msi_installer|caution|0")
            self.assertEqual(lines[6], "msi_installer|dangerous|1")
            self.assertEqual(lines[7], "msi_installer|caution|0")

            # Download guard live integration (MSI + disguised PE/LNK + benign)
            self.assertTrue(lines[8].startswith("1|0|"), lines[8])
            self.assertTrue(lines[9].startswith("1|1|"), lines[9])
            self.assertTrue(lines[10].startswith("1|1|"), lines[10])
            self.assertIn("disguised", lines[10].lower())
            self.assertTrue(lines[11].startswith("1|1|"), lines[11])
            self.assertEqual(lines[12], "0|0|")
            self.assertEqual(lines[13], "0|0|")


class Wave22ContractsHygieneAndGnTest(unittest.TestCase):
    def test_privacy_bridge_and_webstore_gn_contracts(self) -> None:
        bridge = PRIVACY_BRIDGE_CC.read_text(encoding="utf-8")
        self.assertIn(
            "config.management_mode() != SecureDnsConfig::ManagementMode::kNoOverride",
            bridge,
        )
        self.assertIn(
            "state.dns_managed = state.dns_managed || os_or_env_managed;", bridge
        )

        ws_gn = WEBSTORE_GN.read_text(encoding="utf-8")
        auditor_block = ws_gn.split('source_set("extension_auditor")', 1)[1].split(
            "\n}", 1
        )[0]
        self.assertIn('public_deps = [ ":webstore_integrity" ]', auditor_block)
        self.assertNotIn('\n  deps = [ ":webstore_integrity" ]', auditor_block)

        gn_bin = find_gn()
        if gn_bin is not None:
            done = subprocess.run(
                [str(gn_bin), "format", "--dry-run", str(WEBSTORE_GN)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_shelf_fast_sha256_observation_quarantine_and_filter_contracts(
        self,
    ) -> None:
        shelf_data = SHELF_DATA_CC.read_text(encoding="utf-8")
        for needle in (
            '#include "third_party/boringssl/src/include/openssl/sha.h"',
            "SHA256_Init(&ctx)",
            "SHA256_Update(&ctx,",
            "SHA256_Final(digest.data(), &ctx)",
            "base::GetFileInfo(snapshot.file_path, &file_info)",
            "size_and_mtime_match",
            "EncodeRawSha256Hex(chromium_raw_hash)",
        ):
            self.assertIn(needle, shelf_data, needle)

        shelf_view = SHELF_VIEW_CC.read_text(encoding="utf-8")
        for needle in (
            "bool IsDisplayableCompletedDownload(",
            "!item->IsTransient()",
            "!item->IsInsecure()",
            "class DetachedDownloadQuarantine : public content::DownloadManager::Observer",
            "DetachedDownloadQuarantine::Start(",
            "download::DownloadItem::IN_PROGRESS",
            "item->GetEndTime()",
        ):
            self.assertIn(needle, shelf_view, needle)

    def test_shields_otr_gpo_js_and_relaxed_sites_contracts(self) -> None:
        prefs_cc = BORING_PREFS_CC.read_text(encoding="utf-8")
        set_off_fn = extract_cpp_function(prefs_cc, "void SetBlockingOffForSite(")
        self.assertIn("is_off_the_record", set_off_fn)
        self.assertIn("prefs->ReadOnly()", set_off_fn)
        self.assertIn("IsManagedPreference(prefs::kBlockingOffSites)", set_off_fn)

        ns_cc = NEVER_SLEEP_CC.read_text(encoding="utf-8")
        set_ns_fn = extract_cpp_function(ns_cc, "void SetNeverSleep(")
        self.assertIn("context->IsOffTheRecord()", set_ns_fn)

        btn_cc = BUTTON_CC.read_text(encoding="utf-8")
        for fn_sig, expected in (
            (
                "void BoringProtectionButton::StartBlockElementForWebContents(",
                ("context->IsOffTheRecord()", "IsBlockingOffForSite("),
            ),
            (
                "void BoringProtectionButton::OnAggressiveToggled()",
                (
                    "profile->IsOffTheRecord()",
                    "IsManagedPreference(boring::prefs::kBoringBlockingLevel)",
                ),
            ),
            (
                "void BoringProtectionButton::OnNeverSleepToggled()",
                ("profile->IsOffTheRecord()",),
            ),
            (
                "void BoringProtectionButton::OnBlockJavaScriptToggled()",
                (
                    "GetDefaultContentSetting(ContentSettingsType::JAVASCRIPT)",
                    "CONTENT_SETTING_ALLOW",
                    "CONTENT_SETTING_DEFAULT",
                ),
            ),
            (
                "void BoringProtectionButton::OnFingerprintShieldToggled()",
                ("relaxed_sites_.erase(panel_site_);",),
            ),
            (
                "void BoringProtectionButton::OnForgetOnCloseToggled()",
                (
                    "IsManagedPreference(boring::prefs::kBoringEphemeralGlobal)",
                    "global_managed",
                ),
            ),
            (
                "void BoringProtectionButton::OnToggleSite()",
                (
                    "profile->IsOffTheRecord()",
                    "relaxed_sites_.erase(panel_site_);",
                ),
            ),
            (
                "void BoringProtectionButton::OnBlockElement()",
                ("profile->IsOffTheRecord()",),
            ),
        ):
            body = extract_cpp_function(btn_cc, fn_sig)
            for tok in expected:
                self.assertIn(tok, body, f"{tok} missing in {fn_sig}")

    def test_command_palette_and_workspace_strip_hardening_contracts(self) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        self.assertIn("base::OneShotTimer history_debounce_timer_;", popup_h)
        for needle in (
            "kHistoryQueryDebounce = base::Milliseconds(80)",
            "kMinHistoryQueryLength = 2",
            "BrowserWindowInterface::TYPE_DEVTOOLS",
            "BrowserWindowInterface::TYPE_POPUP",
            "IsPaletteEligibleWindow(",
            "history_debounce_timer_.Start(",
            "history_debounce_timer_.Stop();",
            "previous_selected_id",
            "preserve_selection",
            "create_params.opener_suppressed = true;",
        ):
            self.assertIn(needle, popup_cc, needle)

        pop_fn = extract_cpp_function(
            popup_cc, "void BoringCommandPalettePopup::PopulateModelFromBrowser()"
        )
        self.assertLess(
            pop_fn.index("!profile->IsOffTheRecord() && !profile->IsGuestSession()"),
            pop_fn.index("ContainerService::GetForBrowserContext("),
        )
        dispatch_fn = extract_cpp_function(
            popup_cc, "void BoringCommandPalettePopup::DispatchFallbackAction("
        )
        container_open = dispatch_fn.split("case cp::ItemKind::kContainerOpen:", 1)[
            1
        ].split("case cp::ItemKind::kContainerClearCookies:", 1)[0]
        self.assertNotIn("chrome://boring-newtab", container_open)
        self.assertIn(
            "if (!target_url.is_valid() || !target_url.SchemeIsHTTPOrHTTPS())",
            container_open,
        )

        strip_cc = STRIP_CC.read_text(encoding="utf-8")
        rebuild_fn = extract_cpp_function(
            strip_cc, "void BoringWorkspaceStrip::Rebuild()"
        )
        self.assertLess(
            rebuild_fn.index("menu_->Cancel();"),
            rebuild_fn.index("RemoveAllChildViews();"),
        )
        mem_fn = extract_cpp_function(
            strip_cc,
            "BoringWorkspaceStrip::ComputeMemorySummaryForWorkspace(",
        )
        self.assertNotIn("ComputeWorkspaceMemorySummaries()", mem_fn)
        self.assertIn("target_tabs.contains(tid)", mem_fn)

        tip_fn = extract_cpp_function(strip_cc, "std::u16string BuildPillTooltip(")
        self.assertIn('u" heavy)"', tip_fn)

    def test_hygiene_patch_budget_and_connections(self) -> None:
        legacy_pref = "boring." + "sen" + "ior_safe_mode"
        for path in (*OWNED_FILES, Path(__file__)):
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"zero-byte: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM: {path}")
            text = raw.decode("utf-8")
            if path != Path(__file__):
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
            cleaned = text.replace(legacy_pref, "")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(cleaned), f"forbidden word: {path}"
            )

        self.assertEqual(check_connections.check(CORE), [])
        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"], report["check"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )


class Wave22Chromium159CompileCheckTest(unittest.TestCase):
    def test_all_14_modified_cc_units_compile_clean_with_clang_cl_zs_wx(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")
        if not CHROMIUM_159_CLANG_CL.is_file():
            self.skipTest("Chromium 159 clang-cl.exe not present")

        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )

        targets = (
            (DOH_CC, "obj/components/boring/privacy/privacy/tracking_params.obj"),
            (TRACKING_CC, "obj/components/boring/privacy/privacy/tracking_params.obj"),
            (PRIVACY_BRIDGE_CC, "obj/chrome/browser/core/privacy_bridge.obj"),
            (
                AUDITOR_CC,
                "obj/components/boring/webstore/webstore/bundled_web_store.obj",
            ),
            (BINARY_CC, "obj/components/boring/reader/reader/reader_scroll_keeper.obj"),
            (
                DOWNLOAD_GUARD_CC,
                "obj/components/boring/guards/guards/download_guard.obj",
            ),
            (
                SHELF_DATA_CC,
                "obj/chrome/browser/ui/views/side_panel/side_panel/shelf_data.obj",
            ),
            (
                SHELF_VIEW_CC,
                "obj/chrome/browser/ui/views/side_panel/side_panel/boring_shelf_view.obj",
            ),
            (
                BUTTON_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_protection_button.obj",
            ),
            (BORING_PREFS_CC, "obj/components/boring/core/core/boring_prefs.obj"),
            (
                NEVER_SLEEP_CC,
                "obj/components/boring/performance/performance/never_sleep_sites.obj",
            ),
            (
                PALETTE_MODEL_CC,
                "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
            ),
            (
                POPUP_CC,
                "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
            ),
            (
                STRIP_CC,
                "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
            ),
        )

        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
                ) and "--" in cmd:
                    cmd = cmd[cmd.index("--") + 1 :]
                cmd[0] = str(CHROMIUM_159_CLANG_CL)
                if fallback_gen is not None:
                    chained: list[str] = []
                    for arg in cmd:
                        chained.append(arg)
                        if arg in ("-Igen", "/Igen"):
                            chained.append(f"-I{fallback_gen.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            chained.append(f"-I{(fallback_gen / arg[6:]).as_posix()}")
                    cmd = chained
                cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
                cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
                cmd.extend(["/Zs", "/WX"])
                done = subprocess.run(
                    cmd,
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
