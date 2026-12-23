#!/usr/bin/env python3
"""Offline unit tests, compiled C++20 runtime probes, patch apply / gn format
checks, GPO/OTR contracts, and Chromium 159 clang-cl /Zs /WX verification for
Wave 20C:
  1. Copy Clean Link (`StripTrackingParamsForCopy`) in tracking_params.{h,cc}
     while preserving navigation-only `StripTrackingParams` unchanged.
  2. Brave-grade per-site Shields granularity in `BoringProtectionButton`:
       - Block JavaScript on this site (HostContentSettingsMap, OTR-safe)
       - Fingerprint Shield for this site (kBoringFingerprintAllowlist, GPO-locked)
       - Forget site data when closed (kBoringEphemeralSites, non-OTR public eTLD+1)
       - 1-click "Site broken? Relax protections" + 1-click "Restore protections"
       - Undo last blocked element (most recent host##... in kBoringCustomRules)
       - Static entry points for right-click "Block element"
  3. Right-click link "Copy clean link" & page "Block element" in
     `protection-menu.patch` (LF-only, zero command ID collisions).
  4. Omnibox context menu "Copy clean link" in `bar.patch` (LF-only, OTR-safe
     `ScopedClipboardWriter::MarkAsOffTheRecord()`, `//components/boring/privacy`
     dep in `chrome/browser/ui/views/omnibox/BUILD.gn`).

100% offline: never mutates E:\\ung-159-112, never opens browser windows, and
never makes external network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave20_shields_and_clean_link.py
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

TRACKING_H = CORE / "components" / "boring" / "privacy" / "tracking_params.h"
TRACKING_CC = CORE / "components" / "boring" / "privacy" / "tracking_params.cc"
BUTTON_H = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "toolbar"
    / "boring_protection_button.h"
)
BUTTON_CC = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "toolbar"
    / "boring_protection_button.cc"
)
PROTECTION_MENU_PATCH = PATCHES_159 / "protection-menu.patch"
BAR_PATCH = PATCHES_159 / "bar.patch"

OWNED_FILES = (
    TRACKING_H,
    TRACKING_CC,
    BUTTON_H,
    BUTTON_CC,
    PROTECTION_MENU_PATCH,
    BAR_PATCH,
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


def make_temp_dir(prefix: str = "w20c-") -> tempfile.TemporaryDirectory[str]:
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

    for patch in (PROTECTION_MENU_PATCH, BAR_PATCH):
        chk = subprocess.run(
            ["git", "apply", "--check", *inc_args, str(patch.resolve())],
            cwd=tdp,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if chk.returncode != 0:
            raise AssertionError(
                f"{patch.name} --check failed:\n{chk.stdout}\n{chk.stderr}"
            )
        ap = subprocess.run(
            ["git", "apply", *inc_args, str(patch.resolve())],
            cwd=tdp,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if ap.returncode != 0:
            raise AssertionError(
                f"{patch.name} apply failed:\n{ap.stdout}\n{ap.stderr}"
            )


# Minimal C++20 stub headers so the real production tracking_params.cc compiles
# and executes directly inside our standalone probe executable.
STUB_GURL_H = r"""
#pragma once
#include <algorithm>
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
    if (q != std::string_view::npos) {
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
constexpr FixedFlatMap<K, V, N> MakeFixedFlatMap(
    const std::pair<K, V> (&arr)[N]) {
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
#include <cctype>
#include <string>
#include <string_view>
#include <vector>

namespace base {

enum TrimPositions { TRIM_NONE = 0, TRIM_LEADING = 1, TRIM_TRAILING = 2, TRIM_ALL = 3 };

inline std::string ToLowerASCII(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return out;
}

inline std::string_view TrimWhitespaceASCII(std::string_view s, TrimPositions) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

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

COPY_CLEAN_PROBE_SRC = r"""
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/strings/string_util.h"
#include "components/boring/privacy/tracking_params.h"

namespace {

#define CHECK_EQ(actual, expected)                                           \
  do {                                                                       \
    const auto _a = (actual);                                                \
    const auto _e = (expected);                                              \
    if (_a != _e) {                                                          \
      std::cerr << "FAIL line " << __LINE__ << ": got '" << _a               \
                << "' expected '" << _e << "'\n";                            \
      return 1;                                                              \
    }                                                                        \
  } while (0)

__UNDO_HELPER_SOURCE__

}  // namespace

int main() {
  using boring::StripTrackingParams;
  using boring::StripTrackingParamsForCopy;

  // 1. Campaign/share + click-ID params stripped while keeping functional
  //    params, non-matching domain-scoped params, and #fragment intact.
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://example.com/watch?v=dQw4w9WgXcQ&utm_source=newsletter"
          "&utm_medium=email&utm_campaign=launch&utm_term=abc&utm_content=hero"
          "&fbclid=fb1&gclid=gc1&dclid=dc1&msclkid=ms1"
          "&twclid=tw1&yclid=yc1&ttclid=tt1&wickedid=wk1&oly_anon_id=oa1"
          "&oly_enc_id=oe1&vero_id=vr1&mkt_tok=mk1&_hsenc=he1&_hsmi=hm1"
          "&s_cid=sc1&mc_cid=mc1&mc_eid=me1&spm=a2c65"
          "&t=120s#chapter-2"),
      std::string("https://example.com/watch?v=dQw4w9WgXcQ&t=120s#chapter-2"));
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=share123&t=120s"),
      std::string("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=120s"));
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://www.google.com/search?q=boring&ved=2ahU&ei=xyz"),
      std::string("https://www.google.com/search?q=boring"));
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://www.instagram.com/p/abc/?igsh=ig1&igshid=ig2"),
      std::string("https://www.instagram.com/p/abc/"));
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://x.com/user/status/1?ref_src=twsrc&ref_url=https%3A%2F%2Fx.com"),
      std::string("https://x.com/user/status/1"));

  // 2. Case-insensitive tracking param matching (UTM_*, FbClid, hsCtaTracking).
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://news.example.org/story?id=99&UTM_SOURCE=social&FbClid=ZZZ"
          "&hsCtaTracking=1234&mtm_campaign=fall&pk_kwd=test&hsa_acc=7"
          "&page=2"),
      std::string("https://news.example.org/story?id=99&page=2"));

  // 3. All query params stripped -> no trailing '?', fragment preserved.
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://example.com/article?utm_source=x&fbclid=123#section-3"),
      std::string("https://example.com/article#section-3"));
  CHECK_EQ(
      StripTrackingParamsForCopy("https://example.com/article?gclid=abc"),
      std::string("https://example.com/article"));

  // 4. Functional query params only -> verbatim unchanged.
  CHECK_EQ(
      StripTrackingParamsForCopy(
          "https://search.example.com/find?q=boring+browser&id=42&sort=date#top"),
      std::string(
          "https://search.example.com/find?q=boring+browser&id=42&sort=date#top"));

  // 5. Question mark inside #fragment is never corrupted.
  CHECK_EQ(
      StripTrackingParamsForCopy("https://example.com/app#route?utm_source=keep"),
      std::string("https://example.com/app#route?utm_source=keep"));

  // 6. Non-HTTP(S) URLs and exempt hosts are returned 100% unchanged.
  const char* untouched[] = {
      "",
      "about:blank",
      "chrome://settings/privacy?utm_source=test&fbclid=1",
      "file:///C:/Users/demo/page.html?utm_medium=x&gclid=2",
      "mailto:hello@example.com?subject=hi&utm_source=sig",
      "javascript:void(0)?fbclid=1",
      "data:text/html,hello?utm_source=1",
      "ftp://files.example.com/pub?fbclid=1",
      "https://urldefense.com/v3/__https://a.com/?utm_source=x&fbclid=1__",
  };
  for (const char* u : untouched) {
    CHECK_EQ(StripTrackingParamsForCopy(u), std::string(u));
  }

  // 7. Existing navigation-only StripTrackingParams(const GURL&) stays intact:
  //    - preserves utm_source on navigation
  //    - strips fbclid on navigation
  //    - strips scoped 'si' on youtube.com, keeps 'si' on example.com
  //    - keeps mkt_tok on /unsubscribe
  {
    const GURL utm_only("https://example.com/post?utm_source=rss&id=5");
    if (StripTrackingParams(utm_only).has_value()) {
      std::cerr << "FAIL: nav StripTrackingParams unexpectedly stripped utm_source\n";
      return 1;
    }
    const GURL with_fb("https://example.com/post?id=5&fbclid=abc&utm_source=rss");
    const auto nav_clean = StripTrackingParams(with_fb);
    if (!nav_clean.has_value()) {
      std::cerr << "FAIL: nav StripTrackingParams failed to strip fbclid\n";
      return 1;
    }
    CHECK_EQ(nav_clean->spec(),
             std::string("https://example.com/post?id=5&utm_source=rss"));

    const GURL yt("https://www.youtube.com/watch?v=abc&si=track");
    const auto yt_clean = StripTrackingParams(yt);
    if (!yt_clean.has_value()) {
      std::cerr << "FAIL: nav StripTrackingParams failed to strip youtube si\n";
      return 1;
    }
    CHECK_EQ(yt_clean->spec(), std::string("https://www.youtube.com/watch?v=abc"));

    const GURL ex_si("https://example.com/item?si=123");
    if (StripTrackingParams(ex_si).has_value()) {
      std::cerr << "FAIL: nav StripTrackingParams stripped non-youtube si\n";
      return 1;
    }
    // Domain-scoped si is preserved on unrelated domains in copy-clean too.
    CHECK_EQ(StripTrackingParamsForCopy("https://example.com/item?si=123"),
             std::string("https://example.com/item?si=123"));

    const GURL unsub("https://mail.example.com/unsubscribe?mkt_tok=keepme");
    if (StripTrackingParams(unsub).has_value()) {
      std::cerr << "FAIL: nav StripTrackingParams stripped mkt_tok on /unsubscribe\n";
      return 1;
    }
  }

  // 8. Undo last blocked element helper tests (production function from
  //    boring_protection_button.cc).
  {
    const std::string rules =
        "! user rules\n"
        "example.com##.first-banner\n"
        "other.org##.ad-box\n"
        "example.com#@#.exception\n"
        "example.com##.second-popup\n";
    auto res1 = RemoveLastBlockedElementRuleForHost(rules, "example.com");
    if (!res1.has_value()) {
      std::cerr << "FAIL: expected match for example.com\n";
      return 1;
    }
    CHECK_EQ(
        *res1,
        std::string("! user rules\n"
                    "example.com##.first-banner\n"
                    "other.org##.ad-box\n"
                    "example.com#@#.exception\n"));

    // Undo a second time removes the earlier example.com## rule.
    auto res2 = RemoveLastBlockedElementRuleForHost(*res1, "example.com");
    if (!res2.has_value()) {
      std::cerr << "FAIL: expected second match for example.com\n";
      return 1;
    }
    CHECK_EQ(*res2,
             std::string("! user rules\n"
                         "other.org##.ad-box\n"
                         "example.com#@#.exception\n"));

    // No more hiding rules for example.com (#@# exception is untouched).
    auto res3 = RemoveLastBlockedElementRuleForHost(*res2, "example.com");
    if (res3.has_value()) {
      std::cerr << "FAIL: exception rule must not be treated as blocked element\n";
      return 1;
    }

    // Single rule removed -> empty string.
    auto single = RemoveLastBlockedElementRuleForHost(
        "news.site##.paywall\r\n", "news.site");
    if (!single.has_value()) {
      std::cerr << "FAIL: single CRLF rule not removed\n";
      return 1;
    }
    CHECK_EQ(*single, std::string(""));

    // IPv6 host literal or empty selector ignored.
    if (RemoveLastBlockedElementRuleForHost("[::1]##.x\n", "[::1]").has_value() ||
        RemoveLastBlockedElementRuleForHost("example.com##\n", "example.com")
            .has_value()) {
      std::cerr << "FAIL: invalid host/empty selector unexpectedly matched\n";
      return 1;
    }
  }

  std::cout << "W20C_COPY_CLEAN_AND_UNDO_PROBE_OK\n";
  return 0;
}
"""


class TrackingParamsCopyCleanProbeTest(unittest.TestCase):
    def test_compiled_cpp20_runtime_probe(self) -> None:
        button_src = BUTTON_CC.read_text(encoding="utf-8")
        undo_fn = extract_cpp_function(
            button_src,
            "std::optional<std::string> RemoveLastBlockedElementRuleForHost(",
        )

        with make_temp_dir("w20c-probe-") as td:
            root = Path(td)
            stubs = root / "stubs"
            files = {
                "url/gurl.h": STUB_GURL_H,
                "base/containers/fixed_flat_set.h": STUB_FIXED_FLAT_SET_H,
                "base/containers/fixed_flat_map.h": STUB_FIXED_FLAT_MAP_H,
                "base/strings/string_split.h": STUB_STRING_SPLIT_H,
                "base/strings/string_util.h": STUB_STRING_UTIL_H,
                "net/base/registry_controlled_domains/registry_controlled_domain.h": STUB_RCD_H,
            }
            for rel, content in files.items():
                path = stubs / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")

            probe_cc = root / "w20c_copy_clean_probe.cc"
            probe_cc.write_text(
                COPY_CLEAN_PROBE_SRC.replace("__UNDO_HELPER_SOURCE__", undo_fn),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w20c_copy_clean_probe",
                [probe_cc, TRACKING_CC],
                include_dirs=[stubs, CORE],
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
            self.assertIn("W20C_COPY_CLEAN_AND_UNDO_PROBE_OK", done.stdout)


class BoringProtectionButtonShieldsContractTest(unittest.TestCase):
    def test_shields_panel_granularity_gpo_otr_and_cleanup_contracts(self) -> None:
        h_text = BUTTON_H.read_text(encoding="utf-8")
        cc_text = BUTTON_CC.read_text(encoding="utf-8")

        # Public static entry points for right-click "Block element".
        self.assertIn("static void StartBlockElementForWebContents(", h_text)
        self.assertIn("static void StartBlockElementForBrowser(", h_text)

        # Block JavaScript per-site via HostContentSettingsMap (OTR-safe).
        for needle in (
            '#include "chrome/browser/content_settings/host_content_settings_map_factory.h"',
            '#include "components/content_settings/core/browser/host_content_settings_map.h"',
            "HostContentSettingsMapFactory::GetForProfile(",
            "ContentSettingsType::JAVASCRIPT",
            "CONTENT_SETTING_BLOCK",
            "CONTENT_SETTING_DEFAULT",
            "SetContentSettingDefaultScope(",
            'u"Block JavaScript on this site"',
            "content_settings::SettingSource::kPolicy",
        ):
            self.assertIn(needle, cc_text, needle)

        # Fingerprint Shield per-site via kBoringFingerprintAllowlist with strict
        # GPO lock enforcement (disabled in UI and refused in handlers + relax).
        for needle in (
            "boring::prefs::kBoringFingerprintAllowlist",
            "prefs->IsManagedPreference(boring::prefs::kFingerprintNoise)",
            "prefs->IsManagedPreference(\n              boring::prefs::kBoringFingerprintAllowlist)",
            'u"Fingerprint Shield for this site"',
            "fingerprint_shield_->SetEnabled(false)",
            "IsFingerprintShieldManaged(prefs)",
        ):
            self.assertIn(needle, cc_text, needle)

        fp_handler = extract_cpp_function(
            cc_text, "void BoringProtectionButton::OnFingerprintShieldToggled()"
        )
        self.assertIn("IsFingerprintShieldManaged(prefs)", fp_handler)
        self.assertIn("profile->IsOffTheRecord()", fp_handler)

        # Forget site data when closed via kBoringEphemeralSites (strictly OTR-safe).
        for needle in (
            "boring::prefs::kBoringEphemeralSites",
            "boring::prefs::kBoringEphemeralKeepSites",
            "boring::prefs::kBoringEphemeralGlobal",
            'u"Forget site data when closed"',
            "kMaxEphemeralSiteEntries",
        ):
            self.assertIn(needle, cc_text, needle)

        eph_key_fn = extract_cpp_function(
            cc_text, "std::string BoringProtectionButton::EphemeralSiteKey() const"
        )
        self.assertIn("profile->IsOffTheRecord()", eph_key_fn)
        eph_handler = extract_cpp_function(
            cc_text, "void BoringProtectionButton::OnForgetOnCloseToggled()"
        )
        self.assertIn("profile->IsOffTheRecord()", eph_handler)

        # 1-click "Site broken? Relax protections" + "Restore protections".
        for needle in (
            'u"Site broken? Relax protections"',
            'u"Restore protections"',
            "RelaxedSiteSnapshot",
            "kMaxRelaxedSnapshots",
            "OnRelaxSite",
            "OnRestoreSite",
        ):
            self.assertIn(needle, cc_text, needle)
        relax_fn = extract_cpp_function(
            cc_text, "void BoringProtectionButton::OnRelaxSite()"
        )
        self.assertIn("profile->IsOffTheRecord()", relax_fn)
        self.assertIn("IsFingerprintShieldManaged(prefs)", relax_fn)
        self.assertIn(
            "boring::SetBlockingOffForSite(prefs, panel_site_, true)", relax_fn
        )
        self.assertIn("boring::AddPrivacyAllowlistHost(", relax_fn)

        restore_fn = extract_cpp_function(
            cc_text, "void BoringProtectionButton::OnRestoreSite()"
        )
        self.assertIn("profile->IsOffTheRecord()", restore_fn)
        self.assertIn("snapshot.blocking_was_off", restore_fn)
        self.assertIn("boring::RemovePrivacyAllowlistHost(", restore_fn)

        # Undo last blocked element (OTR-guarded).
        for needle in (
            'u"Undo last blocked element"',
            "boring::prefs::kBoringCustomRules",
            "boring::ApplyCustomRules(profile)",
            "RemoveLastBlockedElementRuleForHost(",
        ):
            self.assertIn(needle, cc_text, needle)
        undo_fn = extract_cpp_function(
            cc_text, "void BoringProtectionButton::OnUndoLastBlockedElement()"
        )
        self.assertIn("profile->IsOffTheRecord()", undo_fn)

        # Zero dangling raw_ptr<views::ToggleButton> after panel closes.
        closed_fn = extract_cpp_function(
            cc_text, "void BoringProtectionButton::OnPanelClosed()"
        )
        for ptr in (
            "block_js_ = nullptr;",
            "fingerprint_shield_ = nullptr;",
            "forget_on_close_ = nullptr;",
        ):
            self.assertIn(ptr, closed_fn, ptr)

        # Preserve menu/popup style invariants.
        self.assertNotIn("Weight::NORMAL", cc_text)

    def test_hygiene_no_bom_no_em_dash_no_forbidden_word(self) -> None:
        for path in (*OWNED_FILES, Path(__file__)):
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
            text = raw.decode("utf-8")
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
            )


class ContextMenuAndOmniboxPatchContractTest(unittest.TestCase):
    def test_patches_are_lf_only_valid_hunks_and_within_budget(self) -> None:
        for patch in (PROTECTION_MENU_PATCH, BAR_PATCH):
            raw = patch.read_bytes()
            self.assertEqual(raw.count(b"\r"), 0, f"CR byte(s) in {patch.name}")
            verify_hunk_counts(raw.decode("utf-8"), patch.name)

        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(report["summary"]["total_hunks"], 1052)

    def test_command_ids_are_unique_and_collision_free(self) -> None:
        ids_seen: dict[int, str] = {}
        if (CHROMIUM_159_SRC / "chrome/app/chrome_command_ids.h").is_file():
            for ln in (
                (CHROMIUM_159_SRC / "chrome/app/chrome_command_ids.h")
                .read_text(encoding="utf-8", errors="replace")
                .splitlines()
            ):
                m = re.match(r"^\s*#define\s+(IDC_\w+)\s+(\d+)", ln)
                if m:
                    ids_seen[int(m.group(2))] = m.group(1)

        # Check all Boring patches for duplicate numeric IDs.
        boring_ids: dict[int, tuple[str, str]] = {}
        for p in sorted(PATCHES_159.glob("*.patch")):
            for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r"^\+\s*#define\s+(IDC_\w+)\s+(\d+)", ln)
                if not m:
                    continue
                name, val = m.group(1), int(m.group(2))
                if val in boring_ids:
                    self.fail(
                        f"Duplicate Boring IDC {val}: {name} ({p.name}) vs {boring_ids[val]}"
                    )
                boring_ids[val] = (name, p.name)

        for expected_name, expected_val in (
            ("IDC_CONTENT_CONTEXT_BORING_COPY_CLEAN_LINK", 50250),
            ("IDC_CONTENT_CONTEXT_BORING_BLOCK_ELEMENT", 50251),
            ("IDC_OMNIBOX_BORING_COPY_CLEAN_LINK", 50252),
        ):
            self.assertIn(expected_val, boring_ids)
            self.assertEqual(boring_ids[expected_val][0], expected_name)
            # Clear of Chromium OPEN_WITH1 (50200..50213), INDIGO (50240), and
            # every existing Chromium 159 command ID.
            self.assertNotIn(expected_val, ids_seen)
            self.assertGreater(expected_val, 50240)
            self.assertLess(expected_val, 51000)

    def test_protection_menu_and_bar_patch_wiring(self) -> None:
        prot = PROTECTION_MENU_PATCH.read_text(encoding="utf-8")
        for needle in (
            "+#define IDC_CONTENT_CONTEXT_BORING_COPY_CLEAN_LINK 50250",
            "+#define IDC_CONTENT_CONTEXT_BORING_BLOCK_ELEMENT 50251",
            "+#define IDC_OMNIBOX_BORING_COPY_CLEAN_LINK 50252",
            '+      "//components/boring/adblock:browser",',
            '+      "//components/boring/core",',
            '+      "//components/boring/privacy",',
            '+#include "components/boring/core/boring_prefs.h"',
            "+  void BoringCopyCleanLink();",
            "+  void BoringBlockElement();",
            "+    menu_model_.AddItem(IDC_CONTENT_CONTEXT_BORING_COPY_CLEAN_LINK,",
            '+                        u"Copy clean link");',
            "+    menu_model_.AddItem(IDC_CONTENT_CONTEXT_BORING_BLOCK_ELEMENT,",
            '+                        u"Block element");',
            "+  const std::string cleaned = boring::StripTrackingParamsForCopy(raw.spec());",
            "+  if (browser_context_ && browser_context_->IsOffTheRecord()) {",
            "+      !browser_context_->IsOffTheRecord() &&",
            "+       !boring::IsBlockingOffForSite(boring_block_profile->GetPrefs(),",
            "+    scw.MarkAsOffTheRecord();",
            "+    scw.WriteText(FormatURLForClipboard(to_copy));",
            "+  WriteURLToClipboard(to_copy, IDC_CONTENT_CONTEXT_COPYLINKLOCATION);",
            "+  boring::StartElementPicker(source_web_contents_);",
        ):
            self.assertIn(needle, prot, needle)

        bar = BAR_PATCH.read_text(encoding="utf-8")
        for needle in (
            "diff --git a/chrome/browser/ui/views/omnibox/BUILD.gn",
            '+    "//components/boring/privacy",',
            "diff --git a/chrome/browser/ui/views/omnibox/omnibox_context_menu_mixin.cc",
            '+#include "components/boring/privacy/tracking_params.h"',
            '+#include "components/omnibox/browser/omnibox_text_util.h"',
            '+#include "ui/base/clipboard/scoped_clipboard_writer.h"',
            '+#include "ui/base/data_transfer_policy/data_transfer_endpoint.h"',
            "omnibox::GetUrlForCopyOfUnmodifiedText(",
            "boring::StripTrackingParamsForCopy(",
            "std::make_unique<ui::DataTransferEndpoint>(",
            "ui::ScopedClipboardWriter writer(ui::ClipboardBuffer::kCopyPaste,",
            "writer.MarkAsOffTheRecord();",
            "IDC_OMNIBOX_BORING_COPY_CLEAN_LINK",
            'u"Copy clean link"',
            "if (!partition || partition->GetConfig().is_default()) {",
        ):
            self.assertIn(needle, bar, needle)

    def test_pristine_patch_apply_and_gn_format_dry_run(self) -> None:
        if not CHROMIUM_159_SRC.is_dir():
            self.skipTest("Read-only Chromium 159 source tree not present")

        files = [
            "chrome/app/chrome_command_ids.h",
            "chrome/browser/renderer_context_menu/BUILD.gn",
            "chrome/browser/renderer_context_menu/render_view_context_menu.h",
            "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
            "chrome/browser/ui/views/omnibox/BUILD.gn",
            "chrome/browser/ui/views/omnibox/omnibox_context_menu_mixin.cc",
        ]
        with make_temp_dir("w20c-apply-") as td:
            tdp = Path(td)
            prepare_pristine_and_apply(tdp, files)

            if CHROMIUM_159_GN.is_file():
                # Verify our newly patched views/omnibox/BUILD.gn and
                # components/boring/privacy/BUILD.gn pass gn format --dry-run
                # with zero diffs, and renderer_context_menu/BUILD.gn parses
                # cleanly without GN syntax errors.
                for gn_path in (
                    tdp / "chrome/browser/ui/views/omnibox/BUILD.gn",
                    CORE / "components/boring/privacy/BUILD.gn",
                ):
                    res = subprocess.run(
                        [str(CHROMIUM_159_GN), "format", "--dry-run", str(gn_path)],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    self.assertEqual(
                        res.returncode,
                        0,
                        f"gn format --dry-run failed on {gn_path}:\n{res.stdout}\n{res.stderr}",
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
                    f"gn format parse failed on {rcm_gn}:\n{res_parse.stdout}\n{res_parse.stderr}",
                )


class Chromium159ClangSyntaxCheckTest(unittest.TestCase):
    def test_all_owned_and_patched_units_compile_clean_with_clang_cl(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")

        direct_targets = (
            (
                TRACKING_CC,
                "obj/components/boring/privacy/privacy/tracking_params.obj",
            ),
            (
                BUTTON_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_protection_button.obj",
            ),
        )
        for src, like_obj in direct_targets:
            with self.subTest(source=src.name):
                res = compile_with_chromium_159(src, like_obj)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )

        files = [
            "chrome/app/chrome_command_ids.h",
            "chrome/browser/renderer_context_menu/BUILD.gn",
            "chrome/browser/renderer_context_menu/render_view_context_menu.h",
            "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
            "chrome/browser/ui/views/omnibox/BUILD.gn",
            "chrome/browser/ui/views/omnibox/omnibox_context_menu_mixin.cc",
        ]
        with make_temp_dir("w20c-clang-") as td:
            tdp = Path(td)
            prepare_pristine_and_apply(tdp, files)

            patched_targets = (
                (
                    tdp
                    / "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
                    "obj/chrome/browser/renderer_context_menu/impl/render_view_context_menu.obj",
                ),
                (
                    tdp
                    / "chrome/browser/ui/views/omnibox/omnibox_context_menu_mixin.cc",
                    "obj/chrome/browser/ui/views/omnibox/impl/omnibox_context_menu_mixin.obj",
                ),
            )
            for src, like_obj in patched_targets:
                with self.subTest(source=src.name):
                    res = compile_with_chromium_159(
                        src, like_obj, extra_includes=(tdp,)
                    )
                    self.assertEqual(
                        res.returncode,
                        0,
                        f"clang-cl /Zs /WX failed on patched {src.name}:\n"
                        f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
