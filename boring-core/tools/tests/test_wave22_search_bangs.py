#!/usr/bin/env python3
r"""Wave 22F tests for Local Zero-Telemetry Omnibox Search Bangs, Custom User
Quick-Search Shortcuts, BoringBarProvider integration, and Fuzzer.

Verifies:
  1. Pure C++20 `search_bangs.{h,cc}` compiled and executed directly:
     - All 25 curated offline HTTPS bangs (!w, !gh, !mdn, !yt, !so, !npm,
       !pypi, !rs, !cr, !cpp, !arch, !maps, !wb, !cve, !rfc, !ddg, !sp,
       !brave, !kagi, !pkg, !man, !g, !b, !amz, !rd) with zero third-party
       redirector hops
     - Strict `ValidateBangTemplate` security rejections: http://, javascript:,
       data:, file:, embedded credentials (@), control/whitespace chars,
       placeholder in host, private/loopback/link-local/CGNAT/reserved IPv4
       (including octal/hex/integer shorthand), localhost/*.local/*.internal,
       non-Global-Unicast IPv6, invalid ports, and >1024-byte templates
     - RFC 3986 percent-encoding, UTF-8 handling, anti-double-expansion, and
       expanded-URL amplification cap
     - Prefix discovery (`MatchBangPrefix`) for "!", "!g", "!gh ", name prefix,
       and custom-overrides-curated deduplication
     - Custom user bangs store (`<Profile>/Boring Search Bangs`): atomic JSON
       save/reload, <=100 capacity cap, corrupt `.corrupt.bak` quarantine,
       partial recovery, newer-schema read-only guard, and strict OTR
       read-only enforcement (zero disk writes)
  2. `fuzz_search_bangs.cc` standalone (`/W3 /WX /DBORING_FUZZ_STANDALONE`)
     execution AND libFuzzer (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  3. `boring_bar_provider.{h,cc}` off-UI `MayBlock` `SequencedTaskRunner`
     loading, OTR-safe read-only behavior, instant default bang match &
     discovery contracts, hygiene checks, `gn format --dry-run` rc=0,
     `patch_budget.py` (`active_patches <= 74`), and read-only Chromium 159
     `clang-cl /Zs /WX` on `search_bangs.cc` and `boring_bar_provider.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave22_search_bangs.py
"""

from __future__ import annotations

import hashlib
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
BORING = CORE / "components" / "boring"
SEARCH_DIR = BORING / "search"
AUTOCOMPLETE_DIR = CORE / "chromium_src" / "chrome" / "browser" / "autocomplete"
FUZZ_DIR = TOOLS / "fuzz"

SEARCH_BANGS_H = SEARCH_DIR / "search_bangs.h"
SEARCH_BANGS_CC = SEARCH_DIR / "search_bangs.cc"
SEARCH_GN = SEARCH_DIR / "BUILD.gn"
BAR_PROVIDER_H = AUTOCOMPLETE_DIR / "boring_bar_provider.h"
BAR_PROVIDER_CC = AUTOCOMPLETE_DIR / "boring_bar_provider.cc"
FUZZ_CC = FUZZ_DIR / "fuzz_search_bangs.cc"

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

EXPECTED_CURATED_TRIGGERS = (
    "w",
    "gh",
    "mdn",
    "yt",
    "so",
    "npm",
    "pypi",
    "rs",
    "cr",
    "cpp",
    "arch",
    "maps",
    "wb",
    "cve",
    "rfc",
    "ddg",
    "sp",
    "brave",
    "kagi",
    "pkg",
    "man",
    "g",
    "b",
    "amz",
    "rd",
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import patch_budget  # noqa: E402


def temp_root() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    candidates = [
        CHROMIUM_159_OUT / "gn.exe",
        Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe"),
        Path(r"E:\ung-159-58\build\src\out\Default\gn.exe"),
        Path(r"E:\ung-159-58\boring-bump\gnbin\gn.exe"),
        CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    found = shutil.which("gn")
    return Path(found) if found else None


PROBE_SOURCE = r"""
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/search/search_bangs.h"

namespace {

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

const char* TemplateErrorName(boring::BangTemplateError e) {
  switch (e) {
    case boring::BangTemplateError::kOk: return "ok";
    case boring::BangTemplateError::kEmpty: return "empty";
    case boring::BangTemplateError::kTooLong: return "too_long";
    case boring::BangTemplateError::kControlOrWhitespace: return "control_or_ws";
    case boring::BangTemplateError::kInvalidScheme: return "invalid_scheme";
    case boring::BangTemplateError::kMissingPlaceholder: return "missing_placeholder";
    case boring::BangTemplateError::kPlaceholderInHost: return "placeholder_in_host";
    case boring::BangTemplateError::kEmbeddedCredentials: return "embedded_creds";
    case boring::BangTemplateError::kInvalidHost: return "invalid_host";
    case boring::BangTemplateError::kInvalidPort: return "invalid_port";
    case boring::BangTemplateError::kPrivateOrLoopbackHost: return "private_or_loopback";
    case boring::BangTemplateError::kNonGlobalUnicastIpv6: return "non_global_ipv6";
  }
  return "unknown";
}

const char* IoStatusName(boring::BangStoreIoStatus s) {
  switch (s) {
    case boring::BangStoreIoStatus::kOk: return "ok";
    case boring::BangStoreIoStatus::kNotFound: return "not_found";
    case boring::BangStoreIoStatus::kRecoveredPartial: return "recovered_partial";
    case boring::BangStoreIoStatus::kNewerSchemaVersion: return "newer_schema";
    case boring::BangStoreIoStatus::kCorrupt: return "corrupt";
    case boring::BangStoreIoStatus::kReadOnlyRejected: return "read_only_rejected";
    case boring::BangStoreIoStatus::kIoError: return "io_error";
  }
  return "unknown";
}

void PrintBangJson(const boring::SearchBang& b) {
  std::cout << "{"
            << "\"trigger\":" << JsonEscape(b.trigger) << ","
            << "\"name\":" << JsonEscape(b.name) << ","
            << "\"urlTemplate\":" << JsonEscape(b.url_template) << ","
            << "\"host\":" << JsonEscape(b.host) << ","
            << "\"category\":" << JsonEscape(b.category) << ","
            << "\"isCustom\":" << (b.is_custom ? "true" : "false")
            << "}";
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "missing command\n";
    return 2;
  }
  const std::string_view cmd = argv[1];

  if (cmd == "curated") {
    const auto bangs = boring::GetCuratedSearchBangs();
    std::cout << "{\"count\":" << boring::GetCuratedSearchBangCount()
              << ",\"bangs\":[";
    for (size_t i = 0; i < bangs.size(); ++i) {
      if (i > 0u) std::cout << ",";
      PrintBangJson(bangs[i]);
    }
    std::cout << "]}\n";
    return 0;
  }

  if (cmd == "validate_template" && argc == 3) {
    const auto v = boring::ValidateBangTemplate(argv[2]);
    std::cout << "{"
              << "\"ok\":" << (v.ok() ? "true" : "false") << ","
              << "\"error\":" << JsonEscape(TemplateErrorName(v.error)) << ","
              << "\"host\":" << JsonEscape(v.host) << ","
              << "\"normalized\":" << JsonEscape(v.normalized_template)
              << "}\n";
    return 0;
  }

  if (cmd == "validate_oversize") {
    const std::string prefix = "https://search.example.invalid/s?q={searchTerms}&p=";
    const std::string exact_1024 =
        prefix + std::string(boring::kMaxBangTemplateLength - prefix.size(), 'a');
    const std::string over_1025 = exact_1024 + "b";
    const auto v1 = boring::ValidateBangTemplate(exact_1024);
    const auto v2 = boring::ValidateBangTemplate(over_1025);
    std::cout << "{"
              << "\"ok1024\":" << (v1.ok() ? "true" : "false") << ","
              << "\"ok1025\":" << (v2.ok() ? "true" : "false") << ","
              << "\"err1025\":" << JsonEscape(TemplateErrorName(v2.error))
              << "}\n";
    return 0;
  }

  if (cmd == "encode_file" && argc == 3) {
    std::ifstream in(
        std::filesystem::path(std::u8string_view(
            reinterpret_cast<const char8_t*>(argv[2]),
            std::string_view(argv[2]).size())),
        std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    std::cout << JsonEscape(boring::PercentEncodeRfc3986(ss.str())) << "\n";
    return 0;
  }

  if (cmd == "expand" && argc == 4) {
    const auto res = boring::ExpandBangQuery(argv[2], argv[3]);
    std::cout << "{"
              << "\"ok\":" << (res.ok ? "true" : "false") << ","
              << "\"trigger\":" << JsonEscape(res.bang.trigger) << ","
              << "\"name\":" << JsonEscape(res.bang.name) << ","
              << "\"query\":" << JsonEscape(res.query) << ","
              << "\"url\":" << JsonEscape(res.expanded_url)
              << "}\n";
    return 0;
  }

  if (cmd == "parse_input" && argc == 3) {
    const auto p = boring::ParseBangInput(argv[2]);
    const char* kind = "none";
    if (p.kind == boring::BangInputKind::kPrefix) {
      kind = "prefix";
    } else if (p.kind == boring::BangInputKind::kQuery) {
      kind = "query";
    }
    std::cout << "{"
              << "\"kind\":" << JsonEscape(kind) << ","
              << "\"trigger\":" << JsonEscape(p.trigger) << ","
              << "\"query\":" << JsonEscape(p.query) << ","
              << "\"trailingSpace\":" << (p.has_trailing_space ? "true" : "false")
              << "}\n";
    return 0;
  }

  if (cmd == "expand_input" && argc == 3) {
    const auto res = boring::ExpandBangInput(argv[2]);
    std::cout << "{"
              << "\"ok\":" << (res.ok ? "true" : "false") << ","
              << "\"trigger\":" << JsonEscape(res.bang.trigger) << ","
              << "\"name\":" << JsonEscape(res.bang.name) << ","
              << "\"query\":" << JsonEscape(res.query) << ","
              << "\"url\":" << JsonEscape(res.expanded_url)
              << "}\n";
    return 0;
  }

  if (cmd == "match_prefix" && argc == 4) {
    const size_t max_n = static_cast<size_t>(std::stoull(argv[3]));
    const auto matches = boring::MatchBangPrefix(argv[2], nullptr, max_n);
    std::cout << "[";
    for (size_t i = 0; i < matches.size(); ++i) {
      if (i > 0u) std::cout << ",";
      PrintBangJson(matches[i]);
    }
    std::cout << "]\n";
    return 0;
  }

  if (cmd == "test_store_lifecycle" && argc == 3) {
    const std::string profile_dir = argv[2];
    const std::string path = boring::CustomBangsPathUtf8(profile_dir);

    boring::CustomBangStore store;
    const auto st1 = store.AddOrUpdate(
        "!Docs", "Team Docs", "https://docs.example.invalid/search?q=%s",
        "Work");
    // Override curated !w with custom German Wikipedia.
    const auto st2 = store.AddOrUpdate(
        "w", "Wikipedia DE",
        "https://de.wikipedia.org/w/index.php?search={searchTerms}", "Custom");
    // Invalid http template must be rejected.
    const auto st_bad = store.AddOrUpdate(
        "bad", "Bad", "http://insecure.example.invalid/?q=%s");

    // OTR save must be strictly rejected and create zero files.
    boring::BangStoreSaveOptions otr_save;
    otr_save.is_off_the_record = true;
    const auto otr_save_status =
        boring::SaveCustomBangsFile(path, store, otr_save);
    const bool file_exists_after_otr_save =
        std::filesystem::exists(std::filesystem::path(
            std::u8string_view(reinterpret_cast<const char8_t*>(path.data()),
                               path.size())));

    // Regular atomic save & reload.
    const auto save_status = boring::SaveCustomBangsFile(path, store);
    const auto loaded = boring::LoadCustomBangsFile(path);

    // Custom !w overrides curated !w and expands via %s / {searchTerms}.
    const auto exp_override =
        boring::ExpandBangInput("!w Quanten", &loaded.store);
    const auto exp_custom =
        boring::ExpandBangInput("!docs C++ & Rust", &loaded.store);
    const auto pref_w = boring::MatchBangPrefix("!w", &loaded.store, 6u);

    // Capacity cap check: fill up to 100, verify 101st fails, update succeeds.
    boring::CustomBangStore cap_store;
    bool all_100_ok = true;
    for (size_t i = 0; i < boring::kMaxCustomBangs; ++i) {
      const auto r = cap_store.AddOrUpdate(
          "c" + std::to_string(i), "Custom " + std::to_string(i),
          "https://c.example.invalid/s?q={searchTerms}&n=" + std::to_string(i));
      if (r != boring::BangAddStatus::kOk) {
        all_100_ok = false;
      }
    }
    const auto over_cap = cap_store.AddOrUpdate(
        "overflow", "Overflow", "https://c.example.invalid/s?q=%s");
    const auto update_existing = cap_store.AddOrUpdate(
        "c0", "Updated 0", "https://c.example.invalid/new?q=%s");

    std::cout << "{"
              << "\"path\":" << JsonEscape(path) << ","
              << "\"st1Ok\":" << (st1 == boring::BangAddStatus::kOk ? "true" : "false") << ","
              << "\"st2Ok\":" << (st2 == boring::BangAddStatus::kOk ? "true" : "false") << ","
              << "\"stBadRejected\":" << (st_bad == boring::BangAddStatus::kInvalidTemplate ? "true" : "false") << ","
              << "\"otrSaveStatus\":" << JsonEscape(IoStatusName(otr_save_status)) << ","
              << "\"existsAfterOtrSave\":" << (file_exists_after_otr_save ? "true" : "false") << ","
              << "\"saveStatus\":" << JsonEscape(IoStatusName(save_status)) << ","
              << "\"loadStatus\":" << JsonEscape(IoStatusName(loaded.status)) << ","
              << "\"loadedCount\":" << loaded.store.size() << ","
              << "\"overrideUrl\":" << JsonEscape(exp_override.expanded_url) << ","
              << "\"overrideName\":" << JsonEscape(exp_override.bang.name) << ","
              << "\"customUrl\":" << JsonEscape(exp_custom.expanded_url) << ","
              << "\"prefixWFirstName\":" << JsonEscape(pref_w.empty() ? "" : pref_w[0].name) << ","
              << "\"prefixWFirstCustom\":" << (!pref_w.empty() && pref_w[0].is_custom ? "true" : "false") << ","
              << "\"all100Ok\":" << (all_100_ok ? "true" : "false") << ","
              << "\"capSize\":" << cap_store.size() << ","
              << "\"overCapRejected\":" << (over_cap == boring::BangAddStatus::kCapacityExceeded ? "true" : "false") << ","
              << "\"updateAtCapOk\":" << (update_existing == boring::BangAddStatus::kOk ? "true" : "false")
              << "}\n";
    return 0;
  }

  if (cmd == "test_corrupt_and_otr_load" && argc == 4) {
    const std::string path = argv[2];
    const bool is_otr = std::string_view(argv[3]) == "otr";
    boring::BangStoreLoadOptions opts;
    opts.is_off_the_record = is_otr;
    opts.quarantine_corrupt_file = true;
    const auto res = boring::LoadCustomBangsFile(path, opts);
    std::cout << "{"
              << "\"status\":" << JsonEscape(IoStatusName(res.status)) << ","
              << "\"count\":" << res.store.size() << ","
              << "\"dropped\":" << res.dropped_entries << ","
              << "\"canOverwrite\":" << (res.can_safely_overwrite() ? "true" : "false") << ","
              << "\"backupPath\":" << JsonEscape(res.backup_path)
              << "}\n";
    return 0;
  }

  if (cmd == "test_newer_schema_guard" && argc == 3) {
    const std::string path = argv[2];
    const auto loaded = boring::LoadCustomBangsFile(path);
    boring::BangStoreSaveOptions save_opts;
    save_opts.can_safely_overwrite = loaded.can_safely_overwrite();
    const auto save_st =
        boring::SaveCustomBangsFile(path, loaded.store, save_opts);
    std::cout << "{"
              << "\"loadStatus\":" << JsonEscape(IoStatusName(loaded.status)) << ","
              << "\"canOverwrite\":" << (loaded.can_safely_overwrite() ? "true" : "false") << ","
              << "\"saveStatus\":" << JsonEscape(IoStatusName(save_st))
              << "}\n";
    return 0;
  }

  if (cmd == "test_amplification_and_double_expand") {
    boring::CustomBangStore store;
    // Template with 100 %s placeholders (valid <= 1024 bytes).
    std::string tmpl = "https://amp.example.invalid/s?q=";
    for (int i = 0; i < 100; ++i) {
      tmpl += "%s";
    }
    const auto add_st = store.AddOrUpdate("amp", "Amp", tmpl);
    const std::string big_query(200u, 'x');
    const auto amp_res = boring::ExpandBangQuery("amp", big_query, &store);

    // Query containing literal "{searchTerms}" and "%s" must NOT double-expand.
    const auto no_double =
        boring::ExpandBangQuery("gh", "{searchTerms} %s", nullptr);

    std::cout << "{"
              << "\"ampAdded\":" << (add_st == boring::BangAddStatus::kOk ? "true" : "false") << ","
              << "\"ampRejected\":" << (!amp_res.ok ? "true" : "false") << ","
              << "\"noDoubleOk\":" << (no_double.ok ? "true" : "false") << ","
              << "\"noDoubleUrl\":" << JsonEscape(no_double.expanded_url)
              << "}\n";
    return 0;
  }

  std::cerr << "unknown command: " << cmd << "\n";
  return 2;
}
"""


def build_wave22f_probe() -> str:
    cdir = _probe_cache.cache_dir()
    digest = hashlib.sha256(PROBE_SOURCE.encode("utf-8")).hexdigest()[:16]
    probe_src = cdir / f"wave22f_search_bangs_probe_{digest}.cc"
    if not probe_src.is_file() or probe_src.read_text(encoding="utf-8") != PROBE_SOURCE:
        probe_src.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
    return _probe_cache.build_probe(
        "wave22f_search_bangs_probe",
        [probe_src, SEARCH_BANGS_CC],
        include_dirs=[CORE],
    )


def run_probe(exe: str, *args: str) -> str:
    done = subprocess.run(
        [exe, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    if done.returncode != 0:
        raise AssertionError(
            f"probe {args[0]} failed (rc={done.returncode}):\n{done.stderr}"
        )
    return done.stdout.strip()


class SearchBangsCppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = build_wave22f_probe()

    def test_all_curated_bangs_valid_https_and_zero_redirector(self) -> None:
        assert self.exe is not None
        data = json.loads(run_probe(self.exe, "curated"))
        bangs = data["bangs"]
        self.assertEqual(data["count"], len(bangs))
        self.assertEqual(len(bangs), len(EXPECTED_CURATED_TRIGGERS))

        by_trigger = {b["trigger"]: b for b in bangs}
        self.assertEqual(len(by_trigger), len(EXPECTED_CURATED_TRIGGERS))
        for trig in EXPECTED_CURATED_TRIGGERS:
            self.assertIn(trig, by_trigger, f"missing curated bang !{trig}")
            bang = by_trigger[trig]
            self.assertFalse(bang["isCustom"])
            self.assertTrue(bang["urlTemplate"].startswith("https://"), bang)

            # Every curated template must pass ValidateBangTemplate strictly.
            val = json.loads(
                run_probe(self.exe, "validate_template", bang["urlTemplate"])
            )
            self.assertTrue(val["ok"], f"!{trig} template failed validation: {val}")
            self.assertEqual(val["host"], bang["host"])

            # Every curated bang expands locally straight to its own origin
            # (never via duckduckgo.com for non-!ddg bangs).
            exp = json.loads(run_probe(self.exe, "expand", trig, "rust parser"))
            self.assertTrue(exp["ok"], f"!{trig} expansion failed: {exp}")
            self.assertTrue(
                exp["url"].startswith(f"https://{bang['host']}/"),
                f"!{trig} expanded to unexpected origin: {exp['url']}",
            )
            self.assertIn("rust%20parser", exp["url"])
            if trig != "ddg":
                self.assertNotIn("duckduckgo.com", exp["url"])

    def test_template_security_rejections_and_allowances(self) -> None:
        assert self.exe is not None
        rejected_cases = [
            ("", "empty"),
            ("http://example.invalid/s?q={searchTerms}", "invalid_scheme"),
            ("javascript:alert('{searchTerms}')", "invalid_scheme"),
            ("data:text/html,{searchTerms}", "invalid_scheme"),
            ("file:///C:/Windows/win.ini?q={searchTerms}", "invalid_scheme"),
            ("vbscript:msgbox('{searchTerms}')", "invalid_scheme"),
            ("ftp://files.example.invalid/?q={searchTerms}", "invalid_scheme"),
            ("chrome://settings/?q={searchTerms}", "invalid_scheme"),
            ("//example.invalid/s?q={searchTerms}", "invalid_scheme"),
            ("https://example.invalid/search", "missing_placeholder"),
            ("https://{searchTerms}.example.invalid/s", "placeholder_in_host"),
            ("https://%s.example.invalid/s", "placeholder_in_host"),
            (
                "https://user:pass@search.example.invalid/?q={searchTerms}",
                "embedded_creds",
            ),
            ("https://user@search.example.invalid/?q=%s", "embedded_creds"),
            (
                "https://search.example.invalid/s?q={searchTerms} extra",
                "control_or_ws",
            ),
            (
                "https://search.example.invalid/s?q={searchTerms}\r\n",
                "control_or_ws",
            ),
            (
                "https://search.example.invalid/s?q={searchTerms}\t",
                "control_or_ws",
            ),
            (
                "https://evil.example.invalid\\@good.example.invalid/?q=%s",
                "control_or_ws",
            ),
            ("https://localhost/s?q={searchTerms}", "private_or_loopback"),
            ("https://sub.localhost/s?q={searchTerms}", "private_or_loopback"),
            ("https://localhost./s?q={searchTerms}", "private_or_loopback"),
            ("https://printer.local/s?q={searchTerms}", "private_or_loopback"),
            ("https://wiki.internal/s?q={searchTerms}", "private_or_loopback"),
            ("https://intranet/s?q={searchTerms}", "invalid_host"),
            ("https://127.0.0.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://127.0.0.2/s?q={searchTerms}", "private_or_loopback"),
            ("https://0.0.0.0/s?q={searchTerms}", "private_or_loopback"),
            ("https://10.0.0.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://172.16.0.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://172.31.255.254/s?q={searchTerms}", "private_or_loopback"),
            ("https://192.168.1.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://169.254.169.254/latest?q={searchTerms}", "private_or_loopback"),
            ("https://100.64.0.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://224.0.0.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://255.255.255.255/s?q={searchTerms}", "private_or_loopback"),
            # Sneaky IPv4 integer / octal / hex / shorthand forms.
            ("https://2130706433/s?q={searchTerms}", "private_or_loopback"),
            ("https://0177.0.0.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://0x7f000001/s?q={searchTerms}", "private_or_loopback"),
            ("https://127.1/s?q={searchTerms}", "private_or_loopback"),
            ("https://10.1/s?q={searchTerms}", "private_or_loopback"),
            # Non-Global-Unicast IPv6 literals.
            ("https://[::]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[::ffff:127.0.0.1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[::ffff:10.0.0.1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[fe80::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[fc00::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[fd12:3456::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[ff02::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[2001:db8::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[2001::1]/s?q={searchTerms}", "non_global_ipv6"),
            (
                "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/s?q={searchTerms}",
                "non_global_ipv6",
            ),
            ("https://[2001:2::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[2001:10::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[2001:20::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[2002:7f00:0001::1]/s?q={searchTerms}", "non_global_ipv6"),
            ("https://[fe80::1%25eth0]/s?q={searchTerms}", "placeholder_in_host"),
            # Invalid ports.
            ("https://search.example.invalid:0/s?q=%s", "invalid_port"),
            ("https://search.example.invalid:65536/s?q=%s", "invalid_port"),
            ("https://search.example.invalid:abc/s?q=%s", "invalid_port"),
        ]
        for tmpl, expected_err in rejected_cases:
            with self.subTest(template=tmpl):
                v = json.loads(run_probe(self.exe, "validate_template", tmpl))
                self.assertFalse(v["ok"], f"expected rejection for {tmpl!r}: {v}")
                self.assertEqual(v["error"], expected_err, f"{tmpl!r} -> {v}")

        # Valid HTTPS templates (domain, custom port, public IPv4, Global Unicast IPv6).
        accepted_cases = [
            (
                "HTTPS://Search.Example.Invalid/query?q={searchTerms}",
                "search.example.invalid",
                "https://search.example.invalid/query?q={searchTerms}",
            ),
            (
                "https://docs.example.invalid:8443/search?q=%s",
                "docs.example.invalid",
                "https://docs.example.invalid:8443/search?q=%s",
            ),
            (
                "https://1.1.1.1/s?q={searchTerms}",
                "1.1.1.1",
                "https://1.1.1.1/s?q={searchTerms}",
            ),
            (
                "https://[2606:4700:4700::1111]/s?q={searchTerms}",
                "[2606:4700:4700::1111]",
                "https://[2606:4700:4700::1111]/s?q={searchTerms}",
            ),
            (
                "https://[2001:4860:4860::8888]/s?q={searchTerms}",
                "[2001:4860:4860::8888]",
                "https://[2001:4860:4860::8888]/s?q={searchTerms}",
            ),
        ]
        for tmpl, exp_host, exp_norm in accepted_cases:
            with self.subTest(accepted=tmpl):
                v = json.loads(run_probe(self.exe, "validate_template", tmpl))
                self.assertTrue(v["ok"], v)
                self.assertEqual(v["host"], exp_host)
                self.assertEqual(v["normalized"], exp_norm)

        # Length boundary: 1024 accepted, 1025 rejected.
        oversize = json.loads(run_probe(self.exe, "validate_oversize"))
        self.assertTrue(oversize["ok1024"])
        self.assertFalse(oversize["ok1025"])
        self.assertEqual(oversize["err1025"], "too_long")

    def test_rfc3986_encoding_and_expansion_edge_cases(self) -> None:
        assert self.exe is not None
        enc_cases = [
            ("ABCxyz019-._~", "ABCxyz019-._~"),
            (
                "C++ 20 & Rust/Serde?a=1#top",
                "C%2B%2B%2020%20%26%20Rust%2FSerde%3Fa%3D1%23top",
            ),
            ("100% pure", "100%25%20pure"),
            ("caf\u00e9", "caf%C3%A9"),
            ("\u6771\u4eac", "%E6%9D%B1%E4%BA%AC"),
            ("\U0001f980", "%F0%9F%A6%80"),
        ]
        with tempfile.TemporaryDirectory(prefix="w22f_enc_", dir=temp_root()) as td:
            in_path = Path(td) / "raw.bin"
            for raw, expected in enc_cases:
                with self.subTest(raw=raw):
                    in_path.write_bytes(raw.encode("utf-8"))
                    got = json.loads(run_probe(self.exe, "encode_file", str(in_path)))
                    self.assertEqual(got, expected)

        # Full omnibox expansion (case-insensitive trigger).
        exp = json.loads(run_probe(self.exe, "expand_input", "!GH C++ 20 & clang-cl"))
        self.assertTrue(exp["ok"])
        self.assertEqual(exp["trigger"], "gh")
        self.assertEqual(exp["name"], "GitHub")
        self.assertEqual(exp["query"], "C++ 20 & clang-cl")
        self.assertEqual(
            exp["url"],
            "https://github.com/search?q=C%2B%2B%2020%20%26%20clang-cl",
        )

        # Unknown bang, empty query, and doubled '!!' bangs do not expand or match.
        self.assertFalse(
            json.loads(run_probe(self.exe, "expand_input", "!nonexistent hello"))["ok"]
        )
        self.assertFalse(json.loads(run_probe(self.exe, "expand", "w", "   "))["ok"])
        for doubled in ("!!w x", "!!w", "!!w ", "!!!w x"):
            with self.subTest(doubled=doubled):
                parsed = json.loads(run_probe(self.exe, "parse_input", doubled))
                self.assertEqual(parsed["kind"], "none", parsed)
                self.assertFalse(
                    json.loads(run_probe(self.exe, "expand_input", doubled))["ok"]
                )
                self.assertEqual(
                    json.loads(run_probe(self.exe, "match_prefix", doubled, "6")), []
                )

        # Amplification guard & anti-double-expansion.
        edge = json.loads(run_probe(self.exe, "test_amplification_and_double_expand"))
        self.assertTrue(edge["ampAdded"])
        self.assertTrue(edge["ampRejected"])
        self.assertTrue(edge["noDoubleOk"])
        self.assertEqual(
            edge["noDoubleUrl"],
            "https://github.com/search?q=%7BsearchTerms%7D%20%25s",
        )

    def test_prefix_discovery_matching(self) -> None:
        assert self.exe is not None
        top = json.loads(run_probe(self.exe, "match_prefix", "!", "6"))
        self.assertEqual(len(top), 6)
        self.assertEqual(top[0]["trigger"], "w")
        self.assertEqual(top[1]["trigger"], "gh")

        g_matches = json.loads(run_probe(self.exe, "match_prefix", "!g", "6"))
        g_triggers = [m["trigger"] for m in g_matches]
        self.assertEqual(len(g_triggers), len(set(g_triggers)))
        self.assertEqual(g_triggers[0], "g")
        self.assertIn("gh", g_triggers)

        exact_space = json.loads(run_probe(self.exe, "match_prefix", "!gh ", "6"))
        self.assertEqual([m["trigger"] for m in exact_space], ["gh"])

        name_prefix = json.loads(run_probe(self.exe, "match_prefix", "!wiki", "6"))
        self.assertIn("w", [m["trigger"] for m in name_prefix])

        # Non-bang or full query does not produce prefix suggestions.
        self.assertEqual(
            json.loads(run_probe(self.exe, "match_prefix", "!w quantum", "6")), []
        )

    def test_custom_store_atomic_save_corrupt_quarantine_and_otr_readonly(self) -> None:
        assert self.exe is not None
        with tempfile.TemporaryDirectory(prefix="w22f_store_", dir=temp_root()) as td:
            res = json.loads(run_probe(self.exe, "test_store_lifecycle", td))
            self.assertTrue(res["path"].endswith("Boring Search Bangs"))
            self.assertTrue(res["st1Ok"])
            self.assertTrue(res["st2Ok"])
            self.assertTrue(res["stBadRejected"])
            self.assertEqual(res["otrSaveStatus"], "read_only_rejected")
            self.assertFalse(res["existsAfterOtrSave"])
            self.assertEqual(res["saveStatus"], "ok")
            self.assertEqual(res["loadStatus"], "ok")
            self.assertEqual(res["loadedCount"], 2)
            self.assertEqual(
                res["overrideUrl"],
                "https://de.wikipedia.org/w/index.php?search=Quanten",
            )
            self.assertEqual(res["overrideName"], "Wikipedia DE")
            self.assertEqual(
                res["customUrl"],
                "https://docs.example.invalid/search?q=C%2B%2B%20%26%20Rust",
            )
            self.assertEqual(res["prefixWFirstName"], "Wikipedia DE")
            self.assertTrue(res["prefixWFirstCustom"])
            self.assertTrue(res["all100Ok"])
            self.assertEqual(res["capSize"], 100)
            self.assertTrue(res["overCapRejected"])
            self.assertTrue(res["updateAtCapOk"])

            # Verify no leftover temp files remain after atomic replace.
            names = sorted(p.name for p in Path(td).iterdir())
            self.assertEqual(names, ["Boring Search Bangs"])

            # Corrupt JSON in OTR mode: zero disk writes (no .corrupt.bak created!).
            corrupt_path = Path(td) / "Boring Search Bangs"
            corrupt_path.write_text("{truncated json", encoding="utf-8")
            otr_corrupt = json.loads(
                run_probe(
                    self.exe, "test_corrupt_and_otr_load", str(corrupt_path), "otr"
                )
            )
            self.assertEqual(otr_corrupt["status"], "corrupt")
            self.assertEqual(otr_corrupt["count"], 0)
            self.assertEqual(otr_corrupt["backupPath"], "")
            self.assertFalse(
                (Path(td) / "Boring Search Bangs.corrupt.bak").exists(),
                "OTR load must never create .corrupt.bak",
            )

            # Corrupt JSON in regular mode: creates .corrupt.bak preserving raw bytes.
            reg_corrupt = json.loads(
                run_probe(
                    self.exe, "test_corrupt_and_otr_load", str(corrupt_path), "regular"
                )
            )
            self.assertEqual(reg_corrupt["status"], "corrupt")
            bak = Path(td) / "Boring Search Bangs.corrupt.bak"
            self.assertTrue(bak.is_file())
            self.assertEqual(bak.read_text(encoding="utf-8"), "{truncated json")
            bak.unlink()

            # Partial-corrupt JSON recovers valid entries & quarantines damaged file.
            partial_json = json.dumps(
                {
                    "schema_version": 1,
                    "bangs": [
                        {
                            "trigger": "good",
                            "name": "Good",
                            "url_template": "https://good.example.invalid/?q={searchTerms}",
                        },
                        {
                            "trigger": "httpbad",
                            "name": "Bad HTTP",
                            "url_template": "http://bad.example.invalid/?q=%s",
                        },
                        {
                            "trigger": "loopback",
                            "name": "Loopback",
                            "url_template": "https://127.0.0.1/?q=%s",
                        },
                        {
                            "trigger": "good",
                            "name": "Duplicate Trigger",
                            "url_template": "https://dup.example.invalid/?q=%s",
                        },
                    ],
                }
            )
            corrupt_path.write_text(partial_json, encoding="utf-8")
            partial = json.loads(
                run_probe(
                    self.exe, "test_corrupt_and_otr_load", str(corrupt_path), "regular"
                )
            )
            self.assertEqual(partial["status"], "recovered_partial")
            self.assertEqual(partial["count"], 1)
            self.assertEqual(partial["dropped"], 3)
            self.assertTrue(bak.is_file())

            # Newer schema version is preserved read-only.
            newer_payload = '{"schema_version":99,"bangs":[]}\n'
            corrupt_path.write_text(newer_payload, encoding="utf-8")
            newer = json.loads(
                run_probe(self.exe, "test_newer_schema_guard", str(corrupt_path))
            )
            self.assertEqual(newer["loadStatus"], "newer_schema")
            self.assertFalse(newer["canOverwrite"])
            self.assertEqual(newer["saveStatus"], "newer_schema")
            self.assertEqual(corrupt_path.read_text(encoding="utf-8"), newer_payload)


class SearchBangsContractAndHygieneTest(unittest.TestCase):
    def test_hygiene_pure_cpp20_and_patch_budget(self) -> None:
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)
        html_mdash = "&" + "mdash;"
        owned_files = (
            SEARCH_BANGS_H,
            SEARCH_BANGS_CC,
            SEARCH_GN,
            BAR_PROVIDER_H,
            BAR_PROVIDER_CC,
            FUZZ_CC,
            Path(__file__).resolve(),
        )
        for path in owned_files:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(
                    raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}"
                )
                text = raw.decode("utf-8")
                self.assertNotIn("\u2014", text, f"Em dash in {path}")
                self.assertNotIn(html_mdash, text, f"HTML mdash in {path}")
                self.assertIsNone(forbidden_word_re.search(text), str(path))

        # search/BUILD.gn must stay pure C++20 with zero //chrome/ or //content/ deps.
        gn_text = SEARCH_GN.read_text(encoding="utf-8")
        gn_code = "\n".join(
            ln for ln in gn_text.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertIn('"search_bangs.cc"', gn_code)
        self.assertIn('"search_bangs.h"', gn_code)
        self.assertIn('"search_engines.cc"', gn_code)
        self.assertIn('"search_engines.h"', gn_code)
        for forbidden in ("//chrome/", "//content/", "//base"):
            self.assertNotIn(forbidden, gn_code)

        # search_bangs.{h,cc} must have zero Chromium/base includes or network fetch APIs.
        bangs_src = SEARCH_BANGS_H.read_text(
            encoding="utf-8"
        ) + SEARCH_BANGS_CC.read_text(encoding="utf-8")
        for forbidden in (
            '#include "base/',
            '#include "chrome/',
            '#include "content/',
            "SimpleURLLoader",
            "URLLoaderFactory",
        ):
            self.assertNotIn(forbidden, bangs_src)

        # Patch budget gate: active_patches <= 74 and zero violations.
        budget = patch_budget.analyze_patch_tree()
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])
        self.assertLessEqual(budget["summary"]["active_patches"], 74)

    def test_gn_format_dry_run_clean(self) -> None:
        gn = find_gn()
        if not gn:
            self.skipTest("gn.exe not installed")
        done = subprocess.run(
            [str(gn), "format", "--dry-run", str(SEARCH_GN)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"gn format --dry-run failed on {SEARCH_GN}:\n{done.stdout}\n{done.stderr}",
        )

    def test_boring_bar_provider_contracts_threading_and_otr(self) -> None:
        hdr = BAR_PROVIDER_H.read_text(encoding="utf-8")
        src = BAR_PROVIDER_CC.read_text(encoding="utf-8")

        for req in (
            '#include "components/boring/search/search_bangs.h"',
            "AddSearchBangRows(const AutocompleteInput& input)",
            "ScheduleCustomBangsLoad()",
            "OnCustomBangsLoaded(boring::BangStoreLoadResult result)",
            "scoped_refptr<base::SequencedTaskRunner> bang_io_task_runner_;",
            "boring::CustomBangStore custom_bangs_;",
            "base::WeakPtrFactory<BoringBarProvider> weak_factory_{this};",
        ):
            self.assertIn(req, hdr, req)

        for req in (
            "base::ThreadPool::CreateSequencedTaskRunner(",
            "base::MayBlock()",
            "PostTaskAndReplyWithResult(",
            "profile_->IsOffTheRecord()",
            "options.is_off_the_record = off_the_record;",
            "options.quarantine_corrupt_file = !off_the_record;",
            "weak_factory_.GetWeakPtr()",
            "if (AddSearchBangRows(input))",
            "boring::ParseBangInput(",
            "boring::ExpandBangQuery(",
            "boring::MatchBangPrefix(",
            "omnibox::AutocompleteMatchType::kSearchWhatYouTyped",
            "omnibox::GROUP_SEARCH",
            "destination.SchemeIs(url::kHttpsScheme)",
            'u"Search " + name_u16 + u" for " + query_u16',
            "match.allowed_to_be_default_match = true;",
            "match.allowed_to_be_default_match = false;",
            'match.RecordAdditionalInfo(kIconKey, "find");',
        ):
            self.assertIn(req, src, req)

        # Ensure disk I/O NEVER runs synchronously in Start() or AddSearchBangRows().
        start_body = src[
            src.index("void BoringBarProvider::Start(") : src.index(
                "bool BoringBarProvider::AddSearchBangRows("
            )
        ]
        add_bangs_body = src[
            src.index("bool BoringBarProvider::AddSearchBangRows(") : src.index(
                "void BoringBarProvider::AddDoRows("
            )
        ]
        self.assertNotIn("LoadCustomBangsFile", start_body)
        self.assertNotIn("LoadCustomBangsFile", add_bangs_body)
        self.assertNotIn("SaveCustomBangsFile", src)


class Wave22FuzzerAndChromiumCompileTest(unittest.TestCase):
    def test_fuzz_search_bangs_standalone_and_libfuzzer_syntax(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w22f_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_search_bangs.exe"
            build_cmd = [
                str(clang_cl),
                "/nologo",
                "/std:c++20",
                "/EHsc",
                "/O2",
                "/W3",
                "/WX",
                "/DBORING_FUZZ_STANDALONE",
                "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                f"/I{CORE}",
                str(FUZZ_CC),
                str(SEARCH_BANGS_CC),
                f"/Fe:{out_exe}",
                f"/Fo:{td}{os.sep}",
            ]
            built = subprocess.run(
                build_cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                built.returncode,
                0,
                f"Standalone fuzzer build failed:\n{built.stdout}\n{built.stderr}",
            )

            ran = subprocess.run(
                [str(out_exe), "--iters=1000"],
                cwd=td,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                ran.returncode,
                0,
                f"Standalone fuzzer run failed:\n{ran.stdout}\n{ran.stderr}",
            )
            self.assertIn("fuzz_search_bangs: OK", ran.stdout)

            # LibFuzzer mode strict /Zs /W4 /WX check.
            libfuzz_cmd = [
                str(clang_cl),
                "/nologo",
                "/Zs",
                "/std:c++20",
                "/EHsc",
                "/W4",
                "/WX",
                "/DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wexit-time-destructors",
                "/clang:-Werror",
                f"/I{CORE}",
                str(FUZZ_CC),
            ]
            lf = subprocess.run(
                libfuzz_cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                lf.returncode,
                0,
                f"libFuzzer /Zs /W4 /WX failed:\n{lf.stdout}\n{lf.stderr}",
            )

    def test_chromium_159_clang_cl_zs_wx_on_search_bangs_and_bar_provider(
        self,
    ) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja missing in {CHROMIUM_159_OUT}")
        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )
        if (
            fallback_gen is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers missing")

        targets = (
            (
                SEARCH_BANGS_CC,
                "obj/components/boring/search/search/search_engines.obj",
            ),
            (
                BAR_PROVIDER_CC,
                "obj/chrome/browser/autocomplete/impl/boring_bar_provider.obj",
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
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if fallback_gen is not None:
                    remapped: list[str] = []
                    for arg in cmd:
                        remapped.append(arg)
                        if arg in ("-Igen", "/Igen"):
                            remapped.append(f"-I{fallback_gen.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(fallback_gen / arg[6:]).as_posix()}")
                    cmd = remapped
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-missing-field-initializers",
                        "/clang:-Wmissing-designated-field-initializers",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wexit-time-destructors",
                        "/clang:-Werror",
                    ]
                )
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
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
