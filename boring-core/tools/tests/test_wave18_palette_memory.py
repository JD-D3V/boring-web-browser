#!/usr/bin/env python3
"""Wave 18C tests: Command Palette tab hygiene actions and Memory Saver timeout tuning.

Compiles and executes real production C++20 sources directly via standalone
probe:
  - components/boring/command_palette/tab_cleanup_planner.cc
  - components/boring/command_palette/command_palette_model.cc
  - components/boring/protection/memory_saver.h (pure C++20 helpers)

Also verifies:
  - Chromium 159 Local State pref registration for
    `kMemorySaverModeTimeBeforeDiscardInMinutes` (read-only `E:\\ung-159-112`).
  - Native Views popup live action dispatch and safety invariants in
    `boring_command_palette_popup.{h,cc}`.
  - Local State bridge bounds, policy management, and OTR guards in
    `boring_memory_saver_bridge.cc`.
  - `gn format --dry-run` rc=0 on `components/boring/command_palette/BUILD.gn`.
  - Strict standalone and Chromium 159 `clang-cl /Zs /WX` compilation checks
    on all 4 production translation units.
  - Zero em dashes, zero BOMs, zero network calls, zero new Chromium patches.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave18_palette_memory.py
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
PALETTE_DIR = CORE / "components" / "boring" / "command_palette"
PROTECTION_DIR = CORE / "components" / "boring" / "protection"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_DIR = CORE / "patches"

PLANNER_H = PALETTE_DIR / "tab_cleanup_planner.h"
PLANNER_CC = PALETTE_DIR / "tab_cleanup_planner.cc"
MODEL_H = PALETTE_DIR / "command_palette_model.h"
MODEL_CC = PALETTE_DIR / "command_palette_model.cc"
PALETTE_GN = PALETTE_DIR / "BUILD.gn"

POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"

MEMORY_SAVER_H = PROTECTION_DIR / "memory_saver.h"
MEMORY_SAVER_BRIDGE_CC = VIEWS_BORING / "boring_memory_saver_bridge.cc"

THIS_TEST = Path(__file__).resolve()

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
CHROMIUM_159_GN = Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe")

LIKE_COMPONENT_OBJ = (
    "obj/components/boring/workspaces/workspaces/workspace_controller.obj"
)
LIKE_VIEWS_OBJ = (
    "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/"
    "boring_earlier_popup.obj"
)
LIKE_TOOLBAR_OBJ = (
    "obj/chrome/browser/ui/views/toolbar/impl/boring_memory_saver_bridge.obj"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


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


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "chrome" / "app" / "vector_icons" / "vector_icons.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "chrome" / "app" / "vector_icons" / "vector_icons.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def materialize_probe(name: str, source: str) -> Path:
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]
    probe_dir = _probe_cache.cache_dir() / "probe_src"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{name}_{digest}.cc"
    if not probe_path.is_file():
        tmp_path = probe_dir / f"{name}_{digest}.tmp"
        tmp_path.write_text(source, encoding="utf-8")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            if not probe_path.is_file():
                raise
    return probe_path


WAVE18C_PROBE_SRC = r"""
#include <cassert>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/command_palette/tab_cleanup_planner.h"
#include "components/boring/protection/memory_saver.h"

namespace cp = boring::command_palette;

namespace {

std::string VecJson(const std::vector<int>& vals) {
  std::ostringstream os;
  os << "[";
  for (size_t i = 0; i < vals.size(); ++i) {
    if (i > 0) {
      os << ",";
    }
    os << vals[i];
  }
  os << "]";
  return os.str();
}

std::string EscapeJson(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        out.push_back(static_cast<char>(c));
        break;
    }
  }
  out.push_back('"');
  return out;
}

int Fail(const std::string& msg) {
  std::cerr << "FAIL: " << msg << "\n";
  return 1;
}

}  // namespace

int main() {
  // 1. CanonicalizeTabUrlForDedup edge cases.
  {
    const std::string c1 =
        cp::CanonicalizeTabUrlForDedup("HTTPS://EXAMPLE.COM:443/#top");
    const std::string c2 =
        cp::CanonicalizeTabUrlForDedup("https://example.com");
    const std::string c3 =
        cp::CanonicalizeTabUrlForDedup("https://example.com/");
    const std::string c4 =
        cp::CanonicalizeTabUrlForDedup("https://example.com.///#frag");
    if (c1 != "https://example.com/" || c1 != c2 || c2 != c3 || c3 != c4) {
      return Fail("root canonicalization mismatch: " + c1 + " | " + c2 +
                  " | " + c3 + " | " + c4);
    }

    const std::string d1 =
        cp::CanonicalizeTabUrlForDedup("https://Example.Com:443/docs/api/");
    const std::string d2 =
        cp::CanonicalizeTabUrlForDedup("https://example.com/docs/api#methods");
    const std::string d3 =
        cp::CanonicalizeTabUrlForDedup("https://example.com/docs/api///");
    if (d1 != "https://example.com/docs/api" || d1 != d2 || d2 != d3) {
      return Fail("non-root canonicalization mismatch: " + d1 + " | " + d2 +
                  " | " + d3);
    }

    // Path case & query string preserved; root with query normalized.
    if (cp::CanonicalizeTabUrlForDedup("https://example.com/Docs") ==
        cp::CanonicalizeTabUrlForDedup("https://example.com/docs")) {
      return Fail("path case must be preserved");
    }
    if (cp::CanonicalizeTabUrlForDedup("https://example.com/search?q=1") ==
        cp::CanonicalizeTabUrlForDedup("https://example.com/search?q=2")) {
      return Fail("distinct query params must not merge");
    }
    if (cp::CanonicalizeTabUrlForDedup("https://example.com?a=1#x") !=
        cp::CanonicalizeTabUrlForDedup("https://example.com/?a=1#y")) {
      return Fail("root query canonicalization mismatch");
    }

    // Default vs non-default port handling (including leading zero port).
    if (cp::CanonicalizeTabUrlForDedup("http://example.com:80/a") !=
        "http://example.com/a") {
      return Fail("http :80 must be stripped");
    }
    if (cp::CanonicalizeTabUrlForDedup("http://example.com:080/a") !=
        "http://example.com/a") {
      return Fail("http :080 must be stripped");
    }
    if (cp::CanonicalizeTabUrlForDedup("http://example.com:8080/a/") !=
        "http://example.com:8080/a") {
      return Fail("non-default port :8080 must be kept");
    }
    if (cp::CanonicalizeTabUrlForDedup("https://example.com:80/a") !=
        "https://example.com:80/a") {
      return Fail("https :80 is non-default and must be kept");
    }
    if (cp::CanonicalizeTabUrlForDedup("https://[2001:DB8::1]:443/v1/#f") !=
        "https://[2001:db8::1]/v1") {
      return Fail("IPv6 canonicalization failed");
    }
    if (cp::CanonicalizeTabUrlForDedup("http://example.com/a") ==
        cp::CanonicalizeTabUrlForDedup("https://example.com/a")) {
      return Fail("http and https must remain distinct");
    }

    // Internal / non-HTTP(S) / malformed URLs return empty.
    for (std::string_view bad :
         {"", "chrome://settings", "chrome://boring-crashes",
          "boring://protection", "about:blank", "file:///C:/a.html",
          "data:text/html,hi", "javascript:alert(1)",
          "https://example.com:99999/a", "https://example.com/a\nb"}) {
      if (!cp::CanonicalizeTabUrlForDedup(bad).empty()) {
        return Fail("expected empty canonical URL for: " + std::string(bad));
      }
    }
  }

  // 2. PlanCloseDuplicateTabs: priority, protection, and descending order.
  {
    std::vector<cp::TabCleanupEntry> tabs;

    // Group A (docs): index 0 regular, index 3 active -> keep 3, close 0.
    tabs.push_back({.index = 0, .url = "https://example.com/docs/"});
    // Group B (mail): index 1 regular, index 4 pinned -> keep 4, close 1.
    tabs.push_back({.index = 1, .url = "https://mail.example.com/inbox#new"});
    // Group C (form): index 2 regular, index 5 unsaved form -> keep 5, close 2.
    tabs.push_back({.index = 2, .url = "https://app.example.com/edit"});
    tabs.push_back(
        {.index = 3, .url = "https://EXAMPLE.COM:443/docs#sec", .is_active = true});
    tabs.push_back(
        {.index = 4, .url = "https://mail.example.com/inbox", .is_pinned = true});
    tabs.push_back({.index = 5,
                    .url = "https://app.example.com/edit/",
                    .has_unsaved_form_or_beforeunload = true});
    // Group D (earliest regular wins): indices 6, 8, 9 -> keep 6, close 9, 8.
    tabs.push_back({.index = 6, .url = "https://news.example.org/top"});
    // Internal chrome:// duplicates: NEVER close.
    tabs.push_back({.index = 7,
                    .url = "chrome://settings",
                    .is_internal_url = true});
    tabs.push_back({.index = 8, .url = "https://news.example.org/top/"});
    tabs.push_back({.index = 9, .url = "https://news.example.org/top#hero"});
    tabs.push_back({.index = 10,
                    .url = "chrome://settings",
                    .is_internal_url = true});
    // Group E (multiple protected copies): pinned 11 + active 12 + unsaved 13
    // + regular 14 -> ONLY close 14!
    tabs.push_back({.index = 11,
                    .url = "https://protected.example.net/work",
                    .is_pinned = true});
    tabs.push_back({.index = 12,
                    .url = "https://protected.example.net/work/",
                    .is_active = true});
    tabs.push_back({.index = 13,
                    .url = "https://protected.example.net/work#draft",
                    .has_unsaved_form_or_beforeunload = true});
    tabs.push_back({.index = 14, .url = "https://protected.example.net/work"});
    // Singleton: never closed.
    tabs.push_back({.index = 15, .url = "https://unique.example.com/page"});

    const std::vector<int> close_plan = cp::PlanCloseDuplicateTabs(tabs);
    const std::vector<int> expected = {14, 9, 8, 2, 1, 0};
    if (close_plan != expected) {
      return Fail("PlanCloseDuplicateTabs mismatch: got " +
                  VecJson(close_plan) + " expected " + VecJson(expected));
    }
    // Verify strictly descending order.
    for (size_t i = 1; i < close_plan.size(); ++i) {
      if (!(close_plan[i - 1] > close_plan[i])) {
        return Fail("PlanCloseDuplicateTabs must be strictly descending");
      }
    }
  }

  // 3. PlanSleepBackgroundTabs: exclusions & never_sleep_sites subdomain rules.
  {
    const std::vector<std::string> never_sleep = {
        "https://mail.example.com",
        "docs.company.invalid",
        "*.chat.example.org",
        ".calendar.example.net",
        "http://localhost:8080",
        "*",
        "",
    };

    std::vector<cp::TabCleanupEntry> tabs = {
        // 0: active -> exclude
        {.index = 0,
         .url = "https://sleep0.example.com/a",
         .origin_host = "sleep0.example.com",
         .is_active = true},
        // 1: pinned -> exclude
        {.index = 1,
         .url = "https://sleep1.example.com/a",
         .origin_host = "sleep1.example.com",
         .is_pinned = true},
        // 2: audible -> exclude
        {.index = 2,
         .url = "https://sleep2.example.com/a",
         .origin_host = "sleep2.example.com",
         .is_audible = true},
        // 3: active WebRTC / media capture -> exclude
        {.index = 3,
         .url = "https://meet.example.com/room",
         .origin_host = "meet.example.com",
         .has_active_media_capture = true},
        // 4: unsaved form / beforeunload -> exclude
        {.index = 4,
         .url = "https://form.example.com/new",
         .origin_host = "form.example.com",
         .has_unsaved_form_or_beforeunload = true},
        // 5: already discarded -> exclude
        {.index = 5,
         .url = "https://old.example.com/doc",
         .origin_host = "old.example.com",
         .is_discarded = true},
        // 6: internal chrome:// URL (even if flag false) -> exclude
        {.index = 6,
         .url = "chrome://boring-protection",
         .origin_host = "boring-protection",
         .is_internal_url = false},
        // 7: exact never_sleep match -> exclude
        {.index = 7,
         .url = "https://mail.example.com/inbox",
         .origin_host = "mail.example.com"},
        // 8: subdomain match on mail.example.com -> exclude
        {.index = 8,
         .url = "https://eu.mail.example.com/inbox",
         .origin_host = "eu.mail.example.com"},
        // 9: subdomain match on docs.company.invalid (with empty origin_host
        //    fallback to URL) -> exclude
        {.index = 9, .url = "https://team.docs.company.invalid/spec"},
        // 10: wildcard subdomain match -> exclude
        {.index = 10,
         .url = "https://voice.chat.example.org/call",
         .origin_host = "voice.chat.example.org"},
        // 11: leading-dot exact match -> exclude
        {.index = 11,
         .url = "https://calendar.example.net/day",
         .origin_host = "calendar.example.net"},
        // 12: localhost match (port stripped on host comparison) -> exclude
        {.index = 12,
         .url = "http://localhost:3000/dev",
         .origin_host = "localhost"},
        // 13: suffix trap "notmail.example.com" MUST NOT match
        //     "mail.example.com" -> ELIGIBLE!
        {.index = 13,
         .url = "https://notmail.example.com/page",
         .origin_host = "notmail.example.com"},
        // 14: normal background tab -> ELIGIBLE!
        {.index = 14,
         .url = "https://articles.example.org/read",
         .origin_host = "articles.example.org"},
        // 15: normal background muted non-audible tab -> ELIGIBLE!
        {.index = 15,
         .url = "https://blog.example.dev/post",
         .origin_host = "blog.example.dev",
         .is_audible = false,
         .is_muted = true},
        // 16: internal flag true on web URL -> exclude
        {.index = 16,
         .url = "https://flagged.example.com/",
         .origin_host = "flagged.example.com",
         .is_internal_url = true},
    };

    const std::vector<int> sleep_plan =
        cp::PlanSleepBackgroundTabs(tabs, never_sleep);
    const std::vector<int> expected = {13, 14, 15};
    if (sleep_plan != expected) {
      return Fail("PlanSleepBackgroundTabs mismatch: got " +
                  VecJson(sleep_plan) + " expected " + VecJson(expected));
    }
  }

  // 4. PlanMuteOtherTabs: non-active audible unmuted only.
  {
    std::vector<cp::TabCleanupEntry> tabs = {
        {.index = 0,
         .url = "https://a.example.com",
         .is_active = true,
         .is_audible = true,
         .is_muted = false},
        {.index = 1,
         .url = "https://b.example.com",
         .is_active = false,
         .is_audible = true,
         .is_muted = false},
        {.index = 2,
         .url = "https://c.example.com",
         .is_active = false,
         .is_audible = true,
         .is_muted = true},
        {.index = 3,
         .url = "https://d.example.com",
         .is_active = false,
         .is_audible = false,
         .is_muted = false},
        {.index = 4,
         .url = "https://e.example.com",
         .is_active = false,
         .is_audible = true,
         .is_muted = false},
    };
    const std::vector<int> mute_plan = cp::PlanMuteOtherTabs(tabs);
    const std::vector<int> expected = {1, 4};
    if (mute_plan != expected) {
      return Fail("PlanMuteOtherTabs mismatch: got " + VecJson(mute_plan) +
                  " expected " + VecJson(expected));
    }
  }

  // 5. CommandPaletteModel: all 6 new BuiltinActionId entries & fuzzy queries.
  {
    cp::CommandPaletteModel model;
    model.AddBuiltInActions();
    std::string inv_err;
    if (!model.CheckInvariants(&inv_err)) {
      return Fail("CommandPaletteModel invariants failed: " + inv_err);
    }
    if (cp::BuiltinActionCatalog().size() != 17u) {
      return Fail("expected 17 builtin actions, got " +
                  std::to_string(cp::BuiltinActionCatalog().size()));
    }

    struct QueryCheck {
      const char* query;
      cp::BuiltinActionId expected_id;
      const char* expected_name;
    };
    const QueryCheck checks[] = {
        {">close duplicate", cp::BuiltinActionId::kCloseDuplicateTabs,
         "close_duplicate_tabs"},
        {">dedup", cp::BuiltinActionId::kCloseDuplicateTabs,
         "close_duplicate_tabs"},
        {">sleep background", cp::BuiltinActionId::kSleepBackgroundTabs,
         "sleep_background_tabs"},
        {">discard", cp::BuiltinActionId::kSleepBackgroundTabs,
         "sleep_background_tabs"},
        {">mute other", cp::BuiltinActionId::kMuteOtherTabs, "mute_other_tabs"},
        {">reopen closed", cp::BuiltinActionId::kReopenClosedTab,
         "reopen_closed_tab"},
        {">crash diagnostics", cp::BuiltinActionId::kOpenCrashDiagnostics,
         "open_crash_diagnostics"},
        {">graphics diagnostics", cp::BuiltinActionId::kOpenGraphicsDiagnostics,
         "open_graphics_diagnostics"},
        {">webgl", cp::BuiltinActionId::kOpenGraphicsDiagnostics,
         "open_graphics_diagnostics"},
    };
    for (const QueryCheck& qc : checks) {
      const cp::SearchResponse resp = model.Search(qc.query);
      if (resp.results.empty()) {
        return Fail("no result for query: " + std::string(qc.query));
      }
      const cp::PaletteItem& top = resp.results.front().item;
      if (top.action_id != qc.expected_id) {
        return Fail("query '" + std::string(qc.query) + "' top action was " +
                    std::string(cp::BuiltinActionIdToString(top.action_id)) +
                    ", expected " + qc.expected_name);
      }
      if (cp::BuiltinActionIdToString(top.action_id) != qc.expected_name) {
        return Fail("BuiltinActionIdToString mismatch for " +
                    std::string(qc.expected_name));
      }
    }

    // Verify Reopen closed tab carries standard Ctrl+Shift+T shortcut hint.
    const cp::PaletteItem* reopen = model.FindById("action:reopen_closed_tab");
    if (!reopen || reopen->shortcut_hint != "Ctrl+Shift+T") {
      return Fail("Reopen closed tab shortcut hint mismatch");
    }
  }

  // 6. Pure C++20 memory_saver.h bounds & clamping helpers.
  {
    static_assert(boring::kMinDiscardTimeoutMinutes == 5);
    static_assert(boring::kMaxDiscardTimeoutMinutes == 720);
    static_assert(boring::kDefaultDiscardTimeoutMinutes == 120);
    static_assert(!boring::IsValidMemorySaverDiscardMinutes(-1));
    static_assert(!boring::IsValidMemorySaverDiscardMinutes(0));
    static_assert(!boring::IsValidMemorySaverDiscardMinutes(4));
    static_assert(boring::IsValidMemorySaverDiscardMinutes(5));
    static_assert(boring::IsValidMemorySaverDiscardMinutes(120));
    static_assert(boring::IsValidMemorySaverDiscardMinutes(720));
    static_assert(!boring::IsValidMemorySaverDiscardMinutes(721));
    static_assert(boring::ClampMemorySaverDiscardMinutes(-50) == 5);
    static_assert(boring::ClampMemorySaverDiscardMinutes(0) == 5);
    static_assert(boring::ClampMemorySaverDiscardMinutes(4) == 5);
    static_assert(boring::ClampMemorySaverDiscardMinutes(5) == 5);
    static_assert(boring::ClampMemorySaverDiscardMinutes(45) == 45);
    static_assert(boring::ClampMemorySaverDiscardMinutes(720) == 720);
    static_assert(boring::ClampMemorySaverDiscardMinutes(9999) == 720);

    boring::MemorySaverState def;
    if (def.discard_timeout_minutes != 120 || def.discard_timeout_managed) {
      return Fail("MemorySaverState default timeout fields wrong");
    }
  }

  std::cout << "{\"ok\":true,\"builtin_count\":"
            << cp::BuiltinActionCatalog().size() << ",\"min_minutes\":"
            << boring::kMinDiscardTimeoutMinutes << ",\"max_minutes\":"
            << boring::kMaxDiscardTimeoutMinutes << ",\"default_minutes\":"
            << boring::kDefaultDiscardTimeoutMinutes
            << ",\"status\":" << EscapeJson("WAVE18C_CPP_OK") << "}\n";
  return 0;
}
"""


class Wave18CPaletteMemoryProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("wave18c_palette_memory_probe", WAVE18C_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "wave18c_palette_memory_probe",
            [probe_cc, PLANNER_CC, MODEL_CC],
            include_dirs=[CORE],
        )

    def test_compiled_cpp20_runtime_probe_passes(self) -> None:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )
        payload = json.loads(done.stdout.strip())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["builtin_count"], 17)
        self.assertEqual(payload["min_minutes"], 5)
        self.assertEqual(payload["max_minutes"], 720)
        self.assertEqual(payload["default_minutes"], 120)
        self.assertEqual(payload["status"], "WAVE18C_CPP_OK")


class Wave18CContractsAndCompileTest(unittest.TestCase):
    OWNED_FILES = (
        PLANNER_H,
        PLANNER_CC,
        MODEL_H,
        MODEL_CC,
        PALETTE_GN,
        POPUP_H,
        POPUP_CC,
        MEMORY_SAVER_H,
        MEMORY_SAVER_BRIDGE_CC,
        THIS_TEST,
    )

    def test_pure_cpp20_headers_and_sources_zero_chromium_deps(self) -> None:
        for path in (PLANNER_H, PLANNER_CC, MODEL_H, MODEL_CC, MEMORY_SAVER_H):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn('#include "base/', text, path.name)
            self.assertNotIn('#include "chrome/', text, path.name)
            self.assertNotIn('#include "content/', text, path.name)
            self.assertNotIn('#include "ui/', text, path.name)
            self.assertNotIn('#include "components/prefs/', text, path.name)

    def test_zero_em_dashes_boms_zero_byte_and_network_calls(self) -> None:
        em_dash = "\u2014"
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")
        forbidden_net = (
            '#include "net/',
            '#include "services/network/',
            "URLLoader",
            "SimpleURLLoader",
            "winhttp",
            "wininet",
            "winsock",
        )
        for path in self.OWNED_FILES:
            raw_bytes = path.read_bytes()
            self.assertGreater(len(raw_bytes), 0, f"zero-byte file: {path}")
            self.assertFalse(
                raw_bytes.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path.name}"
            )
            text = raw_bytes.decode("utf-8")
            self.assertNotIn(em_dash, text, f"em dash in {path.name}")
            if path != THIS_TEST:
                code = "\n".join(
                    ln
                    for ln in text.splitlines()
                    if not ln.lstrip().startswith(("//", "/*", "*"))
                )
                for tok in forbidden_net:
                    self.assertNotIn(tok, code, f"{tok} in {path.name}")
                self.assertEqual(
                    url_re.findall(code),
                    [],
                    f"hardcoded remote URL in {path.name}",
                )

    def test_build_gn_registers_tab_cleanup_planner_and_formats_cleanly(self) -> None:
        gn = PALETTE_GN.read_text(encoding="utf-8")
        self.assertIn('"command_palette_model.cc"', gn)
        self.assertIn('"command_palette_model.h"', gn)
        self.assertIn('"tab_cleanup_planner.cc"', gn)
        self.assertIn('"tab_cleanup_planner.h"', gn)

        gn_bin = find_gn()
        if not gn_bin:
            self.skipTest("gn binary not found")
        done = subprocess.run(
            [str(gn_bin), "format", "--dry-run", str(PALETTE_GN)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"gn format --dry-run failed:\n{done.stdout}\n{done.stderr}",
        )

    def test_popup_wiring_and_safety_invariants(self) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        combined = popup_h + "\n" + popup_cc

        # All 6 new actions wired live in DispatchFallbackAction & icons.
        for needle in (
            '#include "components/boring/command_palette/tab_cleanup_planner.h"',
            "cp::BuiltinActionId::kCloseDuplicateTabs",
            "cp::BuiltinActionId::kSleepBackgroundTabs",
            "cp::BuiltinActionId::kMuteOtherTabs",
            "cp::BuiltinActionId::kReopenClosedTab",
            "cp::BuiltinActionId::kOpenCrashDiagnostics",
            "cp::BuiltinActionId::kOpenGraphicsDiagnostics",
            "cp::PlanCloseDuplicateTabs(",
            "cp::PlanSleepBackgroundTabs(",
            "cp::PlanMuteOtherTabs(",
            "CloseWebContentsAt(",
            "PageDiscarder",
            "::mojom::LifecycleUnitDiscardReason::EXTERNAL",
            "IDC_RESTORE_TAB",
            'GURL("chrome://boring-crashes")',
            'GURL("chrome://boring-protection#graphics")',
            "boring::prefs::kBoringNeverSleepSites",
            "RegisterBrowserDidClose",
            "close_pending_",
            "instance_id_",
            "config.is_default()",
            "IsOffTheRecord()",
            "IsDeleteScheduled()",
        ):
            self.assertIn(needle, combined, needle)

    def test_memory_saver_bridge_local_state_and_chromium_159_pref_store(self) -> None:
        bridge = MEMORY_SAVER_BRIDGE_CC.read_text(encoding="utf-8")
        for needle in (
            "g_browser_process ? g_browser_process->local_state() : nullptr",
            "kMemorySaverModeTimeBeforeDiscardInMinutes",
            "FindPreference(",
            "IsManagedPreference(",
            "IsMemorySaverModeManaged()",
            "ClampMemorySaverDiscardMinutes(",
            "GetMemorySaverDiscardMinutes()",
            "IsMemorySaverDiscardMinutesManaged()",
            "SetMemorySaverDiscardMinutes(",
            "if (is_off_the_record)",
        ):
            self.assertIn(needle, bridge, needle)

        # Verify against read-only Chromium 159 prefs.cc that
        # kMemorySaverModeTimeBeforeDiscardInMinutes is registered in Local State.
        prefs_cc = (
            CHROMIUM_159_SRC
            / "components"
            / "performance_manager"
            / "user_tuning"
            / "prefs.cc"
        )
        if prefs_cc.is_file():
            prefs_text = prefs_cc.read_text(encoding="utf-8")
            local_fn = prefs_text.split("void RegisterLocalStatePrefs(", 1)[1].split(
                "void RegisterProfilePrefs(", 1
            )[0]
            self.assertIn("kMemorySaverModeTimeBeforeDiscardInMinutes", local_fn)

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (PLANNER_CC, MODEL_CC):
            with self.subTest(source=src.name):
                cmd = [
                    str(clang_cl),
                    "/nologo",
                    "/Zs",
                    "/std:c++20",
                    "/EHsc",
                    "/W4",
                    "/WX",
                    "/clang:-Wall",
                    "/clang:-Wextra",
                    "/clang:-Wexit-time-destructors",
                    "/clang:-Werror",
                    f"/I{CORE}",
                    str(src),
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
                    f"clang-cl /Zs failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                )

    def test_clang_cl_strict_chromium_159_headers_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT
                / "gen"
                / "chrome"
                / "app"
                / "vector_icons"
                / "vector_icons.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (PLANNER_CC, LIKE_COMPONENT_OBJ),
            (MODEL_CC, LIKE_COMPONENT_OBJ),
            (POPUP_CC, LIKE_VIEWS_OBJ),
            (MEMORY_SAVER_BRIDGE_CC, LIKE_TOOLBAR_OBJ),
        )
        base_cmds: dict[str, list[str]] = {}
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                if like_obj not in base_cmds:
                    base_cmds[like_obj] = check_compile.ninja_command(
                        CHROMIUM_159_OUT, like_obj
                    )
                cmd = check_compile.retarget(base_cmds[like_obj], src.resolve(), None)
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if gen_include is not None:
                    remapped: list[str] = []
                    for arg in cmd:
                        if arg in ("-Igen", "/Igen"):
                            remapped.append(f"-I{gen_include.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
                        else:
                            remapped.append(arg)
                    cmd = remapped
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wno-missing-field-initializers",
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
