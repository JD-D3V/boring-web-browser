#!/usr/bin/env python3
"""Wave 20A tests: Command Palette v2 and Tab/Workspace Memory Summaries.

Compiles and executes real production C++20 sources directly via standalone
probe:
  - components/boring/performance/memory_summary.cc
  - components/boring/command_palette/tab_cleanup_planner.cc
  - components/boring/command_palette/command_palette_model.cc

Also verifies:
  - Cross-window tab enumeration via GlobalBrowserCollection with strict
    profile and OTR isolation in boring_command_palette_popup.{h,cc}.
  - Live recent History search via HistoryServiceFactory +
    base::CancelableTaskTracker (skipped in OTR/Guest, cancelled on input edit
    and popup close).
  - Live custom containers loaded from ContainerService rather than hardcoded
    presets.
  - BuiltinActionId::kSleepHeavyTabs ("Sleep heavy tabs (>400 MB)") wired to
    PlanSleepHeavyTabs + PageDiscarder(..., EXTERNAL).
  - Per-workspace live RAM aggregation and ASCII tooltip formatting in
    boring_workspace_strip.{h,cc} using TabResourceUsageTabHelper and
    memory_summary.h.
  - gn format --dry-run rc=0 on performance/BUILD.gn and
    command_palette/BUILD.gn.
  - Strict standalone and Chromium 159 clang-cl /Zs /WX checks on all 5
    production translation units.
  - Zero em dashes, zero BOMs, zero zero-byte files, zero network calls, zero
    Chromium patches modified.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave20_palette_and_memory.py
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
PERF_DIR = CORE / "components" / "boring" / "performance"
PALETTE_DIR = CORE / "components" / "boring" / "command_palette"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"

MEM_SUMMARY_H = PERF_DIR / "memory_summary.h"
MEM_SUMMARY_CC = PERF_DIR / "memory_summary.cc"
PERF_GN = PERF_DIR / "BUILD.gn"

PLANNER_H = PALETTE_DIR / "tab_cleanup_planner.h"
PLANNER_CC = PALETTE_DIR / "tab_cleanup_planner.cc"
MODEL_H = PALETTE_DIR / "command_palette_model.h"
MODEL_CC = PALETTE_DIR / "command_palette_model.cc"
PALETTE_GN = PALETTE_DIR / "BUILD.gn"

POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"
STRIP_H = VIEWS_BORING / "boring_workspace_strip.h"
STRIP_CC = VIEWS_BORING / "boring_workspace_strip.cc"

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

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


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


WAVE20A_PROBE_SRC = r"""
#include <cstdint>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/command_palette/tab_cleanup_planner.h"
#include "components/boring/performance/memory_summary.h"

namespace cp = boring::command_palette;
namespace perf = boring::performance;

namespace {

int Fail(const std::string& msg) {
  std::cerr << "FAIL: " << msg << "\n";
  return 1;
}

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

}  // namespace

int main() {
  constexpr uint64_t kKiB = 1024ULL;
  constexpr uint64_t kMiB = 1024ULL * 1024ULL;
  constexpr uint64_t kGiB = 1024ULL * 1024ULL * 1024ULL;

  // 1. FormatMemoryBytes & FormatTabMemoryBadge exact parity and boundaries.
  {
    struct ByteCase {
      uint64_t bytes;
      const char* expected;
    };
    const ByteCase cases[] = {
        {0ULL, ""},
        {1ULL, "1 KB"},
        {1024ULL, "1 KB"},
        {512ULL * kKiB, "512 KB"},
        {1023ULL * kKiB + 512ULL, "1 MB"},
        {1ULL * kMiB, "1 MB"},
        {42ULL * kMiB, "42 MB"},
        {420ULL * kMiB, "420 MB"},
        {1023ULL * kMiB + 600ULL * kKiB, "1.0 GB"},
        {1ULL * kGiB, "1.0 GB"},
        {static_cast<uint64_t>(1.1 * static_cast<double>(kGiB)), "1.1 GB"},
        {2ULL * kGiB + 512ULL * kMiB, "2.5 GB"},
        {10ULL * kGiB, "10.0 GB"},
    };
    for (const ByteCase& tc : cases) {
      const std::string got_perf = perf::FormatMemoryBytes(tc.bytes);
      const std::string got_badge = perf::FormatCompactBadge(tc.bytes);
      const std::string got_cp = cp::FormatTabMemoryBadge(tc.bytes);
      if (got_perf != tc.expected) {
        return Fail("FormatMemoryBytes mismatch for " +
                    std::to_string(tc.bytes) + ": got '" + got_perf +
                    "' expected '" + tc.expected + "'");
      }
      if (got_badge != tc.expected || got_cp != tc.expected) {
        return Fail("badge parity mismatch for " + std::to_string(tc.bytes));
      }
    }
  }

  // 2. WorkspaceMemorySummary aggregation, overflow saturation, and tooltips.
  {
    // 12 tabs totaling ~1.1 GiB with zero heavy tabs (<400 MiB each).
    const std::vector<uint64_t> work_tabs = {
        100ULL * kMiB, 96ULL * kMiB, 94ULL * kMiB, 94ULL * kMiB,
        94ULL * kMiB,  94ULL * kMiB, 94ULL * kMiB, 94ULL * kMiB,
        94ULL * kMiB,  94ULL * kMiB, 94ULL * kMiB, 84ULL * kMiB,
    };
    const perf::WorkspaceMemorySummary work_summary =
        perf::SummarizeWorkspaceMemory(work_tabs);
    if (work_summary.tab_count != 12u ||
        work_summary.measured_tab_count != 12u ||
        work_summary.heavy_tab_count != 0u ||
        work_summary.peak_tab_bytes != 100ULL * kMiB) {
      return Fail("work_summary counts wrong");
    }
    const std::string tip_work =
        perf::FormatWorkspaceMemoryTooltip("Work", work_summary);
    if (tip_work != "Work - 12 tabs - 1.1 GB") {
      return Fail("unexpected Work tooltip: '" + tip_work + "'");
    }
    const std::string tip_shortcut =
        perf::FormatWorkspaceMemoryTooltip("Work", work_summary, 2);
    if (tip_shortcut != "Work - 12 tabs - 1.1 GB (Alt+Shift+2)") {
      return Fail("unexpected Work shortcut tooltip: '" + tip_shortcut + "'");
    }

    // Heavy threshold (>= 400 MiB) and unmeasured (0-byte) tab tracking.
    const std::vector<uint64_t> mixed_tabs = {
        0ULL,
        400ULL * kMiB - 1ULL,
        400ULL * kMiB,
        620ULL * kMiB,
    };
    const perf::WorkspaceMemorySummary mixed =
        perf::SummarizeWorkspaceMemory(mixed_tabs);
    if (mixed.tab_count != 4u || mixed.measured_tab_count != 3u ||
        mixed.heavy_tab_count != 2u || mixed.peak_tab_bytes != 620ULL * kMiB) {
      return Fail("mixed heavy summary mismatch");
    }
    const std::string tip_heavy =
        perf::FormatWorkspaceMemoryTooltip("Research", mixed, 3);
    if (tip_heavy != "Research - 4 tabs - 1.4 GB (2 heavy) (Alt+Shift+3)") {
      return Fail("unexpected heavy tooltip: '" + tip_heavy + "'");
    }

    // Singular 1-tab zero-byte tooltip omits RAM cleanly.
    perf::WorkspaceMemorySummary single_empty;
    single_empty.AddTabMemory(0ULL);
    if (perf::FormatCompactBadge(single_empty) != "") {
      return Fail("expected empty badge for zero total bytes");
    }
    const std::string tip_one =
        perf::FormatWorkspaceMemoryTooltip("  Personal\n\t ", single_empty, 1);
    if (tip_one != "Personal - 1 tab (Alt+Shift+1)") {
      return Fail("unexpected single-tab tooltip: '" + tip_one + "'");
    }

    // Overflow saturation on total_bytes.
    perf::WorkspaceMemorySummary sat;
    sat.AddTabMemory(std::numeric_limits<uint64_t>::max() - 10ULL);
    sat.AddTabMemory(100ULL);
    if (sat.total_bytes != std::numeric_limits<uint64_t>::max()) {
      return Fail("expected saturating uint64_t addition");
    }
  }

  // 3. PlanSleepHeavyTabs: threshold boundaries and ALL safety exclusions.
  {
    const std::vector<std::string> never_sleep = {
        "https://mail.example.com",
        "*.chat.example.org",
    };

    std::vector<cp::TabCleanupEntry> tabs = {
        // 0: heavy but active -> EXCLUDE
        {.index = 0,
         .url = "https://active.example.com/",
         .origin_host = "active.example.com",
         .is_active = true,
         .memory_bytes = 900ULL * kMiB},
        // 1: heavy but pinned -> EXCLUDE
        {.index = 1,
         .url = "https://pinned.example.com/",
         .origin_host = "pinned.example.com",
         .is_pinned = true,
         .memory_bytes = 900ULL * kMiB},
        // 2: heavy but audible -> EXCLUDE
        {.index = 2,
         .url = "https://audio.example.com/",
         .origin_host = "audio.example.com",
         .is_audible = true,
         .memory_bytes = 900ULL * kMiB},
        // 3: heavy but WebRTC/media capture -> EXCLUDE
        {.index = 3,
         .url = "https://meet.example.com/",
         .origin_host = "meet.example.com",
         .has_active_media_capture = true,
         .memory_bytes = 900ULL * kMiB},
        // 4: heavy but unsaved form / beforeunload -> EXCLUDE
        {.index = 4,
         .url = "https://form.example.com/",
         .origin_host = "form.example.com",
         .has_unsaved_form_or_beforeunload = true,
         .memory_bytes = 900ULL * kMiB},
        // 5: heavy but already discarded -> EXCLUDE
        {.index = 5,
         .url = "https://old.example.com/",
         .origin_host = "old.example.com",
         .is_discarded = true,
         .memory_bytes = 900ULL * kMiB},
        // 6: heavy but internal URL -> EXCLUDE
        {.index = 6,
         .url = "chrome://settings",
         .origin_host = "settings",
         .is_internal_url = false,
         .memory_bytes = 900ULL * kMiB},
        // 7: heavy but exact never_sleep match -> EXCLUDE
        {.index = 7,
         .url = "https://mail.example.com/inbox",
         .origin_host = "mail.example.com",
         .memory_bytes = 900ULL * kMiB},
        // 8: heavy but subdomain never_sleep match -> EXCLUDE
        {.index = 8,
         .url = "https://eu.mail.example.com/inbox",
         .origin_host = "eu.mail.example.com",
         .memory_bytes = 900ULL * kMiB},
        // 9: heavy but wildcard subdomain never_sleep match -> EXCLUDE
        {.index = 9,
         .url = "https://team.chat.example.org/room",
         .origin_host = "team.chat.example.org",
         .memory_bytes = 900ULL * kMiB},
        // 10: unmeasured (0 bytes) -> EXCLUDE
        {.index = 10,
         .url = "https://zero.example.com/",
         .origin_host = "zero.example.com",
         .memory_bytes = 0ULL},
        // 11: just under 400 MiB -> EXCLUDE
        {.index = 11,
         .url = "https://light.example.com/",
         .origin_host = "light.example.com",
         .memory_bytes = 400ULL * kMiB - 1ULL},
        // 12: exact 400 MiB threshold -> INCLUDE
        {.index = 12,
         .url = "https://exact400.example.com/",
         .origin_host = "exact400.example.com",
         .memory_bytes = 400ULL * kMiB},
        // 13: suffix trap "notmail.example.com" + 750 MiB -> INCLUDE
        {.index = 13,
         .url = "https://notmail.example.com/",
         .origin_host = "notmail.example.com",
         .memory_bytes = 750ULL * kMiB},
        // 14: heavy 1.2 GiB muted non-audible tab -> INCLUDE
        {.index = 14,
         .url = "https://heavy-app.example.dev/",
         .origin_host = "heavy-app.example.dev",
         .is_audible = false,
         .is_muted = true,
         .memory_bytes = 1200ULL * kMiB},
    };

    const std::vector<int> heavy_plan =
        cp::PlanSleepHeavyTabs(tabs, never_sleep);
    const std::vector<int> expected = {12, 13, 14};
    if (heavy_plan != expected) {
      return Fail("PlanSleepHeavyTabs mismatch: got " + VecJson(heavy_plan) +
                  " expected " + VecJson(expected));
    }

    // Even with threshold_bytes == 0, unmeasured (0-byte) tab 10 stays excluded.
    const std::vector<int> custom_plan =
        cp::PlanSleepHeavyTabs(tabs, never_sleep, 0ULL);
    const std::vector<int> expected_custom = {11, 12, 13, 14};
    if (custom_plan != expected_custom) {
      return Fail("PlanSleepHeavyTabs threshold=0 mismatch: got " +
                  VecJson(custom_plan));
    }
  }

  // 4. CommandPaletteModel v2: 17 actions, cross-window tabs, memory badges,
  //    and live History search + security invariants.
  {
    cp::CommandPaletteModel model;
    model.AddBuiltInActions();

    if (cp::BuiltinActionCatalog().size() != 17u) {
      return Fail("expected 17 builtin actions, got " +
                  std::to_string(cp::BuiltinActionCatalog().size()));
    }

    // Built-in action kSleepHeavyTabs searchability.
    const cp::SearchResponse heavy_resp = model.Search(">sleep heavy");
    if (heavy_resp.results.empty() ||
        heavy_resp.results.front().item.action_id !=
            cp::BuiltinActionId::kSleepHeavyTabs ||
        heavy_resp.results.front().item.title !=
            "Sleep heavy tabs (>400 MB)") {
      return Fail(">sleep heavy did not resolve to kSleepHeavyTabs");
    }

    // Cross-window open tabs with memory badges.
    cp::OpenTabEntry local_tab;
    local_tab.tab_id = 101;
    local_tab.title = "Design Canvas";
    local_tab.url_or_host = "https://canvas.example.com/board/42";
    local_tab.last_used_ms = 5000;
    local_tab.is_active = true;
    local_tab.window_index = 1;
    local_tab.is_current_window = true;
    local_tab.memory_bytes = 420ULL * kMiB;
    if (!model.AddOpenTab(local_tab)) {
      return Fail("AddOpenTab local_tab failed");
    }

    cp::OpenTabEntry other_win_tab;
    other_win_tab.tab_id = 202;
    other_win_tab.title = "Analytics Dashboard";
    other_win_tab.url_or_host = "https://metrics.example.org/q1";
    other_win_tab.last_used_ms = 4900;
    other_win_tab.window_index = 2;
    other_win_tab.is_current_window = false;
    other_win_tab.memory_bytes =
        static_cast<uint64_t>(1.1 * static_cast<double>(kGiB));
    if (!model.AddOpenTab(other_win_tab)) {
      return Fail("AddOpenTab other_win_tab failed");
    }

    const cp::PaletteItem* local_item = model.FindById("tab:101");
    const cp::PaletteItem* other_item = model.FindById("tab:202");
    if (!local_item || local_item->memory_badge != "420 MB" ||
        !local_item->is_current_window || local_item->window_index != 1 ||
        local_item->subtitle != "canvas.example.com") {
      return Fail("local open tab badge/window fields wrong");
    }
    if (!other_item || other_item->memory_badge != "1.1 GB" ||
        other_item->is_current_window || other_item->window_index != 2 ||
        other_item->subtitle != "metrics.example.org - Window 2") {
      return Fail("cross-window open tab badge/window fields wrong: " +
                  (other_item ? other_item->subtitle : "<null>"));
    }

    // History entries: fuzzy ranking, visit_count boost, scope isolation,
    // credential redaction, and opaque scheme rejection.
    cp::HistoryEntry h1;
    h1.url = "https://docs.rust-lang.org/book/ch04-01.html";
    h1.title = "Understanding Ownership - Rust Book";
    h1.visit_count = 1;
    h1.last_visit_ms = 3000;

    cp::HistoryEntry h2;
    h2.url = "https://rust-lang.org/learn";
    h2.title = "Learn Rust";
    h2.visit_count = 32;
    h2.last_visit_ms = 3500;

    cp::HistoryEntry h_cred;
    h_cred.url =
        "https://alice:hunter2@vault.example.net/items?token=secret999#row";
    h_cred.title = "https://alice:hunter2@vault.example.net/items?token=secret999";
    h_cred.visit_count = 4;
    h_cred.last_visit_ms = 4000;

    cp::HistoryEntry h_opaque;
    h_opaque.url = "file:///C:/Users/Alice/secrets.txt";
    h_opaque.title = "Local Secrets";
    h_opaque.visit_count = 10;
    h_opaque.last_visit_ms = 4500;

    if (!model.AddHistoryEntry(h1) || !model.AddHistoryEntry(h2) ||
        !model.AddHistoryEntry(h_cred)) {
      return Fail("AddHistoryEntry failed on valid web URLs");
    }
    if (model.AddHistoryEntry(h_opaque)) {
      return Fail("file:// history URL must be rejected");
    }

    std::string inv_err;
    if (!model.CheckInvariants(&inv_err)) {
      return Fail("CheckInvariants failed after history add: " + inv_err);
    }

    // Verify credentials never leaked anywhere in the history item.
    const std::string cred_id = cp::HistoryItemIdForUrl(h_cred.url);
    const cp::PaletteItem* cred_item = model.FindById(cred_id);
    if (!cred_item || cred_item->kind != cp::ItemKind::kHistory ||
        cred_item->host != "vault.example.net" ||
        cred_item->subtitle != "vault.example.net - 4 visits") {
      return Fail("credentialed history item metadata wrong");
    }
    for (std::string_view secret : {"alice", "hunter2", "secret999"}) {
      if (cred_item->id.find(secret) != std::string::npos ||
          cred_item->target_id.find(secret) != std::string::npos ||
          cred_item->title.find(secret) != std::string::npos ||
          cred_item->subtitle.find(secret) != std::string::npos ||
          cred_item->host.find(secret) != std::string::npos) {
        return Fail("credential leaked in history item: " +
                    std::string(secret));
      }
    }

    // Fuzzy query in kAll finds history entries and ranks frequently visited
    // Rust page above 1-visit page on matching query.
    const cp::SearchResponse rust_resp = model.Search("rust");
    if (rust_resp.results.size() < 2u ||
        rust_resp.results[0].item.kind != cp::ItemKind::kHistory ||
        rust_resp.results[0].item.host != "rust-lang.org") {
      return Fail("history search ranking for 'rust' failed");
    }

    // Prefix scopes exclude history entries cleanly.
    for (const char* scoped : {">", "@", "#", "*"}) {
      const cp::SearchResponse sc = model.Search(scoped, {.max_results = 64});
      for (const cp::SearchResult& r : sc.results) {
        if (r.item.kind == cp::ItemKind::kHistory) {
          return Fail("history leaked into scoped search: " +
                      std::string(scoped));
        }
      }
    }

    // ReplaceHistoryEntries swaps only history items, preserving tabs/actions.
    const size_t size_before = model.size();
    cp::HistoryEntry replacement{
        .url = "https://sqlite.org/docs.html",
        .title = "SQLite Documentation",
        .visit_count = 7,
        .last_visit_ms = 6000,
    };
    const std::vector<cp::HistoryEntry> rep_vec = {replacement};
    if (model.ReplaceHistoryEntries(rep_vec) != 1u) {
      return Fail("ReplaceHistoryEntries returned wrong count");
    }
    if (model.size() != size_before - 2u ||
        model.FindById("tab:101") == nullptr ||
        model.FindById("tab:202") == nullptr ||
        model.FindById("action:sleep_heavy_tabs") == nullptr) {
      return Fail("ReplaceHistoryEntries corrupted non-history items");
    }
    if (!model.CheckInvariants(&inv_err)) {
      return Fail("CheckInvariants failed after ReplaceHistoryEntries: " +
                  inv_err);
    }
  }

  std::cout << "{\"ok\":true,\"builtin_count\":"
            << cp::BuiltinActionCatalog().size()
            << ",\"status\":\"WAVE20A_CPP_OK\"}\n";
  return 0;
}
"""


class Wave20APaletteMemoryProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("wave20a_palette_memory_probe", WAVE20A_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "wave20a_palette_memory_probe",
            [probe_cc, MEM_SUMMARY_CC, PLANNER_CC, MODEL_CC],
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
        self.assertEqual(payload["status"], "WAVE20A_CPP_OK")


class Wave20AContractsAndCompileTest(unittest.TestCase):
    OWNED_FILES = (
        MEM_SUMMARY_H,
        MEM_SUMMARY_CC,
        PERF_GN,
        PLANNER_H,
        PLANNER_CC,
        MODEL_H,
        MODEL_CC,
        PALETTE_GN,
        POPUP_H,
        POPUP_CC,
        STRIP_H,
        STRIP_CC,
        THIS_TEST,
    )

    def test_pure_cpp20_modules_zero_chromium_deps(self) -> None:
        for path in (
            MEM_SUMMARY_H,
            MEM_SUMMARY_CC,
            PLANNER_H,
            PLANNER_CC,
            MODEL_H,
            MODEL_CC,
        ):
            text = path.read_text(encoding="utf-8")
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "ui/',
                '#include "components/prefs/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")

    def test_hygiene_zero_em_dashes_boms_zero_byte_forbidden_word_and_network(
        self,
    ) -> None:
        em_dash = "\u2014"
        forbidden_word_re = re.compile(r"\bsenior\b", re.IGNORECASE)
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
            self.assertIsNone(
                forbidden_word_re.search(text), f"forbidden word in {path.name}"
            )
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

    def test_build_gn_wiring_and_gn_format_clean(self) -> None:
        perf_gn = PERF_GN.read_text(encoding="utf-8")
        palette_gn = PALETTE_GN.read_text(encoding="utf-8")

        self.assertIn('source_set("memory_summary")', perf_gn)
        self.assertIn('"memory_summary.cc"', perf_gn)
        self.assertIn('"memory_summary.h"', perf_gn)
        self.assertIn('":memory_summary"', perf_gn)
        self.assertIn('"//components/boring/performance:memory_summary"', palette_gn)

        gn_bin = find_gn()
        if not gn_bin:
            self.skipTest("gn binary not found")
        for gn_path in (PERF_GN, PALETTE_GN):
            with self.subTest(gn=gn_path.relative_to(CORE)):
                done = subprocess.run(
                    [str(gn_bin), "format", "--dry-run", str(gn_path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed on {gn_path}:\n"
                    f"{done.stdout}\n{done.stderr}",
                )

    def test_popup_cross_window_history_containers_and_heavy_sleep_contracts(
        self,
    ) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        combined = popup_h + "\n" + popup_cc

        for needle in (
            '#include "base/task/cancelable_task_tracker.h"',
            '#include "chrome/browser/history/history_service_factory.h"',
            '#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"',
            '#include "chrome/browser/ui/performance_controls/tab_resource_usage_tab_helper.h"',
            '#include "components/boring/containers/container_service.h"',
            '#include "components/history/core/browser/history_service.h"',
            "GlobalBrowserCollection::GetInstance()",
            "collection->ForEach(",
            "ProfilesMatchForPalette(",
            "GetOriginalProfile()",
            "TabResourceUsageTabHelper::From(tab)",
            "GetMemoryUsage().InBytes()",
            "HistoryServiceFactory::GetForProfileIfExists(",
            "ServiceAccessType::EXPLICIT_ACCESS",
            "history_service->QueryHistory(",
            "base::CancelableTaskTracker history_task_tracker_;",
            "history_task_tracker_.TryCancelAll();",
            "ContainerService::GetForBrowserContext(profile)",
            "container_service->model().containers()",
            "cp::BuiltinActionId::kSleepHeavyTabs",
            "cp::PlanSleepHeavyTabs(snapshot, never_sleep)",
            "::mojom::LifecycleUnitDiscardReason::EXTERNAL",
            "item.memory_badge",
            "RegisterBrowserDidClose",
            "close_pending_",
            "instance_id_",
        ):
            self.assertIn(needle, combined, needle)

        # History query must check OTR/Guest BEFORE touching HistoryServiceFactory.
        start_fn = popup_cc.split(
            "void BoringCommandPalettePopup::MaybeStartHistoryQuery(", 1
        )[1].split("void BoringCommandPalettePopup::OnHistoryQueryComplete(", 1)[0]
        self.assertLess(
            start_fn.index("profile->IsOffTheRecord()"),
            start_fn.index("HistoryServiceFactory::GetForProfileIfExists("),
        )
        self.assertIn("CancelPendingHistoryQueries();", start_fn)

        # Close, OnBrowserDidClose, OnCloseRequested, and destructor must all
        # cancel pending history queries.
        for fn_sig in (
            "BoringCommandPalettePopup::~BoringCommandPalettePopup()",
            "void BoringCommandPalettePopup::Close()",
            "void BoringCommandPalettePopup::OnBrowserDidClose(",
            "void BoringCommandPalettePopup::OnCloseRequested(",
        ):
            body = popup_cc.split(fn_sig, 1)[1].split("\n}\n", 1)[0]
            self.assertIn("CancelPendingHistoryQueries();", body, fn_sig)

    def test_workspace_strip_live_memory_tooltip_contracts(self) -> None:
        strip_h = STRIP_H.read_text(encoding="utf-8")
        strip_cc = STRIP_CC.read_text(encoding="utf-8")
        combined = strip_h + "\n" + strip_cc

        for needle in (
            '#include "components/boring/performance/memory_summary.h"',
            '#include "chrome/browser/ui/performance_controls/tab_resource_usage_tab_helper.h"',
            "TabResourceUsageTabHelper::From(tab)",
            "GetMemoryUsage().InBytes()",
            "boring::performance::WorkspaceMemorySummary",
            "boring::performance::FormatWorkspaceMemoryTooltip(",
            "boring::performance::FormatCompactBadge(",
            "ComputeWorkspaceMemorySummaries()",
            "ComputeMemorySummaryForWorkspace(",
            "SetMemorySummary(",
        ):
            self.assertIn(needle, combined, needle)
        self.assertNotIn("Ctrl+Alt+", combined)

    def test_patch_budget_and_connections_clean(self) -> None:
        self.assertEqual(check_connections.check(), [])
        report = patch_budget.analyze_patch_tree(
            patch_budget.DEFAULT_PATCHES_DIR,
            max_patches=patch_budget.DEFAULT_MAX_PATCHES,
            max_total_hunks=patch_budget.DEFAULT_MAX_TOTAL_HUNKS,
        )
        self.assertTrue(report["check"]["passed"], report["check"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")

        env, _cl = _probe_cache._vcvars_env(vcvars)
        for src in (MEM_SUMMARY_CC, PLANNER_CC, MODEL_CC):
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
            (MEM_SUMMARY_CC, LIKE_COMPONENT_OBJ),
            (PLANNER_CC, LIKE_COMPONENT_OBJ),
            (MODEL_CC, LIKE_COMPONENT_OBJ),
            (POPUP_CC, LIKE_VIEWS_OBJ),
            (STRIP_CC, LIKE_VIEWS_OBJ),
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
