#!/usr/bin/env python3
r"""Wave 23E tests for Offline Bookmark Hygiene, Deduplicator,
Tracking-Param Cleaner, Welcome Card Integration, and Fuzzer.

Verifies:
  1. Pure C++20 `bookmark_hygiene.{h,cc}` compiled and executed directly:
     - Tracking-param cleaner aligned with Wave 22C StripTrackingParamsForCopy:
       utm_*, mtm_*, pk_*, hsa_*, fbclid, gclid, yclid, mc_cid, mc_eid,
       empty-value params, domain-scoped trackers (igsh/igshid on Instagram,
       si on YouTube/Spotify, ei/ved on Google, ref_src/ref_url on X/Twitter),
       conditional preservation (/unsubscribe, /email/, emailwebview),
       exempt host (urldefense.com), credentials & #fragment preservation,
       zero modification of javascript: bookmarklets and non-HTTP(S) schemes,
       and optional external_url_cleaner callback override.
     - Canonical duplicate finder: lowercase scheme/host, default port :80/:443
       stripping, root-path trailing-slash normalization, best keeper selection
       (Bookmark Bar preferred, non-empty title preferred, oldest timestamp
       preferred), permanent roots untouched, unique bookmarklets untouched,
       exact duplicate bookmarklets detected.
     - Cascading empty-folder finder in deterministic bottom-up deletion order
       (child folders before parent folders, permanent roots never removed).
     - Informational plain http:// counter excluding localhost/127.0.0.1/.local/
       LAN/private IPs and NEVER silently rewriting http:// to https://.
     - Bounds & safety: >50,000 nodes, depth >64, cycle detection, and strict
       OTR refusal (zero planned mutations, zero disk writes).
     - Atomic undo snapshot (<Profile>/boring_bookmarks_undo.json): round-trip
       save/load + apply/undo restoration, .corrupt.bak quarantine on corrupt
       and partial JSON (and zero .corrupt.bak in OTR), kNewerSchemaVersion
       read-only refusal, >10 MiB cap, and OTR delete refusal.
  2. `fuzz_bookmark_hygiene.cc` standalone (`/W3 /WX`, >=500 iters) AND
     libFuzzer (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  3. `welcome_ui.{h,cc}` & `BUILD.gn` contracts + Node DOM execution:
     - Calm Bookmark Hygiene card with `boringScanBookmarkHygiene`,
       `boringApplyBookmarkHygiene` (atomic undo persisted off UI thread on
       `MayBlock` `SequencedTaskRunner` BEFORE BookmarkModel mutation), and
       `boringUndoBookmarkHygiene` (loads off UI thread and restores folders,
       bookmarks, and original URLs).
     - Strict OTR guard on all handlers + UI disabled state in OTR.
     - Strictly `textContent` (zero `innerHTML`), zero em dashes, zero
       forbidden words, `gn format --dry-run` rc=0 on `bookmarks/BUILD.gn` &
       `welcome/BUILD.gn`, and read-only Chromium 159 `clang-cl /Zs /WX` on
       `bookmark_hygiene.cc` and `welcome_ui.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_bookmark_hygiene.py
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
BOOKMARKS_DIR = BORING / "bookmarks"
WELCOME_DIR = BORING / "welcome"
I18N_LOCALES_DIR = BORING / "i18n" / "locales"
FUZZ_DIR = TOOLS / "fuzz"

HYGIENE_H = BOOKMARKS_DIR / "bookmark_hygiene.h"
HYGIENE_CC = BOOKMARKS_DIR / "bookmark_hygiene.cc"
BOOKMARKS_GN = BOOKMARKS_DIR / "BUILD.gn"
WELCOME_H = WELCOME_DIR / "welcome_ui.h"
WELCOME_CC = WELCOME_DIR / "welcome_ui.cc"
WELCOME_GN = WELCOME_DIR / "BUILD.gn"
FUZZ_CC = FUZZ_DIR / "fuzz_bookmark_hygiene.cc"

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

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import page_checks  # noqa: E402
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
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/bookmarks/bookmark_hygiene.h"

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

const char* PlanErrorName(boring::HygienePlanError e) {
  switch (e) {
    case boring::HygienePlanError::kOk: return "ok";
    case boring::HygienePlanError::kOffTheRecordRejected: return "otr_rejected";
    case boring::HygienePlanError::kTooManyNodes: return "too_many_nodes";
    case boring::HygienePlanError::kMaxDepthExceeded: return "max_depth";
    case boring::HygienePlanError::kCycleDetected: return "cycle";
  }
  return "unknown";
}

const char* IoStatusName(boring::BookmarkHygieneIoStatus s) {
  switch (s) {
    case boring::BookmarkHygieneIoStatus::kOk: return "ok";
    case boring::BookmarkHygieneIoStatus::kNotFound: return "not_found";
    case boring::BookmarkHygieneIoStatus::kRecoveredPartial: return "recovered_partial";
    case boring::BookmarkHygieneIoStatus::kNewerSchemaVersion: return "newer_schema";
    case boring::BookmarkHygieneIoStatus::kCorrupt: return "corrupt";
    case boring::BookmarkHygieneIoStatus::kTooLarge: return "too_large";
    case boring::BookmarkHygieneIoStatus::kReadOnlyRejected: return "read_only_rejected";
    case boring::BookmarkHygieneIoStatus::kIoError: return "io_error";
  }
  return "unknown";
}

boring::BookmarkNodeSnapshot MakeFolder(int64_t id,
                                        int64_t parent_id,
                                        std::string title,
                                        bool perm = false,
                                        bool bar = false,
                                        size_t idx = 0u,
                                        int64_t date_ms = 1000) {
  boring::BookmarkNodeSnapshot n;
  n.id = id;
  n.parent_id = parent_id;
  n.is_folder = true;
  n.title = std::move(title);
  n.is_permanent_root = perm;
  n.is_bookmark_bar = bar;
  n.index_in_parent = idx;
  n.date_added_ms = date_ms;
  return n;
}

boring::BookmarkNodeSnapshot MakeBookmark(int64_t id,
                                          int64_t parent_id,
                                          std::string title,
                                          std::string url,
                                          int64_t date_ms,
                                          size_t idx = 0u) {
  boring::BookmarkNodeSnapshot n;
  n.id = id;
  n.parent_id = parent_id;
  n.is_folder = false;
  n.title = std::move(title);
  n.url = std::move(url);
  n.date_added_ms = date_ms;
  n.index_in_parent = idx;
  return n;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "missing command\n";
    return 2;
  }
  const std::string_view cmd = argv[1];

  if (cmd == "clean_url" && argc == 3) {
    std::cout << JsonEscape(boring::CleanBookmarkTrackingParams(argv[2]))
              << "\n";
    return 0;
  }

  if (cmd == "canon_url" && argc == 4) {
    const bool strip = std::string_view(argv[3]) == "1";
    std::cout << JsonEscape(
                     boring::CanonicalizeBookmarkUrlForDedup(argv[2], strip))
              << "\n";
    return 0;
  }

  if (cmd == "insecure_http" && argc == 3) {
    std::cout << (boring::IsInsecurePublicHttpUrl(argv[2]) ? "true" : "false")
              << "\n";
    return 0;
  }

  if (cmd == "test_external_cleaner") {
    std::vector<boring::BookmarkNodeSnapshot> snap;
    snap.push_back(MakeFolder(0, 0, "Root", true, false));
    snap.push_back(MakeFolder(1, 0, "Bookmarks bar", true, true));
    snap.push_back(MakeBookmark(10, 1, "Article",
                                "https://custom.example.invalid/p?secret_track=1",
                                1000));
    snap.push_back(MakeBookmark(
        11, 1, "Bookmarklet",
        "javascript:void(location='https://custom.example.invalid/?secret_track=1')",
        1000));

    int callback_calls = 0;
    boring::BookmarkHygieneOptions opts;
    opts.external_url_cleaner = [&](std::string_view u) -> std::string {
      ++callback_calls;
      const size_t q = u.find("?secret_track=1");
      if (q != std::string_view::npos) {
        return std::string(u.substr(0u, q));
      }
      return std::string(u);
    };
    const auto plan = boring::BuildBookmarkHygienePlan(snap, opts);
    std::cout << "{"
              << "\"ok\":" << (plan.ok ? "true" : "false") << ","
              << "\"calls\":" << callback_calls << ","
              << "\"cleanCount\":" << plan.urls_to_clean.size() << ","
              << "\"cleanedId\":"
              << (plan.urls_to_clean.empty() ? -1 : plan.urls_to_clean[0].node_id)
              << ","
              << "\"cleanedUrl\":"
              << JsonEscape(plan.urls_to_clean.empty()
                                ? ""
                                : plan.urls_to_clean[0].new_url)
              << "}\n";
    return 0;
  }

  if (cmd == "test_dedup_keepers_and_cascade") {
    std::vector<boring::BookmarkNodeSnapshot> snap;
    snap.push_back(MakeFolder(0, 0, "Root", true, false));
    snap.push_back(MakeFolder(1, 0, "Bookmarks bar", true, true));
    snap.push_back(MakeFolder(2, 0, "Other bookmarks", true, false));
    snap.push_back(MakeFolder(3, 0, "Mobile bookmarks", true, false));

    // Group A: Bookmark Bar (newer) vs Other Bookmarks (older) -> Bar wins!
    snap.push_back(MakeFolder(20, 2, "Old Parent", false, false, 0u));
    snap.push_back(MakeFolder(21, 20, "Nested Child", false, false, 0u));
    snap.push_back(MakeBookmark(100, 21, "News Old",
                                "https://news.example.invalid/?utm_source=old",
                                1000, 0u));
    snap.push_back(MakeBookmark(101, 1, "News Bar",
                                "HTTPS://NEWS.EXAMPLE.INVALID:443?fbclid=xyz",
                                5000, 0u));

    // Group B: Both in Other Bookmarks, empty title (older) vs titled (newer)
    // -> titled wins!
    snap.push_back(MakeBookmark(102, 2, "", "https://docs.example.invalid/guide",
                                1000, 1u));
    snap.push_back(MakeBookmark(103, 2, "Docs Guide",
                                "https://docs.example.invalid/guide?gclid=99",
                                2000, 2u));

    // Group C: Both in Other Bookmarks, both titled -> oldest wins!
    snap.push_back(MakeBookmark(104, 2, "Blog New",
                                "https://blog.example.invalid/post", 9000, 3u));
    snap.push_back(MakeBookmark(105, 2, "Blog Old",
                                "https://blog.example.invalid/post", 3000, 4u));

    // Bookmarklets: two unique + one exact duplicate.
    snap.push_back(MakeBookmark(106, 1, "BM A",
                                "javascript:alert('A?utm_source=1')", 1000, 1u));
    snap.push_back(MakeBookmark(107, 2, "BM A dup",
                                "javascript:alert('A?utm_source=1')", 2000, 5u));
    snap.push_back(MakeBookmark(108, 1, "BM B",
                                "javascript:alert('B?utm_source=1')", 1000, 2u));

    // Non-root trailing slash distinctness (/path vs /path/) & custom port.
    snap.push_back(MakeBookmark(109, 2, "Path No Slash",
                                "https://site.example.invalid/path", 1000, 6u));
    snap.push_back(MakeBookmark(110, 2, "Path Slash",
                                "https://site.example.invalid/path/", 2000, 7u));
    snap.push_back(MakeBookmark(111, 2, "Custom Port",
                                "https://site.example.invalid:8443/", 1000, 8u));

    // Plain http:// public vs LAN/localhost (audit metric only, never rewritten).
    snap.push_back(MakeBookmark(112, 2, "Public HTTP",
                                "http://legacy.example.invalid/page?utm_a=1",
                                1000, 9u));
    snap.push_back(MakeBookmark(113, 2, "Localhost HTTP",
                                "http://localhost:3000/app", 1000, 10u));
    snap.push_back(MakeBookmark(114, 2, "Loopback HTTP",
                                "http://127.0.0.1:8080/", 1000, 11u));
    snap.push_back(MakeBookmark(115, 2, "mDNS Local HTTP",
                                "http://printer.local/status", 1000, 12u));
    snap.push_back(MakeBookmark(116, 2, "LAN HTTP",
                                "http://192.168.1.1/admin", 1000, 13u));

    // Already empty folder (under Other Bookmarks). Permanent Mobile root (3)
    // is also empty and MUST NOT be removed.
    snap.push_back(MakeFolder(22, 2, "Already Empty", false, false, 14u));

    const auto plan = boring::BuildBookmarkHygienePlan(snap);
    const auto undo = boring::BuildUndoRecordFromPlan(plan, 1700000000000LL);
    const auto applied = boring::ApplyHygienePlanToSnapshot(snap, plan);
    const auto restored = boring::ApplyUndoRecordToSnapshot(applied, undo);

    // Check exact round-trip of all node IDs and URLs.
    std::map<int64_t, std::string> orig_map;
    std::map<int64_t, std::string> rest_map;
    for (const auto& n : snap) {
      orig_map[n.id] = n.is_folder ? ("F:" + n.title) : ("B:" + n.url);
    }
    for (const auto& n : restored) {
      rest_map[n.id] = n.is_folder ? ("F:" + n.title) : ("B:" + n.url);
    }

    std::cout << "{"
              << "\"ok\":" << (plan.ok ? "true" : "false") << ","
              << "\"insecureHttp\":" << plan.insecure_http_count << ","
              << "\"roundTripExact\":" << (orig_map == rest_map ? "true" : "false")
              << ",\"urlsToClean\":[";
    for (size_t i = 0u; i < plan.urls_to_clean.size(); ++i) {
      if (i > 0u) std::cout << ",";
      std::cout << "{\"id\":" << plan.urls_to_clean[i].node_id
                << ",\"old\":" << JsonEscape(plan.urls_to_clean[i].old_url)
                << ",\"new\":" << JsonEscape(plan.urls_to_clean[i].new_url)
                << "}";
    }
    std::cout << "],\"dupsToRemove\":[";
    for (size_t i = 0u; i < plan.duplicates_to_remove.size(); ++i) {
      if (i > 0u) std::cout << ",";
      std::cout << "{\"id\":" << plan.duplicates_to_remove[i].node_id
                << ",\"kept\":" << plan.duplicates_to_remove[i].kept_node_id
                << "}";
    }
    std::cout << "],\"emptyFolders\":[";
    for (size_t i = 0u; i < plan.empty_folders_to_remove.size(); ++i) {
      if (i > 0u) std::cout << ",";
      std::cout << plan.empty_folders_to_remove[i].node_id;
    }
    std::cout << "],\"undoFolders\":[";
    for (size_t i = 0u; i < undo.removed_folders.size(); ++i) {
      if (i > 0u) std::cout << ",";
      std::cout << undo.removed_folders[i].original_id;
    }
    std::cout << "]}\n";
    return 0;
  }

  if (cmd == "test_bounds_and_otr") {
    // 1. OTR plan refusal.
    std::vector<boring::BookmarkNodeSnapshot> small;
    small.push_back(MakeFolder(0, 0, "Root", true, false));
    small.push_back(MakeBookmark(1, 0, "A", "https://a.invalid/?fbclid=1", 1000));
    boring::BookmarkHygieneOptions otr_opts;
    otr_opts.is_off_the_record = true;
    const auto otr_plan = boring::BuildBookmarkHygienePlan(small, otr_opts);

    // 2. > 50,000 nodes refused.
    std::vector<boring::BookmarkNodeSnapshot> huge;
    huge.reserve(boring::kMaxBookmarkHygieneNodes + 1u);
    huge.push_back(MakeFolder(0, 0, "Root", true, false));
    for (size_t i = 1u; i <= boring::kMaxBookmarkHygieneNodes; ++i) {
      huge.push_back(MakeBookmark(static_cast<int64_t>(i), 0, "B",
                                  "https://b.invalid/" + std::to_string(i),
                                  1000));
    }
    const auto huge_plan = boring::BuildBookmarkHygienePlan(huge);

    // 3. Depth 65 refused, depth 64 accepted.
    std::vector<boring::BookmarkNodeSnapshot> deep64;
    deep64.push_back(MakeFolder(0, 0, "Root", true, false));
    for (size_t d = 1u; d <= boring::kMaxBookmarkHygieneDepth; ++d) {
      deep64.push_back(MakeFolder(static_cast<int64_t>(d),
                                  static_cast<int64_t>(d - 1u), "F"));
    }
    const auto plan64 = boring::BuildBookmarkHygienePlan(deep64);

    std::vector<boring::BookmarkNodeSnapshot> deep65 = deep64;
    deep65.push_back(MakeFolder(65, 64, "TooDeep"));
    const auto plan65 = boring::BuildBookmarkHygienePlan(deep65);

    // 4. Cycle refused.
    std::vector<boring::BookmarkNodeSnapshot> cyc;
    cyc.push_back(MakeFolder(10, 11, "A"));
    cyc.push_back(MakeFolder(11, 10, "B"));
    const auto cyc_plan = boring::BuildBookmarkHygienePlan(cyc);

    std::cout << "{"
              << "\"otrOk\":" << (otr_plan.ok ? "true" : "false") << ","
              << "\"otrErr\":" << JsonEscape(PlanErrorName(otr_plan.error)) << ","
              << "\"hugeOk\":" << (huge_plan.ok ? "true" : "false") << ","
              << "\"hugeErr\":" << JsonEscape(PlanErrorName(huge_plan.error)) << ","
              << "\"depth64Ok\":" << (plan64.ok ? "true" : "false") << ","
              << "\"depth65Ok\":" << (plan65.ok ? "true" : "false") << ","
              << "\"depth65Err\":" << JsonEscape(PlanErrorName(plan65.error)) << ","
              << "\"cycleOk\":" << (cyc_plan.ok ? "true" : "false") << ","
              << "\"cycleErr\":" << JsonEscape(PlanErrorName(cyc_plan.error))
              << "}\n";
    return 0;
  }

  if (cmd == "test_undo_io_lifecycle" && argc == 3) {
    const std::string profile_dir = argv[2];
    const std::string path = boring::BookmarkHygieneUndoPathUtf8(profile_dir);

    boring::BookmarkHygieneUndoRecord rec;
    rec.created_at_ms = 1700000123456LL;
    boring::UndoUrlRecord u;
    u.node_id = 42;
    u.old_url = "https://example.invalid/x?utm_source=news&k=1";
    u.new_url = "https://example.invalid/x?k=1";
    rec.cleaned_urls.push_back(u);
    boring::UndoFolderRecord f;
    f.original_id = 99;
    f.parent_id = 2;
    f.index_in_parent = 1u;
    f.date_added_ms = 1700000000000LL;
    f.title = "Empty Fold";
    rec.removed_folders.push_back(f);
    boring::UndoBookmarkRecord b;
    b.original_id = 100;
    b.parent_id = 99;
    b.index_in_parent = 0u;
    b.date_added_ms = 1700000005000LL;
    b.title = "Dup Item";
    b.url = "https://example.invalid/x?fbclid=2&k=1";
    rec.removed_bookmarks.push_back(b);

    // 1. OTR save strictly refused, zero files created.
    boring::BookmarkHygieneSaveOptions otr_save;
    otr_save.is_off_the_record = true;
    const auto otr_save_st =
        boring::SaveBookmarkHygieneUndoFile(path, rec, otr_save);
    const bool exists_after_otr =
        std::filesystem::exists(std::filesystem::path(
            std::u8string_view(reinterpret_cast<const char8_t*>(path.data()),
                               path.size())));

    // 2. Atomic save & load round-trip.
    const auto save_st = boring::SaveBookmarkHygieneUndoFile(path, rec);
    const auto loaded = boring::LoadBookmarkHygieneUndoFile(path);
    const bool exact_match = (loaded.record == rec);

    // 3. OTR delete strictly refused, file still exists.
    const auto otr_del_st =
        boring::DeleteBookmarkHygieneUndoFile(path, otr_save);
    const bool exists_after_otr_del =
        std::filesystem::exists(std::filesystem::path(
            std::u8string_view(reinterpret_cast<const char8_t*>(path.data()),
                               path.size())));

    std::cout << "{"
              << "\"path\":" << JsonEscape(path) << ","
              << "\"otrSaveStatus\":" << JsonEscape(IoStatusName(otr_save_st)) << ","
              << "\"existsAfterOtr\":" << (exists_after_otr ? "true" : "false") << ","
              << "\"saveStatus\":" << JsonEscape(IoStatusName(save_st)) << ","
              << "\"loadStatus\":" << JsonEscape(IoStatusName(loaded.status)) << ","
              << "\"exactMatch\":" << (exact_match ? "true" : "false") << ","
              << "\"otrDelStatus\":" << JsonEscape(IoStatusName(otr_del_st)) << ","
              << "\"existsAfterOtrDel\":"
              << (exists_after_otr_del ? "true" : "false")
              << "}\n";
    return 0;
  }

  if (cmd == "test_undo_corrupt_load" && argc == 4) {
    const std::string path = argv[2];
    const bool is_otr = std::string_view(argv[3]) == "otr";
    boring::BookmarkHygieneLoadOptions opts;
    opts.is_off_the_record = is_otr;
    opts.quarantine_corrupt_file = true;
    const auto res = boring::LoadBookmarkHygieneUndoFile(path, opts);
    std::cout << "{"
              << "\"status\":" << JsonEscape(IoStatusName(res.status)) << ","
              << "\"cleanedCount\":" << res.record.cleaned_urls.size() << ","
              << "\"dropped\":" << res.dropped_entries << ","
              << "\"canOverwrite\":"
              << (res.can_safely_overwrite() ? "true" : "false") << ","
              << "\"backupPath\":" << JsonEscape(res.backup_path)
              << "}\n";
    return 0;
  }

  if (cmd == "test_undo_newer_schema" && argc == 3) {
    const std::string path = argv[2];
    const auto loaded = boring::LoadBookmarkHygieneUndoFile(path);
    boring::BookmarkHygieneSaveOptions save_opts;
    save_opts.can_safely_overwrite = loaded.can_safely_overwrite();
    const auto save_st =
        boring::SaveBookmarkHygieneUndoFile(path, loaded.record, save_opts);
    const auto del_st = boring::DeleteBookmarkHygieneUndoFile(path, save_opts);
    std::cout << "{"
              << "\"loadStatus\":" << JsonEscape(IoStatusName(loaded.status)) << ","
              << "\"canOverwrite\":"
              << (loaded.can_safely_overwrite() ? "true" : "false") << ","
              << "\"saveStatus\":" << JsonEscape(IoStatusName(save_st)) << ","
              << "\"delStatus\":" << JsonEscape(IoStatusName(del_st))
              << "}\n";
    return 0;
  }

  if (cmd == "test_undo_oversize" && argc == 3) {
    const std::string path = argv[2];
    const auto loaded = boring::LoadBookmarkHygieneUndoFile(path);
    std::cout << "{"
              << "\"status\":" << JsonEscape(IoStatusName(loaded.status)) << ","
              << "\"backupPath\":" << JsonEscape(loaded.backup_path)
              << "}\n";
    return 0;
  }

  std::cerr << "unknown command: " << cmd << "\n";
  return 2;
}
"""


def build_wave23e_probe() -> str:
    cdir = _probe_cache.cache_dir()
    digest = hashlib.sha256(PROBE_SOURCE.encode("utf-8")).hexdigest()[:16]
    probe_src = cdir / f"wave23e_bookmark_hygiene_probe_{digest}.cc"
    if not probe_src.is_file() or probe_src.read_text(encoding="utf-8") != PROBE_SOURCE:
        probe_src.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
    return _probe_cache.build_probe(
        "wave23e_bookmark_hygiene_probe",
        [probe_src, HYGIENE_CC],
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


class BookmarkHygieneCppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = build_wave23e_probe()

    def test_tracking_param_cleaner_rules_and_exemptions(self) -> None:
        assert self.exe is not None
        cases = [
            # Generic click IDs, utm_*, case-insensitive, empty-value params.
            (
                "https://shop.example.invalid/item?id=42&UTM_SOURCE=mail&fbclid=abc&gclid=&yclid&mc_cid=1&mc_eid=2#reviews",
                "https://shop.example.invalid/item?id=42#reviews",
            ),
            # All params removed -> drops '?' while preserving #fragment.
            (
                "https://news.example.invalid/post?utm_campaign=launch&fbclid=xyz#section?utm_source=frag",
                "https://news.example.invalid/post#section?utm_source=frag",
            ),
            # Credentials preserved untouched.
            (
                "https://user:pass@portal.example.invalid/doc?utm_medium=email&page=3",
                "https://user:pass@portal.example.invalid/doc?page=3",
            ),
            # Domain-scoped: Instagram igsh / igshid.
            (
                "https://www.instagram.com/p/abc/?igshid=123&igsh=456&img_index=2",
                "https://www.instagram.com/p/abc/?img_index=2",
            ),
            (
                "https://other.example.invalid/p?igshid=keep&igsh=keep",
                "https://other.example.invalid/p?igshid=keep&igsh=keep",
            ),
            # Domain-scoped: YouTube / Spotify si.
            (
                "https://www.youtube.com/watch?v=abc123&si=sharetoken",
                "https://www.youtube.com/watch?v=abc123",
            ),
            (
                "https://youtu.be/abc123?si=sharetoken&t=30",
                "https://youtu.be/abc123?t=30",
            ),
            (
                "https://open.spotify.com/track/1?si=tok",
                "https://open.spotify.com/track/1",
            ),
            (
                "https://docs.example.invalid/page?si=keep_me",
                "https://docs.example.invalid/page?si=keep_me",
            ),
            # Domain-scoped: Google ei / ved (real Google domains only).
            (
                "https://www.google.com/search?q=boring&ei=e1&ved=v1",
                "https://www.google.com/search?q=boring",
            ),
            (
                "https://www.google.co.uk/search?q=boring&EI=e1&VED=v1",
                "https://www.google.co.uk/search?q=boring",
            ),
            (
                "https://notgoogle.com/search?q=boring&ei=keep&ved=keep",
                "https://notgoogle.com/search?q=boring&ei=keep&ved=keep",
            ),
            (
                "https://google.com.evil.invalid/search?ei=keep&ved=keep",
                "https://google.com.evil.invalid/search?ei=keep&ved=keep",
            ),
            # Domain-scoped: X / Twitter ref_src / ref_url.
            (
                "https://x.com/user/status/99?ref_src=twsrc&ref_url=https://a.invalid&s=20",
                "https://x.com/user/status/99?s=20",
            ),
            (
                "https://twitter.com/user/status/99?ref_src=twsrc&ref_url=x",
                "https://twitter.com/user/status/99",
            ),
            (
                "https://forum.example.invalid/post?ref_src=keep&ref_url=keep",
                "https://forum.example.invalid/post?ref_src=keep&ref_url=keep",
            ),
            # Conditional preservation on /unsubscribe and emailwebview.
            (
                "https://mail.example.invalid/unsubscribe?ck_subscriber_id=42&mkt_tok=99",
                "https://mail.example.invalid/unsubscribe?ck_subscriber_id=42&mkt_tok=99",
            ),
            (
                "https://mail.example.invalid/emailwebview?mkt_tok=keep99",
                "https://mail.example.invalid/emailwebview?mkt_tok=keep99",
            ),
            (
                "https://mail.example.invalid/article?ck_subscriber_id=42&mkt_tok=99&id=5",
                "https://mail.example.invalid/article?id=5",
            ),
            # Exempt host urldefense.com untouched.
            (
                "https://urldefense.com/v3/__https://a.invalid__?utm_source=keep&fbclid=keep",
                "https://urldefense.com/v3/__https://a.invalid__?utm_source=keep&fbclid=keep",
            ),
            # Bookmarklets and non-HTTP(S) schemes NEVER touched.
            (
                "javascript:void(location.href='https://a.invalid/?utm_source=x&fbclid=1')",
                "javascript:void(location.href='https://a.invalid/?utm_source=x&fbclid=1')",
            ),
            (
                "JAVASCRIPT:alert('?utm_medium=1')",
                "JAVASCRIPT:alert('?utm_medium=1')",
            ),
            (
                "chrome://settings/search?utm_source=1",
                "chrome://settings/search?utm_source=1",
            ),
            (
                "file:///C:/docs/index.html?utm_source=1",
                "file:///C:/docs/index.html?utm_source=1",
            ),
            # Plain http:// is cleaned of trackers but NEVER rewritten to https://.
            (
                "http://legacy.example.invalid/page?utm_source=rss&id=9",
                "http://legacy.example.invalid/page?id=9",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(url=raw):
                got = json.loads(run_probe(self.exe, "clean_url", raw))
                self.assertEqual(got, expected)

        # Canonicalization checks: scheme/host lowercase, default port strip, root slash.
        canon_cases = [
            ("HTTPS://Example.Invalid:443", "1", "https://example.invalid/"),
            ("https://example.invalid/", "1", "https://example.invalid/"),
            ("HTTP://Example.Invalid:80?utm_a=1", "1", "http://example.invalid/"),
            ("https://example.invalid:8443", "1", "https://example.invalid:8443/"),
            ("https://example.invalid/blog", "1", "https://example.invalid/blog"),
            ("https://example.invalid/blog/", "1", "https://example.invalid/blog/"),
            (
                "javascript:alert(1)",
                "1",
                "javascript:alert(1)",
            ),
        ]
        for raw, strip_flag, expected in canon_cases:
            with self.subTest(canon=raw):
                got = json.loads(run_probe(self.exe, "canon_url", raw, strip_flag))
                self.assertEqual(got, expected)

        # External cleaner override works on HTTP(S) and never sees bookmarklets.
        ext = json.loads(run_probe(self.exe, "test_external_cleaner"))
        self.assertTrue(ext["ok"])
        self.assertEqual(ext["calls"], 1)
        self.assertEqual(ext["cleanCount"], 1)
        self.assertEqual(ext["cleanedId"], 10)
        self.assertEqual(ext["cleanedUrl"], "https://custom.example.invalid/p")

    def test_insecure_http_audit_exclusions(self) -> None:
        assert self.exe is not None
        public_http = [
            "http://legacy.example.invalid/",
            "http://8.8.8.8/docs",
            "http://[2606:4700:4700::1111]/",
        ]
        for url in public_http:
            with self.subTest(public=url):
                self.assertEqual(run_probe(self.exe, "insecure_http", url), "true")

        non_flagged = [
            "https://secure.example.invalid/",
            "http://localhost/app",
            "http://sub.localhost:8080/",
            "http://127.0.0.1:8080/",
            "http://127.0.0.2/",
            "http://[::1]:3000/",
            "http://printer.local/status",
            "http://router.lan/",
            "http://service.internal/",
            "http://nas/",
            "http://10.0.0.5/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.1.1/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "javascript:alert('http://a.invalid')",
        ]
        for url in non_flagged:
            with self.subTest(safe=url):
                self.assertEqual(run_probe(self.exe, "insecure_http", url), "false")

    def test_dedup_keepers_cascading_empty_folders_and_round_trip(self) -> None:
        assert self.exe is not None
        res = json.loads(run_probe(self.exe, "test_dedup_keepers_and_cascade"))
        self.assertTrue(res["ok"])
        self.assertEqual(res["insecureHttp"], 1)
        self.assertTrue(res["roundTripExact"])

        # Duplicate removals and keepers:
        #   - 100 removed (kept 101 in Bookmark Bar)
        #   - 102 removed (kept 103 with non-empty title)
        #   - 104 removed (kept 105 oldest)
        #   - 107 removed (exact duplicate bookmarklet, kept 106 in Bookmark Bar)
        dups = {d["id"]: d["kept"] for d in res["dupsToRemove"]}
        self.assertEqual(dups, {100: 101, 102: 103, 104: 105, 107: 106})

        # URL cleanups only on surviving bookmarks; plain http:// stays http://,
        # bookmarklets (106, 108) untouched!
        cleans = {c["id"]: c["new"] for c in res["urlsToClean"]}
        self.assertEqual(
            cleans,
            {
                101: "HTTPS://NEWS.EXAMPLE.INVALID:443",
                103: "https://docs.example.invalid/guide",
                112: "http://legacy.example.invalid/page",
            },
        )

        # Cascading empty folders: child 21 MUST appear BEFORE parent 20;
        # already-empty 22 removed; permanent Mobile root (3) NEVER removed!
        empty_folders = res["emptyFolders"]
        self.assertNotIn(3, empty_folders)
        self.assertIn(21, empty_folders)
        self.assertIn(20, empty_folders)
        self.assertIn(22, empty_folders)
        self.assertLess(empty_folders.index(21), empty_folders.index(20))

        # Undo restores folders strictly top-down (parent 20 BEFORE child 21).
        undo_folders = res["undoFolders"]
        self.assertLess(undo_folders.index(20), undo_folders.index(21))

    def test_bounds_cycles_and_otr_plan_refusal(self) -> None:
        assert self.exe is not None
        res = json.loads(run_probe(self.exe, "test_bounds_and_otr"))
        self.assertFalse(res["otrOk"])
        self.assertEqual(res["otrErr"], "otr_rejected")
        self.assertFalse(res["hugeOk"])
        self.assertEqual(res["hugeErr"], "too_many_nodes")
        self.assertTrue(res["depth64Ok"])
        self.assertFalse(res["depth65Ok"])
        self.assertEqual(res["depth65Err"], "max_depth")
        self.assertFalse(res["cycleOk"])
        self.assertEqual(res["cycleErr"], "cycle")

    def test_atomic_undo_persistence_corrupt_bak_newer_schema_and_otr(self) -> None:
        assert self.exe is not None
        with tempfile.TemporaryDirectory(prefix="w23e_undo_", dir=temp_root()) as td:
            res = json.loads(run_probe(self.exe, "test_undo_io_lifecycle", td))
            self.assertTrue(res["path"].endswith("boring_bookmarks_undo.json"))
            self.assertEqual(res["otrSaveStatus"], "read_only_rejected")
            self.assertFalse(res["existsAfterOtr"])
            self.assertEqual(res["saveStatus"], "ok")
            self.assertEqual(res["loadStatus"], "ok")
            self.assertTrue(res["exactMatch"])
            self.assertEqual(res["otrDelStatus"], "read_only_rejected")
            self.assertTrue(res["existsAfterOtrDel"])

            # Verify atomic write left zero temporary files behind.
            names = sorted(p.name for p in Path(td).iterdir())
            self.assertEqual(names, ["boring_bookmarks_undo.json"])

            undo_file = Path(td) / "boring_bookmarks_undo.json"
            bak_file = Path(td) / "boring_bookmarks_undo.json.corrupt.bak"

            # Corrupt JSON in OTR mode: zero disk writes (no .corrupt.bak).
            undo_file.write_text("{corrupt", encoding="utf-8")
            otr_corrupt = json.loads(
                run_probe(self.exe, "test_undo_corrupt_load", str(undo_file), "otr")
            )
            self.assertEqual(otr_corrupt["status"], "corrupt")
            self.assertEqual(otr_corrupt["backupPath"], "")
            self.assertFalse(bak_file.exists())

            # Corrupt JSON in regular mode: quarantined to .corrupt.bak.
            reg_corrupt = json.loads(
                run_probe(self.exe, "test_undo_corrupt_load", str(undo_file), "regular")
            )
            self.assertEqual(reg_corrupt["status"], "corrupt")
            self.assertTrue(bak_file.is_file())
            self.assertEqual(bak_file.read_text(encoding="utf-8"), "{corrupt")
            bak_file.unlink()

            # Partial corrupt recovers valid entries + writes .corrupt.bak.
            partial_payload = json.dumps(
                {
                    "schema_version": 1,
                    "created_at_ms": 123,
                    "cleaned_urls": [
                        {
                            "node_id": 7,
                            "old_url": "https://a.invalid/?fbclid=1",
                            "new_url": "https://a.invalid/",
                        },
                        {"node_id": "bad"},
                        42,
                    ],
                    "removed_folders": [],
                    "removed_bookmarks": [],
                }
            )
            undo_file.write_text(partial_payload, encoding="utf-8")
            partial = json.loads(
                run_probe(self.exe, "test_undo_corrupt_load", str(undo_file), "regular")
            )
            self.assertEqual(partial["status"], "recovered_partial")
            self.assertEqual(partial["cleanedCount"], 1)
            self.assertEqual(partial["dropped"], 2)
            self.assertTrue(bak_file.is_file())
            bak_file.unlink()

            # Newer schema version is strictly read-only (refuses overwrite & delete).
            newer_payload = (
                '{"schema_version":99,"created_at_ms":1,"cleaned_urls":[],'
                '"removed_folders":[],"removed_bookmarks":[]}\n'
            )
            undo_file.write_text(newer_payload, encoding="utf-8")
            newer = json.loads(
                run_probe(self.exe, "test_undo_newer_schema", str(undo_file))
            )
            self.assertEqual(newer["loadStatus"], "newer_schema")
            self.assertFalse(newer["canOverwrite"])
            self.assertEqual(newer["saveStatus"], "newer_schema")
            self.assertEqual(newer["delStatus"], "newer_schema")
            self.assertEqual(undo_file.read_text(encoding="utf-8"), newer_payload)

            # Oversize (> 10 MiB) undo file refused with kTooLarge.
            with undo_file.open("wb") as fh:
                fh.write(b" " * (10 * 1024 * 1024 + 32))
            oversize = json.loads(
                run_probe(self.exe, "test_undo_oversize", str(undo_file))
            )
            self.assertEqual(oversize["status"], "too_large")
            self.assertTrue(bak_file.is_file())


class WelcomeUiAndBuildGnContractTest(unittest.TestCase):
    def test_hygiene_pure_cpp20_and_patch_budget(self) -> None:
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)
        html_mdash = "&" + "mdash;"
        owned_files = (
            HYGIENE_H,
            HYGIENE_CC,
            BOOKMARKS_GN,
            WELCOME_H,
            WELCOME_CC,
            WELCOME_GN,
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

        # bookmarks/BUILD.gn must be pure C++20 source_set("bookmarks") with
        # ZERO //chrome/, //content/, or //base deps.
        gn_text = BOOKMARKS_GN.read_text(encoding="utf-8")
        gn_code = "\n".join(
            ln for ln in gn_text.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertIn('source_set("bookmarks")', gn_code)
        self.assertIn('"bookmark_hygiene.cc"', gn_code)
        self.assertIn('"bookmark_hygiene.h"', gn_code)
        for forbidden in ("//chrome/", "//content/", "//base"):
            self.assertNotIn(forbidden, gn_code)

        # bookmark_hygiene.{h,cc} must have zero Chromium/base or network deps.
        engine_src = HYGIENE_H.read_text(encoding="utf-8") + HYGIENE_CC.read_text(
            encoding="utf-8"
        )
        for forbidden in (
            '#include "base/',
            '#include "chrome/',
            '#include "content/',
            "SimpleURLLoader",
            "URLLoaderFactory",
        ):
            self.assertNotIn(forbidden, engine_src)

        # welcome/BUILD.gn depends on //components/boring/bookmarks.
        w_gn = WELCOME_GN.read_text(encoding="utf-8")
        self.assertIn('"//components/boring/bookmarks"', w_gn)

        # Zero patch budget regression.
        budget = patch_budget.analyze_patch_tree()
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])

    def test_gn_format_dry_run_clean(self) -> None:
        gn = find_gn()
        if not gn:
            self.skipTest("gn.exe not installed")
        for gn_file in (BOOKMARKS_GN, WELCOME_GN):
            with self.subTest(gn=gn_file.relative_to(CORE).as_posix()):
                done = subprocess.run(
                    [str(gn), "format", "--dry-run", str(gn_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed on {gn_file}:\n{done.stdout}\n{done.stderr}",
                )

    def test_welcome_ui_bookmark_hygiene_threading_and_otr_contracts(self) -> None:
        src = WELCOME_CC.read_text(encoding="utf-8")
        for req in (
            '#include "components/boring/bookmarks/bookmark_hygiene.h"',
            '#include "components/bookmarks/browser/bookmark_utils.h"',
            '"boringScanBookmarkHygiene"',
            '"boringApplyBookmarkHygiene"',
            '"boringUndoBookmarkHygiene"',
            "HandleScanBookmarkHygiene",
            "HandleApplyBookmarkHygiene",
            "HandleUndoBookmarkHygiene",
            "PersistHygieneUndoOffUiThread",
            "OnBookmarkHygieneUndoSaved",
            "LoadHygieneUndoOffUiThread",
            "OnBookmarkHygieneUndoLoaded",
            "CreateSequencedTaskRunner(",
            "base::MayBlock()",
            "model->loaded()",
            "model->SetURL(",
            "model->Remove(",
            "loadBookmarkHygieneScan",
            "loadBookmarkHygieneApply",
            "loadBookmarkHygieneUndo",
            'id="bookmark-hygiene"',
            'id="hygiene-scan"',
            'id="hygiene-apply"',
            'id="hygiene-undo"',
        ):
            self.assertIn(req, src, req)
        self.assertNotIn("innerHTML", src)

        # Ensure HandleApplyBookmarkHygiene persists undo off-UI BEFORE any
        # BookmarkModel SetURL/Remove call happens.
        apply_fn = src[
            src.index("void HandleApplyBookmarkHygiene(") : src.index(
                "void OnBookmarkHygieneUndoSaved("
            )
        ]
        self.assertIn("IsOffTheRecord()", apply_fn)
        self.assertIn("PersistHygieneUndoOffUiThread", apply_fn)
        self.assertNotIn("model->SetURL(", apply_fn)
        self.assertNotIn("model->Remove(", apply_fn)

        saved_fn = src[
            src.index("void OnBookmarkHygieneUndoSaved(") : src.index(
                "void HandleUndoBookmarkHygiene("
            )
        ]
        self.assertIn("if (save_status != BookmarkHygieneIoStatus::kOk)", saved_fn)
        self.assertLess(
            saved_fn.index("if (save_status != BookmarkHygieneIoStatus::kOk)"),
            saved_fn.index("model->SetURL("),
        )
        self.assertLess(
            saved_fn.index("model->SetURL("),
            saved_fn.index("model->Remove("),
        )

        # Ensure HandleUndoBookmarkHygiene loads undo snapshot strictly off UI thread.
        undo_fn = src[
            src.index("void HandleUndoBookmarkHygiene(") : src.index(
                "void OnBookmarkHygieneUndoLoaded("
            )
        ]
        self.assertIn("IsOffTheRecord()", undo_fn)
        self.assertIn("LoadHygieneUndoOffUiThread", undo_fn)
        self.assertNotIn("LoadBookmarkHygieneUndoFile", undo_fn)

    def test_welcome_ui_bookmark_hygiene_node_dom(self) -> None:
        if not page_checks.have_node():
            self.skipTest("node is not installed")
        src = WELCOME_CC.read_text(encoding="utf-8")
        js = page_checks.raw_string(src, "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        self.assertIsNone(page_checks.js_syntax_error(js))

        en_catalog = json.loads(
            (I18N_LOCALES_DIR / "en.json").read_text(encoding="utf-8")
        )
        en_welcome = {k: v for k, v in en_catalog.items() if k.startswith("welcome.")}

        harness = (
            f"""
const assert = require('node:assert/strict');
const sent = [];
function makeClassList(initial) {{
  const set = new Set(initial || []);
  return {{
    add(c) {{ set.add(c); }},
    remove(c) {{ set.delete(c); }},
    contains(c) {{ return set.has(c); }},
    toggle(c, force) {{
      if (force === undefined) {{
        if (set.has(c)) {{ set.delete(c); return false; }}
        set.add(c); return true;
      }}
      if (force) set.add(c); else set.delete(c);
      return !!force;
    }},
  }};
}}
function makeEl(tag, id, i18nKey, initialText) {{
  const attrs = i18nKey ? {{ 'data-i18n': i18nKey }} : {{}};
  return {{
    tagName: (tag || 'div').toUpperCase(),
    id: id || '',
    className: '',
    classList: makeClassList(),
    disabled: false,
    textContent: initialText || '',
    href: '',
    target: '',
    rel: '',
    children: [],
    listeners: {{}},
    getAttribute(k) {{ return attrs[k] || null; }},
    focus() {{}},
    appendChild(n) {{ this.children.push(n); return n; }},
    addEventListener(ev, fn) {{ (this.listeners[ev] ||= []).push(fn); }},
    click() {{ (this.listeners.click || []).forEach(fn => fn()); }},
  }};
}}
const byId = {{
  'no-bypass-on': makeEl('button', 'no-bypass-on'),
  'no-bypass-off': makeEl('div', 'no-bypass-off'),
  'no-bypass-done': makeEl('p', 'no-bypass-done'),
  'earlier-on': makeEl('button', 'earlier-on'),
  'earlier-off': makeEl('div', 'earlier-off'),
  'earlier-done': makeEl('p', 'earlier-done'),
  'start': makeEl('button', 'start'),
  'import-chromium': makeEl('button', 'import-chromium'),
  'import-other': makeEl('a', 'import-other'),
  'import-bookmarks-html': makeEl('button', 'import-bookmarks-html'),
  'bookmarks-html-status': makeEl('p', 'bookmarks-html-status'),
  'open-password-manager': makeEl('button', 'open-password-manager'),
  'scan-extensions': makeEl('button', 'scan-extensions'),
  'ext-status': makeEl('p', 'ext-status'),
  'ext-list': makeEl('ul', 'ext-list'),
  'hygiene-scan': makeEl('button', 'hygiene-scan'),
  'hygiene-apply': makeEl('button', 'hygiene-apply'),
  'hygiene-undo': makeEl('button', 'hygiene-undo'),
  'hygiene-status': makeEl('p', 'hygiene-status'),
  'hygiene-summary': makeEl('div', 'hygiene-summary'),
  'hygiene-actions': makeEl('div', 'hygiene-actions'),
  'hygiene-preview': makeEl('ul', 'hygiene-preview'),
}};
global.chrome = {{ send(msg, args) {{ sent.push([msg, args || []]); }} }};
global.location = {{ href: '' }};
global.document = {{
  getElementById: id => byId[id] || null,
  createElement: tag => makeEl(tag),
  querySelector: () => null,
  querySelectorAll: () => [],
  body: makeEl('body'),
  activeElement: null,
}};
global.window = {{ BORING_I18N: {json.dumps(en_welcome)} }};
"""
            + js
            + r"""
// 1. Scan click sends boringScanBookmarkHygiene.
byId['hygiene-scan'].click();
assert.equal(byId['hygiene-scan'].disabled, true);
assert.ok(sent.some(s => s[0] === 'boringScanBookmarkHygiene'));

// 2. Dry-run scan result renders pills + XSS-safe textContent preview items.
window.loadBookmarkHygieneScan({
  ok: true,
  offTheRecord: false,
  hasUndo: false,
  urlsToClean: 2,
  duplicatesToRemove: 3,
  emptyFoldersToRemove: 1,
  insecureHttpCount: 1,
  hasChanges: true,
  previewItems: [
    {
      kind: 'clean_url',
      title: '<img src=x onerror=alert(1)>',
      before: 'https://a.invalid/?utm_source=1',
      after: 'https://a.invalid/',
    },
    {
      kind: 'remove_duplicate',
      title: 'Dup',
      before: 'https://a.invalid/',
      after: '',
    },
  ],
});
assert.equal(byId['hygiene-scan'].disabled, false);
assert.equal(byId['hygiene-apply'].classList.contains('hidden'), false);
assert.equal(byId['hygiene-undo'].classList.contains('hidden'), true);
assert.equal(byId['hygiene-summary'].children.length, 4);
assert.equal(byId['hygiene-preview'].children.length, 2);
assert.equal(
    byId['hygiene-preview'].children[0].children[0].children[0].textContent,
    '<img src=x onerror=alert(1)>');

// 3. Apply click sends boringApplyBookmarkHygiene and callback enables Undo.
byId['hygiene-apply'].click();
assert.ok(sent.some(s => s[0] === 'boringApplyBookmarkHygiene'));
window.loadBookmarkHygieneApply({
  ok: true,
  offTheRecord: false,
  hasUndo: true,
  cleanedUrls: 2,
  removedDuplicates: 3,
  removedEmptyFolders: 1,
});
assert.equal(byId['hygiene-status'].className, 'done');
assert.ok(byId['hygiene-status'].textContent.includes('2 URLs cleaned'));
assert.equal(byId['hygiene-undo'].classList.contains('hidden'), false);

// 4. Undo click sends boringUndoBookmarkHygiene and callback reports restore.
byId['hygiene-undo'].click();
assert.ok(sent.some(s => s[0] === 'boringUndoBookmarkHygiene'));
window.loadBookmarkHygieneUndo({
  ok: true,
  offTheRecord: false,
  hasUndo: false,
  restoredUrls: 2,
  restoredBookmarks: 3,
  restoredFolders: 1,
});
assert.equal(byId['hygiene-status'].className, 'done');
assert.ok(byId['hygiene-status'].textContent.includes('Restored 2 URLs'));
assert.equal(byId['hygiene-undo'].classList.contains('hidden'), true);

// 5. OTR disables all hygiene controls and hides mutating actions.
window.loadWelcome({
  chromium: false,
  firefox: false,
  offTheRecord: true,
  hasBookmarkHygieneUndo: false,
  'no-bypass': false,
  earlier: false,
});
assert.equal(byId['hygiene-scan'].disabled, true);
assert.equal(byId['hygiene-apply'].disabled, true);
assert.equal(byId['hygiene-undo'].disabled, true);
assert.ok(byId['hygiene-status'].textContent.includes('regular window'));

console.log('WELCOME_W23E_DOM_OK');
"""
        )
        done = subprocess.run(
            ["node", "-e", harness],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("WELCOME_W23E_DOM_OK", done.stdout)


class Wave23FuzzerAndChromiumCompileTest(unittest.TestCase):
    def test_fuzz_bookmark_hygiene_standalone_and_libfuzzer_syntax(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w23e_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_bookmark_hygiene.exe"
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
                str(HYGIENE_CC),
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
                [str(out_exe), "--iters=600"],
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
            self.assertIn("fuzz_bookmark_hygiene: OK", ran.stdout)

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

    def test_chromium_159_clang_cl_zs_wx_on_hygiene_and_welcome(self) -> None:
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
                HYGIENE_CC,
                "obj/components/boring/search/search/search_engines.obj",
            ),
            (
                WELCOME_CC,
                "obj/components/boring/welcome/welcome/welcome_ui.obj",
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
                cmd.insert(1, f"-I{CORE.resolve().as_posix()}")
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
