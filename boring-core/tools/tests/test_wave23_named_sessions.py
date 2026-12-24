#!/usr/bin/env python3
r"""Wave 23F tests: Named Session Snapshots & Multi-Window Session Manager.

Compiles and executes real production C++20 sources directly:
  - components/boring/session_guard/named_sessions_store.{h,cc}
  - components/boring/session_guard/session_snapshot.{h,cc}
  - components/boring/command_palette/command_palette_model.{h,cc}

Also verifies:
  - Strict bounds (<= 64 sessions, <= 16 windows/session, <= 512 tabs/session,
    <= 128-byte names, <= 4 MiB file cap), HTTP(S)-only URL sanitization,
    userinfo credential stripping, zero OTR/incognito retention, atomic disk
    persistence, .corrupt.bak quarantine, partial recovery, kNewerSchemaVersion
    read-only protection, and Markdown export escaping.
  - Command Palette Save/Restore/Delete named session entries, typed
    `> save session <name>` dynamic command parsing, OTR gating, and full
    preservation of Wave 20/22 Command Palette v2 behavior.
  - `fuzz_named_sessions.cc` standalone (`/W3 /WX`, >= 500 iters) AND libFuzzer
    (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  - `gn format --dry-run` on `session_guard/BUILD.gn` and
    `command_palette/BUILD.gn`.
  - Chromium Views & Bridge contracts in `boring_command_palette_popup.{h,cc}`
    and `boring_session_recovery_bridge.{h,cc}` (GlobalBrowserCollection
    TYPE_NORMAL capture excluding TYPE_DEVTOOLS/TYPE_POPUP/TYPE_APP_POPUP and
    OTR/Guest, MayBlock SequencedTaskRunner off-UI I/O with WeakPtr +
    alive_guard_, opener_suppressed multi-window restore with HTTP(S) re-check,
    active tab restoration, bounded tab count, and strict OTR/Guest refusal).
  - Read-only Chromium 159 `clang-cl /Zs /WX` on `named_sessions_store.cc`,
    `command_palette_model.cc`, `boring_command_palette_popup.cc`, and
    `boring_session_recovery_bridge.cc`.
  - Hygiene: zero em dashes, zero BOMs, zero zero-byte files, zero forbidden
    word, zero Chromium patches added, check_connections clean.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_named_sessions.py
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
SESSION_DIR = BORING / "session_guard"
PALETTE_DIR = BORING / "command_palette"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
FUZZ_DIR = TOOLS / "fuzz"

NAMED_H = SESSION_DIR / "named_sessions_store.h"
NAMED_CC = SESSION_DIR / "named_sessions_store.cc"
SNAPSHOT_CC = SESSION_DIR / "session_snapshot.cc"
SESSION_GN = SESSION_DIR / "BUILD.gn"

MODEL_H = PALETTE_DIR / "command_palette_model.h"
MODEL_CC = PALETTE_DIR / "command_palette_model.cc"
PALETTE_GN = PALETTE_DIR / "BUILD.gn"

POPUP_H = VIEWS_BORING / "boring_command_palette_popup.h"
POPUP_CC = VIEWS_BORING / "boring_command_palette_popup.cc"
BRIDGE_H = VIEWS_BORING / "boring_session_recovery_bridge.h"
BRIDGE_CC = VIEWS_BORING / "boring_session_recovery_bridge.cc"

FUZZ_CC = FUZZ_DIR / "fuzz_named_sessions.cc"
THIS_TEST = Path(__file__).resolve()

OWNED_FILES = (
    NAMED_H,
    NAMED_CC,
    SESSION_GN,
    MODEL_H,
    MODEL_CC,
    PALETTE_GN,
    POPUP_H,
    POPUP_CC,
    BRIDGE_H,
    BRIDGE_CC,
    FUZZ_CC,
    THIS_TEST,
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
    Path(r"E:\ung-159-58\build\src\out\Default\gn.exe"),
    CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
)

for p in (str(TESTS), str(TOOLS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


def temp_root() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    for cand in CHROMIUM_159_GN_CANDIDATES:
        if cand.is_file():
            return cand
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
        tmp_path = probe_dir / f"{name}_{digest}_{os.getpid()}.tmp"
        tmp_path.write_text(source, encoding="utf-8", newline="\n")
        try:
            tmp_path.replace(probe_path)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            if not probe_path.is_file():
                raise
    return probe_path


WAVE23F_PROBE_SRC = r"""
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/session_guard/named_sessions_store.h"

namespace cp = boring::command_palette;
namespace sg = boring::session_guard;

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

sg::SessionSnapshot MakeSampleSnapshot(std::string_view url_a,
                                       std::string_view url_b) {
  sg::SessionSnapshot snap;
  snap.schema_version = sg::kSnapshotSchemaVersion;
  snap.snapshot_seq = 1;
  snap.captured_at_ms = 1766500000000LL;
  snap.active_window_index = 1;

  sg::SessionWindow w1;
  w1.window_id = 10;
  w1.active_tab_index = 1;
  w1.tabs.push_back({.url = std::string(url_a),
                     .title = "Docs Home",
                     .pinned = true,
                     .last_active_ms = 1766500000000LL});
  w1.tabs.push_back({.url = std::string(url_b),
                     .title = "Issue Tracker [v2](beta)",
                     .pinned = false,
                     .last_active_ms = 1766500001000LL});

  sg::SessionWindow w2;
  w2.window_id = 20;
  w2.active_tab_index = 0;
  w2.tabs.push_back({.url = "https://news.example.invalid/tech",
                     .title = "Tech News",
                     .pinned = false,
                     .last_active_ms = 1766500002000LL});

  snap.windows.push_back(std::move(w1));
  snap.windows.push_back(std::move(w2));
  return snap;
}

void TestStoreCrudPersistenceAndSanitization(const std::string& profile_dir) {
  const std::string expected_path = sg::NamedSessionsPathUtf8(profile_dir);
  CHECK(expected_path.ends_with("boring_named_sessions.json"));

  sg::NamedSessionsStore store(profile_dir, /*is_off_the_record=*/false);
  const auto init_load = store.Load();
  CHECK(init_load.status == sg::NamedSessionsStatus::kNotFound);
  CHECK(store.empty());

  // Snapshot with mixed valid HTTP(S), userinfo credentials, forbidden schemes,
  // and an Incognito/OTR window that MUST be stripped.
  sg::SessionSnapshot dirty = MakeSampleSnapshot(
      "https://alice:hunter2@docs.example.invalid:443/guide",
      "http://example.invalid:80/issues?id=7");
  dirty.windows[0].tabs.push_back({.url = "javascript:alert(1)", .title = "XSS"});
  dirty.windows[0].tabs.push_back({.url = "data:text/html,hi", .title = "Data"});
  dirty.windows[0].tabs.push_back({.url = "file:///C:/secret.txt", .title = "File"});
  dirty.windows[0].tabs.push_back({.url = "chrome://settings", .title = "Chrome"});
  dirty.windows[0].tabs.push_back({.url = "boring://protection", .title = "Boring"});

  sg::SessionWindow otr_win;
  otr_win.window_id = 99;
  otr_win.is_incognito = true;
  otr_win.tabs.push_back(
      {.url = "https://private.example.invalid/secret", .title = "Private"});
  dirty.windows.push_back(std::move(otr_win));

  // Reject empty or control-only name.
  const auto bad_name = store.SaveSession("  \t\r\n  ", dirty, 1000);
  CHECK(bad_name.status == sg::NamedSessionsStatus::kInvalidArgument);

  // Reject snapshot containing only OTR/unsafe tabs.
  sg::SessionSnapshot only_bad;
  sg::SessionWindow bad_w;
  bad_w.window_id = 1;
  bad_w.is_incognito = true;
  bad_w.tabs.push_back({.url = "https://secret.example.invalid/"});
  only_bad.windows.push_back(std::move(bad_w));
  sg::SessionWindow unsafe_w;
  unsafe_w.window_id = 2;
  unsafe_w.tabs.push_back({.url = "javascript:void(0)"});
  unsafe_w.tabs.push_back({.url = "file:///etc/passwd"});
  unsafe_w.tabs.push_back({.url = "chrome://flags"});
  only_bad.windows.push_back(std::move(unsafe_w));
  const auto empty_res = store.SaveSession("ShouldFail", only_bad, 1000);
  CHECK(empty_res.status == sg::NamedSessionsStatus::kEmptySnapshot);

  // Save valid session with credentialed URL in name too -> redacted!
  const auto saved1 = store.SaveSession(
      "Work Sprint", dirty, 1766500000000LL, /*persist_to_disk=*/true);
  CHECK(saved1.ok());
  CHECK(saved1.session.has_value());
  CHECK(saved1.session->WindowCount() == 2u);
  CHECK(saved1.session->TabCount() == 3u);
  CHECK(saved1.session->snapshot.windows[0].tabs[0].url ==
        "https://docs.example.invalid/guide");
  CHECK(saved1.session->snapshot.windows[0].tabs[1].url ==
        "http://example.invalid/issues?id=7");
  std::string err;
  CHECK(store.CheckInvariants(&err));

  // Verify raw JSON on disk has zero credentials, zero OTR, zero forbidden URLs,
  // and zero leftover temp files in the profile directory.
  std::filesystem::path dir_path(
      std::u8string_view(reinterpret_cast<const char8_t*>(profile_dir.data()),
                         profile_dir.size()));
  size_t file_count = 0;
  for (const auto& entry : std::filesystem::directory_iterator(dir_path)) {
    ++file_count;
    CHECK(entry.path().filename().string() == "boring_named_sessions.json");
  }
  CHECK(file_count == 1u);

  {
    std::ifstream in(dir_path / "boring_named_sessions.json", std::ios::binary);
    std::string raw((std::istreambuf_iterator<char>(in)),
                    std::istreambuf_iterator<char>());
    CHECK(raw.find("hunter2") == std::string::npos);
    CHECK(raw.find("alice:") == std::string::npos);
    CHECK(raw.find("private.example.invalid") == std::string::npos);
    CHECK(raw.find("javascript:") == std::string::npos);
    CHECK(raw.find("file:///") == std::string::npos);
    CHECK(raw.find("chrome://") == std::string::npos);
    CHECK(raw.find("\"schema_version\":1") != std::string::npos);
  }

  // Reload from disk in a fresh store and verify exact round-trip.
  sg::NamedSessionsStore reloaded(profile_dir, /*is_off_the_record=*/false);
  const auto load_res = reloaded.Load();
  CHECK(load_res.ok());
  CHECK(load_res.sessions.size() == 1u);
  CHECK(load_res.sessions[0] == *saved1.session);

  // FindSession by exact ID and case-insensitive name.
  CHECK(reloaded.FindSession(saved1.session->id).has_value());
  CHECK(reloaded.FindSession("work sprint").has_value());
  CHECK(!reloaded.FindSession("nonexistent").has_value());

  // RenameSession and verify persistence + duplicate collision rejection.
  const auto saved2 = reloaded.SaveSession(
      "Research", MakeSampleSnapshot("https://a.example.invalid/",
                                     "https://b.example.invalid/"),
      1766500100000LL);
  CHECK(saved2.ok());
  CHECK(reloaded.ListSessions().size() == 2u);
  // Most recently updated first.
  CHECK(reloaded.ListSessions()[0].name == "Research");
  CHECK(reloaded.ListSessions()[1].name == "Work Sprint");

  const auto dup_rename =
      reloaded.RenameSession(saved1.session->id, "RESEARCH", 1766500200000LL);
  CHECK(dup_rename.status == sg::NamedSessionsStatus::kInvalidArgument);

  const auto ok_rename = reloaded.RenameSession(
      saved1.session->id, "Q4 Architecture", 1766500200000LL);
  CHECK(ok_rename.ok());
  CHECK(ok_rename.session->name == "Q4 Architecture");
  CHECK(reloaded.FindSession("q4 architecture").has_value());
  CHECK(!reloaded.FindSession("Work Sprint").has_value());

  // ExportSessionMarkdown escapes titles & excludes OTR/unsafe URLs.
  const std::string md = sg::ExportSessionMarkdown(*ok_rename.session);
  CHECK(md.find("# Q4 Architecture") != std::string::npos);
  CHECK(md.find("Windows: 2 | Tabs: 3") != std::string::npos);
  CHECK(md.find("## Window 1") != std::string::npos);
  CHECK(md.find("## Window 2 (active)") != std::string::npos);
  CHECK(md.find("[Docs Home](https://docs.example.invalid/guide) [pinned]") !=
        std::string::npos);
  CHECK(md.find("[Issue Tracker \\[v2\\]\\(beta\\)](http://example.invalid/issues?id=7) [active]") !=
        std::string::npos);
  CHECK(md.find("hunter2") == std::string::npos);
  CHECK(md.find("javascript:") == std::string::npos);

  // DeleteSession removes target and persists.
  CHECK(reloaded.DeleteSession(saved2.session->id) ==
        sg::NamedSessionsStatus::kOk);
  CHECK(reloaded.DeleteSession(saved2.session->id) ==
        sg::NamedSessionsStatus::kNotFound);
  CHECK(reloaded.ListSessions().size() == 1u);

  // Strict OTR guard: ZERO disk reads/writes, ZERO exposure of regular sessions!
  sg::NamedSessionsStore otr_store(profile_dir, /*is_off_the_record=*/true);
  const auto otr_load = otr_store.Load();
  CHECK(otr_load.status == sg::NamedSessionsStatus::kOffTheRecordRefused);
  CHECK(otr_load.sessions.empty());
  CHECK(otr_store.ListSessions().empty());
  CHECK(!otr_store.FindSession("Q4 Architecture").has_value());
  CHECK(!otr_store.FindSession(saved1.session->id).has_value());
  CHECK(otr_store.SaveSession("OTR Leak", dirty, 1766500300000LL).status ==
        sg::NamedSessionsStatus::kOffTheRecordRefused);
  CHECK(otr_store.RenameSession(saved1.session->id, "Hacked", 1766500300000LL)
            .status == sg::NamedSessionsStatus::kOffTheRecordRefused);
  CHECK(otr_store.DeleteSession(saved1.session->id) ==
        sg::NamedSessionsStatus::kOffTheRecordRefused);
  CHECK(otr_store.Persist() == sg::NamedSessionsStatus::kOffTheRecordRefused);

  // Regular profile session untouched by OTR calls.
  sg::NamedSessionsStore verify_regular(profile_dir, false);
  CHECK(verify_regular.Load().ok());
  CHECK(verify_regular.ListSessions().size() == 1u);
  CHECK(verify_regular.ListSessions()[0].name == "Q4 Architecture");
}

void TestStrictBoundsCorruptQuarantineAndNewerSchema(
    const std::string& base_dir) {
  std::filesystem::path root(
      std::u8string_view(reinterpret_cast<const char8_t*>(base_dir.data()),
                         base_dir.size()));

  // 1. Bounds: >16 windows clamped to 16, >512 tabs clamped to 512, >128-byte
  //    name truncated safely at UTF-8 boundary, and 65th session rejected.
  {
    sg::SessionSnapshot huge;
    for (uint64_t w = 1; w <= 22; ++w) {
      sg::SessionWindow win;
      win.window_id = w;
      for (int t = 0; t < 40; ++t) {
        win.tabs.push_back(
            {.url = "https://w" + std::to_string(w) + ".example.invalid/t" +
                    std::to_string(t),
             .title = "Tab " + std::to_string(t)});
      }
      huge.windows.push_back(std::move(win));
    }
    const sg::SessionSnapshot bounded = sg::SanitizeNamedSessionSnapshot(huge);
    CHECK(bounded.windows.size() <= sg::kMaxNamedSessionWindows);
    CHECK(bounded.TotalTabCount() == sg::kMaxNamedSessionTabs);
    CHECK(bounded.CheckInvariants());

    // 20 single-tab windows -> clamped strictly to 16 windows.
    sg::SessionSnapshot many_wins;
    for (uint64_t w = 1; w <= 20; ++w) {
      sg::SessionWindow win;
      win.window_id = w;
      win.tabs.push_back({.url = "https://win.example.invalid/" +
                                 std::to_string(w)});
      many_wins.windows.push_back(std::move(win));
    }
    const sg::SessionSnapshot bounded_wins =
        sg::SanitizeNamedSessionSnapshot(many_wins);
    CHECK(bounded_wins.windows.size() == sg::kMaxNamedSessionWindows);

    // 128-byte name cap with multi-byte UTF-8 safety.
    std::string long_utf8;
    for (int i = 0; i < 60; ++i) {
      long_utf8 += "\xE2\x9C\x93";  // 3-byte UTF-8 checkmark
    }
    const std::string clean_utf8 = sg::SanitizeNamedSessionName(long_utf8);
    CHECK(clean_utf8.size() <= sg::kMaxNamedSessionNameBytes);
    CHECK(clean_utf8.size() % 3 == 0);

    // 64 session capacity cap (65th rejected, updating existing still allowed).
    sg::NamedSessionsStore cap_store("", false);
    const sg::SessionSnapshot small = MakeSampleSnapshot(
        "https://one.example.invalid/", "https://two.example.invalid/");
    for (size_t i = 0; i < sg::kMaxNamedSessions; ++i) {
      const auto r = cap_store.SaveSession(
          "Session " + std::to_string(i), small, 1000 + static_cast<int64_t>(i),
          /*persist_to_disk=*/false);
      CHECK(r.ok());
    }
    CHECK(cap_store.size() == sg::kMaxNamedSessions);
    const auto overflow = cap_store.SaveSession(
        "Session Overflow", small, 9999, /*persist_to_disk=*/false);
    CHECK(overflow.status == sg::NamedSessionsStatus::kCapacityExceeded);
    const auto update_ok = cap_store.SaveSession(
        "Session 0", small, 9999, /*persist_to_disk=*/false);
    CHECK(update_ok.ok());
  }

  // 2. Corrupt JSON -> .corrupt.bak quarantine in regular mode, NEVER in OTR!
  {
    const std::filesystem::path corrupt_dir = root / "corrupt_case";
    std::filesystem::create_directories(corrupt_dir);
    const std::filesystem::path json_file =
        corrupt_dir / "boring_named_sessions.json";
    {
      std::ofstream out(json_file, std::ios::binary);
      out << "{broken json truncated";
    }
    const std::u8string u8 = corrupt_dir.u8string();
    const std::string dir_utf8(reinterpret_cast<const char*>(u8.data()),
                               u8.size());

    // OTR load on corrupt file must NOT create .corrupt.bak.
    sg::NamedSessionsStore otr(dir_utf8, /*is_off_the_record=*/true);
    const auto otr_res = otr.Load();
    CHECK(otr_res.status == sg::NamedSessionsStatus::kOffTheRecordRefused);
    CHECK(!std::filesystem::exists(
        corrupt_dir / "boring_named_sessions.json.corrupt.bak"));

    // Regular load quarantines to .corrupt.bak.
    sg::NamedSessionsStore reg(dir_utf8, /*is_off_the_record=*/false);
    const auto reg_res = reg.Load();
    CHECK(reg_res.status == sg::NamedSessionsStatus::kCorrupt);
    CHECK(std::filesystem::exists(
        corrupt_dir / "boring_named_sessions.json.corrupt.bak"));
    CHECK(!reg_res.corrupt_backup_path.empty());
  }

  // 3. Oversized (> 4 MiB) file rejected and quarantined.
  {
    const std::filesystem::path big_dir = root / "oversize_case";
    std::filesystem::create_directories(big_dir);
    const std::filesystem::path json_file =
        big_dir / "boring_named_sessions.json";
    {
      std::ofstream out(json_file, std::ios::binary);
      const std::string chunk(65536, ' ');
      for (size_t written = 0; written <= sg::kMaxNamedSessionsFileBytes;
           written += chunk.size()) {
        out << chunk;
      }
    }
    const std::u8string u8 = big_dir.u8string();
    const std::string dir_utf8(reinterpret_cast<const char*>(u8.data()),
                               u8.size());
    sg::NamedSessionsStore reg(dir_utf8, false);
    const auto res = reg.Load();
    CHECK(res.status == sg::NamedSessionsStatus::kCorrupt);
    CHECK(std::filesystem::exists(
        big_dir / "boring_named_sessions.json.corrupt.bak"));
  }

  // 4. Strict kNewerSchemaVersion refusal (never clobber newer schema!).
  {
    const std::filesystem::path newer_dir = root / "newer_schema_case";
    std::filesystem::create_directories(newer_dir);
    const std::filesystem::path json_file =
        newer_dir / "boring_named_sessions.json";
    const std::string future_payload =
        "{\"schema_version\":99,\"sessions\":[],\"future_field\":true}\n";
    {
      std::ofstream out(json_file, std::ios::binary);
      out << future_payload;
    }
    const std::u8string u8 = newer_dir.u8string();
    const std::string dir_utf8(reinterpret_cast<const char*>(u8.data()),
                               u8.size());

    sg::NamedSessionsStore reg(dir_utf8, false);
    const auto loaded = reg.Load();
    CHECK(loaded.status == sg::NamedSessionsStatus::kNewerSchemaVersion);
    CHECK(!loaded.can_safely_overwrite());
    CHECK(!reg.can_safely_overwrite());
    CHECK(!std::filesystem::exists(
        newer_dir / "boring_named_sessions.json.corrupt.bak"));

    const auto snap = MakeSampleSnapshot("https://ok.example.invalid/",
                                         "https://ok2.example.invalid/");
    CHECK(reg.SaveSession("TryOverwrite", snap, 1000).status ==
          sg::NamedSessionsStatus::kNewerSchemaVersion);
    CHECK(reg.empty());

    // Even a fresh store that never called Load() must inspect disk and refuse!
    sg::NamedSessionsStore fresh(dir_utf8, false);
    CHECK(fresh.SaveSession("BlindOverwrite", snap, 1000).status ==
          sg::NamedSessionsStatus::kNewerSchemaVersion);
    CHECK(fresh.empty());

    // Disk file must remain byte-for-byte identical.
    std::ifstream in(json_file, std::ios::binary);
    std::string after((std::istreambuf_iterator<char>(in)),
                      std::istreambuf_iterator<char>());
    CHECK(after == future_payload);
  }

  // 5. 4 MiB serialized capacity boundary: compact 64x512 JSON expanding past
  //    4 MiB sets truncated=true (strict prefix + 2nd-pass idempotency), and
  //    SaveSession/Persist fails with kCapacityExceeded without silently
  //    dropping existing sessions!
  {
    std::string compact = "{\"schema_version\":1,\"sessions\":[";
    for (size_t s = 0; s < sg::kMaxNamedSessions; ++s) {
      if (s > 0) compact += ",";
      compact += "{\"name\":\"S" + std::to_string(s) + "\",\"snapshot\":{\"windows\":[{\"tabs\":[";
      for (size_t t = 0; t < sg::kMaxNamedSessionTabs; ++t) {
        if (t > 0) compact += ",";
        compact += "{\"url\":\"https://a.invalid/" + std::to_string(t) + "\"}";
      }
      compact += "]}]}}";
    }
    compact += "]}";
    CHECK(compact.size() < sg::kMaxNamedSessionsFileBytes);

    const auto parsed = sg::ParseNamedSessionsJson(compact);
    CHECK(parsed.has_usable_data());
    CHECK(parsed.sessions.size() == sg::kMaxNamedSessions);

    bool truncated = false;
    const std::string canonical =
        sg::SerializeNamedSessions(parsed.sessions, &truncated);
    CHECK(truncated);
    CHECK(canonical.size() <= sg::kMaxNamedSessionsFileBytes);

    const auto reparsed = sg::ParseNamedSessionsJson(canonical);
    CHECK(reparsed.ok());
    CHECK(reparsed.sessions.size() < parsed.sessions.size());
    bool second_truncated = false;
    const std::string second_canonical =
        sg::SerializeNamedSessions(reparsed.sessions, &second_truncated);
    CHECK(!second_truncated);
    CHECK(second_canonical == canonical);

    // SaveSession / Persist hitting 4 MiB cap returns kCapacityExceeded and
    // rolls back without silently dropping existing sessions!
    const std::filesystem::path cap4m_dir = root / "cap4m_case";
    std::filesystem::create_directories(cap4m_dir);
    const std::u8string u8 = cap4m_dir.u8string();
    const std::string dir_utf8(reinterpret_cast<const char*>(u8.data()),
                               u8.size());
    sg::NamedSessionsStore cap4m_store(dir_utf8, false);
    sg::SessionSnapshot fat_snap;
    sg::SessionWindow fat_win;
    fat_win.window_id = 1;
    const std::string long_path(2500, 'x');
    for (int t = 0; t < 200; ++t) {
      fat_win.tabs.push_back(
          {.url = "https://big.example.invalid/" + std::to_string(t) + "/" +
                  long_path,
           .title = "Heavy Tab " + std::to_string(t)});
    }
    fat_snap.windows.push_back(std::move(fat_win));

    size_t saved_ok = 0;
    bool hit_4mib_cap = false;
    for (int s = 0; s < 20; ++s) {
      const auto r = cap4m_store.SaveSession(
          "Heavy " + std::to_string(s), fat_snap, 10000 + s,
          /*persist_to_disk=*/true);
      if (r.ok()) {
        ++saved_ok;
      } else if (r.status == sg::NamedSessionsStatus::kCapacityExceeded) {
        hit_4mib_cap = true;
        break;
      } else {
        CHECK(false);
        break;
      }
    }
    CHECK(hit_4mib_cap);
    CHECK(saved_ok > 0u);
    CHECK(cap4m_store.size() == saved_ok);
    sg::NamedSessionsStore cap4m_reload(dir_utf8, false);
    CHECK(cap4m_reload.Load().ok());
    CHECK(cap4m_reload.size() == saved_ok);
  }

  // 6. SaveSessionToDiskAtomic / DeleteSessionFromDiskAtomic abort on kIoError
  //    (e.g., non-regular directory at target path) without wiping data, and
  //    GetOrInitSharedNamedSessionsRunnerSlot returns one singleton address.
  {
    const std::filesystem::path ioerr_dir = root / "ioerr_case";
    std::filesystem::create_directories(
        ioerr_dir / "boring_named_sessions.json");
    const std::u8string u8 = ioerr_dir.u8string();
    const std::string dir_utf8(reinterpret_cast<const char*>(u8.data()),
                               u8.size());
    const auto snap = MakeSampleSnapshot("https://ok.example.invalid/",
                                         "https://ok2.example.invalid/");
    const auto save_err = sg::SaveSessionToDiskAtomic(
        dir_utf8, "ShouldAbort", snap, 5000, /*is_off_the_record=*/false);
    CHECK(save_err.status == sg::NamedSessionsStatus::kIoError);
    CHECK(sg::DeleteSessionFromDiskAtomic(
              dir_utf8, "sess_1", /*is_off_the_record=*/false) ==
          sg::NamedSessionsStatus::kIoError);
    CHECK(sg::SaveSessionToDiskAtomic(
              dir_utf8, "OTR", snap, 5000, /*is_off_the_record=*/true)
              .status == sg::NamedSessionsStatus::kOffTheRecordRefused);

    static int dummy_token = 42;
    auto factory = []() -> void* { return &dummy_token; };
    void* p1 = sg::GetOrInitSharedNamedSessionsRunnerSlot(factory);
    void* p2 = sg::GetOrInitSharedNamedSessionsRunnerSlot(factory);
    CHECK(p1 == &dummy_token && p2 == &dummy_token);
  }
}

void TestCommandPaletteNamedSessionsIntegration() {
  // 1. Preserve Wave 20/22 22-action catalog invariant.
  CHECK(cp::BuiltinActionCatalog().size() == 22u);

  // 2. ParseSaveSessionCommandName edge cases.
  CHECK(cp::ParseSaveSessionCommandName("> save session Q4 Launch") ==
        std::optional<std::string>("Q4 Launch"));
  CHECK(cp::ParseSaveSessionCommandName("save session Deep Work") ==
        std::optional<std::string>("Deep Work"));
  CHECK(!cp::ParseSaveSessionCommandName("> save session").has_value());
  CHECK(!cp::ParseSaveSessionCommandName("> save session   ").has_value());
  const auto cred_name = cp::ParseSaveSessionCommandName(
      "> save session https://bob:pw99@secret.example.invalid/x");
  CHECK(cred_name.has_value());
  CHECK(cred_name->find("pw99") == std::string::npos);
  CHECK(cred_name->find("bob:") == std::string::npos);

  // 3. Regular profile model: Save action + Restore/Delete named session rows.
  cp::CommandPaletteModel model;
  model.AddBuiltInActions();
  CHECK(model.AddSaveSessionAction(/*is_off_the_record=*/false));

  sg::NamedSession s1;
  s1.id = "sess_research";
  s1.name = "Research";
  s1.created_at_ms = 5000;
  s1.updated_at_ms = 6000;
  s1.snapshot = MakeSampleSnapshot("https://a.example.invalid/",
                                   "https://b.example.invalid/");
  CHECK(model.AddNamedSession(s1, /*is_off_the_record=*/false) == 2u);

  const cp::PaletteItem* restore_item =
      model.FindById("session:restore:sess_research");
  const cp::PaletteItem* delete_item =
      model.FindById("session:delete:sess_research");
  CHECK(restore_item != nullptr);
  CHECK(delete_item != nullptr);
  CHECK(restore_item->title == "Restore session: Research (2 windows, 3 tabs)");
  CHECK(delete_item->title == "Delete session: Research");
  CHECK(cp::CategoryLabel(restore_item->kind) == "Session");
  CHECK(cp::ItemKindToString(restore_item->kind) == "session_restore");
  CHECK(cp::ItemKindToString(delete_item->kind) == "session_delete");

  // Search default save action.
  const cp::SearchResponse save_default = model.Search("> save session");
  CHECK(!save_default.results.empty());
  CHECK(save_default.results[0].item.kind == cp::ItemKind::kSessionSave);
  CHECK(save_default.results[0].item.title ==
        "Save current session as snapshot...");
  CHECK(save_default.results[0].item.target_id.empty());

  // Dynamic typed save name `> save session Alpha Release`.
  const cp::SearchResponse save_typed =
      model.Search("> save session Alpha Release");
  CHECK(!save_typed.results.empty());
  CHECK(save_typed.results[0].item.kind == cp::ItemKind::kSessionSave);
  CHECK(save_typed.results[0].item.target_id == "Alpha Release");
  CHECK(save_typed.results[0].item.title ==
        "Save current session as \"Alpha Release\"");

  // Search saved session for restore & delete.
  const cp::SearchResponse r_restore = model.Search("restore research");
  CHECK(!r_restore.results.empty());
  CHECK(r_restore.results[0].item.kind == cp::ItemKind::kSessionRestore);
  CHECK(r_restore.results[0].item.target_id == "sess_research");

  const cp::SearchResponse r_delete = model.Search("delete session research");
  CHECK(!r_delete.results.empty());
  CHECK(r_delete.results[0].item.kind == cp::ItemKind::kSessionDelete);
  CHECK(r_delete.results[0].item.target_id == "sess_research");

  std::string inv_err;
  CHECK(model.CheckInvariants(&inv_err));

  // 4. OTR model: save action & saved sessions strictly gated off!
  cp::CommandPaletteModel otr_model;
  otr_model.AddBuiltInActions();
  CHECK(!otr_model.AddSaveSessionAction(/*is_off_the_record=*/true));
  CHECK(otr_model.AddNamedSession(s1, /*is_off_the_record=*/true) == 0u);
  const std::vector<sg::NamedSession> vec = {s1};
  CHECK(otr_model.ReplaceSavedSessions(vec, /*is_off_the_record=*/true) == 0u);
  const cp::SearchResponse otr_save_q =
      otr_model.Search("> save session Secret");
  for (const cp::SearchResult& r : otr_save_q.results) {
    CHECK(r.item.kind != cp::ItemKind::kSessionSave);
    CHECK(r.item.kind != cp::ItemKind::kSessionRestore);
    CHECK(r.item.kind != cp::ItemKind::kSessionDelete);
  }
  CHECK(otr_model.CheckInvariants(&inv_err));
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 3) {
    std::cerr << "Usage: probe <profile_dir> <edge_dir>\n";
    return 2;
  }
  TestStoreCrudPersistenceAndSanitization(argv[1]);
  TestStrictBoundsCorruptQuarantineAndNewerSchema(argv[2]);
  TestCommandPaletteNamedSessionsIntegration();

  if (g_failures == 0) {
    std::cout << "{\"ok\":true,\"status\":\"WAVE23F_CPP_OK\"}\n";
    return 0;
  }
  return 1;
}
"""


class Wave23FNamedSessionsCppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = materialize_probe("wave23f_named_sessions_probe", WAVE23F_PROBE_SRC)
        cls.exe = _probe_cache.build_probe(
            "wave23f_named_sessions_probe",
            [probe_cc, NAMED_CC, SNAPSHOT_CC, MODEL_CC],
            include_dirs=[CORE],
        )

    def test_compiled_cpp20_named_sessions_and_palette_runtime(self) -> None:
        assert self.exe is not None
        with (
            tempfile.TemporaryDirectory(prefix="w23f_prof_", dir=temp_root()) as prof,
            tempfile.TemporaryDirectory(prefix="w23f_edge_", dir=temp_root()) as edge,
        ):
            done = subprocess.run(
                [self.exe, prof, edge],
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
            self.assertEqual(payload["status"], "WAVE23F_CPP_OK")


class Wave23FContractsHygieneAndGnTest(unittest.TestCase):
    def test_pure_cpp20_boundaries_and_hygiene(self) -> None:
        em_dash_re = re.compile(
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
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing file: {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(
                    raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}"
                )
                text = raw.decode("utf-8")
                if path != THIS_TEST:
                    self.assertIsNone(em_dash_re.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    forbidden_word_re.search(text), f"Forbidden word in {path}"
                )

        # Pure C++20 modules must have zero //chrome/, //content/, //base includes.
        for path in (NAMED_H, NAMED_CC, MODEL_H, MODEL_CC):
            text = path.read_text(encoding="utf-8")
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "ui/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")

        # GN wiring & patch budget + connections clean.
        sess_gn = SESSION_GN.read_text(encoding="utf-8")
        self.assertIn('"named_sessions_store.cc"', sess_gn)
        self.assertIn('"named_sessions_store.h"', sess_gn)
        pal_gn = PALETTE_GN.read_text(encoding="utf-8")
        self.assertIn('"//components/boring/session_guard:session_guard_core"', pal_gn)

        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"])
        self.assertLessEqual(budget["summary"]["active_patches"], 74)

    def test_gn_format_dry_run_clean(self) -> None:
        gn_bin = find_gn()
        if not gn_bin:
            self.skipTest("gn binary not found")
        for gn_path in (SESSION_GN, PALETTE_GN):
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

    def test_popup_and_bridge_threading_otr_capture_and_restore_contracts(self) -> None:
        popup_h = POPUP_H.read_text(encoding="utf-8")
        popup_cc = POPUP_CC.read_text(encoding="utf-8")
        bridge_h = BRIDGE_H.read_text(encoding="utf-8")
        bridge_cc = BRIDGE_CC.read_text(encoding="utf-8")

        for label, combined in (
            ("popup", popup_h + "\n" + popup_cc),
            ("bridge", bridge_h + "\n" + bridge_cc),
        ):
            for needle in (
                '#include "components/boring/session_guard/named_sessions_store.h"',
                "GlobalBrowserCollection::GetInstance()",
                "BrowserWindowInterface::TYPE_NORMAL",
                "BrowserWindowInterface::TYPE_DEVTOOLS",
                "BrowserWindowInterface::TYPE_POPUP",
                "BrowserWindowInterface::TYPE_APP_POPUP",
                "IsOffTheRecord()",
                "IsGuestSession()",
                "IsRegularProfile()",
                "base::MayBlock()",
                "CreateSequencedTaskRunner",
                "GetOrInitSharedNamedSessionsRunnerSlot(",
                "SaveSessionToDiskAtomic(",
                "DeleteSessionFromDiskAtomic(",
                "alive_guard_",
                "weak_factory_.GetWeakPtr()",
                "create_params.opener_suppressed = true;",
                "SchemeIsHTTPOrHTTPS()",
                "SanitizeSessionUrl(",
                "SanitizeNamedSessionSnapshot(",
                "chrome::OpenEmptyWindow(",
                "ActivateTabAt(",
            ):
                self.assertIn(needle, combined, f"{needle} missing in {label}")

        # Ensure popup never invokes NamedSessionsStore::Load/SaveSession/DeleteSession
        # synchronously on the UI thread (only inside *OnWorker helpers).
        pop_populate = popup_cc.split(
            "void BoringCommandPalettePopup::PopulateModelFromBrowser()", 1
        )[1].split("void BoringCommandPalettePopup::ApplyModelSearchResults(", 1)[0]
        self.assertNotIn("NamedSessionsStore", pop_populate)
        self.assertIn("StartNamedSessionsLoad();", pop_populate)

        pop_dispatch = popup_cc.split(
            "void BoringCommandPalettePopup::DispatchFallbackAction(", 1
        )[1].split("void BoringCommandPalettePopup::DetachChildReferences(", 1)[0]
        self.assertNotIn("NamedSessionsStore", pop_dispatch)
        self.assertIn("NamedSessionsIoTaskRunner()->PostTask(", pop_dispatch)


class Wave23FFuzzerAndChromium159CompileTest(unittest.TestCase):
    def test_fuzz_named_sessions_standalone_and_libfuzzer_syntax(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w23f_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_named_sessions.exe"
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
                str(NAMED_CC),
                str(SNAPSHOT_CC),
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
            self.assertIn("fuzz_named_sessions: OK", ran.stdout)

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

    def test_chromium_159_clang_cl_zs_wx_all_four_units(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")
        if not CHROMIUM_159_CLANG_CL.is_file():
            self.skipTest("Chromium 159 clang-cl.exe not present")

        fallback_gen = find_chromium_159_gen_dir()
        targets = (
            (
                NAMED_CC,
                "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
            ),
            (
                MODEL_CC,
                "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
            ),
            (
                POPUP_CC,
                "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
            ),
            (
                BRIDGE_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_protection_button.obj",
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
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
