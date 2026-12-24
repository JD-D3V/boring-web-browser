#!/usr/bin/env python3
r"""Wave 23A tests for Boring Shelf Productivity Suite:
Page-Linked Sidebar Notes, Reading List Polish, and Workspace Export/Import.

Verifies:
  1. Pure C++20 `components/boring/notes/notes_store.{h,cc}` compiled and
     executed directly:
     - Page-linked, origin-linked, and general unlinked Markdown notes CRUD
       (UpsertNote, DeleteNote, FindNoteById, FindNotesForUrl, ListAllNotes,
       SearchNotes)
     - Credential-free HTTP(S) canonicalization (strips user:pass@, fragments,
       default ports; rejects javascript:, data:, file:, chrome:, blob:,
       vbscript:, control chars, backslashes)
     - Strict bounds: <= 500 notes, <= 32 KiB body, <= 256 bytes title, <= 2 MiB
       total serialized store payload
     - Crash-safe atomic save (<Profile>/Boring Notes, .bbackup-compatible JSON
       v1 with zero sensitive keys), .corrupt.bak quarantine, partial recovery,
       kNewerSchemaVersion refusal (never overwrites future schema), and strict
       OTR read-only refusal (zero disk writes, zero .corrupt.bak)
  2. Pure C++20 `components/boring/workspaces/workspace_export.{h,cc}` compiled
     and executed directly:
     - Markdown, Netscape Bookmark HTML (strict HTML escaping, zero XSS), and
       versioned deterministic JSON (schema_version: 1) export + round-trip
     - Bounded safe regex-free importers (JSON, HTML, Markdown, Auto) enforcing
       <= 32 workspaces, <= 256 tabs/workspace, <= 2 MiB input, HTTP(S)-only
       URLs, userinfo stripping, deduplication, and sanitized filenames
  3. `boring_shelf` Views integration (`shelf_data.{h,cc}`,
     `boring_shelf_view.{h,cc}`):
     - Dedicated Reading List section (not cramped in kMaxSaved = 3), 1-click
       "Save current tab", Read/Unread toggle (`SetReadStatusIfExists`), and
       Remove (`RemoveEntryByURL`), HTTP(S)-only & !OTR
     - Sidebar Notes off-UI `MayBlock` `SequencedTaskRunner` loading/saving,
       WeakPtr + alive guard, never overwrite disk before initial async load,
       strict OTR read-only guard
     - Workspace Export/Import off-UI file I/O with sanitized filename, OTR-safe
     - All existing Shelf features preserved intact
  4. `fuzz_workspace_export.cc` standalone (`/W3 /WX`, >= 600 iters) AND
     libFuzzer (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  5. `gn format --dry-run` on `notes/BUILD.gn` and `workspaces/BUILD.gn`,
     hygiene checks, and read-only Chromium 159 `clang-cl /Zs /WX` on
     `notes_store.cc`, `workspace_export.cc`, `shelf_data.cc`, and
     `boring_shelf_view.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_shelf_notes_workspace_export.py
"""

from __future__ import annotations

import hashlib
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
NOTES_DIR = BORING / "notes"
WORKSPACES_DIR = BORING / "workspaces"
SHELF_DIR = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "side_panel"
    / "boring_shelf"
)
FUZZ_DIR = TOOLS / "fuzz"

NOTES_H = NOTES_DIR / "notes_store.h"
NOTES_CC = NOTES_DIR / "notes_store.cc"
NOTES_GN = NOTES_DIR / "BUILD.gn"

WS_EXPORT_H = WORKSPACES_DIR / "workspace_export.h"
WS_EXPORT_CC = WORKSPACES_DIR / "workspace_export.cc"
WS_GN = WORKSPACES_DIR / "BUILD.gn"

SHELF_DATA_H = SHELF_DIR / "shelf_data.h"
SHELF_DATA_CC = SHELF_DIR / "shelf_data.cc"
SHELF_VIEW_H = SHELF_DIR / "boring_shelf_view.h"
SHELF_VIEW_CC = SHELF_DIR / "boring_shelf_view.cc"

FUZZ_CC = FUZZ_DIR / "fuzz_workspace_export.cc"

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

#include "components/boring/notes/notes_store.h"
#include "components/boring/workspaces/workspace_export.h"

namespace {

int g_failures = 0;

#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #cond "\n";  \
      ++g_failures;                                                          \
    }                                                                        \
  } while (0)

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
}

void WriteRawFile(const std::string& path_utf8, std::string_view data) {
  std::ofstream out(Utf8ToPath(path_utf8), std::ios::binary | std::ios::trunc);
  out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

std::string ReadRawFile(const std::string& path_utf8) {
  std::ifstream in(Utf8ToPath(path_utf8), std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void TestNotesStoreRuntime(const std::string& work_dir) {
  using namespace boring::notes;

  // 1. Canonicalization & credential stripping + non-HTTP(S) rejection.
  {
    const CanonicalNoteUrl c1 = CanonicalizeNoteUrl(
        "HTTPS://alice:hunter2@Docs.Example.Invalid:443/spec/v1?x=1#section");
    CHECK(c1.ok);
    CHECK(c1.url == "https://docs.example.invalid/spec/v1?x=1");
    CHECK(c1.origin == "https://docs.example.invalid");

    const CanonicalNoteUrl c2 =
        CanonicalizeNoteUrl("http://User@Local.Example.Invalid:80");
    CHECK(c2.ok);
    CHECK(c2.url == "http://local.example.invalid/");
    CHECK(c2.origin == "http://local.example.invalid");

    const CanonicalNoteUrl c3 =
        CanonicalizeNoteUrl("https://docs.example.invalid:8443/a");
    CHECK(c3.ok);
    CHECK(c3.origin == "https://docs.example.invalid:8443");

    const char* bad_urls[] = {
        "",
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///C:/Windows/win.ini",
        "chrome://settings",
        "blob:https://docs.example.invalid/123",
        "vbscript:msgbox(1)",
        "ftp://files.example.invalid/a",
        "https://evil.invalid\\@good.invalid/x",
        "https://bad.invalid/a\nb",
        "https://bad.invalid:0/a",
        "https://bad.invalid:70000/a",
        "https://bad.invalid:/a",
        "https://[::1]:/a",
    };
    for (const char* bad : bad_urls) {
      CHECK(!CanonicalizeNoteUrl(bad).ok);
    }
  }

  // 2. CRUD, page/origin/general matching, and SearchNotes.
  {
    NotesStore store;
    NoteEntry page_note;
    page_note.scope = NoteScope::kPage;
    page_note.url = "https://bob:pw@Docs.Example.Invalid/guide#intro";
    page_note.title = "Guide checklist";
    page_note.body = "- Read section 1\n- Verify **crypto**";
    const auto r1 = store.UpsertNote(page_note, 1000);
    CHECK(r1.ok());

    NoteEntry origin_note;
    origin_note.scope = NoteScope::kOrigin;
    origin_note.url = "https://docs.example.invalid/other";
    origin_note.title = "Docs domain note";
    origin_note.body = "Applies across all docs pages";
    const auto r2 = store.UpsertNote(origin_note, 1100);
    CHECK(r2.ok());

    NoteEntry general_note;
    general_note.scope = NoteScope::kGeneral;
    general_note.title = "General scratchpad";
    general_note.body = "Standup action items";
    general_note.pinned = true;
    const auto r3 = store.UpsertNote(general_note, 1200);
    CHECK(r3.ok());

    // Reject non-HTTP(S) linked note and general note carrying a URL.
    NoteEntry bad_page;
    bad_page.scope = NoteScope::kPage;
    bad_page.url = "javascript:alert(1)";
    bad_page.title = "XSS";
    bad_page.body = "nope";
    CHECK(store.UpsertNote(bad_page, 1300).status == NotesStatus::kInvalidUrl);

    NoteEntry bad_general;
    bad_general.scope = NoteScope::kGeneral;
    bad_general.url = "https://docs.example.invalid/";
    bad_general.title = "Oops";
    CHECK(store.UpsertNote(bad_general, 1300).status ==
          NotesStatus::kInvalidUrl);

    // Exact page match comes before origin match; credentials never stored.
    const auto for_guide =
        store.FindNotesForUrl("https://docs.example.invalid/guide");
    CHECK(for_guide.size() == 2u);
    CHECK(for_guide[0].id == r1.note_id);
    CHECK(for_guide[0].url == "https://docs.example.invalid/guide");
    CHECK(for_guide[0].url.find("bob") == std::string::npos);
    CHECK(for_guide[1].id == r2.note_id);

    const auto for_other =
        store.FindNotesForUrl("https://docs.example.invalid/another");
    CHECK(for_other.size() == 1u);
    CHECK(for_other[0].id == r2.note_id);

    const auto exact_only = store.FindNotesForUrl(
        "https://docs.example.invalid/another", UrlMatchMode::kExactPageOnly);
    CHECK(exact_only.empty());

    // ListAllNotes puts pinned general note first.
    const auto all = store.ListAllNotes(false);
    CHECK(all.size() == 3u);
    CHECK(all[0].id == r3.note_id);
    CHECK(store.ListAllNotes(true).size() == 1u);

    // SearchNotes multi-word case-insensitive.
    const auto search1 = store.SearchNotes("CRYPTO checklist");
    CHECK(search1.size() == 1u);
    CHECK(search1[0].id == r1.note_id);

    // Update existing note & delete note.
    NoteEntry updated = *store.FindNoteById(r1.note_id);
    updated.body = "Updated body content";
    CHECK(store.UpsertNote(updated, 2000).ok());
    CHECK(store.FindNoteById(r1.note_id)->body == "Updated body content");

    CHECK(store.DeleteNote(r2.note_id) == NotesStatus::kOk);
    CHECK(store.DeleteNote("does-not-exist") == NotesStatus::kNotFound);
    CHECK(store.size() == 2u);

    // Atomic save to <Profile>/Boring Notes & clean reload.
    const std::string store_path = NotesFilePathUtf8(work_dir);
    CHECK(store_path.ends_with("Boring Notes"));
    CHECK(SaveNotesFile(store_path, store) == NotesIoStatus::kOk);
    const NotesLoadResult loaded = LoadNotesFile(store_path);
    CHECK(loaded.ok());
    CHECK(loaded.store.size() == 2u);
    CHECK(loaded.store.FindNoteById(r1.note_id)->body ==
          "Updated body content");
    CHECK(loaded.store.FindNoteById(r3.note_id)->pinned);

    // Verify zero sensitive keys in serialized JSON (.bbackup compatible).
    const std::string raw_json = ReadRawFile(store_path);
    CHECK(raw_json.find("\"schema_version\":1") != std::string::npos);
    CHECK(raw_json.find("password") == std::string::npos);
    CHECK(raw_json.find("cookie") == std::string::npos);
    CHECK(raw_json.find("token") == std::string::npos);
    CHECK(raw_json.find("secret") == std::string::npos);
  }

  // 3. Strict bounds: title 256B, body 32 KiB, count 500, total cap 2 MiB.
  {
    NotesStore s;
    NoteEntry n;
    n.scope = NoteScope::kGeneral;
    n.title = std::string(kMaxNoteTitleBytes, 'T');
    n.body = std::string(kMaxNoteBodyBytes, 'B');
    CHECK(s.UpsertNote(n, 100).ok());

    NoteEntry bad_title = n;
    bad_title.title.push_back('x');
    CHECK(s.UpsertNote(bad_title, 101).status == NotesStatus::kTitleTooLong);

    NoteEntry bad_body = n;
    bad_body.body.push_back('x');
    CHECK(s.UpsertNote(bad_body, 102).status == NotesStatus::kBodyTooLong);

    // Fill to exact 500 small notes; 501st rejected, updating existing OK.
    NotesStore cap;
    for (size_t i = 0u; i < kMaxNotes; ++i) {
      NoteEntry e;
      e.id = "n_" + std::to_string(i);
      e.scope = NoteScope::kGeneral;
      e.title = "Note " + std::to_string(i);
      e.body = "short";
      CHECK(cap.UpsertNote(e, static_cast<int64_t>(i + 1)).ok());
    }
    CHECK(cap.size() == kMaxNotes);
    NoteEntry overflow;
    overflow.id = "overflow";
    overflow.scope = NoteScope::kGeneral;
    overflow.title = "Too many";
    CHECK(cap.UpsertNote(overflow, 9999).status ==
          NotesStatus::kCapacityExceeded);

    NoteEntry update_existing;
    update_existing.id = "n_0";
    update_existing.scope = NoteScope::kGeneral;
    update_existing.title = "Updated at cap";
    CHECK(cap.UpsertNote(update_existing, 10000).ok());

    // 2 MiB total store size cap hit well before 500 * 32 KiB.
    NotesStore big;
    bool hit_size_cap = false;
    for (size_t i = 0u; i < 120u; ++i) {
      NoteEntry e;
      e.id = "big_" + std::to_string(i);
      e.scope = NoteScope::kGeneral;
      e.title = "Big " + std::to_string(i);
      e.body = std::string(kMaxNoteBodyBytes, 'A');
      const auto up = big.UpsertNote(e, static_cast<int64_t>(i + 1));
      if (up.status == NotesStatus::kStoreSizeLimitExceeded) {
        hit_size_cap = true;
        break;
      }
      CHECK(up.ok());
    }
    CHECK(hit_size_cap);
    CHECK(SerializeNotesStore(big).size() <= kMaxNotesFileBytes);
  }

  // 4. Corrupt JSON quarantine (.corrupt.bak), partial recovery,
  //    kNewerSchemaVersion refusal, and strict OTR zero-write guard.
  {
    const std::string sub = work_dir + "/notes_edge";
    std::filesystem::create_directories(Utf8ToPath(sub));
    const std::string path = NotesFilePathUtf8(sub);

    // OTR store refuses mutations & SaveNotesFile creates ZERO files.
    NotesStore otr_store(/*is_off_the_record=*/true);
    NoteEntry n;
    n.scope = NoteScope::kGeneral;
    n.title = "Private";
    n.body = "Must not write";
    CHECK(otr_store.UpsertNote(n, 100).status ==
          NotesStatus::kOffTheRecordRefused);
    CHECK(otr_store.DeleteNote("x") == NotesStatus::kOffTheRecordRefused);
    NotesSaveOptions otr_save_opts;
    otr_save_opts.is_off_the_record = true;
    CHECK(SaveNotesFile(path, NotesStore(), otr_save_opts) ==
          NotesIoStatus::kOffTheRecordRefused);
    CHECK(!std::filesystem::exists(Utf8ToPath(path)));

    // Corrupt file in OTR mode: zero .corrupt.bak written!
    WriteRawFile(path, "{corrupt json!!!");
    NotesLoadOptions otr_load_opts;
    otr_load_opts.is_off_the_record = true;
    otr_load_opts.quarantine_corrupt_file = true;
    const NotesLoadResult otr_corrupt = LoadNotesFile(path, otr_load_opts);
    CHECK(otr_corrupt.status == NotesIoStatus::kCorrupt);
    CHECK(otr_corrupt.backup_path.empty());
    CHECK(otr_corrupt.store.is_off_the_record());
    CHECK(!std::filesystem::exists(Utf8ToPath(path + ".corrupt.bak")));

    // Corrupt file in regular mode: .corrupt.bak created preserving raw bytes.
    const NotesLoadResult reg_corrupt = LoadNotesFile(path);
    CHECK(reg_corrupt.status == NotesIoStatus::kCorrupt);
    CHECK(!reg_corrupt.backup_path.empty());
    CHECK(std::filesystem::exists(Utf8ToPath(path + ".corrupt.bak")));
    CHECK(ReadRawFile(path + ".corrupt.bak") == "{corrupt json!!!");
    std::filesystem::remove(Utf8ToPath(path + ".corrupt.bak"));

    // Partial recovery drops invalid scheme entries, keeps valid entries.
    WriteRawFile(
        path,
        "{\"schema_version\":1,\"notes\":["
        "{\"id\":\"good\",\"scope\":\"page\",\"url\":\"https://ok.example.invalid/p\","
        "\"origin\":\"https://ok.example.invalid\",\"title\":\"OK\",\"body\":\"yes\"},"
        "{\"id\":\"bad\",\"scope\":\"page\",\"url\":\"javascript:alert(1)\","
        "\"origin\":\"\",\"title\":\"Bad\",\"body\":\"no\"}]}");
    const NotesLoadResult partial = LoadNotesFile(path);
    CHECK(partial.status == NotesIoStatus::kRecoveredPartial);
    CHECK(partial.store.size() == 1u);
    CHECK(partial.dropped_entries == 1u);
    CHECK(std::filesystem::exists(Utf8ToPath(path + ".corrupt.bak")));
    std::filesystem::remove(Utf8ToPath(path + ".corrupt.bak"));

    // kNewerSchemaVersion: strictly preserved read-only, never overwritten!
    const std::string future_payload =
        "{\"schema_version\":42,\"notes\":[{\"id\":\"v42\",\"scope\":\"general\","
        "\"url\":\"\",\"origin\":\"\",\"title\":\"Future\",\"body\":\"Keep\"}]}\n";
    WriteRawFile(path, future_payload);
    const NotesLoadResult future = LoadNotesFile(path);
    CHECK(future.status == NotesIoStatus::kNewerSchemaVersion);
    CHECK(!future.can_safely_overwrite());
    CHECK(!future.store.can_safely_overwrite());
    CHECK(future.backup_path.empty());
    CHECK(!std::filesystem::exists(Utf8ToPath(path + ".corrupt.bak")));

    NotesStore future_store = future.store;
    CHECK(future_store.UpsertNote(n, 500).status ==
          NotesStatus::kReadOnlyNewerSchema);
    CHECK(future_store.DeleteNote("v42") == NotesStatus::kReadOnlyNewerSchema);
    NotesSaveOptions save_opts;
    save_opts.can_safely_overwrite = future.can_safely_overwrite();
    CHECK(SaveNotesFile(path, future_store, save_opts) ==
          NotesIoStatus::kNewerSchemaVersion);
    CHECK(ReadRawFile(path) == future_payload);

    // Transient kIoError (e.g., directory/unreadable target at store path):
    // must set can_safely_overwrite() == false and strictly refuse SaveNotesFile!
    const std::string io_err_dir = work_dir + "/notes_io_err";
    std::filesystem::create_directories(Utf8ToPath(io_err_dir + "/Boring Notes"));
    const std::string io_err_path = NotesFilePathUtf8(io_err_dir);
    const NotesLoadResult io_err = LoadNotesFile(io_err_path);
    CHECK(io_err.status == NotesIoStatus::kIoError);
    CHECK(!io_err.can_safely_overwrite());
    CHECK(!io_err.store.can_safely_overwrite());
    CHECK(io_err.store.load_error_read_only());
    NotesStore io_err_store = io_err.store;
    CHECK(io_err_store.UpsertNote(n, 600).status ==
          NotesStatus::kReadOnlyLoadError);
    CHECK(io_err_store.DeleteNote("any") == NotesStatus::kReadOnlyLoadError);
    NotesSaveOptions io_save_opts;
    io_save_opts.can_safely_overwrite = io_err.can_safely_overwrite();
    CHECK(SaveNotesFile(io_err_path, io_err_store, io_save_opts) ==
          NotesIoStatus::kIoError);
  }
}

void TestWorkspaceExportRuntime(const std::string& work_dir) {
  using namespace boring::workspaces;

  // 1. Round-trip Markdown, Netscape HTML (XSS-safe), and versioned JSON.
  WorkspaceExportBundle bundle;
  bundle.exported_at_ms = 1735000000000;

  ExportedWorkspace ws1;
  ws1.id = "work";
  ws1.name = "Work <script>alert(\"xss\")</script> & 'Notes'";
  ws1.icon_id = "briefcase";
  ws1.accent_id = "indigo";
  ws1.is_default = true;

  ExportedTab t1;
  t1.url = "https://alice:secret@Docs.Example.Invalid:443/spec(1)?a=1&b=2";
  t1.title = "Spec [v1] <img onerror=alert(1)> & \"Guide\"";
  t1.pinned = true;
  t1.group_title = "Core";

  ExportedTab t2;
  t2.url = "https://code.example.invalid/repo";
  t2.title = "Repo";
  t2.pinned = false;

  ExportedTab bad_tab;
  bad_tab.url = "javascript:alert(1)";
  bad_tab.title = "Evil";

  ws1.tabs = {t1, t2, bad_tab};

  ExportedWorkspace ws2;
  ws2.id = "research";
  ws2.name = "Research";
  ws2.icon_id = "book";
  ws2.accent_id = "teal";
  ExportedTab t3;
  t3.url = "http://papers.example.invalid/p1";
  t3.title = "Paper One";
  ws2.tabs = {t3};

  bundle.workspaces = {ws1, ws2};

  // JSON export + deterministic check + round-trip import.
  const std::string json1 = ExportWorkspacesToJson(bundle);
  const std::string json2 = ExportWorkspacesToJson(bundle);
  CHECK(json1 == json2);
  CHECK(json1.find("\"schema_version\":1") != std::string::npos);
  CHECK(json1.find("alice") == std::string::npos);
  CHECK(json1.find("secret") == std::string::npos);
  CHECK(json1.find("javascript:") == std::string::npos);

  const WorkspaceImportResult from_json = ImportWorkspaceJson(json1);
  CHECK(from_json.ok());
  CHECK(from_json.bundle.workspaces.size() == 2u);
  CHECK(from_json.bundle.workspaces[0].tabs.size() == 2u);
  CHECK(from_json.bundle.workspaces[0].tabs[0].url ==
        "https://docs.example.invalid/spec(1)?a=1&b=2");
  CHECK(from_json.bundle.workspaces[0].tabs[0].pinned);
  CHECK(from_json.bundle.workspaces[0].tabs[0].group_title == "Core");
  CHECK(from_json.bundle.workspaces[1].icon_id == "book");
  CHECK(from_json.bundle.workspaces[1].accent_id == "teal");

  // Netscape Bookmark HTML export (zero raw XSS!) + round-trip import.
  const std::string html = ExportWorkspacesToHtml(bundle);
  CHECK(html.find("<!DOCTYPE NETSCAPE-Bookmark-file-1>") != std::string::npos);
  CHECK(html.find("<script>") == std::string::npos);
  CHECK(html.find("<img ") == std::string::npos);
  CHECK(html.find("&lt;script&gt;") != std::string::npos);
  CHECK(html.find("&#39;Notes&#39;") != std::string::npos);
  CHECK(html.find("javascript:") == std::string::npos);
  CHECK(html.find("alice") == std::string::npos);

  const WorkspaceImportResult from_html = ImportWorkspaceHtml(html);
  CHECK(from_html.ok());
  CHECK(from_html.bundle.workspaces.size() == 2u);
  CHECK(from_html.bundle.workspaces[0].name == ws1.name);
  CHECK(from_html.bundle.workspaces[0].icon_id == "briefcase");
  CHECK(from_html.bundle.workspaces[0].accent_id == "indigo");
  CHECK(from_html.bundle.workspaces[0].is_default);
  CHECK(from_html.bundle.workspaces[0].tabs.size() == 2u);
  CHECK(from_html.bundle.workspaces[0].tabs[0].title == t1.title);
  CHECK(from_html.bundle.workspaces[0].tabs[0].pinned);

  // Markdown export + round-trip import.
  const std::string md = ExportWorkspacesToMarkdown(bundle);
  CHECK(md.find("\xE2\x80\x94") == std::string::npos);  // zero em dashes
  CHECK(md.find("javascript:") == std::string::npos);
  CHECK(md.find("alice") == std::string::npos);

  const WorkspaceImportResult from_md = ImportWorkspaceMarkdown(md);
  CHECK(from_md.ok());
  CHECK(from_md.bundle.workspaces.size() == 2u);
  CHECK(from_md.bundle.workspaces[0].icon_id == "briefcase");
  CHECK(from_md.bundle.workspaces[0].accent_id == "indigo");
  CHECK(from_md.bundle.workspaces[0].is_default);
  CHECK(from_md.bundle.workspaces[0].tabs.size() == 2u);
  CHECK(from_md.bundle.workspaces[0].tabs[0].pinned);
  CHECK(!from_md.bundle.workspaces[0].tabs[1].pinned);

  // Auto-detection on all 3 formats.
  CHECK(ImportWorkspaceAuto(json1).bundle.workspaces.size() == 2u);
  CHECK(ImportWorkspaceAuto(html).bundle.workspaces.size() == 2u);
  CHECK(ImportWorkspaceAuto(md).bundle.workspaces.size() == 2u);

  // 2. Hostile schemes, entity obfuscation, deduplication, and credential strip.
  const std::string hostile_html =
      "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>"
      "<DT><H3>Mixed</H3><DL><p>"
      "<DT><A HREF=\"https://user:pw@safe.example.invalid/a\">Safe 1</A>"
      "<DT><A HREF=\"https://safe.example.invalid/a\">Duplicate</A>"
      "<DT><A HREF=\"&#106;avascript:alert(1)\">Entity JS</A>"
      "<DT><A HREF=\"data:text/html,hi\">Data</A>"
      "<DT><A HREF=\"file:///C:/Windows/win.ini\">File</A>"
      "<DT><A HREF=\"chrome://settings\">Internal</A>"
      "<DT><A HREF=\"blob:https://safe.example.invalid/1\">Blob</A>"
      "<script><a href=\"https://evil.example.invalid/\">Ignored</a></script>"
      "</DL><p></DL><p>";
  const WorkspaceImportResult hostile_res = ImportWorkspaceHtml(hostile_html);
  CHECK(hostile_res.status == WorkspaceImportStatus::kPartial);
  CHECK(hostile_res.bundle.workspaces.size() == 1u);
  CHECK(hostile_res.bundle.workspaces[0].tabs.size() == 1u);
  CHECK(hostile_res.bundle.workspaces[0].tabs[0].url ==
        "https://safe.example.invalid/a");
  CHECK(hostile_res.skipped_duplicates == 1u);
  CHECK(hostile_res.skipped_invalid_urls == 5u);

  // 3. Strict caps: <= 32 workspaces, <= 256 tabs/ws, <= 2 MiB input, schema > 1.
  {
    std::string many_md;
    for (size_t w = 0u; w < 40u; ++w) {
      many_md += "## WS " + std::to_string(w) + "\n";
      many_md += "- [Home](https://w" + std::to_string(w) + ".example.invalid/)\n";
    }
    const WorkspaceImportResult ws_cap = ImportWorkspaceMarkdown(many_md);
    CHECK(ws_cap.bundle.workspaces.size() == kMaxImportedWorkspaces);
    CHECK(ws_cap.skipped_over_limit >= 8u);

    std::string many_tabs_md = "## Heavy\n";
    for (size_t t = 0u; t < 300u; ++t) {
      many_tabs_md += "- [Tab " + std::to_string(t) +
                      "](https://tabs.example.invalid/p" + std::to_string(t) +
                      ")\n";
    }
    const WorkspaceImportResult tab_cap = ImportWorkspaceMarkdown(many_tabs_md);
    CHECK(tab_cap.bundle.workspaces.size() == 1u);
    CHECK(tab_cap.bundle.workspaces[0].tabs.size() ==
          kMaxImportedTabsPerWorkspace);
    CHECK(tab_cap.skipped_over_limit == 44u);

    const std::string too_big(kMaxWorkspaceExportInputBytes + 1u, ' ');
    CHECK(ImportWorkspaceJson(too_big).status ==
          WorkspaceImportStatus::kInputTooLarge);
    CHECK(ImportWorkspaceHtml(too_big).status ==
          WorkspaceImportStatus::kInputTooLarge);
    CHECK(ImportWorkspaceMarkdown(too_big).status ==
          WorkspaceImportStatus::kInputTooLarge);

    const WorkspaceImportResult newer =
        ImportWorkspaceJson("{\"schema_version\":99,\"workspaces\":[]}");
    CHECK(newer.status == WorkspaceImportStatus::kUnsupportedSchemaVersion);

    // Empty trailing port must be rejected in SanitizeExportUrl.
    CHECK(SanitizeExportUrl("https://example.invalid:/path").empty());
    CHECK(SanitizeExportUrl("https://[::1]:/path").empty());

    // Duplicate workspace IDs (including colliding "ws_2") must be deduplicated
    // cleanly in both NormalizeBundleForExport and ImportWorkspaceJson.
    const std::string dup_ws_json =
        "{\"schema_version\":1,\"workspaces\":["
        "{\"id\":\"ws_2\",\"name\":\"First\",\"tabs\":[{\"url\":\"https://a.example.invalid/\"}]},"
        "{\"id\":\"ws_2\",\"name\":\"Second\",\"tabs\":[{\"url\":\"https://b.example.invalid/\"}]}]}";
    const WorkspaceImportResult dup_imp = ImportWorkspaceJson(dup_ws_json);
    CHECK(dup_imp.ok());
    CHECK(dup_imp.bundle.workspaces.size() == 2u);
    CHECK(dup_imp.bundle.workspaces[0].id != dup_imp.bundle.workspaces[1].id);

    WorkspaceExportBundle dup_bundle;
    ExportedWorkspace dw1;
    dw1.id = "ws_2";
    dw1.name = "A";
    ExportedWorkspace dw2;
    dw2.id = "ws_2";
    dw2.name = "B";
    dup_bundle.workspaces = {dw1, dw2};
    const WorkspaceImportResult dup_exp =
        ImportWorkspaceJson(ExportWorkspacesToJson(dup_bundle));
    CHECK(dup_exp.ok());
    CHECK(dup_exp.bundle.workspaces.size() == 2u);
    CHECK(dup_exp.bundle.workspaces[0].id != dup_exp.bundle.workspaces[1].id);
  }

  // 4. Filename sanitization + atomic write + bounded file read.
  {
    CHECK(SanitizeWorkspaceExportFilename("../../../evil\\name:CON",
                                          WorkspaceExportFormat::kMarkdown) ==
          "boring-workspaces-evil-name-con.md");
    CHECK(SanitizeWorkspaceExportFilename("CON", WorkspaceExportFormat::kJson) ==
          "boring-workspaces-all.json");
    CHECK(SanitizeWorkspaceExportFilename("Research & Docs",
                                          WorkspaceExportFormat::kHtml) ==
          "boring-workspaces-research-docs.html");

    const std::string out_file = work_dir + "/exported.json";
    CHECK(WriteWorkspaceExportFileAtomically(out_file, json1));
    std::string read_back;
    bool too_large = false;
    CHECK(ReadWorkspaceImportFileBounded(out_file, &read_back, &too_large));
    CHECK(!too_large);
    CHECK(read_back == json1);

    // Oversize file (> 2 MiB) refused cleanly with too_large = true.
    const std::string huge_file = work_dir + "/huge.md";
    WriteRawFile(huge_file,
                 std::string(kMaxWorkspaceExportInputBytes + 16u, 'x'));
    CHECK(!ReadWorkspaceImportFileBounded(huge_file, &read_back, &too_large));
    CHECK(too_large);
  }
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::cerr << "usage: probe <temp_dir>\n";
    return 2;
  }
  TestNotesStoreRuntime(argv[1]);
  TestWorkspaceExportRuntime(argv[1]);
  if (g_failures != 0) {
    std::cerr << "FAILED: " << g_failures << " check(s)\n";
    return 1;
  }
  std::cout << "WAVE23A_PROBE_OK\n";
  return 0;
}
"""


def build_wave23a_probe() -> str:
    cdir = _probe_cache.cache_dir()
    digest = hashlib.sha256(PROBE_SOURCE.encode("utf-8")).hexdigest()[:16]
    probe_src = cdir / f"wave23a_probe_{digest}.cc"
    if not probe_src.is_file() or probe_src.read_text(encoding="utf-8") != PROBE_SOURCE:
        probe_src.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
    return _probe_cache.build_probe(
        "wave23a_probe",
        [probe_src, NOTES_CC, WS_EXPORT_CC],
        include_dirs=[CORE],
    )


class Wave23RuntimeCppTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = build_wave23a_probe()

    def test_notes_store_and_workspace_export_runtime_suite(self) -> None:
        assert self.exe is not None
        with tempfile.TemporaryDirectory(prefix="w23a_rt_", dir=temp_root()) as td:
            done = subprocess.run(
                [self.exe, td],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"Runtime probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("WAVE23A_PROBE_OK", done.stdout)

            # Confirm zero leftover temp files beside <Profile>/Boring Notes.
            notes_entries = sorted(p.name for p in Path(td).iterdir() if p.is_file())
            self.assertIn("Boring Notes", notes_entries)
            self.assertFalse(
                any(".tmp." in name for name in notes_entries), notes_entries
            )


class Wave23ContractsHygieneAndGnTest(unittest.TestCase):
    def test_hygiene_zero_em_dashes_boms_forbidden_word_and_pure_cpp20(self) -> None:
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)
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
        owned_files = (
            NOTES_H,
            NOTES_CC,
            NOTES_GN,
            WS_EXPORT_H,
            WS_EXPORT_CC,
            WS_GN,
            SHELF_DATA_H,
            SHELF_DATA_CC,
            SHELF_VIEW_H,
            SHELF_VIEW_CC,
            FUZZ_CC,
        )
        for path in owned_files:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(em_dash_re.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    forbidden_word_re.search(text), f"Forbidden word in {path}"
                )

        # Pure C++20 modules: zero Chromium/base includes, zero std::regex,
        # zero hardcoded external network URLs.
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")
        for path in (NOTES_H, NOTES_CC, WS_EXPORT_H, WS_EXPORT_CC):
            src = path.read_text(encoding="utf-8")
            code_only = "\n".join(
                ln
                for ln in src.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            )
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                "<regex>",
                "std::regex",
                "SimpleURLLoader",
                "URLLoaderFactory",
            ):
                self.assertNotIn(forbidden, code_only, f"{forbidden!r} in {path.name}")
            self.assertEqual(
                url_re.findall(code_only), [], f"External URL in {path.name}"
            )

        # Verify atomic save durability primitives exist in both modules.
        for path in (NOTES_CC, WS_EXPORT_CC):
            src = path.read_text(encoding="utf-8")
            self.assertIn("FlushFileBuffers(", src)
            self.assertIn("MoveFileExW(", src)
            self.assertIn("fsync(", src)

        # No "chrome" / "chromium" in visible Shelf u"..." literals.
        for path in (SHELF_DATA_H, SHELF_DATA_CC, SHELF_VIEW_H, SHELF_VIEW_CC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("CreateSolidSidedBorder(", text, path.name)
            for literal in re.findall(r'u"([^"]*)"', text):
                self.assertNotRegex(
                    literal, r"(?i)chrom(e|ium)", f"{path.name}: {literal}"
                )

    def test_gn_targets_and_gn_format_dry_run_clean(self) -> None:
        notes_gn = NOTES_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("notes")', notes_gn)
        self.assertIn('"notes_store.cc"', notes_gn)
        self.assertIn('"notes_store.h"', notes_gn)
        notes_code = "\n".join(
            ln for ln in notes_gn.splitlines() if not ln.lstrip().startswith("#")
        )
        for forbidden in ("//chrome/", "//content/", "//base"):
            self.assertNotIn(forbidden, notes_code)

        ws_gn = WS_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("workspace_export")', ws_gn)
        exp_block = ws_gn.split('source_set("workspace_export")', 1)[1].split(
            'static_library("workspaces")', 1
        )[0]
        self.assertIn('"workspace_export.cc"', exp_block)
        self.assertIn('"workspace_export.h"', exp_block)
        for forbidden in ("//chrome/", "//content/", "//base"):
            self.assertNotIn(forbidden, exp_block)
        ws_block = ws_gn.split('static_library("workspaces")', 1)[1]
        self.assertIn('":workspace_export"', ws_block)
        self.assertIn("public_deps", ws_block)

        gn_bin = find_gn()
        if not gn_bin:
            self.skipTest("gn.exe not found")
        for gn_file in (NOTES_GN, WS_GN):
            done = subprocess.run(
                [str(gn_bin), "format", "--dry-run", str(gn_file)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"gn format --dry-run failed on {gn_file}:\n{done.stdout}\n{done.stderr}",
            )

    def test_shelf_reading_list_notes_and_workspace_transfer_contracts(self) -> None:
        data_h = SHELF_DATA_H.read_text(encoding="utf-8")
        data_cc = SHELF_DATA_CC.read_text(encoding="utf-8")
        view_h = SHELF_VIEW_H.read_text(encoding="utf-8")
        view_cc = SHELF_VIEW_CC.read_text(encoding="utf-8")

        self.assertIn("kMaxReadingListRows", data_h)
        self.assertIn("kMaxReadingListRows", view_cc)
        for req in (
            "LoadNotesOffThread(",
            "SaveNotesOffThread(",
            "BuildWorkspaceExportBundle(",
            "ResolveWorkspaceExportDirectory(",
            "ExportWorkspacesOffThread(",
            "ReadAndImportWorkspaceFileOffThread(",
        ):
            self.assertIn(req, data_h, req)
            self.assertIn(req, data_cc, req)

        for req in (
            "BuildReadingList()",
            "BuildNotes()",
            "BuildWorkspaceTransfer()",
            "SaveCurrentTabToReadingList()",
            "ToggleReadingListReadStatus(",
            "RemoveReadingListEntry(",
            "ScheduleNotesLoad()",
            "OnNotesLoaded(",
            "PersistNotesAsync()",
            "ExportWorkspacesAction(",
            "ImportWorkspacesFromFileAction()",
            "scoped_refptr<base::SequencedTaskRunner> io_task_runner_;",
            "bool notes_loaded_ = false;",
            "bool notes_can_overwrite_disk_ = true;",
        ):
            self.assertIn(req, view_h, req)

        for req in (
            "base::ThreadPool::CreateSequencedTaskRunner(",
            "base::MayBlock()",
            "reading->AddOrReplaceEntry(",
            "reading->SetReadStatusIfExists(",
            "reading->RemoveEntryByURL(",
            'u"Save current tab"',
            'u"Reading list"',
            'u"Read later"',
            "if (!IsRegular() || !notes_loaded_ || !notes_can_overwrite_disk_)",
            "result.status == boring::notes::NotesIoStatus::kIoError",
            "entry.pinned = existing->pinned;",
            "TruncateUtf8Preview(note.body, 48u)",
            "profile->IsOffTheRecord()",
            "ClearSectionFieldPointers()",
            "weak_factory_.GetWeakPtr()",
            "weak_factory_.InvalidateWeakPtrs()",
            "ExportWorkspacesOffThread",
            "ReadAndImportWorkspaceFileOffThread",
            # Existing Download Inspector + Quarantine features remain intact:
            "DetachedDownloadQuarantine::Start(",
            "InspectDownloadFileOffThread",
            "CopyDownloadSha256",
        ):
            self.assertIn(req, view_cc, req)

        # Ensure synchronous disk I/O NEVER runs directly in Rebuild/BuildNotes.
        build_notes = view_cc[
            view_cc.index(
                "std::unique_ptr<views::View> BoringShelfView::BuildNotes()"
            ) : view_cc.index(
                "std::unique_ptr<views::View> BoringShelfView::BuildWorkspaceTransfer()"
            )
        ]
        self.assertNotIn("LoadNotesFile(", build_notes)
        self.assertNotIn("SaveNotesFile(", build_notes)


class Wave23FuzzerAndChromiumCompileTest(unittest.TestCase):
    def test_fuzz_workspace_export_standalone_and_libfuzzer_syntax(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w23a_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_workspace_export.exe"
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
                str(WS_EXPORT_CC),
                str(NOTES_CC),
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
            self.assertIn("fuzz_workspace_export: OK", ran.stdout)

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

    def test_chromium_159_clang_cl_zs_wx_on_all_four_owned_cc_files(self) -> None:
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
                NOTES_CC,
                "obj/components/boring/search/search/search_engines.obj",
            ),
            (
                WS_EXPORT_CC,
                "obj/components/boring/workspaces/workspaces/workspace_model.obj",
            ),
            (
                SHELF_DATA_CC,
                "obj/chrome/browser/ui/views/side_panel/side_panel/shelf_data.obj",
            ),
            (
                SHELF_VIEW_CC,
                "obj/chrome/browser/ui/views/side_panel/side_panel/boring_shelf_view.obj",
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
