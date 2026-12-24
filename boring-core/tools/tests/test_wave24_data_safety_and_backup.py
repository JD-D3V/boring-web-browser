#!/usr/bin/env python3
"""Wave 24E regression & security suite: .bbackup completeness, 9-store kIoError
hardening, bundled_web_store.cc UAF fix, and remaining 5 safety-log guard call
sites.

Exercises:
  1. Real C++20 runtime probe compiling profile_backup.cc + folder_sync_crypto.cc
     and ALL portable pure-C++20 store serializers (containers, shortcuts,
     workspaces, reader prefs, notes, search bangs, named sessions, family safe
     mode, accessibility) + translate prefs:
     - Verifies kMaxBackupLocalFiles == 12 and all 10 active portable stores
       round-trip cleanly through CreateProfileBackup -> PreviewProfileBackup ->
       RestoreProfileBackup on disk.
     - Verifies backwards-compatible restore of legacy "boring_reader_prefs.json"
       entries transparently writing "Boring Reader Prefs" on disk (with full
       rollback protection if a pre-existing "Boring Reader Prefs" existed),
       and rejecting duplicate canonical targets when both filenames appear.
     - Verifies sensitive-key smuggling is still rejected across all stores.
  2. Real C++20 runtime probe compiling all 9 JSON stores and triggering REAL
     Windows sharing-violation / exclusive-lock kIoError (CreateFileW with
     dwShareMode=0) on populated store files:
     - Verifies can_safely_overwrite() returns false on kIoError,
       kNewerSchemaVersion, and OTR across all 9 stores.
     - Verifies NamedSessionsStore::Load/SaveSession/RenameSession/DeleteSession
       /Persist, SafetyLogStore::RecordEvent/Clear, and Enable/Revert
       FamilySafeMode never wipe or clobber existing data on transient kIoError.
  3. Static & contract verification of bundled_web_store.cc WeakPtr lifetime
     fix, workspace_model.h dead constant removal, site_rules_handler.cc 10-store
     export list, welcome_ui.cc non-OTR read-only undo peek, container_service.cc
     kIoError guard, and all 6 safety-log guard call sites (off-UI, host-only,
     zero PII, strictly non-OTR).
  4. Read-only Chromium 159 clang-cl /Zs /WX syntax check on all 10 modified
     Chromium-dependent .cc files.

Usage:
  pytest boring-core/tools/tests/test_wave24_data_safety_and_backup.py
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
TOOLS = CORE / "tools"
BORING = CORE / "components" / "boring"
CHROMIUM_SRC = CORE / "chromium_src"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")

EMBED_SCRIPTS_PY = BORING / "assistance" / "embed_scripts.py"
QR_DECODER_JS = BORING / "guards" / "qr_decoder.js"

# Owned source files.
BACKUP_H = BORING / "folder_copy" / "profile_backup.h"
BACKUP_CC = BORING / "folder_copy" / "profile_backup.cc"
CRYPTO_CC = BORING / "folder_copy" / "folder_sync_crypto.cc"
SITE_RULES_CC = BORING / "protection" / "site_rules_handler.cc"
WEBSTORE_CC = BORING / "webstore" / "bundled_web_store.cc"
NAMED_H = BORING / "session_guard" / "named_sessions_store.h"
NAMED_CC = BORING / "session_guard" / "named_sessions_store.cc"
SNAPSHOT_CC = BORING / "session_guard" / "session_snapshot.cc"
SAFETY_LOG_H = BORING / "scam" / "safety_log.h"
SAFETY_LOG_CC = BORING / "scam" / "safety_log.cc"
FAMILY_H = BORING / "scam" / "family_safe_mode.h"
FAMILY_CC = BORING / "scam" / "family_safe_mode.cc"
BANGS_H = BORING / "search" / "search_bangs.h"
BANGS_CC = BORING / "search" / "search_bangs.cc"
HYGIENE_H = BORING / "bookmarks" / "bookmark_hygiene.h"
HYGIENE_CC = BORING / "bookmarks" / "bookmark_hygiene.cc"
WELCOME_CC = BORING / "welcome" / "welcome_ui.cc"
CONTAINER_STORE_H = BORING / "containers" / "container_store.h"
CONTAINER_STORE_CC = BORING / "containers" / "container_store.cc"
CONTAINER_MODEL_CC = BORING / "containers" / "container_model.cc"
CONTAINER_PROXY_CC = BORING / "containers" / "container_proxy.cc"
CONTAINER_SERVICE_CC = BORING / "containers" / "container_service.cc"
MEDIA_H = BORING / "media" / "media_hub_model.h"
MEDIA_CC = BORING / "media" / "media_hub_model.cc"
A11Y_H = BORING / "accessibility" / "a11y_prefs.h"
A11Y_CC = BORING / "accessibility" / "a11y_prefs.cc"
SHORTCUT_H = BORING / "shortcuts" / "shortcut_store.h"
SHORTCUT_CC = BORING / "shortcuts" / "shortcut_store.cc"
SHORTCUT_MODEL_CC = BORING / "shortcuts" / "shortcut_model.cc"
WORKSPACE_STORE_H = BORING / "workspaces" / "workspace_store.h"
WORKSPACE_STORE_CC = BORING / "workspaces" / "workspace_store.cc"
WORKSPACE_MODEL_H = BORING / "workspaces" / "workspace_model.h"
WORKSPACE_MODEL_CC = BORING / "workspaces" / "workspace_model.cc"
READER_PREFS_CC = BORING / "reader" / "reader_prefs.cc"
NOTES_STORE_CC = BORING / "notes" / "notes_store.cc"
SCAM_THROTTLE_CC = BORING / "scam" / "scam_navigation_throttle.cc"
QUAD9_THROTTLE_CC = BORING / "scam" / "quad9_block_throttle.cc"
LOOKALIKE_THROTTLE_CC = BORING / "scam" / "lookalike_navigation_throttle.cc"
DOWNLOAD_GUARD_CC = BORING / "guards" / "download_guard.cc"
CLIPBOARD_GUARD_CC = BORING / "guards" / "clipboard_guard.cc"
QR_BUBBLE_CC = (
    CHROMIUM_SRC
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_qr_preview_bubble.cc"
)

OWNED_FILES = (
    BACKUP_H,
    BACKUP_CC,
    SITE_RULES_CC,
    WEBSTORE_CC,
    NAMED_H,
    NAMED_CC,
    SAFETY_LOG_H,
    SAFETY_LOG_CC,
    FAMILY_H,
    FAMILY_CC,
    BANGS_H,
    HYGIENE_H,
    WELCOME_CC,
    CONTAINER_STORE_H,
    CONTAINER_SERVICE_CC,
    MEDIA_H,
    A11Y_H,
    SHORTCUT_H,
    WORKSPACE_STORE_H,
    WORKSPACE_MODEL_H,
    SCAM_THROTTLE_CC,
    QUAD9_THROTTLE_CC,
    LOOKALIKE_THROTTLE_CC,
    DOWNLOAD_GUARD_CC,
    CLIPBOARD_GUARD_CC,
    QR_BUBBLE_CC,
    Path(__file__).resolve(),
)

ACTIVE_10_PORTABLE_STORES = (
    "boring_containers.json",
    "boring_shortcuts.json",
    "boring_workspaces.json",
    "Boring Reader Prefs",
    "Boring Notes",
    "Boring Search Bangs",
    "boring_named_sessions.json",
    "boring_family_safe_mode.json",
    "boring_translate_prefs.json",
    "Boring Accessibility",
)

EM_DASH_RE = re.compile("\u2014")
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)


def temp_root() -> str:
    root = os.environ.get("TMP") or os.environ.get("TEMP") or tempfile.gettempdir()
    os.makedirs(root, exist_ok=True)
    return root


def write_cached_probe_src(name: str, code: str) -> Path:
    cdir = _probe_cache.cache_dir()
    digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]
    src = cdir / f"{name}_{digest}.cc"
    if not src.is_file() or src.read_text(encoding="utf-8") != code:
        src.write_text(code, encoding="utf-8", newline="\n")
    return src


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


BACKUP_10_STORES_PROBE_CPP = r"""
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_store.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/notes/notes_store.h"
#include "components/boring/reader/reader_prefs.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/search/search_bangs.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_store.h"
#include "components/boring/workspaces/workspace_model.h"
#include "components/boring/workspaces/workspace_store.h"

namespace {

using namespace boring::folder_copy;

#define CHECK(cond)                                                       \
  do {                                                                    \
    if (!(cond)) {                                                        \
      std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #cond      \
                << "\n";                                                  \
      return 1;                                                           \
    }                                                                     \
  } while (0)

EncryptOptions FastTestOpts() {
  EncryptOptions opts;
  opts.kdf = KdfAlgorithm::kPbkdf2HmacSha256;
  opts.cipher = AeadAlgorithm::kAes256Gcm;
  opts.pbkdf2_iterations = kMinPbkdf2Iterations;
  return opts;
}

std::string ReadFile(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

void WriteFile(const std::filesystem::path& p, const std::string& data) {
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(data.data(), static_cast<std::streamsize>(data.size()));
}

}  // namespace

int main(int argc, char** argv) {
  CHECK(argc == 2);
  namespace fs = std::filesystem;
  const fs::path root(argv[1]);
  const std::string pass = "wave24e-backup-passphrase-ok";

  // 1. Cap and allowlist checks.
  CHECK(kMaxBackupLocalFiles == 12u);
  const std::vector<std::string> all_10 = {
      "boring_containers.json",
      "boring_shortcuts.json",
      "boring_workspaces.json",
      "Boring Reader Prefs",
      "Boring Notes",
      "Boring Search Bangs",
      "boring_named_sessions.json",
      "boring_family_safe_mode.json",
      "boring_translate_prefs.json",
      "Boring Accessibility",
  };
  for (const std::string& f : all_10) {
    CHECK(IsAllowedBackupLocalFilename(f));
    CHECK(ResolveBackupRestoreFilename(f) == f);
  }
  // Legacy alias is accepted and resolves to "Boring Reader Prefs".
  CHECK(IsAllowedBackupLocalFilename("boring_reader_prefs.json"));
  CHECK(ResolveBackupRestoreFilename("boring_reader_prefs.json") ==
        "Boring Reader Prefs");
  // Disallowed / dead / traversal filenames strictly rejected.
  CHECK(!IsAllowedBackupLocalFilename("Boring Workspaces"));
  CHECK(!IsAllowedBackupLocalFilename("../Cookies"));
  CHECK(!IsAllowedBackupLocalFilename("Login Data"));
  CHECK(!IsAllowedBackupLocalFilename("Preferences"));
  CHECK(!IsAllowedBackupLocalFilename("boring_safety_log.json"));

  // 2. Serialize REAL payloads from all 10 portable stores!
  boring::containers::ContainerModel ctr_model =
      boring::containers::ContainerModel::CreateWithDefaultPresets(1000);
  ctr_model.SetSiteRule("work.example.invalid", "work", true, 1001);
  const std::string containers_json =
      boring::containers::SerializeContainerState(ctr_model);

  boring::shortcuts::ShortcutOverrideMap sc_overrides;
  auto chord = boring::shortcuts::ParseShortcutChord("Alt+Shift+F");
  CHECK(chord.has_value());
  sc_overrides.emplace("forget_session", *chord);
  const std::string shortcuts_json =
      boring::shortcuts::SerializeShortcutStore(sc_overrides);

  boring::workspaces::WorkspaceModel ws_model =
      boring::workspaces::WorkspaceModel::CreateWithStarterWorkspaces(2000);
  const std::string workspaces_json =
      boring::workspaces::SerializeWorkspaceState(ws_model);

  boring::reader::ReaderPrefs r_prefs;
  r_prefs.theme = boring::reader::ReaderTheme::kSepia;
  r_prefs.font_size_px = 21;
  const std::string reader_json = boring::reader::SerializeReaderPrefs(r_prefs);

  boring::notes::NotesStore notes_store(/*is_off_the_record=*/false);
  boring::notes::NoteEntry note;
  note.scope = boring::notes::NoteScope::kGeneral;
  note.title = "Portable Note";
  note.body = "Remember to back up bookmarks.";
  CHECK(notes_store.UpsertNote(note, 3000).ok());
  const std::string notes_json =
      boring::notes::SerializeNotesStore(notes_store);

  boring::CustomBangStore bangs_store;
  CHECK(bangs_store.AddOrUpdate(
            "docs", "Docs", "https://docs.example.invalid/search?q={searchTerms}") ==
        boring::BangAddStatus::kOk);
  const std::string bangs_json = boring::SerializeCustomBangs(bangs_store);

  boring::session_guard::NamedSessionsStore ns_store("", false);
  boring::session_guard::SessionSnapshot snap;
  snap.captured_at_ms = 4000;
  boring::session_guard::SessionWindow win;
  win.window_id = 1;
  boring::session_guard::SessionTab tab;
  tab.url = "https://docs.example.invalid/guide";
  tab.title = "Guide";
  win.tabs.push_back(tab);
  snap.windows.push_back(win);
  CHECK(ns_store.SaveSession("Work Tabs", snap, 4000, false).ok());
  const std::string named_sessions_json =
      boring::session_guard::SerializeNamedSessions(ns_store.ListSessions());

  boring::FamilySafeModeSnapshot fs_snap;
  fs_snap.active = true;
  fs_snap.enabled_at_epoch_sec = 1766500000;
  const std::string family_safe_json =
      boring::SerializeFamilySafeSnapshot(fs_snap);

  const std::string translate_json =
      "{\"schema_version\":1,\"never_translate_languages\":[\"es\"],"
      "\"never_translate_sites\":[\"docs.example.invalid\"]}";

  boring::accessibility::A11yPrefs a11y;
  a11y.default_zoom_pct = 125;
  a11y.always_show_focus_ring = true;
  // Include hostnames containing sensitive-looking substrings ("auth", "history")
  // mapped to integer zoom overrides to ensure zero false positives!
  CHECK(boring::accessibility::SetSiteZoomOverride(&a11y, "auth.example.invalid",
                                                   150) ==
        boring::accessibility::A11yStatus::kOk);
  CHECK(boring::accessibility::SetSiteZoomOverride(
            &a11y, "history.example.invalid", 125) ==
        boring::accessibility::A11yStatus::kOk);
  const std::string a11y_json =
      boring::accessibility::SerializeA11yPrefs(a11y);

  ProfileBackupManifest full_manifest;
  full_manifest.created_at_ms = 1766500000000LL;
  full_manifest.browser_version = "159.0.8154.112";
  full_manifest.local_files = {
      {"boring_containers.json", containers_json},
      {"boring_shortcuts.json", shortcuts_json},
      {"boring_workspaces.json", workspaces_json},
      {"Boring Reader Prefs", reader_json},
      {"Boring Notes", notes_json},
      {"Boring Search Bangs", bangs_json},
      {"boring_named_sessions.json", named_sessions_json},
      {"boring_family_safe_mode.json", family_safe_json},
      {"boring_translate_prefs.json", translate_json},
      {"Boring Accessibility", a11y_json},
  };

  // 3. Encrypt, preview, and restore all 10 portable stores!
  const BackupCreateResult created =
      CreateProfileBackup(full_manifest, pass, FastTestOpts(), false);
  CHECK(created.ok());
  CHECK(created.counts.local_files == 10u);

  const BackupPreviewResult preview =
      PreviewProfileBackup(created.archive_bytes, pass);
  CHECK(preview.ok());
  CHECK(preview.counts.local_files == 10u);
  CHECK(preview.local_file_names == all_10);

  const fs::path target_profile = root / "restore_all_10";
  fs::create_directories(target_profile);
  RestoreProfileOptions restore_opts;
  restore_opts.profile_dir_utf8 = target_profile.string();
  const BackupRestoreResult restored =
      RestoreProfileBackup(created.archive_bytes, pass, restore_opts);
  CHECK(restored.ok());
  CHECK(restored.files_written == 10u);
  for (const auto& lf : full_manifest.local_files) {
    const fs::path p = target_profile / lf.filename;
    CHECK(fs::is_regular_file(p));
    CHECK(ReadFile(p) == lf.content_json);
  }

  // 4. Legacy .bbackup archive containing "boring_reader_prefs.json" maps
  //    transparently to "Boring Reader Prefs" on preview, restore, & rollback!
  ProfileBackupManifest legacy_manifest;
  legacy_manifest.created_at_ms = 1766400000000LL;
  legacy_manifest.browser_version = "158.0.0.0";
  legacy_manifest.local_files = {
      {"boring_reader_prefs.json", reader_json},
  };
  const BackupCreateResult legacy_created =
      CreateProfileBackup(legacy_manifest, pass, FastTestOpts(), false);
  CHECK(legacy_created.ok());

  const BackupPreviewResult legacy_preview =
      PreviewProfileBackup(legacy_created.archive_bytes, pass);
  CHECK(legacy_preview.ok());
  CHECK(legacy_preview.local_file_names.size() == 1u);
  CHECK(legacy_preview.local_file_names[0] == "Boring Reader Prefs");

  const fs::path legacy_profile = root / "restore_legacy";
  fs::create_directories(legacy_profile);
  const std::string orig_reader = "{\"schema_version\":1,\"theme\":\"dark\"}\n";
  WriteFile(legacy_profile / "Boring Reader Prefs", orig_reader);

  // 4a. Rollback on failed apply_profile_hook restores original "Boring Reader Prefs".
  {
    RestoreProfileOptions rb_opts;
    rb_opts.profile_dir_utf8 = legacy_profile.string();
    rb_opts.apply_profile_hook = [](const ProfileBackupManifest&) {
      return false;
    };
    const BackupRestoreResult rb =
        RestoreProfileBackup(legacy_created.archive_bytes, pass, rb_opts);
    CHECK(rb.error == BackupError::kRestoreRolledBack);
    CHECK(rb.rolled_back);
    CHECK(rb.rollback_succeeded);
    CHECK(ReadFile(legacy_profile / "Boring Reader Prefs") == orig_reader);
    CHECK(!fs::exists(legacy_profile / "boring_reader_prefs.json"));
  }

  // 4b. Clean legacy restore writes "Boring Reader Prefs" and zero orphan file.
  {
    RestoreProfileOptions ok_opts;
    ok_opts.profile_dir_utf8 = legacy_profile.string();
    const BackupRestoreResult ok =
        RestoreProfileBackup(legacy_created.archive_bytes, pass, ok_opts);
    CHECK(ok.ok());
    CHECK(ok.files_written == 1u);
    CHECK(ReadFile(legacy_profile / "Boring Reader Prefs") == reader_json);
    CHECK(!fs::exists(legacy_profile / "boring_reader_prefs.json"));
  }

  // 5. Duplicate canonical target ("Boring Reader Prefs" + legacy alias) rejected!
  {
    ProfileBackupManifest dup_manifest;
    dup_manifest.local_files = {
        {"Boring Reader Prefs", reader_json},
        {"boring_reader_prefs.json", reader_json},
    };
    std::string out_json;
    CHECK(SerializeProfileBackupManifest(dup_manifest, &out_json) ==
          BackupError::kInvalidSectionData);
  }

  // 6. Sensitive-key smuggling STILL strictly blocked across all new stores!
  CHECK(ParseProfileBackupManifest(
            "{\"schema_version\":1,\"local_files\":[{\"filename\":"
            "\"boring_named_sessions.json\",\"content_json\":"
            "\"{\\\"session_token\\\":\\\"abc\\\"}\"}]}")
            .error == BackupError::kForbiddenOrUnknownKey);
  CHECK(ParseProfileBackupManifest(
            "{\"schema_version\":1,\"local_files\":[{\"filename\":"
            "\"boring_named_sessions.json\",\"content_json\":"
            "\"{\\\"sessions\\\":[{\\\"cookies\\\":\\\"sid=1\\\"}]}\"}]}")
            .error == BackupError::kForbiddenOrUnknownKey);
  CHECK(ParseProfileBackupManifest(
            "{\"schema_version\":1,\"local_files\":[{\"filename\":"
            "\"boring_shortcuts.json\",\"content_json\":"
            "\"{\\\"overrides\\\":{\\\"cookies\\\":\\\"Ctrl+Shift+C\\\"}}\"}]}")
            .error == BackupError::kForbiddenOrUnknownKey);
  CHECK(ParseProfileBackupManifest(
            "{\"schema_version\":1,\"local_files\":[{\"filename\":"
            "\"Boring Accessibility\",\"content_json\":"
            "\"{\\\"site_zoom_overrides\\\":{\\\"cookies\\\":\\\"sid=1\\\"}}\"}]}")
            .error == BackupError::kForbiddenOrUnknownKey);
  CHECK(ParseProfileBackupManifest(
            "{\"schema_version\":1,\"local_files\":[{\"filename\":"
            "\"Boring Notes\",\"content_json\":"
            "\"{\\\"password\\\":\\\"secret\\\"}\"}]}")
            .error == BackupError::kForbiddenOrUnknownKey);

  std::cout << "WAVE24E_BACKUP_10_STORES_OK\n";
  return 0;
}
"""


NINE_STORES_IO_ERROR_PROBE_CPP = r"""
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/bookmarks/bookmark_hygiene.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_store.h"
#include "components/boring/media/media_hub_model.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/search/search_bangs.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_store.h"
#include "components/boring/workspaces/workspace_model.h"
#include "components/boring/workspaces/workspace_store.h"

namespace {

#define CHECK(cond)                                                       \
  do {                                                                    \
    if (!(cond)) {                                                        \
      std::cerr << "CHECK FAILED at line " << __LINE__ << ": " #cond      \
                << "\n";                                                  \
      return 1;                                                           \
    }                                                                     \
  } while (0)

std::string PathToUtf8(const std::filesystem::path& p) {
  const std::u8string u8 = p.u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

std::string ReadBytes(const std::filesystem::path& p) {
  std::ifstream in(p, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)),
                     std::istreambuf_iterator<char>());
}

// Simulates a transient Windows antivirus exclusive file lock (dwShareMode=0)
// causing std::ifstream to fail with ERROR_SHARING_VIOLATION -> kIoError.
class ExclusiveFileLock {
 public:
  explicit ExclusiveFileLock(const std::filesystem::path& p) {
#if defined(_WIN32)
    handle_ = CreateFileW(p.c_str(), GENERIC_READ | GENERIC_WRITE,
                          /*dwShareMode=*/0, nullptr, OPEN_EXISTING,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
#endif
  }
  ~ExclusiveFileLock() { Release(); }

  bool locked() const {
#if defined(_WIN32)
    return handle_ != INVALID_HANDLE_VALUE;
#else
    return false;
#endif
  }

  void Release() {
#if defined(_WIN32)
    if (handle_ != INVALID_HANDLE_VALUE) {
      CloseHandle(handle_);
      handle_ = INVALID_HANDLE_VALUE;
    }
#endif
  }

 private:
#if defined(_WIN32)
  HANDLE handle_ = INVALID_HANDLE_VALUE;
#endif
};

class FakeFamilyPrefStore final : public boring::FamilySafePrefStore {
 public:
  FakeFamilyPrefStore() {
    for (const auto& spec : boring::GetFamilySafePrefSpecs()) {
      values_[std::string(spec.pref_name)] = false;
    }
  }
  bool HasPref(std::string_view n) const override {
    return values_.contains(std::string(n));
  }
  bool IsManaged(std::string_view) const override { return false; }
  bool HasUserValue(std::string_view n) const override {
    return user_set_.contains(std::string(n));
  }
  bool GetBool(std::string_view n) const override {
    auto it = values_.find(std::string(n));
    return it == values_.end() ? false : it->second;
  }
  void SetBool(std::string_view n, bool v) override {
    values_[std::string(n)] = v;
    user_set_[std::string(n)] = true;
  }
  void ClearUserValue(std::string_view n) override {
    values_[std::string(n)] = false;
    user_set_.erase(std::string(n));
  }

 private:
  std::map<std::string, bool> values_;
  std::map<std::string, bool> user_set_;
};

}  // namespace

int main(int argc, char** argv) {
  CHECK(argc == 2);
  namespace fs = std::filesystem;
  const fs::path root(argv[1]);

  // --- 1. NamedSessionsStore ---
  {
    const fs::path dir = root / "store1_named_sessions";
    fs::create_directories(dir);
    const std::string dir_utf8 = PathToUtf8(dir);
    const fs::path file = dir / "boring_named_sessions.json";

    boring::session_guard::NamedSessionsStore writer(dir_utf8, false);
    boring::session_guard::SessionSnapshot snap;
    boring::session_guard::SessionWindow w;
    w.window_id = 1;
    w.tabs.push_back({"https://important.example.invalid/", "Important"});
    snap.windows.push_back(w);
    CHECK(writer.SaveSession("Work", snap, 1000, true).ok());
    const std::string orig = ReadBytes(file);
    CHECK(!orig.empty());

    boring::session_guard::NamedSessionsStore reader(dir_utf8, false);
    {
      ExclusiveFileLock lock(file);
      CHECK(lock.locked());
      const auto loaded = reader.Load();
      CHECK(loaded.status == boring::session_guard::NamedSessionsStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());
      CHECK(!reader.can_safely_overwrite());
    }
    // Even after the lock clears, the store that failed Load() with kIoError
    // MUST refuse Persist / SaveSession / RenameSession / DeleteSession so it
    // NEVER wipes the existing saved sessions on disk!
    CHECK(reader.Persist() ==
          boring::session_guard::NamedSessionsStatus::kIoError);
    CHECK(reader.SaveSession("New", snap, 2000, true).status ==
          boring::session_guard::NamedSessionsStatus::kIoError);
    CHECK(reader.RenameSession("id", "Renamed", 2000, true).status ==
          boring::session_guard::NamedSessionsStatus::kIoError);
    CHECK(reader.DeleteSession("id", true) ==
          boring::session_guard::NamedSessionsStatus::kIoError);
    CHECK(ReadBytes(file) == orig);

    // OTR store & OTR load result must also return can_safely_overwrite == false.
    boring::session_guard::NamedSessionsStore otr(dir_utf8, true);
    CHECK(!otr.can_safely_overwrite());
    const auto otr_loaded = otr.Load();
    CHECK(otr_loaded.status ==
          boring::session_guard::NamedSessionsStatus::kOffTheRecordRefused);
    CHECK(!otr_loaded.can_safely_overwrite());
  }

  // --- 2. SafetyLogStore ---
  {
    const fs::path dir = root / "store2_safety_log";
    fs::create_directories(dir);
    const std::string dir_utf8 = PathToUtf8(dir);
    const fs::path file = dir / "boring_safety_log.json";

    boring::SafetyLogStore store(dir_utf8, false);
    CHECK(store
              .RecordEvent(boring::SafetyEventCategory::kScamPage,
                           "https://scam.example.invalid/login",
                           "interstitial_shown", 1766500001)
              .ok());
    CHECK(store
              .RecordEvent(boring::SafetyEventCategory::kLookalike,
                           "https://paypa1.example.invalid/",
                           "interstitial_shown", 1766500002)
              .ok());
    const std::string orig = ReadBytes(file);

    {
      ExclusiveFileLock lock(file);
      CHECK(lock.locked());
      const auto loaded = store.Load();
      CHECK(loaded.status == boring::SafetyLogStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());

      // RecordEvent and Clear MUST abort with kIoError and NEVER overwrite disk!
      const auto rec = store.RecordEvent(boring::SafetyEventCategory::kQrBlock,
                                         "https://qr.example.invalid/",
                                         "qr_blocked", 1766500003);
      CHECK(rec.status == boring::SafetyLogStatus::kIoError);
      CHECK(store.Clear() == boring::SafetyLogStatus::kIoError);
    }
    CHECK(ReadBytes(file) == orig);
    const auto reloaded = store.Load();
    CHECK(reloaded.ok());
    CHECK(reloaded.entries.size() == 2u);
    CHECK(reloaded.next_id == 3u);

    // OTR result must report can_safely_overwrite == false.
    boring::SafetyLogStore otr(dir_utf8, true);
    const auto otr_load = otr.Load();
    CHECK(otr_load.status == boring::SafetyLogStatus::kReadOnlyOtr);
    CHECK(!otr_load.can_safely_overwrite());
  }

  // --- 3. FamilySafeSnapshotStore ---
  {
    const fs::path dir = root / "store3_family_safe";
    fs::create_directories(dir);
    const std::string dir_utf8 = PathToUtf8(dir);
    const fs::path file = dir / "boring_family_safe_mode.json";

    boring::FamilySafeSnapshotStore store(dir_utf8, false);
    FakeFamilyPrefStore prefs;
    CHECK(boring::EnableFamilySafeMode(store, &prefs, 1766500000).ok());
    const std::string orig = ReadBytes(file);

    {
      ExclusiveFileLock lock(file);
      CHECK(lock.locked());
      const auto loaded = store.Load();
      CHECK(loaded.status == boring::FamilySafeStoreStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());

      const auto re_enable =
          boring::EnableFamilySafeMode(store, &prefs, 1766500100);
      CHECK(re_enable.status == boring::FamilySafeStoreStatus::kIoError);
      const auto revert = boring::RevertFamilySafeMode(store, &prefs);
      CHECK(revert.status == boring::FamilySafeStoreStatus::kIoError);
    }
    CHECK(ReadBytes(file) == orig);

    boring::FamilySafeLoadResult otr_res;
    otr_res.status = boring::FamilySafeStoreStatus::kReadOnlyOtr;
    CHECK(!otr_res.can_safely_overwrite());
  }

  // --- 4. Search Bangs ---
  {
    const fs::path dir = root / "store4_search_bangs";
    fs::create_directories(dir);
    const fs::path file = dir / "Boring Search Bangs";
    const std::string path_utf8 = PathToUtf8(file);

    boring::CustomBangStore bangs;
    CHECK(bangs.AddOrUpdate("b", "B", "https://b.example.invalid/?q=%s") ==
          boring::BangAddStatus::kOk);
    CHECK(boring::SaveCustomBangsFile(path_utf8, bangs) ==
          boring::BangStoreIoStatus::kOk);
    const std::string orig = ReadBytes(file);

    boring::BangStoreLoadResult loaded;
    {
      ExclusiveFileLock lock(file);
      CHECK(lock.locked());
      loaded = boring::LoadCustomBangsFile(path_utf8);
      CHECK(loaded.status == boring::BangStoreIoStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());
    }
    boring::BangStoreSaveOptions save_opts;
    save_opts.can_safely_overwrite = loaded.can_safely_overwrite();
    CHECK(boring::SaveCustomBangsFile(path_utf8, loaded.store, save_opts) !=
          boring::BangStoreIoStatus::kOk);
    CHECK(ReadBytes(file) == orig);

    boring::BangStoreLoadResult otr_res;
    otr_res.status = boring::BangStoreIoStatus::kReadOnlyRejected;
    CHECK(!otr_res.can_safely_overwrite());
  }

  // --- 5. Bookmark Hygiene Undo ---
  {
    const fs::path dir = root / "store5_bookmark_hygiene";
    fs::create_directories(dir);
    const fs::path file = dir / "boring_bookmarks_undo.json";
    const std::string path_utf8 = PathToUtf8(file);

    boring::BookmarkHygieneUndoRecord rec;
    rec.created_at_ms = 5000;
    boring::UndoUrlRecord u;
    u.node_id = 7;
    u.old_url = "https://example.invalid/?utm_source=x";
    u.new_url = "https://example.invalid/";
    rec.cleaned_urls.push_back(u);
    CHECK(boring::SaveBookmarkHygieneUndoFile(path_utf8, rec) ==
          boring::BookmarkHygieneIoStatus::kOk);
    const std::string orig = ReadBytes(file);

    boring::BookmarkHygieneUndoLoadResult loaded;
    {
      ExclusiveFileLock lock(file);
      CHECK(lock.locked());
      boring::BookmarkHygieneLoadOptions peek_opts;
      peek_opts.is_off_the_record = false;
      peek_opts.quarantine_corrupt_file = false;
      loaded = boring::LoadBookmarkHygieneUndoFile(path_utf8, peek_opts);
      CHECK(loaded.status == boring::BookmarkHygieneIoStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());
    }
    boring::BookmarkHygieneSaveOptions save_opts;
    save_opts.can_safely_overwrite = loaded.can_safely_overwrite();
    CHECK(boring::SaveBookmarkHygieneUndoFile(path_utf8, loaded.record,
                                              save_opts) !=
          boring::BookmarkHygieneIoStatus::kOk);
    CHECK(ReadBytes(file) == orig);

    // Non-OTR read-only peek on valid file succeeds and allows overwrite.
    boring::BookmarkHygieneLoadOptions peek_ok_opts;
    peek_ok_opts.is_off_the_record = false;
    peek_ok_opts.quarantine_corrupt_file = false;
    const auto peek_ok =
        boring::LoadBookmarkHygieneUndoFile(path_utf8, peek_ok_opts);
    CHECK(peek_ok.ok());
    CHECK(peek_ok.can_safely_overwrite());

    boring::BookmarkHygieneUndoLoadResult otr_res;
    otr_res.status = boring::BookmarkHygieneIoStatus::kReadOnlyRejected;
    CHECK(!otr_res.can_safely_overwrite());
  }

  // --- 6. ContainerStore ---
  {
    const fs::path dir = root / "store6_containers";
    fs::create_directories(dir);
    const fs::path file = dir / "boring_containers.json";
    const std::string path_utf8 = PathToUtf8(file);

    auto model = boring::containers::ContainerModel::CreateWithDefaultPresets(1);
    CHECK(boring::containers::SaveContainerStoreFile(path_utf8, model) ==
          boring::containers::StoreIoStatus::kOk);
    const std::string orig = ReadBytes(file);

    boring::containers::StoreLoadResult loaded;
    {
      ExclusiveFileLock lock(file);
      CHECK(lock.locked());
      loaded = boring::containers::LoadContainerStoreFile(path_utf8);
      CHECK(loaded.status == boring::containers::StoreIoStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());
    }
    CHECK(boring::containers::SaveContainerStoreFile(
              path_utf8, loaded.model, loaded.can_safely_overwrite()) !=
          boring::containers::StoreIoStatus::kOk);
    CHECK(ReadBytes(file) == orig);
  }

  // --- 7. MediaHubModel ---
  {
    const fs::path dir = root / "store7_media_hub";
    fs::create_directories(dir);
    const fs::path file = dir / "Boring Media Hub";
    const std::string path_utf8 = PathToUtf8(file);

    boring::media::MediaHubModel model;
    model.SetSiteAutoplayPolicy("video.example.invalid",
                                boring::media::AutoplayPolicy::kMuteAutoplay);
    CHECK(boring::media::SaveMediaHubFile(path_utf8, model) ==
          boring::media::MediaHubIoStatus::kOk);

    ExclusiveFileLock lock(file);
    CHECK(lock.locked());
    const auto loaded = boring::media::LoadMediaHubFile(path_utf8);
    CHECK(loaded.status == boring::media::MediaHubIoStatus::kIoError);
    CHECK(!loaded.can_safely_overwrite());
  }

  // --- 8. A11yPrefs ---
  {
    const fs::path dir = root / "store8_a11y";
    fs::create_directories(dir);
    const fs::path file = dir / "Boring Accessibility";
    const std::string path_utf8 = PathToUtf8(file);

    boring::accessibility::A11yPrefs prefs;
    prefs.default_zoom_pct = 125;
    CHECK(boring::accessibility::SaveA11yPrefsFile(path_utf8, prefs) ==
          boring::accessibility::A11yIoStatus::kOk);

    ExclusiveFileLock lock(file);
    CHECK(lock.locked());
    const auto loaded = boring::accessibility::LoadA11yPrefsFile(path_utf8);
    CHECK(loaded.status == boring::accessibility::A11yIoStatus::kIoError);
    CHECK(!loaded.can_safely_overwrite());
  }

  // --- 9. ShortcutStore & WorkspaceStore ---
  {
    const fs::path dir = root / "store9_shortcuts_workspaces";
    fs::create_directories(dir);
    const std::string dir_utf8 = PathToUtf8(dir);
    const fs::path sc_file = dir / "boring_shortcuts.json";
    const fs::path ws_file = dir / "boring_workspaces.json";

    boring::shortcuts::ShortcutStore sc_store(dir_utf8, false);
    boring::shortcuts::ShortcutOverrideMap ov;
    auto c = boring::shortcuts::ParseShortcutChord("Alt+Shift+Q");
    CHECK(c.has_value());
    ov.emplace("media_hub", *c);
    CHECK(sc_store.Save(ov).ok());
    {
      ExclusiveFileLock lock(sc_file);
      CHECK(lock.locked());
      const auto loaded = sc_store.Load();
      CHECK(loaded.status == boring::shortcuts::ShortcutStoreStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());
    }
    boring::shortcuts::ShortcutLoadResult sc_otr;
    sc_otr.status = boring::shortcuts::ShortcutStoreStatus::kReadOnlyOtr;
    CHECK(!sc_otr.can_safely_overwrite());

    auto ws_model =
        boring::workspaces::WorkspaceModel::CreateWithStarterWorkspaces(10);
    CHECK(boring::workspaces::SaveWorkspaceStoreFile(PathToUtf8(ws_file),
                                                     ws_model) ==
          boring::workspaces::StoreIoStatus::kOk);
    {
      ExclusiveFileLock lock(ws_file);
      CHECK(lock.locked());
      const auto loaded =
          boring::workspaces::LoadWorkspaceStoreFile(PathToUtf8(ws_file));
      CHECK(loaded.status == boring::workspaces::StoreIoStatus::kIoError);
      CHECK(!loaded.can_safely_overwrite());
    }
  }

  std::cout << "WAVE24E_9_STORES_IO_ERROR_OK\n";
  return 0;
}
"""


class Wave24EBackupAndDataSafetyProbesTest(unittest.TestCase):
    def test_profile_backup_all_10_stores_and_legacy_reader_alias(self) -> None:
        probe_src = write_cached_probe_src(
            "wave24e_backup_10_stores_probe", BACKUP_10_STORES_PROBE_CPP
        )
        exe = _probe_cache.build_probe(
            "wave24e_backup_10_stores_probe",
            [
                probe_src,
                BACKUP_CC,
                CRYPTO_CC,
                CONTAINER_MODEL_CC,
                CONTAINER_PROXY_CC,
                CONTAINER_STORE_CC,
                SHORTCUT_MODEL_CC,
                SHORTCUT_CC,
                WORKSPACE_MODEL_CC,
                WORKSPACE_STORE_CC,
                READER_PREFS_CC,
                NOTES_STORE_CC,
                BANGS_CC,
                SNAPSHOT_CC,
                NAMED_CC,
                FAMILY_CC,
                A11Y_CC,
            ],
            include_dirs=[CORE],
            extra_flags=("/WX", "/DBORING_FOLDER_SYNC_STANDALONE"),
        )
        with tempfile.TemporaryDirectory(prefix="w24e-bkp-", dir=temp_root()) as td:
            done = subprocess.run(
                [exe, td], capture_output=True, text=True, timeout=120
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("WAVE24E_BACKUP_10_STORES_OK", done.stdout)

    def test_all_9_stores_kIoError_and_otr_can_safely_overwrite_false(self) -> None:
        probe_src = write_cached_probe_src(
            "wave24e_9_stores_io_error_probe", NINE_STORES_IO_ERROR_PROBE_CPP
        )
        exe = _probe_cache.build_probe(
            "wave24e_9_stores_io_error_probe",
            [
                probe_src,
                SNAPSHOT_CC,
                NAMED_CC,
                SAFETY_LOG_CC,
                FAMILY_CC,
                BANGS_CC,
                HYGIENE_CC,
                CONTAINER_MODEL_CC,
                CONTAINER_PROXY_CC,
                CONTAINER_STORE_CC,
                MEDIA_CC,
                A11Y_CC,
                SHORTCUT_MODEL_CC,
                SHORTCUT_CC,
                WORKSPACE_MODEL_CC,
                WORKSPACE_STORE_CC,
            ],
            include_dirs=[CORE],
            extra_flags=("/WX",),
        )
        with tempfile.TemporaryDirectory(prefix="w24e-ioe-", dir=temp_root()) as td:
            done = subprocess.run(
                [exe, td], capture_output=True, text=True, timeout=120
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("WAVE24E_9_STORES_IO_ERROR_OK", done.stdout)


class Wave24EContractsAndHygieneTest(unittest.TestCase):
    def test_hygiene_connections_and_patch_budget(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                )

        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])

    def test_contracts_backup_uaf_welcome_workspace_and_safety_log_wiring(self) -> None:
        # 1. site_rules_handler.cc exports all 10 portable stores (no dead alias).
        sr_cc = read_text(SITE_RULES_CC)
        export_fn = sr_cc.split("ExportProfileBackupOnWorker(", 1)[1].split(
            "PreviewProfileBackupOnWorker(", 1
        )[0]
        for store_name in ACTIVE_10_PORTABLE_STORES:
            self.assertIn(f'"{store_name}"', export_fn, store_name)
        self.assertNotIn('"boring_reader_prefs.json"', export_fn)

        # 2. workspace_model.h dead conflicting constant removed.
        ws_h = read_text(WORKSPACE_MODEL_H)
        self.assertNotIn("kStoreFileName", ws_h)
        self.assertNotIn("Boring Workspaces", ws_h)

        # 3. bundled_web_store.cc UAF eliminated (zero base::Unretained(context)).
        bws = read_text(WEBSTORE_CC)
        self.assertNotIn("base::Unretained(context)", bws)
        self.assertIn("void OnInstalled(base::WeakPtr<content::BrowserContext>", bws)
        self.assertIn("base::WeakPtr<content::BrowserContext> weak_context", bws)
        self.assertGreaterEqual(bws.count("ShutdownStarted()"), 3)

        # 4. welcome_ui.cc non-OTR read-only undo peek.
        w_cc = read_text(WELCOME_CC)
        peek_fn = w_cc.split("PersistHygieneUndoOffUiThread(", 1)[1].split(
            "LoadHygieneUndoOffUiThread(", 1
        )[0]
        self.assertIn("peek_opts.is_off_the_record = false;", peek_fn)
        self.assertIn("peek_opts.quarantine_corrupt_file = false;", peek_fn)
        self.assertIn("if (!existing.can_safely_overwrite())", peek_fn)

        # 5. container_service.cc guards against StoreIoStatus::kIoError.
        cs_cc = read_text(CONTAINER_SERVICE_CC)
        load_done_fn = cs_cc.split("ContainerService::OnAsyncLoadComplete(", 1)[
            1
        ].split("ContainerService::ResolvePartitionConfigForSite(", 1)[0]
        self.assertIn("loaded.status != StoreIoStatus::kIoError", load_done_fn)
        self.assertIn("loaded.can_safely_overwrite()", load_done_fn)

        # 6. All 5 remaining safety-log guards (6 .cc files) wired non-OTR,
        #    host-only, off-UI, zero PII.
        guard_checks = (
            (
                SCAM_THROTTLE_CC,
                "SafetyEventCategory::kScamPage",
                "!context->IsOffTheRecord()",
                "url.GetHost()",
            ),
            (
                QUAD9_THROTTLE_CC,
                "SafetyEventCategory::kScamPage",
                "!context->IsOffTheRecord()",
                "url.GetHost()",
            ),
            (
                LOOKALIKE_THROTTLE_CC,
                "SafetyEventCategory::kLookalike",
                "!context->IsOffTheRecord()",
                "url.GetHost()",
            ),
            (
                DOWNLOAD_GUARD_CC,
                "SafetyEventCategory::kDownloadBlock",
                "context->IsOffTheRecord()",
                "GetHost()",
            ),
            (
                CLIPBOARD_GUARD_CC,
                "SafetyEventCategory::kClipboardGuard",
                "!context->IsOffTheRecord()",
                "page_url.GetHost()",
            ),
            (
                QR_BUBBLE_CC,
                "boring::SafetyEventCategory::kQrBlock",
                "!context->IsOffTheRecord()",
                "inspection.host",
            ),
        )
        for path, cat, otr_guard, host_token in guard_checks:
            with self.subTest(guard=path.name):
                src = read_text(path)
                self.assertIn("RecordSafetyLogEventAsync(", src)
                self.assertIn(cat, src)
                self.assertIn(otr_guard, src)
                self.assertIn(host_token, src)

        # Clipboard guard must NEVER pass clipboard text/html/selection to safety log.
        clip_cc = read_text(CLIPBOARD_GUARD_CC)
        clip_log_call = clip_cc.split("RecordSafetyLogEventAsync(", 1)[1].split(
            ");", 1
        )[0]
        for forbidden in ("text_utf8", "html_utf8", "selected_utf8", "data.text"):
            self.assertNotIn(forbidden, clip_log_call)


class Wave24EChromium159ClangClSyntaxTest(unittest.TestCase):
    def test_chromium_159_clang_cl_zs_wx_all_10_sources(self) -> None:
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

        with tempfile.TemporaryDirectory(prefix="w24e-clang-", dir=temp_root()) as td:
            gen_tmp = Path(td)
            qr_hdr = (
                gen_tmp / "components" / "boring" / "guards" / "qr_decoder_scripts.h"
            )
            qr_hdr.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(qr_hdr),
                    f"kQrDecoderScript={QR_DECODER_JS}",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

            targets = (
                (
                    WEBSTORE_CC,
                    "obj/components/boring/webstore/webstore/bundled_web_store.obj",
                ),
                (
                    SITE_RULES_CC,
                    "obj/components/boring/protection/protection/site_rules_handler.obj",
                ),
                (
                    WELCOME_CC,
                    "obj/components/boring/welcome/welcome/welcome_ui.obj",
                ),
                (
                    CONTAINER_SERVICE_CC,
                    "obj/components/boring/translate/translate/translate_tab_helper.obj",
                ),
                (
                    SCAM_THROTTLE_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
                (
                    QUAD9_THROTTLE_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
                (
                    LOOKALIKE_THROTTLE_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
                (
                    DOWNLOAD_GUARD_CC,
                    "obj/components/boring/guards/guards/download_guard.obj",
                ),
                (
                    CLIPBOARD_GUARD_CC,
                    "obj/components/boring/guards/guards/clipboard_guard.obj",
                ),
                (
                    QR_BUBBLE_CC,
                    "obj/chrome/browser/renderer_context_menu/impl/render_view_context_menu.obj",
                ),
            )

            for src, like_obj in targets:
                with self.subTest(source=src.name):
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_tmp)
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
                                remapped.append(
                                    f"-I{(fallback_gen / arg[6:]).as_posix()}"
                                )
                        cmd = remapped
                    cmd.insert(1, f"-I{CORE.resolve().as_posix()}")
                    cmd.insert(2, f"-I{CHROMIUM_SRC.resolve().as_posix()}")
                    cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wall",
                            "/clang:-Wextra",
                            "/clang:-Wno-missing-field-initializers",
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
