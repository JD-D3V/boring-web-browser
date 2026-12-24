// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SESSION_GUARD_NAMED_SESSIONS_STORE_H_
#define COMPONENTS_BORING_SESSION_GUARD_NAMED_SESSIONS_STORE_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/session_guard/session_snapshot.h"

namespace boring::session_guard {

// Pure C++20 Named Session Snapshots & Multi-Window Session Manager store.
//
// Persists user-named multi-window snapshots at:
//   <Profile>/boring_named_sessions.json
// using a versioned, deterministic schema v1 JSON format compatible with
// portable .bbackup profile backups (<= 4 MiB flat profile-local JSON, zero
// OS paths, zero credentials, zero incognito/OTR data).
//
// Security, privacy, and durability invariants:
//   1. Hard bounds protect against memory exhaustion and restore floods:
//        - kMaxNamedSessions = 64
//        - kMaxNamedSessionWindows = 16 per session
//        - kMaxNamedSessionTabs = 512 per session
//        - kMaxNamedSessionNameBytes = 128
//        - kMaxNamedSessionsFileBytes = 4 MiB
//   2. Strict sanitization reusing session_snapshot.h:
//        - HTTP/HTTPS URLs only (rejects javascript:, data:, file:, chrome:,
//          boring:, blob:, view-source:, about:, etc.).
//        - Userinfo/credentials (user:pass@) unconditionally stripped.
//        - Incognito/OTR windows and tabs are NEVER captured, stored,
//          serialized, parsed, or exported.
//   3. Crash-safe atomic persistence:
//        - FlushFileBuffers + MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)
//          on Windows; fsync + rename on POSIX.
//        - Corrupt/oversized JSON files are quarantined to
//          boring_named_sessions.json.corrupt.bak (never in OTR mode).
//        - Payloads with schema_version > 1 return kNewerSchemaVersion with
//          can_safely_overwrite() == false and are never clobbered.
//   4. Strict OTR guard:
//        - In Off-The-Record mode, ZERO disk reads or writes occur, and
//          regular-profile named sessions are NEVER exposed.
//
// Kept 100% free of Chromium headers and external dependencies so offline
// probes, libFuzzer targets, and Chromium 159 builds compile the exact same
// production sources directly.

inline constexpr uint32_t kNamedSessionsSchemaVersion = 1;
inline constexpr std::string_view kNamedSessionsFileName =
    "boring_named_sessions.json";

inline constexpr size_t kMaxNamedSessions = 64;
inline constexpr size_t kMaxNamedSessionWindows = 16;
inline constexpr size_t kMaxNamedSessionTabs = 512;
inline constexpr size_t kMaxNamedSessionNameBytes = 128;
inline constexpr size_t kMaxNamedSessionIdBytes = 64;
inline constexpr size_t kMaxNamedSessionsFileBytes = 4 * 1024 * 1024;

struct NamedSession {
  // Stable unique metadata-safe identifier ([A-Za-z0-9_-]{1,64}).
  std::string id;
  // Sanitized UTF-8 display name (non-empty, <= 128 bytes, no control chars
  // or credentialed URLs).
  std::string name;
  int64_t created_at_ms = 0;
  int64_t updated_at_ms = 0;
  // Sanitized multi-window snapshot (<= 16 windows, <= 512 tabs, HTTP(S) only,
  // zero OTR windows).
  SessionSnapshot snapshot;

  // Inline count helpers so header-only consumers (such as
  // command_palette_model.cc in standalone probes) inspect counts without
  // extra link dependencies.
  size_t WindowCount() const { return snapshot.windows.size(); }

  size_t TabCount() const {
    size_t total = 0;
    for (const SessionWindow& win : snapshot.windows) {
      total += win.tabs.size();
    }
    return total;
  }

  bool CheckInvariants(std::string* error_out = nullptr) const;

  bool operator==(const NamedSession& other) const = default;
};

enum class NamedSessionsStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
  kOffTheRecordRefused,
  kCapacityExceeded,
  kInvalidArgument,
  kEmptySnapshot,
  kIoError,
};

std::string_view NamedSessionsStatusToString(NamedSessionsStatus status);

struct NamedSessionsParseResult {
  NamedSessionsStatus status = NamedSessionsStatus::kOk;
  uint64_t parsed_schema_version = kNamedSessionsSchemaVersion;
  std::vector<NamedSession> sessions;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  size_t dropped_incognito_windows = 0;
  size_t dropped_invalid_urls = 0;
  size_t stripped_credentials = 0;

  bool ok() const { return status == NamedSessionsStatus::kOk; }
  bool has_usable_data() const {
    return status == NamedSessionsStatus::kOk ||
           status == NamedSessionsStatus::kRecoveredPartial;
  }
  bool can_safely_overwrite() const {
    return status != NamedSessionsStatus::kNewerSchemaVersion &&
           status != NamedSessionsStatus::kIoError &&
           status != NamedSessionsStatus::kOffTheRecordRefused;
  }
};

struct NamedSessionsLoadOptions {
  bool is_off_the_record = false;
  bool quarantine_corrupt_file = true;
};

struct NamedSessionsLoadResult {
  NamedSessionsStatus status = NamedSessionsStatus::kOk;
  uint64_t parsed_schema_version = kNamedSessionsSchemaVersion;
  std::vector<NamedSession> sessions;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  std::string corrupt_backup_path;

  bool ok() const { return status == NamedSessionsStatus::kOk; }
  bool has_usable_data() const {
    return status == NamedSessionsStatus::kOk ||
           status == NamedSessionsStatus::kRecoveredPartial;
  }
  bool can_safely_overwrite() const {
    return status != NamedSessionsStatus::kNewerSchemaVersion &&
           status != NamedSessionsStatus::kIoError &&
           status != NamedSessionsStatus::kOffTheRecordRefused;
  }
};

struct NamedSessionMutationResult {
  NamedSessionsStatus status = NamedSessionsStatus::kOk;
  std::optional<NamedSession> session;

  bool ok() const { return status == NamedSessionsStatus::kOk; }
};

// Profile path builder: <profile_dir_utf8>/boring_named_sessions.json.
std::string NamedSessionsPathUtf8(std::string_view profile_dir_utf8);

// Sanitizes a user-supplied session snapshot name: strips control characters,
// collapses whitespace, redacts any embedded credentialed URLs, and truncates
// cleanly at UTF-8 codepoint boundaries within kMaxNamedSessionNameBytes.
std::string SanitizeNamedSessionName(std::string_view raw_name);

// Generates a deterministic UTC timestamped name such as
// "Session 2026-12-23 16:45 UTC" (or "Session Snapshot" when now_ms <= 0).
std::string GenerateDefaultSessionName(int64_t now_ms);

// Produces an invariant-clean copy of |raw| reusing SanitizeSessionSnapshot()
// and enforcing the tighter named-session caps (<= 16 windows, <= 512 tabs).
SessionSnapshot SanitizeNamedSessionSnapshot(
    const SessionSnapshot& raw,
    SanitizeStats* stats_out = nullptr);

// Serializes |sessions| into canonical, deterministic UTF-8 JSON guaranteed to
// fit within kMaxNamedSessionsFileBytes (4 MiB), <= 64 sessions, <= 16 windows
// and <= 512 tabs per session, HTTP(S)-only URLs, zero credentials, and zero
// OTR windows. Sets |*truncated_out| to true if any valid session had to be
// omitted to stay within kMaxNamedSessions or kMaxNamedSessionsFileBytes.
std::string SerializeNamedSessions(const std::vector<NamedSession>& sessions,
                                   bool* truncated_out = nullptr);

// Parses UTF-8 JSON into bounded, invariant-clean NamedSession entries.
// Flags schema_version > 1 as kNewerSchemaVersion (can_safely_overwrite ==
// false) and salvages valid entries on partial corruption.
NamedSessionsParseResult ParseNamedSessionsJson(std::string_view json);

// Exports a sanitized, Markdown-escaped representation of |session| listing
// every non-OTR window and its sanitized HTTP(S) tabs.
std::string ExportSessionMarkdown(const NamedSession& session);

// Atomic, mutex-serialized on-disk read-modify-write helpers for worker
// threads. Strictly abort on kIoError or kNewerSchemaVersion (never wiping
// existing saved sessions on transient I/O errors) and refuse OTR mode.
NamedSessionMutationResult SaveSessionToDiskAtomic(
    std::string_view profile_dir_utf8,
    std::string_view name,
    const SessionSnapshot& snapshot,
    int64_t now_ms,
    bool is_off_the_record = false);
NamedSessionsStatus DeleteSessionFromDiskAtomic(
    std::string_view profile_dir_utf8,
    std::string_view session_id,
    bool is_off_the_record = false);

// Process-wide opaque singleton slot allowing embedders to share one
// SequencedTaskRunner across separate translation units without header cycles.
void* GetOrInitSharedNamedSessionsRunnerSlot(void* (*factory)());

// Per-profile Named Session Snapshots store.
class NamedSessionsStore {
 public:
  explicit NamedSessionsStore(std::string profile_dir_utf8 = "",
                              bool is_off_the_record = false);
  ~NamedSessionsStore();

  NamedSessionsStore(const NamedSessionsStore&) = default;
  NamedSessionsStore& operator=(const NamedSessionsStore&) = default;
  NamedSessionsStore(NamedSessionsStore&&) noexcept = default;
  NamedSessionsStore& operator=(NamedSessionsStore&&) noexcept = default;

  const std::string& profile_dir_utf8() const { return profile_dir_utf8_; }
  bool is_off_the_record() const { return is_off_the_record_; }
  bool can_safely_overwrite() const {
    return !is_off_the_record_ && can_safely_overwrite_;
  }
  size_t size() const { return is_off_the_record_ ? 0 : sessions_.size(); }
  bool empty() const { return is_off_the_record_ || sessions_.empty(); }

  // Loads <Profile>/boring_named_sessions.json. Strictly refused in OTR mode
  // (zero disk reads or writes, zero .corrupt.bak creation).
  NamedSessionsLoadResult Load(const NamedSessionsLoadOptions& options = {});

  // Atomically persists the current sessions to disk. Refuses in OTR mode and
  // refuses when a newer schema version is present on disk.
  NamedSessionsStatus Persist() const;

  // Saves a named multi-window snapshot (updating an existing session with the
  // same case-insensitive name, or inserting a new session up to
  // kMaxNamedSessions). When |persist_to_disk| is true and profile_dir_utf8_
  // is non-empty, writes atomically to disk and rolls back in-memory changes
  // if persistence fails.
  NamedSessionMutationResult SaveSession(std::string_view name,
                                         const SessionSnapshot& snapshot,
                                         int64_t now_ms = 0,
                                         bool persist_to_disk = true);

  // Renames an existing session by |id|. Rejects empty/invalid names and
  // duplicate names colliding with another session.
  NamedSessionMutationResult RenameSession(std::string_view id,
                                           std::string_view new_name,
                                           int64_t now_ms = 0,
                                           bool persist_to_disk = true);

  // Deletes an existing session by |id|.
  NamedSessionsStatus DeleteSession(std::string_view id,
                                    bool persist_to_disk = true);

  // Lists all stored sessions sorted deterministically (most recently updated
  // first, tie-broken by lowercase name then id). Always empty in OTR mode.
  std::vector<NamedSession> ListSessions() const;

  // Finds a session by exact |id| first, then by case-insensitive trimmed
  // |name|. Always returns std::nullopt in OTR mode.
  std::optional<NamedSession> FindSession(std::string_view id_or_name) const;

  // Verifies all store and per-session invariants.
  bool CheckInvariants(std::string* error_out = nullptr) const;

 private:
  std::string GenerateUniqueId(std::string_view clean_name,
                               int64_t now_ms) const;

  std::string profile_dir_utf8_;
  bool is_off_the_record_ = false;
  mutable bool can_safely_overwrite_ = true;
  mutable NamedSessionsStatus read_only_reason_ = NamedSessionsStatus::kOk;
  std::vector<NamedSession> sessions_;
};

}  // namespace boring::session_guard

#endif  // COMPONENTS_BORING_SESSION_GUARD_NAMED_SESSIONS_STORE_H_
