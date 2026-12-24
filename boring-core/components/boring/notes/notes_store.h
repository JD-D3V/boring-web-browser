// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_NOTES_NOTES_STORE_H_
#define COMPONENTS_BORING_NOTES_NOTES_STORE_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::notes {

// Pure C++20 local page-linked Markdown notes store (<Profile>/Boring Notes).
//
// Design guarantees:
//   - Zero //chrome/, //content/, or //base dependencies so Chromium builds,
//     standalone probes, and libFuzzer harnesses run the exact same code.
//   - Versioned deterministic JSON schema v1 (.bbackup-compatible flat profile
//     JSON object with zero sensitive key names).
//   - Supports exact page-linked notes, site origin-linked notes, and general
//     unlinked notes with credential-free HTTP(S) URL canonicalization.
//   - Strictly rejects non-HTTP(S) linked URLs (javascript:, data:, file:,
//     chrome:, blob:, vbscript:, etc.) and strips any embedded userinfo.
//   - Enforces hard bounds: <= 500 notes, <= 32 KiB body per note, <= 256
//     bytes title, <= 2 MiB total store payload.
//   - Crash-safe atomic persistence (FlushFileBuffers + MoveFileExW on Windows,
//     fsync + rename on POSIX), .corrupt.bak quarantine on corrupt JSON, and
//     strict kNewerSchemaVersion refusal (never clobbers future schemas).
//   - Strict Off-The-Record (OTR) read-only guard: zero disk writes and all
//     mutations return kOffTheRecordRefused.

inline constexpr uint32_t kNotesSchemaVersion = 1u;
inline constexpr std::string_view kNotesFileName = "Boring Notes";

inline constexpr size_t kMaxNotes = 500u;
inline constexpr size_t kMaxNoteBodyBytes = 32u * 1024u;
inline constexpr size_t kMaxNoteTitleBytes = 256u;
inline constexpr size_t kMaxNoteUrlBytes = 2048u;
inline constexpr size_t kMaxNoteIdBytes = 64u;
inline constexpr size_t kMaxNotesFileBytes = 2u * 1024u * 1024u;
inline constexpr size_t kMaxNotesJsonDepth = 16u;

enum class NoteScope {
  kPage = 0,
  kOrigin,
  kGeneral,
};

enum class UrlMatchMode {
  kExactPageOnly = 0,
  kPageAndOriginNotes,
  kSameOriginAll,
};

struct CanonicalNoteUrl {
  bool ok = false;
  // Canonical credential-free HTTP(S) page URL without fragment.
  std::string url;
  // Canonical HTTP(S) origin ("scheme://host[:non_default_port]").
  std::string origin;
};

struct NoteEntry {
  NoteEntry();
  NoteEntry(const NoteEntry&);
  NoteEntry& operator=(const NoteEntry&);
  NoteEntry(NoteEntry&&) noexcept;
  NoteEntry& operator=(NoteEntry&&) noexcept;
  ~NoteEntry();

  bool operator==(const NoteEntry& other) const = default;

  std::string id;
  NoteScope scope = NoteScope::kPage;
  // Canonical HTTP(S) URL when scope == kPage; empty otherwise.
  std::string url;
  // Canonical HTTP(S) origin when scope == kPage or kOrigin; empty otherwise.
  std::string origin;
  // Plain single-line UTF-8 title (<= 256 bytes).
  std::string title;
  // Plain UTF-8 Markdown body (<= 32 KiB).
  std::string body;
  int64_t created_at_ms = 0;
  int64_t updated_at_ms = 0;
  bool pinned = false;
};

enum class NotesStatus {
  kOk = 0,
  kNotFound,
  kOffTheRecordRefused,
  kReadOnlyNewerSchema,
  kReadOnlyLoadError,
  kInvalidId,
  kInvalidUrl,
  kTitleTooLong,
  kBodyTooLong,
  kEmptyNote,
  kCapacityExceeded,
  kStoreSizeLimitExceeded,
};

struct NotesUpsertResult {
  NotesStatus status = NotesStatus::kOk;
  std::string note_id;

  bool ok() const { return status == NotesStatus::kOk; }
};

enum class NotesParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
};

enum class NotesIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
  kOffTheRecordRefused,
  kStoreSizeLimitExceeded,
  kIoError,
};

struct NotesSaveOptions {
  // When true (Incognito / Guest), SaveNotesFile strictly refuses all disk
  // writes and returns kOffTheRecordRefused without touching the filesystem.
  bool is_off_the_record = false;
  // When false (after loading a newer schema version), SaveNotesFile refuses
  // to overwrite the file on disk and returns kNewerSchemaVersion.
  bool can_safely_overwrite = true;
};

struct NotesLoadOptions {
  // When true (Incognito / Guest), LoadNotesFile is strictly read-only, never
  // creates .corrupt.bak files, and marks the returned store as OTR read-only.
  bool is_off_the_record = false;
  // When true (and !is_off_the_record), copies corrupt or partially damaged
  // files to `<path>.corrupt.bak` before returning recovered state.
  bool quarantine_corrupt_file = true;
};

// Validates and canonicalizes an HTTP(S) URL for note linking:
//   - Accepts ONLY http:// or https:// (rejects javascript:, data:, file:,
//     chrome:, blob:, vbscript:, control chars, whitespace, backslashes).
//   - Strips embedded userinfo (user:pass@) so credentials are never stored.
//   - Lowercases scheme and ASCII host, strips default ports (:80 / :443),
//     strips #fragment, and normalizes empty path to "/".
CanonicalNoteUrl CanonicalizeNoteUrl(std::string_view raw_url);

// Convenience helper returning the canonical credential-free HTTP(S) origin
// for `raw_url`, or empty string if invalid/non-HTTP(S).
std::string ExtractCanonicalOrigin(std::string_view raw_url);

// Validates a note ID: 1..64 ASCII bytes matching [a-zA-Z0-9_-].
bool IsValidNoteId(std::string_view id);

// Returns `<profile_dir>/Boring Notes` encoded as UTF-8.
std::string NotesFilePathUtf8(std::string_view profile_dir_utf8);

// In-memory store for local page-linked, origin-linked, and general Markdown
// notes with strict OTR read-only enforcement and capacity/size bounds.
class NotesStore {
 public:
  explicit NotesStore(bool is_off_the_record = false);
  NotesStore(const NotesStore&);
  NotesStore& operator=(const NotesStore&);
  NotesStore(NotesStore&&) noexcept;
  NotesStore& operator=(NotesStore&&) noexcept;
  ~NotesStore();

  bool operator==(const NotesStore& other) const = default;

  size_t size() const { return notes_.size(); }
  bool empty() const { return notes_.empty(); }
  const std::vector<NoteEntry>& raw_notes() const { return notes_; }

  bool is_off_the_record() const { return is_off_the_record_; }
  void set_off_the_record(bool otr) { is_off_the_record_ = otr; }

  bool can_safely_overwrite() const { return can_safely_overwrite_; }
  void set_can_safely_overwrite(bool can_overwrite) {
    can_safely_overwrite_ = can_overwrite;
  }

  bool load_error_read_only() const { return load_error_read_only_; }
  void set_load_error_read_only(bool load_error) {
    load_error_read_only_ = load_error;
    if (load_error) {
      can_safely_overwrite_ = false;
    }
  }

  // Inserts a new note or updates an existing note matching `note.id`.
  // If `note.id` is empty, generates a deterministic unique ID.
  // Rejects all mutations when `is_off_the_record_` is true or when the store
  // was loaded from a newer schema version (`!can_safely_overwrite_`).
  NotesUpsertResult UpsertNote(const NoteEntry& note, int64_t now_ms = 0);

  // Deletes the note with `note_id`. Refuses in OTR or newer-schema read-only
  // mode.
  NotesStatus DeleteNote(std::string_view note_id);

  std::optional<NoteEntry> FindNoteById(std::string_view note_id) const;

  // Finds notes linked to `raw_url` (exact page match and/or origin match).
  // Returns empty if `raw_url` is not a valid HTTP(S) URL.
  std::vector<NoteEntry> FindNotesForUrl(
      std::string_view raw_url,
      UrlMatchMode mode = UrlMatchMode::kPageAndOriginNotes) const;

  // Lists all notes (or only unlinked general notes when `general_only` is
  // true), ordered pinned-first, then newest `updated_at_ms` descending, then
  // `id` ascending.
  std::vector<NoteEntry> ListAllNotes(bool general_only = false) const;

  // Case-insensitive multi-word substring search over title, body, url, and
  // origin without regexes.
  std::vector<NoteEntry> SearchNotes(std::string_view query,
                                     size_t max_results = 50u) const;

  // Internal loader helper used by ParseNotesJson (does not check OTR).
  NotesStatus InsertParsedNoteForLoader(NoteEntry note);

 private:
  std::string GenerateNoteId(int64_t now_ms) const;

  std::vector<NoteEntry> notes_;
  bool is_off_the_record_ = false;
  bool can_safely_overwrite_ = true;
  bool load_error_read_only_ = false;
};

struct NotesParseResult {
  NotesParseStatus status = NotesParseStatus::kOk;
  NotesStore store;
  uint64_t parsed_schema_version = kNotesSchemaVersion;
  size_t dropped_entries = 0u;

  bool ok() const { return status == NotesParseStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != NotesParseStatus::kNewerSchemaVersion;
  }
};

struct NotesLoadResult {
  NotesIoStatus status = NotesIoStatus::kOk;
  NotesStore store;
  uint64_t parsed_schema_version = kNotesSchemaVersion;
  size_t dropped_entries = 0u;
  // Populated when a damaged file was copied to `<path>.corrupt.bak`.
  std::string backup_path;

  bool ok() const { return status == NotesIoStatus::kOk; }
  bool can_safely_overwrite() const {
    return store.can_safely_overwrite() &&
           status != NotesIoStatus::kNewerSchemaVersion &&
           status != NotesIoStatus::kIoError &&
           status != NotesIoStatus::kOffTheRecordRefused;
  }
};

// Serializes `store` to canonical deterministic UTF-8 JSON (schema v1).
std::string SerializeNotesStore(const NotesStore& store);

// Bounded, exception-free JSON parser for `<Profile>/Boring Notes` payloads.
NotesParseResult ParseNotesJson(std::string_view json);

// Atomically persists `store` to `file_path_utf8` using FlushFileBuffers +
// MoveFileExW (Windows) or fsync + rename (POSIX). Refuses writes in OTR mode
// or when `!can_safely_overwrite` (`kNewerSchemaVersion`).
NotesIoStatus SaveNotesFile(std::string_view file_path_utf8,
                            const NotesStore& store,
                            const NotesSaveOptions& options = {});

// Loads `file_path_utf8` into a validated NotesStore, quarantining corrupt or
// partially damaged files to `<path>.corrupt.bak` when not OTR.
NotesLoadResult LoadNotesFile(std::string_view file_path_utf8,
                              const NotesLoadOptions& options = {});

}  // namespace boring::notes

#endif  // COMPONENTS_BORING_NOTES_NOTES_STORE_H_
