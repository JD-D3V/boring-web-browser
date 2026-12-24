// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_SAFETY_LOG_H_
#define COMPONENTS_BORING_SCAM_SAFETY_LOG_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 bounded local safety event log (<Profile>/boring_safety_log.json).
//
// Privacy and integrity guarantees:
//   - Zero //chrome/, //content/, or //base/ dependencies.
//   - Bounded ring buffer: keeps at most kMaxSafetyLogEntries (250) newest
//     events, evicting oldest entries first.
//   - Stores ONLY sanitized origin hostname (NO paths, NO query strings, NO
//     fragments, NO credentials/userinfo, NO form/clipboard contents, NO PII),
//     event category, sanitized action label, and UTC timestamp.
//   - Atomic writes via unique temp file + MoveFileExW/rename.
//   - Corrupt/oversized JSON quarantined to boring_safety_log.json.corrupt.bak
//     on regular profiles only.
//   - Strictly non-OTR: off-the-record windows perform zero disk writes, record
//     zero events, and return kReadOnlyOtr.
//   - Exportable JSON and Markdown reports are strictly sanitized (zero raw
//     HTML/script injection, zero em dashes).

inline constexpr char kSafetyLogFileName[] = "boring_safety_log.json";
inline constexpr int kSafetyLogSchemaVersion = 1;
inline constexpr size_t kMaxSafetyLogEntries = 250;
inline constexpr size_t kMaxSafetyLogPayloadBytes = 256 * 1024;
inline constexpr size_t kMaxSafetyLogActionBytes = 64;

enum class SafetyEventCategory {
  kScamPage = 0,
  kLookalike,
  kPhoneScam,
  kFakeUpdate,
  kLoginImpersonation,
  kDownloadBlock,
  kClipboardGuard,
  kNotifTrap,
  kQrBlock,
};

const char* SafetyEventCategoryToString(SafetyEventCategory category);
std::optional<SafetyEventCategory> SafetyEventCategoryFromString(
    std::string_view text);
const char* SafetyEventCategoryDisplayLabel(SafetyEventCategory category);

enum class SafetyLogStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
  kReadOnlyOtr,
  kInvalidInput,
  kIoError,
};

const char* SafetyLogStatusToString(SafetyLogStatus status);

struct SafetyLogEntry {
  uint64_t id = 0;
  SafetyEventCategory category = SafetyEventCategory::kScamPage;
  std::string origin_host;
  std::string action;
  int64_t timestamp_utc_sec = 0;
};

struct SafetyLogParseResult {
  SafetyLogStatus status = SafetyLogStatus::kOk;
  std::vector<SafetyLogEntry> entries;
  uint64_t next_id = 1;
  size_t dropped_entries = 0;

  bool ok() const { return status == SafetyLogStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != SafetyLogStatus::kNewerSchemaVersion &&
           status != SafetyLogStatus::kIoError &&
           status != SafetyLogStatus::kReadOnlyOtr;
  }
};

struct SafetyLogLoadResult {
  SafetyLogStatus status = SafetyLogStatus::kOk;
  std::vector<SafetyLogEntry> entries;
  uint64_t next_id = 1;
  size_t dropped_entries = 0;
  std::string backup_path;

  bool ok() const { return status == SafetyLogStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != SafetyLogStatus::kNewerSchemaVersion &&
           status != SafetyLogStatus::kIoError &&
           status != SafetyLogStatus::kReadOnlyOtr;
  }
};

struct SafetyLogMutationResult {
  SafetyLogStatus status = SafetyLogStatus::kOk;
  SafetyLogEntry recorded_entry;
  size_t total_entries = 0;

  bool ok() const { return status == SafetyLogStatus::kOk; }
};

// Strips scheme, userinfo/credentials, port, path, query string, and fragment
// from |raw_url_or_host|, returning ONLY a canonical lowercase origin hostname
// (or bracketed lowercase IPv6 literal). Rejects file://, data:, javascript:,
// blob:, mailto:, about:, whitespace, HTML metacharacters, and oversized
// inputs by returning an empty string.
std::string SanitizeSafetyLogHost(std::string_view raw_url_or_host);

// Sanitizes |raw_action| into a short plain-ASCII label (<= 64 bytes) with
// zero control characters, HTML metacharacters, newlines, or em dashes.
std::string SanitizeSafetyLogAction(std::string_view raw_action);

// Formats a UTC Unix epoch timestamp into deterministic ISO-8601
// ("YYYY-MM-DDTHH:MM:SSZ"). Zero locale or timezone dependency.
std::string FormatUtcTimestampIso8601(int64_t epoch_sec);

// Serializes |entries| (enforcing the <= 250 ring-buffer bound and re-sanitizing
// every field) into canonical UTF-8 storage JSON.
std::string SerializeSafetyLog(const std::vector<SafetyLogEntry>& entries,
                               uint64_t next_id = 0);

// Parses UTF-8 storage JSON into bounded, strictly sanitized entries.
SafetyLogParseResult ParseSafetyLog(std::string_view json);

// Exports a sanitized, newest-first JSON report safe for clipboard/download
// (escapes HTML metacharacters and contains zero PII or em dashes).
std::string ExportSafetyLogJson(const std::vector<SafetyLogEntry>& entries,
                                int64_t exported_at_utc_sec = 0);

// Exports a sanitized, newest-first Markdown report safe for sharing or
// family review (zero raw HTML, zero script injection, zero em dashes).
std::string ExportSafetyLogMarkdown(const std::vector<SafetyLogEntry>& entries,
                                    int64_t exported_at_utc_sec = 0);

// Profile-scoped bounded atomic JSON store for <Profile>/boring_safety_log.json.
class SafetyLogStore {
 public:
  SafetyLogStore(std::string profile_dir_utf8, bool is_off_the_record);

  const std::string& profile_dir_utf8() const { return profile_dir_utf8_; }
  std::string file_path_utf8() const;
  bool is_off_the_record() const { return is_off_the_record_; }

  // Loads and sanitizes the ring-buffer log. In OTR mode, returns kReadOnlyOtr
  // with empty entries and zero disk I/O.
  SafetyLogLoadResult Load() const;

  // Appends one sanitized event, evicts oldest entries beyond 250, and writes
  // atomically. In OTR mode, returns kReadOnlyOtr with zero disk writes.
  SafetyLogMutationResult RecordEvent(SafetyEventCategory category,
                                      std::string_view raw_url_or_host,
                                      std::string_view raw_action,
                                      int64_t timestamp_utc_sec = 0) const;

  // Atomically saves |entries| (bounded to <= 250). Returns kReadOnlyOtr in OTR.
  SafetyLogStatus Save(const std::vector<SafetyLogEntry>& entries,
                       uint64_t next_id = 0) const;

  // Atomically clears all events. Returns kReadOnlyOtr in OTR with zero disk
  // writes.
  SafetyLogStatus Clear() const;

 private:
  std::string profile_dir_utf8_;
  bool is_off_the_record_ = false;
};

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_SAFETY_LOG_H_
