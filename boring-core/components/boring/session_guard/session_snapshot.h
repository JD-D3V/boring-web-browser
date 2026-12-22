// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SESSION_GUARD_SESSION_SNAPSHOT_H_
#define COMPONENTS_BORING_SESSION_GUARD_SESSION_SNAPSHOT_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::session_guard {

// Pure C++20 bounded session snapshot model, strict URL sanitizer,
// deterministic JSON serializer, and corruption-tolerant parser for Boring
// Browser's Crash-Safe Session Recovery.
//
// Security and privacy invariants (verified by CheckInvariants()):
//   1. Only HTTP and HTTPS URLs are ever retained. Internal/privileged and
//      unsafe schemes (chrome://, chrome-extension://, chrome-untrusted://,
//      devtools://, boring://, data:, javascript:, file:, blob:, view-source:,
//      about:, ftp:, ws:, wss:, mailto:, etc.) are strictly rejected.
//   2. Any URL userinfo ("user:pass@" or "user@") is unconditionally stripped
//      before storage or serialization.
//   3. Incognito / Off-The-Record (OTR) windows are NEVER stored, serialized,
//      or recovered.
//   4. Hard bounds protect against memory exhaustion and snapshot bloat:
//      kMaxSnapshotBytes (4 MiB), kMaxTabs (2048), kMaxWindows (128),
//      kMaxUrlLength (8192), kMaxTitleLength (256), kMaxIdLength (64).
//   5. Forward-compatible schema_version handling: payloads written by newer
//      builds return kNewerSchemaVersion with can_safely_overwrite() == false
//      so older builds preserve newer-schema files read-only.
//
// Kept free of Chromium headers so offline unit probes compile and execute the
// exact production code directly.

inline constexpr uint32_t kSnapshotSchemaVersion = 1;
inline constexpr size_t kMaxSnapshotBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxWindows = 128;
inline constexpr size_t kMaxTabs = 2048;
inline constexpr size_t kMaxUrlLength = 8192;
inline constexpr size_t kMaxTitleLength = 256;
inline constexpr size_t kMaxIdLength = 64;

struct SessionTab {
  // Strictly sanitized HTTP/HTTPS URL with any userinfo credentials removed.
  std::string url;
  // Cleaned UTF-8 display title (bounded to kMaxTitleLength, control chars
  // stripped). May be empty.
  std::string title;
  bool pinned = false;
  // Optional metadata identifiers (empty when unset, or [A-Za-z0-9_-] starting
  // with [A-Za-z0-9], bounded to kMaxIdLength).
  std::string tab_group_id;
  std::string workspace_id;
  std::string container_id;
  int64_t last_active_ms = 0;

  bool operator==(const SessionTab& other) const = default;
};

struct SessionWindow {
  // Unique non-zero window identifier within the snapshot.
  uint64_t window_id = 0;
  // Privacy guard: any window with is_incognito == true is unconditionally
  // excluded during sanitization, serialization, and parsing.
  bool is_incognito = false;
  // Optional window-level workspace identifier.
  std::string workspace_id;
  // Zero-based index of the active tab within |tabs| (always < tabs.size()
  // when tabs is non-empty, 0 when empty).
  size_t active_tab_index = 0;
  std::vector<SessionTab> tabs;

  bool operator==(const SessionWindow& other) const = default;
};

struct SessionSnapshot {
  uint32_t schema_version = kSnapshotSchemaVersion;
  uint64_t snapshot_seq = 0;
  int64_t captured_at_ms = 0;
  // Zero-based index of the active window within |windows| (always <
  // windows.size() when windows is non-empty, 0 when empty).
  size_t active_window_index = 0;
  std::vector<SessionWindow> windows;

  size_t TotalTabCount() const;
  bool IsEmpty() const;
  bool CheckInvariants(std::string* error_out = nullptr) const;

  bool operator==(const SessionSnapshot& other) const = default;
};

struct SanitizeStats {
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  size_t dropped_incognito_windows = 0;
  size_t dropped_invalid_urls = 0;
  size_t stripped_credentials = 0;
  size_t dropped_over_limit = 0;

  bool operator==(const SanitizeStats& other) const = default;
};

enum class SnapshotParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
};

struct SnapshotParseResult {
  SnapshotParseStatus status = SnapshotParseStatus::kOk;
  SessionSnapshot snapshot;
  uint64_t parsed_schema_version = kSnapshotSchemaVersion;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  size_t dropped_incognito_windows = 0;
  size_t dropped_invalid_urls = 0;
  size_t stripped_credentials = 0;

  bool ok() const { return status == SnapshotParseStatus::kOk; }
  bool has_usable_snapshot() const {
    return status == SnapshotParseStatus::kOk ||
           status == SnapshotParseStatus::kRecoveredPartial;
  }
  bool can_safely_overwrite() const {
    return status != SnapshotParseStatus::kNewerSchemaVersion;
  }
};

// Strictly validates and canonicalizes a tab URL for session recovery:
//   - Allows ONLY http:// and https:// URLs (case-insensitive scheme,
//     lowercased on output).
//   - Strips any userinfo credentials ("user:pass@", "user@", ":pass@") before
//     the host. Sets |credentials_stripped| to true when userinfo was removed.
//   - Rejects chrome://, data:, javascript:, file:, blob:, about:,
//     chrome-extension://, devtools://, view-source:, ftp:, ws:, wss:,
//     mailto:, control characters (CR/LF/NUL/TAB/<0x20/0x7F), malformed hosts
//     or ports, backslash authority confusion, and URLs > kMaxUrlLength.
//   - Lowercases host, strips default ports (:80 for http, :443 for https),
//     normalizes empty path to "/", and encodes bare spaces in path/query/
//     fragment as "%20".
std::optional<std::string> SanitizeSessionUrl(
    std::string_view raw_url,
    bool* credentials_stripped = nullptr);

// Cleans a display title to valid bounded UTF-8 without control characters.
std::string CleanSessionTitle(std::string_view raw,
                              size_t max_len = kMaxTitleLength);

// Returns true iff |id| is empty (unset) or a valid metadata ID
// ([A-Za-z0-9_-]{1,kMaxIdLength} starting with [A-Za-z0-9]).
bool IsValidMetadataId(std::string_view id, size_t max_len = kMaxIdLength);

// Sanitizes a metadata ID (tab_group_id, workspace_id, container_id).
// Returns empty string when |raw| is empty or invalid.
std::string SanitizeMetadataId(std::string_view raw,
                               size_t max_len = kMaxIdLength);

// Produces an invariant-clean copy of |raw| enforcing all privacy, URL,
// incognito/OTR, index, unique window_id, tab/window count, and byte-budget
// bounds. Idempotent on already-clean snapshots.
SessionSnapshot SanitizeSessionSnapshot(const SessionSnapshot& raw,
                                        SanitizeStats* stats_out = nullptr);

// Serializes |snapshot| to canonical, byte-for-byte deterministic UTF-8 JSON
// guaranteed to fit within kMaxSnapshotBytes and contain zero incognito
// windows, zero userinfo credentials, and zero forbidden URL schemes.
std::string SerializeSessionSnapshot(const SessionSnapshot& snapshot);

// Parses UTF-8 JSON into an invariant-clean SessionSnapshot with bounded size
// (kMaxSnapshotBytes) and depth, salvaging valid windows/tabs on partial
// corruption and flagging newer schema versions read-only.
SnapshotParseResult ParseSessionSnapshot(std::string_view json);

}  // namespace boring::session_guard

#endif  // COMPONENTS_BORING_SESSION_GUARD_SESSION_SNAPSHOT_H_
