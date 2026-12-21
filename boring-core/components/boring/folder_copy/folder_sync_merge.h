// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_MERGE_H_
#define COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_MERGE_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>

namespace boring::folder_copy {

// Deterministic, conflict-safe CRDT / LWW-Element-Set merge engine for
// bidirectional encrypted BYO-folder sync. Covers bookmarks, settings and
// custom filter rules with deletion tombstones, per-device revision IDs,
// an accidental-wipe guard, and corrupt/truncated payload recovery.
//
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production code directly.

inline constexpr uint32_t kSyncSchemaVersion = 1;
inline constexpr size_t kMaxSyncPayloadBytes = 16 * 1024 * 1024;
inline constexpr size_t kMaxSyncBookmarks = 50000;
inline constexpr size_t kMaxSyncSettings = 500;
inline constexpr size_t kMaxSyncCustomRules = 20000;
inline constexpr size_t kMaxSyncStringBytes = 32 * 1024;

// Logical hybrid revision for LWW conflict resolution.
// Total order: (timestamp_ms, counter, device_id).
struct ItemRevision {
  int64_t timestamp_ms = 0;
  uint64_t counter = 0;
  std::string device_id;

  bool operator==(const ItemRevision& other) const = default;
};

int CompareRevision(const ItemRevision& a, const ItemRevision& b);

struct SyncBookmark {
  std::string id;
  std::string url;
  std::string title;
  std::string folder_path;
  int64_t position = 0;
  bool deleted = false;
  ItemRevision rev;

  bool operator==(const SyncBookmark& other) const = default;
};

struct SyncSetting {
  std::string key;
  std::string value_json;
  bool deleted = false;
  ItemRevision rev;

  bool operator==(const SyncSetting& other) const = default;
};

struct SyncCustomRule {
  std::string id;
  std::string rule_text;
  bool deleted = false;
  ItemRevision rev;

  bool operator==(const SyncCustomRule& other) const = default;
};

struct SyncSnapshot {
  uint32_t schema_version = kSyncSchemaVersion;
  std::string origin_device_id;
  uint64_t snapshot_revision = 0;
  int64_t updated_at_ms = 0;
  // Highest revision counter observed from each device (version vector).
  std::map<std::string, uint64_t> device_revisions;
  std::map<std::string, SyncBookmark> bookmarks;
  std::map<std::string, SyncSetting> settings;
  std::map<std::string, SyncCustomRule> custom_rules;

  bool operator==(const SyncSnapshot& other) const = default;
};

enum class MergeStatus {
  kOk = 0,
  kBlockedAccidentalWipe,
};

struct MergeOptions {
  bool enable_wipe_guard = true;
  bool force_allow_wipe = false;
  // Minimum pre-merge live items before wipe-guard activates, avoiding false
  // positives when a profile only has a few items.
  size_t min_live_items_for_wipe_guard = 5;
  // Reject merge if live items drop by at least this fraction (default 50%).
  double max_drop_ratio = 0.50;
};

struct MergeStats {
  size_t local_live_bookmarks = 0;
  size_t merged_live_bookmarks = 0;
  size_t local_live_settings = 0;
  size_t merged_live_settings = 0;
  size_t local_live_rules = 0;
  size_t merged_live_rules = 0;
  size_t conflicts_resolved = 0;
  size_t tombstones_applied = 0;
  bool wipe_guard_triggered = false;
};

struct MergeResult {
  MergeStatus status = MergeStatus::kOk;
  SyncSnapshot merged;
  MergeStats stats;

  bool ok() const { return status == MergeStatus::kOk; }
};

enum class ParseStatus {
  kOk = 0,
  kEmpty,
  kTooLarge,
  kTruncated,
  kCorrupt,
  kUnsupportedVersion,
};

struct ParseResult {
  ParseStatus status = ParseStatus::kOk;
  SyncSnapshot snapshot;
  size_t skipped_invalid_items = 0;

  bool ok() const { return status == ParseStatus::kOk; }
};

enum class RecoveryStatus {
  kClean = 0,
  kRecoveredPartial,
  kFallbackToLocal,
};

struct RecoveryResult {
  RecoveryStatus status = RecoveryStatus::kClean;
  ParseStatus parse_status = ParseStatus::kOk;
  MergeStatus merge_status = MergeStatus::kOk;
  SyncSnapshot snapshot;
  MergeStats merge_stats;
  size_t salvaged_entries = 0;
  size_t discarded_entries = 0;
};

// Validation helpers.
bool IsAllowedSyncBookmarkUrl(std::string_view url);
bool IsBlockedSensitiveSettingKey(std::string_view key);

// Increments |device_id|'s monotonic revision counter in |snapshot| and returns
// a fresh ItemRevision stamped with |now_ms|.
ItemRevision NextRevision(SyncSnapshot* snapshot,
                          std::string_view device_id,
                          int64_t now_ms);

size_t CountLiveBookmarks(const SyncSnapshot& snapshot);
size_t CountLiveSettings(const SyncSnapshot& snapshot);
size_t CountLiveCustomRules(const SyncSnapshot& snapshot);

// Removes deletion tombstones strictly older than |cutoff_timestamp_ms|.
// Returns the number of tombstones removed.
size_t PruneTombstones(SyncSnapshot* snapshot, int64_t cutoff_timestamp_ms);

// Deterministic CRDT/LWW merge of |local| and |remote|.
// When accidental-wipe guard triggers (and |options.force_allow_wipe| is
// false), returns MergeStatus::kBlockedAccidentalWipe and preserves |local|
// untouched in |result.merged|.
MergeResult MergeSnapshots(const SyncSnapshot& local,
                           const SyncSnapshot& remote,
                           const MergeOptions& options = {});

// Canonical deterministic JSON serialization.
std::string SerializeSnapshot(const SyncSnapshot& snapshot);

// Strict parser for a serialized SyncSnapshot payload.
ParseResult ParseSnapshot(std::string_view payload);

// Resilient recovery + merge helper for untrusted, truncated or partially
// corrupted remote payloads:
//   - Clean payload: merges normally onto |local| (subject to wipe guard).
//   - Truncated or partially corrupt payload: salvages complete valid records
//     and merges them non-destructively onto |local|.
//   - Unrecoverable payload: preserves |local| untouched (kFallbackToLocal).
RecoveryResult RecoverAndMergePayload(const SyncSnapshot& local,
                                      std::string_view remote_payload,
                                      const MergeOptions& options = {});

}  // namespace boring::folder_copy

#endif  // COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_MERGE_H_
