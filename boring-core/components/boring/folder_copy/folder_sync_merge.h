// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_MERGE_H_
#define COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_MERGE_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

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
inline constexpr size_t kMaxSyncedTabsPerDevice = 100;
inline constexpr size_t kMaxSyncedDevices = 16;
inline constexpr size_t kMaxSyncedTabUrlBytes = 2048;
inline constexpr size_t kMaxSyncedTabTitleBytes = 256;
inline constexpr size_t kMaxDeviceLabelBytes = 64;
inline constexpr size_t kMaxWorkspaceMetaBytes = 64;
inline constexpr int64_t kDefaultDeviceTabsExpiryMs =
    14LL * 24LL * 60LL * 60LL * 1000LL;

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

struct SyncOpenTab {
  std::string url;
  std::string title;
  bool pinned = false;
  std::string workspace_id;
  std::string workspace_name;
  // Privacy guard: input-only marker. Tabs with off_the_record == true are
  // always discarded during sanitization, serialization, and decoding.
  bool off_the_record = false;

  bool operator==(const SyncOpenTab& other) const = default;
};

struct DeviceTabSet {
  std::string device_id;
  std::string device_label;
  int64_t updated_at_ms = 0;
  std::vector<SyncOpenTab> tabs;
  bool deleted = false;
  ItemRevision rev;

  bool operator==(const DeviceTabSet& other) const = default;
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
  // Optional per-device open-tab sets keyed by device_id. Omitted when empty
  // during serialization so v1 vaults remain strictly backwards-compatible.
  std::map<std::string, DeviceTabSet> device_tabs;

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
  // Optional expiry cutoff (Unix epoch ms). When > 0, device_tabs entries
  // strictly older than this cutoff are pruned after merging.
  int64_t device_tabs_expiry_cutoff_ms = 0;
};

struct MergeStats {
  size_t local_live_bookmarks = 0;
  size_t merged_live_bookmarks = 0;
  size_t local_live_settings = 0;
  size_t merged_live_settings = 0;
  size_t local_live_rules = 0;
  size_t merged_live_rules = 0;
  size_t local_live_device_tab_sets = 0;
  size_t merged_live_device_tab_sets = 0;
  size_t conflicts_resolved = 0;
  size_t tombstones_applied = 0;
  size_t expired_device_tab_sets_pruned = 0;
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

// Validation and open-tab sanitization helpers.
bool IsAllowedSyncBookmarkUrl(std::string_view url);
bool IsBlockedSensitiveSettingKey(std::string_view key);
// Validates HTTP/HTTPS-only URLs, strips embedded userinfo credentials
// (user:pass@), rejects control characters/whitespace/backslashes in authority,
// and bounds length to kMaxSyncedTabUrlBytes.
std::optional<std::string> SanitizeSyncedTabUrl(std::string_view raw_url);
std::string SanitizeSyncedTabText(std::string_view raw, size_t max_bytes);
// Sanitizes a single open tab; returns std::nullopt for OTR/incognito tabs or
// disallowed/invalid URLs.
std::optional<SyncOpenTab> SanitizeSyncOpenTab(const SyncOpenTab& raw);
// Sanitizes and bounds a list of open tabs to kMaxSyncedTabsPerDevice,
// stripping all OTR/incognito tabs and invalid URLs.
std::vector<SyncOpenTab> SanitizeSyncOpenTabs(
    std::span<const SyncOpenTab> raw_tabs);

// Increments |device_id|'s monotonic revision counter in |snapshot| and returns
// a fresh ItemRevision stamped with |now_ms|.
ItemRevision NextRevision(SyncSnapshot* snapshot,
                          std::string_view device_id,
                          int64_t now_ms);

size_t CountLiveBookmarks(const SyncSnapshot& snapshot);
size_t CountLiveSettings(const SyncSnapshot& snapshot);
size_t CountLiveCustomRules(const SyncSnapshot& snapshot);
size_t CountLiveDeviceTabSets(const SyncSnapshot& snapshot);

// Removes deletion tombstones strictly older than |cutoff_timestamp_ms|.
// Returns the number of tombstones removed.
size_t PruneTombstones(SyncSnapshot* snapshot, int64_t cutoff_timestamp_ms);

// Removes stale/vanished device tab sets (live or tombstoned) whose activity
// timestamp is strictly older than |cutoff_timestamp_ms|. Never prunes
// |preserve_device_id| when non-empty. Returns the count removed.
size_t PruneExpiredDeviceTabs(SyncSnapshot* snapshot,
                              int64_t cutoff_timestamp_ms,
                              std::string_view preserve_device_id = {});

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
