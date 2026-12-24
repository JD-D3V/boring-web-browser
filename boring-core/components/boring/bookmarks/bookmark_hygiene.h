// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_BOOKMARKS_BOOKMARK_HYGIENE_H_
#define COMPONENTS_BORING_BOOKMARKS_BOOKMARK_HYGIENE_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 offline bookmark hygiene engine:
//   - 100% local & offline (zero network requests).
//   - URL tracking-param cleaner aligned with Wave 22C StripTrackingParamsForCopy
//     rules (case-insensitive matching for utm_*, mtm_*, pk_*, hsa_*, click IDs,
//     domain-scoped trackers on Instagram/YouTube/Spotify/Google/X, conditional
//     email params preserving /unsubscribe and emailwebview, empty-value params,
//     never modifying javascript: bookmarklets, non-HTTP(S) schemes, credentials,
//     or #fragments).
//   - Exact & canonical duplicate finder keeping the best keeper (Bookmark Bar
//     preferred, non-empty title preferred, oldest timestamp preferred,
//     deterministic ID tie-breaker), never touching permanent roots or
//     non-duplicate javascript: bookmarklets.
//   - Iterative bottom-up cascading empty-folder finder (never removes
//     permanent roots).
//   - Informational plain http:// counter excluding localhost/127.0.0.1/.local/
//     private LAN hosts (never silently rewrites http:// to https://).
//   - Crash-safe atomic undo snapshot (<Profile>/boring_bookmarks_undo.json)
//     with .corrupt.bak quarantine, kNewerSchemaVersion read-only refusal, and
//     strict Off-The-Record refusal (zero disk writes in OTR).
//   - Zero //chrome/, //content/, or //base dependencies.

inline constexpr bool kBookmarkHygieneOfflineOnly = true;
inline constexpr uint32_t kBookmarkHygieneUndoSchemaVersion = 1u;
inline constexpr std::string_view kBookmarkHygieneUndoFileName =
    "boring_bookmarks_undo.json";
inline constexpr size_t kMaxBookmarkHygieneNodes = 50000u;
inline constexpr size_t kMaxBookmarkHygieneDepth = 64u;
inline constexpr size_t kMaxBookmarkHygieneUndoBytes = 10u * 1024u * 1024u;
inline constexpr size_t kMaxBookmarkHygieneUrlLength = 8192u;
inline constexpr size_t kMaxBookmarkHygieneTitleLength = 1024u;
inline constexpr size_t kDefaultHygienePreviewLimit = 25u;

using TrackingParamCleanerCallback = std::function<std::string(std::string_view)>;

struct BookmarkNodeSnapshot {
  BookmarkNodeSnapshot();
  BookmarkNodeSnapshot(const BookmarkNodeSnapshot&);
  BookmarkNodeSnapshot& operator=(const BookmarkNodeSnapshot&);
  BookmarkNodeSnapshot(BookmarkNodeSnapshot&&) noexcept;
  BookmarkNodeSnapshot& operator=(BookmarkNodeSnapshot&&) noexcept;
  ~BookmarkNodeSnapshot();

  bool operator==(const BookmarkNodeSnapshot& other) const = default;

  int64_t id = 0;
  int64_t parent_id = 0;
  bool is_folder = false;
  std::string title;
  std::string url;
  int64_t date_added_ms = 0;
  bool is_permanent_root = false;
  // Optional: marks the Bookmark Bar permanent root explicitly. When false on
  // all nodes, permanent roots titled "Bookmarks bar" / "Bookmark bar" /
  // "Bookmarks toolbar" are also recognized for keeper preference.
  bool is_bookmark_bar = false;
  // Optional sibling index under parent_id, preserved for faithful undo order.
  size_t index_in_parent = 0u;
};

struct BookmarkHygieneOptions {
  BookmarkHygieneOptions();
  BookmarkHygieneOptions(const BookmarkHygieneOptions&);
  BookmarkHygieneOptions& operator=(const BookmarkHygieneOptions&);
  BookmarkHygieneOptions(BookmarkHygieneOptions&&) noexcept;
  BookmarkHygieneOptions& operator=(BookmarkHygieneOptions&&) noexcept;
  ~BookmarkHygieneOptions();

  bool strip_tracking_params = true;
  bool remove_duplicates = true;
  bool remove_empty_folders = true;
  // Strict OTR refusal: when true, BuildBookmarkHygienePlan refuses mutations
  // and returns HygienePlanError::kOffTheRecordRejected.
  bool is_off_the_record = false;
  size_t max_preview_items = kDefaultHygienePreviewLimit;
  // Optional caller-supplied tracking-param cleaner override. Only invoked for
  // HTTP(S) URLs; javascript: bookmarklets and non-HTTP(S) schemes are never
  // passed to or modified by this callback.
  TrackingParamCleanerCallback external_url_cleaner;
};

enum class HygienePlanError {
  kOk = 0,
  kOffTheRecordRejected,
  kTooManyNodes,
  kMaxDepthExceeded,
  kCycleDetected,
};

struct UrlCleanAction {
  UrlCleanAction();
  UrlCleanAction(const UrlCleanAction&);
  UrlCleanAction& operator=(const UrlCleanAction&);
  UrlCleanAction(UrlCleanAction&&) noexcept;
  UrlCleanAction& operator=(UrlCleanAction&&) noexcept;
  ~UrlCleanAction();

  bool operator==(const UrlCleanAction& other) const = default;

  int64_t node_id = 0;
  std::string title;
  std::string old_url;
  std::string new_url;
};

struct DuplicateRemoveAction {
  DuplicateRemoveAction();
  DuplicateRemoveAction(const DuplicateRemoveAction&);
  DuplicateRemoveAction& operator=(const DuplicateRemoveAction&);
  DuplicateRemoveAction(DuplicateRemoveAction&&) noexcept;
  DuplicateRemoveAction& operator=(DuplicateRemoveAction&&) noexcept;
  ~DuplicateRemoveAction();

  bool operator==(const DuplicateRemoveAction& other) const = default;

  int64_t node_id = 0;
  int64_t parent_id = 0;
  int64_t kept_node_id = 0;
  size_t index_in_parent = 0u;
  int64_t date_added_ms = 0;
  std::string title;
  std::string url;
  std::string canonical_url;
};

struct EmptyFolderRemoveAction {
  EmptyFolderRemoveAction();
  EmptyFolderRemoveAction(const EmptyFolderRemoveAction&);
  EmptyFolderRemoveAction& operator=(const EmptyFolderRemoveAction&);
  EmptyFolderRemoveAction(EmptyFolderRemoveAction&&) noexcept;
  EmptyFolderRemoveAction& operator=(EmptyFolderRemoveAction&&) noexcept;
  ~EmptyFolderRemoveAction();

  bool operator==(const EmptyFolderRemoveAction& other) const = default;

  int64_t node_id = 0;
  int64_t parent_id = 0;
  size_t index_in_parent = 0u;
  int64_t date_added_ms = 0;
  size_t depth = 0u;
  std::string title;
};

struct HygienePreviewItem {
  HygienePreviewItem();
  HygienePreviewItem(const HygienePreviewItem&);
  HygienePreviewItem& operator=(const HygienePreviewItem&);
  HygienePreviewItem(HygienePreviewItem&&) noexcept;
  HygienePreviewItem& operator=(HygienePreviewItem&&) noexcept;
  ~HygienePreviewItem();

  bool operator==(const HygienePreviewItem& other) const = default;

  // "clean_url", "remove_duplicate", or "remove_empty_folder".
  std::string kind;
  std::string title;
  std::string before;
  std::string after;
};

struct BookmarkHygienePlan {
  BookmarkHygienePlan();
  BookmarkHygienePlan(const BookmarkHygienePlan&);
  BookmarkHygienePlan& operator=(const BookmarkHygienePlan&);
  BookmarkHygienePlan(BookmarkHygienePlan&&) noexcept;
  BookmarkHygienePlan& operator=(BookmarkHygienePlan&&) noexcept;
  ~BookmarkHygienePlan();

  bool ok = true;
  HygienePlanError error = HygienePlanError::kOk;
  size_t total_nodes_scanned = 0u;
  size_t total_bookmarks_scanned = 0u;
  size_t total_folders_scanned = 0u;
  size_t max_depth_seen = 0u;
  size_t insecure_http_count = 0u;
  std::vector<UrlCleanAction> urls_to_clean;
  std::vector<DuplicateRemoveAction> duplicates_to_remove;
  // Ordered strictly bottom-up (child folders before parent folders).
  std::vector<EmptyFolderRemoveAction> empty_folders_to_remove;
  std::vector<HygienePreviewItem> preview_items;

  bool has_changes() const {
    return !urls_to_clean.empty() || !duplicates_to_remove.empty() ||
           !empty_folders_to_remove.empty();
  }
};

struct UndoUrlRecord {
  UndoUrlRecord();
  UndoUrlRecord(const UndoUrlRecord&);
  UndoUrlRecord& operator=(const UndoUrlRecord&);
  UndoUrlRecord(UndoUrlRecord&&) noexcept;
  UndoUrlRecord& operator=(UndoUrlRecord&&) noexcept;
  ~UndoUrlRecord();

  bool operator==(const UndoUrlRecord& other) const = default;

  int64_t node_id = 0;
  std::string old_url;
  std::string new_url;
};

struct UndoFolderRecord {
  UndoFolderRecord();
  UndoFolderRecord(const UndoFolderRecord&);
  UndoFolderRecord& operator=(const UndoFolderRecord&);
  UndoFolderRecord(UndoFolderRecord&&) noexcept;
  UndoFolderRecord& operator=(UndoFolderRecord&&) noexcept;
  ~UndoFolderRecord();

  bool operator==(const UndoFolderRecord& other) const = default;

  int64_t original_id = 0;
  int64_t parent_id = 0;
  size_t index_in_parent = 0u;
  int64_t date_added_ms = 0;
  std::string title;
};

struct UndoBookmarkRecord {
  UndoBookmarkRecord();
  UndoBookmarkRecord(const UndoBookmarkRecord&);
  UndoBookmarkRecord& operator=(const UndoBookmarkRecord&);
  UndoBookmarkRecord(UndoBookmarkRecord&&) noexcept;
  UndoBookmarkRecord& operator=(UndoBookmarkRecord&&) noexcept;
  ~UndoBookmarkRecord();

  bool operator==(const UndoBookmarkRecord& other) const = default;

  int64_t original_id = 0;
  int64_t parent_id = 0;
  size_t index_in_parent = 0u;
  int64_t date_added_ms = 0;
  std::string title;
  std::string url;
};

struct BookmarkHygieneUndoRecord {
  BookmarkHygieneUndoRecord();
  BookmarkHygieneUndoRecord(const BookmarkHygieneUndoRecord&);
  BookmarkHygieneUndoRecord& operator=(const BookmarkHygieneUndoRecord&);
  BookmarkHygieneUndoRecord(BookmarkHygieneUndoRecord&&) noexcept;
  BookmarkHygieneUndoRecord& operator=(BookmarkHygieneUndoRecord&&) noexcept;
  ~BookmarkHygieneUndoRecord();

  bool operator==(const BookmarkHygieneUndoRecord& other) const = default;

  uint32_t schema_version = kBookmarkHygieneUndoSchemaVersion;
  int64_t created_at_ms = 0;
  std::vector<UndoUrlRecord> cleaned_urls;
  // Ordered strictly top-down (parent folders before child folders) for safe
  // reconstruction on undo.
  std::vector<UndoFolderRecord> removed_folders;
  std::vector<UndoBookmarkRecord> removed_bookmarks;

  bool empty() const {
    return cleaned_urls.empty() && removed_folders.empty() &&
           removed_bookmarks.empty();
  }
};

enum class BookmarkHygieneUndoParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
  kTooLarge,
};

enum class BookmarkHygieneIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
  kTooLarge,
  kReadOnlyRejected,
  kIoError,
};

struct BookmarkHygieneSaveOptions {
  // Strict OTR refusal: zero disk writes when true.
  bool is_off_the_record = false;
  // When false (after loading a newer schema version), refuses to clobber disk.
  bool can_safely_overwrite = true;
};

struct BookmarkHygieneLoadOptions {
  // When true (Incognito / Guest), LoadBookmarkHygieneUndoFile refuses writes
  // and never creates .corrupt.bak files.
  bool is_off_the_record = false;
  // When true (and !is_off_the_record), copies corrupt or partially damaged
  // undo files to `<path>.corrupt.bak`.
  bool quarantine_corrupt_file = true;
};

struct BookmarkHygieneUndoParseResult {
  BookmarkHygieneUndoParseResult();
  BookmarkHygieneUndoParseResult(const BookmarkHygieneUndoParseResult&);
  BookmarkHygieneUndoParseResult& operator=(
      const BookmarkHygieneUndoParseResult&);
  BookmarkHygieneUndoParseResult(BookmarkHygieneUndoParseResult&&) noexcept;
  BookmarkHygieneUndoParseResult& operator=(
      BookmarkHygieneUndoParseResult&&) noexcept;
  ~BookmarkHygieneUndoParseResult();

  BookmarkHygieneUndoParseStatus status = BookmarkHygieneUndoParseStatus::kOk;
  BookmarkHygieneUndoRecord record;
  uint64_t parsed_schema_version = kBookmarkHygieneUndoSchemaVersion;
  size_t dropped_entries = 0u;

  bool ok() const { return status == BookmarkHygieneUndoParseStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != BookmarkHygieneUndoParseStatus::kNewerSchemaVersion;
  }
};

struct BookmarkHygieneUndoLoadResult {
  BookmarkHygieneUndoLoadResult();
  BookmarkHygieneUndoLoadResult(const BookmarkHygieneUndoLoadResult&);
  BookmarkHygieneUndoLoadResult& operator=(
      const BookmarkHygieneUndoLoadResult&);
  BookmarkHygieneUndoLoadResult(BookmarkHygieneUndoLoadResult&&) noexcept;
  BookmarkHygieneUndoLoadResult& operator=(
      BookmarkHygieneUndoLoadResult&&) noexcept;
  ~BookmarkHygieneUndoLoadResult();

  BookmarkHygieneIoStatus status = BookmarkHygieneIoStatus::kOk;
  BookmarkHygieneUndoRecord record;
  uint64_t parsed_schema_version = kBookmarkHygieneUndoSchemaVersion;
  size_t dropped_entries = 0u;
  std::string backup_path;

  bool ok() const { return status == BookmarkHygieneIoStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != BookmarkHygieneIoStatus::kNewerSchemaVersion &&
           status != BookmarkHygieneIoStatus::kIoError &&
           status != BookmarkHygieneIoStatus::kReadOnlyRejected;
  }
};

// Returns true when `url` uses the javascript: scheme (ASCII case-insensitive,
// ignoring leading ASCII whitespace).
bool IsBookmarkletUrl(std::string_view url);

// Returns true when `url` is a plain http:// bookmark targeting a public host
// (excluding localhost, *.localhost, 127.0.0.0/8, ::1, 0.0.0.0, .local,
// .internal, .lan, .home.arpa, single-label hosts, and private/link-local LAN
// IP ranges). Informational metric ONLY; never rewrites http:// to https://.
bool IsInsecurePublicHttpUrl(std::string_view url);

// Pure C++20 tracking-param cleaner aligned with Wave 22C
// StripTrackingParamsForCopy rules. Never touches non-HTTP(S) schemes,
// javascript: bookmarklets, credentials, or #fragments, and preserves
// conditional params on /unsubscribe, /email/, and emailwebview URLs.
std::string CleanBookmarkTrackingParams(std::string_view url);

// Canonicalizes a bookmark URL for duplicate detection:
//   - For HTTP(S): optionally strips tracking params, lowercases scheme and
//     host, strips default port (:80 for http, :443 for https), normalizes
//     missing trailing slash on the root path, and preserves credentials,
//     non-root paths, functional query params, and #fragments.
//   - For javascript: bookmarklets and non-HTTP(S) schemes: returns exact raw
//     URL unchanged so non-identical bookmarklets are never merged.
std::string CanonicalizeBookmarkUrlForDedup(
    std::string_view url,
    bool strip_tracking_params = true,
    const TrackingParamCleanerCallback& external_cleaner = {});

// Produces a deterministic dry-run hygiene plan for a bookmark tree snapshot.
// Enforces <= 50,000 nodes, depth <= 64, cycle safety, and strict OTR refusal.
BookmarkHygienePlan BuildBookmarkHygienePlan(
    const std::vector<BookmarkNodeSnapshot>& snapshot,
    const BookmarkHygieneOptions& options = {});

// Builds a complete top-down rollback record from a computed hygiene plan.
BookmarkHygieneUndoRecord BuildUndoRecordFromPlan(
    const BookmarkHygienePlan& plan,
    int64_t created_at_ms = 0);

// Pure in-memory helpers for deterministic simulation & round-trip testing.
std::vector<BookmarkNodeSnapshot> ApplyHygienePlanToSnapshot(
    const std::vector<BookmarkNodeSnapshot>& snapshot,
    const BookmarkHygienePlan& plan);

std::vector<BookmarkNodeSnapshot> ApplyUndoRecordToSnapshot(
    const std::vector<BookmarkNodeSnapshot>& snapshot,
    const BookmarkHygieneUndoRecord& record);

// Returns `<profile_dir>/boring_bookmarks_undo.json` encoded as UTF-8.
std::string BookmarkHygieneUndoPathUtf8(std::string_view profile_dir_utf8);

// Canonical deterministic UTF-8 JSON serializer for BookmarkHygieneUndoRecord.
std::string SerializeBookmarkHygieneUndo(
    const BookmarkHygieneUndoRecord& record);

// Bounded, exception-free JSON parser enforcing <= 10 MiB payload cap,
// <= 50,000 entries per section, and schema version checks.
BookmarkHygieneUndoParseResult ParseBookmarkHygieneUndoJson(
    std::string_view json);

// Atomically persists `record` to `file_path_utf8` using flush + atomic rename.
// Strictly refuses writes when options.is_off_the_record is true,
// !options.can_safely_overwrite, or serialized payload > 10 MiB.
BookmarkHygieneIoStatus SaveBookmarkHygieneUndoFile(
    std::string_view file_path_utf8,
    const BookmarkHygieneUndoRecord& record,
    const BookmarkHygieneSaveOptions& options = {});

// Loads `file_path_utf8` into a validated undo record, quarantining corrupt or
// partially damaged files to `<path>.corrupt.bak` when not OTR.
BookmarkHygieneUndoLoadResult LoadBookmarkHygieneUndoFile(
    std::string_view file_path_utf8,
    const BookmarkHygieneLoadOptions& options = {});

// Deletes an existing undo snapshot file after rollback completes. Strictly
// refuses all disk mutations when options.is_off_the_record is true.
BookmarkHygieneIoStatus DeleteBookmarkHygieneUndoFile(
    std::string_view file_path_utf8,
    const BookmarkHygieneSaveOptions& options = {});

}  // namespace boring

#endif  // COMPONENTS_BORING_BOOKMARKS_BOOKMARK_HYGIENE_H_
