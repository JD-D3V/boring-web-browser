// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_COMMAND_PALETTE_COMMAND_PALETTE_MODEL_H_
#define COMPONENTS_BORING_COMMAND_PALETTE_COMMAND_PALETTE_MODEL_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/session_guard/named_sessions_store.h"

namespace boring::command_palette {

// Pure C++20 Quick-Command Palette fuzzy subsequence matcher, prefix filter,
// URL/host sanitizer, built-in quick actions catalog, and deterministic ranker.
//
// Design guarantees:
//   - Zero Chromium headers, zero platform dependencies, zero network calls.
//   - Bounded query length (kMaxQueryLength), bounded item count
//     (kMaxIndexedItems), and bounded result cap (kMaxResultLimit).
//   - Never exposes credentialed URLs (userinfo@), query parameters, or
//     fragments in display hosts, subtitles, titles, or search text.
//   - Deterministic strict total ordering across all queries and ties.

inline constexpr size_t kMaxQueryLength = 128;
inline constexpr size_t kDefaultResultLimit = 12;
inline constexpr size_t kMaxResultLimit = 64;
inline constexpr size_t kMaxIndexedItems = 4096;

inline constexpr size_t kMaxIdLength = 128;
inline constexpr size_t kMaxTitleLength = 180;
inline constexpr size_t kMaxSubtitleLength = 180;
inline constexpr size_t kMaxKeywordsLength = 180;
inline constexpr size_t kMaxHostLength = 253;
inline constexpr size_t kMaxShortcutLength = 40;
inline constexpr size_t kMaxMemoryBadgeLength = 32;
inline constexpr size_t kMaxHighlightPositions = 128;

using TabId = uint64_t;
inline constexpr TabId kInvalidTabId = 0;

// Category of an indexed palette item.
enum class ItemKind {
  kOpenTab = 0,
  kEarlierTab,
  kBookmark,
  kHistory,
  kWorkspaceSwitch,
  kWorkspaceMoveTab,
  kContainerOpen,
  kContainerClearCookies,
  kQuickAction,
  kSessionSave,
  kSessionRestore,
  kSessionDelete,
  kPanicLockdown,
  kFamilySafetyAudit,
};

// Prefix filter scope parsed from the start of a user query:
//   '>' -> kActions (built-in quick actions only)
//   '@' -> kTabs (open tabs and earlier tabs only)
//   '#' -> kWorkspacesAndContainers (workspaces and cookie containers only)
//   '*' -> kBookmarks (bookmarks only)
//   none -> kAll
enum class FilterScope {
  kAll = 0,
  kActions,
  kTabs,
  kWorkspacesAndContainers,
  kBookmarks,
};

// Built-in Quick-Command Palette action identifiers.
enum class BuiltinActionId {
  kNone = 0,
  kCaptureScreenshotRegion,
  kCaptureScreenshotFullPage,
  kTranslatePage,
  kToggleReaderMode,
  kForgetSession,
  kMuteAllMediaTabs,
  kSyncEncryptedFolderNow,
  kOpenProtectionSettings,
  kToggleSideTabs,
  kToggleSplitView,
  kCloseDuplicateTabs,
  kSleepBackgroundTabs,
  kSleepHeavyTabs,
  kMuteOtherTabs,
  kReopenClosedTab,
  kOpenCrashDiagnostics,
  kOpenGraphicsDiagnostics,
  kAutoGroupTabsBySite,
  kSplitSwapPanes,
  kSplitToggleLayout,
  kSplitCycleRatio,
  kSplitUnsplit,
};

// Structural quality tier of a fuzzy match (higher is stronger).
enum class MatchTier {
  kNone = 0,
  kSubsequence,
  kSubstring,
  kWordBoundary,
  kAcronym,
  kPrefix,
  kExact,
};

// Static specification of a built-in quick action.
struct BuiltinActionSpec {
  BuiltinActionId action_id;
  const char* item_id;
  const char* title;
  const char* subtitle;
  const char* keywords;
  const char* shortcut_hint;
};

// Result of parsing a raw user query for leading prefix filter and bounds.
struct ParsedQuery {
  FilterScope scope = FilterScope::kAll;
  char prefix_char = '\0';
  std::string query;
  bool was_truncated = false;

  bool operator==(const ParsedQuery& other) const = default;
};

// Result of fuzzy-matching a single field.
struct FieldMatchResult {
  bool matched = false;
  int score = 0;
  MatchTier tier = MatchTier::kNone;
  std::vector<size_t> matched_indices;

  bool operator==(const FieldMatchResult& other) const = default;
};

// Input descriptors for populating the unified command palette index.
struct OpenTabInput {
  TabId tab_id = kInvalidTabId;
  std::string title;
  // Raw URL or host; sanitized via ExtractSafeDisplayHost() so credentials,
  // paths, query strings, and fragments are never exposed.
  std::string url_or_host;
  int64_t last_used_ms = 0;
  bool is_active = false;
  bool is_audible = false;
  bool is_muted = false;
  // 1-based browser window index (0 = unspecified / single-window mode).
  size_t window_index = 0;
  bool is_current_window = true;
  // Live per-tab memory footprint in bytes (0 = unknown / omitted).
  uint64_t memory_bytes = 0;
};
using OpenTabEntry = OpenTabInput;

struct HistoryEntry {
  std::string url;
  std::string title;
  int visit_count = 0;
  int64_t last_visit_ms = 0;
};

struct EarlierTabInput {
  std::string earlier_id;
  std::string title;
  std::string url_or_host;
  int64_t last_used_ms = 0;
};

struct BookmarkInput {
  std::string bookmark_id;
  std::string title;
  std::string url_or_host;
  std::string folder_name;
  int64_t last_used_ms = 0;
};

struct WorkspaceInput {
  std::string workspace_id;
  std::string name;
  size_t tab_count = 0;
  // Zero-based display order; 0..8 receive Alt+Shift+1..9 shortcut hints.
  size_t display_index = 0;
  int64_t last_active_ms = 0;
  bool is_active = false;
  // When true and !is_active, also emits "Move tab to <Name>".
  bool has_movable_tab = true;
};

struct ContainerInput {
  std::string container_id;
  std::string name;
  bool is_default = false;
  int64_t last_used_ms = 0;
};

struct SavedSessionInput {
  std::string session_id;
  std::string name;
  size_t window_count = 0;
  size_t tab_count = 0;
  int64_t updated_at_ms = 0;
};

// Canonical indexed item stored in CommandPaletteModel.
struct PaletteItem {
  std::string id;
  ItemKind kind = ItemKind::kQuickAction;
  BuiltinActionId action_id = BuiltinActionId::kNone;
  TabId tab_id = kInvalidTabId;
  // Opaque target identifier (earlier_id, bookmark_id, workspace_id,
  // container_id, etc.) used by ActionDelegate dispatch.
  std::string target_id;

  std::string title;
  std::string subtitle;
  // Sanitized display host (never contains credentials, paths, or queries).
  std::string host;
  std::string keywords;
  std::string shortcut_hint;
  size_t window_index = 0;
  bool is_current_window = true;
  uint64_t memory_bytes = 0;
  std::string memory_badge;
  int visit_count = 0;
  int64_t last_used_ms = 0;

  bool operator==(const PaletteItem& other) const = default;
};

// Ranked result returned by CommandPaletteModel::Search().
struct SearchResult {
  PaletteItem item;
  int score = 0;
  MatchTier match_tier = MatchTier::kNone;
  std::vector<size_t> matched_title_indices;

  bool operator==(const SearchResult& other) const = default;
};

struct SearchOptions {
  size_t max_results = kDefaultResultLimit;
  // Reference timestamp in milliseconds for recency decay. When <= 0, relative
  // recency across indexed items is used automatically.
  int64_t now_ms = 0;
};

struct SearchResponse {
  ParsedQuery parsed_query;
  std::vector<SearchResult> results;
  size_t total_matches = 0;
  size_t total_indexed = 0;
};

// Catalog & display label helpers (trivially destructible static data).
std::span<const BuiltinActionSpec> BuiltinActionCatalog();
std::string_view CategoryLabel(ItemKind kind);
std::string_view FilterScopeLabel(FilterScope scope);
std::string_view ItemKindToString(ItemKind kind);
std::string_view BuiltinActionIdToString(BuiltinActionId action_id);
std::string_view MatchTierToString(MatchTier tier);
bool KindMatchesScope(ItemKind kind, FilterScope scope);

// Query parsing, ASCII folding, text cleaning, and credential-safe host
// extraction.
std::string ToLowerAscii(std::string_view input);
ParsedQuery ParseQuery(std::string_view raw_query);

// Extracts a sanitized typed session name from a save-session command query
// such as "> save session Work Sprint" or "save session Q4 Docs" (preserving
// user casing and redacting any embedded credentialed URLs). Returns
// std::nullopt when |raw_query| is not a save-session command with a name.
std::optional<std::string> ParseSaveSessionCommandName(
    std::string_view raw_query);

// Extracts a safe, lowercase display host from a URL or hostname while
// strictly stripping any embedded userinfo (username:password@), port, path,
// query string, and fragment. Opaque/local schemes (file:, data:, javascript:,
// about:) return an empty string; internal browser schemes (chrome://,
// boring://) return "<scheme>://<host>" with no credentials or query tokens.
std::string ExtractSafeDisplayHost(std::string_view raw_url_or_host);

// Sanitizes a user-visible title or label: removes ASCII control characters,
// collapses whitespace, redacts any credentialed URLs (scheme://user:pass@...),
// and truncates cleanly at UTF-8 codepoint boundaries within |max_len|.
std::string SanitizePaletteText(std::string_view raw,
                                size_t max_len = kMaxTitleLength);

// Returns true if |text| contains an embedded credentialed URL pattern such as
// "https://user:pass@host" or "http://token@host".
bool ContainsCredentialedUrl(std::string_view text);

// Returns a deterministic credential-free palette item ID ("history:<hex>")
// for a navigable history URL, or empty string when |raw_url| has no safe
// display host (for example file:, data:, javascript:, about:).
std::string HistoryItemIdForUrl(std::string_view raw_url);

// Formats a byte count into a concise badge string (e.g. "42 MB", "420 MB",
// "1.1 GB", or "" when 0 bytes). Matches boring::performance::FormatMemoryBytes.
std::string FormatTabMemoryBadge(uint64_t bytes);

// Standalone fuzzy subsequence matcher & scorer for a single field.
// |normalized_query| should be ASCII-lowercased and bounded to kMaxQueryLength.
FieldMatchResult FuzzyMatchField(std::string_view normalized_query,
                                 std::string_view text);

// Unified Quick-Command Palette index and deterministic ranker.
class CommandPaletteModel {
 public:
  CommandPaletteModel();
  ~CommandPaletteModel();

  CommandPaletteModel(const CommandPaletteModel&) = default;
  CommandPaletteModel& operator=(const CommandPaletteModel&) = default;
  CommandPaletteModel(CommandPaletteModel&&) noexcept = default;
  CommandPaletteModel& operator=(CommandPaletteModel&&) noexcept = default;

  bool operator==(const CommandPaletteModel& other) const = default;

  void Clear();
  size_t size() const { return items_.size(); }
  bool empty() const { return items_.empty(); }
  const std::vector<PaletteItem>& items() const { return items_; }

  // Adds all built-in Boring quick actions to the model.
  void AddBuiltInActions();

  // Structured source ingestion helpers. Return true when an item was added or
  // updated, false if rejected (invalid input or kMaxIndexedItems reached).
  bool AddOpenTab(const OpenTabInput& tab);
  bool AddEarlierTab(const EarlierTabInput& tab);
  bool AddBookmark(const BookmarkInput& bookmark);
  // Adds a recent browsing history item (regular profiles only; callers must
  // never pass off-the-record data). Credentials, queries, and opaque schemes
  // are stripped/rejected.
  bool AddHistoryEntry(const HistoryEntry& entry);
  // Removes all ItemKind::kHistory entries while preserving tabs, bookmarks,
  // workspaces, containers, and actions.
  void ClearHistoryEntries();
  // Replaces all ItemKind::kHistory entries with |entries|. Returns count added.
  size_t ReplaceHistoryEntries(std::span<const HistoryEntry> entries);
  // Adds "Switch to <Name>" and (when !is_active && has_movable_tab)
  // "Move tab to <Name>". Returns number of items added/updated.
  size_t AddWorkspace(const WorkspaceInput& workspace);
  // Adds "Open in <Name>" and (when !is_default) "Clear <Name> cookies".
  // Returns number of items added/updated.
  size_t AddContainer(const ContainerInput& container);

  // Adds the "Save current session as snapshot..." palette action (strictly
  // gated off when |is_off_the_record| is true).
  bool AddSaveSessionAction(bool is_off_the_record = false);

  // Adds searchable "Restore session: <name> (<W> windows, <T> tabs)" and
  // "Delete session: <name>" entries (strictly gated off when
  // |is_off_the_record| is true). Returns number of items added/updated.
  size_t AddSavedSession(const SavedSessionInput& session,
                         bool is_off_the_record = false);
  size_t AddNamedSession(const boring::session_guard::NamedSession& session,
                         bool is_off_the_record = false);

  // Removes all ItemKind::kSessionRestore and ItemKind::kSessionDelete entries
  // while preserving tabs, bookmarks, history, workspaces, containers, and
  // actions.
  void ClearSavedSessions();

  // Replaces all saved session entries with |sessions| (strictly cleared and
  // empty when |is_off_the_record| is true). Returns count of items added.
  size_t ReplaceSavedSessions(
      std::span<const boring::session_guard::NamedSession> sessions,
      bool is_off_the_record = false);

  // Adds emergency safety actions ("Panic / Lockdown Mode" and "Copy Family
  // Safety Audit") under the '>' Actions scope without altering the 22-entry
  // BuiltinActionCatalog(). Safe in both regular and OTR sessions.
  bool AddPanicLockdownAction();
  bool AddFamilySafetyAuditAction();
  size_t AddSafetyActions();

  // Low-level sanitized item insertion/upsert by unique item.id.
  bool AddItem(PaletteItem item);

  const PaletteItem* FindById(std::string_view item_id) const;

  // Records a recent activation timestamp for |item_id| so subsequent queries
  // boost recently used commands and targets.
  bool RecordActivation(std::string_view item_id, int64_t now_ms);

  // Executes prefix filtering, fuzzy subsequence matching, recency boosting,
  // deterministic sorting, and bounded result capping.
  SearchResponse Search(std::string_view raw_query,
                        const SearchOptions& options = {}) const;

  // Verifies all model invariants (unique IDs, bounded sizes, zero credentialed
  // URLs exposed in any field). Populates |error_out| on failure when provided.
  bool CheckInvariants(std::string* error_out = nullptr) const;

 private:
  std::vector<PaletteItem> items_;
};

}  // namespace boring::command_palette

#endif  // COMPONENTS_BORING_COMMAND_PALETTE_COMMAND_PALETTE_MODEL_H_
