// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_WORKSPACES_WORKSPACE_MODEL_H_
#define COMPONENTS_BORING_WORKSPACES_WORKSPACE_MODEL_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::workspaces {

// Clean, patch-free Workspace state model ready for Side Rail / Shelf
// integration.
//
// Core invariants (verified by CheckInvariants()):
//   1. Exactly one default workspace exists at all times and cannot be deleted.
//   2. active_workspace_id() always names an existing workspace.
//   3. mru_stack() contains every existing workspace at most once, contains no
//      unknown IDs, and always starts with active_workspace_id() at index 0.
//   4. Every live TabId appears in tabs() and in exactly one workspace's
//      ordered tab_ids list (never duplicated, never orphaned).
//   5. Every live TabGroupId appears in groups() and in exactly one workspace's
//      ordered group_ids list.
//   6. If a tab has a non-empty group_id, that group exists in the SAME
//      workspace as the tab.
//   7. A workspace's active_tab_id is either kInvalidTabId or belongs to that
//      workspace's tab_ids.
//
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production code directly.

inline constexpr uint32_t kWorkspaceSchemaVersion = 1;
inline constexpr std::string_view kDefaultWorkspaceId = "default";
inline constexpr std::string_view kDefaultWorkspaceName = "Personal";
inline constexpr std::string_view kDefaultIconId = "home";
inline constexpr std::string_view kDefaultAccentId = "indigo";
inline constexpr std::string_view kStoreFileName = "Boring Workspaces";

inline constexpr size_t kMaxWorkspaces = 32;
inline constexpr size_t kMaxTabsPerWorkspace = 2000;
inline constexpr size_t kMaxTotalTabs = 10000;
inline constexpr size_t kMaxGroupsPerWorkspace = 200;
inline constexpr size_t kMaxArchivedTabs = 2000;
inline constexpr size_t kMaxIdLength = 64;
inline constexpr size_t kMaxNameLength = 64;
inline constexpr size_t kMaxTitleLength = 200;
inline constexpr size_t kMaxUrlLength = 4096;

using TabId = uint64_t;
inline constexpr TabId kInvalidTabId = 0;
using TabGroupId = std::string;

struct AccentSpec {
  const char* id;
  const char* label;
  const char* hex;
};

struct StarterWorkspacePreset {
  const char* id;
  const char* name;
  const char* icon_id;
  const char* accent_id;
  bool is_default;
};

struct WorkspaceTab {
  TabId id = kInvalidTabId;
  std::string url;
  std::string title;
  TabGroupId group_id;
  bool pinned = false;

  bool operator==(const WorkspaceTab& other) const = default;
};

struct WorkspaceTabGroup {
  TabGroupId id;
  std::string title;
  std::string color_id = std::string(kDefaultAccentId);
  bool collapsed = false;

  bool operator==(const WorkspaceTabGroup& other) const = default;
};

struct Workspace {
  std::string id;
  std::string name;
  std::string icon_id = std::string(kDefaultIconId);
  std::string accent_id = std::string(kDefaultAccentId);
  bool is_default = false;
  int64_t created_at_ms = 0;
  int64_t last_active_at_ms = 0;
  TabId active_tab_id = kInvalidTabId;
  std::vector<TabId> tab_ids;
  std::vector<TabGroupId> group_ids;

  bool operator==(const Workspace& other) const = default;
};

struct ArchivedTab {
  TabId original_tab_id = kInvalidTabId;
  std::string source_workspace_id;
  std::string source_workspace_name;
  std::string url;
  std::string title;
  TabGroupId group_id;
  int64_t archived_at_ms = 0;

  bool operator==(const ArchivedTab& other) const = default;
};

enum class WorkspaceStatus {
  kOk = 0,
  kNotFound,
  kAlreadyExists,
  kInvalidName,
  kInvalidId,
  kInvalidTabId,
  kInvalidGroupId,
  kCannotDeleteDefault,
  kInvalidTargetWorkspace,
  kGroupWorkspaceMismatch,
  kLimitReached,
  kNoPreviousWorkspace,
};

enum class DeleteTabPolicy {
  kMoveToDefault = 0,
  kMoveToTarget,
  kArchiveTabs,
};

struct CreateWorkspaceResult {
  WorkspaceStatus status = WorkspaceStatus::kOk;
  std::string workspace_id;

  bool ok() const { return status == WorkspaceStatus::kOk; }
};

struct DeleteWorkspaceResult {
  WorkspaceStatus status = WorkspaceStatus::kOk;
  std::string new_active_workspace_id;
  size_t tabs_moved = 0;
  size_t tabs_archived = 0;
  size_t groups_moved = 0;
  size_t groups_removed = 0;

  bool ok() const { return status == WorkspaceStatus::kOk; }
};

// Icon, accent, and preset registries.
std::span<const std::string_view> KnownIconIds();
bool IsValidIconId(std::string_view icon_id);
std::string SanitizeIconId(std::string_view icon_id, bool is_default = false);

std::span<const AccentSpec> KnownAccents();
bool IsValidAccentId(std::string_view accent_id);
std::string SanitizeAccentId(std::string_view accent_id);
std::string_view AccentHexColor(std::string_view accent_id);

std::span<const StarterWorkspacePreset> StarterWorkspacePresets();

// Validation and cleaning helpers.
bool IsValidWorkspaceId(std::string_view id);
bool IsValidGroupId(std::string_view id);
std::string CleanWorkspaceLabel(std::string_view raw, size_t max_len);
std::string SanitizeTabUrl(std::string_view raw_url);

class WorkspaceModel {
 public:
  WorkspaceModel();
  ~WorkspaceModel();

  WorkspaceModel(const WorkspaceModel&) = default;
  WorkspaceModel& operator=(const WorkspaceModel&) = default;
  WorkspaceModel(WorkspaceModel&&) noexcept = default;
  WorkspaceModel& operator=(WorkspaceModel&&) noexcept = default;

  bool operator==(const WorkspaceModel& other) const = default;

  // Creates a model pre-populated with Personal (default, active), Work,
  // and Research starter workspaces.
  static WorkspaceModel CreateWithStarterWorkspaces(int64_t now_ms);

  // Workspace queries.
  const std::vector<Workspace>& workspaces() const { return workspaces_; }
  const std::string& active_workspace_id() const {
    return active_workspace_id_;
  }
  const std::string& default_workspace_id() const {
    return default_workspace_id_;
  }
  const Workspace* active_workspace() const;
  const Workspace* FindWorkspace(std::string_view workspace_id) const;
  const std::vector<std::string>& mru_stack() const { return mru_stack_; }

  // Tab and tab-group queries.
  const std::map<TabId, WorkspaceTab>& tabs() const { return tabs_; }
  const WorkspaceTab* FindTab(TabId tab_id) const;
  std::string OwnerWorkspaceOfTab(TabId tab_id) const;

  const std::map<TabGroupId, WorkspaceTabGroup>& groups() const {
    return groups_;
  }
  const WorkspaceTabGroup* FindGroup(std::string_view group_id) const;
  std::string OwnerWorkspaceOfGroup(std::string_view group_id) const;

  const std::vector<ArchivedTab>& archived_tabs() const {
    return archived_tabs_;
  }
  size_t TotalTabCount() const { return tabs_.size(); }

  // Workspace lifecycle.
  CreateWorkspaceResult CreateWorkspace(std::string_view name,
                                        std::string_view icon_id,
                                        std::string_view accent_id,
                                        int64_t now_ms,
                                        std::string_view requested_id = "");
  WorkspaceStatus RenameWorkspace(std::string_view workspace_id,
                                  std::string_view new_name);
  WorkspaceStatus UpdateWorkspaceAppearance(std::string_view workspace_id,
                                            std::string_view icon_id,
                                            std::string_view accent_id);
  WorkspaceStatus ReorderWorkspace(std::string_view workspace_id,
                                   size_t new_index);

  // Active workspace switching and MRU stack.
  WorkspaceStatus SwitchToWorkspace(std::string_view workspace_id,
                                    int64_t now_ms);
  WorkspaceStatus SwitchToPreviousWorkspace(int64_t now_ms);
  WorkspaceStatus SwitchByDisplayDelta(int delta, int64_t now_ms);

  // Safe deletion: never orphans tabs (moves or archives cleanly).
  DeleteWorkspaceResult DeleteWorkspace(
      std::string_view workspace_id,
      DeleteTabPolicy policy,
      std::string_view target_workspace_id = "",
      int64_t now_ms = 0);

  // Ordered tab membership.
  WorkspaceStatus AddTab(std::string_view workspace_id,
                         WorkspaceTab tab,
                         std::optional<size_t> insert_index = std::nullopt);
  WorkspaceStatus UpdateTabMetadata(TabId tab_id,
                                    std::string_view url,
                                    std::string_view title,
                                    std::optional<bool> pinned = std::nullopt);
  WorkspaceStatus RemoveTab(TabId tab_id);
  WorkspaceStatus ReorderTab(std::string_view workspace_id,
                             TabId tab_id,
                             size_t new_index);
  WorkspaceStatus MoveTabToWorkspace(
      TabId tab_id,
      std::string_view target_workspace_id,
      std::optional<size_t> insert_index = std::nullopt);
  WorkspaceStatus SetActiveTab(std::string_view workspace_id, TabId tab_id);

  // Ordered tab-group membership.
  WorkspaceStatus CreateOrUpdateGroup(std::string_view workspace_id,
                                      WorkspaceTabGroup group);
  WorkspaceStatus AssignTabToGroup(TabId tab_id, std::string_view group_id);
  WorkspaceStatus MoveGroupToWorkspace(std::string_view group_id,
                                       std::string_view target_workspace_id);
  WorkspaceStatus RemoveGroup(std::string_view group_id,
                              bool ungroup_tabs = true);

  // Archived tab recovery.
  WorkspaceStatus RestoreArchivedTab(size_t archive_index,
                                     std::string_view target_workspace_id,
                                     TabId new_tab_id);
  void ClearArchivedTabs();

  // Verifies all state invariants. If false, populates |error_out| when given.
  bool CheckInvariants(std::string* error_out = nullptr) const;

  // Low-level state replacement used by workspace_store recovery.
  // Repairs any remaining invariant edge cases before returning.
  struct RawState {
    std::vector<Workspace> workspaces;
    std::string active_workspace_id;
    std::vector<std::string> mru_stack;
    std::map<TabId, WorkspaceTab> tabs;
    std::map<TabGroupId, WorkspaceTabGroup> groups;
    std::vector<ArchivedTab> archived_tabs;
  };
  static WorkspaceModel RebuildAndRepair(RawState raw,
                                         size_t* repaired_count = nullptr,
                                         size_t* dropped_count = nullptr);

 private:
  Workspace* FindWorkspaceMutable(std::string_view workspace_id);
  size_t FindWorkspaceIndex(std::string_view workspace_id) const;
  std::string GenerateWorkspaceId(std::string_view clean_name) const;
  void PromoteInMru(std::string_view workspace_id);
  void RemoveFromMru(std::string_view workspace_id);
  void RepairWorkspaceActiveTab(Workspace* ws, size_t removed_index_hint);
  void AppendArchivedTab(ArchivedTab entry);

  std::vector<Workspace> workspaces_;
  std::string default_workspace_id_;
  std::string active_workspace_id_;
  std::vector<std::string> mru_stack_;
  std::map<TabId, WorkspaceTab> tabs_;
  std::map<TabGroupId, WorkspaceTabGroup> groups_;
  std::vector<ArchivedTab> archived_tabs_;
};

}  // namespace boring::workspaces

#endif  // COMPONENTS_BORING_WORKSPACES_WORKSPACE_MODEL_H_
