// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_WORKSPACES_WORKSPACE_CONTROLLER_H_
#define COMPONENTS_BORING_WORKSPACES_WORKSPACE_CONTROLLER_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/workspaces/workspace_model.h"
#include "components/boring/workspaces/workspace_store.h"

#if !defined(BORING_WORKSPACES_STANDALONE)
#include "base/files/file_path.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/no_destructor.h"
#include "base/observer_list.h"
#include "base/observer_list_types.h"
#include "base/task/sequenced_task_runner.h"
#include "base/timer/timer.h"
#include "chrome/browser/profiles/profile_keyed_service_factory.h"
#include "components/keyed_service/core/keyed_service.h"

class Profile;

namespace content {
class BrowserContext;
}
#endif  // !defined(BORING_WORKSPACES_STANDALONE)

namespace boring::workspaces {

// Profile-local JSON store filename managed by WorkspaceController.
inline constexpr std::string_view kControllerStoreFileName =
    "boring_workspaces.json";

// Debounce intervals for coalescing rapid tab-strip mutations into atomic
// background writes without stalling the UI thread.
inline constexpr int64_t kDefaultSaveDebounceMs = 400;
inline constexpr int64_t kDefaultMaxSaveDelayMs = 2000;

// 1-based numbered shortcut range (Ctrl+Alt+1 .. Ctrl+Alt+9).
inline constexpr size_t kMinShortcutIndex = 1;
inline constexpr size_t kMaxShortcutIndex = 9;

// Exact visibility plan computed for a browser tab strip when switching
// workspaces or moving tabs across workspaces.
//
// Invariants:
//   - Every pinned tab across ALL workspaces stays in `visible_tab_ids` and
//     `pinned_visible_tab_ids` and NEVER appears in `hidden_tab_ids` or
//     `tabs_to_hide`.
//   - `visible_tab_ids` and `hidden_tab_ids` partition all live tabs with zero
//     duplicates and zero orphans.
//   - `tabs_to_show` contains tabs transitioning from hidden to visible.
//   - `tabs_to_hide` contains unpinned tabs transitioning from visible to
//     hidden.
struct TabVisibilityPlan {
  std::string active_workspace_id;
  std::vector<TabId> visible_tab_ids;
  std::vector<TabId> pinned_visible_tab_ids;
  std::vector<TabId> hidden_tab_ids;
  std::vector<TabId> tabs_to_show;
  std::vector<TabId> tabs_to_hide;
  TabId tab_to_activate = kInvalidTabId;
  bool changed = false;

  bool operator==(const TabVisibilityPlan& other) const = default;
};

struct WorkspaceSwitchResult {
  WorkspaceStatus status = WorkspaceStatus::kOk;
  std::string previous_workspace_id;
  std::string active_workspace_id;
  TabVisibilityPlan visibility;

  bool ok() const { return status == WorkspaceStatus::kOk; }
};

struct ArchiveWorkspaceTabsResult {
  WorkspaceStatus status = WorkspaceStatus::kOk;
  std::vector<TabId> archived_tab_ids;
  size_t archived_count = 0;
  TabVisibilityPlan visibility;

  bool ok() const { return status == WorkspaceStatus::kOk; }
};

// Lightweight display snapshot consumed by Side Rail / Shelf Views so UI
// rendering does not duplicate tab-counting or accent-lookup rules.
struct WorkspacePillSummary {
  std::string id;
  std::string name;
  std::string icon_id;
  std::string accent_id;
  std::string accent_hex;
  size_t tab_count = 0;
  size_t unpinned_tab_count = 0;
  size_t pinned_tab_count = 0;
  size_t display_index = 0;
  bool is_active = false;
  bool is_default = false;

  bool operator==(const WorkspacePillSummary& other) const = default;
};

// Pure standard C++20 coordinator managing WorkspaceModel, tab visibility
// computation, MRU/numbered workspace shortcuts, cross-workspace tab and group
// moves, safe deletion/archiving, and debounced atomic persistence.
//
// Free of Chromium headers so offline standalone probes compile and test the
// exact production implementation directly.
class WorkspaceCoordinator {
 public:
  explicit WorkspaceCoordinator(
      std::string store_path_utf8 = {},
      int64_t save_debounce_ms = kDefaultSaveDebounceMs,
      int64_t max_save_delay_ms = kDefaultMaxSaveDelayMs);
  ~WorkspaceCoordinator();

  WorkspaceCoordinator(const WorkspaceCoordinator&) = delete;
  WorkspaceCoordinator& operator=(const WorkspaceCoordinator&) = delete;
  WorkspaceCoordinator(WorkspaceCoordinator&&) noexcept = default;
  WorkspaceCoordinator& operator=(WorkspaceCoordinator&&) noexcept = default;

  // Loads persisted workspace state from `store_path_utf8_`. When the file does
  // not exist and `seed_starters_if_missing` is true, initializes the starter
  // workspaces (Personal, Work, Research) and marks state dirty for deferred
  // atomic persistence.
  StoreLoadResult LoadFromDisk(int64_t now_ms,
                               bool seed_starters_if_missing = true);

  // Adopts an already-parsed load result (used by the async Chromium wrapper
  // after background file I/O finishes on a ThreadPool sequence). If tabs were
  // registered locally before load completed, merges them cleanly into the
  // active workspace so zero live tabs are ever orphaned.
  void AdoptLoadedState(const StoreLoadResult& loaded,
                        int64_t now_ms,
                        bool seed_starters_if_missing = true,
                        bool merge_live_tabs = false);

  // Replaces the underlying model directly (for tests or reset).
  void ResetToModel(WorkspaceModel model,
                    bool mark_dirty = true,
                    int64_t now_ms = 0);

  // Debounced atomic persistence.
  StoreIoStatus MaybeFlushDebouncedSave(int64_t now_ms);
  StoreIoStatus FlushNow();

  // Marks state cleanly saved after an external background atomic write
  // completes for `saved_revision`.
  void OnExternalSaveCompleted(uint64_t saved_revision, bool ok);

  // Tab-strip synchronization.
  WorkspaceStatus OnTabCreated(
      WorkspaceTab tab,
      std::string_view workspace_id = "",
      std::optional<size_t> insert_index = std::nullopt,
      bool activate = false,
      int64_t now_ms = 0);
  WorkspaceStatus OnTabClosed(TabId tab_id, int64_t now_ms = 0);
  WorkspaceStatus OnTabMoved(TabId tab_id,
                             size_t new_index,
                             int64_t now_ms = 0);
  WorkspaceStatus OnTabActivated(TabId tab_id,
                                 int64_t now_ms = 0,
                                 bool follow_unpinned_tab_workspace = false);
  WorkspaceStatus OnTabUpdated(TabId tab_id,
                               std::string_view url,
                               std::string_view title,
                               std::optional<bool> pinned = std::nullopt,
                               int64_t now_ms = 0);

  WorkspaceStatus OnTabGroupUpserted(std::string_view workspace_id,
                                     WorkspaceTabGroup group,
                                     int64_t now_ms = 0);
  WorkspaceStatus OnTabAssignedToGroup(TabId tab_id,
                                       std::string_view group_id,
                                       int64_t now_ms = 0);
  WorkspaceStatus OnTabGroupRemoved(std::string_view group_id,
                                    bool ungroup_tabs = true,
                                    int64_t now_ms = 0);

  // Synchronizes live browser strip tabs against the model, updating existing
  // tabs, adding unknown tabs to the active workspace, and pruning closed tabs.
  void ReconcileLiveTabs(const std::vector<WorkspaceTab>& live_tabs,
                         TabId live_active_tab_id,
                         int64_t now_ms = 0);

  // Visibility queries.
  TabVisibilityPlan ComputeVisibilityPlan(
      std::string_view previous_workspace_id = "") const;
  bool IsTabVisibleInActiveWorkspace(TabId tab_id) const;

  // Workspace switching and keyboard shortcut actions.
  WorkspaceSwitchResult SwitchToWorkspace(std::string_view workspace_id,
                                          int64_t now_ms);
  WorkspaceSwitchResult SwitchToWorkspaceIndex(size_t one_based_index,
                                               int64_t now_ms);
  WorkspaceSwitchResult SwitchToPreviousWorkspace(int64_t now_ms);
  WorkspaceSwitchResult SwitchByDisplayDelta(int delta, int64_t now_ms);

  // Moving tabs and tab groups across workspaces.
  WorkspaceSwitchResult MoveTabToWorkspace(
      TabId tab_id,
      std::string_view target_workspace_id,
      int64_t now_ms,
      std::optional<size_t> insert_index = std::nullopt);
  WorkspaceSwitchResult MoveActiveTabToWorkspace(
      std::string_view target_workspace_id,
      int64_t now_ms,
      TabId fallback_active_tab_id = kInvalidTabId);
  WorkspaceSwitchResult MoveGroupToWorkspace(
      std::string_view group_id,
      std::string_view target_workspace_id,
      int64_t now_ms);

  // Workspace management, safe deletion, archive, and restore.
  CreateWorkspaceResult CreateWorkspace(std::string_view name,
                                        std::string_view icon_id,
                                        std::string_view accent_id,
                                        int64_t now_ms,
                                        bool switch_to_new = false,
                                        std::string_view requested_id = "");
  WorkspaceStatus RenameWorkspace(std::string_view workspace_id,
                                  std::string_view new_name,
                                  int64_t now_ms);
  WorkspaceStatus SetWorkspaceAccent(std::string_view workspace_id,
                                     std::string_view accent_id,
                                     int64_t now_ms);
  WorkspaceStatus UpdateWorkspaceAppearance(std::string_view workspace_id,
                                            std::string_view icon_id,
                                            std::string_view accent_id,
                                            int64_t now_ms);
  WorkspaceStatus ReorderWorkspace(std::string_view workspace_id,
                                   size_t new_index,
                                   int64_t now_ms);
  ArchiveWorkspaceTabsResult ArchiveWorkspaceTabs(std::string_view workspace_id,
                                                  int64_t now_ms,
                                                  bool include_pinned = false);
  DeleteWorkspaceResult DeleteWorkspace(
      std::string_view workspace_id,
      DeleteTabPolicy policy,
      std::string_view target_workspace_id = "",
      int64_t now_ms = 0);
  WorkspaceStatus RestoreArchivedTab(size_t archive_index,
                                     std::string_view target_workspace_id,
                                     TabId new_tab_id,
                                     int64_t now_ms);

  // Read-only state inspection.
  std::vector<WorkspacePillSummary> GetWorkspaceSummaries() const;
  const WorkspaceModel& model() const { return model_; }
  const std::string& active_workspace_id() const {
    return model_.active_workspace_id();
  }
  const std::string& default_workspace_id() const {
    return model_.default_workspace_id();
  }
  const std::string& store_path_utf8() const { return store_path_utf8_; }
  void set_store_path_utf8(std::string path_utf8) {
    store_path_utf8_ = std::move(path_utf8);
  }
  bool dirty() const { return dirty_; }
  bool read_only() const { return read_only_; }
  bool has_pending_save() const { return dirty_ && !read_only_; }
  int64_t next_save_due_ms() const { return next_save_due_ms_; }
  int64_t save_debounce_ms() const { return save_debounce_ms_; }
  uint64_t revision() const { return revision_; }
  uint64_t completed_save_count() const { return completed_save_count_; }
  bool CheckInvariants(std::string* error_out = nullptr) const {
    return model_.CheckInvariants(error_out);
  }

  void SetChangeCallback(std::function<void()> callback) {
    on_change_ = std::move(callback);
  }

 private:
  void MarkDirty(int64_t now_ms);
  TabVisibilityPlan BuildVisibilityDelta(
      const std::vector<TabId>& prev_visible_ids,
      std::string_view previous_workspace_id) const;
  std::vector<TabId> CollectVisibleTabsForWorkspace(
      std::string_view workspace_id) const;

  WorkspaceModel model_;
  std::string store_path_utf8_;
  int64_t save_debounce_ms_ = kDefaultSaveDebounceMs;
  int64_t max_save_delay_ms_ = kDefaultMaxSaveDelayMs;
  bool dirty_ = false;
  bool read_only_ = false;
  int64_t first_dirty_at_ms_ = 0;
  int64_t next_save_due_ms_ = 0;
  uint64_t revision_ = 0;
  uint64_t completed_save_count_ = 0;
  std::function<void()> on_change_;
};

#if !defined(BORING_WORKSPACES_STANDALONE)

// Chromium 159 Profile-scoped KeyedService owning WorkspaceCoordinator and
// performing all `<profile>/boring_workspaces.json` reads and debounced atomic
// writes off the UI thread on a dedicated sequenced ThreadPool task runner.
//
// Only instantiated for regular profiles; Incognito, Guest, and System profiles
// return nullptr from WorkspaceController::GetForProfile().
class WorkspaceController : public KeyedService {
 public:
  class Observer : public base::CheckedObserver {
   public:
    virtual void OnWorkspacesChanged() {}
    virtual void OnActiveWorkspaceChanged(const WorkspaceSwitchResult& result) {
    }
  };

  static WorkspaceController* GetForProfile(Profile* profile);

  explicit WorkspaceController(Profile* profile);
  WorkspaceController(const WorkspaceController&) = delete;
  WorkspaceController& operator=(const WorkspaceController&) = delete;
  ~WorkspaceController() override;

  // KeyedService:
  void Shutdown() override;

  void AddObserver(Observer* observer);
  void RemoveObserver(Observer* observer);

  bool is_loaded() const { return loaded_; }
  bool is_read_only() const { return coordinator_.read_only(); }
  const base::FilePath& store_path() const { return store_path_; }
  const WorkspaceModel& model() const { return coordinator_.model(); }
  const WorkspaceCoordinator& coordinator() const { return coordinator_; }
  const std::string& active_workspace_id() const {
    return coordinator_.active_workspace_id();
  }
  const std::string& default_workspace_id() const {
    return coordinator_.default_workspace_id();
  }

  std::vector<WorkspacePillSummary> GetWorkspaceSummaries() const;
  TabVisibilityPlan ComputeVisibilityPlan() const;
  bool IsTabVisibleInActiveWorkspace(TabId tab_id) const;

  // Tab-strip lifecycle sync.
  WorkspaceStatus OnTabCreated(
      WorkspaceTab tab,
      std::string_view workspace_id = "",
      std::optional<size_t> insert_index = std::nullopt,
      bool activate = false);
  WorkspaceStatus OnTabClosed(TabId tab_id);
  WorkspaceStatus OnTabMoved(TabId tab_id, size_t new_index);
  WorkspaceStatus OnTabActivated(TabId tab_id,
                                 bool follow_unpinned_tab_workspace = false);
  WorkspaceStatus OnTabUpdated(TabId tab_id,
                               std::string_view url,
                               std::string_view title,
                               std::optional<bool> pinned = std::nullopt);
  WorkspaceStatus OnTabGroupUpserted(std::string_view workspace_id,
                                     WorkspaceTabGroup group);
  WorkspaceStatus OnTabAssignedToGroup(TabId tab_id, std::string_view group_id);
  WorkspaceStatus OnTabGroupRemoved(std::string_view group_id,
                                    bool ungroup_tabs = true);
  void ReconcileLiveTabs(const std::vector<WorkspaceTab>& live_tabs,
                         TabId live_active_tab_id);

  // Workspace switching and shortcut actions.
  WorkspaceSwitchResult SwitchToWorkspace(std::string_view workspace_id);
  WorkspaceSwitchResult SwitchToWorkspaceIndex(size_t one_based_index);
  WorkspaceSwitchResult SwitchToPreviousWorkspace();
  WorkspaceSwitchResult SwitchByDisplayDelta(int delta);

  // Cross-workspace moves.
  WorkspaceSwitchResult MoveTabToWorkspace(
      TabId tab_id,
      std::string_view target_workspace_id,
      std::optional<size_t> insert_index = std::nullopt);
  WorkspaceSwitchResult MoveActiveTabToWorkspace(
      std::string_view target_workspace_id,
      TabId fallback_active_tab_id = kInvalidTabId);
  WorkspaceSwitchResult MoveGroupToWorkspace(
      std::string_view group_id,
      std::string_view target_workspace_id);

  // Workspace CRUD, safe deletion, archive, and restore.
  CreateWorkspaceResult CreateWorkspace(std::string_view name,
                                        std::string_view icon_id,
                                        std::string_view accent_id,
                                        bool switch_to_new = true,
                                        std::string_view requested_id = "");
  WorkspaceStatus RenameWorkspace(std::string_view workspace_id,
                                  std::string_view new_name);
  WorkspaceStatus SetWorkspaceAccent(std::string_view workspace_id,
                                     std::string_view accent_id);
  WorkspaceStatus UpdateWorkspaceAppearance(std::string_view workspace_id,
                                            std::string_view icon_id,
                                            std::string_view accent_id);
  WorkspaceStatus ReorderWorkspace(std::string_view workspace_id,
                                   size_t new_index);
  ArchiveWorkspaceTabsResult ArchiveWorkspaceTabs(std::string_view workspace_id,
                                                  bool include_pinned = false);
  DeleteWorkspaceResult DeleteWorkspace(
      std::string_view workspace_id,
      DeleteTabPolicy policy,
      std::string_view target_workspace_id = "");
  WorkspaceStatus RestoreArchivedTab(size_t archive_index,
                                     std::string_view target_workspace_id,
                                     TabId new_tab_id);

  // Flushes any pending debounced write immediately on the background sequence.
  void FlushPendingSave();

 private:
  static int64_t NowMs();
  static StoreLoadResult ReadStoreFileOnIoThread(const base::FilePath& path);
  static bool WriteStoreFileOnIoThread(const base::FilePath& path,
                                       std::string payload);

  void OnStoreLoaded(StoreLoadResult result);
  void ScheduleDebouncedSave();
  void DispatchSaveNow();
  void OnSaveFinished(uint64_t saved_revision, bool ok);
  void NotifyWorkspacesChanged();
  void NotifyActiveWorkspaceChanged(const WorkspaceSwitchResult& result);

  const raw_ptr<Profile> profile_;
  const base::FilePath store_path_;
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;

  WorkspaceCoordinator coordinator_;
  bool loaded_ = false;
  bool mutated_before_load_ = false;
  bool shutdown_ = false;
  base::OneShotTimer save_timer_;
  base::ObserverList<Observer> observers_;
  base::WeakPtrFactory<WorkspaceController> weak_factory_{this};
};

// ProfileKeyedServiceFactory for WorkspaceController (regular profiles only).
class WorkspaceControllerFactory : public ProfileKeyedServiceFactory {
 public:
  static WorkspaceController* GetForProfile(Profile* profile);
  static WorkspaceControllerFactory* GetInstance();

  WorkspaceControllerFactory(const WorkspaceControllerFactory&) = delete;
  WorkspaceControllerFactory& operator=(const WorkspaceControllerFactory&) =
      delete;

 private:
  friend class base::NoDestructor<WorkspaceControllerFactory>;

  WorkspaceControllerFactory();
  ~WorkspaceControllerFactory() override;

  // BrowserContextKeyedServiceFactory:
  std::unique_ptr<KeyedService> BuildServiceInstanceForBrowserContext(
      content::BrowserContext* context) const override;
};

#endif  // !defined(BORING_WORKSPACES_STANDALONE)

}  // namespace boring::workspaces

#endif  // COMPONENTS_BORING_WORKSPACES_WORKSPACE_CONTROLLER_H_
