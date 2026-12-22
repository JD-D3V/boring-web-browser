// Copyright 2026 boring. BSD style license.

#include "components/boring/workspaces/workspace_controller.h"

#include <algorithm>
#include <set>
#include <utility>

#if !defined(BORING_WORKSPACES_STANDALONE)
#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "base/functional/bind.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/profiles/profile_selections.h"
#endif  // !defined(BORING_WORKSPACES_STANDALONE)

namespace boring::workspaces {

namespace {

bool ContainsTabId(const std::vector<TabId>& ids, TabId tab_id) {
  return std::find(ids.begin(), ids.end(), tab_id) != ids.end();
}

void AppendUnique(std::vector<TabId>* out, TabId tab_id) {
  if (tab_id != kInvalidTabId && !ContainsTabId(*out, tab_id)) {
    out->push_back(tab_id);
  }
}

TabId ChooseActivationTarget(const WorkspaceModel& model,
                             const std::vector<TabId>& visible_tab_ids,
                             const std::vector<TabId>& pinned_visible_tab_ids) {
  const Workspace* active_ws = model.active_workspace();
  if (active_ws) {
    if (active_ws->active_tab_id != kInvalidTabId &&
        ContainsTabId(visible_tab_ids, active_ws->active_tab_id)) {
      return active_ws->active_tab_id;
    }
    // Prefer the first unpinned tab in the active workspace, then any tab owned
    // by the active workspace.
    for (TabId tid : active_ws->tab_ids) {
      const WorkspaceTab* tab = model.FindTab(tid);
      if (tab && !tab->pinned && ContainsTabId(visible_tab_ids, tid)) {
        return tid;
      }
    }
    for (TabId tid : active_ws->tab_ids) {
      if (ContainsTabId(visible_tab_ids, tid)) {
        return tid;
      }
    }
  }
  if (!pinned_visible_tab_ids.empty()) {
    return pinned_visible_tab_ids.front();
  }
  if (!visible_tab_ids.empty()) {
    return visible_tab_ids.front();
  }
  return kInvalidTabId;
}

}  // namespace

WorkspaceCoordinator::WorkspaceCoordinator(std::string store_path_utf8,
                                           int64_t save_debounce_ms,
                                           int64_t max_save_delay_ms)
    : store_path_utf8_(std::move(store_path_utf8)),
      save_debounce_ms_(std::max<int64_t>(0, save_debounce_ms)),
      max_save_delay_ms_(
          std::max<int64_t>(save_debounce_ms_, max_save_delay_ms)) {}

WorkspaceCoordinator::~WorkspaceCoordinator() = default;

StoreLoadResult WorkspaceCoordinator::LoadFromDisk(
    int64_t now_ms,
    bool seed_starters_if_missing) {
  StoreLoadResult result;
  if (store_path_utf8_.empty()) {
    result.status = StoreIoStatus::kNotFound;
    AdoptLoadedState(result, now_ms, seed_starters_if_missing,
                     /*merge_live_tabs=*/false);
    result.model = model_;
    return result;
  }

  LoadOptions opts;
  opts.quarantine_corrupt_file = true;
  result = LoadWorkspaceStoreFile(store_path_utf8_, opts);
  AdoptLoadedState(result, now_ms, seed_starters_if_missing,
                   /*merge_live_tabs=*/false);
  result.model = model_;
  return result;
}

void WorkspaceCoordinator::AdoptLoadedState(const StoreLoadResult& loaded,
                                            int64_t now_ms,
                                            bool seed_starters_if_missing,
                                            bool merge_live_tabs) {
  std::vector<WorkspaceTab> pending_live_tabs;
  TabId pending_active_tab_id = kInvalidTabId;
  if (merge_live_tabs) {
    for (const Workspace& ws : model_.workspaces()) {
      for (TabId tid : ws.tab_ids) {
        if (const WorkspaceTab* tab = model_.FindTab(tid)) {
          pending_live_tabs.push_back(*tab);
        }
      }
    }
    if (const Workspace* active_ws = model_.active_workspace()) {
      pending_active_tab_id = active_ws->active_tab_id;
    }
  }

  read_only_ = !loaded.can_safely_overwrite();
  bool should_mark_dirty = false;

  if (loaded.status == StoreIoStatus::kNotFound) {
    if (seed_starters_if_missing) {
      model_ = WorkspaceModel::CreateWithStarterWorkspaces(now_ms);
      should_mark_dirty = true;
    } else {
      model_ = WorkspaceModel();
    }
  } else {
    model_ = loaded.model;
    if (loaded.status == StoreIoStatus::kRecoveredPartial ||
        loaded.status == StoreIoStatus::kFallbackToDefault) {
      should_mark_dirty = !read_only_;
    }
  }

  if (merge_live_tabs && !pending_live_tabs.empty()) {
    const std::string target_ws = model_.active_workspace_id();
    for (WorkspaceTab tab : pending_live_tabs) {
      if (model_.FindTab(tab.id)) {
        model_.UpdateTabMetadata(tab.id, tab.url, tab.title, tab.pinned);
      } else {
        tab.group_id.clear();
        model_.AddTab(target_ws, std::move(tab));
        should_mark_dirty = !read_only_;
      }
    }
    if (pending_active_tab_id != kInvalidTabId) {
      const std::string owner = model_.OwnerWorkspaceOfTab(pending_active_tab_id);
      if (!owner.empty()) {
        model_.SetActiveTab(owner, pending_active_tab_id);
      }
    }
  }

  dirty_ = false;
  first_dirty_at_ms_ = 0;
  next_save_due_ms_ = 0;
  ++revision_;
  if (should_mark_dirty && !read_only_) {
    MarkDirty(now_ms);
  } else if (on_change_) {
    on_change_();
  }
}

void WorkspaceCoordinator::ResetToModel(WorkspaceModel model,
                                        bool mark_dirty,
                                        int64_t now_ms) {
  model_ = std::move(model);
  read_only_ = false;
  dirty_ = false;
  first_dirty_at_ms_ = 0;
  next_save_due_ms_ = 0;
  ++revision_;
  if (mark_dirty) {
    MarkDirty(now_ms);
  } else if (on_change_) {
    on_change_();
  }
}

StoreIoStatus WorkspaceCoordinator::MaybeFlushDebouncedSave(int64_t now_ms) {
  if (!dirty_ || read_only_ || store_path_utf8_.empty()) {
    return StoreIoStatus::kOk;
  }
  const bool debounce_elapsed = now_ms >= next_save_due_ms_;
  const bool max_delay_elapsed =
      max_save_delay_ms_ > 0 &&
      (now_ms - first_dirty_at_ms_) >= max_save_delay_ms_;
  if (!debounce_elapsed && !max_delay_elapsed) {
    return StoreIoStatus::kOk;
  }
  return FlushNow();
}

StoreIoStatus WorkspaceCoordinator::FlushNow() {
  if (!dirty_ || read_only_ || store_path_utf8_.empty()) {
    return StoreIoStatus::kOk;
  }
  const StoreIoStatus status =
      SaveWorkspaceStoreFile(store_path_utf8_, model_);
  if (status == StoreIoStatus::kOk) {
    dirty_ = false;
    first_dirty_at_ms_ = 0;
    next_save_due_ms_ = 0;
    ++completed_save_count_;
  }
  return status;
}

void WorkspaceCoordinator::OnExternalSaveCompleted(uint64_t saved_revision,
                                                   bool ok) {
  if (!ok) {
    return;
  }
  ++completed_save_count_;
  if (saved_revision == revision_) {
    dirty_ = false;
    first_dirty_at_ms_ = 0;
    next_save_due_ms_ = 0;
  }
}

WorkspaceStatus WorkspaceCoordinator::OnTabCreated(
    WorkspaceTab tab,
    std::string_view workspace_id,
    std::optional<size_t> insert_index,
    bool activate,
    int64_t now_ms) {
  const std::string target_ws = workspace_id.empty()
                                    ? model_.active_workspace_id()
                                    : std::string(workspace_id);
  const TabId tab_id = tab.id;
  const WorkspaceStatus status =
      model_.AddTab(target_ws, std::move(tab), insert_index);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  if (activate) {
    model_.SetActiveTab(target_ws, tab_id);
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabClosed(TabId tab_id,
                                                  int64_t now_ms) {
  const WorkspaceStatus status = model_.RemoveTab(tab_id);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabMoved(TabId tab_id,
                                                 size_t new_index,
                                                 int64_t now_ms) {
  const std::string owner = model_.OwnerWorkspaceOfTab(tab_id);
  if (owner.empty()) {
    return WorkspaceStatus::kNotFound;
  }
  const WorkspaceStatus status = model_.ReorderTab(owner, tab_id, new_index);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabActivated(
    TabId tab_id,
    int64_t now_ms,
    bool follow_unpinned_tab_workspace) {
  const WorkspaceTab* tab = model_.FindTab(tab_id);
  if (!tab) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string owner = model_.OwnerWorkspaceOfTab(tab_id);
  if (owner.empty()) {
    return WorkspaceStatus::kNotFound;
  }
  const Workspace* owner_ws = model_.FindWorkspace(owner);
  bool mutated = false;
  if (owner_ws && owner_ws->active_tab_id != tab_id) {
    const WorkspaceStatus st = model_.SetActiveTab(owner, tab_id);
    if (st != WorkspaceStatus::kOk) {
      return st;
    }
    mutated = true;
  }
  if (follow_unpinned_tab_workspace && !tab->pinned &&
      owner != model_.active_workspace_id()) {
    const WorkspaceStatus sw = model_.SwitchToWorkspace(owner, now_ms);
    if (sw != WorkspaceStatus::kOk) {
      return sw;
    }
    mutated = true;
  }
  if (mutated) {
    MarkDirty(now_ms);
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabUpdated(
    TabId tab_id,
    std::string_view url,
    std::string_view title,
    std::optional<bool> pinned,
    int64_t now_ms) {
  const WorkspaceTab* existing = model_.FindTab(tab_id);
  if (!existing) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string clean_url = SanitizeTabUrl(url);
  const std::string clean_title = CleanWorkspaceLabel(title, kMaxTitleLength);
  const bool next_pinned = pinned.value_or(existing->pinned);
  if (existing->url == clean_url && existing->title == clean_title &&
      existing->pinned == next_pinned) {
    return WorkspaceStatus::kOk;
  }
  const WorkspaceStatus status =
      model_.UpdateTabMetadata(tab_id, url, title, pinned);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabGroupUpserted(
    std::string_view workspace_id,
    WorkspaceTabGroup group,
    int64_t now_ms) {
  const std::string target_ws = workspace_id.empty()
                                    ? model_.active_workspace_id()
                                    : std::string(workspace_id);
  const WorkspaceStatus status =
      model_.CreateOrUpdateGroup(target_ws, std::move(group));
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabAssignedToGroup(
    TabId tab_id,
    std::string_view group_id,
    int64_t now_ms) {
  const WorkspaceStatus status = model_.AssignTabToGroup(tab_id, group_id);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::OnTabGroupRemoved(
    std::string_view group_id,
    bool ungroup_tabs,
    int64_t now_ms) {
  const WorkspaceStatus status = model_.RemoveGroup(group_id, ungroup_tabs);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

void WorkspaceCoordinator::ReconcileLiveTabs(
    const std::vector<WorkspaceTab>& live_tabs,
    TabId live_active_tab_id,
    int64_t now_ms) {
  std::set<TabId> live_ids;
  bool mutated = false;
  const std::string active_ws = model_.active_workspace_id();

  for (const WorkspaceTab& tab : live_tabs) {
    if (tab.id == kInvalidTabId) {
      continue;
    }
    live_ids.insert(tab.id);
    if (const WorkspaceTab* existing = model_.FindTab(tab.id)) {
      const std::string clean_url = SanitizeTabUrl(tab.url);
      const std::string clean_title =
          CleanWorkspaceLabel(tab.title, kMaxTitleLength);
      if (existing->url != clean_url || existing->title != clean_title ||
          existing->pinned != tab.pinned) {
        if (model_.UpdateTabMetadata(tab.id, tab.url, tab.title, tab.pinned) ==
            WorkspaceStatus::kOk) {
          mutated = true;
        }
      }
    } else {
      WorkspaceTab to_add = tab;
      if (!to_add.group_id.empty() &&
          model_.OwnerWorkspaceOfGroup(to_add.group_id) != active_ws) {
        to_add.group_id.clear();
      }
      if (model_.AddTab(active_ws, std::move(to_add)) == WorkspaceStatus::kOk) {
        mutated = true;
      }
    }
  }

  // Prune any model tabs no longer present in the live tab strip so no orphan
  // tabs accumulate across restarts or external closes.
  std::vector<TabId> stale_ids;
  for (const auto& [tid, _tab] : model_.tabs()) {
    if (live_ids.find(tid) == live_ids.end()) {
      stale_ids.push_back(tid);
    }
  }
  for (TabId stale_id : stale_ids) {
    if (model_.RemoveTab(stale_id) == WorkspaceStatus::kOk) {
      mutated = true;
    }
  }

  if (live_active_tab_id != kInvalidTabId &&
      live_ids.find(live_active_tab_id) != live_ids.end()) {
    const std::string owner = model_.OwnerWorkspaceOfTab(live_active_tab_id);
    if (!owner.empty()) {
      const Workspace* ws = model_.FindWorkspace(owner);
      if (ws && ws->active_tab_id != live_active_tab_id) {
        model_.SetActiveTab(owner, live_active_tab_id);
        mutated = true;
      }
    }
  }

  if (mutated) {
    MarkDirty(now_ms);
  }
}

std::vector<TabId> WorkspaceCoordinator::CollectVisibleTabsForWorkspace(
    std::string_view workspace_id) const {
  std::vector<TabId> visible;
  // First: all pinned tabs across every workspace (pinned tabs remain visible
  // across workspace switches, matching Chromium's leading pinned region).
  for (const Workspace& ws : model_.workspaces()) {
    for (TabId tid : ws.tab_ids) {
      const WorkspaceTab* tab = model_.FindTab(tid);
      if (tab && tab->pinned) {
        AppendUnique(&visible, tid);
      }
    }
  }
  // Second: all unpinned tabs belonging to `workspace_id` in workspace order.
  if (const Workspace* active_ws = model_.FindWorkspace(workspace_id)) {
    for (TabId tid : active_ws->tab_ids) {
      const WorkspaceTab* tab = model_.FindTab(tid);
      if (tab && !tab->pinned) {
        AppendUnique(&visible, tid);
      }
    }
  }
  return visible;
}

TabVisibilityPlan WorkspaceCoordinator::BuildVisibilityDelta(
    const std::vector<TabId>& prev_visible_ids,
    std::string_view previous_workspace_id) const {
  TabVisibilityPlan plan;
  plan.active_workspace_id = model_.active_workspace_id();

  // Collect pinned tabs across all workspaces first.
  for (const Workspace& ws : model_.workspaces()) {
    for (TabId tid : ws.tab_ids) {
      const WorkspaceTab* tab = model_.FindTab(tid);
      if (tab && tab->pinned) {
        AppendUnique(&plan.pinned_visible_tab_ids, tid);
        AppendUnique(&plan.visible_tab_ids, tid);
      }
    }
  }

  // Add unpinned tabs belonging to the active workspace in display order.
  if (const Workspace* active_ws = model_.active_workspace()) {
    for (TabId tid : active_ws->tab_ids) {
      const WorkspaceTab* tab = model_.FindTab(tid);
      if (tab && !tab->pinned) {
        AppendUnique(&plan.visible_tab_ids, tid);
      }
    }
  }

  // Every remaining live tab (strictly unpinned tabs in non-active workspaces)
  // belongs in `hidden_tab_ids`.
  for (const Workspace& ws : model_.workspaces()) {
    if (ws.id == plan.active_workspace_id) {
      continue;
    }
    for (TabId tid : ws.tab_ids) {
      const WorkspaceTab* tab = model_.FindTab(tid);
      if (tab && !tab->pinned) {
        AppendUnique(&plan.hidden_tab_ids, tid);
      }
    }
  }

  const std::set<TabId> prev_visible_set(prev_visible_ids.begin(),
                                         prev_visible_ids.end());
  const std::set<TabId> next_visible_set(plan.visible_tab_ids.begin(),
                                         plan.visible_tab_ids.end());

  for (TabId tid : plan.visible_tab_ids) {
    if (prev_visible_set.find(tid) == prev_visible_set.end()) {
      plan.tabs_to_show.push_back(tid);
    }
  }
  for (TabId tid : prev_visible_ids) {
    // Only hide tabs that still exist in the model and are now hidden.
    // Pinned tabs are always in `next_visible_set` and thus never hidden.
    if (model_.FindTab(tid) != nullptr &&
        next_visible_set.find(tid) == next_visible_set.end()) {
      plan.tabs_to_hide.push_back(tid);
    }
  }

  plan.tab_to_activate = ChooseActivationTarget(
      model_, plan.visible_tab_ids, plan.pinned_visible_tab_ids);
  plan.changed = (!previous_workspace_id.empty() &&
                  previous_workspace_id != plan.active_workspace_id) ||
                 !plan.tabs_to_show.empty() || !plan.tabs_to_hide.empty();
  return plan;
}

TabVisibilityPlan WorkspaceCoordinator::ComputeVisibilityPlan(
    std::string_view previous_workspace_id) const {
  if (previous_workspace_id.empty()) {
    const std::vector<TabId> current_visible =
        CollectVisibleTabsForWorkspace(model_.active_workspace_id());
    TabVisibilityPlan plan =
        BuildVisibilityDelta(current_visible, model_.active_workspace_id());
    // When querying without a prior workspace transition, `tabs_to_show` equals
    // the full visible set and `tabs_to_hide` equals the full hidden set so a
    // freshly attached tab strip can apply the complete filter in one pass.
    plan.tabs_to_show = plan.visible_tab_ids;
    plan.tabs_to_hide = plan.hidden_tab_ids;
    plan.changed = false;
    return plan;
  }

  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(previous_workspace_id);
  return BuildVisibilityDelta(prev_visible, previous_workspace_id);
}

bool WorkspaceCoordinator::IsTabVisibleInActiveWorkspace(TabId tab_id) const {
  const WorkspaceTab* tab = model_.FindTab(tab_id);
  if (!tab) {
    return false;
  }
  if (tab->pinned) {
    return true;
  }
  return model_.OwnerWorkspaceOfTab(tab_id) == model_.active_workspace_id();
}

WorkspaceSwitchResult WorkspaceCoordinator::SwitchToWorkspace(
    std::string_view workspace_id,
    int64_t now_ms) {
  WorkspaceSwitchResult res;
  res.previous_workspace_id = model_.active_workspace_id();
  res.active_workspace_id = res.previous_workspace_id;

  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(res.previous_workspace_id);
  res.status = model_.SwitchToWorkspace(workspace_id, now_ms);
  if (!res.ok()) {
    res.visibility =
        BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
    return res;
  }

  res.active_workspace_id = model_.active_workspace_id();
  res.visibility = BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
  if (res.previous_workspace_id != res.active_workspace_id) {
    MarkDirty(now_ms);
  }
  return res;
}

WorkspaceSwitchResult WorkspaceCoordinator::SwitchToWorkspaceIndex(
    size_t one_based_index,
    int64_t now_ms) {
  WorkspaceSwitchResult res;
  res.previous_workspace_id = model_.active_workspace_id();
  res.active_workspace_id = res.previous_workspace_id;

  if (one_based_index < kMinShortcutIndex ||
      one_based_index > kMaxShortcutIndex ||
      one_based_index > model_.workspaces().size()) {
    res.status = WorkspaceStatus::kNotFound;
    res.visibility = ComputeVisibilityPlan(res.previous_workspace_id);
    return res;
  }

  const std::string target_id = model_.workspaces()[one_based_index - 1].id;
  return SwitchToWorkspace(target_id, now_ms);
}

WorkspaceSwitchResult WorkspaceCoordinator::SwitchToPreviousWorkspace(
    int64_t now_ms) {
  WorkspaceSwitchResult res;
  res.previous_workspace_id = model_.active_workspace_id();
  res.active_workspace_id = res.previous_workspace_id;

  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(res.previous_workspace_id);
  res.status = model_.SwitchToPreviousWorkspace(now_ms);
  if (!res.ok()) {
    res.visibility =
        BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
    return res;
  }

  res.active_workspace_id = model_.active_workspace_id();
  res.visibility = BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
  if (res.previous_workspace_id != res.active_workspace_id) {
    MarkDirty(now_ms);
  }
  return res;
}

WorkspaceSwitchResult WorkspaceCoordinator::SwitchByDisplayDelta(
    int delta,
    int64_t now_ms) {
  WorkspaceSwitchResult res;
  res.previous_workspace_id = model_.active_workspace_id();
  res.active_workspace_id = res.previous_workspace_id;

  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(res.previous_workspace_id);
  res.status = model_.SwitchByDisplayDelta(delta, now_ms);
  if (!res.ok()) {
    res.visibility =
        BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
    return res;
  }

  res.active_workspace_id = model_.active_workspace_id();
  res.visibility = BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
  if (res.previous_workspace_id != res.active_workspace_id) {
    MarkDirty(now_ms);
  }
  return res;
}

WorkspaceSwitchResult WorkspaceCoordinator::MoveTabToWorkspace(
    TabId tab_id,
    std::string_view target_workspace_id,
    int64_t now_ms,
    std::optional<size_t> insert_index) {
  WorkspaceSwitchResult res;
  res.previous_workspace_id = model_.active_workspace_id();
  res.active_workspace_id = res.previous_workspace_id;

  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(res.previous_workspace_id);
  const std::string prev_owner = model_.OwnerWorkspaceOfTab(tab_id);

  res.status =
      model_.MoveTabToWorkspace(tab_id, target_workspace_id, insert_index);
  res.visibility = BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
  if (!res.ok()) {
    return res;
  }

  if (prev_owner != target_workspace_id) {
    res.visibility.changed = true;
    MarkDirty(now_ms);
  }
  return res;
}

WorkspaceSwitchResult WorkspaceCoordinator::MoveActiveTabToWorkspace(
    std::string_view target_workspace_id,
    int64_t now_ms,
    TabId fallback_active_tab_id) {
  TabId tab_id = kInvalidTabId;
  if (const Workspace* active_ws = model_.active_workspace()) {
    if (active_ws->active_tab_id != kInvalidTabId &&
        model_.FindTab(active_ws->active_tab_id) != nullptr) {
      tab_id = active_ws->active_tab_id;
    } else if (!active_ws->tab_ids.empty()) {
      tab_id = active_ws->tab_ids.front();
    }
  }
  if (tab_id == kInvalidTabId && fallback_active_tab_id != kInvalidTabId &&
      model_.FindTab(fallback_active_tab_id) != nullptr) {
    tab_id = fallback_active_tab_id;
  }
  if (tab_id == kInvalidTabId) {
    WorkspaceSwitchResult res;
    res.status = WorkspaceStatus::kNotFound;
    res.previous_workspace_id = model_.active_workspace_id();
    res.active_workspace_id = res.previous_workspace_id;
    res.visibility = ComputeVisibilityPlan(res.previous_workspace_id);
    return res;
  }
  return MoveTabToWorkspace(tab_id, target_workspace_id, now_ms);
}

WorkspaceSwitchResult WorkspaceCoordinator::MoveGroupToWorkspace(
    std::string_view group_id,
    std::string_view target_workspace_id,
    int64_t now_ms) {
  WorkspaceSwitchResult res;
  res.previous_workspace_id = model_.active_workspace_id();
  res.active_workspace_id = res.previous_workspace_id;

  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(res.previous_workspace_id);
  const std::string prev_owner = model_.OwnerWorkspaceOfGroup(group_id);

  res.status = model_.MoveGroupToWorkspace(group_id, target_workspace_id);
  res.visibility = BuildVisibilityDelta(prev_visible, res.previous_workspace_id);
  if (!res.ok()) {
    return res;
  }

  if (prev_owner != target_workspace_id) {
    res.visibility.changed = true;
    MarkDirty(now_ms);
  }
  return res;
}

CreateWorkspaceResult WorkspaceCoordinator::CreateWorkspace(
    std::string_view name,
    std::string_view icon_id,
    std::string_view accent_id,
    int64_t now_ms,
    bool switch_to_new,
    std::string_view requested_id) {
  CreateWorkspaceResult res = model_.CreateWorkspace(
      name, icon_id, accent_id, now_ms, requested_id);
  if (!res.ok()) {
    return res;
  }
  if (switch_to_new) {
    model_.SwitchToWorkspace(res.workspace_id, now_ms);
  }
  MarkDirty(now_ms);
  return res;
}

WorkspaceStatus WorkspaceCoordinator::RenameWorkspace(
    std::string_view workspace_id,
    std::string_view new_name,
    int64_t now_ms) {
  const WorkspaceStatus status = model_.RenameWorkspace(workspace_id, new_name);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::SetWorkspaceAccent(
    std::string_view workspace_id,
    std::string_view accent_id,
    int64_t now_ms) {
  const Workspace* ws = model_.FindWorkspace(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string icon_copy = ws->icon_id;
  return UpdateWorkspaceAppearance(workspace_id, icon_copy, accent_id, now_ms);
}

WorkspaceStatus WorkspaceCoordinator::UpdateWorkspaceAppearance(
    std::string_view workspace_id,
    std::string_view icon_id,
    std::string_view accent_id,
    int64_t now_ms) {
  const WorkspaceStatus status =
      model_.UpdateWorkspaceAppearance(workspace_id, icon_id, accent_id);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceCoordinator::ReorderWorkspace(
    std::string_view workspace_id,
    size_t new_index,
    int64_t now_ms) {
  const WorkspaceStatus status =
      model_.ReorderWorkspace(workspace_id, new_index);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

ArchiveWorkspaceTabsResult WorkspaceCoordinator::ArchiveWorkspaceTabs(
    std::string_view workspace_id,
    int64_t now_ms,
    bool include_pinned) {
  ArchiveWorkspaceTabsResult result;
  const Workspace* ws = model_.FindWorkspace(workspace_id);
  if (!ws) {
    result.status = WorkspaceStatus::kNotFound;
    result.visibility = ComputeVisibilityPlan(model_.active_workspace_id());
    return result;
  }

  const std::string prev_active = model_.active_workspace_id();
  const std::vector<TabId> prev_visible =
      CollectVisibleTabsForWorkspace(prev_active);

  std::vector<TabId> to_archive;
  for (TabId tid : ws->tab_ids) {
    const WorkspaceTab* tab = model_.FindTab(tid);
    if (!tab) {
      continue;
    }
    if (include_pinned || !tab->pinned) {
      to_archive.push_back(tid);
    }
  }

  if (to_archive.empty()) {
    result.status = WorkspaceStatus::kOk;
    result.visibility = BuildVisibilityDelta(prev_visible, prev_active);
    return result;
  }

  WorkspaceModel::RawState raw;
  raw.workspaces = model_.workspaces();
  raw.active_workspace_id = model_.active_workspace_id();
  raw.mru_stack = model_.mru_stack();
  raw.tabs = model_.tabs();
  raw.groups = model_.groups();
  raw.archived_tabs = model_.archived_tabs();

  const std::set<TabId> archive_set(to_archive.begin(), to_archive.end());
  const std::string ws_id_copy = ws->id;
  const std::string ws_name_copy = ws->name;

  for (TabId tid : to_archive) {
    auto it = raw.tabs.find(tid);
    if (it == raw.tabs.end()) {
      continue;
    }
    ArchivedTab entry;
    entry.original_tab_id = it->second.id;
    entry.source_workspace_id = ws_id_copy;
    entry.source_workspace_name = ws_name_copy;
    entry.url = it->second.url;
    entry.title = it->second.title;
    entry.group_id = it->second.group_id;
    entry.archived_at_ms = now_ms;
    raw.archived_tabs.push_back(std::move(entry));
    raw.tabs.erase(it);
  }

  for (Workspace& candidate : raw.workspaces) {
    if (candidate.id != ws_id_copy) {
      continue;
    }
    std::erase_if(candidate.tab_ids, [&archive_set](TabId tid) {
      return archive_set.find(tid) != archive_set.end();
    });
    if (archive_set.find(candidate.active_tab_id) != archive_set.end()) {
      candidate.active_tab_id =
          candidate.tab_ids.empty() ? kInvalidTabId : candidate.tab_ids.front();
    }
    break;
  }

  model_ = WorkspaceModel::RebuildAndRepair(std::move(raw));
  result.status = WorkspaceStatus::kOk;
  result.archived_tab_ids = std::move(to_archive);
  result.archived_count = result.archived_tab_ids.size();
  result.visibility = BuildVisibilityDelta(prev_visible, prev_active);
  result.visibility.changed = true;
  MarkDirty(now_ms);
  return result;
}

DeleteWorkspaceResult WorkspaceCoordinator::DeleteWorkspace(
    std::string_view workspace_id,
    DeleteTabPolicy policy,
    std::string_view target_workspace_id,
    int64_t now_ms) {
  DeleteWorkspaceResult res = model_.DeleteWorkspace(
      workspace_id, policy, target_workspace_id, now_ms);
  if (!res.ok()) {
    return res;
  }
  MarkDirty(now_ms);
  return res;
}

WorkspaceStatus WorkspaceCoordinator::RestoreArchivedTab(
    size_t archive_index,
    std::string_view target_workspace_id,
    TabId new_tab_id,
    int64_t now_ms) {
  const WorkspaceStatus status =
      model_.RestoreArchivedTab(archive_index, target_workspace_id, new_tab_id);
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  MarkDirty(now_ms);
  return WorkspaceStatus::kOk;
}

std::vector<WorkspacePillSummary> WorkspaceCoordinator::GetWorkspaceSummaries()
    const {
  std::vector<WorkspacePillSummary> out;
  const auto& all = model_.workspaces();
  out.reserve(all.size());
  for (size_t i = 0; i < all.size(); ++i) {
    const Workspace& ws = all[i];
    WorkspacePillSummary summary;
    summary.id = ws.id;
    summary.name = ws.name;
    summary.icon_id = ws.icon_id;
    summary.accent_id = ws.accent_id;
    summary.accent_hex = std::string(AccentHexColor(ws.accent_id));
    summary.display_index = i;
    summary.is_active = (ws.id == model_.active_workspace_id());
    summary.is_default = ws.is_default;
    for (TabId tid : ws.tab_ids) {
      const WorkspaceTab* tab = model_.FindTab(tid);
      if (!tab) {
        continue;
      }
      ++summary.tab_count;
      if (tab->pinned) {
        ++summary.pinned_tab_count;
      } else {
        ++summary.unpinned_tab_count;
      }
    }
    out.push_back(std::move(summary));
  }
  return out;
}

void WorkspaceCoordinator::MarkDirty(int64_t now_ms) {
  ++revision_;
  if (!read_only_) {
    if (!dirty_) {
      first_dirty_at_ms_ = now_ms;
    }
    dirty_ = true;
    next_save_due_ms_ = now_ms + save_debounce_ms_;
  }
  if (on_change_) {
    on_change_();
  }
}

#if !defined(BORING_WORKSPACES_STANDALONE)

// static
WorkspaceController* WorkspaceController::GetForProfile(Profile* profile) {
  return WorkspaceControllerFactory::GetForProfile(profile);
}

// static
int64_t WorkspaceController::NowMs() {
  return base::Time::Now().InMillisecondsSinceUnixEpoch();
}

// static
StoreLoadResult WorkspaceController::ReadStoreFileOnIoThread(
    const base::FilePath& path) {
  StoreLoadResult result;
  if (!base::PathExists(path)) {
    result.status = StoreIoStatus::kNotFound;
    return result;
  }

  std::string contents;
  if (!base::ReadFileToStringWithMaxSize(path, &contents,
                                         kMaxStorePayloadBytes)) {
    // Oversized or unreadable store file: quarantine to `.corrupt.bak` and
    // fall back cleanly to the default workspace.
    const base::FilePath backup = path.AddExtension(
        FILE_PATH_LITERAL("corrupt.bak"));
    if (base::CopyFile(path, backup)) {
      result.backup_path = backup.AsUTF8Unsafe();
    }
    result.status = StoreIoStatus::kFallbackToDefault;
    result.model = WorkspaceModel();
    return result;
  }

  const StoreParseResult parsed = ParseWorkspaceState(contents);
  result.model = parsed.model;
  result.repaired_entries = parsed.repaired_entries;
  result.dropped_entries = parsed.dropped_entries;
  switch (parsed.status) {
    case StoreParseStatus::kOk:
      result.status = StoreIoStatus::kOk;
      break;
    case StoreParseStatus::kRecoveredPartial:
      result.status = StoreIoStatus::kRecoveredPartial;
      break;
    case StoreParseStatus::kNewerSchemaVersion:
      result.status = StoreIoStatus::kNewerSchemaVersion;
      break;
    case StoreParseStatus::kFallbackToDefault: {
      const base::FilePath backup = path.AddExtension(
          FILE_PATH_LITERAL("corrupt.bak"));
      if (base::CopyFile(path, backup)) {
        result.backup_path = backup.AsUTF8Unsafe();
      }
      result.status = StoreIoStatus::kFallbackToDefault;
      break;
    }
  }
  return result;
}

// static
bool WorkspaceController::WriteStoreFileOnIoThread(const base::FilePath& path,
                                                   std::string payload) {
  return base::ImportantFileWriter::WriteFileAtomically(path, payload);
}

WorkspaceController::WorkspaceController(Profile* profile)
    : profile_(profile),
      store_path_(profile->GetPath().AppendASCII(kControllerStoreFileName)),
      io_task_runner_(base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN})),
      coordinator_(store_path_.AsUTF8Unsafe()) {
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&WorkspaceController::ReadStoreFileOnIoThread,
                     store_path_),
      base::BindOnce(&WorkspaceController::OnStoreLoaded,
                     weak_factory_.GetWeakPtr()));
}

WorkspaceController::~WorkspaceController() {
  if (!shutdown_) {
    Shutdown();
  }
}

void WorkspaceController::Shutdown() {
  if (shutdown_) {
    return;
  }
  shutdown_ = true;
  save_timer_.Stop();
  if (loaded_ && coordinator_.dirty() && !coordinator_.read_only() &&
      io_task_runner_) {
    std::string payload = SerializeWorkspaceState(coordinator_.model());
    io_task_runner_->PostTask(
        FROM_HERE,
        base::BindOnce(
            [](const base::FilePath& path, std::string json) {
              WriteStoreFileOnIoThread(path, std::move(json));
            },
            store_path_, std::move(payload)));
  }
  weak_factory_.InvalidateWeakPtrs();
}

void WorkspaceController::AddObserver(Observer* observer) {
  observers_.AddObserver(observer);
}

void WorkspaceController::RemoveObserver(Observer* observer) {
  observers_.RemoveObserver(observer);
}

std::vector<WorkspacePillSummary> WorkspaceController::GetWorkspaceSummaries()
    const {
  return coordinator_.GetWorkspaceSummaries();
}

TabVisibilityPlan WorkspaceController::ComputeVisibilityPlan() const {
  return coordinator_.ComputeVisibilityPlan();
}

bool WorkspaceController::IsTabVisibleInActiveWorkspace(TabId tab_id) const {
  return coordinator_.IsTabVisibleInActiveWorkspace(tab_id);
}

WorkspaceStatus WorkspaceController::OnTabCreated(
    WorkspaceTab tab,
    std::string_view workspace_id,
    std::optional<size_t> insert_index,
    bool activate) {
  const WorkspaceStatus status = coordinator_.OnTabCreated(
      std::move(tab), workspace_id, insert_index, activate, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabClosed(TabId tab_id) {
  const WorkspaceStatus status = coordinator_.OnTabClosed(tab_id, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabMoved(TabId tab_id,
                                                size_t new_index) {
  const WorkspaceStatus status =
      coordinator_.OnTabMoved(tab_id, new_index, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabActivated(
    TabId tab_id,
    bool follow_unpinned_tab_workspace) {
  const uint64_t before_rev = coordinator_.revision();
  const std::string prev_ws = coordinator_.active_workspace_id();
  const WorkspaceStatus status = coordinator_.OnTabActivated(
      tab_id, NowMs(), follow_unpinned_tab_workspace);
  if (status == WorkspaceStatus::kOk &&
      coordinator_.revision() != before_rev) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    if (prev_ws != coordinator_.active_workspace_id()) {
      WorkspaceSwitchResult switch_res;
      switch_res.status = WorkspaceStatus::kOk;
      switch_res.previous_workspace_id = prev_ws;
      switch_res.active_workspace_id = coordinator_.active_workspace_id();
      switch_res.visibility = coordinator_.ComputeVisibilityPlan(prev_ws);
      NotifyActiveWorkspaceChanged(switch_res);
    }
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabUpdated(
    TabId tab_id,
    std::string_view url,
    std::string_view title,
    std::optional<bool> pinned) {
  const uint64_t before_rev = coordinator_.revision();
  const WorkspaceStatus status =
      coordinator_.OnTabUpdated(tab_id, url, title, pinned, NowMs());
  if (status == WorkspaceStatus::kOk &&
      coordinator_.revision() != before_rev) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabGroupUpserted(
    std::string_view workspace_id,
    WorkspaceTabGroup group) {
  const WorkspaceStatus status =
      coordinator_.OnTabGroupUpserted(workspace_id, std::move(group), NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabAssignedToGroup(
    TabId tab_id,
    std::string_view group_id) {
  const WorkspaceStatus status =
      coordinator_.OnTabAssignedToGroup(tab_id, group_id, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::OnTabGroupRemoved(
    std::string_view group_id,
    bool ungroup_tabs) {
  const WorkspaceStatus status =
      coordinator_.OnTabGroupRemoved(group_id, ungroup_tabs, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

void WorkspaceController::ReconcileLiveTabs(
    const std::vector<WorkspaceTab>& live_tabs,
    TabId live_active_tab_id) {
  const uint64_t before_rev = coordinator_.revision();
  coordinator_.ReconcileLiveTabs(live_tabs, live_active_tab_id, NowMs());
  if (coordinator_.revision() != before_rev) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
}

WorkspaceSwitchResult WorkspaceController::SwitchToWorkspace(
    std::string_view workspace_id) {
  WorkspaceSwitchResult res =
      coordinator_.SwitchToWorkspace(workspace_id, NowMs());
  if (res.ok() && res.previous_workspace_id != res.active_workspace_id) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceSwitchResult WorkspaceController::SwitchToWorkspaceIndex(
    size_t one_based_index) {
  WorkspaceSwitchResult res =
      coordinator_.SwitchToWorkspaceIndex(one_based_index, NowMs());
  if (res.ok() && res.previous_workspace_id != res.active_workspace_id) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceSwitchResult WorkspaceController::SwitchToPreviousWorkspace() {
  WorkspaceSwitchResult res = coordinator_.SwitchToPreviousWorkspace(NowMs());
  if (res.ok() && res.previous_workspace_id != res.active_workspace_id) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceSwitchResult WorkspaceController::SwitchByDisplayDelta(int delta) {
  WorkspaceSwitchResult res =
      coordinator_.SwitchByDisplayDelta(delta, NowMs());
  if (res.ok() && res.previous_workspace_id != res.active_workspace_id) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceSwitchResult WorkspaceController::MoveTabToWorkspace(
    TabId tab_id,
    std::string_view target_workspace_id,
    std::optional<size_t> insert_index) {
  WorkspaceSwitchResult res = coordinator_.MoveTabToWorkspace(
      tab_id, target_workspace_id, NowMs(), insert_index);
  if (res.ok() && res.visibility.changed) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceSwitchResult WorkspaceController::MoveActiveTabToWorkspace(
    std::string_view target_workspace_id,
    TabId fallback_active_tab_id) {
  WorkspaceSwitchResult res = coordinator_.MoveActiveTabToWorkspace(
      target_workspace_id, NowMs(), fallback_active_tab_id);
  if (res.ok() && res.visibility.changed) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceSwitchResult WorkspaceController::MoveGroupToWorkspace(
    std::string_view group_id,
    std::string_view target_workspace_id) {
  WorkspaceSwitchResult res = coordinator_.MoveGroupToWorkspace(
      group_id, target_workspace_id, NowMs());
  if (res.ok() && res.visibility.changed) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyActiveWorkspaceChanged(res);
    NotifyWorkspacesChanged();
  }
  return res;
}

CreateWorkspaceResult WorkspaceController::CreateWorkspace(
    std::string_view name,
    std::string_view icon_id,
    std::string_view accent_id,
    bool switch_to_new,
    std::string_view requested_id) {
  const std::string prev_ws = coordinator_.active_workspace_id();
  CreateWorkspaceResult res = coordinator_.CreateWorkspace(
      name, icon_id, accent_id, NowMs(), switch_to_new, requested_id);
  if (res.ok()) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    if (switch_to_new && prev_ws != coordinator_.active_workspace_id()) {
      WorkspaceSwitchResult switch_res;
      switch_res.status = WorkspaceStatus::kOk;
      switch_res.previous_workspace_id = prev_ws;
      switch_res.active_workspace_id = coordinator_.active_workspace_id();
      switch_res.visibility = coordinator_.ComputeVisibilityPlan(prev_ws);
      NotifyActiveWorkspaceChanged(switch_res);
    }
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceStatus WorkspaceController::RenameWorkspace(
    std::string_view workspace_id,
    std::string_view new_name) {
  const WorkspaceStatus status =
      coordinator_.RenameWorkspace(workspace_id, new_name, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::SetWorkspaceAccent(
    std::string_view workspace_id,
    std::string_view accent_id) {
  const WorkspaceStatus status =
      coordinator_.SetWorkspaceAccent(workspace_id, accent_id, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::UpdateWorkspaceAppearance(
    std::string_view workspace_id,
    std::string_view icon_id,
    std::string_view accent_id) {
  const WorkspaceStatus status = coordinator_.UpdateWorkspaceAppearance(
      workspace_id, icon_id, accent_id, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

WorkspaceStatus WorkspaceController::ReorderWorkspace(
    std::string_view workspace_id,
    size_t new_index) {
  const WorkspaceStatus status =
      coordinator_.ReorderWorkspace(workspace_id, new_index, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

ArchiveWorkspaceTabsResult WorkspaceController::ArchiveWorkspaceTabs(
    std::string_view workspace_id,
    bool include_pinned) {
  ArchiveWorkspaceTabsResult res =
      coordinator_.ArchiveWorkspaceTabs(workspace_id, NowMs(), include_pinned);
  if (res.ok() && res.archived_count > 0) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return res;
}

DeleteWorkspaceResult WorkspaceController::DeleteWorkspace(
    std::string_view workspace_id,
    DeleteTabPolicy policy,
    std::string_view target_workspace_id) {
  const std::string prev_ws = coordinator_.active_workspace_id();
  DeleteWorkspaceResult res = coordinator_.DeleteWorkspace(
      workspace_id, policy, target_workspace_id, NowMs());
  if (res.ok()) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    if (prev_ws != coordinator_.active_workspace_id()) {
      WorkspaceSwitchResult switch_res;
      switch_res.status = WorkspaceStatus::kOk;
      switch_res.previous_workspace_id = prev_ws;
      switch_res.active_workspace_id = coordinator_.active_workspace_id();
      switch_res.visibility = coordinator_.ComputeVisibilityPlan(prev_ws);
      NotifyActiveWorkspaceChanged(switch_res);
    }
    NotifyWorkspacesChanged();
  }
  return res;
}

WorkspaceStatus WorkspaceController::RestoreArchivedTab(
    size_t archive_index,
    std::string_view target_workspace_id,
    TabId new_tab_id) {
  const WorkspaceStatus status = coordinator_.RestoreArchivedTab(
      archive_index, target_workspace_id, new_tab_id, NowMs());
  if (status == WorkspaceStatus::kOk) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyWorkspacesChanged();
  }
  return status;
}

void WorkspaceController::FlushPendingSave() {
  save_timer_.Stop();
  DispatchSaveNow();
}

void WorkspaceController::OnStoreLoaded(StoreLoadResult result) {
  if (shutdown_) {
    return;
  }
  loaded_ = true;
  coordinator_.AdoptLoadedState(result, NowMs(),
                                /*seed_starters_if_missing=*/true,
                                /*merge_live_tabs=*/mutated_before_load_);
  mutated_before_load_ = false;
  if (coordinator_.has_pending_save()) {
    ScheduleDebouncedSave();
  }
  NotifyWorkspacesChanged();
}

void WorkspaceController::ScheduleDebouncedSave() {
  if (shutdown_ || !loaded_ || coordinator_.read_only() ||
      !coordinator_.dirty()) {
    return;
  }
  save_timer_.Start(
      FROM_HERE, base::Milliseconds(coordinator_.save_debounce_ms()),
      base::BindOnce(&WorkspaceController::DispatchSaveNow,
                     weak_factory_.GetWeakPtr()));
}

void WorkspaceController::DispatchSaveNow() {
  if (shutdown_ || !loaded_ || coordinator_.read_only() ||
      !coordinator_.dirty() || !io_task_runner_) {
    return;
  }
  const uint64_t saved_revision = coordinator_.revision();
  std::string payload = SerializeWorkspaceState(coordinator_.model());
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&WorkspaceController::WriteStoreFileOnIoThread,
                     store_path_, std::move(payload)),
      base::BindOnce(&WorkspaceController::OnSaveFinished,
                     weak_factory_.GetWeakPtr(), saved_revision));
}

void WorkspaceController::OnSaveFinished(uint64_t saved_revision, bool ok) {
  coordinator_.OnExternalSaveCompleted(saved_revision, ok);
  if (!ok && coordinator_.dirty() && !shutdown_) {
    ScheduleDebouncedSave();
  }
}

void WorkspaceController::NotifyWorkspacesChanged() {
  for (Observer& observer : observers_) {
    observer.OnWorkspacesChanged();
  }
}

void WorkspaceController::NotifyActiveWorkspaceChanged(
    const WorkspaceSwitchResult& result) {
  for (Observer& observer : observers_) {
    observer.OnActiveWorkspaceChanged(result);
  }
}

// static
WorkspaceController* WorkspaceControllerFactory::GetForProfile(
    Profile* profile) {
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession() ||
      !profile->IsRegularProfile()) {
    return nullptr;
  }
  return static_cast<WorkspaceController*>(
      GetInstance()->GetServiceForBrowserContext(profile, /*create=*/true));
}

// static
WorkspaceControllerFactory* WorkspaceControllerFactory::GetInstance() {
  static base::NoDestructor<WorkspaceControllerFactory> instance;
  return instance.get();
}

WorkspaceControllerFactory::WorkspaceControllerFactory()
    : ProfileKeyedServiceFactory(
          "BoringWorkspaceController",
          ProfileSelections::BuildForRegularProfile()) {}

WorkspaceControllerFactory::~WorkspaceControllerFactory() = default;

std::unique_ptr<KeyedService>
WorkspaceControllerFactory::BuildServiceInstanceForBrowserContext(
    content::BrowserContext* context) const {
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession() ||
      !profile->IsRegularProfile()) {
    return nullptr;
  }
  return std::make_unique<WorkspaceController>(profile);
}

#endif  // !defined(BORING_WORKSPACES_STANDALONE)

}  // namespace boring::workspaces
