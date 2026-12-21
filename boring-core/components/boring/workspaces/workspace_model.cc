// Copyright 2026 boring. BSD style license.

#include "components/boring/workspaces/workspace_model.h"

#include <algorithm>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::workspaces {

namespace {

constexpr std::string_view kKnownIcons[] = {
    "home",     "briefcase", "book",   "code",  "globe", "flask",
    "star",     "shield",    "folder", "music", "shopping", "chat",
};

constexpr AccentSpec kKnownAccents[] = {
    {"indigo", "Indigo", "#4f46e5"},
    {"teal", "Teal", "#0f6f66"},
    {"blue", "Blue", "#2563eb"},
    {"green", "Green", "#15803d"},
    {"amber", "Amber", "#b45309"},
    {"coral", "Coral", "#c2410c"},
    {"rose", "Rose", "#be123c"},
    {"violet", "Violet", "#6d28d9"},
    {"slate", "Slate", "#475569"},
};

constexpr StarterWorkspacePreset kStarterPresets[] = {
    {"default", "Personal", "home", "indigo", true},
    {"work", "Work", "briefcase", "teal", false},
    {"research", "Research", "book", "amber", false},
};

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7F) {
      return true;
    }
  }
  return false;
}

std::string StripUrlCredentials(std::string_view url) {
  const size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos) {
    return std::string(url);
  }
  const size_t auth_start = scheme_end + 3;
  const size_t auth_end = url.find_first_of("/?#", auth_start);
  const std::string_view auth =
      (auth_end == std::string_view::npos)
          ? url.substr(auth_start)
          : url.substr(auth_start, auth_end - auth_start);
  const size_t at = auth.rfind('@');
  if (at == std::string_view::npos) {
    return std::string(url);
  }
  std::string out;
  out.reserve(url.size() - (at + 1));
  out.append(url.substr(0, auth_start));
  out.append(url.substr(auth_start + at + 1));
  return out;
}

Workspace MakeDefaultWorkspace(int64_t now_ms) {
  Workspace ws;
  ws.id = std::string(kDefaultWorkspaceId);
  ws.name = std::string(kDefaultWorkspaceName);
  ws.icon_id = std::string(kDefaultIconId);
  ws.accent_id = std::string(kDefaultAccentId);
  ws.is_default = true;
  ws.created_at_ms = now_ms;
  ws.last_active_at_ms = now_ms;
  ws.active_tab_id = kInvalidTabId;
  return ws;
}

}  // namespace

std::span<const std::string_view> KnownIconIds() {
  return kKnownIcons;
}

bool IsValidIconId(std::string_view icon_id) {
  for (std::string_view known : kKnownIcons) {
    if (icon_id == known) {
      return true;
    }
  }
  return false;
}

std::string SanitizeIconId(std::string_view icon_id, bool is_default) {
  const std::string lower = ToLowerAscii(icon_id);
  if (IsValidIconId(lower)) {
    return lower;
  }
  return is_default ? std::string(kDefaultIconId) : "folder";
}

std::span<const AccentSpec> KnownAccents() {
  return kKnownAccents;
}

bool IsValidAccentId(std::string_view accent_id) {
  for (const AccentSpec& spec : kKnownAccents) {
    if (accent_id == spec.id) {
      return true;
    }
  }
  return false;
}

std::string SanitizeAccentId(std::string_view accent_id) {
  const std::string lower = ToLowerAscii(accent_id);
  if (IsValidAccentId(lower)) {
    return lower;
  }
  return std::string(kDefaultAccentId);
}

std::string_view AccentHexColor(std::string_view accent_id) {
  const std::string lower = ToLowerAscii(accent_id);
  for (const AccentSpec& spec : kKnownAccents) {
    if (lower == spec.id) {
      return spec.hex;
    }
  }
  return kKnownAccents[0].hex;
}

std::span<const StarterWorkspacePreset> StarterWorkspacePresets() {
  return kStarterPresets;
}

bool IsValidWorkspaceId(std::string_view id) {
  if (id.empty() || id.size() > kMaxIdLength) {
    return false;
  }
  for (char c : id) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool IsValidGroupId(std::string_view id) {
  return IsValidWorkspaceId(id);
}

std::string CleanWorkspaceLabel(std::string_view raw, size_t max_len) {
  std::string out;
  out.reserve(std::min(raw.size(), max_len));
  bool prev_space = true;
  for (unsigned char c : raw) {
    if (c <= 0x20 || c == 0x7F) {
      if (!prev_space && out.size() < max_len) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (out.size() >= max_len) {
      break;
    }
    out.push_back(static_cast<char>(c));
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

std::string SanitizeTabUrl(std::string_view raw_url) {
  if (raw_url.empty() || raw_url.size() > kMaxUrlLength ||
      HasControlChars(raw_url)) {
    return {};
  }
  // Reject whitespace anywhere in stored URLs.
  for (unsigned char c : raw_url) {
    if (c == ' ') {
      return {};
    }
  }
  const std::string lower = ToLowerAscii(raw_url);
  const bool allowed_scheme = lower.starts_with("https://") ||
                              lower.starts_with("http://") ||
                              lower.starts_with("chrome://") ||
                              lower == "about:blank";
  if (!allowed_scheme) {
    return {};
  }
  if (lower == "https://" || lower == "http://" || lower == "chrome://") {
    return {};
  }
  return StripUrlCredentials(raw_url);
}

WorkspaceModel::WorkspaceModel() {
  workspaces_.push_back(MakeDefaultWorkspace(0));
  default_workspace_id_ = std::string(kDefaultWorkspaceId);
  active_workspace_id_ = default_workspace_id_;
  mru_stack_.push_back(default_workspace_id_);
}

WorkspaceModel::~WorkspaceModel() = default;

WorkspaceModel WorkspaceModel::CreateWithStarterWorkspaces(int64_t now_ms) {
  WorkspaceModel model;
  model.workspaces_[0].created_at_ms = now_ms;
  model.workspaces_[0].last_active_at_ms = now_ms;
  for (const StarterWorkspacePreset& preset : kStarterPresets) {
    if (preset.is_default) {
      continue;
    }
    model.CreateWorkspace(preset.name, preset.icon_id, preset.accent_id, now_ms,
                          preset.id);
  }
  return model;
}

const Workspace* WorkspaceModel::active_workspace() const {
  return FindWorkspace(active_workspace_id_);
}

const Workspace* WorkspaceModel::FindWorkspace(
    std::string_view workspace_id) const {
  for (const Workspace& ws : workspaces_) {
    if (ws.id == workspace_id) {
      return &ws;
    }
  }
  return nullptr;
}

Workspace* WorkspaceModel::FindWorkspaceMutable(std::string_view workspace_id) {
  for (Workspace& ws : workspaces_) {
    if (ws.id == workspace_id) {
      return &ws;
    }
  }
  return nullptr;
}

size_t WorkspaceModel::FindWorkspaceIndex(std::string_view workspace_id) const {
  for (size_t i = 0; i < workspaces_.size(); ++i) {
    if (workspaces_[i].id == workspace_id) {
      return i;
    }
  }
  return workspaces_.size();
}

const WorkspaceTab* WorkspaceModel::FindTab(TabId tab_id) const {
  auto it = tabs_.find(tab_id);
  return it == tabs_.end() ? nullptr : &it->second;
}

std::string WorkspaceModel::OwnerWorkspaceOfTab(TabId tab_id) const {
  for (const Workspace& ws : workspaces_) {
    if (std::find(ws.tab_ids.begin(), ws.tab_ids.end(), tab_id) !=
        ws.tab_ids.end()) {
      return ws.id;
    }
  }
  return {};
}

const WorkspaceTabGroup* WorkspaceModel::FindGroup(
    std::string_view group_id) const {
  auto it = groups_.find(std::string(group_id));
  return it == groups_.end() ? nullptr : &it->second;
}

std::string WorkspaceModel::OwnerWorkspaceOfGroup(
    std::string_view group_id) const {
  for (const Workspace& ws : workspaces_) {
    if (std::find(ws.group_ids.begin(), ws.group_ids.end(), group_id) !=
        ws.group_ids.end()) {
      return ws.id;
    }
  }
  return {};
}

std::string WorkspaceModel::GenerateWorkspaceId(
    std::string_view clean_name) const {
  std::string slug;
  slug.reserve(clean_name.size());
  bool prev_dash = true;
  for (char c : clean_name) {
    const char low = ToLowerAsciiChar(c);
    if ((low >= 'a' && low <= 'z') || (low >= '0' && low <= '9')) {
      slug.push_back(low);
      prev_dash = false;
    } else if (!prev_dash) {
      slug.push_back('-');
      prev_dash = true;
    }
    if (slug.size() >= 32) {
      break;
    }
  }
  while (!slug.empty() && slug.back() == '-') {
    slug.pop_back();
  }
  if (slug.empty()) {
    slug = "workspace";
  }
  if (!FindWorkspace(slug)) {
    return slug;
  }
  for (size_t suffix = 2; suffix < 10000; ++suffix) {
    std::string candidate = slug + "-" + std::to_string(suffix);
    if (!FindWorkspace(candidate)) {
      return candidate;
    }
  }
  return slug + "-x";
}

void WorkspaceModel::PromoteInMru(std::string_view workspace_id) {
  auto it = std::find(mru_stack_.begin(), mru_stack_.end(), workspace_id);
  if (it != mru_stack_.end()) {
    mru_stack_.erase(it);
  }
  mru_stack_.insert(mru_stack_.begin(), std::string(workspace_id));
}

void WorkspaceModel::RemoveFromMru(std::string_view workspace_id) {
  mru_stack_.erase(
      std::remove(mru_stack_.begin(), mru_stack_.end(), workspace_id),
      mru_stack_.end());
}

void WorkspaceModel::RepairWorkspaceActiveTab(Workspace* ws,
                                              size_t removed_index_hint) {
  if (!ws) {
    return;
  }
  if (ws->tab_ids.empty()) {
    ws->active_tab_id = kInvalidTabId;
    return;
  }
  if (std::find(ws->tab_ids.begin(), ws->tab_ids.end(), ws->active_tab_id) !=
      ws->tab_ids.end()) {
    return;
  }
  const size_t clamped = std::min(removed_index_hint, ws->tab_ids.size() - 1);
  ws->active_tab_id = ws->tab_ids[clamped];
}

void WorkspaceModel::AppendArchivedTab(ArchivedTab entry) {
  archived_tabs_.push_back(std::move(entry));
  if (archived_tabs_.size() > kMaxArchivedTabs) {
    const size_t excess = archived_tabs_.size() - kMaxArchivedTabs;
    archived_tabs_.erase(archived_tabs_.begin(),
                         archived_tabs_.begin() + static_cast<ptrdiff_t>(excess));
  }
}

CreateWorkspaceResult WorkspaceModel::CreateWorkspace(
    std::string_view name,
    std::string_view icon_id,
    std::string_view accent_id,
    int64_t now_ms,
    std::string_view requested_id) {
  CreateWorkspaceResult result;
  if (workspaces_.size() >= kMaxWorkspaces) {
    result.status = WorkspaceStatus::kLimitReached;
    return result;
  }
  const std::string clean_name = CleanWorkspaceLabel(name, kMaxNameLength);
  if (clean_name.empty()) {
    result.status = WorkspaceStatus::kInvalidName;
    return result;
  }

  std::string id;
  if (!requested_id.empty()) {
    if (!IsValidWorkspaceId(requested_id)) {
      result.status = WorkspaceStatus::kInvalidId;
      return result;
    }
    if (FindWorkspace(requested_id) != nullptr) {
      result.status = WorkspaceStatus::kAlreadyExists;
      return result;
    }
    id = std::string(requested_id);
  } else {
    id = GenerateWorkspaceId(clean_name);
  }

  Workspace ws;
  ws.id = id;
  ws.name = clean_name;
  ws.icon_id = SanitizeIconId(icon_id, /*is_default=*/false);
  ws.accent_id = SanitizeAccentId(accent_id);
  ws.is_default = false;
  ws.created_at_ms = now_ms;
  ws.last_active_at_ms = 0;
  ws.active_tab_id = kInvalidTabId;

  workspaces_.push_back(std::move(ws));
  // Append newly created workspace to the tail of MRU so it is reachable
  // without displacing the currently active workspace.
  mru_stack_.push_back(id);

  result.status = WorkspaceStatus::kOk;
  result.workspace_id = std::move(id);
  return result;
}

WorkspaceStatus WorkspaceModel::RenameWorkspace(std::string_view workspace_id,
                                                std::string_view new_name) {
  Workspace* ws = FindWorkspaceMutable(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string clean = CleanWorkspaceLabel(new_name, kMaxNameLength);
  if (clean.empty()) {
    return WorkspaceStatus::kInvalidName;
  }
  ws->name = clean;
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::UpdateWorkspaceAppearance(
    std::string_view workspace_id,
    std::string_view icon_id,
    std::string_view accent_id) {
  Workspace* ws = FindWorkspaceMutable(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  ws->icon_id = SanitizeIconId(icon_id, ws->is_default);
  ws->accent_id = SanitizeAccentId(accent_id);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::ReorderWorkspace(std::string_view workspace_id,
                                                 size_t new_index) {
  const size_t cur = FindWorkspaceIndex(workspace_id);
  if (cur >= workspaces_.size()) {
    return WorkspaceStatus::kNotFound;
  }
  const size_t clamped = std::min(new_index, workspaces_.size() - 1);
  if (cur == clamped) {
    return WorkspaceStatus::kOk;
  }
  Workspace moved = std::move(workspaces_[cur]);
  workspaces_.erase(workspaces_.begin() + static_cast<ptrdiff_t>(cur));
  workspaces_.insert(workspaces_.begin() + static_cast<ptrdiff_t>(clamped),
                     std::move(moved));
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::SwitchToWorkspace(std::string_view workspace_id,
                                                  int64_t now_ms) {
  Workspace* ws = FindWorkspaceMutable(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  active_workspace_id_ = ws->id;
  ws->last_active_at_ms = now_ms;
  PromoteInMru(ws->id);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::SwitchToPreviousWorkspace(int64_t now_ms) {
  if (mru_stack_.size() < 2) {
    return WorkspaceStatus::kNoPreviousWorkspace;
  }
  const std::string previous_id = mru_stack_[1];
  return SwitchToWorkspace(previous_id, now_ms);
}

WorkspaceStatus WorkspaceModel::SwitchByDisplayDelta(int delta,
                                                     int64_t now_ms) {
  if (workspaces_.empty()) {
    return WorkspaceStatus::kNotFound;
  }
  const size_t cur = FindWorkspaceIndex(active_workspace_id_);
  if (cur >= workspaces_.size()) {
    return WorkspaceStatus::kNotFound;
  }
  const int count = static_cast<int>(workspaces_.size());
  const int next = ((static_cast<int>(cur) + delta) % count + count) % count;
  return SwitchToWorkspace(workspaces_[static_cast<size_t>(next)].id, now_ms);
}

DeleteWorkspaceResult WorkspaceModel::DeleteWorkspace(
    std::string_view workspace_id,
    DeleteTabPolicy policy,
    std::string_view target_workspace_id,
    int64_t now_ms) {
  DeleteWorkspaceResult result;
  const size_t idx = FindWorkspaceIndex(workspace_id);
  if (idx >= workspaces_.size()) {
    result.status = WorkspaceStatus::kNotFound;
    return result;
  }
  if (workspaces_[idx].is_default) {
    result.status = WorkspaceStatus::kCannotDeleteDefault;
    return result;
  }

  std::string destination_id;
  if (policy == DeleteTabPolicy::kMoveToDefault) {
    destination_id = default_workspace_id_;
  } else if (policy == DeleteTabPolicy::kMoveToTarget) {
    if (target_workspace_id.empty() || target_workspace_id == workspace_id ||
        !FindWorkspace(target_workspace_id)) {
      result.status = WorkspaceStatus::kInvalidTargetWorkspace;
      return result;
    }
    destination_id = std::string(target_workspace_id);
  }

  // Validate capacity before mutating when moving tabs/groups so deletion is
  // atomic and never partially mutates state.
  if (policy == DeleteTabPolicy::kMoveToDefault ||
      policy == DeleteTabPolicy::kMoveToTarget) {
    const Workspace* dest = FindWorkspace(destination_id);
    if (!dest) {
      result.status = WorkspaceStatus::kInvalidTargetWorkspace;
      return result;
    }
    if (dest->tab_ids.size() + workspaces_[idx].tab_ids.size() >
            kMaxTabsPerWorkspace ||
        dest->group_ids.size() + workspaces_[idx].group_ids.size() >
            kMaxGroupsPerWorkspace) {
      result.status = WorkspaceStatus::kLimitReached;
      return result;
    }
  }

  const Workspace doomed = workspaces_[idx];
  if (policy == DeleteTabPolicy::kMoveToDefault ||
      policy == DeleteTabPolicy::kMoveToTarget) {
    Workspace* dest = FindWorkspaceMutable(destination_id);
    for (const TabGroupId& gid : doomed.group_ids) {
      dest->group_ids.push_back(gid);
      ++result.groups_moved;
    }
    for (TabId tid : doomed.tab_ids) {
      dest->tab_ids.push_back(tid);
      ++result.tabs_moved;
    }
    if (dest->active_tab_id == kInvalidTabId && !dest->tab_ids.empty()) {
      dest->active_tab_id = dest->tab_ids.front();
    }
  } else {
    // Archive every tab cleanly and drop groups owned by the deleted workspace.
    for (TabId tid : doomed.tab_ids) {
      auto it = tabs_.find(tid);
      if (it != tabs_.end()) {
        ArchivedTab archived;
        archived.original_tab_id = tid;
        archived.source_workspace_id = doomed.id;
        archived.source_workspace_name = doomed.name;
        archived.url = it->second.url;
        archived.title = it->second.title;
        archived.group_id = it->second.group_id;
        archived.archived_at_ms = now_ms;
        AppendArchivedTab(std::move(archived));
        tabs_.erase(it);
        ++result.tabs_archived;
      }
    }
    for (const TabGroupId& gid : doomed.group_ids) {
      if (groups_.erase(gid) > 0) {
        ++result.groups_removed;
      }
    }
  }

  workspaces_.erase(workspaces_.begin() + static_cast<ptrdiff_t>(idx));
  RemoveFromMru(doomed.id);

  if (active_workspace_id_ == doomed.id) {
    std::string fallback =
        !mru_stack_.empty() ? mru_stack_.front() : default_workspace_id_;
    if (!FindWorkspace(fallback)) {
      fallback = default_workspace_id_;
    }
    active_workspace_id_ = fallback;
    if (Workspace* next_ws = FindWorkspaceMutable(active_workspace_id_)) {
      next_ws->last_active_at_ms = now_ms;
    }
    PromoteInMru(active_workspace_id_);
  }

  result.status = WorkspaceStatus::kOk;
  result.new_active_workspace_id = active_workspace_id_;
  return result;
}

WorkspaceStatus WorkspaceModel::AddTab(std::string_view workspace_id,
                                       WorkspaceTab tab,
                                       std::optional<size_t> insert_index) {
  if (tab.id == kInvalidTabId) {
    return WorkspaceStatus::kInvalidTabId;
  }
  Workspace* target = FindWorkspaceMutable(workspace_id);
  if (!target) {
    return WorkspaceStatus::kNotFound;
  }

  const bool already_tracked = tabs_.find(tab.id) != tabs_.end();
  if (!already_tracked && tabs_.size() >= kMaxTotalTabs) {
    return WorkspaceStatus::kLimitReached;
  }

  const std::string prev_owner_id =
      already_tracked ? OwnerWorkspaceOfTab(tab.id) : std::string();
  const bool moving_into_target =
      !already_tracked || prev_owner_id != target->id;
  if (moving_into_target && target->tab_ids.size() >= kMaxTabsPerWorkspace) {
    return WorkspaceStatus::kLimitReached;
  }

  // Validate optional tab-group assignment belongs to target workspace.
  if (!tab.group_id.empty()) {
    if (!IsValidGroupId(tab.group_id) ||
        OwnerWorkspaceOfGroup(tab.group_id) != target->id) {
      return WorkspaceStatus::kGroupWorkspaceMismatch;
    }
  }

  // Clean stored tab metadata.
  tab.url = SanitizeTabUrl(tab.url);
  tab.title = CleanWorkspaceLabel(tab.title, kMaxTitleLength);

  // If the tab already lived in a workspace, remove its old slot first.
  if (already_tracked && !prev_owner_id.empty()) {
    if (Workspace* prev_ws = FindWorkspaceMutable(prev_owner_id)) {
      auto it =
          std::find(prev_ws->tab_ids.begin(), prev_ws->tab_ids.end(), tab.id);
      if (it != prev_ws->tab_ids.end()) {
        const size_t old_pos =
            static_cast<size_t>(std::distance(prev_ws->tab_ids.begin(), it));
        prev_ws->tab_ids.erase(it);
        if (prev_ws->id != target->id) {
          RepairWorkspaceActiveTab(prev_ws, old_pos);
        }
      }
    }
  }

  const size_t pos =
      insert_index.has_value()
          ? std::min(*insert_index, target->tab_ids.size())
          : target->tab_ids.size();
  target->tab_ids.insert(target->tab_ids.begin() + static_cast<ptrdiff_t>(pos),
                         tab.id);
  tabs_[tab.id] = std::move(tab);

  if (target->active_tab_id == kInvalidTabId) {
    target->active_tab_id = target->tab_ids[pos];
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::UpdateTabMetadata(
    TabId tab_id,
    std::string_view url,
    std::string_view title,
    std::optional<bool> pinned) {
  auto it = tabs_.find(tab_id);
  if (it == tabs_.end()) {
    return WorkspaceStatus::kNotFound;
  }
  it->second.url = SanitizeTabUrl(url);
  it->second.title = CleanWorkspaceLabel(title, kMaxTitleLength);
  if (pinned.has_value()) {
    it->second.pinned = *pinned;
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::RemoveTab(TabId tab_id) {
  auto it = tabs_.find(tab_id);
  if (it == tabs_.end()) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string owner_id = OwnerWorkspaceOfTab(tab_id);
  tabs_.erase(it);
  if (Workspace* ws = FindWorkspaceMutable(owner_id)) {
    auto pos_it = std::find(ws->tab_ids.begin(), ws->tab_ids.end(), tab_id);
    if (pos_it != ws->tab_ids.end()) {
      const size_t old_idx =
          static_cast<size_t>(std::distance(ws->tab_ids.begin(), pos_it));
      ws->tab_ids.erase(pos_it);
      RepairWorkspaceActiveTab(ws, old_idx);
    }
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::ReorderTab(std::string_view workspace_id,
                                           TabId tab_id,
                                           size_t new_index) {
  Workspace* ws = FindWorkspaceMutable(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  auto it = std::find(ws->tab_ids.begin(), ws->tab_ids.end(), tab_id);
  if (it == ws->tab_ids.end()) {
    return WorkspaceStatus::kNotFound;
  }
  const size_t cur =
      static_cast<size_t>(std::distance(ws->tab_ids.begin(), it));
  const size_t clamped = std::min(new_index, ws->tab_ids.size() - 1);
  if (cur == clamped) {
    return WorkspaceStatus::kOk;
  }
  ws->tab_ids.erase(it);
  ws->tab_ids.insert(ws->tab_ids.begin() + static_cast<ptrdiff_t>(clamped),
                     tab_id);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::MoveTabToWorkspace(
    TabId tab_id,
    std::string_view target_workspace_id,
    std::optional<size_t> insert_index) {
  auto tab_it = tabs_.find(tab_id);
  if (tab_it == tabs_.end()) {
    return WorkspaceStatus::kNotFound;
  }
  Workspace* target = FindWorkspaceMutable(target_workspace_id);
  if (!target) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string src_id = OwnerWorkspaceOfTab(tab_id);
  if (src_id == target->id) {
    if (insert_index.has_value()) {
      return ReorderTab(target->id, tab_id, *insert_index);
    }
    return WorkspaceStatus::kOk;
  }
  if (target->tab_ids.size() >= kMaxTabsPerWorkspace) {
    return WorkspaceStatus::kLimitReached;
  }
  if (Workspace* src = FindWorkspaceMutable(src_id)) {
    auto it = std::find(src->tab_ids.begin(), src->tab_ids.end(), tab_id);
    if (it != src->tab_ids.end()) {
      const size_t old_idx =
          static_cast<size_t>(std::distance(src->tab_ids.begin(), it));
      src->tab_ids.erase(it);
      RepairWorkspaceActiveTab(src, old_idx);
    }
  }
  // Moving a single tab across workspaces detaches it from its previous
  // workspace's tab group so group ownership stays consistent.
  tab_it->second.group_id.clear();
  const size_t pos =
      insert_index.has_value()
          ? std::min(*insert_index, target->tab_ids.size())
          : target->tab_ids.size();
  target->tab_ids.insert(target->tab_ids.begin() + static_cast<ptrdiff_t>(pos),
                         tab_id);
  if (target->active_tab_id == kInvalidTabId) {
    target->active_tab_id = tab_id;
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::SetActiveTab(std::string_view workspace_id,
                                             TabId tab_id) {
  Workspace* ws = FindWorkspaceMutable(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  if (tab_id == kInvalidTabId) {
    if (ws->tab_ids.empty()) {
      ws->active_tab_id = kInvalidTabId;
      return WorkspaceStatus::kOk;
    }
    return WorkspaceStatus::kInvalidTabId;
  }
  if (std::find(ws->tab_ids.begin(), ws->tab_ids.end(), tab_id) ==
      ws->tab_ids.end()) {
    return WorkspaceStatus::kNotFound;
  }
  ws->active_tab_id = tab_id;
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::CreateOrUpdateGroup(
    std::string_view workspace_id,
    WorkspaceTabGroup group) {
  if (!IsValidGroupId(group.id)) {
    return WorkspaceStatus::kInvalidGroupId;
  }
  Workspace* ws = FindWorkspaceMutable(workspace_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  const std::string existing_owner = OwnerWorkspaceOfGroup(group.id);
  if (!existing_owner.empty() && existing_owner != ws->id) {
    return WorkspaceStatus::kGroupWorkspaceMismatch;
  }
  if (existing_owner.empty()) {
    if (ws->group_ids.size() >= kMaxGroupsPerWorkspace) {
      return WorkspaceStatus::kLimitReached;
    }
    ws->group_ids.push_back(group.id);
  }
  group.title = CleanWorkspaceLabel(group.title, kMaxNameLength);
  group.color_id = SanitizeAccentId(group.color_id);
  groups_[group.id] = std::move(group);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::AssignTabToGroup(TabId tab_id,
                                                 std::string_view group_id) {
  auto tab_it = tabs_.find(tab_id);
  if (tab_it == tabs_.end()) {
    return WorkspaceStatus::kNotFound;
  }
  if (group_id.empty()) {
    tab_it->second.group_id.clear();
    return WorkspaceStatus::kOk;
  }
  if (!IsValidGroupId(group_id)) {
    return WorkspaceStatus::kInvalidGroupId;
  }
  const std::string tab_owner = OwnerWorkspaceOfTab(tab_id);
  const std::string group_owner = OwnerWorkspaceOfGroup(group_id);
  if (group_owner.empty() || group_owner != tab_owner) {
    return WorkspaceStatus::kGroupWorkspaceMismatch;
  }
  tab_it->second.group_id = std::string(group_id);
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::MoveGroupToWorkspace(
    std::string_view group_id,
    std::string_view target_workspace_id) {
  const std::string src_id = OwnerWorkspaceOfGroup(group_id);
  if (src_id.empty()) {
    return WorkspaceStatus::kNotFound;
  }
  Workspace* target = FindWorkspaceMutable(target_workspace_id);
  if (!target) {
    return WorkspaceStatus::kNotFound;
  }
  if (src_id == target->id) {
    return WorkspaceStatus::kOk;
  }
  Workspace* src = FindWorkspaceMutable(src_id);
  if (!src) {
    return WorkspaceStatus::kNotFound;
  }

  std::vector<TabId> group_tabs;
  for (TabId tid : src->tab_ids) {
    auto it = tabs_.find(tid);
    if (it != tabs_.end() && it->second.group_id == group_id) {
      group_tabs.push_back(tid);
    }
  }
  if (target->group_ids.size() + 1 > kMaxGroupsPerWorkspace ||
      target->tab_ids.size() + group_tabs.size() > kMaxTabsPerWorkspace) {
    return WorkspaceStatus::kLimitReached;
  }

  src->group_ids.erase(
      std::remove(src->group_ids.begin(), src->group_ids.end(), group_id),
      src->group_ids.end());
  target->group_ids.emplace_back(group_id);

  size_t first_removed_idx = src->tab_ids.size();
  for (TabId tid : group_tabs) {
    auto it = std::find(src->tab_ids.begin(), src->tab_ids.end(), tid);
    if (it != src->tab_ids.end()) {
      first_removed_idx = std::min(
          first_removed_idx,
          static_cast<size_t>(std::distance(src->tab_ids.begin(), it)));
      src->tab_ids.erase(it);
    }
    target->tab_ids.push_back(tid);
  }
  RepairWorkspaceActiveTab(src, first_removed_idx);
  if (target->active_tab_id == kInvalidTabId && !target->tab_ids.empty()) {
    target->active_tab_id = target->tab_ids.front();
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::RemoveGroup(std::string_view group_id,
                                            bool ungroup_tabs) {
  const std::string owner_id = OwnerWorkspaceOfGroup(group_id);
  if (owner_id.empty()) {
    return WorkspaceStatus::kNotFound;
  }
  Workspace* ws = FindWorkspaceMutable(owner_id);
  if (!ws) {
    return WorkspaceStatus::kNotFound;
  }
  ws->group_ids.erase(
      std::remove(ws->group_ids.begin(), ws->group_ids.end(), group_id),
      ws->group_ids.end());
  groups_.erase(std::string(group_id));

  std::vector<TabId> members;
  for (TabId tid : ws->tab_ids) {
    auto it = tabs_.find(tid);
    if (it != tabs_.end() && it->second.group_id == group_id) {
      if (ungroup_tabs) {
        it->second.group_id.clear();
      } else {
        members.push_back(tid);
      }
    }
  }
  for (TabId tid : members) {
    RemoveTab(tid);
  }
  return WorkspaceStatus::kOk;
}

WorkspaceStatus WorkspaceModel::RestoreArchivedTab(
    size_t archive_index,
    std::string_view target_workspace_id,
    TabId new_tab_id) {
  if (archive_index >= archived_tabs_.size()) {
    return WorkspaceStatus::kNotFound;
  }
  if (new_tab_id == kInvalidTabId) {
    return WorkspaceStatus::kInvalidTabId;
  }
  if (tabs_.find(new_tab_id) != tabs_.end()) {
    return WorkspaceStatus::kAlreadyExists;
  }
  const ArchivedTab item = archived_tabs_[archive_index];
  WorkspaceTab tab;
  tab.id = new_tab_id;
  tab.url = item.url;
  tab.title = item.title;
  tab.group_id.clear();
  tab.pinned = false;
  const WorkspaceStatus status = AddTab(target_workspace_id, std::move(tab));
  if (status != WorkspaceStatus::kOk) {
    return status;
  }
  archived_tabs_.erase(archived_tabs_.begin() +
                       static_cast<ptrdiff_t>(archive_index));
  return WorkspaceStatus::kOk;
}

void WorkspaceModel::ClearArchivedTabs() {
  archived_tabs_.clear();
}

bool WorkspaceModel::CheckInvariants(std::string* error_out) const {
  auto fail = [&](std::string msg) -> bool {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (workspaces_.empty()) {
    return fail("no workspaces exist");
  }
  if (workspaces_.size() > kMaxWorkspaces) {
    return fail("workspace count exceeds kMaxWorkspaces");
  }

  std::set<std::string> seen_ws_ids;
  size_t default_count = 0;
  std::map<TabId, std::string> tab_owner;
  std::map<TabGroupId, std::string> group_owner;

  for (const Workspace& ws : workspaces_) {
    if (!IsValidWorkspaceId(ws.id)) {
      return fail("invalid workspace id: " + ws.id);
    }
    if (!seen_ws_ids.insert(ws.id).second) {
      return fail("duplicate workspace id: " + ws.id);
    }
    if (ws.name.empty()) {
      return fail("empty workspace name: " + ws.id);
    }
    if (!IsValidIconId(ws.icon_id)) {
      return fail("invalid icon id in workspace: " + ws.id);
    }
    if (!IsValidAccentId(ws.accent_id)) {
      return fail("invalid accent id in workspace: " + ws.id);
    }
    if (ws.is_default) {
      ++default_count;
      if (ws.id != default_workspace_id_) {
        return fail("default_workspace_id_ mismatch");
      }
    }
    if (ws.tab_ids.size() > kMaxTabsPerWorkspace) {
      return fail("workspace tab limit exceeded: " + ws.id);
    }
    if (ws.group_ids.size() > kMaxGroupsPerWorkspace) {
      return fail("workspace group limit exceeded: " + ws.id);
    }
    for (const TabGroupId& gid : ws.group_ids) {
      if (!IsValidGroupId(gid)) {
        return fail("invalid group id: " + gid);
      }
      if (groups_.find(gid) == groups_.end()) {
        return fail("dangling group id in workspace: " + gid);
      }
      if (!group_owner.emplace(gid, ws.id).second) {
        return fail("duplicate group membership: " + gid);
      }
    }
    bool found_active_tab = false;
    for (TabId tid : ws.tab_ids) {
      if (tid == kInvalidTabId) {
        return fail("kInvalidTabId stored in workspace: " + ws.id);
      }
      if (tabs_.find(tid) == tabs_.end()) {
        return fail("dangling tab id in workspace: " + ws.id);
      }
      if (!tab_owner.emplace(tid, ws.id).second) {
        return fail("duplicate tab membership across workspaces");
      }
      if (tid == ws.active_tab_id) {
        found_active_tab = true;
      }
    }
    if (ws.tab_ids.empty()) {
      if (ws.active_tab_id != kInvalidTabId) {
        return fail("empty workspace has non-zero active_tab_id: " + ws.id);
      }
    } else if (ws.active_tab_id != kInvalidTabId && !found_active_tab) {
      return fail("workspace active_tab_id not in workspace tab_ids: " + ws.id);
    }
  }

  if (default_count != 1) {
    return fail("expected exactly one default workspace");
  }
  if (!seen_ws_ids.contains(active_workspace_id_)) {
    return fail("active_workspace_id_ does not exist");
  }
  if (mru_stack_.empty() || mru_stack_.front() != active_workspace_id_) {
    return fail("mru_stack_ does not begin with active_workspace_id_");
  }
  std::set<std::string> seen_mru;
  for (const std::string& id : mru_stack_) {
    if (!seen_ws_ids.contains(id)) {
      return fail("mru_stack_ references unknown workspace: " + id);
    }
    if (!seen_mru.insert(id).second) {
      return fail("mru_stack_ contains duplicate workspace: " + id);
    }
  }

  if (tab_owner.size() != tabs_.size()) {
    return fail("orphaned tab exists in tabs_ map");
  }
  if (group_owner.size() != groups_.size()) {
    return fail("orphaned group exists in groups_ map");
  }

  for (const auto& [tid, tab] : tabs_) {
    if (tab.id != tid) {
      return fail("tab map key does not match tab.id");
    }
    if (!tab.group_id.empty()) {
      auto git = group_owner.find(tab.group_id);
      if (git == group_owner.end()) {
        return fail("tab references unknown group_id: " + tab.group_id);
      }
      if (git->second != tab_owner[tid]) {
        return fail("tab group_id belongs to a different workspace");
      }
    }
  }

  for (const auto& [gid, grp] : groups_) {
    if (grp.id != gid) {
      return fail("group map key does not match group.id");
    }
  }

  return true;
}

WorkspaceModel WorkspaceModel::RebuildAndRepair(RawState raw,
                                                size_t* repaired_count,
                                                size_t* dropped_count) {
  size_t repaired = 0;
  size_t dropped = 0;

  WorkspaceModel out;
  out.workspaces_.clear();
  out.default_workspace_id_.clear();
  out.active_workspace_id_.clear();
  out.mru_stack_.clear();
  out.tabs_.clear();
  out.groups_.clear();
  out.archived_tabs_.clear();

  // 1. Validate & deduplicate workspaces.
  std::set<std::string> seen_ws;
  for (Workspace& ws : raw.workspaces) {
    if (out.workspaces_.size() >= kMaxWorkspaces) {
      ++dropped;
      continue;
    }
    if (!IsValidWorkspaceId(ws.id) || !seen_ws.insert(ws.id).second) {
      ++dropped;
      continue;
    }
    std::string clean_name = CleanWorkspaceLabel(ws.name, kMaxNameLength);
    if (clean_name.empty()) {
      clean_name =
          ws.is_default ? std::string(kDefaultWorkspaceName) : ws.id;
      ++repaired;
    }
    if (clean_name != ws.name) {
      ++repaired;
      ws.name = std::move(clean_name);
    }
    const std::string clean_icon = SanitizeIconId(ws.icon_id, ws.is_default);
    if (clean_icon != ws.icon_id) {
      ++repaired;
      ws.icon_id = clean_icon;
    }
    const std::string clean_accent = SanitizeAccentId(ws.accent_id);
    if (clean_accent != ws.accent_id) {
      ++repaired;
      ws.accent_id = clean_accent;
    }
    if (ws.is_default) {
      if (out.default_workspace_id_.empty()) {
        out.default_workspace_id_ = ws.id;
      } else {
        ws.is_default = false;
        ++repaired;
      }
    }
    out.workspaces_.push_back(std::move(ws));
  }

  // Ensure exactly one default workspace exists.
  if (out.default_workspace_id_.empty()) {
    Workspace* existing_default = out.FindWorkspaceMutable(kDefaultWorkspaceId);
    if (existing_default) {
      existing_default->is_default = true;
      out.default_workspace_id_ = existing_default->id;
      ++repaired;
    } else {
      if (out.workspaces_.size() >= kMaxWorkspaces) {
        out.workspaces_.pop_back();
        ++dropped;
      }
      out.workspaces_.insert(out.workspaces_.begin(), MakeDefaultWorkspace(0));
      out.default_workspace_id_ = std::string(kDefaultWorkspaceId);
      ++repaired;
    }
  }

  // 2. Sanitize groups map & assign each group to at most one workspace.
  std::map<TabGroupId, WorkspaceTabGroup> clean_groups;
  for (auto& [gid, grp] : raw.groups) {
    const std::string actual_id = !grp.id.empty() ? grp.id : gid;
    if (!IsValidGroupId(actual_id)) {
      ++dropped;
      continue;
    }
    WorkspaceTabGroup g;
    g.id = actual_id;
    g.title = CleanWorkspaceLabel(grp.title, kMaxNameLength);
    g.color_id = SanitizeAccentId(grp.color_id);
    g.collapsed = grp.collapsed;
    if (g.title != grp.title || g.color_id != grp.color_id || gid != actual_id) {
      ++repaired;
    }
    clean_groups[actual_id] = std::move(g);
  }

  std::map<TabGroupId, std::string> assigned_group_owner;
  for (Workspace& ws : out.workspaces_) {
    std::vector<TabGroupId> valid_gids;
    for (const TabGroupId& gid : ws.group_ids) {
      if (valid_gids.size() >= kMaxGroupsPerWorkspace) {
        ++dropped;
        continue;
      }
      auto git = clean_groups.find(gid);
      if (git == clean_groups.end() || assigned_group_owner.contains(gid)) {
        ++repaired;
        continue;
      }
      assigned_group_owner[gid] = ws.id;
      valid_gids.push_back(gid);
      out.groups_[gid] = git->second;
    }
    ws.group_ids = std::move(valid_gids);
  }
  // Drop unreferenced orphan groups cleanly.
  if (clean_groups.size() > out.groups_.size()) {
    repaired += (clean_groups.size() - out.groups_.size());
  }

  // 3. Sanitize tabs map & assign each tab to at most one workspace.
  std::map<TabId, WorkspaceTab> clean_tabs;
  for (auto& [tid, tab] : raw.tabs) {
    const TabId actual_id = tab.id != kInvalidTabId ? tab.id : tid;
    if (actual_id == kInvalidTabId || clean_tabs.size() >= kMaxTotalTabs) {
      ++dropped;
      continue;
    }
    WorkspaceTab t;
    t.id = actual_id;
    t.url = SanitizeTabUrl(tab.url);
    t.title = CleanWorkspaceLabel(tab.title, kMaxTitleLength);
    t.group_id = tab.group_id;
    t.pinned = tab.pinned;
    if (t.url != tab.url || t.title != tab.title || tid != actual_id) {
      ++repaired;
    }
    clean_tabs[actual_id] = std::move(t);
  }

  std::set<TabId> assigned_tabs;
  for (Workspace& ws : out.workspaces_) {
    std::vector<TabId> valid_tids;
    for (TabId tid : ws.tab_ids) {
      if (valid_tids.size() >= kMaxTabsPerWorkspace) {
        ++dropped;
        continue;
      }
      auto tit = clean_tabs.find(tid);
      if (tit == clean_tabs.end() || !assigned_tabs.insert(tid).second) {
        ++repaired;
        continue;
      }
      WorkspaceTab t = tit->second;
      if (!t.group_id.empty()) {
        auto git = assigned_group_owner.find(t.group_id);
        if (git == assigned_group_owner.end() || git->second != ws.id) {
          t.group_id.clear();
          ++repaired;
        }
      }
      valid_tids.push_back(tid);
      out.tabs_[tid] = std::move(t);
    }
    ws.tab_ids = std::move(valid_tids);
  }

  // Salvage any orphaned tab in clean_tabs that lost its workspace reference
  // by attaching it cleanly to the default workspace (never lose user tabs!).
  Workspace* default_ws = out.FindWorkspaceMutable(out.default_workspace_id_);
  for (auto& [tid, tab] : clean_tabs) {
    if (assigned_tabs.contains(tid)) {
      continue;
    }
    if (default_ws && default_ws->tab_ids.size() < kMaxTabsPerWorkspace &&
        out.tabs_.size() < kMaxTotalTabs) {
      WorkspaceTab salvaged = tab;
      if (!salvaged.group_id.empty()) {
        auto git = assigned_group_owner.find(salvaged.group_id);
        if (git == assigned_group_owner.end() ||
            git->second != default_ws->id) {
          salvaged.group_id.clear();
        }
      }
      default_ws->tab_ids.push_back(tid);
      out.tabs_[tid] = std::move(salvaged);
      assigned_tabs.insert(tid);
      ++repaired;
    } else {
      ++dropped;
    }
  }

  // Repair each workspace's active_tab_id.
  for (Workspace& ws : out.workspaces_) {
    if (ws.tab_ids.empty()) {
      if (ws.active_tab_id != kInvalidTabId) {
        ws.active_tab_id = kInvalidTabId;
        ++repaired;
      }
    } else if (ws.active_tab_id != kInvalidTabId &&
               std::find(ws.tab_ids.begin(), ws.tab_ids.end(),
                         ws.active_tab_id) == ws.tab_ids.end()) {
      ws.active_tab_id = ws.tab_ids.front();
      ++repaired;
    }
  }

  // 4. Repair MRU stack and active_workspace_id.
  std::set<std::string> seen_mru;
  for (const std::string& id : raw.mru_stack) {
    if (out.FindWorkspace(id) && seen_mru.insert(id).second) {
      out.mru_stack_.push_back(id);
    } else {
      ++repaired;
    }
  }

  if (out.FindWorkspace(raw.active_workspace_id)) {
    out.active_workspace_id_ = raw.active_workspace_id;
  } else {
    out.active_workspace_id_ = !out.mru_stack_.empty()
                                   ? out.mru_stack_.front()
                                   : out.default_workspace_id_;
    ++repaired;
  }

  if (out.mru_stack_.empty() ||
      out.mru_stack_.front() != out.active_workspace_id_) {
    out.PromoteInMru(out.active_workspace_id_);
    ++repaired;
  }

  // 5. Sanitize archived tabs.
  for (ArchivedTab& a : raw.archived_tabs) {
    const std::string clean_url = SanitizeTabUrl(a.url);
    const std::string clean_title = CleanWorkspaceLabel(a.title, kMaxTitleLength);
    const std::string clean_ws_name =
        CleanWorkspaceLabel(a.source_workspace_name, kMaxNameLength);
    if (clean_url != a.url || clean_title != a.title ||
        clean_ws_name != a.source_workspace_name) {
      ++repaired;
    }
    a.url = clean_url;
    a.title = clean_title;
    a.source_workspace_name = clean_ws_name;
    out.AppendArchivedTab(std::move(a));
  }

  if (repaired_count) {
    *repaired_count = repaired;
  }
  if (dropped_count) {
    *dropped_count = dropped;
  }
  return out;
}

}  // namespace boring::workspaces
