// Standalone C++20 probe exercising the real production Workspace state model
// (workspace_model.cc) and deterministic JSON persistence + recovery store
// (workspace_store.cc). See boring-core/tools/tests/test_workspaces.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/workspaces/workspace_model.h"
#include "components/boring/workspaces/workspace_store.h"

namespace ws = boring::workspaces;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string FromHexStr(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  std::string out;
  out.reserve(s.size() * 2);
  char buf[3];
  for (unsigned char c : s) {
    std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(c));
    out.append(buf, 2);
  }
  return out;
}

const char* StatusName(ws::WorkspaceStatus s) {
  switch (s) {
    case ws::WorkspaceStatus::kOk:
      return "ok";
    case ws::WorkspaceStatus::kNotFound:
      return "not_found";
    case ws::WorkspaceStatus::kAlreadyExists:
      return "already_exists";
    case ws::WorkspaceStatus::kInvalidName:
      return "invalid_name";
    case ws::WorkspaceStatus::kInvalidId:
      return "invalid_id";
    case ws::WorkspaceStatus::kInvalidTabId:
      return "invalid_tab_id";
    case ws::WorkspaceStatus::kInvalidGroupId:
      return "invalid_group_id";
    case ws::WorkspaceStatus::kCannotDeleteDefault:
      return "cannot_delete_default";
    case ws::WorkspaceStatus::kInvalidTargetWorkspace:
      return "invalid_target_workspace";
    case ws::WorkspaceStatus::kGroupWorkspaceMismatch:
      return "group_workspace_mismatch";
    case ws::WorkspaceStatus::kLimitReached:
      return "limit_reached";
    case ws::WorkspaceStatus::kNoPreviousWorkspace:
      return "no_previous_workspace";
  }
  return "unknown";
}

const char* ParseStatusName(ws::StoreParseStatus s) {
  switch (s) {
    case ws::StoreParseStatus::kOk:
      return "ok";
    case ws::StoreParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case ws::StoreParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case ws::StoreParseStatus::kFallbackToDefault:
      return "fallback_to_default";
  }
  return "unknown";
}

const char* IoStatusName(ws::StoreIoStatus s) {
  switch (s) {
    case ws::StoreIoStatus::kOk:
      return "ok";
    case ws::StoreIoStatus::kNotFound:
      return "not_found";
    case ws::StoreIoStatus::kRecoveredPartial:
      return "recovered_partial";
    case ws::StoreIoStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case ws::StoreIoStatus::kFallbackToDefault:
      return "fallback_to_default";
    case ws::StoreIoStatus::kIoError:
      return "io_error";
  }
  return "unknown";
}

ws::DeleteTabPolicy ParsePolicy(const std::string& name) {
  if (name == "move_target") {
    return ws::DeleteTabPolicy::kMoveToTarget;
  }
  if (name == "archive") {
    return ws::DeleteTabPolicy::kArchiveTabs;
  }
  return ws::DeleteTabPolicy::kMoveToDefault;
}

}  // namespace

int main() {
  ws::WorkspaceModel model;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    std::istringstream in(line);
    std::string op;
    in >> op;

    if (op == "RESET") {
      model = ws::WorkspaceModel();
      std::cout << "ok\n";
    } else if (op == "STARTER") {
      int64_t now_ms = 0;
      in >> now_ms;
      model = ws::WorkspaceModel::CreateWithStarterWorkspaces(now_ms);
      std::cout << "ok " << model.workspaces().size() << "\n";
    } else if (op == "CREATE_WS") {
      std::string name_hex, icon, accent, req_id;
      int64_t now_ms = 0;
      in >> name_hex >> icon >> accent >> now_ms >> req_id;
      const auto res = model.CreateWorkspace(
          FromHexStr(name_hex), icon, accent, now_ms,
          req_id == "-" ? std::string_view() : std::string_view(req_id));
      std::cout << StatusName(res.status) << " "
                << (res.workspace_id.empty() ? "-" : res.workspace_id) << "\n";
    } else if (op == "RENAME_WS") {
      std::string ws_id, name_hex;
      in >> ws_id >> name_hex;
      std::cout << StatusName(
                       model.RenameWorkspace(ws_id, FromHexStr(name_hex)))
                << "\n";
    } else if (op == "APPEARANCE") {
      std::string ws_id, icon, accent;
      in >> ws_id >> icon >> accent;
      std::cout << StatusName(
                       model.UpdateWorkspaceAppearance(ws_id, icon, accent))
                << "\n";
    } else if (op == "REORDER_WS") {
      std::string ws_id;
      size_t idx = 0;
      in >> ws_id >> idx;
      std::cout << StatusName(model.ReorderWorkspace(ws_id, idx)) << "\n";
    } else if (op == "SWITCH") {
      std::string ws_id;
      int64_t now_ms = 0;
      in >> ws_id >> now_ms;
      std::cout << StatusName(model.SwitchToWorkspace(ws_id, now_ms)) << "\n";
    } else if (op == "SWITCH_PREV") {
      int64_t now_ms = 0;
      in >> now_ms;
      const auto st = model.SwitchToPreviousWorkspace(now_ms);
      std::cout << StatusName(st) << " " << model.active_workspace_id() << "\n";
    } else if (op == "SWITCH_DELTA") {
      int delta = 0;
      int64_t now_ms = 0;
      in >> delta >> now_ms;
      const auto st = model.SwitchByDisplayDelta(delta, now_ms);
      std::cout << StatusName(st) << " " << model.active_workspace_id() << "\n";
    } else if (op == "ADD_TAB") {
      std::string ws_id, url_hex, title_hex, group_id;
      uint64_t tab_id = 0;
      int pinned = 0;
      int insert_idx = -1;
      in >> ws_id >> tab_id >> url_hex >> title_hex >> group_id >> pinned >>
          insert_idx;
      ws::WorkspaceTab tab;
      tab.id = tab_id;
      tab.url = FromHexStr(url_hex);
      tab.title = FromHexStr(title_hex);
      tab.group_id = (group_id == "-") ? "" : group_id;
      tab.pinned = pinned != 0;
      std::optional<size_t> pos;
      if (insert_idx >= 0) {
        pos = static_cast<size_t>(insert_idx);
      }
      std::cout << StatusName(model.AddTab(ws_id, std::move(tab), pos)) << "\n";
    } else if (op == "REMOVE_TAB") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << StatusName(model.RemoveTab(tab_id)) << "\n";
    } else if (op == "REORDER_TAB") {
      std::string ws_id;
      uint64_t tab_id = 0;
      size_t idx = 0;
      in >> ws_id >> tab_id >> idx;
      std::cout << StatusName(model.ReorderTab(ws_id, tab_id, idx)) << "\n";
    } else if (op == "MOVE_TAB") {
      uint64_t tab_id = 0;
      std::string target_ws;
      int insert_idx = -1;
      in >> tab_id >> target_ws >> insert_idx;
      std::optional<size_t> pos;
      if (insert_idx >= 0) {
        pos = static_cast<size_t>(insert_idx);
      }
      std::cout << StatusName(model.MoveTabToWorkspace(tab_id, target_ws, pos))
                << "\n";
    } else if (op == "SET_ACTIVE_TAB") {
      std::string ws_id;
      uint64_t tab_id = 0;
      in >> ws_id >> tab_id;
      std::cout << StatusName(model.SetActiveTab(ws_id, tab_id)) << "\n";
    } else if (op == "UPSERT_GROUP") {
      std::string ws_id, group_id, title_hex, color_id;
      int collapsed = 0;
      in >> ws_id >> group_id >> title_hex >> color_id >> collapsed;
      ws::WorkspaceTabGroup grp;
      grp.id = group_id;
      grp.title = FromHexStr(title_hex);
      grp.color_id = color_id;
      grp.collapsed = collapsed != 0;
      std::cout << StatusName(model.CreateOrUpdateGroup(ws_id, std::move(grp)))
                << "\n";
    } else if (op == "ASSIGN_GROUP") {
      uint64_t tab_id = 0;
      std::string group_id;
      in >> tab_id >> group_id;
      std::cout << StatusName(model.AssignTabToGroup(
                       tab_id, group_id == "-" ? std::string_view()
                                               : std::string_view(group_id)))
                << "\n";
    } else if (op == "MOVE_GROUP") {
      std::string group_id, target_ws;
      in >> group_id >> target_ws;
      std::cout << StatusName(model.MoveGroupToWorkspace(group_id, target_ws))
                << "\n";
    } else if (op == "REMOVE_GROUP") {
      std::string group_id;
      int ungroup = 1;
      in >> group_id >> ungroup;
      std::cout << StatusName(model.RemoveGroup(group_id, ungroup != 0))
                << "\n";
    } else if (op == "DELETE_WS") {
      std::string ws_id, policy_str, target_ws;
      int64_t now_ms = 0;
      in >> ws_id >> policy_str >> target_ws >> now_ms;
      const auto res = model.DeleteWorkspace(
          ws_id, ParsePolicy(policy_str),
          target_ws == "-" ? std::string_view() : std::string_view(target_ws),
          now_ms);
      std::cout << StatusName(res.status) << " "
                << (res.new_active_workspace_id.empty()
                        ? "-"
                        : res.new_active_workspace_id)
                << " " << res.tabs_moved << " " << res.tabs_archived << " "
                << res.groups_moved << " " << res.groups_removed << "\n";
    } else if (op == "RESTORE_ARCHIVED") {
      size_t idx = 0;
      std::string target_ws;
      uint64_t new_tab_id = 0;
      in >> idx >> target_ws >> new_tab_id;
      std::cout << StatusName(
                       model.RestoreArchivedTab(idx, target_ws, new_tab_id))
                << "\n";
    } else if (op == "CHECK") {
      std::string err;
      const bool ok = model.CheckInvariants(&err);
      std::cout << (ok ? "OK" : ("FAIL " + ToHexStr(err))) << "\n";
    } else if (op == "DUMP") {
      std::cout << ToHexStr(ws::SerializeWorkspaceState(model)) << "\n";
    } else if (op == "PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto parsed = ws::ParseWorkspaceState(FromHexStr(json_hex));
      model = parsed.model;
      std::string err;
      const bool inv = model.CheckInvariants(&err);
      std::cout << ParseStatusName(parsed.status) << " "
                << parsed.repaired_entries << " " << parsed.dropped_entries
                << " " << (parsed.can_safely_overwrite() ? 1 : 0) << " "
                << (inv ? 1 : 0) << " "
                << ToHexStr(ws::SerializeWorkspaceState(model)) << "\n";
    } else if (op == "SAVE_FILE") {
      std::string path_hex;
      in >> path_hex;
      std::cout << IoStatusName(
                       ws::SaveWorkspaceStoreFile(FromHexStr(path_hex), model))
                << "\n";
    } else if (op == "LOAD_FILE") {
      std::string path_hex;
      int quarantine = 1;
      in >> path_hex >> quarantine;
      ws::LoadOptions opts;
      opts.quarantine_corrupt_file = quarantine != 0;
      const auto res = ws::LoadWorkspaceStoreFile(FromHexStr(path_hex), opts);
      model = res.model;
      std::string err;
      const bool inv = model.CheckInvariants(&err);
      std::cout << IoStatusName(res.status) << " " << res.repaired_entries
                << " " << res.dropped_entries << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " "
                << (inv ? 1 : 0) << " " << ToHexStr(res.backup_path) << " "
                << ToHexStr(ws::SerializeWorkspaceState(model)) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
