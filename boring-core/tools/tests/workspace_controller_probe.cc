// Copyright 2026 boring. BSD style license.
//
// Standalone C++20 probe exercising the real production WorkspaceCoordinator
// (workspace_controller.cc), WorkspaceModel (workspace_model.cc), and
// WorkspaceStore (workspace_store.cc). See tools/tests/test_workspaces_ui.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/workspaces/workspace_controller.h"

namespace ws = boring::workspaces;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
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

std::string EscapeJson(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (c < 0x20) {
          char buf[7];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string TabIdArrayJson(const std::vector<ws::TabId>& ids) {
  std::string out = "[";
  for (size_t i = 0; i < ids.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out += std::to_string(ids[i]);
  }
  out.push_back(']');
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

std::string VisibilityPlanJson(const ws::TabVisibilityPlan& plan) {
  std::ostringstream os;
  os << "{"
     << "\"active_workspace_id\":" << EscapeJson(plan.active_workspace_id)
     << ",\"visible_tab_ids\":" << TabIdArrayJson(plan.visible_tab_ids)
     << ",\"pinned_visible_tab_ids\":"
     << TabIdArrayJson(plan.pinned_visible_tab_ids)
     << ",\"hidden_tab_ids\":" << TabIdArrayJson(plan.hidden_tab_ids)
     << ",\"tabs_to_show\":" << TabIdArrayJson(plan.tabs_to_show)
     << ",\"tabs_to_hide\":" << TabIdArrayJson(plan.tabs_to_hide)
     << ",\"tab_to_activate\":" << plan.tab_to_activate
     << ",\"changed\":" << (plan.changed ? "true" : "false") << "}";
  return os.str();
}

std::string SwitchResultJson(const ws::WorkspaceSwitchResult& res) {
  std::ostringstream os;
  os << "{"
     << "\"status\":" << EscapeJson(StatusName(res.status))
     << ",\"ok\":" << (res.ok() ? "true" : "false")
     << ",\"previous_workspace_id\":" << EscapeJson(res.previous_workspace_id)
     << ",\"active_workspace_id\":" << EscapeJson(res.active_workspace_id)
     << ",\"visibility\":" << VisibilityPlanJson(res.visibility) << "}";
  return os.str();
}

}  // namespace

int main() {
  ws::WorkspaceCoordinator coord;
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

    if (op == "INIT") {
      std::string path_hex;
      int64_t debounce_ms = ws::kDefaultSaveDebounceMs;
      int64_t max_delay_ms = ws::kDefaultMaxSaveDelayMs;
      in >> path_hex >> debounce_ms >> max_delay_ms;
      coord = ws::WorkspaceCoordinator(FromHexStr(path_hex), debounce_ms,
                                       max_delay_ms);
      std::cout << "{\"ok\":true}\n";
    } else if (op == "LOAD") {
      int64_t now_ms = 0;
      int seed_starters = 1;
      in >> now_ms >> seed_starters;
      const ws::StoreLoadResult res =
          coord.LoadFromDisk(now_ms, seed_starters != 0);
      std::string err;
      const bool inv = coord.CheckInvariants(&err);
      std::cout << "{"
                << "\"status\":" << EscapeJson(IoStatusName(res.status))
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"active_workspace_id\":"
                << EscapeJson(coord.active_workspace_id())
                << ",\"workspaces_count\":"
                << coord.model().workspaces().size()
                << ",\"backup_path\":" << EscapeJson(res.backup_path)
                << ",\"invariants_ok\":" << (inv ? "true" : "false") << "}\n";
    } else if (op == "ADOPT_MERGE") {
      std::string path_hex;
      int64_t now_ms = 0;
      in >> path_hex >> now_ms;
      const ws::StoreLoadResult loaded =
          ws::LoadWorkspaceStoreFile(FromHexStr(path_hex));
      coord.AdoptLoadedState(loaded, now_ms, /*seed_starters_if_missing=*/true,
                             /*merge_live_tabs=*/true);
      std::string err;
      const bool inv = coord.CheckInvariants(&err);
      std::cout << "{"
                << "\"status\":" << EscapeJson(IoStatusName(loaded.status))
                << ",\"total_tabs\":" << coord.model().TotalTabCount()
                << ",\"active_workspace_id\":"
                << EscapeJson(coord.active_workspace_id())
                << ",\"invariants_ok\":" << (inv ? "true" : "false") << "}\n";
    } else if (op == "CREATE_WS") {
      std::string name_hex, icon, accent, req_id;
      int64_t now_ms = 0;
      int switch_new = 0;
      in >> name_hex >> icon >> accent >> now_ms >> switch_new >> req_id;
      const ws::CreateWorkspaceResult res = coord.CreateWorkspace(
          FromHexStr(name_hex), icon, accent, now_ms, switch_new != 0,
          req_id == "-" ? std::string_view() : std::string_view(req_id));
      std::cout << "{"
                << "\"status\":" << EscapeJson(StatusName(res.status))
                << ",\"ok\":" << (res.ok() ? "true" : "false")
                << ",\"workspace_id\":" << EscapeJson(res.workspace_id)
                << ",\"active_workspace_id\":"
                << EscapeJson(coord.active_workspace_id()) << "}\n";
    } else if (op == "RENAME_WS") {
      std::string ws_id, name_hex;
      int64_t now_ms = 0;
      in >> ws_id >> name_hex >> now_ms;
      std::cout << StatusName(
                       coord.RenameWorkspace(ws_id, FromHexStr(name_hex), now_ms))
                << "\n";
    } else if (op == "SET_ACCENT") {
      std::string ws_id, accent;
      int64_t now_ms = 0;
      in >> ws_id >> accent >> now_ms;
      std::cout << StatusName(coord.SetWorkspaceAccent(ws_id, accent, now_ms))
                << "\n";
    } else if (op == "REORDER_WS") {
      std::string ws_id;
      size_t new_index = 0;
      int64_t now_ms = 0;
      in >> ws_id >> new_index >> now_ms;
      std::cout << StatusName(coord.ReorderWorkspace(ws_id, new_index, now_ms))
                << "\n";
    } else if (op == "TAB_CREATED") {
      uint64_t tab_id = 0;
      std::string url_hex, title_hex, ws_id, group_id;
      int pinned = 0;
      int insert_idx = -1;
      int activate = 0;
      int64_t now_ms = 0;
      in >> tab_id >> url_hex >> title_hex >> ws_id >> group_id >> pinned >>
          insert_idx >> activate >> now_ms;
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
      const ws::WorkspaceStatus st = coord.OnTabCreated(
          std::move(tab),
          ws_id == "-" ? std::string_view() : std::string_view(ws_id), pos,
          activate != 0, now_ms);
      std::cout << StatusName(st) << "\n";
    } else if (op == "TAB_CLOSED") {
      uint64_t tab_id = 0;
      int64_t now_ms = 0;
      in >> tab_id >> now_ms;
      std::cout << StatusName(coord.OnTabClosed(tab_id, now_ms)) << "\n";
    } else if (op == "TAB_MOVED") {
      uint64_t tab_id = 0;
      size_t new_idx = 0;
      int64_t now_ms = 0;
      in >> tab_id >> new_idx >> now_ms;
      std::cout << StatusName(coord.OnTabMoved(tab_id, new_idx, now_ms))
                << "\n";
    } else if (op == "TAB_ACTIVATED") {
      uint64_t tab_id = 0;
      int64_t now_ms = 0;
      int follow = 0;
      in >> tab_id >> now_ms >> follow;
      const ws::WorkspaceStatus st =
          coord.OnTabActivated(tab_id, now_ms, follow != 0);
      std::cout << StatusName(st) << " " << coord.active_workspace_id() << "\n";
    } else if (op == "TAB_UPDATED") {
      uint64_t tab_id = 0;
      std::string url_hex, title_hex;
      int pinned_tri = -1;
      int64_t now_ms = 0;
      in >> tab_id >> url_hex >> title_hex >> pinned_tri >> now_ms;
      std::optional<bool> pinned;
      if (pinned_tri == 0) {
        pinned = false;
      } else if (pinned_tri == 1) {
        pinned = true;
      }
      std::cout << StatusName(coord.OnTabUpdated(
                       tab_id, FromHexStr(url_hex), FromHexStr(title_hex),
                       pinned, now_ms))
                << "\n";
    } else if (op == "UPSERT_GROUP") {
      std::string ws_id, group_id, title_hex, color_id;
      int collapsed = 0;
      int64_t now_ms = 0;
      in >> ws_id >> group_id >> title_hex >> color_id >> collapsed >> now_ms;
      ws::WorkspaceTabGroup grp;
      grp.id = group_id;
      grp.title = FromHexStr(title_hex);
      grp.color_id = color_id;
      grp.collapsed = collapsed != 0;
      std::cout << StatusName(coord.OnTabGroupUpserted(
                       ws_id == "-" ? std::string_view()
                                    : std::string_view(ws_id),
                       std::move(grp), now_ms))
                << "\n";
    } else if (op == "ASSIGN_GROUP") {
      uint64_t tab_id = 0;
      std::string group_id;
      int64_t now_ms = 0;
      in >> tab_id >> group_id >> now_ms;
      std::cout << StatusName(coord.OnTabAssignedToGroup(
                       tab_id,
                       group_id == "-" ? std::string_view()
                                       : std::string_view(group_id),
                       now_ms))
                << "\n";
    } else if (op == "RECONCILE") {
      int64_t now_ms = 0;
      uint64_t live_active = 0;
      size_t count = 0;
      in >> now_ms >> live_active >> count;
      std::vector<ws::WorkspaceTab> live;
      live.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        uint64_t tid = 0;
        std::string url_hex, title_hex;
        int pinned = 0;
        in >> tid >> url_hex >> title_hex >> pinned;
        ws::WorkspaceTab tab;
        tab.id = tid;
        tab.url = FromHexStr(url_hex);
        tab.title = FromHexStr(title_hex);
        tab.pinned = pinned != 0;
        live.push_back(std::move(tab));
      }
      coord.ReconcileLiveTabs(live, live_active, now_ms);
      std::cout << "ok " << coord.model().TotalTabCount() << "\n";
    } else if (op == "SWITCH") {
      std::string ws_id;
      int64_t now_ms = 0;
      in >> ws_id >> now_ms;
      std::cout << SwitchResultJson(coord.SwitchToWorkspace(ws_id, now_ms))
                << "\n";
    } else if (op == "SWITCH_INDEX") {
      size_t one_based = 0;
      int64_t now_ms = 0;
      in >> one_based >> now_ms;
      std::cout << SwitchResultJson(
                       coord.SwitchToWorkspaceIndex(one_based, now_ms))
                << "\n";
    } else if (op == "SWITCH_PREV") {
      int64_t now_ms = 0;
      in >> now_ms;
      std::cout << SwitchResultJson(coord.SwitchToPreviousWorkspace(now_ms))
                << "\n";
    } else if (op == "SWITCH_DELTA") {
      int delta = 0;
      int64_t now_ms = 0;
      in >> delta >> now_ms;
      std::cout << SwitchResultJson(coord.SwitchByDisplayDelta(delta, now_ms))
                << "\n";
    } else if (op == "MOVE_TAB") {
      uint64_t tab_id = 0;
      std::string target_ws;
      int insert_idx = -1;
      int64_t now_ms = 0;
      in >> tab_id >> target_ws >> insert_idx >> now_ms;
      std::optional<size_t> pos;
      if (insert_idx >= 0) {
        pos = static_cast<size_t>(insert_idx);
      }
      std::cout << SwitchResultJson(
                       coord.MoveTabToWorkspace(tab_id, target_ws, now_ms, pos))
                << "\n";
    } else if (op == "MOVE_ACTIVE_TAB") {
      std::string target_ws;
      uint64_t fallback_tid = 0;
      int64_t now_ms = 0;
      in >> target_ws >> fallback_tid >> now_ms;
      std::cout << SwitchResultJson(coord.MoveActiveTabToWorkspace(
                       target_ws, now_ms, fallback_tid))
                << "\n";
    } else if (op == "MOVE_GROUP") {
      std::string group_id, target_ws;
      int64_t now_ms = 0;
      in >> group_id >> target_ws >> now_ms;
      std::cout << SwitchResultJson(
                       coord.MoveGroupToWorkspace(group_id, target_ws, now_ms))
                << "\n";
    } else if (op == "ARCHIVE_TABS") {
      std::string ws_id;
      int include_pinned = 0;
      int64_t now_ms = 0;
      in >> ws_id >> include_pinned >> now_ms;
      const ws::ArchiveWorkspaceTabsResult res =
          coord.ArchiveWorkspaceTabs(ws_id, now_ms, include_pinned != 0);
      std::cout << "{"
                << "\"status\":" << EscapeJson(StatusName(res.status))
                << ",\"ok\":" << (res.ok() ? "true" : "false")
                << ",\"archived_tab_ids\":"
                << TabIdArrayJson(res.archived_tab_ids)
                << ",\"archived_count\":" << res.archived_count
                << ",\"visibility\":" << VisibilityPlanJson(res.visibility)
                << "}\n";
    } else if (op == "DELETE_WS") {
      std::string ws_id, policy_str, target_ws;
      int64_t now_ms = 0;
      in >> ws_id >> policy_str >> target_ws >> now_ms;
      const ws::DeleteWorkspaceResult res = coord.DeleteWorkspace(
          ws_id, ParsePolicy(policy_str),
          target_ws == "-" ? std::string_view() : std::string_view(target_ws),
          now_ms);
      std::cout << "{"
                << "\"status\":" << EscapeJson(StatusName(res.status))
                << ",\"ok\":" << (res.ok() ? "true" : "false")
                << ",\"new_active_workspace_id\":"
                << EscapeJson(res.new_active_workspace_id)
                << ",\"tabs_moved\":" << res.tabs_moved
                << ",\"tabs_archived\":" << res.tabs_archived
                << ",\"groups_moved\":" << res.groups_moved
                << ",\"groups_removed\":" << res.groups_removed << "}\n";
    } else if (op == "RESTORE_ARCHIVED") {
      size_t idx = 0;
      std::string target_ws;
      uint64_t new_tab_id = 0;
      int64_t now_ms = 0;
      in >> idx >> target_ws >> new_tab_id >> now_ms;
      std::cout << StatusName(coord.RestoreArchivedTab(idx, target_ws,
                                                       new_tab_id, now_ms))
                << "\n";
    } else if (op == "VISIBILITY") {
      std::string prev_ws;
      in >> prev_ws;
      std::cout << VisibilityPlanJson(coord.ComputeVisibilityPlan(
                       prev_ws == "-" ? std::string_view()
                                      : std::string_view(prev_ws)))
                << "\n";
    } else if (op == "IS_VISIBLE") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << (coord.IsTabVisibleInActiveWorkspace(tab_id) ? "1" : "0")
                << "\n";
    } else if (op == "SUMMARIES") {
      const auto summaries = coord.GetWorkspaceSummaries();
      std::cout << "[";
      for (size_t i = 0; i < summaries.size(); ++i) {
        if (i > 0) {
          std::cout << ",";
        }
        const auto& s = summaries[i];
        std::cout << "{"
                  << "\"id\":" << EscapeJson(s.id)
                  << ",\"name\":" << EscapeJson(s.name)
                  << ",\"icon_id\":" << EscapeJson(s.icon_id)
                  << ",\"accent_id\":" << EscapeJson(s.accent_id)
                  << ",\"accent_hex\":" << EscapeJson(s.accent_hex)
                  << ",\"tab_count\":" << s.tab_count
                  << ",\"unpinned_tab_count\":" << s.unpinned_tab_count
                  << ",\"pinned_tab_count\":" << s.pinned_tab_count
                  << ",\"display_index\":" << s.display_index
                  << ",\"is_active\":" << (s.is_active ? "true" : "false")
                  << ",\"is_default\":" << (s.is_default ? "true" : "false")
                  << "}";
      }
      std::cout << "]\n";
    } else if (op == "MAYBE_FLUSH") {
      int64_t now_ms = 0;
      in >> now_ms;
      const ws::StoreIoStatus st = coord.MaybeFlushDebouncedSave(now_ms);
      std::cout << "{"
                << "\"io_status\":" << EscapeJson(IoStatusName(st))
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"completed_save_count\":" << coord.completed_save_count()
                << ",\"next_save_due_ms\":" << coord.next_save_due_ms()
                << "}\n";
    } else if (op == "FLUSH_NOW") {
      const ws::StoreIoStatus st = coord.FlushNow();
      std::cout << "{"
                << "\"io_status\":" << EscapeJson(IoStatusName(st))
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"completed_save_count\":" << coord.completed_save_count()
                << "}\n";
    } else if (op == "STATUS") {
      std::string err;
      const bool inv = coord.CheckInvariants(&err);
      std::cout << "{"
                << "\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"has_pending_save\":"
                << (coord.has_pending_save() ? "true" : "false")
                << ",\"revision\":" << coord.revision()
                << ",\"completed_save_count\":" << coord.completed_save_count()
                << ",\"next_save_due_ms\":" << coord.next_save_due_ms()
                << ",\"active_workspace_id\":"
                << EscapeJson(coord.active_workspace_id())
                << ",\"total_tabs\":" << coord.model().TotalTabCount()
                << ",\"archived_count\":"
                << coord.model().archived_tabs().size()
                << ",\"invariants_ok\":" << (inv ? "true" : "false")
                << ",\"invariant_error\":" << EscapeJson(err) << "}\n";
    } else if (op == "DUMP") {
      std::cout << ToHexStr(ws::SerializeWorkspaceState(coord.model())) << "\n";
    } else {
      std::cout << "{\"error\":\"unknown_op\"}\n";
    }
  }
  return 0;
}
