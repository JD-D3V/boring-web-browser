// Copyright 2026 boring. BSD style license.
//
// Standalone C++20 probe exercising the real production CommandPaletteModel
// (components/boring/command_palette/command_palette_model.cc).
// See tools/tests/test_command_palette.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/command_palette/command_palette_model.h"

namespace cp = boring::command_palette;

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

const char* ScopeName(cp::FilterScope scope) {
  switch (scope) {
    case cp::FilterScope::kAll:
      return "all";
    case cp::FilterScope::kActions:
      return "actions";
    case cp::FilterScope::kTabs:
      return "tabs";
    case cp::FilterScope::kWorkspacesAndContainers:
      return "workspaces_and_containers";
    case cp::FilterScope::kBookmarks:
      return "bookmarks";
  }
  return "all";
}

cp::ItemKind ParseItemKind(std::string_view token) {
  if (token == "open_tab") {
    return cp::ItemKind::kOpenTab;
  }
  if (token == "earlier_tab") {
    return cp::ItemKind::kEarlierTab;
  }
  if (token == "bookmark") {
    return cp::ItemKind::kBookmark;
  }
  if (token == "workspace_switch") {
    return cp::ItemKind::kWorkspaceSwitch;
  }
  if (token == "workspace_move_tab") {
    return cp::ItemKind::kWorkspaceMoveTab;
  }
  if (token == "container_open") {
    return cp::ItemKind::kContainerOpen;
  }
  if (token == "container_clear_cookies") {
    return cp::ItemKind::kContainerClearCookies;
  }
  return cp::ItemKind::kQuickAction;
}

cp::BuiltinActionId ParseActionId(std::string_view token) {
  for (const cp::BuiltinActionSpec& spec : cp::BuiltinActionCatalog()) {
    if (cp::BuiltinActionIdToString(spec.action_id) == token) {
      return spec.action_id;
    }
  }
  return cp::BuiltinActionId::kNone;
}

std::string IndicesJson(const std::vector<size_t>& indices) {
  std::ostringstream os;
  os << "[";
  for (size_t i = 0; i < indices.size(); ++i) {
    if (i > 0) {
      os << ",";
    }
    os << indices[i];
  }
  os << "]";
  return os.str();
}

std::string ParsedQueryJson(const cp::ParsedQuery& pq) {
  std::string prefix_str;
  if (pq.prefix_char != '\0') {
    prefix_str.push_back(pq.prefix_char);
  }
  std::ostringstream os;
  os << "{"
     << "\"scope\":" << EscapeJson(ScopeName(pq.scope))
     << ",\"scope_label\":" << EscapeJson(cp::FilterScopeLabel(pq.scope))
     << ",\"prefix_char\":" << EscapeJson(prefix_str)
     << ",\"query\":" << EscapeJson(pq.query)
     << ",\"was_truncated\":" << (pq.was_truncated ? "true" : "false") << "}";
  return os.str();
}

}  // namespace

int main() {
  cp::CommandPaletteModel model;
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

    if (op == "CLEAR") {
      model.Clear();
      std::cout << "{\"ok\":true,\"size\":" << model.size() << "}\n";
    } else if (op == "ADD_BUILTINS") {
      model.AddBuiltInActions();
      std::cout << "{\"ok\":true,\"size\":" << model.size() << "}\n";
    } else if (op == "BUILTINS") {
      std::ostringstream os;
      os << "[";
      const auto catalog = cp::BuiltinActionCatalog();
      for (size_t i = 0; i < catalog.size(); ++i) {
        if (i > 0) {
          os << ",";
        }
        const cp::BuiltinActionSpec& s = catalog[i];
        os << "{"
           << "\"action_id\":"
           << EscapeJson(cp::BuiltinActionIdToString(s.action_id))
           << ",\"item_id\":" << EscapeJson(s.item_id)
           << ",\"title\":" << EscapeJson(s.title)
           << ",\"subtitle\":" << EscapeJson(s.subtitle)
           << ",\"keywords\":" << EscapeJson(s.keywords)
           << ",\"shortcut_hint\":" << EscapeJson(s.shortcut_hint) << "}";
      }
      os << "]\n";
      std::cout << os.str();
    } else if (op == "ADD_OPEN_TAB") {
      cp::OpenTabInput tab;
      int is_active = 0;
      int is_audible = 0;
      int is_muted = 0;
      std::string title_hex;
      std::string url_hex;
      in >> tab.tab_id >> tab.last_used_ms >> is_active >> is_audible >>
          is_muted >> title_hex >> url_hex;
      tab.is_active = (is_active != 0);
      tab.is_audible = (is_audible != 0);
      tab.is_muted = (is_muted != 0);
      tab.title = FromHexStr(title_hex);
      tab.url_or_host = FromHexStr(url_hex);
      const bool ok = model.AddOpenTab(tab);
      std::cout << "{\"ok\":" << (ok ? "true" : "false")
                << ",\"size\":" << model.size() << "}\n";
    } else if (op == "ADD_EARLIER_TAB") {
      cp::EarlierTabInput tab;
      std::string id_hex;
      std::string title_hex;
      std::string url_hex;
      in >> tab.last_used_ms >> id_hex >> title_hex >> url_hex;
      tab.earlier_id = FromHexStr(id_hex);
      tab.title = FromHexStr(title_hex);
      tab.url_or_host = FromHexStr(url_hex);
      const bool ok = model.AddEarlierTab(tab);
      std::cout << "{\"ok\":" << (ok ? "true" : "false")
                << ",\"size\":" << model.size() << "}\n";
    } else if (op == "ADD_BOOKMARK") {
      cp::BookmarkInput bm;
      std::string id_hex;
      std::string title_hex;
      std::string url_hex;
      std::string folder_hex;
      in >> bm.last_used_ms >> id_hex >> title_hex >> url_hex >> folder_hex;
      bm.bookmark_id = FromHexStr(id_hex);
      bm.title = FromHexStr(title_hex);
      bm.url_or_host = FromHexStr(url_hex);
      bm.folder_name = FromHexStr(folder_hex);
      const bool ok = model.AddBookmark(bm);
      std::cout << "{\"ok\":" << (ok ? "true" : "false")
                << ",\"size\":" << model.size() << "}\n";
    } else if (op == "ADD_WORKSPACE") {
      cp::WorkspaceInput ws;
      int is_active = 0;
      int has_movable = 1;
      std::string id_hex;
      std::string name_hex;
      in >> ws.tab_count >> ws.display_index >> ws.last_active_ms >>
          is_active >> has_movable >> id_hex >> name_hex;
      ws.is_active = (is_active != 0);
      ws.has_movable_tab = (has_movable != 0);
      ws.workspace_id = FromHexStr(id_hex);
      ws.name = FromHexStr(name_hex);
      const size_t added = model.AddWorkspace(ws);
      std::cout << "{\"added\":" << added << ",\"size\":" << model.size()
                << "}\n";
    } else if (op == "ADD_CONTAINER") {
      cp::ContainerInput c;
      int is_default = 0;
      std::string id_hex;
      std::string name_hex;
      in >> c.last_used_ms >> is_default >> id_hex >> name_hex;
      c.is_default = (is_default != 0);
      c.container_id = FromHexStr(id_hex);
      c.name = FromHexStr(name_hex);
      const size_t added = model.AddContainer(c);
      std::cout << "{\"added\":" << added << ",\"size\":" << model.size()
                << "}\n";
    } else if (op == "ADD_ITEM") {
      cp::PaletteItem item;
      std::string id_hex;
      std::string kind_str;
      std::string action_str;
      std::string target_hex;
      std::string title_hex;
      std::string sub_hex;
      std::string host_hex;
      std::string kw_hex;
      std::string sc_hex;
      in >> id_hex >> kind_str >> action_str >> item.tab_id >>
          item.last_used_ms >> target_hex >> title_hex >> sub_hex >> host_hex >>
          kw_hex >> sc_hex;
      item.id = FromHexStr(id_hex);
      item.kind = ParseItemKind(kind_str);
      item.action_id = ParseActionId(action_str);
      item.target_id = FromHexStr(target_hex);
      item.title = FromHexStr(title_hex);
      item.subtitle = FromHexStr(sub_hex);
      item.host = FromHexStr(host_hex);
      item.keywords = FromHexStr(kw_hex);
      item.shortcut_hint = FromHexStr(sc_hex);
      const bool ok = model.AddItem(std::move(item));
      std::cout << "{\"ok\":" << (ok ? "true" : "false")
                << ",\"size\":" << model.size() << "}\n";
    } else if (op == "RECORD_ACTIVATION") {
      std::string id_hex;
      int64_t now_ms = 0;
      in >> id_hex >> now_ms;
      const bool ok = model.RecordActivation(FromHexStr(id_hex), now_ms);
      std::cout << "{\"ok\":" << (ok ? "true" : "false") << "}\n";
    } else if (op == "PARSE_QUERY") {
      std::string q_hex;
      in >> q_hex;
      const cp::ParsedQuery pq = cp::ParseQuery(FromHexStr(q_hex));
      std::cout << ParsedQueryJson(pq) << "\n";
    } else if (op == "EXTRACT_HOST") {
      std::string raw_hex;
      in >> raw_hex;
      const std::string host = cp::ExtractSafeDisplayHost(FromHexStr(raw_hex));
      std::cout << "{\"host\":" << EscapeJson(host) << "}\n";
    } else if (op == "SANITIZE_TEXT") {
      size_t max_len = cp::kMaxTitleLength;
      std::string raw_hex;
      in >> max_len >> raw_hex;
      const std::string clean =
          cp::SanitizePaletteText(FromHexStr(raw_hex), max_len);
      std::cout << "{\"text\":" << EscapeJson(clean)
                << ",\"has_cred\":"
                << (cp::ContainsCredentialedUrl(clean) ? "true" : "false")
                << "}\n";
    } else if (op == "FUZZY") {
      std::string q_hex;
      std::string t_hex;
      in >> q_hex >> t_hex;
      const cp::FieldMatchResult m =
          cp::FuzzyMatchField(FromHexStr(q_hex), FromHexStr(t_hex));
      std::cout << "{"
                << "\"matched\":" << (m.matched ? "true" : "false")
                << ",\"score\":" << m.score
                << ",\"tier\":" << EscapeJson(cp::MatchTierToString(m.tier))
                << ",\"indices\":" << IndicesJson(m.matched_indices) << "}\n";
    } else if (op == "SEARCH") {
      size_t max_results = cp::kDefaultResultLimit;
      int64_t now_ms = 0;
      std::string q_hex;
      in >> max_results >> now_ms >> q_hex;
      cp::SearchOptions opts;
      opts.max_results = max_results;
      opts.now_ms = now_ms;
      const cp::SearchResponse resp = model.Search(FromHexStr(q_hex), opts);
      std::ostringstream os;
      os << "{"
         << "\"parsed\":" << ParsedQueryJson(resp.parsed_query)
         << ",\"total_matches\":" << resp.total_matches
         << ",\"total_indexed\":" << resp.total_indexed << ",\"results\":[";
      for (size_t i = 0; i < resp.results.size(); ++i) {
        if (i > 0) {
          os << ",";
        }
        const cp::SearchResult& r = resp.results[i];
        os << "{"
           << "\"id\":" << EscapeJson(r.item.id)
           << ",\"kind\":" << EscapeJson(cp::ItemKindToString(r.item.kind))
           << ",\"category\":" << EscapeJson(cp::CategoryLabel(r.item.kind))
           << ",\"action_id\":"
           << EscapeJson(cp::BuiltinActionIdToString(r.item.action_id))
           << ",\"tab_id\":" << r.item.tab_id
           << ",\"target_id\":" << EscapeJson(r.item.target_id)
           << ",\"title\":" << EscapeJson(r.item.title)
           << ",\"subtitle\":" << EscapeJson(r.item.subtitle)
           << ",\"host\":" << EscapeJson(r.item.host)
           << ",\"keywords\":" << EscapeJson(r.item.keywords)
           << ",\"shortcut_hint\":" << EscapeJson(r.item.shortcut_hint)
           << ",\"last_used_ms\":" << r.item.last_used_ms
           << ",\"score\":" << r.score
           << ",\"match_tier\":"
           << EscapeJson(cp::MatchTierToString(r.match_tier))
           << ",\"matched_title_indices\":"
           << IndicesJson(r.matched_title_indices) << "}";
      }
      os << "]}\n";
      std::cout << os.str();
    } else if (op == "INVARIANTS") {
      std::string err;
      const bool ok = model.CheckInvariants(&err);
      std::cout << "{\"ok\":" << (ok ? "true" : "false")
                << ",\"error\":" << EscapeJson(err)
                << ",\"size\":" << model.size() << "}\n";
    } else {
      std::cout << "{\"error\":\"unknown_op\"}\n";
    }
  }
  return 0;
}
