// Standalone C++20 probe exercising the real production Cookie Containers
// model (container_model.cc), deterministic JSON persistence + recovery store
// (container_store.cc), and strict partition-name builder / URL router
// (container_partition_router.cc with BORING_CONTAINERS_STANDALONE).
// See boring-core/tools/tests/test_containers.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_partition_router.h"
#include "components/boring/containers/container_store.h"

namespace ctr = boring::containers;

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

std::string JoinStrings(const std::vector<std::string>& items) {
  if (items.empty()) {
    return "-";
  }
  std::string out;
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.append(items[i]);
  }
  return out;
}

std::string JoinTabIds(const std::vector<ctr::TabId>& ids) {
  if (ids.empty()) {
    return "-";
  }
  std::string out;
  for (size_t i = 0; i < ids.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.append(std::to_string(ids[i]));
  }
  return out;
}

const char* StatusName(ctr::ContainerStatus s) {
  switch (s) {
    case ctr::ContainerStatus::kOk:
      return "ok";
    case ctr::ContainerStatus::kNotFound:
      return "not_found";
    case ctr::ContainerStatus::kAlreadyExists:
      return "already_exists";
    case ctr::ContainerStatus::kInvalidName:
      return "invalid_name";
    case ctr::ContainerStatus::kInvalidId:
      return "invalid_id";
    case ctr::ContainerStatus::kInvalidIcon:
      return "invalid_icon";
    case ctr::ContainerStatus::kInvalidAccent:
      return "invalid_accent";
    case ctr::ContainerStatus::kInvalidHost:
      return "invalid_host";
    case ctr::ContainerStatus::kInvalidTabId:
      return "invalid_tab_id";
    case ctr::ContainerStatus::kCannotDeleteDefault:
      return "cannot_delete_default";
    case ctr::ContainerStatus::kLimitReached:
      return "limit_reached";
    case ctr::ContainerStatus::kInvalidProxy:
      return "invalid_proxy";
  }
  return "unknown";
}

const char* ParseStatusName(ctr::StoreParseStatus s) {
  switch (s) {
    case ctr::StoreParseStatus::kOk:
      return "ok";
    case ctr::StoreParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case ctr::StoreParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case ctr::StoreParseStatus::kFallbackToDefault:
      return "fallback_to_default";
  }
  return "unknown";
}

const char* IoStatusName(ctr::StoreIoStatus s) {
  switch (s) {
    case ctr::StoreIoStatus::kOk:
      return "ok";
    case ctr::StoreIoStatus::kNotFound:
      return "not_found";
    case ctr::StoreIoStatus::kRecoveredPartial:
      return "recovered_partial";
    case ctr::StoreIoStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case ctr::StoreIoStatus::kFallbackToDefault:
      return "fallback_to_default";
    case ctr::StoreIoStatus::kIoError:
      return "io_error";
  }
  return "unknown";
}

void PrintPartitionDescriptor(const ctr::PartitionDescriptor& d) {
  std::cout << (d.is_default ? 1 : 0) << " "
            << (d.partition_domain.empty() ? "-" : d.partition_domain) << " "
            << (d.partition_name.empty() ? "-" : d.partition_name) << " "
            << (d.container_id.empty() ? "-" : d.container_id) << " "
            << (d.matched_rule ? 1 : 0) << " "
            << (d.matched_rule_host.empty() ? "-" : d.matched_rule_host)
            << "\n";
}

}  // namespace

int main() {
  ctr::ContainerModel model;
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
      model = ctr::ContainerModel();
      std::cout << "ok " << model.containers().size() << "\n";
    } else if (op == "PRESETS") {
      int64_t now_ms = 0;
      in >> now_ms;
      model = ctr::ContainerModel::CreateWithDefaultPresets(now_ms);
      std::cout << "ok " << model.containers().size() << "\n";
    } else if (op == "CREATE") {
      std::string name_hex, icon, accent, req_id;
      int64_t now_ms = 0;
      in >> name_hex >> icon >> accent >> now_ms >> req_id;
      const auto res = model.CreateContainer(
          FromHexStr(name_hex),
          icon == "-" ? std::string_view() : std::string_view(icon),
          accent == "-" ? std::string_view() : std::string_view(accent), now_ms,
          req_id == "-" ? std::string_view() : std::string_view(req_id));
      std::cout << StatusName(res.status) << " "
                << (res.container_id.empty() ? "-" : res.container_id) << "\n";
    } else if (op == "RENAME") {
      std::string cid, name_hex;
      int64_t now_ms = 0;
      in >> cid >> name_hex >> now_ms;
      std::cout << StatusName(
                       model.RenameContainer(cid, FromHexStr(name_hex), now_ms))
                << "\n";
    } else if (op == "APPEARANCE") {
      std::string cid, icon, accent;
      int64_t now_ms = 0;
      in >> cid >> icon >> accent >> now_ms;
      std::cout << StatusName(model.UpdateContainerAppearance(
                       cid,
                       icon == "-" ? std::string_view()
                                   : std::string_view(icon),
                       accent == "-" ? std::string_view()
                                     : std::string_view(accent),
                       now_ms))
                << "\n";
    } else if (op == "UPDATE") {
      std::string cid, name_hex, icon, accent;
      int64_t now_ms = 0;
      in >> cid >> name_hex >> icon >> accent >> now_ms;
      std::cout << StatusName(model.UpdateContainer(
                       cid, FromHexStr(name_hex),
                       icon == "-" ? std::string_view()
                                   : std::string_view(icon),
                       accent == "-" ? std::string_view()
                                     : std::string_view(accent),
                       now_ms))
                << "\n";
    } else if (op == "REORDER") {
      std::string cid;
      size_t idx = 0;
      in >> cid >> idx;
      std::cout << StatusName(model.ReorderContainer(cid, idx)) << "\n";
    } else if (op == "DELETE") {
      std::string cid;
      in >> cid;
      const auto res = model.DeleteContainer(cid);
      std::cout << StatusName(res.status) << " "
                << (res.deleted_container_id.empty() ? "-"
                                                     : res.deleted_container_id)
                << " "
                << (res.partition_id_to_clear.empty()
                        ? "-"
                        : res.partition_id_to_clear)
                << " " << (res.requires_partition_clear ? 1 : 0) << " "
                << res.rules_removed << " "
                << JoinStrings(res.removed_rule_hosts) << " "
                << JoinTabIds(res.affected_tab_ids) << " "
                << (res.fallback_container_id.empty()
                        ? "-"
                        : res.fallback_container_id)
                << "\n";
    } else if (op == "SET_RULE") {
      std::string host_hex, cid;
      int include_subdomains = 1;
      int64_t now_ms = 0;
      in >> host_hex >> cid >> include_subdomains >> now_ms;
      std::cout << StatusName(model.SetSiteRule(FromHexStr(host_hex), cid,
                                                include_subdomains != 0,
                                                now_ms))
                << "\n";
    } else if (op == "REMOVE_RULE") {
      std::string host_hex;
      in >> host_hex;
      std::cout << StatusName(model.RemoveSiteRule(FromHexStr(host_hex)))
                << "\n";
    } else if (op == "NORM_HOST") {
      std::string host_hex;
      in >> host_hex;
      const auto norm = ctr::NormalizeAndValidateRuleHost(FromHexStr(host_hex));
      if (norm.has_value()) {
        std::cout << "valid " << *norm << "\n";
      } else {
        std::cout << "invalid -\n";
      }
    } else if (op == "MATCH_HOST") {
      std::string host_hex;
      in >> host_hex;
      const auto m = model.MatchSiteRule(FromHexStr(host_hex));
      std::cout << m.container_id << " " << (m.matched_rule ? 1 : 0) << " "
                << (m.matched_rule_host.empty() ? "-" : m.matched_rule_host)
                << " " << (m.exact_match ? 1 : 0) << "\n";
    } else if (op == "ASSIGN_TAB") {
      uint64_t tab_id = 0;
      std::string cid;
      in >> tab_id >> cid;
      std::cout << StatusName(model.AssignTabToContainer(tab_id, cid)) << "\n";
    } else if (op == "REMOVE_TAB") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << StatusName(model.RemoveTab(tab_id)) << "\n";
    } else if (op == "TAB_OWNER") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << model.ContainerIdForTab(tab_id) << "\n";
    } else if (op == "SANITIZE_PART") {
      std::string raw_hex;
      in >> raw_hex;
      const std::string sanitized =
          ctr::SanitizePartitionId(FromHexStr(raw_hex));
      std::cout << (sanitized.empty() ? "-" : sanitized) << " "
                << (ctr::IsValidPartitionId(sanitized) ? 1 : 0) << "\n";
    } else if (op == "RESERVED_DOMAIN") {
      std::string domain_hex;
      in >> domain_hex;
      std::cout << (ctr::IsReservedChromiumPartitionDomain(
                        FromHexStr(domain_hex))
                        ? 1
                        : 0)
                << "\n";
    } else if (op == "BUILD_PART") {
      std::string cid_hex;
      in >> cid_hex;
      PrintPartitionDescriptor(
          ctr::BuildPartitionDescriptor(FromHexStr(cid_hex)));
    } else if (op == "BUILD_MODEL_PART") {
      std::string cid_hex;
      in >> cid_hex;
      PrintPartitionDescriptor(
          ctr::BuildPartitionDescriptorForContainer(model, FromHexStr(cid_hex)));
    } else if (op == "ROUTE_URL") {
      std::string url_hex, cur_cid;
      in >> url_hex >> cur_cid;
      PrintPartitionDescriptor(ctr::ResolvePartitionDescriptorForUrlString(
          model, FromHexStr(url_hex),
          cur_cid == "-" ? std::string_view() : std::string_view(cur_cid)));
    } else if (op == "PROFILE_PATH") {
      std::string dir_hex;
      in >> dir_hex;
      std::cout << ToHexStr(ctr::ProfileStorePathUtf8(FromHexStr(dir_hex)))
                << "\n";
    } else if (op == "CHECK") {
      std::string err;
      const bool ok = model.CheckInvariants(&err);
      std::cout << (ok ? "OK" : ("FAIL " + ToHexStr(err))) << "\n";
    } else if (op == "DUMP") {
      std::cout << ToHexStr(ctr::SerializeContainerState(model)) << "\n";
    } else if (op == "PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto parsed = ctr::ParseContainerState(FromHexStr(json_hex));
      model = parsed.model;
      std::string err;
      const bool inv = model.CheckInvariants(&err);
      std::cout << ParseStatusName(parsed.status) << " "
                << parsed.parsed_schema_version << " "
                << parsed.repaired_entries << " " << parsed.dropped_entries
                << " " << (parsed.can_safely_overwrite() ? 1 : 0) << " "
                << (inv ? 1 : 0) << " "
                << ToHexStr(ctr::SerializeContainerState(model)) << "\n";
    } else if (op == "SAVE_FILE") {
      std::string path_hex;
      int can_overwrite = 1;
      in >> path_hex >> can_overwrite;
      std::cout << IoStatusName(ctr::SaveContainerStoreFile(
                       FromHexStr(path_hex), model, can_overwrite != 0))
                << "\n";
    } else if (op == "LOAD_FILE") {
      std::string path_hex;
      int quarantine = 1;
      int seed_presets = 1;
      int64_t now_ms = 0;
      in >> path_hex >> quarantine >> seed_presets >> now_ms;
      ctr::LoadOptions opts;
      opts.quarantine_corrupt_file = quarantine != 0;
      opts.seed_default_presets_if_missing = seed_presets != 0;
      opts.now_ms = now_ms;
      const auto res = ctr::LoadContainerStoreFile(FromHexStr(path_hex), opts);
      model = res.model;
      std::string err;
      const bool inv = model.CheckInvariants(&err);
      std::cout << IoStatusName(res.status) << " "
                << res.parsed_schema_version << " " << res.repaired_entries
                << " " << res.dropped_entries << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " " << (inv ? 1 : 0)
                << " " << ToHexStr(res.backup_path) << " "
                << ToHexStr(ctr::SerializeContainerState(model)) << "\n";
    } else if (op == "ACCENT_HEX") {
      std::string accent_id;
      in >> accent_id;
      std::cout << ctr::AccentHexColor(accent_id) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
