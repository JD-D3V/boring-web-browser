// Standalone C++20 two-device simulation probe exercising the real production
// FolderSyncEngine (folder_sync_service.cc), encrypted envelope
// (folder_sync_crypto.cc), and CRDT merge engine (folder_sync_merge.cc).
// See test_folder_sync_service.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"
#include "components/boring/folder_copy/folder_sync_service.h"

namespace fc = boring::folder_copy;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::vector<uint8_t> FromHex(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::string FromHexStr(std::string_view hex) {
  const auto bytes = FromHex(hex);
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string ToHex(std::span<const uint8_t> bytes) {
  if (bytes.empty()) {
    return "-";
  }
  std::string out;
  out.reserve(bytes.size() * 2);
  char buf[3];
  for (uint8_t b : bytes) {
    std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(b));
    out.append(buf, 2);
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  return ToHex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(s.data()), s.size()));
}

void AppendJsonStr(std::string_view s, std::string* out) {
  out->push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out->append("\\\"");
        break;
      case '\\':
        out->append("\\\\");
        break;
      case '\n':
        out->append("\\n");
        break;
      case '\r':
        out->append("\\r");
        break;
      case '\t':
        out->append("\\t");
        break;
      default:
        if (c < 0x20) {
          char buf[7];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out->append(buf);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
}

std::string StatusToJson(const fc::SyncStatus& s) {
  std::string out;
  out.reserve(512);
  out.append("{\"state\":");
  AppendJsonStr(fc::SyncStateToString(s.state), &out);
  out.append(",\"message\":");
  AppendJsonStr(s.message, &out);
  out.append(",\"ok\":");
  out.append(s.ok() ? "true" : "false");
  out.append(",\"remote_changed_local\":");
  out.append(s.remote_changed_local ? "true" : "false");
  out.append(",\"wrote_remote_vault\":");
  out.append(s.wrote_remote_vault ? "true" : "false");
  out.append(",\"recovered_from_backup\":");
  out.append(s.recovered_from_backup ? "true" : "false");
  out.append(",\"wipe_guard_triggered\":");
  out.append(s.wipe_guard_triggered ? "true" : "false");
  out.append(",\"conflicts_resolved\":");
  out.append(std::to_string(s.conflicts_resolved));
  out.append(",\"tombstones_applied\":");
  out.append(std::to_string(s.tombstones_applied));
  out.append(",\"merged_items\":");
  out.append(std::to_string(s.merged_items));
  out.append(",\"concurrent_retries\":");
  out.append(std::to_string(s.concurrent_retries));
  out.append(",\"local_live_bookmarks\":");
  out.append(std::to_string(s.local_live_bookmarks));
  out.append(",\"merged_live_bookmarks\":");
  out.append(std::to_string(s.merged_live_bookmarks));
  out.append(",\"local_live_settings\":");
  out.append(std::to_string(s.local_live_settings));
  out.append(",\"merged_live_settings\":");
  out.append(std::to_string(s.merged_live_settings));
  out.append(",\"local_live_rules\":");
  out.append(std::to_string(s.local_live_rules));
  out.append(",\"merged_live_rules\":");
  out.append(std::to_string(s.merged_live_rules));
  out.append(",\"local_live_device_tab_sets\":");
  out.append(std::to_string(s.local_live_device_tab_sets));
  out.append(",\"merged_live_device_tab_sets\":");
  out.append(std::to_string(s.merged_live_device_tab_sets));
  out.append(",\"remote_device_count\":");
  out.append(std::to_string(s.remote_device_count));
  out.append(",\"remote_open_tab_count\":");
  out.append(std::to_string(s.remote_open_tab_count));
  out.append(",\"audit\":{\"device_id\":");
  AppendJsonStr(s.audit.device_id, &out);
  out.append(",\"last_sync_time_ms\":");
  out.append(std::to_string(s.audit.last_sync_time_ms));
  out.append(",\"last_remote_hash\":");
  AppendJsonStr(s.audit.last_remote_hash, &out);
  out.append(",\"sync_count\":");
  out.append(std::to_string(s.audit.sync_count));
  out.append(",\"last_conflicts_resolved\":");
  out.append(std::to_string(s.audit.last_conflicts_resolved));
  out.append(",\"total_conflicts_resolved\":");
  out.append(std::to_string(s.audit.total_conflicts_resolved));
  out.append(",\"last_tombstones_applied\":");
  out.append(std::to_string(s.audit.last_tombstones_applied));
  out.append(",\"total_tombstones_applied\":");
  out.append(std::to_string(s.audit.total_tombstones_applied));
  out.append(",\"last_merged_items\":");
  out.append(std::to_string(s.audit.last_merged_items));
  out.append(",\"backup_recovery_count\":");
  out.append(std::to_string(s.audit.backup_recovery_count));
  out.append(",\"concurrent_retry_count\":");
  out.append(std::to_string(s.audit.concurrent_retry_count));
  out.append("}}");
  return out;
}

std::string RemoteTabsToJson(const std::vector<fc::DeviceTabSet>& devices) {
  std::string out;
  out.push_back('[');
  for (size_t i = 0; i < devices.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const fc::DeviceTabSet& d = devices[i];
    out.append("{\"device_id\":");
    AppendJsonStr(d.device_id, &out);
    out.append(",\"device_label\":");
    AppendJsonStr(d.device_label, &out);
    out.append(",\"updated_at_ms\":");
    out.append(std::to_string(d.updated_at_ms));
    out.append(",\"tabs\":[");
    for (size_t j = 0; j < d.tabs.size(); ++j) {
      if (j > 0) {
        out.push_back(',');
      }
      const fc::SyncOpenTab& t = d.tabs[j];
      out.append("{\"url\":");
      AppendJsonStr(t.url, &out);
      out.append(",\"title\":");
      AppendJsonStr(t.title, &out);
      out.append(",\"pinned\":");
      out.append(t.pinned ? "true" : "false");
      out.append(",\"workspace_id\":");
      AppendJsonStr(t.workspace_id, &out);
      out.append(",\"workspace_name\":");
      AppendJsonStr(t.workspace_name, &out);
      out.push_back('}');
    }
    out.append("]}");
  }
  out.push_back(']');
  return out;
}

struct DeviceSlot {
  int64_t clock_ms = 1000;
  std::unique_ptr<fc::FolderSyncEngine> engine;
};

}  // namespace

int main() {
  std::map<std::string, std::unique_ptr<DeviceSlot>> devices;

  auto get = [&](const std::string& name) -> DeviceSlot* {
    auto it = devices.find(name);
    return it == devices.end() ? nullptr : it->second.get();
  };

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

    if (op == "CREATE") {
      std::string name, state_path_hex;
      uint32_t iters = 1000;
      size_t min_live = 5;
      double max_drop = 0.50;
      size_t max_retries = fc::kDefaultMaxConflictRetries;
      in >> name >> iters >> state_path_hex >> min_live >> max_drop >>
          max_retries;
      auto slot = std::make_unique<DeviceSlot>();
      DeviceSlot* raw = slot.get();
      fc::FolderSyncOptions opts;
      opts.encrypt_options.pbkdf2_iterations = iters;
      opts.merge_options.min_live_items_for_wipe_guard = min_live;
      opts.merge_options.max_drop_ratio = max_drop;
      opts.max_conflict_retries = max_retries;
      opts.local_state_path_utf8 = FromHexStr(state_path_hex);
      opts.clock_ms = [raw]() { return raw->clock_ms; };
      slot->engine = std::make_unique<fc::FolderSyncEngine>(std::move(opts));
      const std::string dev_id = slot->engine->device_id();
      devices[name] = std::move(slot);
      std::cout << "OK " << ToHexStr(dev_id) << "\n";
    } else if (op == "CREATE_EX") {
      std::string name, state_path_hex;
      uint32_t iters = 1000;
      size_t min_live = 5;
      double max_drop = 0.50;
      size_t max_retries = fc::kDefaultMaxConflictRetries;
      int64_t expiry_ms = fc::kDefaultDeviceTabsExpiryMs;
      in >> name >> iters >> state_path_hex >> min_live >> max_drop >>
          max_retries >> expiry_ms;
      auto slot = std::make_unique<DeviceSlot>();
      DeviceSlot* raw = slot.get();
      fc::FolderSyncOptions opts;
      opts.encrypt_options.pbkdf2_iterations = iters;
      opts.merge_options.min_live_items_for_wipe_guard = min_live;
      opts.merge_options.max_drop_ratio = max_drop;
      opts.max_conflict_retries = max_retries;
      opts.device_tabs_expiry_ms = expiry_ms;
      opts.local_state_path_utf8 = FromHexStr(state_path_hex);
      opts.clock_ms = [raw]() { return raw->clock_ms; };
      slot->engine = std::make_unique<fc::FolderSyncEngine>(std::move(opts));
      const std::string dev_id = slot->engine->device_id();
      devices[name] = std::move(slot);
      std::cout << "OK " << ToHexStr(dev_id) << "\n";
    } else if (op == "SET_CLOCK") {
      std::string name;
      int64_t ts = 0;
      in >> name >> ts;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      d->clock_ms = ts;
      std::cout << "OK\n";
    } else if (op == "SET_DEVICE_ID") {
      std::string name, id_hex;
      in >> name >> id_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      d->engine->SetDeviceIdForTesting(FromHexStr(id_hex));
      std::cout << "OK " << ToHexStr(d->engine->device_id()) << "\n";
    } else if (op == "GET_DEVICE_ID") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << "OK " << ToHexStr(d->engine->device_id()) << "\n";
    } else if (op == "SET_FOLDER") {
      std::string name, dir_hex;
      in >> name >> dir_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      d->engine->SetSyncFolder(FromHexStr(dir_hex));
      std::cout << StatusToJson(d->engine->last_status()) << "\n";
    } else if (op == "SET_PASS") {
      std::string name, pass_hex;
      in >> name >> pass_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      const bool ok = d->engine->SetPassphrase(FromHexStr(pass_hex));
      std::cout << (ok ? "OK " : "ERR ")
                << StatusToJson(d->engine->last_status()) << "\n";
    } else if (op == "LOCK") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      d->engine->Lock();
      std::cout << StatusToJson(d->engine->last_status()) << "\n";
    } else if (op == "IS_UNLOCKED") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->IsUnlocked() ? "1" : "0") << "\n";
    } else if (op == "UPSERT_BM") {
      std::string name, id_hex, url_hex, title_hex, folder_hex;
      int64_t pos = 0;
      in >> name >> id_hex >> url_hex >> title_hex >> folder_hex >> pos;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      const bool ok = d->engine->UpsertBookmark(
          FromHexStr(id_hex), FromHexStr(url_hex), FromHexStr(title_hex),
          FromHexStr(folder_hex), pos);
      std::cout << (ok ? "OK" : "ERR") << "\n";
    } else if (op == "DELETE_BM") {
      std::string name, id_hex;
      in >> name >> id_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->DeleteBookmark(FromHexStr(id_hex)) ? "OK" : "ERR")
                << "\n";
    } else if (op == "UPSERT_SETTING") {
      std::string name, key_hex, val_hex;
      in >> name >> key_hex >> val_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->UpsertSetting(FromHexStr(key_hex),
                                             FromHexStr(val_hex))
                        ? "OK"
                        : "ERR")
                << "\n";
    } else if (op == "DELETE_SETTING") {
      std::string name, key_hex;
      in >> name >> key_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->DeleteSetting(FromHexStr(key_hex)) ? "OK"
                                                                   : "ERR")
                << "\n";
    } else if (op == "UPSERT_RULE") {
      std::string name, id_hex, rule_hex;
      in >> name >> id_hex >> rule_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->UpsertCustomRule(FromHexStr(id_hex),
                                                FromHexStr(rule_hex))
                        ? "OK"
                        : "ERR")
                << "\n";
    } else if (op == "DELETE_RULE") {
      std::string name, id_hex;
      in >> name >> id_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->DeleteCustomRule(FromHexStr(id_hex)) ? "OK"
                                                                    : "ERR")
                << "\n";
    } else if (op == "SET_OPEN_TABS") {
      std::string name, label_hex;
      size_t count = 0;
      in >> name >> label_hex >> count;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::vector<fc::SyncOpenTab> tabs;
      tabs.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        std::string url_hex, title_hex, ws_id_hex, ws_name_hex;
        int pinned = 0;
        int otr = 0;
        in >> url_hex >> title_hex >> pinned >> ws_id_hex >> ws_name_hex >> otr;
        fc::SyncOpenTab t;
        t.url = FromHexStr(url_hex);
        t.title = FromHexStr(title_hex);
        t.pinned = pinned != 0;
        t.workspace_id = FromHexStr(ws_id_hex);
        t.workspace_name = FromHexStr(ws_name_hex);
        t.off_the_record = otr != 0;
        tabs.push_back(std::move(t));
      }
      const bool ok =
          d->engine->SetLocalOpenTabs(tabs, FromHexStr(label_hex));
      std::cout << (ok ? "OK" : "ERR") << "\n";
    } else if (op == "CLEAR_OPEN_TABS") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << (d->engine->ClearLocalOpenTabs() ? "OK" : "ERR") << "\n";
    } else if (op == "GET_REMOTE_TABS") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << ToHexStr(RemoteTabsToJson(d->engine->GetRemoteDeviceTabs()))
                << "\n";
    } else if (op == "PRUNE_EXPIRED_TABS") {
      std::string name;
      int64_t cutoff = 0;
      int preserve_local = 1;
      in >> name >> cutoff >> preserve_local;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << d->engine->PruneExpiredDeviceTabSets(cutoff,
                                                        preserve_local != 0)
                << "\n";
    } else if (op == "PRUNE") {
      std::string name;
      int64_t cutoff = 0;
      in >> name >> cutoff;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << d->engine->PruneOldTombstones(cutoff) << "\n";
    } else if (op == "SYNC") {
      std::string name;
      int force_wipe = 0;
      in >> name >> force_wipe;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      const fc::SyncStatus s = d->engine->SyncNow(force_wipe != 0);
      std::cout << StatusToJson(s) << "\n";
    } else if (op == "ROTATE") {
      std::string name, new_pass_hex;
      in >> name >> new_pass_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      const fc::SyncStatus s =
          d->engine->RotatePassphrase(FromHexStr(new_pass_hex));
      std::cout << StatusToJson(s) << "\n";
    } else if (op == "ROTATE2") {
      std::string name, cur_pass_hex, new_pass_hex;
      in >> name >> cur_pass_hex >> new_pass_hex;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      const fc::SyncStatus s = d->engine->RotatePassphrase(
          FromHexStr(cur_pass_hex), FromHexStr(new_pass_hex));
      std::cout << StatusToJson(s) << "\n";
    } else if (op == "GET_DOC") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << ToHexStr(fc::SerializeSnapshot(d->engine->local_document()))
                << "\n";
    } else if (op == "GET_STATUS") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      std::cout << StatusToJson(d->engine->last_status()) << "\n";
    } else if (op == "ARM_MID_WRITE_RACE") {
      std::string victim_name, intruder_name, bm_id_hex, bm_url_hex,
          bm_title_hex;
      size_t times = 1;
      in >> victim_name >> intruder_name >> times >> bm_id_hex >> bm_url_hex >>
          bm_title_hex;
      DeviceSlot* victim = get(victim_name);
      DeviceSlot* intruder = get(intruder_name);
      if (!victim || !intruder) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      const std::string bm_id = FromHexStr(bm_id_hex);
      const std::string bm_url = FromHexStr(bm_url_hex);
      const std::string bm_title = FromHexStr(bm_title_hex);
      victim->engine->SetBeforeWriteHookForTesting(
          [intruder, times, bm_id, bm_url, bm_title](size_t attempt) {
            if (attempt < times) {
              intruder->clock_ms += 10;
              const std::string suffix =
                  times > 1 ? ("-" + std::to_string(attempt)) : "";
              intruder->engine->UpsertBookmark(
                  bm_id + suffix, bm_url, bm_title + suffix, "bar",
                  static_cast<int64_t>(attempt));
              intruder->engine->SyncNow(false);
            }
          });
      std::cout << "OK\n";
    } else if (op == "CLEAR_HOOK") {
      std::string name;
      in >> name;
      DeviceSlot* d = get(name);
      if (!d) {
        std::cout << "NO_DEVICE\n";
        continue;
      }
      d->engine->SetBeforeWriteHookForTesting({});
      std::cout << "OK\n";
    } else if (op == "WRITE_RAW_ENCRYPTED_PAYLOAD") {
      std::string path_hex, pass_hex, plain_hex;
      uint32_t iters = 1000;
      in >> path_hex >> iters >> pass_hex >> plain_hex;
      fc::EncryptOptions opts;
      opts.pbkdf2_iterations = iters;
      const auto err = fc::WriteEncryptedSnapshotFile(
          FromHexStr(path_hex), FromHexStr(plain_hex), FromHexStr(pass_hex),
          opts, fc::kSyncVaultContextAad);
      std::cout << (err == fc::CryptoError::kOk ? "OK" : "ERR") << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
