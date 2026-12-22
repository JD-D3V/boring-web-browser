// Standalone C++20 probe exercising the real production Crash-Safe Session
// Recovery & Crash-Loop Guard sources:
//   - components/boring/session_guard/session_snapshot.cc
//   - components/boring/session_guard/session_recovery_store.cc
// See boring-core/tools/tests/test_session_guard.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/session_guard/session_recovery_store.h"
#include "components/boring/session_guard/session_snapshot.h"

namespace sg = boring::session_guard;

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

std::string JoinHexList(const std::vector<std::string>& items) {
  if (items.empty()) {
    return "-";
  }
  std::string out;
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    out.append(ToHexStr(items[i]));
  }
  return out;
}

const char* ParseStatusName(sg::SnapshotParseStatus s) {
  switch (s) {
    case sg::SnapshotParseStatus::kOk:
      return "ok";
    case sg::SnapshotParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case sg::SnapshotParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case sg::SnapshotParseStatus::kCorrupt:
      return "corrupt";
  }
  return "unknown";
}

const char* IoStatusName(sg::RecoveryIoStatus s) {
  switch (s) {
    case sg::RecoveryIoStatus::kOk:
      return "ok";
    case sg::RecoveryIoStatus::kNotFound:
      return "not_found";
    case sg::RecoveryIoStatus::kRecoveredPartial:
      return "recovered_partial";
    case sg::RecoveryIoStatus::kRecoveredFromPrevious:
      return "recovered_from_previous";
    case sg::RecoveryIoStatus::kRecoveredPartialFromPrevious:
      return "recovered_partial_from_previous";
    case sg::RecoveryIoStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case sg::RecoveryIoStatus::kCorrupt:
      return "corrupt";
    case sg::RecoveryIoStatus::kIoError:
      return "io_error";
  }
  return "unknown";
}

const char* SourceName(sg::RecoverySource s) {
  switch (s) {
    case sg::RecoverySource::kNone:
      return "none";
    case sg::RecoverySource::kPrimary:
      return "primary";
    case sg::RecoverySource::kPreviousBackup:
      return "previous_backup";
  }
  return "unknown";
}

const char* ActionName(sg::RecoveryAction a) {
  switch (a) {
    case sg::RecoveryAction::kCleanStart:
      return "clean_start";
    case sg::RecoveryAction::kAutoRestore:
      return "auto_restore";
    case sg::RecoveryAction::kOfferSafeRestorePicker:
      return "offer_safe_restore_picker";
  }
  return "unknown";
}

}  // namespace

int main() {
  sg::SessionSnapshot snap;
  sg::CrashLoopTracker tracker;
  sg::SessionRecoveryStore store("");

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

    if (op == "SANITIZE_URL") {
      std::string url_hex;
      in >> url_hex;
      bool creds = false;
      const auto clean = sg::SanitizeSessionUrl(FromHexStr(url_hex), &creds);
      if (clean.has_value()) {
        std::cout << "valid " << (creds ? 1 : 0) << " " << ToHexStr(*clean)
                  << "\n";
      } else {
        std::cout << "invalid " << (creds ? 1 : 0) << " -\n";
      }
    } else if (op == "CLEAN_TITLE") {
      std::string title_hex;
      size_t max_len = sg::kMaxTitleLength;
      in >> title_hex >> max_len;
      std::cout << ToHexStr(sg::CleanSessionTitle(FromHexStr(title_hex),
                                                  max_len))
                << "\n";
    } else if (op == "META_ID") {
      std::string id_hex;
      in >> id_hex;
      const std::string raw = FromHexStr(id_hex);
      std::cout << (sg::IsValidMetadataId(raw) ? 1 : 0) << " "
                << ToHexStr(sg::SanitizeMetadataId(raw)) << "\n";
    } else if (op == "SNAP_RESET") {
      uint64_t seq = 0;
      int64_t ts = 0;
      size_t active_win = 0;
      in >> seq >> ts >> active_win;
      snap = sg::SessionSnapshot();
      snap.snapshot_seq = seq;
      snap.captured_at_ms = ts;
      snap.active_window_index = active_win;
      std::cout << "ok\n";
    } else if (op == "SNAP_ADD_WIN") {
      uint64_t wid = 0;
      int is_incog = 0;
      std::string ws_hex;
      size_t active_tab = 0;
      in >> wid >> is_incog >> ws_hex >> active_tab;
      sg::SessionWindow w;
      w.window_id = wid;
      w.is_incognito = is_incog != 0;
      w.workspace_id = FromHexStr(ws_hex);
      w.active_tab_index = active_tab;
      snap.windows.push_back(std::move(w));
      std::cout << "ok " << snap.windows.size() << "\n";
    } else if (op == "SNAP_ADD_TAB") {
      size_t win_idx = 0;
      std::string url_hex, title_hex, grp_hex, ws_hex, ctr_hex;
      int pinned = 0;
      int64_t last_active = 0;
      in >> win_idx >> url_hex >> title_hex >> pinned >> grp_hex >> ws_hex >>
          ctr_hex >> last_active;
      if (win_idx >= snap.windows.size()) {
        std::cout << "oob\n";
      } else {
        sg::SessionTab t;
        t.url = FromHexStr(url_hex);
        t.title = FromHexStr(title_hex);
        t.pinned = pinned != 0;
        t.tab_group_id = FromHexStr(grp_hex);
        t.workspace_id = FromHexStr(ws_hex);
        t.container_id = FromHexStr(ctr_hex);
        t.last_active_ms = last_active;
        snap.windows[win_idx].tabs.push_back(std::move(t));
        std::cout << "ok " << snap.windows[win_idx].tabs.size() << "\n";
      }
    } else if (op == "SNAP_ADD_MANY_TABS") {
      size_t win_idx = 0;
      size_t count = 0;
      size_t pad_len = 0;
      in >> win_idx >> count >> pad_len;
      if (win_idx >= snap.windows.size()) {
        std::cout << "oob\n";
      } else {
        const std::string pad(pad_len, 'a');
        for (size_t i = 0; i < count; ++i) {
          sg::SessionTab t;
          t.url = "https://bulk.example.invalid/tab/" + std::to_string(i) +
                  "/" + pad;
          t.title = "Tab " + std::to_string(i);
          t.pinned = (i == 0);
          t.last_active_ms = static_cast<int64_t>(1000 + i);
          snap.windows[win_idx].tabs.push_back(std::move(t));
        }
        std::cout << "ok " << snap.windows[win_idx].tabs.size() << "\n";
      }
    } else if (op == "SNAP_ADD_MANY_WINS") {
      size_t count = 0;
      in >> count;
      for (size_t i = 0; i < count; ++i) {
        sg::SessionWindow w;
        w.window_id = static_cast<uint64_t>(snap.windows.size() + 1);
        sg::SessionTab t;
        t.url = "https://win.example.invalid/" + std::to_string(i);
        t.title = "W" + std::to_string(i);
        w.tabs.push_back(std::move(t));
        snap.windows.push_back(std::move(w));
      }
      std::cout << "ok " << snap.windows.size() << "\n";
    } else if (op == "SNAP_SANITIZE") {
      sg::SanitizeStats stats;
      snap = sg::SanitizeSessionSnapshot(snap, &stats);
      std::string err;
      const bool inv = snap.CheckInvariants(&err);
      std::cout << (inv ? 1 : 0) << " " << snap.windows.size() << " "
                << snap.TotalTabCount() << " " << stats.repaired_entries << " "
                << stats.dropped_entries << " "
                << stats.dropped_incognito_windows << " "
                << stats.dropped_invalid_urls << " "
                << stats.stripped_credentials << " " << stats.dropped_over_limit
                << "\n";
    } else if (op == "SNAP_CHECK") {
      std::string err;
      const bool inv = snap.CheckInvariants(&err);
      std::cout << (inv ? "OK" : ("FAIL " + ToHexStr(err))) << "\n";
    } else if (op == "SNAP_SERIALIZE") {
      const std::string json = sg::SerializeSessionSnapshot(snap);
      std::cout << json.size() << " " << ToHexStr(json) << "\n";
    } else if (op == "SNAP_SERIALIZE_LEN") {
      const std::string json = sg::SerializeSessionSnapshot(snap);
      const auto parsed = sg::ParseSessionSnapshot(json);
      std::cout << json.size() << " " << ParseStatusName(parsed.status) << " "
                << parsed.snapshot.windows.size() << " "
                << parsed.snapshot.TotalTabCount() << "\n";
    } else if (op == "SNAP_PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto res = sg::ParseSessionSnapshot(FromHexStr(json_hex));
      snap = res.snapshot;
      std::string err;
      const bool inv = snap.CheckInvariants(&err);
      std::cout << ParseStatusName(res.status) << " "
                << res.parsed_schema_version << " " << res.repaired_entries
                << " " << res.dropped_entries << " "
                << res.dropped_incognito_windows << " "
                << res.dropped_invalid_urls << " " << res.stripped_credentials
                << " " << (res.can_safely_overwrite() ? 1 : 0) << " "
                << (inv ? 1 : 0) << " "
                << ToHexStr(sg::SerializeSessionSnapshot(snap)) << "\n";
    } else if (op == "SNAP_PARSE_OVERSIZED") {
      size_t byte_len = 0;
      in >> byte_len;
      std::string huge(byte_len, ' ');
      if (byte_len >= 2) {
        huge.front() = '{';
        huge.back() = '}';
      }
      const auto res = sg::ParseSessionSnapshot(huge);
      std::cout << ParseStatusName(res.status) << " "
                << res.snapshot.TotalTabCount() << "\n";
    } else if (op == "SNAP_PARSE_DEEP") {
      size_t depth = 0;
      in >> depth;
      std::string deep;
      deep.reserve(depth * 2 + 16);
      for (size_t i = 0; i < depth; ++i) {
        deep.push_back('[');
      }
      deep.push_back('0');
      for (size_t i = 0; i < depth; ++i) {
        deep.push_back(']');
      }
      const auto res = sg::ParseSessionSnapshot(deep);
      std::cout << ParseStatusName(res.status) << "\n";
    } else if (op == "PATHS") {
      std::string dir_hex;
      in >> dir_hex;
      const std::string dir = FromHexStr(dir_hex);
      std::cout << ToHexStr(sg::PrimaryBackupPathUtf8(dir)) << " "
                << ToHexStr(sg::PreviousBackupPathUtf8(dir)) << " "
                << ToHexStr(sg::CrashStatePathUtf8(dir)) << "\n";
    } else if (op == "SAVE_FILE") {
      std::string dir_hex;
      int can_overwrite = 1;
      in >> dir_hex >> can_overwrite;
      std::cout << IoStatusName(sg::SaveSessionSnapshotFile(
                       FromHexStr(dir_hex), snap, can_overwrite != 0))
                << "\n";
    } else if (op == "LOAD_FILE") {
      std::string dir_hex;
      int quarantine = 1;
      in >> dir_hex >> quarantine;
      sg::RecoveryLoadOptions opts;
      opts.quarantine_corrupt_file = quarantine != 0;
      const auto res = sg::LoadSessionSnapshotFile(FromHexStr(dir_hex), opts);
      snap = res.snapshot;
      std::string err;
      const bool inv = snap.CheckInvariants(&err);
      std::cout << IoStatusName(res.status) << " " << SourceName(res.source)
                << " " << res.parsed_schema_version << " "
                << res.repaired_entries << " " << res.dropped_entries << " "
                << (res.used_previous_backup ? 1 : 0) << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " " << (inv ? 1 : 0)
                << " " << ToHexStr(res.corrupt_backup_path) << " "
                << ToHexStr(sg::SerializeSessionSnapshot(snap)) << "\n";
    } else if (op == "PURGE") {
      std::string dir_hex;
      in >> dir_hex;
      const auto res = sg::PurgeForForgetSession(FromHexStr(dir_hex));
      std::cout << (res.ok ? 1 : 0) << " " << res.files_overwritten << " "
                << res.files_removed << " " << JoinHexList(res.removed_paths)
                << " " << JoinHexList(res.failed_paths) << "\n";
    } else if (op == "TRACKER_INIT") {
      size_t threshold = sg::kDefaultCrashLoopThreshold;
      int64_t window_ms = sg::kDefaultCrashWindowMs;
      in >> threshold >> window_ms;
      sg::CrashLoopConfig cfg;
      cfg.crash_threshold = threshold;
      cfg.crash_window_ms = window_ms;
      tracker = sg::CrashLoopTracker(cfg);
      std::cout << "ok " << tracker.config().crash_threshold << " "
                << tracker.config().crash_window_ms << "\n";
    } else if (op == "TRACKER_STARTUP") {
      int64_t now_ms = 0;
      int has_session = 1;
      in >> now_ms >> has_session;
      const auto dec = tracker.RecordStartup(now_ms, has_session != 0);
      std::cout << ActionName(dec.action) << " "
                << (dec.previous_exit_was_unclean ? 1 : 0) << " "
                << (dec.crash_loop_detected ? 1 : 0) << " "
                << dec.recent_crash_count << "\n";
    } else if (op == "TRACKER_UNCLEAN") {
      int64_t now_ms = 0;
      int has_session = 1;
      in >> now_ms >> has_session;
      const auto dec = tracker.RecordUncleanStartup(now_ms, has_session != 0);
      std::cout << ActionName(dec.action) << " "
                << (dec.previous_exit_was_unclean ? 1 : 0) << " "
                << (dec.crash_loop_detected ? 1 : 0) << " "
                << dec.recent_crash_count << "\n";
    } else if (op == "TRACKER_SHUTDOWN") {
      int64_t now_ms = 0;
      in >> now_ms;
      tracker.RecordCleanShutdown(now_ms);
      std::cout << "ok " << (tracker.session_active() ? 1 : 0) << " "
                << tracker.recent_unclean_timestamps_ms().size() << "\n";
    } else if (op == "TRACKER_STABLE") {
      int64_t now_ms = 0;
      in >> now_ms;
      tracker.MarkSessionStable(now_ms);
      std::cout << "ok " << (tracker.session_active() ? 1 : 0) << " "
                << tracker.recent_unclean_timestamps_ms().size() << "\n";
    } else if (op == "TRACKER_SERIALIZE") {
      std::cout << ToHexStr(tracker.SerializeState()) << "\n";
    } else if (op == "TRACKER_PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto res = sg::CrashLoopTracker::ParseState(FromHexStr(json_hex));
      tracker.ApplyParsedState(res);
      std::cout << ParseStatusName(res.status) << " "
                << res.parsed_schema_version << " "
                << (res.session_active ? 1 : 0) << " "
                << res.recent_unclean_timestamps_ms.size() << " "
                << (res.can_safely_overwrite() ? 1 : 0) << "\n";
    } else if (op == "STORE_INIT") {
      std::string dir_hex;
      size_t threshold = sg::kDefaultCrashLoopThreshold;
      int64_t window_ms = sg::kDefaultCrashWindowMs;
      in >> dir_hex >> threshold >> window_ms;
      sg::CrashLoopConfig cfg;
      cfg.crash_threshold = threshold;
      cfg.crash_window_ms = window_ms;
      store = sg::SessionRecoveryStore(FromHexStr(dir_hex), cfg);
      std::cout << "ok\n";
    } else if (op == "STORE_BEGIN") {
      int64_t now_ms = 0;
      int quarantine = 1;
      in >> now_ms >> quarantine;
      sg::RecoveryLoadOptions opts;
      opts.quarantine_corrupt_file = quarantine != 0;
      const auto res = store.BeginSession(now_ms, opts);
      snap = res.snapshot;
      std::cout << ActionName(res.decision.action) << " "
                << (res.decision.previous_exit_was_unclean ? 1 : 0) << " "
                << (res.decision.crash_loop_detected ? 1 : 0) << " "
                << res.decision.recent_crash_count << " "
                << IoStatusName(res.snapshot_status) << " "
                << SourceName(res.snapshot_source) << " "
                << (res.used_previous_backup ? 1 : 0) << " "
                << (res.can_safely_overwrite_snapshot ? 1 : 0) << " "
                << (res.can_safely_overwrite_crash_state ? 1 : 0) << " "
                << res.snapshot.TotalTabCount() << " "
                << ToHexStr(sg::SerializeSessionSnapshot(res.snapshot)) << "\n";
    } else if (op == "STORE_SAVE") {
      std::cout << IoStatusName(store.SaveSnapshot(snap)) << "\n";
    } else if (op == "STORE_SHUTDOWN") {
      int64_t now_ms = 0;
      in >> now_ms;
      std::cout << IoStatusName(store.RecordCleanShutdown(now_ms)) << "\n";
    } else if (op == "STORE_STABLE") {
      int64_t now_ms = 0;
      in >> now_ms;
      std::cout << IoStatusName(store.MarkSessionStable(now_ms)) << "\n";
    } else if (op == "STORE_PURGE") {
      const auto res = store.PurgeForForgetSession();
      std::cout << (res.ok ? 1 : 0) << " " << res.files_overwritten << " "
                << res.files_removed << " " << res.failed_paths.size() << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
