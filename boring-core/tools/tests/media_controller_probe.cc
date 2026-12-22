// Copyright 2026 boring. BSD style license.
//
// Standalone C++20 probe exercising the real production MediaHubCoordinator
// (media_hub_controller.cc) and MediaHubModel (media_hub_model.cc).
// See tools/tests/test_containers_media_ui.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/media/media_hub_controller.h"

namespace media = boring::media;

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

const char* StatusName(media::MediaHubStatus s) {
  switch (s) {
    case media::MediaHubStatus::kOk:
      return "ok";
    case media::MediaHubStatus::kInvalidTabId:
      return "invalid_tab_id";
    case media::MediaHubStatus::kNotFound:
      return "not_found";
    case media::MediaHubStatus::kInvalidHost:
      return "invalid_host";
    case media::MediaHubStatus::kLimitReached:
      return "limit_reached";
    case media::MediaHubStatus::kNoPreviousMuteState:
      return "no_previous_mute_state";
  }
  return "unknown";
}

const char* IoStatusName(media::MediaHubIoStatus s) {
  switch (s) {
    case media::MediaHubIoStatus::kOk:
      return "ok";
    case media::MediaHubIoStatus::kNotFound:
      return "not_found";
    case media::MediaHubIoStatus::kRecoveredPartial:
      return "recovered_partial";
    case media::MediaHubIoStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case media::MediaHubIoStatus::kFallbackToDefault:
      return "fallback_to_default";
    case media::MediaHubIoStatus::kIoError:
      return "io_error";
  }
  return "unknown";
}

media::PlaybackState ParsePlaybackState(const std::string& token) {
  if (token == "playing") {
    return media::PlaybackState::kPlaying;
  }
  if (token == "paused") {
    return media::PlaybackState::kPaused;
  }
  return media::PlaybackState::kStopped;
}

media::AutoplayPolicy ParseAutoplay(const std::string& token) {
  const auto parsed = media::AutoplayPolicyFromString(token);
  return parsed.value_or(media::AutoplayPolicy::kAllow);
}

std::string MuteResultJson(const media::MuteActionResult& res,
                           const media::MediaHubCoordinator& coord) {
  std::ostringstream os;
  os << "{"
     << "\"status\":" << EscapeJson(StatusName(res.status))
     << ",\"ok\":" << (res.ok() ? "true" : "false")
     << ",\"affected_tabs\":" << res.affected_tabs
     << ",\"total_tabs\":" << res.total_tabs
     << ",\"can_restore\":"
     << (coord.CanRestorePreviousMuteState() ? "true" : "false") << "}";
  return os.str();
}

}  // namespace

int main() {
  media::MediaHubCoordinator coord;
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
      int64_t debounce_ms = media::kDefaultSaveDebounceMs;
      int64_t max_delay_ms = media::kDefaultMaxSaveDelayMs;
      in >> path_hex >> debounce_ms >> max_delay_ms;
      coord = media::MediaHubCoordinator(FromHexStr(path_hex), debounce_ms,
                                         max_delay_ms);
      std::cout << "{\"ok\":true}\n";
    } else if (op == "LOAD") {
      int64_t now_ms = 0;
      int preserve_live = 1;
      in >> now_ms >> preserve_live;
      const media::MediaHubLoadResult res =
          coord.LoadFromDisk(now_ms, preserve_live != 0);
      std::string err;
      const bool inv = coord.CheckInvariants(&err);
      std::cout << "{"
                << "\"status\":" << EscapeJson(IoStatusName(res.status))
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"backup_path\":" << EscapeJson(res.backup_path)
                << ",\"repaired\":" << res.repaired_entries
                << ",\"dropped\":" << res.dropped_entries
                << ",\"invariants_ok\":" << (inv ? "true" : "false") << "}\n";
    } else if (op == "ADOPT_FILE") {
      std::string path_hex;
      int64_t now_ms = 0;
      int preserve_live = 1;
      int merge_edits = 1;
      in >> path_hex >> now_ms >> preserve_live >> merge_edits;
      const media::MediaHubLoadResult loaded =
          media::LoadMediaHubFile(FromHexStr(path_hex));
      coord.AdoptLoadedState(loaded, now_ms, preserve_live != 0,
                             merge_edits != 0);
      std::string err;
      const bool inv = coord.CheckInvariants(&err);
      std::cout << "{"
                << "\"status\":" << EscapeJson(IoStatusName(loaded.status))
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"active_count\":" << coord.model().ActiveMediaTabCount()
                << ",\"can_restore\":"
                << (coord.CanRestorePreviousMuteState() ? "true" : "false")
                << ",\"invariants_ok\":" << (inv ? "true" : "false") << "}\n";
    } else if (op == "UPSERT_TAB") {
      uint64_t tab_id = 0;
      std::string state_str;
      int audible = 0;
      int muted = 0;
      int in_pip = 0;
      int bg_keep = 0;
      int has_video = 0;
      int is_active = 0;
      int64_t updated_ms = 0;
      std::string title_hex, artist_hex, origin_hex, host_hex;
      in >> tab_id >> state_str >> audible >> muted >> in_pip >> bg_keep >>
          has_video >> is_active >> updated_ms >> title_hex >> artist_hex >>
          origin_hex >> host_hex;
      media::MediaTabSession session;
      session.tab_id = tab_id;
      session.playback_state = ParsePlaybackState(state_str);
      session.audible = audible != 0;
      session.muted = muted != 0;
      session.in_pip = in_pip != 0;
      session.background_video_keep_alive = bg_keep != 0;
      session.has_video = has_video != 0;
      session.is_active_tab = is_active != 0;
      session.last_updated_ms = updated_ms;
      session.title = FromHexStr(title_hex);
      session.artist = FromHexStr(artist_hex);
      session.origin = FromHexStr(origin_hex);
      session.host = FromHexStr(host_hex);
      std::cout << StatusName(coord.UpsertMediaTab(std::move(session))) << "\n";
    } else if (op == "REMOVE_TAB") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << StatusName(coord.RemoveMediaTab(tab_id)) << "\n";
    } else if (op == "CLEAR_TABS") {
      coord.ClearMediaTabs();
      std::cout << "ok\n";
    } else if (op == "RECONCILE") {
      size_t count = 0;
      in >> count;
      std::vector<media::MediaTabSession> live;
      live.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        uint64_t tid = 0;
        std::string state_str;
        int audible = 0;
        int muted = 0;
        int in_pip = 0;
        int has_video = 0;
        int64_t updated_ms = 0;
        std::string title_hex, origin_hex;
        in >> tid >> state_str >> audible >> muted >> in_pip >> has_video >>
            updated_ms >> title_hex >> origin_hex;
        media::MediaTabSession s;
        s.tab_id = tid;
        s.playback_state = ParsePlaybackState(state_str);
        s.audible = audible != 0;
        s.muted = muted != 0;
        s.in_pip = in_pip != 0;
        s.has_video = has_video != 0;
        s.last_updated_ms = updated_ms;
        s.title = FromHexStr(title_hex);
        s.origin = FromHexStr(origin_hex);
        live.push_back(std::move(s));
      }
      coord.ReconcileLiveTabs(live);
      std::cout << "ok " << coord.model().tabs().size() << "\n";
    } else if (op == "SET_STATE") {
      uint64_t tab_id = 0;
      std::string state_str;
      int64_t updated_ms = -1;
      in >> tab_id >> state_str >> updated_ms;
      std::cout << StatusName(coord.SetTabPlaybackState(
                       tab_id, ParsePlaybackState(state_str), updated_ms))
                << "\n";
    } else if (op == "SET_AUDIBLE") {
      uint64_t tab_id = 0;
      int audible = 0;
      int64_t updated_ms = -1;
      in >> tab_id >> audible >> updated_ms;
      std::cout << StatusName(
                       coord.SetTabAudible(tab_id, audible != 0, updated_ms))
                << "\n";
    } else if (op == "SET_MUTED") {
      uint64_t tab_id = 0;
      int muted = 0;
      in >> tab_id >> muted;
      std::cout << StatusName(coord.SetTabMuted(tab_id, muted != 0)) << "\n";
    } else if (op == "TOGGLE_MUTED") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << StatusName(coord.ToggleTabMuted(tab_id)) << "\n";
    } else if (op == "SET_PIP") {
      uint64_t tab_id = 0;
      int in_pip = 0;
      in >> tab_id >> in_pip;
      std::cout << StatusName(coord.SetTabInPip(tab_id, in_pip != 0)) << "\n";
    } else if (op == "SET_TAB_BG") {
      uint64_t tab_id = 0;
      int keep = 0;
      in >> tab_id >> keep;
      std::cout << StatusName(
                       coord.SetTabBackgroundVideoKeepAlive(tab_id, keep != 0))
                << "\n";
    } else if (op == "MUTE_ALL") {
      std::cout << MuteResultJson(coord.MuteAll(), coord) << "\n";
    } else if (op == "MUTE_ALL_EXCEPT") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << MuteResultJson(coord.MuteAllExcept(tab_id), coord) << "\n";
    } else if (op == "RESTORE_MUTE") {
      std::cout << MuteResultJson(coord.RestorePreviousMuteState(), coord)
                << "\n";
    } else if (op == "SET_DEF_AUTOPLAY") {
      std::string policy_str;
      int64_t now_ms = 0;
      in >> policy_str >> now_ms;
      coord.SetDefaultAutoplayPolicy(ParseAutoplay(policy_str), now_ms);
      std::cout << "ok\n";
    } else if (op == "SET_AUTOPLAY") {
      std::string host_hex, policy_str;
      int64_t now_ms = 0;
      in >> host_hex >> policy_str >> now_ms;
      std::cout << StatusName(coord.SetSiteAutoplayPolicy(
                       FromHexStr(host_hex), ParseAutoplay(policy_str), now_ms))
                << "\n";
    } else if (op == "REMOVE_AUTOPLAY") {
      std::string host_hex;
      int64_t now_ms = 0;
      in >> host_hex >> now_ms;
      std::cout << StatusName(coord.RemoveSiteAutoplayPolicy(
                       FromHexStr(host_hex), now_ms))
                << "\n";
    } else if (op == "CYCLE_AUTOPLAY") {
      std::string host_hex;
      int64_t now_ms = 0;
      in >> host_hex >> now_ms;
      const media::CycleAutoplayResult res =
          coord.CycleSiteAutoplayPolicy(FromHexStr(host_hex), now_ms);
      std::cout << "{"
                << "\"status\":" << EscapeJson(StatusName(res.status))
                << ",\"ok\":" << (res.ok() ? "true" : "false")
                << ",\"host\":" << EscapeJson(res.normalized_host)
                << ",\"policy\":"
                << EscapeJson(media::AutoplayPolicyToString(res.policy))
                << "}\n";
    } else if (op == "RESOLVE_AUTOPLAY") {
      std::string host_hex;
      in >> host_hex;
      std::cout << media::AutoplayPolicyToString(
                       coord.ResolveAutoplayPolicy(FromHexStr(host_hex)))
                << "\n";
    } else if (op == "SET_DEF_BG") {
      int enabled = 0;
      int64_t now_ms = 0;
      in >> enabled >> now_ms;
      coord.SetDefaultBackgroundVideoKeepAlive(enabled != 0, now_ms);
      std::cout << "ok\n";
    } else if (op == "SET_BG_RULE") {
      std::string host_hex;
      int enabled = 0;
      int64_t now_ms = 0;
      in >> host_hex >> enabled >> now_ms;
      std::cout << StatusName(coord.SetSiteBackgroundVideoKeepAlive(
                       FromHexStr(host_hex), enabled != 0, now_ms))
                << "\n";
    } else if (op == "REMOVE_BG_RULE") {
      std::string host_hex;
      int64_t now_ms = 0;
      in >> host_hex >> now_ms;
      std::cout << StatusName(coord.RemoveSiteBackgroundVideoKeepAlive(
                       FromHexStr(host_hex), now_ms))
                << "\n";
    } else if (op == "RESOLVE_BG") {
      std::string host_hex;
      in >> host_hex;
      std::cout
          << (coord.ResolveBackgroundVideoKeepAlive(FromHexStr(host_hex)) ? "1"
                                                                          : "0")
          << "\n";
    } else if (op == "SET_PIP_PREFS") {
      int seek_s = 10;
      double rate_step = 0.25;
      int captions = 0;
      int auto_pip = 0;
      int64_t now_ms = 0;
      in >> seek_s >> rate_step >> captions >> auto_pip >> now_ms;
      media::PipPreferences prefs;
      prefs.seek_step_seconds = seek_s;
      prefs.playback_rate_step = rate_step;
      prefs.default_captions_enabled = captions != 0;
      prefs.auto_pip_on_tab_switch = auto_pip != 0;
      coord.SetPipPreferences(prefs, now_ms);
      const auto& p = coord.model().pip_preferences();
      std::cout << "{"
                << "\"seek_step_seconds\":" << p.seek_step_seconds
                << ",\"playback_rate_step\":" << p.playback_rate_step
                << ",\"default_captions_enabled\":"
                << (p.default_captions_enabled ? "true" : "false")
                << ",\"auto_pip_on_tab_switch\":"
                << (p.auto_pip_on_tab_switch ? "true" : "false") << "}\n";
    } else if (op == "SET_PIP_SEEK") {
      int seek_s = 10;
      int64_t now_ms = 0;
      in >> seek_s >> now_ms;
      coord.SetPipSeekStepSeconds(seek_s, now_ms);
      std::cout << coord.model().pip_preferences().seek_step_seconds << "\n";
    } else if (op == "SET_PIP_RATE_STEP") {
      double step = 0.25;
      int64_t now_ms = 0;
      in >> step >> now_ms;
      coord.SetPipPlaybackRateStep(step, now_ms);
      std::cout << coord.model().pip_preferences().playback_rate_step << "\n";
    } else if (op == "SET_PIP_CAPTIONS") {
      int enabled = 0;
      int64_t now_ms = 0;
      in >> enabled >> now_ms;
      coord.SetDefaultCaptionsEnabled(enabled != 0, now_ms);
      std::cout << (coord.model().pip_preferences().default_captions_enabled
                        ? "1"
                        : "0")
                << "\n";
    } else if (op == "SET_AUTO_PIP") {
      int enabled = 0;
      int64_t now_ms = 0;
      in >> enabled >> now_ms;
      coord.SetAutoPipOnTabSwitch(enabled != 0, now_ms);
      std::cout
          << (coord.model().pip_preferences().auto_pip_on_tab_switch ? "1"
                                                                     : "0")
          << "\n";
    } else if (op == "SHOULD_AUTO_PIP") {
      uint64_t tab_id = 0;
      in >> tab_id;
      std::cout << (coord.ShouldAutoEnterPipOnTabSwitch(tab_id) ? "1" : "0")
                << "\n";
    } else if (op == "SUMMARIES") {
      const auto summaries = coord.GetOrderedTabSummaries();
      std::cout << "[";
      for (size_t i = 0; i < summaries.size(); ++i) {
        if (i > 0) {
          std::cout << ",";
        }
        const auto& r = summaries[i];
        std::cout << "{"
                  << "\"tab_id\":" << r.tab_id
                  << ",\"title\":" << EscapeJson(r.title)
                  << ",\"artist\":" << EscapeJson(r.artist)
                  << ",\"origin\":" << EscapeJson(r.origin)
                  << ",\"host\":" << EscapeJson(r.host)
                  << ",\"playback_state\":"
                  << EscapeJson(media::PlaybackStateToString(r.playback_state))
                  << ",\"audible\":" << (r.audible ? "true" : "false")
                  << ",\"muted\":" << (r.muted ? "true" : "false")
                  << ",\"in_pip\":" << (r.in_pip ? "true" : "false")
                  << ",\"has_video\":" << (r.has_video ? "true" : "false")
                  << ",\"background_video_keep_alive\":"
                  << (r.background_video_keep_alive ? "true" : "false")
                  << ",\"effective_autoplay_policy\":"
                  << EscapeJson(media::AutoplayPolicyToString(
                         r.effective_autoplay_policy))
                  << ",\"has_explicit_autoplay_rule\":"
                  << (r.has_explicit_autoplay_rule ? "true" : "false") << "}";
      }
      std::cout << "]\n";
    } else if (op == "MAYBE_FLUSH") {
      int64_t now_ms = 0;
      in >> now_ms;
      const media::MediaHubIoStatus st = coord.MaybeFlushDebouncedSave(now_ms);
      std::cout << "{"
                << "\"io_status\":" << EscapeJson(IoStatusName(st))
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"completed_save_count\":" << coord.completed_save_count()
                << ",\"next_save_due_ms\":" << coord.next_save_due_ms()
                << "}\n";
    } else if (op == "FLUSH_NOW") {
      const media::MediaHubIoStatus st = coord.FlushNow();
      std::cout << "{"
                << "\"io_status\":" << EscapeJson(IoStatusName(st))
                << ",\"dirty\":" << (coord.dirty() ? "true" : "false")
                << ",\"read_only\":" << (coord.read_only() ? "true" : "false")
                << ",\"completed_save_count\":" << coord.completed_save_count()
                << "}\n";
    } else if (op == "EXT_SAVE_DONE") {
      uint64_t saved_rev = 0;
      int ok = 0;
      in >> saved_rev >> ok;
      coord.OnExternalSaveCompleted(saved_rev, ok != 0);
      std::cout << "{"
                << "\"dirty\":" << (coord.dirty() ? "true" : "false")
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
                << ",\"persistent_revision\":" << coord.persistent_revision()
                << ",\"completed_save_count\":" << coord.completed_save_count()
                << ",\"next_save_due_ms\":" << coord.next_save_due_ms()
                << ",\"primary_tab_id\":" << coord.SelectPrimaryMediaTab()
                << ",\"active_count\":" << coord.model().ActiveMediaTabCount()
                << ",\"playing_count\":" << coord.model().PlayingTabCount()
                << ",\"audible_count\":" << coord.model().AudibleTabCount()
                << ",\"can_restore_mute\":"
                << (coord.CanRestorePreviousMuteState() ? "true" : "false")
                << ",\"invariants_ok\":" << (inv ? "true" : "false")
                << ",\"invariant_error\":" << EscapeJson(err) << "}\n";
    } else if (op == "DUMP") {
      std::cout << ToHexStr(media::SerializeMediaHubState(coord.model()))
                << "\n";
    } else {
      std::cout << "{\"error\":\"unknown_op\"}\n";
    }
  }
  return 0;
}
