// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Enhanced Media Hub &
// Picture-in-Picture model (components/boring/media/media_hub_model.cc).
// See boring-core/tools/tests/test_media_pip.py.

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/media/media_hub_model.h"

namespace media = boring::media;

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

double ParseDoubleToken(const std::string& tok) {
  if (tok == "nan" || tok == "NaN") {
    return std::numeric_limits<double>::quiet_NaN();
  }
  if (tok == "inf" || tok == "+inf") {
    return std::numeric_limits<double>::infinity();
  }
  if (tok == "-inf") {
    return -std::numeric_limits<double>::infinity();
  }
  return std::strtod(tok.c_str(), nullptr);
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

const char* ParseStatusName(media::MediaHubParseStatus s) {
  switch (s) {
    case media::MediaHubParseStatus::kOk:
      return "ok";
    case media::MediaHubParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case media::MediaHubParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case media::MediaHubParseStatus::kFallbackToDefault:
      return "fallback_to_default";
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

media::PlaybackState ParsePlaybackState(const std::string& s) {
  if (s == "playing") {
    return media::PlaybackState::kPlaying;
  }
  if (s == "paused") {
    return media::PlaybackState::kPaused;
  }
  return media::PlaybackState::kStopped;
}

media::AutoplayPolicy ParseAutoplay(const std::string& s) {
  const auto parsed = media::AutoplayPolicyFromString(s);
  return parsed.value_or(media::AutoplayPolicy::kAllow);
}

void AppendJsonEscaped(std::string_view s, std::string* out) {
  out->push_back('"');
  for (unsigned char c : s) {
    if (c == '"') {
      out->append("\\\"");
    } else if (c == '\\') {
      out->append("\\\\");
    } else if (c < 0x20) {
      char buf[7];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
      out->append(buf);
    } else {
      out->push_back(static_cast<char>(c));
    }
  }
  out->push_back('"');
}

}  // namespace

int main() {
  media::MediaHubModel model;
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
      model = media::MediaHubModel();
      std::cout << "ok\n";
    } else if (op == "NORMALIZE_HOST") {
      std::string raw_hex;
      in >> raw_hex;
      std::cout << ToHexStr(media::NormalizeMediaHost(FromHexStr(raw_hex)))
                << "\n";
    } else if (op == "HOST_MATCHES") {
      std::string host_hex, rule_hex;
      in >> host_hex >> rule_hex;
      const bool m =
          media::HostMatchesRule(FromHexStr(host_hex), FromHexStr(rule_hex));
      std::cout << (m ? 1 : 0) << "\n";
    } else if (op == "CLAMP_PIP") {
      int seek = 0;
      std::string rate_step_tok, rate_tok;
      in >> seek >> rate_step_tok >> rate_tok;
      const int c_seek = media::ClampPipSeekStepSeconds(seek);
      const double c_step =
          media::ClampPipPlaybackRateStep(ParseDoubleToken(rate_step_tok));
      const double c_rate =
          media::ClampPlaybackRate(ParseDoubleToken(rate_tok));
      char buf[64];
      std::snprintf(buf, sizeof(buf), "%d %.2f %.2f", c_seek, c_step, c_rate);
      std::cout << buf << "\n";
    } else if (op == "UPSERT_TAB") {
      media::MediaTabSession s;
      std::string state_str, title_hex, artist_hex, origin_hex, host_hex;
      int audible = 0, muted = 0, in_pip = 0, bg_keep = 0, has_video = 0,
          is_active = 0;
      in >> s.tab_id >> state_str >> audible >> muted >> in_pip >> bg_keep >>
          has_video >> is_active >> s.last_updated_ms >> title_hex >>
          artist_hex >> origin_hex >> host_hex;
      s.playback_state = ParsePlaybackState(state_str);
      s.audible = audible != 0;
      s.muted = muted != 0;
      s.in_pip = in_pip != 0;
      s.background_video_keep_alive = bg_keep != 0;
      s.has_video = has_video != 0;
      s.is_active_tab = is_active != 0;
      s.title = FromHexStr(title_hex);
      s.artist = FromHexStr(artist_hex);
      s.origin = FromHexStr(origin_hex);
      s.host = FromHexStr(host_hex);
      std::cout << StatusName(model.UpsertMediaTab(std::move(s))) << "\n";
    } else if (op == "REMOVE_TAB") {
      media::TabId id = 0;
      in >> id;
      std::cout << StatusName(model.RemoveMediaTab(id)) << "\n";
    } else if (op == "SET_STATE") {
      media::TabId id = 0;
      std::string state_str;
      int64_t ts = -1;
      in >> id >> state_str >> ts;
      std::cout << StatusName(model.SetTabPlaybackState(
                       id, ParsePlaybackState(state_str), ts))
                << "\n";
    } else if (op == "SET_AUDIBLE") {
      media::TabId id = 0;
      int audible = 0;
      int64_t ts = -1;
      in >> id >> audible >> ts;
      std::cout << StatusName(model.SetTabAudible(id, audible != 0, ts))
                << "\n";
    } else if (op == "SET_MUTED") {
      media::TabId id = 0;
      int muted = 0;
      in >> id >> muted;
      std::cout << StatusName(model.SetTabMuted(id, muted != 0)) << "\n";
    } else if (op == "SET_PIP") {
      media::TabId id = 0;
      int in_pip = 0;
      in >> id >> in_pip;
      std::cout << StatusName(model.SetTabInPip(id, in_pip != 0)) << "\n";
    } else if (op == "SET_TAB_BG") {
      media::TabId id = 0;
      int bg = 0;
      in >> id >> bg;
      std::cout << StatusName(model.SetTabBackgroundVideoKeepAlive(id, bg != 0))
                << "\n";
    } else if (op == "MUTE_ALL") {
      const auto res = model.MuteAll();
      std::cout << StatusName(res.status) << " " << res.affected_tabs << " "
                << res.total_tabs << " "
                << (model.CanRestorePreviousMuteState() ? 1 : 0) << "\n";
    } else if (op == "MUTE_ALL_EXCEPT") {
      media::TabId id = 0;
      in >> id;
      const auto res = model.MuteAllExcept(id);
      std::cout << StatusName(res.status) << " " << res.affected_tabs << " "
                << res.total_tabs << " "
                << (model.CanRestorePreviousMuteState() ? 1 : 0) << "\n";
    } else if (op == "RESTORE_MUTE") {
      const auto res = model.RestorePreviousMuteState();
      std::cout << StatusName(res.status) << " " << res.affected_tabs << " "
                << res.total_tabs << " "
                << (model.CanRestorePreviousMuteState() ? 1 : 0) << "\n";
    } else if (op == "PRIMARY") {
      const media::TabId primary = model.SelectPrimaryMediaTab();
      const auto ordered = model.OrderedMediaTabs();
      std::string csv;
      for (size_t i = 0; i < ordered.size(); ++i) {
        if (i > 0) csv.push_back(',');
        csv.append(std::to_string(ordered[i].tab_id));
      }
      if (csv.empty()) csv = "-";
      std::cout << primary << " " << csv << "\n";
    } else if (op == "COUNTS") {
      std::cout << model.tabs().size() << " " << model.ActiveMediaTabCount()
                << " " << model.PlayingTabCount() << " "
                << model.AudibleTabCount() << " "
                << (model.CanRestorePreviousMuteState() ? 1 : 0) << "\n";
    } else if (op == "TAB_INFO") {
      media::TabId id = 0;
      in >> id;
      const media::MediaTabSession* t = model.FindMediaTab(id);
      if (!t) {
        std::cout << "not_found\n";
      } else {
        std::string j = "{\"tab_id\":" + std::to_string(t->tab_id);
        j.append(",\"state\":");
        AppendJsonEscaped(media::PlaybackStateToString(t->playback_state), &j);
        j.append(",\"audible\":");
        j.append(t->audible ? "true" : "false");
        j.append(",\"muted\":");
        j.append(t->muted ? "true" : "false");
        j.append(",\"in_pip\":");
        j.append(t->in_pip ? "true" : "false");
        j.append(",\"bg_keep\":");
        j.append(t->background_video_keep_alive ? "true" : "false");
        j.append(",\"has_video\":");
        j.append(t->has_video ? "true" : "false");
        j.append(",\"is_active\":");
        j.append(t->is_active_tab ? "true" : "false");
        j.append(",\"title\":");
        AppendJsonEscaped(t->title, &j);
        j.append(",\"artist\":");
        AppendJsonEscaped(t->artist, &j);
        j.append(",\"origin\":");
        AppendJsonEscaped(t->origin, &j);
        j.append(",\"host\":");
        AppendJsonEscaped(t->host, &j);
        j.append(",\"last_updated_ms\":");
        j.append(std::to_string(t->last_updated_ms));
        j.push_back('}');
        std::cout << ToHexStr(j) << "\n";
      }
    } else if (op == "SET_DEF_AUTOPLAY") {
      std::string pol;
      in >> pol;
      model.SetDefaultAutoplayPolicy(ParseAutoplay(pol));
      std::cout << "ok\n";
    } else if (op == "SET_AUTOPLAY") {
      std::string host_hex, pol;
      in >> host_hex >> pol;
      std::cout << StatusName(model.SetSiteAutoplayPolicy(FromHexStr(host_hex),
                                                          ParseAutoplay(pol)))
                << "\n";
    } else if (op == "REMOVE_AUTOPLAY") {
      std::string host_hex;
      in >> host_hex;
      std::cout << StatusName(
                       model.RemoveSiteAutoplayPolicy(FromHexStr(host_hex)))
                << "\n";
    } else if (op == "RESOLVE_AUTOPLAY") {
      std::string host_hex;
      in >> host_hex;
      std::cout << media::AutoplayPolicyToString(
                       model.ResolveAutoplayPolicy(FromHexStr(host_hex)))
                << "\n";
    } else if (op == "SET_DEF_BG") {
      int enabled = 0;
      in >> enabled;
      model.SetDefaultBackgroundVideoKeepAlive(enabled != 0);
      std::cout << "ok\n";
    } else if (op == "SET_BG_RULE") {
      std::string host_hex;
      int enabled = 0;
      in >> host_hex >> enabled;
      std::cout << StatusName(model.SetSiteBackgroundVideoKeepAlive(
                       FromHexStr(host_hex), enabled != 0))
                << "\n";
    } else if (op == "REMOVE_BG_RULE") {
      std::string host_hex;
      in >> host_hex;
      std::cout << StatusName(model.RemoveSiteBackgroundVideoKeepAlive(
                       FromHexStr(host_hex)))
                << "\n";
    } else if (op == "RESOLVE_BG") {
      std::string host_hex;
      in >> host_hex;
      std::cout << (model.ResolveBackgroundVideoKeepAlive(FromHexStr(host_hex))
                        ? 1
                        : 0)
                << "\n";
    } else if (op == "EFFECTIVE_BG") {
      media::TabId id = 0;
      in >> id;
      std::cout << (model.EffectiveBackgroundVideoKeepAlive(id) ? 1 : 0)
                << "\n";
    } else if (op == "SET_PIP_PREFS") {
      int seek = 0, captions = 0, auto_pip = 0;
      std::string rate_step_tok;
      in >> seek >> rate_step_tok >> captions >> auto_pip;
      media::PipPreferences prefs;
      prefs.seek_step_seconds = seek;
      prefs.playback_rate_step = ParseDoubleToken(rate_step_tok);
      prefs.default_captions_enabled = captions != 0;
      prefs.auto_pip_on_tab_switch = auto_pip != 0;
      model.SetPipPreferences(prefs);
      const auto& p = model.pip_preferences();
      char buf[64];
      std::snprintf(buf, sizeof(buf), "%d %.2f %d %d", p.seek_step_seconds,
                    p.playback_rate_step, p.default_captions_enabled ? 1 : 0,
                    p.auto_pip_on_tab_switch ? 1 : 0);
      std::cout << buf << "\n";
    } else if (op == "SHOULD_AUTO_PIP") {
      media::TabId id = 0;
      in >> id;
      std::cout << (model.ShouldAutoEnterPipOnTabSwitch(id) ? 1 : 0) << "\n";
    } else if (op == "CHECK") {
      std::string err;
      if (model.CheckInvariants(&err)) {
        std::cout << "ok\n";
      } else {
        std::cout << "fail " << ToHexStr(err) << "\n";
      }
    } else if (op == "SERIALIZE") {
      std::cout << ToHexStr(media::SerializeMediaHubState(model)) << "\n";
    } else if (op == "PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto res = media::ParseMediaHubState(FromHexStr(json_hex));
      model = res.model;
      std::cout << ParseStatusName(res.status) << " " << res.repaired_entries
                << " " << res.dropped_entries << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " "
                << ToHexStr(media::SerializeMediaHubState(model)) << "\n";
    } else if (op == "PARSE_OVERSIZED") {
      size_t bytes = 0;
      in >> bytes;
      std::string big(bytes, ' ');
      if (bytes >= 2) {
        big.front() = '{';
        big.back() = '}';
      }
      const auto res = media::ParseMediaHubState(big);
      std::cout << ParseStatusName(res.status) << " " << res.repaired_entries
                << " " << res.dropped_entries << "\n";
    } else if (op == "PARSE_DEEP") {
      size_t depth = 0;
      in >> depth;
      std::string nested = "{\"a\":";
      nested.append(depth, '[');
      nested.append("1");
      nested.append(depth, ']');
      nested.push_back('}');
      const auto res = media::ParseMediaHubState(nested);
      std::cout << ParseStatusName(res.status) << "\n";
    } else if (op == "SAVE_FILE") {
      std::string path_hex;
      in >> path_hex;
      std::cout << IoStatusName(
                       media::SaveMediaHubFile(FromHexStr(path_hex), model))
                << "\n";
    } else if (op == "LOAD_FILE") {
      std::string path_hex;
      int quarantine = 1;
      in >> path_hex >> quarantine;
      media::MediaHubLoadOptions opts;
      opts.quarantine_corrupt_file = quarantine != 0;
      const auto res = media::LoadMediaHubFile(FromHexStr(path_hex), opts);
      model = res.model;
      std::cout << IoStatusName(res.status) << " " << res.repaired_entries
                << " " << res.dropped_entries << " "
                << (res.can_safely_overwrite() ? 1 : 0) << " "
                << ToHexStr(res.backup_path) << " "
                << ToHexStr(media::SerializeMediaHubState(model)) << "\n";
    } else {
      std::cout << "unknown_op\n";
    }
  }
  return 0;
}
