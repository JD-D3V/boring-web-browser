// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Privacy Shields v2
// engine (`components/boring/privacy/privacy_shields_v2.cc`).
// See boring-core/tools/tests/test_privacy_shields_v2.py.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/privacy_shields_v2.h"

namespace pv2 = boring::privacy;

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

std::string FromHex(std::string_view hex) {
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

std::string ToHex(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0Fu]);
    out.push_back(kHex[c & 0x0Fu]);
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (c < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out.append(buf);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::vector<std::string> SplitCsv(std::string_view csv) {
  std::vector<std::string> out;
  if (csv.empty()) {
    return out;
  }
  size_t pos = 0;
  while (pos <= csv.size()) {
    const size_t comma = csv.find(',', pos);
    const std::string_view item = (comma == std::string_view::npos)
                                      ? csv.substr(pos)
                                      : csv.substr(pos, comma - pos);
    if (!item.empty()) {
      out.emplace_back(item);
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return out;
}

void EmitHexLine(std::string_view json) {
  std::cout << ToHex(json) << "\n";
}

}  // namespace

int main() {
  pv2::BounceTrackerLedger ledger;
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

    if (op == "CLASSIFY") {
      std::string host_hex;
      in >> host_hex;
      const auto res = pv2::ClassifyHost(FromHex(host_hex));
      std::ostringstream js;
      js << "{\"valid\":" << (res.valid ? "true" : "false")
         << ",\"space\":"
         << JsonEscape(pv2::NetworkAddressSpaceToString(res.space))
         << ",\"classification\":"
         << JsonEscape(pv2::HostClassificationToString(res.classification))
         << ",\"canonical_host\":" << JsonEscape(res.canonical_host)
         << ",\"private_scope\":" << JsonEscape(res.private_scope)
         << ",\"is_ip_literal\":" << (res.is_ip_literal ? "true" : "false")
         << ",\"was_obfuscated_ipv4\":"
         << (res.was_obfuscated_ipv4 ? "true" : "false") << "}";
      EmitHexLine(js.str());
    } else if (op == "LNA") {
      int enabled = 1;
      std::string allow_origins_hex;
      std::string allow_rules_hex;
      std::string init_hex;
      std::string target_hex;
      in >> enabled >> allow_origins_hex >> allow_rules_hex >> init_hex >>
          target_hex;
      pv2::LocalNetworkPolicy policy;
      policy.enabled = (enabled != 0);
      policy.allowed_initiator_origins = SplitCsv(FromHex(allow_origins_hex));
      for (const std::string& pair : SplitCsv(FromHex(allow_rules_hex))) {
        const size_t bar = pair.find('|');
        pv2::LocalNetworkAllowRule rule;
        if (bar == std::string::npos) {
          rule.initiator_origin = pair;
        } else {
          rule.initiator_origin = pair.substr(0, bar);
          rule.target_origin = pair.substr(bar + 1);
        }
        policy.allow_rules.push_back(std::move(rule));
      }
      const auto res = pv2::EvaluateLocalNetworkAccess(
          FromHex(init_hex), FromHex(target_hex), policy);
      std::ostringstream js;
      js << "{\"allowed\":" << (res.allowed ? "true" : "false")
         << ",\"decision\":"
         << JsonEscape(pv2::LocalNetworkDecisionToString(res.decision))
         << ",\"initiator_space\":"
         << JsonEscape(pv2::NetworkAddressSpaceToString(res.initiator_space))
         << ",\"target_space\":"
         << JsonEscape(pv2::NetworkAddressSpaceToString(res.target_space))
         << ",\"target_classification\":"
         << JsonEscape(
                pv2::HostClassificationToString(res.target_classification))
         << ",\"canonical_target_host\":"
         << JsonEscape(res.canonical_target_host)
         << ",\"target_was_obfuscated_ipv4\":"
         << (res.target_was_obfuscated_ipv4 ? "true" : "false")
         << ",\"reason_detail\":" << JsonEscape(res.reason_detail) << "}";
      EmitHexLine(js.str());
    } else if (op == "REFERER") {
      std::string mode_str;
      int strip_trackers = 1;
      int strip_params = 1;
      std::string extra_hex;
      std::string src_hex;
      std::string dst_hex;
      in >> mode_str >> strip_trackers >> strip_params >> extra_hex >>
          src_hex >> dst_hex;
      pv2::RefererPolicyConfig cfg;
      if (mode_str == "no_cross_site") {
        cfg.mode = pv2::RefererPolicyMode::kNoCrossSiteReferer;
      } else if (mode_str == "never") {
        cfg.mode = pv2::RefererPolicyMode::kNeverSendReferer;
      } else {
        cfg.mode = pv2::RefererPolicyMode::kStrictOriginCrossSite;
      }
      cfg.strip_on_tracker_hops = (strip_trackers != 0);
      cfg.strip_tracking_params_same_site = (strip_params != 0);
      cfg.extra_tracker_hosts = SplitCsv(FromHex(extra_hex));
      const auto res =
          pv2::ComputePrivacyReferer(FromHex(src_hex), FromHex(dst_hex), cfg);
      std::ostringstream js;
      js << "{\"referer\":" << JsonEscape(res.referer)
         << ",\"action\":"
         << JsonEscape(pv2::RefererActionToString(res.action))
         << ",\"is_same_site\":" << (res.is_same_site ? "true" : "false")
         << ",\"is_downgrade\":" << (res.is_downgrade ? "true" : "false")
         << ",\"stripped_credentials\":"
         << (res.stripped_credentials ? "true" : "false")
         << ",\"stripped_fragment\":"
         << (res.stripped_fragment ? "true" : "false")
         << ",\"stripped_path_and_query\":"
         << (res.stripped_path_and_query ? "true" : "false")
         << ",\"stripped_tracking_params\":" << res.stripped_tracking_params
         << ",\"matched_tracker_hop\":"
         << (res.matched_tracker_hop ? "true" : "false") << "}";
      EmitHexLine(js.str());
    } else if (op == "IS_TRACKER_HOST") {
      std::string host_hex;
      in >> host_hex;
      std::cout << (pv2::IsKnownBounceOrAdTrackerHost(FromHex(host_hex)) ? 1 : 0)
                << "\n";
    } else if (op == "IS_TRACKER_PARAM") {
      std::string key_hex;
      in >> key_hex;
      std::cout << (pv2::IsTrackingRefererParam(FromHex(key_hex)) ? 1 : 0)
                << "\n";
    } else if (op == "ETLD1") {
      std::string host_hex;
      in >> host_hex;
      EmitHexLine(pv2::ExtractRegistrableDomain(FromHex(host_hex)));
    } else if (op == "LEDGER_INIT") {
      pv2::BounceTrackerConfig cfg;
      in >> cfg.max_bounce_dwell_ms >> cfg.purge_grace_window_ms >>
          cfg.interaction_ttl_ms >> cfg.max_tracked_sites;
      ledger = pv2::BounceTrackerLedger(cfg);
      const auto& eff = ledger.config();
      std::ostringstream js;
      js << "{\"max_bounce_dwell_ms\":" << eff.max_bounce_dwell_ms
         << ",\"purge_grace_window_ms\":" << eff.purge_grace_window_ms
         << ",\"interaction_ttl_ms\":" << eff.interaction_ttl_ms
         << ",\"max_tracked_sites\":" << eff.max_tracked_sites << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_HOP") {
      pv2::RedirectHopEvent ev;
      int accessed = 1;
      int interacted = 0;
      int is_redir = 1;
      std::string init_hex;
      std::string hop_hex;
      std::string dest_hex;
      in >> ev.timestamp_ms >> ev.dwell_ms >> accessed >> interacted >>
          is_redir >> init_hex >> hop_hex >> dest_hex;
      ev.accessed_storage = (accessed != 0);
      ev.had_user_interaction = (interacted != 0);
      ev.is_redirect = (is_redir != 0);
      ev.initiator_url = FromHex(init_hex);
      ev.hop_url = FromHex(hop_hex);
      ev.destination_url = FromHex(dest_hex);
      const auto outcome = ledger.RecordRedirectHop(ev);
      std::ostringstream js;
      js << "{\"outcome\":"
         << JsonEscape(pv2::BounceRecordOutcomeToString(outcome))
         << ",\"tracked_count\":" << ledger.TrackedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_INTERACT") {
      int64_t ts_ms = 0;
      std::string url_hex;
      in >> ts_ms >> url_hex;
      const bool ok = ledger.RecordUserInteraction(FromHex(url_hex), ts_ms);
      std::ostringstream js;
      js << "{\"recorded\":" << (ok ? "true" : "false")
         << ",\"tracked_count\":" << ledger.TrackedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_ALLOW_ADD") {
      std::string url_hex;
      in >> url_hex;
      const bool ok = ledger.AddAllowlistedSite(FromHex(url_hex));
      std::ostringstream js;
      js << "{\"added\":" << (ok ? "true" : "false")
         << ",\"allowlisted_count\":" << ledger.AllowlistedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_ALLOW_REMOVE") {
      std::string url_hex;
      in >> url_hex;
      const bool ok = ledger.RemoveAllowlistedSite(FromHex(url_hex));
      std::ostringstream js;
      js << "{\"removed\":" << (ok ? "true" : "false")
         << ",\"allowlisted_count\":" << ledger.AllowlistedSiteCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_COLLECT") {
      int64_t now_ms = 0;
      int consume = 1;
      in >> now_ms >> consume;
      const auto due =
          ledger.CollectSitesDueForStoragePurge(now_ms, consume != 0);
      std::ostringstream js;
      js << "{\"candidates\":[";
      for (size_t i = 0; i < due.size(); ++i) {
        if (i > 0) {
          js << ",";
        }
        js << "{\"site\":" << JsonEscape(due[i].site)
           << ",\"registrable_origin\":"
           << JsonEscape(due[i].registrable_origin)
           << ",\"first_bounce_ms\":" << due[i].first_bounce_ms
           << ",\"last_bounce_ms\":" << due[i].last_bounce_ms
           << ",\"bounce_count\":" << due[i].bounce_count << "}";
      }
      js << "],\"tracked_count\":" << ledger.TrackedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_EXPIRE") {
      int64_t now_ms = 0;
      in >> now_ms;
      const size_t expired = ledger.ExpireStaleEntries(now_ms);
      std::ostringstream js;
      js << "{\"expired_count\":" << expired
         << ",\"tracked_count\":" << ledger.TrackedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_STATUS") {
      int64_t now_ms = 0;
      std::string url_hex;
      in >> now_ms >> url_hex;
      const std::string url = FromHex(url_hex);
      std::ostringstream js;
      js << "{\"has_interaction\":"
         << (ledger.HasActiveUserInteraction(url, now_ms) ? "true" : "false")
         << ",\"has_pending_bounce\":"
         << (ledger.HasPendingBounce(url) ? "true" : "false")
         << ",\"allowlisted\":"
         << (ledger.IsSiteAllowlisted(url) ? "true" : "false")
         << ",\"tracked_count\":" << ledger.TrackedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount() << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_FLOOD") {
      size_t count = 0;
      int64_t start_ts_ms = 0;
      int64_t dwell_ms = 100;
      in >> count >> start_ts_ms >> dwell_ms;
      size_t recorded = 0;
      size_t max_tracked = 0;
      for (size_t i = 0; i < count; ++i) {
        pv2::RedirectHopEvent ev;
        ev.initiator_url = "https://news.example.invalid/";
        ev.hop_url = "https://trk" + std::to_string(i) + ".invalid/r";
        ev.destination_url = "https://dest.example.invalid/";
        ev.timestamp_ms = start_ts_ms + static_cast<int64_t>(i) * 1000;
        ev.dwell_ms = dwell_ms;
        ev.accessed_storage = true;
        ev.had_user_interaction = false;
        ev.is_redirect = true;
        if (ledger.RecordRedirectHop(ev) ==
            pv2::BounceRecordOutcome::kRecordedBounce) {
          ++recorded;
        }
        if (ledger.TrackedSiteCount() > max_tracked) {
          max_tracked = ledger.TrackedSiteCount();
        }
      }
      std::ostringstream js;
      js << "{\"recorded_count\":" << recorded
         << ",\"tracked_count\":" << ledger.TrackedSiteCount()
         << ",\"pending_count\":" << ledger.PendingBounceCount()
         << ",\"max_observed_tracked\":" << max_tracked << "}";
      EmitHexLine(js.str());
    } else if (op == "LEDGER_CLEAR") {
      ledger.Clear();
      std::cout << "OK\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
