// Standalone C++20 probe exercising the real production Widevine/DRM Edge
// handoff URI builder and prompt policy (components/boring/drm_handoff).
// See boring-core/tools/tests/test_drm_handoff.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/drm_handoff/drm_handoff.h"

namespace dh = boring::drm_handoff;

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

const char* RejectReasonName(dh::RejectReason r) {
  switch (r) {
    case dh::RejectReason::kOk:
      return "ok";
    case dh::RejectReason::kEmptyUrl:
      return "empty_url";
    case dh::RejectReason::kUrlTooLong:
      return "url_too_long";
    case dh::RejectReason::kUnsafeCharacters:
      return "unsafe_characters";
    case dh::RejectReason::kUnsupportedScheme:
      return "unsupported_scheme";
    case dh::RejectReason::kCredentialsNotAllowed:
      return "credentials_not_allowed";
    case dh::RejectReason::kInvalidPort:
      return "invalid_port";
    case dh::RejectReason::kPrivateOrLocalHost:
      return "private_or_local_host";
    case dh::RejectReason::kIpLiteralNotAllowed:
      return "ip_literal_not_allowed";
    case dh::RejectReason::kInvalidHost:
      return "invalid_host";
  }
  return "unknown";
}

const char* TriggerName(dh::PromptTrigger t) {
  switch (t) {
    case dh::PromptTrigger::kNone:
      return "none";
    case dh::PromptTrigger::kKnownDrmSite:
      return "known_drm_site";
    case dh::PromptTrigger::kEmeKeySystemUnavailable:
      return "eme_key_system_unavailable";
    case dh::PromptTrigger::kBoth:
      return "both";
  }
  return "unknown";
}

const char* DecisionReasonName(dh::DecisionReason r) {
  switch (r) {
    case dh::DecisionReason::kPromptEligible:
      return "prompt_eligible";
    case dh::DecisionReason::kDrmAlreadyAvailable:
      return "drm_already_available";
    case dh::DecisionReason::kUnsupportedPlatform:
      return "unsupported_platform";
    case dh::DecisionReason::kInvalidOrUnsafeUrl:
      return "invalid_or_unsafe_url";
    case dh::DecisionReason::kNoDrmSignal:
      return "no_drm_signal";
    case dh::DecisionReason::kNonProprietaryKeySystem:
      return "non_proprietary_key_system";
    case dh::DecisionReason::kGloballyDisabled:
      return "globally_disabled";
    case dh::DecisionReason::kSiteDismissed:
      return "site_dismissed";
  }
  return "unknown";
}

const char* LaunchStatusName(dh::LaunchStatus s) {
  switch (s) {
    case dh::LaunchStatus::kReady:
      return "ready";
    case dh::LaunchStatus::kUserConsentRequired:
      return "user_consent_required";
    case dh::LaunchStatus::kUnsupportedPlatform:
      return "unsupported_platform";
    case dh::LaunchStatus::kInvalidOrUnsafeUrl:
      return "invalid_or_unsafe_url";
  }
  return "unknown";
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

}  // namespace

int main() {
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

    if (op == "BUILD") {
      std::string url_hex;
      in >> url_hex;
      const dh::UriBuildResult res =
          dh::BuildEdgeHandoffUri(FromHexStr(url_hex));
      std::cout << RejectReasonName(res.reason) << " " << ToHexStr(res.uri)
                << " " << ToHexStr(res.normalized_url) << " "
                << ToHexStr(res.host) << " " << ToHexStr(res.site_key) << "\n";
    } else if (op == "KNOWN") {
      std::string host_hex;
      in >> host_hex;
      const dh::KnownDrmSite* site =
          dh::FindKnownDrmSite(FromHexStr(host_hex));
      if (site) {
        std::cout << "YES " << ToHexStr(site->domain) << " "
                  << ToHexStr(site->display_name) << "\n";
      } else {
        std::cout << "NO - -\n";
      }
    } else if (op == "KEY_SYSTEM") {
      std::string ks_hex;
      in >> ks_hex;
      std::cout << (dh::IsWidevineOrDrmKeySystem(FromHexStr(ks_hex)) ? "1"
                                                                     : "0")
                << "\n";
    } else if (op == "POLICY") {
      std::string url_hex, ks_hex, dismissed_hex;
      int drm_avail = 0;
      int eme_failed = 0;
      int prompt_known = 1;
      int global_never = 0;
      int incognito = 0;
      int is_windows = 1;
      in >> url_hex >> drm_avail >> eme_failed >> ks_hex >> prompt_known >>
          global_never >> dismissed_hex >> incognito >> is_windows;
      dh::PromptPolicyInput p;
      p.url = FromHexStr(url_hex);
      p.drm_playback_available = drm_avail != 0;
      p.eme_key_system_failed = eme_failed != 0;
      p.eme_key_system = FromHexStr(ks_hex);
      p.prompt_on_known_drm_site = prompt_known != 0;
      p.global_never_ask = global_never != 0;
      p.dismissed_sites = SplitCsv(FromHexStr(dismissed_hex));
      p.is_incognito = incognito != 0;
      p.is_windows = is_windows != 0;

      const dh::HandoffDecision d = dh::EvaluateHandoffPolicy(p);
      std::cout << (d.should_prompt ? 1 : 0) << " "
                << (d.can_launch_on_user_click ? 1 : 0) << " "
                << (d.auto_launch_allowed ? 1 : 0) << " "
                << (d.can_persist_dismissal ? 1 : 0) << " "
                << TriggerName(d.trigger) << " " << DecisionReasonName(d.reason)
                << " " << RejectReasonName(d.url_reject_reason) << " "
                << ToHexStr(d.site_key) << " "
                << ToHexStr(d.site_display_name) << " "
                << ToHexStr(d.handoff_uri) << " " << ToHexStr(d.copy.title)
                << " " << ToHexStr(d.copy.body) << " "
                << ToHexStr(d.copy.open_button) << " "
                << ToHexStr(d.copy.dismiss_button) << " "
                << ToHexStr(d.copy.never_ask_site_button) << "\n";
    } else if (op == "LAUNCH") {
      std::string url_hex;
      int gesture = 0;
      int confirmed = 0;
      int is_windows = 1;
      in >> url_hex >> gesture >> confirmed >> is_windows;
      dh::ExplicitLaunchRequest req;
      req.url = FromHexStr(url_hex);
      req.explicit_user_gesture = gesture != 0;
      req.user_confirmed_prompt = confirmed != 0;
      req.is_windows = is_windows != 0;
      const dh::ExplicitLaunchResult res = dh::PrepareExplicitUserLaunch(req);
      std::cout << LaunchStatusName(res.status) << " "
                << RejectReasonName(res.url_reject_reason) << " "
                << ToHexStr(res.uri) << "\n";
    } else if (op == "DISMISS_TEST") {
      std::vector<std::string> list;
      const bool a1 = dh::AddDismissedSite("www.netflix.com", &list);
      const bool a2 = dh::AddDismissedSite("NETFLIX.COM", &list);
      const bool a3 = dh::AddDismissedSite("stream.example.org", &list);
      const bool has_nf = dh::IsSiteDismissed("watch.netflix.com", list);
      const bool r1 = dh::RemoveDismissedSite("netflix.com", &list);
      const bool has_nf_after = dh::IsSiteDismissed("netflix.com", list);
      std::cout << (a1 ? 1 : 0) << " " << (a2 ? 1 : 0) << " " << (a3 ? 1 : 0)
                << " " << (has_nf ? 1 : 0) << " " << (r1 ? 1 : 0) << " "
                << (has_nf_after ? 1 : 0) << " " << list.size() << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
