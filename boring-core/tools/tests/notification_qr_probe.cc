// Standalone C++ probe for notification_guard and qr_url_guard.
// Compiled without Chromium by test_notification_and_qr_guards.py.
//
// Reads one tab-separated request per line from stdin (hex-encoded text args):
//   trap    <hex_text>
//   payload <hex_title> <hex_body> <hex_origin_host>
//   perm    <host> <scheme> <familiarity> <lookalike> <punycode> <popunder>
//           <gesture> <scam_tab> <dismissals> <hex_page_text>
//   url     <hex_url>
//   qr      <hex_payload>

#include <iostream>
#include <string>
#include <vector>

#include "components/boring/guards/notification_guard.h"
#include "components/boring/guards/qr_url_guard.h"

namespace {

using namespace boring::guards;

std::string Unhex(const std::string& hex) {
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
  }
  return out;
}

std::vector<std::string> Split(const std::string& line) {
  std::vector<std::string> parts;
  size_t start = 0;
  for (;;) {
    const size_t tab = line.find('\t', start);
    if (tab == std::string::npos) {
      parts.push_back(line.substr(start));
      return parts;
    }
    parts.push_back(line.substr(start, tab - start));
    start = tab + 1;
  }
}

const char* TrapKindName(NotificationTrapKind k) {
  switch (k) {
    case NotificationTrapKind::kNone:
      return "none";
    case NotificationTrapKind::kFakeCaptchaVerification:
      return "captcha";
    case NotificationTrapKind::kFakeMediaOrDownloadGate:
      return "media_download";
    case NotificationTrapKind::kFakeSecurityOrVirusAlert:
      return "security_virus";
  }
  return "none";
}

const char* ScamKindName(NotificationScamKind k) {
  switch (k) {
    case NotificationScamKind::kNone:
      return "none";
    case NotificationScamKind::kFakeAntivirusAlert:
      return "fake_av";
    case NotificationScamKind::kFakeSystemAlert:
      return "fake_system";
    case NotificationScamKind::kFakeUrgentAccountScam:
      return "fake_account";
  }
  return "none";
}

const char* DecisionName(NotificationPermissionDecision d) {
  switch (d) {
    case NotificationPermissionDecision::kAllowPrompt:
      return "allow";
    case NotificationPermissionDecision::kQuietPrompt:
      return "quiet";
    case NotificationPermissionDecision::kBlockRequest:
      return "block";
  }
  return "allow";
}

SiteFamiliarity ParseFamiliarity(const std::string& s) {
  if (s == "known") return SiteFamiliarity::kKnown;
  if (s == "new") return SiteFamiliarity::kNewToYou;
  if (s == "blocked") return SiteFamiliarity::kBlockedOrScamListed;
  return SiteFamiliarity::kUnknown;
}

const char* RiskLevelName(DestinationRiskLevel lvl) {
  switch (lvl) {
    case DestinationRiskLevel::kSafe:
      return "safe";
    case DestinationRiskLevel::kCaution:
      return "caution";
    case DestinationRiskLevel::kDanger:
      return "danger";
  }
  return "safe";
}

std::string FlagsCsv(const DestinationRiskReport& r) {
  std::vector<const char*> names;
  if (HasRiskFlag(r, DestinationRiskFlag::kDangerousScheme)) {
    names.push_back("scheme");
  }
  if (HasRiskFlag(r, DestinationRiskFlag::kCredentialInUrl)) {
    names.push_back("cred");
  }
  if (HasRiskFlag(r, DestinationRiskFlag::kRawIpHost)) {
    names.push_back("raw_ip");
  }
  if (HasRiskFlag(r, DestinationRiskFlag::kOpenRedirectChain)) {
    names.push_back("redirect");
  }
  if (HasRiskFlag(r, DestinationRiskFlag::kPunycodeOrIdnSpoof)) {
    names.push_back("idn");
  }
  if (HasRiskFlag(r, DestinationRiskFlag::kUrlShortener)) {
    names.push_back("shortener");
  }
  std::string out;
  for (size_t i = 0; i < names.size(); ++i) {
    if (i > 0) out.push_back(',');
    out.append(names[i]);
  }
  return out;
}

void PrintReport(const DestinationRiskReport& r) {
  std::string joined;
  for (size_t i = 0; i < r.reasons.size(); ++i) {
    if (i > 0) joined.append(" | ");
    joined.append(r.reasons[i]);
  }
  std::cout << RiskLevelName(r.level) << "\t" << FlagsCsv(r) << "\t"
            << (r.needs_preview ? "1" : "0") << "\t" << r.scheme << "\t"
            << r.host << "\t" << r.embedded_target << "\t" << r.summary << "\t"
            << joined << "\n";
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    const std::vector<std::string> p = Split(line);
    if (p[0] == "trap" && p.size() == 2) {
      const NotificationTrapResult res =
          ClassifyNotificationPermissionTrap(Unhex(p[1]));
      std::cout << (res.is_trap ? "1" : "0") << "\t" << TrapKindName(res.kind)
                << "\t" << res.reason << "\n";
    } else if (p[0] == "payload" && p.size() == 4) {
      const NotificationPayloadResult res =
          ClassifyNotificationPayload(Unhex(p[1]), Unhex(p[2]), Unhex(p[3]));
      std::cout << (res.is_scam ? "1" : "0") << "\t" << ScamKindName(res.kind)
                << "\t" << res.reason << "\n";
    } else if (p[0] == "perm" && p.size() == 11) {
      NotificationPermissionContext ctx;
      ctx.host = p[1];
      ctx.scheme = p[2];
      ctx.familiarity = ParseFamiliarity(p[3]);
      ctx.is_lookalike = (p[4] == "1");
      ctx.is_punycode_spoof = (p[5] == "1");
      ctx.is_popunder_or_unsolicited = (p[6] == "1");
      ctx.has_user_gesture = (p[7] == "1");
      ctx.tab_looks_like_scam = (p[8] == "1");
      ctx.prior_dismissals = std::stoi(p[9]);
      ctx.page_text = Unhex(p[10]);
      const NotificationPermissionVerdict v =
          EvaluateNotificationPermission(ctx);
      std::cout << DecisionName(v.decision) << "\t"
                << TrapKindName(v.trap_kind) << "\t"
                << (v.is_free_hosting_tenant ? "1" : "0") << "\t"
                << (v.is_raw_ip ? "1" : "0") << "\t"
                << (v.is_known_communication_site ? "1" : "0") << "\t"
                << v.reason << "\n";
    } else if (p[0] == "url" && p.size() == 2) {
      PrintReport(AnalyzeDestinationUrl(Unhex(p[1])));
    } else if (p[0] == "qr" && p.size() == 2) {
      PrintReport(AnalyzeQrPayload(Unhex(p[1])));
    } else {
      std::cout << "bad request\n";
    }
  }
  return 0;
}
