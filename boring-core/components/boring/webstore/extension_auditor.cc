// Copyright 2026 boring. BSD style license.

#include "components/boring/webstore/extension_auditor.h"

#include <algorithm>
#include <array>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace boring::webstore {

namespace {

std::string_view TrimAscii(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' ||
                        s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' ||
                        s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

bool IsHostPatternToken(std::string_view token) {
  const std::string low = ToLowerAscii(token);
  if (low == "<all_urls>") {
    return true;
  }
  return token.find("://") != std::string_view::npos;
}

bool IsBroadPublicSuffixWildcard(std::string_view host_lower) {
  if (!host_lower.starts_with("*.")) {
    return false;
  }
  const std::string_view suffix = host_lower.substr(2);
  if (suffix.empty()) {
    return true;
  }
  if (suffix.find('.') == std::string_view::npos) {
    return true;
  }
  static constexpr std::array<std::string_view, 10> kTwoLabelPublicSuffixes = {
      "ac.uk",  "co.jp",  "co.nz",  "co.uk",  "com.au",
      "com.br", "com.cn", "com.mx", "gov.uk", "org.uk",
  };
  for (std::string_view pub : kTwoLabelPublicSuffixes) {
    if (suffix == pub) {
      return true;
    }
  }
  return false;
}

std::string NormalizeHostToken(std::string_view raw) {
  const std::string_view trimmed = TrimAscii(raw);
  const std::string low = ToLowerAscii(trimmed);
  if (low == "<all_urls>") {
    return "<all_urls>";
  }
  const size_t sep = trimmed.find("://");
  if (sep == std::string_view::npos) {
    return std::string(trimmed);
  }
  const std::string scheme = ToLowerAscii(trimmed.substr(0, sep));
  const std::string_view rest = trimmed.substr(sep + 3);
  const size_t slash = rest.find('/');
  if (slash == std::string_view::npos) {
    return scheme + "://" + ToLowerAscii(rest);
  }
  const std::string host = ToLowerAscii(rest.substr(0, slash));
  const std::string_view path = rest.substr(slash);
  return scheme + "://" + host + std::string(path);
}

bool IsCautionStandaloneApi(std::string_view api) {
  static constexpr std::array<std::string_view, 12> kCautionApis = {
      "browsingData", "clipboardWrite", "cookies",    "desktopCapture",
      "downloads",    "history",        "management", "privacy",
      "scripting",    "tabCapture",     "userScripts", "webRequest",
  };
  for (std::string_view item : kCautionApis) {
    if (api == item) {
      return true;
    }
  }
  return false;
}

std::string DescribeCautionApi(std::string_view api) {
  if (api == "cookies") {
    return "Can read or change site cookies.";
  }
  if (api == "webRequest") {
    return "Can observe browser network requests.";
  }
  if (api == "scripting" || api == "userScripts") {
    return "Can inject scripts into allowed pages.";
  }
  if (api == "history") {
    return "Can read your browsing history.";
  }
  if (api == "downloads") {
    return "Can inspect or manage downloaded files.";
  }
  if (api == "management") {
    return "Can manage or disable other installed add-ons.";
  }
  if (api == "privacy") {
    return "Can change browser privacy settings.";
  }
  if (api == "browsingData") {
    return "Can clear browser history, cache, or cookies.";
  }
  if (api == "clipboardWrite") {
    return "Can modify your clipboard contents.";
  }
  if (api == "desktopCapture" || api == "tabCapture") {
    return "Can capture audio or video from tabs or your screen.";
  }
  return "Uses sensitive browser permissions.";
}

void AddFinding(std::vector<ExtensionAuditFinding>* findings,
                ExtensionAuditReasonCode code,
                ExtensionRiskLevel severity,
                std::string summary) {
  for (const ExtensionAuditFinding& existing : *findings) {
    if (existing.code == code && existing.summary == summary) {
      return;
    }
  }
  findings->push_back(ExtensionAuditFinding{code, severity, std::move(summary)});
}

}  // namespace

bool IsSideloadedInstallSource(ExtensionInstallSource source) {
  switch (source) {
    case ExtensionInstallSource::kUnpacked:
    case ExtensionInstallSource::kExternalPref:
    case ExtensionInstallSource::kExternalRegistry:
    case ExtensionInstallSource::kExternalPrefDownload:
    case ExtensionInstallSource::kCommandLine:
      return true;
    case ExtensionInstallSource::kInternal:
    case ExtensionInstallSource::kExternalPolicy:
    case ExtensionInstallSource::kExternalPolicyDownload:
    case ExtensionInstallSource::kComponent:
    case ExtensionInstallSource::kUnknown:
      return false;
  }
  return false;
}

bool IsBroadExtensionHostPattern(std::string_view pattern) {
  const std::string normalized = NormalizeHostToken(pattern);
  const std::string_view view(normalized);
  if (view.empty()) {
    return false;
  }
  if (view == "<all_urls>") {
    return true;
  }
  const size_t sep = view.find("://");
  if (sep == std::string_view::npos) {
    return false;
  }
  const std::string_view scheme = view.substr(0, sep);
  const std::string_view rest = view.substr(sep + 3);
  const size_t slash = rest.find('/');
  const std::string_view authority =
      (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  const size_t colon = authority.find(':');
  const std::string_view host =
      (colon == std::string_view::npos) ? authority : authority.substr(0, colon);

  if (scheme == "file" || scheme == "ftp") {
    return true;
  }
  if (host.empty() || host == "*" || host == "*.*") {
    return true;
  }
  if (IsBroadPublicSuffixWildcard(host)) {
    return true;
  }
  return false;
}

ExtensionAuditReport AuditInstalledExtension(const ExtensionAuditInput& input) {
  ExtensionAuditReport report;
  int score = 0;

  // 1. Inspect install source for sideloaded / unpacked origins.
  report.is_sideloaded = IsSideloadedInstallSource(input.install_source);
  switch (input.install_source) {
    case ExtensionInstallSource::kUnpacked:
      score += 30;
      AddFinding(&report.findings, ExtensionAuditReasonCode::kSideloadedUnpacked,
                 ExtensionRiskLevel::kCaution,
                 "Loaded as an unpacked developer add-on from disk, outside "
                 "the web store.");
      break;
    case ExtensionInstallSource::kExternalPref:
      score += 50;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kSideloadedExternalPref,
                 ExtensionRiskLevel::kHigh,
                 "Sideloaded by external software on this computer via "
                 "preference files.");
      break;
    case ExtensionInstallSource::kExternalRegistry:
      score += 50;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kSideloadedExternalRegistry,
                 ExtensionRiskLevel::kHigh,
                 "Sideloaded by external software via the Windows Registry.");
      break;
    case ExtensionInstallSource::kCommandLine:
      score += 55;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kSideloadedCommandLine,
                 ExtensionRiskLevel::kHigh,
                 "Loaded from a command-line switch outside normal "
                 "installation.");
      break;
    case ExtensionInstallSource::kExternalPrefDownload:
      score += 35;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kSideloadedExternalDownload,
                 ExtensionRiskLevel::kCaution,
                 "Installed externally from a third-party update address.");
      break;
    case ExtensionInstallSource::kInternal:
      if (!input.from_webstore) {
        score += 25;
        AddFinding(&report.findings,
                   ExtensionAuditReasonCode::kOffWebstoreInstall,
                   ExtensionRiskLevel::kCaution,
                   "Installed outside the web store; updates and signing are "
                   "not verified by the store.");
      }
      break;
    case ExtensionInstallSource::kExternalPolicy:
    case ExtensionInstallSource::kExternalPolicyDownload:
    case ExtensionInstallSource::kComponent:
    case ExtensionInstallSource::kUnknown:
      break;
  }

  // 2. Scan all host patterns (up to hard DoS cap 4096) for broad host access
  //    BEFORE truncating display/escalation sets at 512, preventing 512 benign
  //    lexicographically earlier entries from hiding https://*/* or <all_urls>.
  std::set<std::string> active_apis;
  std::set<std::string> active_hosts;
  std::vector<std::string> overflow_broad_hosts;
  constexpr size_t kMaxOverflowBroadHosts = 16;

  auto record_host = [&](std::string_view token) {
    const std::string normalized = NormalizeHostToken(token);
    const bool is_broad = IsBroadExtensionHostPattern(normalized);
    if (is_broad) {
      report.has_broad_host_access = true;
    }
    if (active_hosts.size() < kMaxAuditedPermissionsPerExtension) {
      active_hosts.insert(normalized);
    } else if (is_broad &&
               overflow_broad_hosts.size() < kMaxOverflowBroadHosts &&
               !active_hosts.contains(normalized) &&
               std::find(overflow_broad_hosts.begin(),
                         overflow_broad_hosts.end(),
                         normalized) == overflow_broad_hosts.end()) {
      overflow_broad_hosts.push_back(normalized);
    }
  };

  const size_t api_scan_limit = std::min(input.active_api_permissions.size(),
                                         kMaxScannedHostPatternsPerExtension);
  for (size_t i = 0; i < api_scan_limit; ++i) {
    const std::string_view token = TrimAscii(input.active_api_permissions[i]);
    if (token.empty()) {
      continue;
    }
    if (IsHostPatternToken(token)) {
      record_host(token);
    } else if (active_apis.size() < kMaxAuditedPermissionsPerExtension) {
      active_apis.emplace(token);
    }
  }

  const size_t host_scan_limit = std::min(input.active_host_permissions.size(),
                                          kMaxScannedHostPatternsPerExtension);
  for (size_t i = 0; i < host_scan_limit; ++i) {
    const std::string_view token = TrimAscii(input.active_host_permissions[i]);
    if (token.empty()) {
      continue;
    }
    record_host(token);
  }

  // 3. Check inherently high-risk standalone capabilities.
  if (active_apis.contains("debugger")) {
    score += 60;
    AddFinding(&report.findings, ExtensionAuditReasonCode::kHighRiskDebugger,
               ExtensionRiskLevel::kHigh,
               "Can attach the browser debugger to inspect or modify any open "
               "tab.");
  }
  if (active_apis.contains("nativeMessaging")) {
    score += 50;
    AddFinding(&report.findings,
               ExtensionAuditReasonCode::kHighRiskNativeMessaging,
               ExtensionRiskLevel::kHigh,
               "Can communicate directly with native programs on this "
               "computer.");
  }
  if (active_apis.contains("proxy")) {
    score += 55;
    AddFinding(&report.findings, ExtensionAuditReasonCode::kHighRiskProxy,
               ExtensionRiskLevel::kHigh,
               "Can redirect browser network traffic through custom proxy "
               "servers.");
  }
  if (active_apis.contains("webRequestBlocking")) {
    score += 50;
    AddFinding(&report.findings,
               ExtensionAuditReasonCode::kHighRiskWebRequestBlocking,
               ExtensionRiskLevel::kHigh,
               "Can intercept, modify, or block web traffic in real time.");
  }

  // 4. Check high-risk combinations with broad host permissions.
  const bool has_cookies = active_apis.contains("cookies");
  const bool has_web_request = active_apis.contains("webRequest") ||
                               active_apis.contains("webRequestAuthProvider");
  const bool has_scripting =
      active_apis.contains("scripting") || active_apis.contains("userScripts");
  const bool has_clipboard_read = active_apis.contains("clipboardRead");

  if (report.has_broad_host_access) {
    if (has_cookies) {
      report.has_high_risk_combo = true;
      score += 60;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kHighRiskBroadHostsAndCookies,
                 ExtensionRiskLevel::kHigh,
                 "Can read cookies and sign-in sessions across all websites.");
    }
    if (has_web_request) {
      report.has_high_risk_combo = true;
      score += 55;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kHighRiskBroadHostsAndWebRequest,
                 ExtensionRiskLevel::kHigh,
                 "Can observe network requests across all websites.");
    }
    if (has_scripting) {
      report.has_high_risk_combo = true;
      score += 55;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kHighRiskBroadHostsAndScripting,
                 ExtensionRiskLevel::kHigh,
                 "Can inject and run scripts on any website you visit.");
    }
    if (has_clipboard_read) {
      report.has_high_risk_combo = true;
      score += 55;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kHighRiskBroadHostsAndClipboard,
                 ExtensionRiskLevel::kHigh,
                 "Can read your clipboard and access pages across all "
                 "websites.");
    }
    if (!report.has_high_risk_combo) {
      score += 30;
      AddFinding(&report.findings, ExtensionAuditReasonCode::kCautionBroadHosts,
                 ExtensionRiskLevel::kCaution,
                 "Can read and change data on all websites you visit.");
    }
  }

  // 5. Check standalone caution-level permissions not already folded into a
  //    high-risk broad-host combination.
  if (has_clipboard_read && !report.has_broad_host_access) {
    score += 30;
    AddFinding(&report.findings,
               ExtensionAuditReasonCode::kCautionClipboardRead,
               ExtensionRiskLevel::kCaution,
               "Can read text and data copied to your clipboard.");
  }

  int caution_api_points = 0;
  for (const std::string& api : active_apis) {
    if (report.has_broad_host_access &&
        (api == "cookies" || api == "webRequest" || api == "scripting" ||
         api == "userScripts")) {
      continue;
    }
    if (!IsCautionStandaloneApi(api)) {
      continue;
    }
    if (caution_api_points < 35) {
      caution_api_points += 20;
      score += 20;
    }
    AddFinding(&report.findings, ExtensionAuditReasonCode::kCautionSensitiveApi,
               ExtensionRiskLevel::kCaution, DescribeCautionApi(api));
  }

  // 6. Compare granted vs active permissions for post-update escalations and
  //    inspect disable reasons from ExtensionPrefs.
  if (input.has_granted_permissions) {
    PermissionEscalationRequest esc_req;
    esc_req.extension_id = input.extension_id;
    esc_req.extension_name = input.extension_name;
    const size_t granted_api_limit =
        std::min(input.granted_api_permissions.size(),
                 kMaxAuditedPermissionsPerExtension);
    esc_req.old_manifest.permissions.assign(
        input.granted_api_permissions.begin(),
        input.granted_api_permissions.begin() +
            static_cast<std::ptrdiff_t>(granted_api_limit));
    const size_t granted_host_limit =
        std::min(input.granted_host_permissions.size(),
                 kMaxAuditedPermissionsPerExtension);
    esc_req.old_manifest.host_permissions.assign(
        input.granted_host_permissions.begin(),
        input.granted_host_permissions.begin() +
            static_cast<std::ptrdiff_t>(granted_host_limit));
    esc_req.new_manifest.permissions.assign(active_apis.begin(),
                                            active_apis.end());
    esc_req.new_manifest.host_permissions.assign(active_hosts.begin(),
                                                 active_hosts.end());
    for (const std::string& broad_host : overflow_broad_hosts) {
      esc_req.new_manifest.host_permissions.push_back(broad_host);
    }

    report.escalation_report = AnalyzePermissionEscalation(esc_req);
    if (report.escalation_report.has_high_risk_escalation) {
      report.has_permission_escalation = true;
      score += 60;
      AddFinding(&report.findings,
                 ExtensionAuditReasonCode::kPermissionEscalationDetected,
                 ExtensionRiskLevel::kHigh,
                 "Active permissions exceed previously granted access with "
                 "high-risk capabilities.");
    } else if (!report.escalation_report.newly_added_host_permissions.empty() ||
               !report.escalation_report.newly_added_permissions.empty()) {
      // Only flag ungranted additions when new hosts or caution-level APIs
      // appeared beyond previously granted permissions.
      bool notable =
          !report.escalation_report.newly_added_host_permissions.empty();
      if (!notable) {
        for (const std::string& added :
             report.escalation_report.newly_added_permissions) {
          if (IsCautionStandaloneApi(added) || added == "clipboardRead" ||
              added == "debugger" || added == "nativeMessaging" ||
              added == "proxy" || added == "webRequestBlocking") {
            notable = true;
            break;
          }
        }
      }
      if (notable) {
        report.has_permission_escalation = true;
        score += 25;
        AddFinding(&report.findings,
                   ExtensionAuditReasonCode::kPermissionEscalationDetected,
                   ExtensionRiskLevel::kCaution,
                   "Active permissions expanded beyond previously granted "
                   "access.");
      }
    }
  }

  if (input.escalated_permissions_flag ||
      input.disabled_for_permission_increase) {
    report.has_permission_escalation = true;
    score += 55;
    AddFinding(&report.findings,
               ExtensionAuditReasonCode::kDisabledForPermissionIncrease,
               ExtensionRiskLevel::kHigh,
               "Paused after an update requested broader permissions; review "
               "before re-enabling.");
  }

  if (input.disabled_unverified_or_corrupted) {
    score += 60;
    AddFinding(&report.findings,
               ExtensionAuditReasonCode::kDisabledUnverifiedOrCorrupted,
               ExtensionRiskLevel::kHigh,
               "Disabled because its files could not be verified or appeared "
               "corrupted.");
  }

  // 7. Sort findings (highest severity first) and finalize calm summary.
  std::stable_sort(report.findings.begin(), report.findings.end(),
                   [](const ExtensionAuditFinding& a,
                      const ExtensionAuditFinding& b) {
                     if (a.severity != b.severity) {
                       return static_cast<int>(a.severity) >
                              static_cast<int>(b.severity);
                     }
                     return static_cast<int>(a.code) < static_cast<int>(b.code);
                   });

  bool has_high = false;
  bool has_caution = false;
  for (const ExtensionAuditFinding& finding : report.findings) {
    if (finding.severity == ExtensionRiskLevel::kHigh) {
      has_high = true;
    } else if (finding.severity == ExtensionRiskLevel::kCaution) {
      has_caution = true;
    }
    if (report.plain_reasons.size() < kMaxAuditReasonsReturned &&
        std::find(report.plain_reasons.begin(), report.plain_reasons.end(),
                  finding.summary) == report.plain_reasons.end()) {
      report.plain_reasons.push_back(finding.summary);
    }
  }

  report.risk_score = std::clamp(score, 0, 100);
  if (has_high || report.risk_score >= 50) {
    report.risk_level = ExtensionRiskLevel::kHigh;
  } else if (has_caution || report.risk_score >= 20) {
    report.risk_level = ExtensionRiskLevel::kCaution;
  } else {
    report.risk_level = ExtensionRiskLevel::kLow;
  }

  report.badge_label = ExtensionRiskBadgeLabel(report.risk_level);
  switch (report.risk_level) {
    case ExtensionRiskLevel::kHigh:
      report.summary =
          "High-access or sideloaded add-on. Keep on only if you trust it.";
      break;
    case ExtensionRiskLevel::kCaution:
      report.summary =
          "Broad or sensitive permissions. Review what sites it can access.";
      break;
    case ExtensionRiskLevel::kLow:
      report.summary = "Standard permissions.";
      break;
  }

  return report;
}

const char* ExtensionRiskLevelToString(ExtensionRiskLevel level) {
  switch (level) {
    case ExtensionRiskLevel::kLow:
      return "low";
    case ExtensionRiskLevel::kCaution:
      return "caution";
    case ExtensionRiskLevel::kHigh:
      return "high";
  }
  return "low";
}

const char* ExtensionRiskBadgeLabel(ExtensionRiskLevel level) {
  switch (level) {
    case ExtensionRiskLevel::kLow:
      return "Low";
    case ExtensionRiskLevel::kCaution:
      return "Caution";
    case ExtensionRiskLevel::kHigh:
      return "High";
  }
  return "Low";
}

const char* ExtensionInstallSourceToString(ExtensionInstallSource source) {
  switch (source) {
    case ExtensionInstallSource::kInternal:
      return "internal";
    case ExtensionInstallSource::kUnpacked:
      return "unpacked";
    case ExtensionInstallSource::kExternalPref:
      return "external_pref";
    case ExtensionInstallSource::kExternalRegistry:
      return "external_registry";
    case ExtensionInstallSource::kExternalPrefDownload:
      return "external_pref_download";
    case ExtensionInstallSource::kExternalPolicy:
      return "external_policy";
    case ExtensionInstallSource::kExternalPolicyDownload:
      return "external_policy_download";
    case ExtensionInstallSource::kCommandLine:
      return "command_line";
    case ExtensionInstallSource::kComponent:
      return "component";
    case ExtensionInstallSource::kUnknown:
      return "unknown";
  }
  return "unknown";
}

const char* ExtensionAuditReasonCodeToString(ExtensionAuditReasonCode code) {
  switch (code) {
    case ExtensionAuditReasonCode::kSideloadedUnpacked:
      return "sideloaded_unpacked";
    case ExtensionAuditReasonCode::kSideloadedExternalPref:
      return "sideloaded_external_pref";
    case ExtensionAuditReasonCode::kSideloadedExternalRegistry:
      return "sideloaded_external_registry";
    case ExtensionAuditReasonCode::kSideloadedCommandLine:
      return "sideloaded_command_line";
    case ExtensionAuditReasonCode::kSideloadedExternalDownload:
      return "sideloaded_external_download";
    case ExtensionAuditReasonCode::kHighRiskDebugger:
      return "high_risk_debugger";
    case ExtensionAuditReasonCode::kHighRiskNativeMessaging:
      return "high_risk_native_messaging";
    case ExtensionAuditReasonCode::kHighRiskProxy:
      return "high_risk_proxy";
    case ExtensionAuditReasonCode::kHighRiskWebRequestBlocking:
      return "high_risk_web_request_blocking";
    case ExtensionAuditReasonCode::kHighRiskBroadHostsAndCookies:
      return "high_risk_broad_hosts_and_cookies";
    case ExtensionAuditReasonCode::kHighRiskBroadHostsAndWebRequest:
      return "high_risk_broad_hosts_and_web_request";
    case ExtensionAuditReasonCode::kHighRiskBroadHostsAndScripting:
      return "high_risk_broad_hosts_and_scripting";
    case ExtensionAuditReasonCode::kHighRiskBroadHostsAndClipboard:
      return "high_risk_broad_hosts_and_clipboard";
    case ExtensionAuditReasonCode::kCautionBroadHosts:
      return "caution_broad_hosts";
    case ExtensionAuditReasonCode::kCautionClipboardRead:
      return "caution_clipboard_read";
    case ExtensionAuditReasonCode::kCautionSensitiveApi:
      return "caution_sensitive_api";
    case ExtensionAuditReasonCode::kPermissionEscalationDetected:
      return "permission_escalation_detected";
    case ExtensionAuditReasonCode::kDisabledForPermissionIncrease:
      return "disabled_for_permission_increase";
    case ExtensionAuditReasonCode::kDisabledUnverifiedOrCorrupted:
      return "disabled_unverified_or_corrupted";
    case ExtensionAuditReasonCode::kOffWebstoreInstall:
      return "off_webstore_install";
  }
  return "unknown";
}

}  // namespace boring::webstore
