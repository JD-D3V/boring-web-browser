// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_WEBSTORE_EXTENSION_AUDITOR_H_
#define COMPONENTS_BORING_WEBSTORE_EXTENSION_AUDITOR_H_

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/webstore/webstore_integrity.h"

namespace boring::webstore {

// Hard cap on processed display/escalation lists per extension, plus a higher
// bounded scan cap for broad host-pattern detection so lexicographical padding
// (e.g. 512 benign http:// entries before https://*/*) cannot evade scoring.
inline constexpr size_t kMaxAuditedPermissionsPerExtension = 512;
inline constexpr size_t kMaxScannedHostPatternsPerExtension = 4096;
inline constexpr size_t kMaxAuditReasonsReturned = 6;

enum class ExtensionInstallSource {
  kInternal = 0,
  kUnpacked,
  kExternalPref,
  kExternalRegistry,
  kExternalPrefDownload,
  kExternalPolicy,
  kExternalPolicyDownload,
  kCommandLine,
  kComponent,
  kUnknown,
};

enum class ExtensionRiskLevel {
  kLow = 0,
  kCaution,
  kHigh,
};

enum class ExtensionAuditReasonCode {
  kSideloadedUnpacked = 0,
  kSideloadedExternalPref,
  kSideloadedExternalRegistry,
  kSideloadedCommandLine,
  kSideloadedExternalDownload,
  kHighRiskDebugger,
  kHighRiskNativeMessaging,
  kHighRiskProxy,
  kHighRiskWebRequestBlocking,
  kHighRiskBroadHostsAndCookies,
  kHighRiskBroadHostsAndWebRequest,
  kHighRiskBroadHostsAndScripting,
  kHighRiskBroadHostsAndClipboard,
  kCautionBroadHosts,
  kCautionClipboardRead,
  kCautionSensitiveApi,
  kPermissionEscalationDetected,
  kDisabledForPermissionIncrease,
  kDisabledUnverifiedOrCorrupted,
  kOffWebstoreInstall,
};

struct ExtensionAuditFinding {
  ExtensionAuditReasonCode code =
      ExtensionAuditReasonCode::kCautionSensitiveApi;
  ExtensionRiskLevel severity = ExtensionRiskLevel::kCaution;
  std::string summary;
};

struct ExtensionAuditInput {
  std::string extension_id;
  std::string extension_name;
  ExtensionInstallSource install_source = ExtensionInstallSource::kInternal;
  bool from_webstore = true;
  bool enabled = true;
  // Active API permissions and effective host patterns from PermissionsData.
  std::vector<std::string> active_api_permissions;
  std::vector<std::string> active_host_permissions;
  // Optional previously granted permissions from ExtensionPrefs. When
  // `has_granted_permissions` is true, granted vs active permissions are
  // compared via AnalyzePermissionEscalation() to detect silent escalations.
  bool has_granted_permissions = false;
  std::vector<std::string> granted_api_permissions;
  std::vector<std::string> granted_host_permissions;
  // Disable/escalation signals from ExtensionPrefs.
  bool escalated_permissions_flag = false;
  bool disabled_for_permission_increase = false;
  bool disabled_unverified_or_corrupted = false;
};

struct ExtensionAuditReport {
  ExtensionRiskLevel risk_level = ExtensionRiskLevel::kLow;
  int risk_score = 0;
  bool is_sideloaded = false;
  bool has_broad_host_access = false;
  bool has_high_risk_combo = false;
  bool has_permission_escalation = false;
  std::vector<ExtensionAuditFinding> findings;
  std::vector<std::string> plain_reasons;
  std::string badge_label;
  std::string summary;
  PermissionEscalationReport escalation_report;
};

// Returns true when `source` represents a sideloaded, unpacked, external, or
// command-line install origin outside normal web store installation.
bool IsSideloadedInstallSource(ExtensionInstallSource source);

// Returns true when `pattern` grants broad multi-site or local-file access
// (for example `<all_urls>`, `*://*/*`, `https://*/*`, `http://*/*`,
// `file:///*`, or broad TLD wildcards such as `*://*.com/*`).
bool IsBroadExtensionHostPattern(std::string_view pattern);

// Scores an installed extension's runtime risk level (`Low`, `Caution`, `High`)
// with calm plain-language reasons covering sideloaded origins, high-risk
// permissions and combinations, and post-update permission escalations.
ExtensionAuditReport AuditInstalledExtension(const ExtensionAuditInput& input);

const char* ExtensionRiskLevelToString(ExtensionRiskLevel level);
const char* ExtensionRiskBadgeLabel(ExtensionRiskLevel level);
const char* ExtensionInstallSourceToString(ExtensionInstallSource source);
const char* ExtensionAuditReasonCodeToString(ExtensionAuditReasonCode code);

}  // namespace boring::webstore

#endif  // COMPONENTS_BORING_WEBSTORE_EXTENSION_AUDITOR_H_
