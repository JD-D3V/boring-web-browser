// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PERMISSIONS_PERMISSIONS_AUDIT_H_
#define COMPONENTS_BORING_PERMISSIONS_PERMISSIONS_AUDIT_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::permissions {

// Pure C++20 Site Permissions & Privacy Audit engine (zero //chrome/,
// //content/, or //base/ dependencies). Classifies active site permission
// grants by risk tier, detects stale (>60d) unused permissions, preserves
// policy-managed grants as strictly read-only, and builds deterministic
// single-grant and bulk-revoke plans.

inline constexpr int64_t kStalePermissionDays = 60;
inline constexpr int64_t kSecondsPerDay = 86400;
inline constexpr size_t kMaxAuditedPermissionEntries = 2000;
inline constexpr size_t kMaxOriginDisplayLength = 256;

enum class PermissionType {
  kCamera = 0,
  kMicrophone,
  kGeolocation,
  kNotifications,
  kClipboard,
  kUsb,
  kBluetooth,
  kSerial,
  kHid,
  kMidi,
  kAutoplay,
  kPopups,
  kJavaScript,
  kLocalNetwork,
  kIdleDetection,
  kWindowManagement,
};

enum class PermissionRiskTier {
  kLow = 0,
  kMedium = 1,
  kHigh = 2,
};

enum class BulkRevokeMode {
  kStaleOnly = 0,
  kHighRiskOnly = 1,
  kSingleSite = 2,
  kAllRevocable = 3,
};

struct PermissionTypeMeta {
  PermissionType type;
  std::string_view id;
  std::string_view label;
  PermissionRiskTier risk_tier;
  std::string_view risk_reason;
};

// Raw site permission rule collected from Chromium's HostContentSettingsMap
// (or synthesized by offline unit tests).
struct RawSitePermission {
  std::string primary_pattern;
  std::string secondary_pattern;
  std::string display_origin;
  PermissionType type = PermissionType::kCamera;
  bool is_allowed = true;
  bool is_policy_managed = false;
  bool is_user_modifiable = true;
  bool matches_all_hosts = false;
  bool is_expired = false;
  // Unix epoch seconds (0 means not recorded / unknown).
  int64_t last_used_epoch_sec = 0;
  int64_t last_visited_epoch_sec = 0;
  int64_t last_modified_epoch_sec = 0;
};

struct AuditedPermissionGrant {
  std::string primary_pattern;
  std::string secondary_pattern;
  std::string display_origin;
  PermissionType type = PermissionType::kCamera;
  std::string type_id;
  std::string type_label;
  PermissionRiskTier risk_tier = PermissionRiskTier::kLow;
  std::string risk_label;
  std::string risk_reason;
  bool is_policy_managed = false;
  bool can_revoke = false;
  bool is_stale = false;
  // -1 when no activity timestamp was recorded; otherwise >= 0 days.
  int64_t days_since_activity = -1;
  int64_t last_activity_epoch_sec = 0;
};

struct SitePermissionGroup {
  std::string display_origin;
  std::string primary_pattern;
  PermissionRiskTier highest_risk = PermissionRiskTier::kLow;
  size_t stale_count = 0;
  size_t policy_managed_count = 0;
  size_t revocable_count = 0;
  std::vector<AuditedPermissionGrant> grants;
};

struct PermissionsAuditReport {
  bool is_off_the_record = false;
  int64_t audited_at_epoch_sec = 0;
  int64_t stale_threshold_days = kStalePermissionDays;
  size_t total_grants = 0;
  size_t total_sites = 0;
  size_t high_risk_count = 0;
  size_t medium_risk_count = 0;
  size_t low_risk_count = 0;
  size_t stale_count = 0;
  size_t revocable_stale_count = 0;
  size_t revocable_high_risk_count = 0;
  size_t policy_managed_count = 0;
  std::vector<AuditedPermissionGrant> grants;
  std::vector<SitePermissionGroup> sites;
};

struct RevokeTarget {
  std::string primary_pattern;
  std::string secondary_pattern;
  PermissionType type = PermissionType::kCamera;
};

struct BulkRevokePlan {
  BulkRevokeMode mode = BulkRevokeMode::kStaleOnly;
  bool refused_off_the_record = false;
  std::vector<RevokeTarget> targets;
  size_t skipped_policy_managed = 0;
  size_t skipped_non_matching = 0;
};

// Catalog & metadata lookups.
std::span<const PermissionTypeMeta> GetAuditedPermissionTypes();
const PermissionTypeMeta& GetPermissionTypeMeta(PermissionType type);
std::optional<PermissionType> PermissionTypeFromId(std::string_view id);
std::string_view PermissionTypeToId(PermissionType type);

PermissionRiskTier ClassifyPermissionRisk(PermissionType type);
std::string_view PermissionRiskTierToString(PermissionRiskTier tier);
std::string_view PermissionRiskTierDisplayLabel(PermissionRiskTier tier);

std::optional<BulkRevokeMode> BulkRevokeModeFromString(std::string_view mode);
std::string_view BulkRevokeModeToString(BulkRevokeMode mode);

// Strips control characters, trims whitespace and trailing slashes, and clamps
// length for safe textContent display.
std::string SanitizePermissionOriginDisplay(std::string_view raw);

// Returns the most recent activity timestamp from |last_used_epoch_sec| and
// |last_visited_epoch_sec|, falling back to |last_modified_epoch_sec| only
// when neither usage nor visit timestamp is present.
int64_t MostRecentActivityEpochSec(int64_t last_used_epoch_sec,
                                   int64_t last_visited_epoch_sec,
                                   int64_t last_modified_epoch_sec);

// True when recorded activity is strictly older than |threshold_days| days
// before |now_epoch_sec|. Returns false (and sets |*out_days_since = -1|)
// when no positive activity timestamp is present.
bool IsPermissionStale(int64_t last_used_epoch_sec,
                       int64_t last_visited_epoch_sec,
                       int64_t last_modified_epoch_sec,
                       int64_t now_epoch_sec,
                       int64_t threshold_days = kStalePermissionDays,
                       int64_t* out_days_since = nullptr);

// Builds a deduplicated, sorted, bounded audit report from raw site grants.
// Only non-expired, non-wildcard ALLOW grants are included. Policy-managed
// grants are always preserved as read-only (can_revoke = false). In OTR mode,
// all grants are read-only (can_revoke = false).
PermissionsAuditReport BuildPermissionsAuditReport(
    const std::vector<RawSitePermission>& raw_grants,
    int64_t now_epoch_sec,
    bool is_off_the_record,
    int64_t stale_threshold_days = kStalePermissionDays);

// Plans a bulk revocation from |report|. Strictly refuses all mutations when
// |report.is_off_the_record| is true and strictly skips all policy-managed or
// non-revocable grants.
BulkRevokePlan PlanBulkRevoke(
    const PermissionsAuditReport& report,
    BulkRevokeMode mode,
    std::string_view site_filter = std::string_view());

// Plans revocation of a single specific site permission grant. Refuses in OTR
// mode and never targets policy-managed or non-revocable rules.
BulkRevokePlan PlanSingleRevoke(const PermissionsAuditReport& report,
                                std::string_view primary_pattern,
                                std::string_view secondary_pattern,
                                PermissionType type);

}  // namespace boring::permissions

#endif  // COMPONENTS_BORING_PERMISSIONS_PERMISSIONS_AUDIT_H_
