// Copyright 2026 boring. BSD style license.

#include "components/boring/permissions/permissions_audit.h"

#include <algorithm>
#include <array>
#include <map>
#include <tuple>
#include <utility>

namespace boring::permissions {

namespace {

inline constexpr std::array<PermissionTypeMeta, 16> kPermissionCatalog = {{
    {PermissionType::kCamera, "camera", "Camera", PermissionRiskTier::kHigh,
     "Can record video through your camera."},
    {PermissionType::kMicrophone, "microphone", "Microphone",
     PermissionRiskTier::kHigh, "Can record audio through your microphone."},
    {PermissionType::kGeolocation, "geolocation", "Location",
     PermissionRiskTier::kHigh, "Can read your physical location."},
    {PermissionType::kNotifications, "notifications", "Notifications",
     PermissionRiskTier::kMedium, "Can send system notifications."},
    {PermissionType::kClipboard, "clipboard", "Clipboard",
     PermissionRiskTier::kHigh,
     "Can read and write text or data on your clipboard."},
    {PermissionType::kUsb, "usb", "USB devices", PermissionRiskTier::kHigh,
     "Can communicate directly with connected USB hardware."},
    {PermissionType::kBluetooth, "bluetooth", "Bluetooth",
     PermissionRiskTier::kHigh,
     "Can scan for and connect to nearby Bluetooth devices."},
    {PermissionType::kSerial, "serial", "Serial ports",
     PermissionRiskTier::kHigh,
     "Can communicate directly with connected serial hardware."},
    {PermissionType::kHid, "hid", "HID devices", PermissionRiskTier::kHigh,
     "Can communicate directly with USB/Bluetooth input devices."},
    {PermissionType::kMidi, "midi", "MIDI SysEx", PermissionRiskTier::kMedium,
     "Can send system-exclusive messages to MIDI hardware."},
    {PermissionType::kAutoplay, "autoplay", "Autoplay",
     PermissionRiskTier::kLow,
     "Can automatically start playing media with sound."},
    {PermissionType::kPopups, "popups", "Pop-ups & redirects",
     PermissionRiskTier::kMedium,
     "Can open pop-up windows and automatic redirects."},
    {PermissionType::kJavaScript, "javascript", "JavaScript",
     PermissionRiskTier::kLow, "Explicitly allowed to run JavaScript."},
    {PermissionType::kLocalNetwork, "local_network", "Local network",
     PermissionRiskTier::kHigh,
     "Can connect to devices and routers on your local network."},
    {PermissionType::kIdleDetection, "idle_detection", "Idle detection",
     PermissionRiskTier::kMedium,
     "Can detect when you are active or away from your device."},
    {PermissionType::kWindowManagement, "window_management",
     "Window management", PermissionRiskTier::kMedium,
     "Can inspect multi-monitor layouts and place windows on screens."},
}};

std::string AsciiLower(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char ch : input) {
    if (ch >= 'A' && ch <= 'Z') {
      out.push_back(static_cast<char>(ch - 'A' + 'a'));
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

std::string NormalizeSecondaryPattern(std::string_view raw) {
  std::string cleaned = SanitizePermissionOriginDisplay(raw);
  return cleaned.empty() ? std::string("*") : cleaned;
}

int RiskRank(PermissionRiskTier tier) {
  switch (tier) {
    case PermissionRiskTier::kHigh:
      return 2;
    case PermissionRiskTier::kMedium:
      return 1;
    case PermissionRiskTier::kLow:
      return 0;
  }
  return 0;
}

}  // namespace

std::span<const PermissionTypeMeta> GetAuditedPermissionTypes() {
  return kPermissionCatalog;
}

const PermissionTypeMeta& GetPermissionTypeMeta(PermissionType type) {
  for (const PermissionTypeMeta& meta : kPermissionCatalog) {
    if (meta.type == type) {
      return meta;
    }
  }
  return kPermissionCatalog[0];
}

std::optional<PermissionType> PermissionTypeFromId(std::string_view id) {
  const std::string lower = AsciiLower(id);
  for (const PermissionTypeMeta& meta : kPermissionCatalog) {
    if (meta.id == lower) {
      return meta.type;
    }
  }
  return std::nullopt;
}

std::string_view PermissionTypeToId(PermissionType type) {
  return GetPermissionTypeMeta(type).id;
}

PermissionRiskTier ClassifyPermissionRisk(PermissionType type) {
  return GetPermissionTypeMeta(type).risk_tier;
}

std::string_view PermissionRiskTierToString(PermissionRiskTier tier) {
  switch (tier) {
    case PermissionRiskTier::kHigh:
      return "high";
    case PermissionRiskTier::kMedium:
      return "medium";
    case PermissionRiskTier::kLow:
      return "low";
  }
  return "low";
}

std::string_view PermissionRiskTierDisplayLabel(PermissionRiskTier tier) {
  switch (tier) {
    case PermissionRiskTier::kHigh:
      return "High";
    case PermissionRiskTier::kMedium:
      return "Medium";
    case PermissionRiskTier::kLow:
      return "Low";
  }
  return "Low";
}

std::optional<BulkRevokeMode> BulkRevokeModeFromString(std::string_view mode) {
  const std::string lower = AsciiLower(mode);
  if (lower == "stale" || lower == "stale_only") {
    return BulkRevokeMode::kStaleOnly;
  }
  if (lower == "high_risk" || lower == "high_risk_only") {
    return BulkRevokeMode::kHighRiskOnly;
  }
  if (lower == "site" || lower == "single_site") {
    return BulkRevokeMode::kSingleSite;
  }
  if (lower == "all" || lower == "all_revocable") {
    return BulkRevokeMode::kAllRevocable;
  }
  return std::nullopt;
}

std::string_view BulkRevokeModeToString(BulkRevokeMode mode) {
  switch (mode) {
    case BulkRevokeMode::kStaleOnly:
      return "stale";
    case BulkRevokeMode::kHighRiskOnly:
      return "high_risk";
    case BulkRevokeMode::kSingleSite:
      return "single_site";
    case BulkRevokeMode::kAllRevocable:
      return "all";
  }
  return "stale";
}

std::string SanitizePermissionOriginDisplay(std::string_view raw) {
  std::string out;
  out.reserve(std::min(raw.size(), kMaxOriginDisplayLength));
  for (unsigned char ch : raw) {
    if (ch < 0x20u || ch == 0x7fu) {
      continue;
    }
    if (out.size() >= kMaxOriginDisplayLength) {
      break;
    }
    out.push_back(static_cast<char>(ch));
  }
  while (!out.empty() && (out.front() == ' ' || out.front() == '\t')) {
    out.erase(out.begin());
  }
  while (!out.empty() && (out.back() == ' ' || out.back() == '\t')) {
    out.pop_back();
  }
  while (out.size() > 1 && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

int64_t MostRecentActivityEpochSec(int64_t last_used_epoch_sec,
                                   int64_t last_visited_epoch_sec,
                                   int64_t last_modified_epoch_sec) {
  const int64_t usage_or_visit =
      std::max(last_used_epoch_sec, last_visited_epoch_sec);
  if (usage_or_visit > 0) {
    return usage_or_visit;
  }
  return last_modified_epoch_sec > 0 ? last_modified_epoch_sec : 0;
}

bool IsPermissionStale(int64_t last_used_epoch_sec,
                       int64_t last_visited_epoch_sec,
                       int64_t last_modified_epoch_sec,
                       int64_t now_epoch_sec,
                       int64_t threshold_days,
                       int64_t* out_days_since) {
  const int64_t effective_threshold =
      threshold_days > 0 ? threshold_days : kStalePermissionDays;
  const int64_t activity = MostRecentActivityEpochSec(
      last_used_epoch_sec, last_visited_epoch_sec, last_modified_epoch_sec);
  if (activity <= 0 || now_epoch_sec <= 0) {
    if (out_days_since) {
      *out_days_since = -1;
    }
    return false;
  }
  if (activity >= now_epoch_sec) {
    if (out_days_since) {
      *out_days_since = 0;
    }
    return false;
  }
  const int64_t age_sec = now_epoch_sec - activity;
  const int64_t age_days = age_sec / kSecondsPerDay;
  if (out_days_since) {
    *out_days_since = age_days;
  }
  return age_sec > effective_threshold * kSecondsPerDay;
}

PermissionsAuditReport BuildPermissionsAuditReport(
    const std::vector<RawSitePermission>& raw_grants,
    int64_t now_epoch_sec,
    bool is_off_the_record,
    int64_t stale_threshold_days) {
  PermissionsAuditReport report;
  report.is_off_the_record = is_off_the_record;
  report.audited_at_epoch_sec = now_epoch_sec;
  report.stale_threshold_days =
      stale_threshold_days > 0 ? stale_threshold_days : kStalePermissionDays;

  using DedupKey = std::tuple<std::string, std::string, PermissionType>;
  std::map<DedupKey, AuditedPermissionGrant> deduped;

  for (const RawSitePermission& raw : raw_grants) {
    if (!raw.is_allowed || raw.is_expired || raw.matches_all_hosts) {
      continue;
    }
    const std::string primary =
        SanitizePermissionOriginDisplay(raw.primary_pattern);
    if (primary.empty() || primary == "*") {
      continue;
    }
    const std::string secondary =
        NormalizeSecondaryPattern(raw.secondary_pattern);
    std::string display =
        SanitizePermissionOriginDisplay(raw.display_origin);
    if (display.empty()) {
      display = primary;
    }

    const PermissionTypeMeta& meta = GetPermissionTypeMeta(raw.type);
    int64_t days_since = -1;
    const bool stale = IsPermissionStale(
        raw.last_used_epoch_sec, raw.last_visited_epoch_sec,
        raw.last_modified_epoch_sec, now_epoch_sec, report.stale_threshold_days,
        &days_since);

    AuditedPermissionGrant grant;
    grant.primary_pattern = primary;
    grant.secondary_pattern = secondary;
    grant.display_origin = display;
    grant.type = raw.type;
    grant.type_id = std::string(meta.id);
    grant.type_label = std::string(meta.label);
    grant.risk_tier = meta.risk_tier;
    grant.risk_label = std::string(PermissionRiskTierDisplayLabel(meta.risk_tier));
    grant.risk_reason = std::string(meta.risk_reason);
    grant.is_policy_managed = raw.is_policy_managed;
    grant.can_revoke =
        !is_off_the_record && !raw.is_policy_managed && raw.is_user_modifiable;
    grant.is_stale = stale;
    grant.days_since_activity = days_since;
    grant.last_activity_epoch_sec = MostRecentActivityEpochSec(
        raw.last_used_epoch_sec, raw.last_visited_epoch_sec,
        raw.last_modified_epoch_sec);

    const DedupKey key(primary, secondary, raw.type);
    auto it = deduped.find(key);
    if (it == deduped.end()) {
      if (deduped.size() >= kMaxAuditedPermissionEntries) {
        continue;
      }
      deduped.emplace(key, std::move(grant));
    } else {
      // Policy-managed rules strictly take precedence over user rules for the
      // same (primary, secondary, type) key so policy grants are never marked
      // revocable even if both providers hold an entry.
      if (grant.is_policy_managed && !it->second.is_policy_managed) {
        it->second = std::move(grant);
      } else if (grant.is_policy_managed == it->second.is_policy_managed &&
                 !grant.can_revoke && it->second.can_revoke) {
        it->second = std::move(grant);
      } else if (grant.is_policy_managed == it->second.is_policy_managed &&
                 grant.last_activity_epoch_sec >
                     it->second.last_activity_epoch_sec) {
        it->second.last_activity_epoch_sec = grant.last_activity_epoch_sec;
        it->second.days_since_activity = grant.days_since_activity;
        it->second.is_stale = grant.is_stale;
      }
    }
  }

  std::map<std::string, SitePermissionGroup> groups_by_site;
  for (auto& [key, grant] : deduped) {
    (void)key;
    switch (grant.risk_tier) {
      case PermissionRiskTier::kHigh:
        ++report.high_risk_count;
        if (grant.can_revoke) {
          ++report.revocable_high_risk_count;
        }
        break;
      case PermissionRiskTier::kMedium:
        ++report.medium_risk_count;
        break;
      case PermissionRiskTier::kLow:
        ++report.low_risk_count;
        break;
    }
    if (grant.is_stale) {
      ++report.stale_count;
      if (grant.can_revoke) {
        ++report.revocable_stale_count;
      }
    }
    if (grant.is_policy_managed) {
      ++report.policy_managed_count;
    }

    SitePermissionGroup& group = groups_by_site[grant.display_origin];
    if (group.display_origin.empty()) {
      group.display_origin = grant.display_origin;
      group.primary_pattern = grant.primary_pattern;
      group.highest_risk = grant.risk_tier;
    } else if (RiskRank(grant.risk_tier) > RiskRank(group.highest_risk)) {
      group.highest_risk = grant.risk_tier;
    }
    if (grant.is_stale) {
      ++group.stale_count;
    }
    if (grant.is_policy_managed) {
      ++group.policy_managed_count;
    }
    if (grant.can_revoke) {
      ++group.revocable_count;
    }
    group.grants.push_back(grant);
    report.grants.push_back(std::move(grant));
  }

  auto grant_cmp = [](const AuditedPermissionGrant& a,
                      const AuditedPermissionGrant& b) {
    if (RiskRank(a.risk_tier) != RiskRank(b.risk_tier)) {
      return RiskRank(a.risk_tier) > RiskRank(b.risk_tier);
    }
    if (a.is_stale != b.is_stale) {
      return a.is_stale && !b.is_stale;
    }
    if (a.display_origin != b.display_origin) {
      return a.display_origin < b.display_origin;
    }
    if (a.type_label != b.type_label) {
      return a.type_label < b.type_label;
    }
    return a.primary_pattern < b.primary_pattern;
  };
  std::sort(report.grants.begin(), report.grants.end(), grant_cmp);

  report.sites.reserve(groups_by_site.size());
  for (auto& [origin, group] : groups_by_site) {
    (void)origin;
    std::sort(group.grants.begin(), group.grants.end(), grant_cmp);
    report.sites.push_back(std::move(group));
  }

  std::sort(report.sites.begin(), report.sites.end(),
            [](const SitePermissionGroup& a, const SitePermissionGroup& b) {
              if (RiskRank(a.highest_risk) != RiskRank(b.highest_risk)) {
                return RiskRank(a.highest_risk) > RiskRank(b.highest_risk);
              }
              if (a.stale_count != b.stale_count) {
                return a.stale_count > b.stale_count;
              }
              return a.display_origin < b.display_origin;
            });

  report.total_grants = report.grants.size();
  report.total_sites = report.sites.size();
  return report;
}

BulkRevokePlan PlanBulkRevoke(const PermissionsAuditReport& report,
                              BulkRevokeMode mode,
                              std::string_view site_filter) {
  BulkRevokePlan plan;
  plan.mode = mode;
  if (report.is_off_the_record) {
    plan.refused_off_the_record = true;
    return plan;
  }

  const std::string normalized_filter =
      SanitizePermissionOriginDisplay(site_filter);

  for (const AuditedPermissionGrant& grant : report.grants) {
    bool matches = false;
    switch (mode) {
      case BulkRevokeMode::kStaleOnly:
        matches = grant.is_stale;
        break;
      case BulkRevokeMode::kHighRiskOnly:
        matches = grant.risk_tier == PermissionRiskTier::kHigh;
        break;
      case BulkRevokeMode::kSingleSite:
        matches = !normalized_filter.empty() &&
                  (grant.primary_pattern == normalized_filter ||
                   grant.display_origin == normalized_filter);
        break;
      case BulkRevokeMode::kAllRevocable:
        matches = true;
        break;
    }

    if (!matches) {
      ++plan.skipped_non_matching;
      continue;
    }
    if (grant.is_policy_managed) {
      ++plan.skipped_policy_managed;
      continue;
    }
    if (!grant.can_revoke) {
      ++plan.skipped_non_matching;
      continue;
    }
    plan.targets.push_back(
        {grant.primary_pattern, grant.secondary_pattern, grant.type});
  }
  return plan;
}

BulkRevokePlan PlanSingleRevoke(const PermissionsAuditReport& report,
                                std::string_view primary_pattern,
                                std::string_view secondary_pattern,
                                PermissionType type) {
  BulkRevokePlan plan;
  plan.mode = BulkRevokeMode::kSingleSite;
  if (report.is_off_the_record) {
    plan.refused_off_the_record = true;
    return plan;
  }

  const std::string target_primary =
      SanitizePermissionOriginDisplay(primary_pattern);
  const std::string target_secondary =
      NormalizeSecondaryPattern(secondary_pattern);
  if (target_primary.empty() || target_primary == "*") {
    return plan;
  }

  for (const AuditedPermissionGrant& grant : report.grants) {
    if (grant.primary_pattern != target_primary ||
        grant.secondary_pattern != target_secondary || grant.type != type) {
      continue;
    }
    if (grant.is_policy_managed) {
      ++plan.skipped_policy_managed;
      return plan;
    }
    if (!grant.can_revoke) {
      ++plan.skipped_non_matching;
      return plan;
    }
    plan.targets.push_back(
        {grant.primary_pattern, grant.secondary_pattern, grant.type});
    return plan;
  }
  return plan;
}

}  // namespace boring::permissions
