// Copyright 2026 boring. BSD style license.

// The chrome/browser half of components/boring/permissions/permissions_bridge.h,
// built as part of chrome/browser:core. Bridges HostContentSettingsMap into
// boring::permissions::permissions_audit while strictly preserving
// SettingSource::kPolicy grants and refusing all mutations in OTR profiles.

#include "components/boring/permissions/permissions_bridge.h"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/time/time.h"
#include "chrome/browser/content_settings/host_content_settings_map_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "components/content_settings/core/browser/host_content_settings_map.h"
#include "components/content_settings/core/common/content_settings.h"
#include "components/content_settings/core/common/content_settings_metadata.h"
#include "components/content_settings/core/common/content_settings_pattern.h"
#include "components/content_settings/core/common/content_settings_types.h"
#include "content/public/browser/browser_context.h"
#include "url/gurl.h"

namespace boring::permissions {

namespace {

struct ContentTypeMapping {
  PermissionType permission_type;
  ContentSettingsType content_type;
};

// Audited Chromium 159 ContentSettingsTypes. Both LOCAL_NETWORK_ACCESS and
// LOCAL_NETWORK are included during Chromium's split migration.
inline constexpr std::array<ContentTypeMapping, 17> kAuditedContentTypes = {{
    {PermissionType::kCamera, ContentSettingsType::MEDIASTREAM_CAMERA},
    {PermissionType::kMicrophone, ContentSettingsType::MEDIASTREAM_MIC},
    {PermissionType::kGeolocation, ContentSettingsType::GEOLOCATION},
    {PermissionType::kNotifications, ContentSettingsType::NOTIFICATIONS},
    {PermissionType::kClipboard, ContentSettingsType::CLIPBOARD_READ_WRITE},
    {PermissionType::kUsb, ContentSettingsType::USB_GUARD},
    {PermissionType::kBluetooth, ContentSettingsType::BLUETOOTH_GUARD},
    {PermissionType::kSerial, ContentSettingsType::SERIAL_GUARD},
    {PermissionType::kHid, ContentSettingsType::HID_GUARD},
    {PermissionType::kMidi, ContentSettingsType::MIDI_SYSEX},
    {PermissionType::kAutoplay, ContentSettingsType::AUTOPLAY},
    {PermissionType::kPopups, ContentSettingsType::POPUPS},
    {PermissionType::kJavaScript, ContentSettingsType::JAVASCRIPT},
    {PermissionType::kLocalNetwork, ContentSettingsType::LOCAL_NETWORK_ACCESS},
    {PermissionType::kLocalNetwork, ContentSettingsType::LOCAL_NETWORK},
    {PermissionType::kIdleDetection, ContentSettingsType::IDLE_DETECTION},
    {PermissionType::kWindowManagement, ContentSettingsType::WINDOW_MANAGEMENT},
}};

int64_t TimeToEpochSec(base::Time timestamp) {
  if (timestamp.is_null()) {
    return 0;
  }
  const int64_t ms = timestamp.InMillisecondsSinceUnixEpoch();
  return ms > 0 ? ms / 1000 : 0;
}

bool IsInternalBrowserScheme(const ContentSettingsPattern& pattern) {
  switch (pattern.GetSchemeType()) {
    case ContentSettingsPattern::SCHEME_CHROME:
    case ContentSettingsPattern::SCHEME_CHROMEUNTRUSTED:
    case ContentSettingsPattern::SCHEME_DEVTOOLS:
    case ContentSettingsPattern::SCHEME_CHROMESEARCH:
      return true;
    default:
      return false;
  }
}

std::string FormatOriginDisplay(const ContentSettingsPattern& pattern) {
  const GURL representative = pattern.ToRepresentativeUrl();
  if (representative.is_valid() && representative.has_host()) {
    return SanitizePermissionOriginDisplay(
        representative.DeprecatedGetOriginAsURL().spec());
  }
  return SanitizePermissionOriginDisplay(pattern.ToString());
}

HostContentSettingsMap* GetSettingsMap(content::BrowserContext* context) {
  if (!context) {
    return nullptr;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile) {
    return nullptr;
  }
  return HostContentSettingsMapFactory::GetForProfile(profile);
}

std::vector<RawSitePermission> CollectRawSitePermissions(
    HostContentSettingsMap* map) {
  std::vector<RawSitePermission> out;
  if (!map) {
    return out;
  }

  for (const ContentTypeMapping& mapping : kAuditedContentTypes) {
    const ContentSettingsForOneType rules =
        map->GetSettingsForOneType(mapping.content_type);
    for (const ContentSettingPatternSource& rule : rules) {
      if (rule.IsExpired() || !rule.primary_pattern.IsValid() ||
          rule.primary_pattern.MatchesAllHosts()) {
        continue;
      }
      if (rule.GetContentSetting() != CONTENT_SETTING_ALLOW) {
        continue;
      }
      const content_settings::SettingSource source =
          content_settings::GetSettingSourceFromProviderType(rule.source);
      if (source == content_settings::SettingSource::kAllowList) {
        continue;
      }
      if (source != content_settings::SettingSource::kPolicy &&
          IsInternalBrowserScheme(rule.primary_pattern)) {
        continue;
      }

      RawSitePermission raw;
      raw.primary_pattern = rule.primary_pattern.ToString();
      raw.secondary_pattern = rule.secondary_pattern.IsValid()
                                  ? rule.secondary_pattern.ToString()
                                  : std::string("*");
      raw.display_origin = FormatOriginDisplay(rule.primary_pattern);
      raw.type = mapping.permission_type;
      raw.is_allowed = true;
      raw.is_policy_managed =
          (source == content_settings::SettingSource::kPolicy);
      raw.is_user_modifiable =
          (source == content_settings::SettingSource::kUser);
      raw.matches_all_hosts = rule.primary_pattern.MatchesAllHosts();
      raw.is_expired = rule.IsExpired();
      raw.last_used_epoch_sec = TimeToEpochSec(rule.metadata.last_used());
      raw.last_visited_epoch_sec = TimeToEpochSec(rule.metadata.last_visited());
      raw.last_modified_epoch_sec =
          TimeToEpochSec(rule.metadata.last_modified());
      out.push_back(std::move(raw));
    }
  }
  return out;
}

bool RevokeTargetInMap(HostContentSettingsMap* map,
                       const RevokeTarget& target,
                       size_t* skipped_policy_managed) {
  if (!map || map->IsOffTheRecord()) {
    return false;
  }
  const ContentSettingsPattern primary =
      ContentSettingsPattern::FromString(target.primary_pattern);
  const ContentSettingsPattern secondary =
      target.secondary_pattern.empty()
          ? ContentSettingsPattern::Wildcard()
          : ContentSettingsPattern::FromString(target.secondary_pattern);
  if (!primary.IsValid() || primary.MatchesAllHosts() || !secondary.IsValid()) {
    return false;
  }

  bool revoked_any = false;
  for (const ContentTypeMapping& mapping : kAuditedContentTypes) {
    if (mapping.permission_type != target.type) {
      continue;
    }

    // Re-check live rules before clearing so a policy rule introduced after
    // the UI snapshot is never disturbed.
    bool has_policy_rule = false;
    bool has_user_allow_rule = false;
    for (const ContentSettingPatternSource& rule :
         map->GetSettingsForOneType(mapping.content_type)) {
      if (rule.IsExpired() || rule.primary_pattern != primary ||
          rule.secondary_pattern != secondary ||
          rule.GetContentSetting() != CONTENT_SETTING_ALLOW) {
        continue;
      }
      const content_settings::SettingSource source =
          content_settings::GetSettingSourceFromProviderType(rule.source);
      if (source == content_settings::SettingSource::kPolicy) {
        has_policy_rule = true;
      } else if (source == content_settings::SettingSource::kUser) {
        has_user_allow_rule = true;
      }
    }
    if (has_policy_rule) {
      if (skipped_policy_managed) {
        ++(*skipped_policy_managed);
      }
      continue;
    }
    if (!has_user_allow_rule) {
      continue;
    }

    bool cleared_this_type = false;
    map->ClearSettingsForOneTypeWithPredicate(
        mapping.content_type,
        [&](const ContentSettingPatternSource& setting) -> bool {
          const content_settings::SettingSource source =
              content_settings::GetSettingSourceFromProviderType(
                  setting.source);
          if (source != content_settings::SettingSource::kUser) {
            return false;
          }
          if (setting.GetContentSetting() != CONTENT_SETTING_ALLOW ||
              setting.primary_pattern.MatchesAllHosts()) {
            return false;
          }
          if (setting.primary_pattern == primary &&
              setting.secondary_pattern == secondary) {
            cleared_this_type = true;
            return true;
          }
          return false;
        });
    if (cleared_this_type) {
      revoked_any = true;
    }
  }
  return revoked_any;
}

PermissionRevokeResult ExecuteRevokePlan(content::BrowserContext* context,
                                         HostContentSettingsMap* map,
                                         const BulkRevokePlan& plan) {
  PermissionRevokeResult result;
  result.skipped_policy_managed = plan.skipped_policy_managed;
  if (!context || context->IsOffTheRecord() || !map || map->IsOffTheRecord() ||
      plan.refused_off_the_record) {
    result.ok = false;
    result.refused_off_the_record = true;
    result.error = "Site permissions cannot be revoked in a private window.";
    result.updated_report = GetSitePermissionsAudit(context);
    return result;
  }

  for (const RevokeTarget& target : plan.targets) {
    if (RevokeTargetInMap(map, target, &result.skipped_policy_managed)) {
      ++result.revoked_count;
    }
  }

  result.ok = true;
  if (result.revoked_count == 0 && result.skipped_policy_managed > 0) {
    result.error =
        "Managed policy permissions cannot be revoked here.";
  }
  result.updated_report = GetSitePermissionsAudit(context);
  return result;
}

}  // namespace

PermissionsAuditReport GetSitePermissionsAudit(
    content::BrowserContext* context) {
  const bool is_otr = !context || context->IsOffTheRecord();
  const int64_t now_sec = TimeToEpochSec(base::Time::Now());
  HostContentSettingsMap* map = GetSettingsMap(context);
  if (!map) {
    return BuildPermissionsAuditReport({}, now_sec, is_otr);
  }
  return BuildPermissionsAuditReport(CollectRawSitePermissions(map), now_sec,
                                     is_otr);
}

PermissionRevokeResult RevokeSitePermission(content::BrowserContext* context,
                                            std::string_view primary_pattern,
                                            std::string_view secondary_pattern,
                                            PermissionType type) {
  const PermissionsAuditReport current = GetSitePermissionsAudit(context);
  const BulkRevokePlan plan =
      PlanSingleRevoke(current, primary_pattern, secondary_pattern, type);
  return ExecuteRevokePlan(context, GetSettingsMap(context), plan);
}

PermissionRevokeResult BulkRevokeSitePermissions(
    content::BrowserContext* context,
    BulkRevokeMode mode,
    std::string_view site_filter) {
  const PermissionsAuditReport current = GetSitePermissionsAudit(context);
  const BulkRevokePlan plan = PlanBulkRevoke(current, mode, site_filter);
  return ExecuteRevokePlan(context, GetSettingsMap(context), plan);
}

}  // namespace boring::permissions
