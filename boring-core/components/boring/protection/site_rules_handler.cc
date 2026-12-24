// Copyright 2026 boring. BSD style license.

#include "components/boring/protection/site_rules_handler.h"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/memory/scoped_refptr.h"
#include "base/no_destructor.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/values.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/adblock/blocking_off_sites.h"
#include "components/boring/adblock/custom_rules.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_picker.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/importer/extension_inventory.h"
#include "components/boring/performance/never_sleep_sites.h"
#include "components/boring/permissions/permissions_audit.h"
#include "components/boring/permissions/permissions_bridge.h"
#include "components/boring/privacy/doh_providers.h"
#include "components/boring/privacy/privacy_state.h"
#include "components/boring/reader/reader_prefs.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_registry.h"
#include "components/boring/shortcuts/shortcut_store.h"
#include "components/boring/storage/storage_bridge.h"
#include "components/boring/storage/storage_footprint.h"
#include "components/boring/sync/pairing_qr.h"
#include "components/boring/sync/self_host_sync_client.h"
#include "components/boring/sync/self_host_sync_config.h"
#include "components/boring/sync/self_host_sync_scheduler.h"
#include "components/prefs/pref_change_registrar.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_ui.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "url/gurl.h"

namespace boring {

namespace {

constexpr char kGetMessage[] = "boringGetSiteRules";
constexpr char kSetMessage[] = "boringSetSiteRule";

constexpr char kSyncGetStatusMessage[] = "boringFolderSyncGetStatus";
constexpr char kSyncPickFolderMessage[] = "boringFolderSyncPickFolder";
constexpr char kSyncUnlockMessage[] = "boringFolderSyncUnlock";
constexpr char kSyncNowMessage[] = "boringFolderSyncSyncNow";
constexpr char kSyncRotatePassphraseMessage[] =
    "boringFolderSyncRotatePassphrase";
constexpr char kSyncConfirmWipeOverrideMessage[] =
    "boringFolderSyncConfirmWipeOverride";
constexpr char kSyncLockMessage[] = "boringFolderSyncLock";
constexpr char kSyncDisableMessage[] = "boringFolderSyncDisable";
constexpr char kSyncSetAutoSyncMessage[] = "boringFolderSyncSetAutoSync";
constexpr char kSyncChangedEvent[] = "boring-folder-sync-changed";

constexpr char kReadingComfortGetStateMessage[] =
    "boringReadingComfortGetState";
constexpr char kReadingComfortApplyPresetMessage[] =
    "boringReadingComfortApplyPreset";
constexpr char kReadingComfortResetMessage[] = "boringReadingComfortReset";
constexpr char kReadingComfortUpdateMessage[] = "boringReadingComfortUpdate";
constexpr char kReadingComfortChangedEvent[] =
    "boring-reading-comfort-changed";

constexpr char kPrivacyControlsGetStateMessage[] =
    "boringPrivacyControlsGetState";
constexpr char kSetWebRtcPolicyMessage[] = "boringSetWebRtcPolicy";
constexpr char kSetDohProviderMessage[] = "boringSetDohProvider";
constexpr char kResetDohProviderMessage[] = "boringResetDohProvider";
constexpr char kAddFingerprintAllowlistMessage[] =
    "boringAddFingerprintAllowlist";
constexpr char kRemoveFingerprintAllowlistMessage[] =
    "boringRemoveFingerprintAllowlist";
constexpr char kAddLnaAllowlistMessage[] = "boringAddLnaAllowlist";
constexpr char kRemoveLnaAllowlistMessage[] = "boringRemoveLnaAllowlist";
constexpr char kPrivacyControlsChangedEvent[] =
    "boring-privacy-controls-changed";

constexpr char kGetExtensionInventoryMessage[] = "boringGetExtensionInventory";

constexpr char kSelfHostSyncGetStatusMessage[] = "boringSelfHostSyncGetStatus";
constexpr char kSelfHostSyncSaveConfigMessage[] =
    "boringSelfHostSyncSaveConfig";
constexpr char kSelfHostSyncClearTokenMessage[] =
    "boringSelfHostSyncClearToken";
constexpr char kSelfHostSyncTestConnectionMessage[] =
    "boringSelfHostSyncTestConnection";
constexpr char kSelfHostSyncPushVaultMessage[] = "boringSelfHostSyncPushVault";
constexpr char kSelfHostSyncPullVaultMessage[] = "boringSelfHostSyncPullVault";

constexpr char kGetShortcutsMessage[] = "getShortcuts";
constexpr char kSaveShortcutMessage[] = "saveShortcut";
constexpr char kResetShortcutsMessage[] = "resetShortcuts";

constexpr char kGetReaderAppearanceMessage[] = "getReaderAppearance";
constexpr char kSaveReaderAppearanceMessage[] = "saveReaderAppearance";
constexpr char kResetReaderAppearanceMessage[] = "resetReaderAppearance";

constexpr char kFamilySafeModeGetStateMessage[] =
    "boringFamilySafeModeGetState";
constexpr char kFamilySafeModeEnableMessage[] = "boringFamilySafeModeEnable";
constexpr char kFamilySafeModeRevertMessage[] = "boringFamilySafeModeRevert";

constexpr char kSafetyLogGetStateMessage[] = "boringSafetyLogGetState";
constexpr char kSafetyLogClearMessage[] = "boringSafetyLogClear";
constexpr char kSafetyLogExportMessage[] = "boringSafetyLogExport";

constexpr char kProfileBackupExportMessage[] = "boringProfileBackupExport";
constexpr char kProfileBackupPreviewMessage[] = "boringProfileBackupPreview";
constexpr char kProfileBackupRestoreMessage[] = "boringProfileBackupRestore";
constexpr char kSelfHostSyncConfigureAutoSyncMessage[] =
    "boringSelfHostSyncConfigureAutoSync";
constexpr char kSelfHostSyncResumeAutoSyncMessage[] =
    "boringSelfHostSyncResumeAutoSync";
constexpr char kSelfHostSyncBuildPairingQrMessage[] =
    "boringSelfHostSyncBuildPairingQr";
constexpr char kGetPermissionsAuditMessage[] = "boringGetPermissionsAudit";
constexpr char kRevokeSitePermissionMessage[] = "boringRevokeSitePermission";
constexpr char kBulkRevokePermissionsMessage[] = "boringBulkRevokePermissions";
constexpr char kGetStorageFootprintMessage[] = "boringGetStorageFootprint";
constexpr char kCleanStorageBloatMessage[] = "boringCleanStorageBloat";
constexpr char kClearSiteCookiesMessage[] = "boringClearSiteCookies";
constexpr base::FilePath::CharType kDefaultProfileBackupFileName[] =
    FILE_PATH_LITERAL("boring-profile-backup.bbackup");

base::DictValue AuditedGrantToDict(
    const permissions::AuditedPermissionGrant& grant) {
  base::DictValue item;
  item.Set("primaryPattern", grant.primary_pattern);
  item.Set("secondaryPattern", grant.secondary_pattern);
  item.Set("displayOrigin", grant.display_origin);
  item.Set("typeId", grant.type_id);
  item.Set("typeLabel", grant.type_label);
  item.Set("riskTier",
           std::string(permissions::PermissionRiskTierToString(grant.risk_tier)));
  item.Set("riskLabel", grant.risk_label);
  item.Set("riskReason", grant.risk_reason);
  item.Set("isPolicyManaged", grant.is_policy_managed);
  item.Set("canRevoke", grant.can_revoke);
  item.Set("isStale", grant.is_stale);
  item.Set("daysSinceActivity", static_cast<int>(grant.days_since_activity));
  item.Set("lastActivityEpochSec",
           static_cast<double>(grant.last_activity_epoch_sec));
  return item;
}

base::DictValue PermissionsAuditReportToDict(
    const permissions::PermissionsAuditReport& report) {
  base::DictValue out;
  out.Set("isOffTheRecord", report.is_off_the_record);
  out.Set("auditedAtEpochSec",
          static_cast<double>(report.audited_at_epoch_sec));
  out.Set("staleThresholdDays", static_cast<int>(report.stale_threshold_days));
  out.Set("totalGrants", static_cast<int>(report.total_grants));
  out.Set("totalSites", static_cast<int>(report.total_sites));
  out.Set("highRiskCount", static_cast<int>(report.high_risk_count));
  out.Set("mediumRiskCount", static_cast<int>(report.medium_risk_count));
  out.Set("lowRiskCount", static_cast<int>(report.low_risk_count));
  out.Set("staleCount", static_cast<int>(report.stale_count));
  out.Set("revocableStaleCount",
          static_cast<int>(report.revocable_stale_count));
  out.Set("revocableHighRiskCount",
          static_cast<int>(report.revocable_high_risk_count));
  out.Set("policyManagedCount",
          static_cast<int>(report.policy_managed_count));

  base::ListValue sites;
  for (const permissions::SitePermissionGroup& group : report.sites) {
    base::DictValue site;
    site.Set("displayOrigin", group.display_origin);
    site.Set("primaryPattern", group.primary_pattern);
    site.Set("highestRisk",
             std::string(
                 permissions::PermissionRiskTierToString(group.highest_risk)));
    site.Set("highestRiskLabel",
             std::string(permissions::PermissionRiskTierDisplayLabel(
                 group.highest_risk)));
    site.Set("staleCount", static_cast<int>(group.stale_count));
    site.Set("policyManagedCount",
             static_cast<int>(group.policy_managed_count));
    site.Set("revocableCount", static_cast<int>(group.revocable_count));
    base::ListValue grants;
    for (const permissions::AuditedPermissionGrant& grant : group.grants) {
      grants.Append(AuditedGrantToDict(grant));
    }
    site.Set("grants", std::move(grants));
    sites.Append(std::move(site));
  }
  out.Set("sites", std::move(sites));
  return out;
}

base::DictValue BackupCountsToDict(
    const folder_copy::BackupSectionCounts& counts) {
  base::DictValue out;
  out.Set("bookmarks", static_cast<int>(counts.bookmarks));
  out.Set("settings", static_cast<int>(counts.settings));
  out.Set("containers", static_cast<int>(counts.containers));
  out.Set("workspaces", static_cast<int>(counts.workspaces));
  out.Set("shortcuts", static_cast<int>(counts.shortcuts));
  out.Set("hasReaderPrefs", counts.has_reader_prefs);
  out.Set("customRules", static_cast<int>(counts.custom_rules));
  out.Set("userListUrls", static_cast<int>(counts.user_list_urls));
  out.Set("perSiteEntries", static_cast<int>(counts.total_per_site_entries()));
  out.Set("localFiles", static_cast<int>(counts.local_files));
  out.Set("totalItems", static_cast<int>(counts.total_items()));
  return out;
}

void AppendPrefStringList(const PrefService* prefs,
                          const char* pref_name,
                          std::vector<std::string>* out) {
  if (!prefs || !prefs->FindPreference(pref_name)) {
    return;
  }
  for (const base::Value& item : prefs->GetList(pref_name)) {
    if (item.is_string() && !item.GetString().empty() &&
        out->size() < folder_copy::kMaxBackupPerSiteEntriesPerList) {
      out->push_back(item.GetString());
    }
  }
}

class PrefServiceFamilySafeAdapter : public FamilySafePrefStore {
 public:
  explicit PrefServiceFamilySafeAdapter(const PrefService* read_prefs,
                                        PrefService* write_prefs = nullptr)
      : read_prefs_(read_prefs ? read_prefs : write_prefs),
        write_prefs_(write_prefs) {}

  bool HasPref(std::string_view pref_name) const override {
    return read_prefs_ && read_prefs_->FindPreference(pref_name) != nullptr;
  }

  bool IsManaged(std::string_view pref_name) const override {
    return read_prefs_ && read_prefs_->IsManagedPreference(pref_name);
  }

  bool HasUserValue(std::string_view pref_name) const override {
    const PrefService::Preference* pref =
        read_prefs_ ? read_prefs_->FindPreference(pref_name) : nullptr;
    return pref && pref->HasUserSetting();
  }

  bool GetBool(std::string_view pref_name) const override {
    return read_prefs_ && read_prefs_->GetBoolean(pref_name);
  }

  void SetBool(std::string_view pref_name, bool value) override {
    if (write_prefs_ && write_prefs_->FindPreference(pref_name) &&
        !write_prefs_->IsManagedPreference(pref_name)) {
      write_prefs_->SetBoolean(pref_name, value);
    }
  }

  void ClearUserValue(std::string_view pref_name) override {
    if (write_prefs_ && write_prefs_->FindPreference(pref_name) &&
        !write_prefs_->IsManagedPreference(pref_name)) {
      write_prefs_->ClearPref(pref_name);
    }
  }

 private:
  const PrefService* read_prefs_;
  PrefService* write_prefs_;
};

struct FamilySafeRunnerRegistry {
  std::mutex mutex;
  std::map<std::string, scoped_refptr<base::SequencedTaskRunner>> runners;
};

FamilySafeRunnerRegistry& GetFamilySafeRunnerRegistry() {
  static base::NoDestructor<FamilySafeRunnerRegistry> registry;
  return *registry;
}

base::DictValue BuildSafetyLogDict(const SafetyLogLoadResult& loaded,
                                   bool is_off_the_record) {
  base::DictValue out;
  out.Set("isOffTheRecord", is_off_the_record);
  out.Set("newerSchemaVersion", !loaded.can_safely_overwrite());
  out.Set("maxEntries", static_cast<int>(kMaxSafetyLogEntries));
  out.Set("entryCount", static_cast<int>(loaded.entries.size()));
  out.Set("canClear", !is_off_the_record && loaded.can_safely_overwrite() &&
                          !loaded.entries.empty());
  out.Set("canExport", !is_off_the_record);
  out.Set("status", SafetyLogStatusToString(loaded.status));
  out.Set("privacyNote",
          "Stores only the blocked site's hostname, threat category, action, "
          "and UTC time locally on this device. Never records full URLs, "
          "query strings, credentials, form or clipboard contents, or "
          "private window activity.");

  base::ListValue items;
  // Return newest-first so the most recent blocks appear at the top.
  for (size_t i = 0; i < loaded.entries.size(); ++i) {
    const SafetyLogEntry& entry =
        loaded.entries[loaded.entries.size() - 1 - i];
    base::DictValue item;
    item.Set("id", static_cast<double>(entry.id));
    item.Set("category", SafetyEventCategoryToString(entry.category));
    item.Set("categoryLabel", SafetyEventCategoryDisplayLabel(entry.category));
    item.Set("originHost", entry.origin_host);
    item.Set("action", entry.action);
    item.Set("timestampUtc",
             FormatUtcTimestampIso8601(entry.timestamp_utc_sec));
    item.Set("timestampEpochSec", static_cast<double>(entry.timestamp_utc_sec));
    items.Append(std::move(item));
  }
  out.Set("entries", std::move(items));
  return out;
}

const char* ShortcutStoreStatusName(shortcuts::ShortcutStoreStatus status) {
  switch (status) {
    case shortcuts::ShortcutStoreStatus::kOk:
      return "ok";
    case shortcuts::ShortcutStoreStatus::kNotFound:
      return "not_found";
    case shortcuts::ShortcutStoreStatus::kRecoveredPartial:
      return "recovered_partial";
    case shortcuts::ShortcutStoreStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case shortcuts::ShortcutStoreStatus::kFallbackToDefault:
      return "fallback_to_default";
    case shortcuts::ShortcutStoreStatus::kReadOnlyOtr:
      return "read_only_otr";
    case shortcuts::ShortcutStoreStatus::kValidationError:
      return "validation_error";
    case shortcuts::ShortcutStoreStatus::kIoError:
      return "io_error";
  }
  return "io_error";
}

const char* ReaderPrefsStatusName(reader::ReaderPrefsParseStatus status) {
  switch (status) {
    case reader::ReaderPrefsParseStatus::kOk:
      return "ok";
    case reader::ReaderPrefsParseStatus::kRecoveredPartial:
      return "recovered_partial";
    case reader::ReaderPrefsParseStatus::kNewerSchemaVersion:
      return "newer_schema_version";
    case reader::ReaderPrefsParseStatus::kFallbackToDefault:
      return "fallback_to_default";
  }
  return "ok";
}

base::DictValue BuildReaderAppearanceDict(const reader::ReaderPrefs& prefs,
                                          bool is_off_the_record,
                                          bool can_safely_overwrite,
                                          std::string_view status_code) {
  const reader::ReaderPrefs safe = reader::SanitizeReaderPrefs(prefs);
  base::DictValue out;
  out.Set("fontFamily", std::string(reader::FontFamilyToString(safe.font_family)));
  out.Set("fontFamilyLabel",
          std::string(reader::FontFamilyDisplayLabel(safe.font_family)));
  out.Set("fontSizePx", safe.font_size_px);
  out.Set("lineHeight", safe.line_height);
  out.Set("columnWidthPx", safe.column_width_px);
  out.Set("theme", std::string(reader::ThemeToString(safe.theme)));
  out.Set("themeLabel", std::string(reader::ThemeDisplayLabel(safe.theme)));
  out.Set("ttsRate", safe.tts_rate);
  out.Set("minFontSizePx", reader::kMinFontSizePx);
  out.Set("maxFontSizePx", reader::kMaxFontSizePx);
  out.Set("minLineHeight", reader::kMinLineHeight);
  out.Set("maxLineHeight", reader::kMaxLineHeight);
  out.Set("minColumnWidthPx", reader::kMinColumnWidthPx);
  out.Set("maxColumnWidthPx", reader::kMaxColumnWidthPx);
  out.Set("minTtsRate", reader::kMinTtsRate);
  out.Set("maxTtsRate", reader::kMaxTtsRate);
  out.Set("isOffTheRecord", is_off_the_record);
  out.Set("newerSchemaVersion", !can_safely_overwrite);
  out.Set("canChange", !is_off_the_record && can_safely_overwrite);
  out.Set("isDefault", safe == reader::ReaderPrefs{});
  out.Set("status", status_code);
  return out;
}

reader::ReaderPrefsParseResult ReadReaderPrefsFileReadOnly(
    const base::FilePath& path) {
  reader::ReaderPrefsParseResult res;
  if (path.empty()) {
    return res;
  }
  std::string contents;
  if (!base::ReadFileToStringWithMaxSize(path, &contents,
                                         reader::kMaxJsonPayloadBytes)) {
    return res;
  }
  return reader::ParseReaderPrefs(contents);
}

struct TokenSaveResult {
  bool ok = false;
  std::string error;
};

TokenSaveResult SaveTokenOnWorker(const base::FilePath& profile_dir,
                                  sync::ScopedSyncSecret secret) {
  TokenSaveResult res;
  res.ok = sync::SaveBearerTokenDpapi(profile_dir, secret.value(), &res.error);
  secret.Scrub();
  return res;
}

base::ListValue ReadNormalizedAllowlist(const PrefService* prefs,
                                        const char* pref_name,
                                        bool allow_ip_literals) {
  base::ListValue out;
  if (!prefs || !pref_name || !prefs->FindPreference(pref_name)) {
    return out;
  }
  for (const base::Value& entry : prefs->GetList(pref_name)) {
    if (out.size() >= kMaxPrivacyAllowlistEntries) {
      break;
    }
    if (!entry.is_string()) {
      continue;
    }
    const std::string normalized =
        NormalizePrivacyAllowlistHost(entry.GetString(), allow_ip_literals);
    if (!normalized.empty() && !out.contains(normalized)) {
      out.Append(normalized);
    }
  }
  return out;
}

std::string ExtractDohServerHost(std::string_view templates) {
  for (std::string_view token :
       base::SplitStringPiece(templates, " \t\r\n", base::TRIM_WHITESPACE,
                              base::SPLIT_WANT_NONEMPTY)) {
    // Strip RFC 6570 template suffix such as "{?dns}" before URL parsing.
    const size_t brace = token.find('{');
    if (brace != std::string_view::npos) {
      token = token.substr(0, brace);
    }
    const GURL parsed(token);
    if (parsed.is_valid() && parsed.SchemeIs("https") && parsed.has_host()) {
      return parsed.HostNoBrackets();
    }
  }
  return std::string();
}

bool IsFingerprintAllowlistManaged(const PrefService* prefs) {
  return prefs &&
         (prefs->IsManagedPreference(prefs::kFingerprintNoise) ||
          prefs->IsManagedPreference(prefs::kBoringFingerprintAllowlist));
}

std::string NormalizeReaderProfileKey(const base::FilePath& profile_path) {
  std::string key = profile_path.AsUTF8Unsafe();
  for (char& c : key) {
    if (c == '\\') {
      c = '/';
    }
  }
  while (key.size() > 1 && key.back() == '/') {
    key.pop_back();
  }
  return key.empty() ? std::string("__default__") : key;
}

struct ReaderRunnerRegistry {
  std::mutex mutex;
  std::map<std::string, scoped_refptr<base::SequencedTaskRunner>> runners;
};

ReaderRunnerRegistry& GetReaderRunnerRegistry() {
  static base::NoDestructor<ReaderRunnerRegistry> registry;
  return *registry;
}

base::DictValue BuildAllowlistMutationResponse(
    content::BrowserContext* context,
    PrefService* prefs,
    const char* pref_name,
    std::string_view raw_host,
    bool allow_ip_literals,
    const char* invalid_message) {
  base::DictValue reply;
  const std::string normalized =
      NormalizePrivacyAllowlistHost(raw_host, allow_ip_literals);
  if (normalized.empty()) {
    reply.Set("ok", false);
    reply.Set("host", std::string());
    reply.Set("error", invalid_message);
    reply.Set("state", BuildPrivacyControlsDict(context, prefs));
    return reply;
  }
  const bool already_present = prefs && prefs->FindPreference(pref_name) &&
                               prefs->GetList(pref_name).contains(normalized);
  if (!already_present && prefs && prefs->FindPreference(pref_name) &&
      prefs->GetList(pref_name).size() >= kMaxPrivacyAllowlistEntries) {
    reply.Set("ok", false);
    reply.Set("host", normalized);
    reply.Set("error",
              "The exception list is full (128 entries max). Remove one first.");
    reply.Set("state", BuildPrivacyControlsDict(context, prefs));
    return reply;
  }
  const bool added =
      AddPrivacyAllowlistHost(prefs, pref_name, normalized, allow_ip_literals);
  reply.Set("ok", added);
  reply.Set("host", normalized);
  reply.Set("alreadyPresent", already_present);
  reply.Set("error", added ? std::string() : std::string(invalid_message));
  reply.Set("state", BuildPrivacyControlsDict(context, prefs));
  return reply;
}

base::DictValue BuildPresetEntry(accessibility::ComfortPreset preset) {
  const accessibility::A11yPrefs values =
      accessibility::MakePresetPrefs(preset);
  base::DictValue entry;
  entry.Set("id", std::string(accessibility::PresetToString(preset)));
  entry.Set("label", std::string(accessibility::PresetDisplayLabel(preset)));
  entry.Set("description",
            std::string(accessibility::PresetDescription(preset)));
  entry.Set("defaultZoomPct", values.default_zoom_pct);
  entry.Set("minFontSizePx", values.min_font_size_px);
  entry.Set("alwaysShowFocusRing", values.always_show_focus_ring);
  entry.Set("forceReducedMotion", values.force_reduced_motion);
  entry.Set("highLegibilityFont", values.high_legibility_font);
  entry.Set("underlineAllLinks", values.underline_all_links);
  return entry;
}

}  // namespace

void CleanseSecretBuffer(std::string* secret) {
  if (!secret) {
    return;
  }
  if (!secret->empty()) {
    OPENSSL_cleanse(secret->data(), secret->size());
  }
  secret->clear();
  secret->shrink_to_fit();
}

accessibility::A11yPrefs ReadAccessibilityPrefs(const PrefService* prefs) {
  accessibility::A11yPrefs out;
  if (!prefs) {
    return out;
  }
  if (prefs->FindPreference(prefs::kBoringA11yDefaultZoomPct)) {
    out.default_zoom_pct = prefs->GetInteger(prefs::kBoringA11yDefaultZoomPct);
  }
  if (prefs->FindPreference(prefs::kBoringA11yMinFontSizePx)) {
    out.min_font_size_px = prefs->GetInteger(prefs::kBoringA11yMinFontSizePx);
  }
  if (prefs->FindPreference(prefs::kBoringA11yAlwaysShowFocusRing)) {
    out.always_show_focus_ring =
        prefs->GetBoolean(prefs::kBoringA11yAlwaysShowFocusRing);
  }
  if (prefs->FindPreference(prefs::kBoringA11yForceReducedMotion)) {
    out.force_reduced_motion =
        prefs->GetBoolean(prefs::kBoringA11yForceReducedMotion);
  }
  if (prefs->FindPreference(prefs::kBoringA11yHighLegibilityFont)) {
    out.high_legibility_font =
        prefs->GetBoolean(prefs::kBoringA11yHighLegibilityFont);
  }
  if (prefs->FindPreference(prefs::kBoringA11yUnderlineAllLinks)) {
    out.underline_all_links =
        prefs->GetBoolean(prefs::kBoringA11yUnderlineAllLinks);
  }
  return accessibility::SanitizeA11yPrefs(std::move(out));
}

void WriteAccessibilityPrefs(PrefService* prefs,
                             const accessibility::A11yPrefs& values) {
  if (!prefs) {
    return;
  }
  const accessibility::A11yPrefs safe =
      accessibility::SanitizeA11yPrefs(values);
  if (prefs->FindPreference(prefs::kBoringA11yDefaultZoomPct) &&
      prefs->GetInteger(prefs::kBoringA11yDefaultZoomPct) !=
          safe.default_zoom_pct) {
    prefs->SetInteger(prefs::kBoringA11yDefaultZoomPct, safe.default_zoom_pct);
  }
  if (prefs->FindPreference(prefs::kBoringA11yMinFontSizePx) &&
      prefs->GetInteger(prefs::kBoringA11yMinFontSizePx) !=
          safe.min_font_size_px) {
    prefs->SetInteger(prefs::kBoringA11yMinFontSizePx, safe.min_font_size_px);
  }
  if (prefs->FindPreference(prefs::kBoringA11yAlwaysShowFocusRing) &&
      prefs->GetBoolean(prefs::kBoringA11yAlwaysShowFocusRing) !=
          safe.always_show_focus_ring) {
    prefs->SetBoolean(prefs::kBoringA11yAlwaysShowFocusRing,
                      safe.always_show_focus_ring);
  }
  if (prefs->FindPreference(prefs::kBoringA11yForceReducedMotion) &&
      prefs->GetBoolean(prefs::kBoringA11yForceReducedMotion) !=
          safe.force_reduced_motion) {
    prefs->SetBoolean(prefs::kBoringA11yForceReducedMotion,
                      safe.force_reduced_motion);
  }
  if (prefs->FindPreference(prefs::kBoringA11yHighLegibilityFont) &&
      prefs->GetBoolean(prefs::kBoringA11yHighLegibilityFont) !=
          safe.high_legibility_font) {
    prefs->SetBoolean(prefs::kBoringA11yHighLegibilityFont,
                      safe.high_legibility_font);
  }
  if (prefs->FindPreference(prefs::kBoringA11yUnderlineAllLinks) &&
      prefs->GetBoolean(prefs::kBoringA11yUnderlineAllLinks) !=
          safe.underline_all_links) {
    prefs->SetBoolean(prefs::kBoringA11yUnderlineAllLinks,
                      safe.underline_all_links);
  }
}

base::DictValue BuildReadingComfortDict(const PrefService* prefs) {
  const accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
  const std::optional<accessibility::ComfortPreset> detected =
      accessibility::DetectComfortPreset(current);

  base::DictValue out;
  if (detected.has_value()) {
    out.Set("preset", std::string(accessibility::PresetToString(*detected)));
    out.Set("presetLabel",
            std::string(accessibility::PresetDisplayLabel(*detected)));
    out.Set("presetDescription",
            std::string(accessibility::PresetDescription(*detected)));
  } else {
    out.Set("preset", "custom");
    out.Set("presetLabel", "Custom");
    out.Set("presetDescription", "Custom reading comfort settings.");
  }

  out.Set("defaultZoomPct", current.default_zoom_pct);
  out.Set("minFontSizePx", current.min_font_size_px);
  out.Set("alwaysShowFocusRing", current.always_show_focus_ring);
  out.Set("forceReducedMotion", current.force_reduced_motion);
  out.Set("highLegibilityFont", current.high_legibility_font);
  out.Set("underlineAllLinks", current.underline_all_links);
  out.Set("minZoomPct", accessibility::kMinZoomPct);
  out.Set("maxZoomPct", accessibility::kMaxZoomPct);
  out.Set("minFontSizePxMin", accessibility::kMinFontSizePxMin);
  out.Set("minFontSizePxMax", accessibility::kMinFontSizePxMax);
  out.Set("hasActiveStylesheet",
          !accessibility::GenerateA11yStylesheet(current).empty());

  base::ListValue presets;
  for (accessibility::ComfortPreset preset :
       {accessibility::ComfortPreset::kStandard,
        accessibility::ComfortPreset::kLargePrint,
        accessibility::ComfortPreset::kCalmMotion,
        accessibility::ComfortPreset::kHighContrastFocus}) {
    presets.Append(BuildPresetEntry(preset));
  }
  out.Set("presets", std::move(presets));
  return out;
}

std::string ReadWebRtcPolicy(const PrefService* prefs) {
  if (!prefs || !prefs->FindPreference(kWebRtcIpHandlingPolicyPref)) {
    return kWebRtcPolicyDefaultPublicInterfaceOnly;
  }
  const std::string value = prefs->GetString(kWebRtcIpHandlingPolicyPref);
  return value.empty() ? std::string(kWebRtcPolicyDefaultPublicInterfaceOnly)
                       : value;
}

bool WriteWebRtcPolicy(PrefService* prefs, std::string_view policy) {
  if (!prefs || !IsValidBoringWebRtcPolicy(policy)) {
    return false;
  }
  const PrefService::Preference* pref =
      prefs->FindPreference(kWebRtcIpHandlingPolicyPref);
  if (!pref || !pref->IsUserModifiable()) {
    return false;
  }
  prefs->SetString(kWebRtcIpHandlingPolicyPref, std::string(policy));
  return true;
}

base::DictValue BuildPrivacyControlsDict(content::BrowserContext* context,
                                         const PrefService* prefs) {
  const PrivacyState privacy =
      context ? GetPrivacyState(context) : PrivacyState{};
  const PrefService::Preference* webrtc_pref =
      prefs ? prefs->FindPreference(kWebRtcIpHandlingPolicyPref) : nullptr;
  const std::string webrtc_policy = !privacy.webrtc_policy.empty()
                                        ? privacy.webrtc_policy
                                        : ReadWebRtcPolicy(prefs);

  const bool doh_off = privacy.dns_mode.empty() || privacy.dns_mode == "off";
  const bool doh_auto = privacy.dns_mode == "automatic";
  const std::string provider_id =
      !privacy.dns_provider_id.empty()
          ? privacy.dns_provider_id
          : IdentifyDohProviderFromTemplate(privacy.dns_server);
  std::string doh_label;
  if (doh_off) {
    doh_label = "Off";
  } else if (doh_auto) {
    doh_label = "Automatic";
  } else if (privacy.dns_filters_threats) {
    doh_label = "Quad9 secure";
  } else if (provider_id == kDohProviderIdCloudflare) {
    doh_label = "Cloudflare secure";
  } else if (provider_id == kDohProviderIdMullvad) {
    doh_label = "Mullvad secure";
  } else {
    doh_label = "Custom secure";
  }

  // Chromium 159 enables ssl.ech_enabled and kUseDnsHttpsSvcb by default while
  // keeping kUseDnsHttpsSvcbEnforceSecureResponse false so captive portals and
  // split-DNS networks keep working cleanly.
  const bool ech_active = !doh_off;
  const bool show_captive_banner =
      prefs && prefs->FindPreference(prefs::kBoringDohCaptivePortalBanner)
          ? prefs->GetBoolean(prefs::kBoringDohCaptivePortalBanner)
          : true;

  const bool fingerprint_managed = IsFingerprintAllowlistManaged(prefs);
  const bool doh_any_managed =
      privacy.dns_managed || privacy.dns_templates_managed;
  const bool is_otr = context && context->IsOffTheRecord();

  base::ListValue doh_presets;
  for (const DohProviderPreset& preset : GetDohProviderPresets()) {
    base::DictValue item;
    item.Set("id", std::string(preset.id));
    item.Set("label", std::string(preset.label));
    item.Set("host", std::string(preset.host));
    item.Set("filtersThreats", preset.filters_threats);
    item.Set("isDefault", preset.is_default);
    item.Set("description", std::string(preset.description));
    doh_presets.Append(std::move(item));
  }

  base::DictValue out;
  out.Set("isOffTheRecord", is_otr);
  out.Set("webrtcPolicy", webrtc_policy);
  out.Set("webrtcManaged", webrtc_pref && webrtc_pref->IsManaged());
  out.Set("webrtcCanChange",
          !is_otr && webrtc_pref && webrtc_pref->IsUserModifiable());
  out.Set("fingerprintManaged", fingerprint_managed);
  out.Set("fingerprintCanChange", !fingerprint_managed && !is_otr);
  out.Set("lnaCanChange", !is_otr);
  out.Set("fingerprintAllowlist",
          ReadNormalizedAllowlist(prefs, prefs::kBoringFingerprintAllowlist,
                                  /*allow_ip_literals=*/false));
  out.Set("lnaAllowlist",
          ReadNormalizedAllowlist(prefs, prefs::kBoringLnaAllowlist,
                                  /*allow_ip_literals=*/true));
  out.Set("maxAllowlistEntries", static_cast<int>(kMaxPrivacyAllowlistEntries));
  out.Set("dohMode", doh_off ? "off" : privacy.dns_mode);
  out.Set("dohServer", ExtractDohServerHost(privacy.dns_server));
  out.Set("dohTemplate", privacy.dns_server);
  out.Set("dohProviderId", provider_id);
  out.Set("dohIsQuad9", privacy.dns_filters_threats);
  out.Set("dohManaged", doh_any_managed);
  out.Set("dohModeManaged", privacy.dns_managed);
  out.Set("dohTemplatesManaged", privacy.dns_templates_managed);
  out.Set("dohIsOffTheRecord", is_otr);
  out.Set("dohCanChange", !doh_any_managed && !is_otr);
  out.Set("dohProviderLabel", doh_label);
  out.Set("dohPresets", std::move(doh_presets));
  out.Set("echActive", ech_active);
  out.Set("echStatusLabel",
          ech_active ? "Active (Opportunistic)" : "Limited (Secure DNS off)");
  out.Set("dohCaptivePortalBanner", show_captive_banner);
  return out;
}

base::DictValue BuildExtensionInventoryDict(
    const std::vector<InstalledExtensionRecord>& records) {
  base::DictValue out;
  out.Set("readOnly", kExtensionMigrationReadOnly);
  out.Set("autoInstallAllowed", kExtensionAutoInstallAllowed);
  base::ListValue items;
  for (const InstalledExtensionRecord& rec : records) {
    base::DictValue entry;
    entry.Set("id", rec.id);
    entry.Set("name", rec.name);
    entry.Set("browserName", rec.browser_name);
    entry.Set("profileLabel", rec.profile_label);
    entry.Set("fromFirefox", rec.from_firefox);
    entry.Set("disposition", ExtensionDispositionToString(rec.disposition));
    entry.Set("builtInNote", rec.built_in_note);
    entry.Set("storeUrl", rec.store_url);
    items.Append(std::move(entry));
  }
  out.Set("extensions", std::move(items));
  return out;
}

base::DictValue BuildSelfHostSyncStatusDict(content::BrowserContext* context,
                                            const PrefService* prefs,
                                            bool has_token,
                                            bool busy) {
  base::DictValue out;
  if (!context || context->IsOffTheRecord()) {
    out.Set("available", false);
    out.Set("managedDisabled", false);
    out.Set("enabled", false);
    out.Set("url", std::string());
    out.Set("hasToken", false);
    out.Set("isLoopback", false);
    out.Set("busy", false);
    out.Set("lastStatus", "Not available in a private window.");
    return out;
  }

  std::string url;
  bool enabled = false;
  std::string last_status;
  if (prefs) {
    if (prefs->FindPreference(prefs::kBoringSelfHostSyncUrl)) {
      url = prefs->GetString(prefs::kBoringSelfHostSyncUrl);
    }
    if (prefs->FindPreference(prefs::kBoringSelfHostSyncEnabled)) {
      enabled = prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled);
    }
    if (prefs->FindPreference(prefs::kBoringSelfHostSyncLastStatus)) {
      last_status = prefs->GetString(prefs::kBoringSelfHostSyncLastStatus);
    }
  }
  const bool policy_blocked =
      prefs &&
      prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
      !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled);
  const sync::EndpointValidationResult url_check =
      sync::ValidateSelfHostSyncUrl(url);
  out.Set("available", true);
  out.Set("managedDisabled", policy_blocked);
  out.Set("enabled", !policy_blocked && enabled && url_check.valid && has_token);
  out.Set("url", url);
  out.Set("hasToken", has_token);
  out.Set("isLoopback", url_check.valid && url_check.is_loopback);
  out.Set("busy", busy);
  out.Set("lastStatus",
          policy_blocked
              ? "Self-hosted sync is disabled by your organization's policy."
              : last_status);
  return out;
}

folder_copy::FolderSyncService* EnsureFolderSyncService(
    content::BrowserContext* context) {
  if (!kEncryptedFolderSyncAvailable || !context ||
      context->IsOffTheRecord()) {
    return nullptr;
  }
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || profile->IsOffTheRecord() || !profile->GetPrefs()) {
    return nullptr;
  }
  folder_copy::FolderSyncService::Start(profile);
  folder_copy::FolderSyncService* sync =
      folder_copy::FolderSyncService::Get(profile);
  if (!sync) {
    return nullptr;
  }
  PrefService* prefs = profile->GetPrefs();
  sync->SetAutoSyncEnabled(
      prefs->GetBoolean(prefs::kBoringFolderSyncAutoSync));
  if (sync->SyncDir().empty() &&
      prefs->GetBoolean(prefs::kBoringFolderSyncEnabled)) {
    const base::FilePath saved_dir =
        prefs->GetFilePath(prefs::kBoringFolderSyncDir);
    if (!saved_dir.empty()) {
      sync->SetSyncDir(saved_dir);
    }
  }
  return sync;
}

const char* FolderSyncStatusLabel(folder_copy::SyncState state, bool syncing) {
  if (syncing) {
    return "Syncing";
  }
  switch (state) {
    case folder_copy::SyncState::kDisabled:
      return "Off";
    case folder_copy::SyncState::kLocked:
      return "Locked";
    case folder_copy::SyncState::kSynced:
    case folder_copy::SyncState::kMergedRemoteChanges:
      return "Synced";
    case folder_copy::SyncState::kBlockedAccidentalWipe:
      return "Needs review";
    case folder_copy::SyncState::kWrongPassphrase:
      return "Wrong passphrase";
    case folder_copy::SyncState::kRecoveredFromBackup:
      return "Recovered";
    case folder_copy::SyncState::kIoError:
      return "Error";
  }
  return "Error";
}

void MirrorFolderSyncMetadataToPrefs(
    PrefService* prefs,
    const folder_copy::FolderSyncService* sync) {
  if (!prefs || !sync) {
    return;
  }
  const folder_copy::SyncStatus& status = sync->last_status();
  if (!status.audit.device_id.empty()) {
    prefs->SetString(prefs::kBoringFolderSyncDeviceId, status.audit.device_id);
  }
  prefs->SetString(prefs::kBoringFolderSyncLastState,
                   folder_copy::SyncStateToString(status.state));
  prefs->SetString(prefs::kBoringFolderSyncLastStatus, status.message);
  if (status.audit.last_sync_time_ms > 0) {
    prefs->SetInt64(prefs::kBoringFolderSyncLastSyncTimeMs,
                    status.audit.last_sync_time_ms);
  }
}

base::DictValue BuildFolderSyncStatusDict(
    content::BrowserContext* context,
    PrefService* prefs,
    const folder_copy::FolderSyncService* sync) {
  if (!kEncryptedFolderSyncAvailable || !context || context->IsOffTheRecord() ||
      !sync) {
    base::DictValue out;
    out.Set("available", false);
    out.Set("enabled", false);
    out.Set("autoSync", false);
    out.Set("dir", std::string());
    out.Set("unlocked", false);
    out.Set("syncing", false);
    out.Set("state",
            folder_copy::SyncStateToString(folder_copy::SyncState::kDisabled));
    out.Set("statusLabel", "Unavailable");
    out.Set("message", context && context->IsOffTheRecord()
                           ? "Not available in a private window."
                           : "Encrypted folder sync is unavailable.");
    out.Set("deviceId", std::string());
    out.Set("lastSyncTimeMs", 0.0);
    out.Set("lastRemoteHash", std::string());
    out.Set("syncCount", 0.0);
    out.Set("conflictsResolved", 0);
    out.Set("totalConflictsResolved", 0);
    out.Set("tombstonesApplied", 0);
    out.Set("totalTombstonesApplied", 0);
    out.Set("mergedItems", 0);
    out.Set("bookmarksCount", 0);
    out.Set("localBookmarksCount", 0);
    out.Set("settingsCount", 0);
    out.Set("localSettingsCount", 0);
    out.Set("rulesCount", 0);
    out.Set("localRulesCount", 0);
    out.Set("backupRecoveryCount", 0);
    out.Set("concurrentRetryCount", 0);
    out.Set("wipeGuardTriggered", false);
    out.Set("recoveredFromBackup", false);
    return out;
  }

  base::DictValue out = sync->UiState();
  const folder_copy::SyncStatus& status = sync->last_status();
  const bool syncing = out.FindBool("syncing").value_or(false);
  out.Set("autoSync",
          prefs ? prefs->GetBoolean(prefs::kBoringFolderSyncAutoSync) : true);
  out.Set("statusLabel", FolderSyncStatusLabel(status.state, syncing));

  const std::string* dev_id = out.FindString("deviceId");
  if ((!dev_id || dev_id->empty()) && prefs) {
    const std::string& saved_dev_id =
        prefs->GetString(prefs::kBoringFolderSyncDeviceId);
    if (!saved_dev_id.empty()) {
      out.Set("deviceId", saved_dev_id);
    }
  }
  const double last_sync_ms = out.FindDouble("lastSyncTimeMs").value_or(0.0);
  if (last_sync_ms <= 0.0 && prefs) {
    const int64_t saved_time_ms =
        prefs->GetInt64(prefs::kBoringFolderSyncLastSyncTimeMs);
    if (saved_time_ms > 0) {
      out.Set("lastSyncTimeMs", static_cast<double>(saved_time_ms));
    }
  }

  out.Set("bookmarksCount", static_cast<int>(status.merged_live_bookmarks));
  out.Set("localBookmarksCount", static_cast<int>(status.local_live_bookmarks));
  out.Set("settingsCount", static_cast<int>(status.merged_live_settings));
  out.Set("localSettingsCount", static_cast<int>(status.local_live_settings));
  out.Set("rulesCount", static_cast<int>(status.merged_live_rules));
  out.Set("localRulesCount", static_cast<int>(status.local_live_rules));
  out.Set("totalConflictsResolved",
          static_cast<int>(status.audit.total_conflicts_resolved));
  out.Set("totalTombstonesApplied",
          static_cast<int>(status.audit.total_tombstones_applied));
  out.Set("backupRecoveryCount",
          static_cast<int>(status.audit.backup_recovery_count));
  out.Set("concurrentRetryCount",
          static_cast<int>(status.audit.concurrent_retry_count));
  return out;
}

SiteRulesHandler::SiteRulesHandler() = default;
SiteRulesHandler::~SiteRulesHandler() = default;

base::DictValue LoadShortcutsSummaryOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record) {
  const std::string json =
      BuildBoringShortcutSummaryJson(profile_path, is_off_the_record);
  std::optional<base::DictValue> parsed =
      base::JSONReader::ReadDict(json, base::JSON_PARSE_RFC);
  if (parsed.has_value()) {
    return std::move(*parsed);
  }
  base::DictValue fallback;
  fallback.Set("schema_version", shortcuts::kShortcutSchemaVersion);
  fallback.Set("is_off_the_record", is_off_the_record);
  fallback.Set("actions", base::ListValue());
  return fallback;
}

base::DictValue SaveShortcutOverrideOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record,
                                             std::string action_id,
                                             std::string chord_text) {
  base::DictValue reply;
  if (is_off_the_record) {
    reply.Set("ok", false);
    reply.Set("status", "read_only_otr");
    reply.Set("errorCode", "");
    reply.Set("conflictActionId", "");
    reply.Set("error", "Keyboard shortcuts cannot be changed in a private window.");
    reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, true));
    return reply;
  }
  if (profile_path.empty()) {
    reply.Set("ok", false);
    reply.Set("status", "io_error");
    reply.Set("errorCode", "");
    reply.Set("conflictActionId", "");
    reply.Set("error", "Profile path is unavailable.");
    reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, false));
    return reply;
  }

  const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                       /*is_off_the_record=*/false);
  const shortcuts::ShortcutLoadResult loaded = store.Load();
  if (!loaded.can_safely_overwrite()) {
    reply.Set("ok", false);
    reply.Set("status", "newer_schema_version");
    reply.Set("errorCode", "");
    reply.Set("conflictActionId", "");
    reply.Set("error",
              "Shortcuts were saved by a newer version of Boring Browser and "
              "are read-only.");
    reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, false));
    return reply;
  }

  if (shortcuts::FindShortcutActionById(action_id) == nullptr) {
    reply.Set("ok", false);
    reply.Set("status", "validation_error");
    reply.Set("errorCode",
              shortcuts::ShortcutValidationErrorToString(
                  shortcuts::ShortcutValidationError::kUnknownAction));
    reply.Set("conflictActionId", "");
    reply.Set("error", "Unknown shortcut action.");
    reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, false));
    return reply;
  }

  std::map<std::string, std::string> action_chords;
  for (const auto& [existing_id, existing_chord] : loaded.overrides) {
    action_chords.emplace(existing_id,
                          shortcuts::FormatShortcutChord(existing_chord));
  }
  std::string trimmed;
  base::TrimWhitespaceASCII(chord_text, base::TRIM_ALL, &trimmed);
  if (trimmed.empty()) {
    action_chords.erase(action_id);
  } else {
    action_chords[action_id] = trimmed;
  }

  const shortcuts::ShortcutSaveResult saved = SaveBoringShortcutOverrides(
      profile_path, /*is_off_the_record=*/false, action_chords);
  reply.Set("ok", saved.ok());
  reply.Set("status", ShortcutStoreStatusName(saved.status));
  reply.Set("errorCode",
            saved.status == shortcuts::ShortcutStoreStatus::kValidationError
                ? std::string(shortcuts::ShortcutValidationErrorToString(
                      saved.validation.error))
                : std::string());
  reply.Set("conflictActionId", saved.validation.conflict_action_id);
  if (saved.ok()) {
    reply.Set("error", "");
  } else if (!saved.validation.message.empty()) {
    reply.Set("error", saved.validation.message);
  } else if (saved.status == shortcuts::ShortcutStoreStatus::kReadOnlyOtr) {
    reply.Set("error",
              "Keyboard shortcuts cannot be changed in a private window.");
  } else {
    reply.Set("error", "Could not save keyboard shortcuts.");
  }
  reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, false));
  return reply;
}

base::DictValue ResetShortcutsOnWorker(const base::FilePath& profile_path,
                                       bool is_off_the_record) {
  base::DictValue reply;
  if (is_off_the_record) {
    const shortcuts::ShortcutSaveResult res =
        ResetBoringShortcutOverrides(profile_path, /*is_off_the_record=*/true);
    reply.Set("ok", false);
    reply.Set("status", ShortcutStoreStatusName(res.status));
    reply.Set("errorCode", "");
    reply.Set("conflictActionId", "");
    reply.Set("error",
              "Keyboard shortcuts cannot be changed in a private window.");
    reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, true));
    return reply;
  }
  if (!profile_path.empty()) {
    const shortcuts::ShortcutStore store(profile_path.AsUTF8Unsafe(),
                                         /*is_off_the_record=*/false);
    const shortcuts::ShortcutLoadResult loaded = store.Load();
    if (!loaded.can_safely_overwrite()) {
      reply.Set("ok", false);
      reply.Set("status", "newer_schema_version");
      reply.Set("errorCode", "");
      reply.Set("conflictActionId", "");
      reply.Set("error",
                "Shortcuts were saved by a newer version of Boring Browser and "
                "are read-only.");
      reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, false));
      return reply;
    }
  }
  const shortcuts::ShortcutSaveResult res =
      ResetBoringShortcutOverrides(profile_path, /*is_off_the_record=*/false);
  reply.Set("ok", res.ok());
  reply.Set("status", ShortcutStoreStatusName(res.status));
  reply.Set("errorCode", "");
  reply.Set("conflictActionId", "");
  reply.Set("error",
            res.ok() ? std::string()
                     : std::string("Could not reset keyboard shortcuts."));
  reply.Set("state", LoadShortcutsSummaryOnWorker(profile_path, false));
  return reply;
}

scoped_refptr<base::SequencedTaskRunner> GetReaderAppearanceTaskRunner(
    const base::FilePath& profile_path) {
  const std::string key = NormalizeReaderProfileKey(profile_path);
  ReaderRunnerRegistry& reg = GetReaderRunnerRegistry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  auto& runner = reg.runners[key];
  if (!runner) {
    runner = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  }
  return runner;
}

base::DictValue LoadReaderAppearanceOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record) {
  const base::FilePath path =
      profile_path.empty() ? base::FilePath()
                           : profile_path.AppendASCII(kBoringReaderPrefsFileName);
  const reader::ReaderPrefsParseResult parsed = ReadReaderPrefsFileReadOnly(path);
  return BuildReaderAppearanceDict(parsed.prefs, is_off_the_record,
                                   parsed.can_safely_overwrite(),
                                   ReaderPrefsStatusName(parsed.status));
}

base::DictValue SaveReaderAppearanceOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record,
                                             base::DictValue updates,
                                             bool reset_to_defaults) {
  base::DictValue reply;
  if (is_off_the_record) {
    reply.Set("ok", false);
    reply.Set("status", "read_only_otr");
    reply.Set("error",
              "Reader Mode appearance cannot be changed in a private window.");
    reply.Set("state", LoadReaderAppearanceOnWorker(profile_path, true));
    return reply;
  }
  if (profile_path.empty()) {
    reply.Set("ok", false);
    reply.Set("status", "io_error");
    reply.Set("error", "Profile path is unavailable.");
    reply.Set("state", LoadReaderAppearanceOnWorker(profile_path, false));
    return reply;
  }

  const base::FilePath path =
      profile_path.AppendASCII(kBoringReaderPrefsFileName);
  const reader::ReaderPrefsParseResult existing =
      ReadReaderPrefsFileReadOnly(path);
  if (!existing.can_safely_overwrite()) {
    reply.Set("ok", false);
    reply.Set("status", "newer_schema_version");
    reply.Set("error",
              "Reader Mode preferences were saved by a newer version of Boring "
              "Browser and are read-only.");
    reply.Set("state",
              BuildReaderAppearanceDict(existing.prefs, false, false,
                                        "newer_schema_version"));
    return reply;
  }

  reader::ReaderPrefs next =
      reset_to_defaults ? reader::ReaderPrefs{} : existing.prefs;
  if (!reset_to_defaults) {
    if (const std::string* font = updates.FindString("fontFamily")) {
      if (auto parsed_font = reader::FontFamilyFromString(*font)) {
        next.font_family = *parsed_font;
      }
    }
    if (std::optional<int> size_px = updates.FindInt("fontSizePx")) {
      next.font_size_px = reader::ClampFontSizePx(*size_px);
    }
    if (std::optional<double> lh = updates.FindDouble("lineHeight")) {
      next.line_height = reader::ClampLineHeight(*lh);
    }
    if (std::optional<int> width_px = updates.FindInt("columnWidthPx")) {
      next.column_width_px = reader::ClampColumnWidthPx(*width_px);
    }
    if (const std::string* theme = updates.FindString("theme")) {
      if (auto parsed_theme = reader::ThemeFromString(*theme)) {
        next.theme = *parsed_theme;
      }
    }
    if (std::optional<double> rate = updates.FindDouble("ttsRate")) {
      next.tts_rate = reader::ClampTtsRate(*rate);
    }
  }

  next = reader::SanitizeReaderPrefs(next);
  const std::string payload = reader::SerializeReaderPrefs(next);
  const bool wrote = base::ImportantFileWriter::WriteFileAtomically(path, payload);
  reply.Set("ok", wrote);
  reply.Set("status", wrote ? "ok" : "io_error");
  reply.Set("error",
            wrote ? std::string()
                  : std::string("Could not save Reader Mode preferences."));
  reply.Set("state",
            BuildReaderAppearanceDict(wrote ? next : existing.prefs, false, true,
                                      wrote ? "ok" : "io_error"));
  return reply;
}

scoped_refptr<base::SequencedTaskRunner> GetFamilySafeModeTaskRunner(
    const base::FilePath& profile_path) {
  const std::string key = NormalizeReaderProfileKey(profile_path);
  FamilySafeRunnerRegistry& reg = GetFamilySafeRunnerRegistry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  auto& runner = reg.runners[key];
  if (!runner) {
    runner = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  }
  return runner;
}

FamilySafeLoadResult LoadFamilySafeSnapshotOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record) {
  if (profile_path.empty()) {
    FamilySafeLoadResult out;
    out.status = FamilySafeStoreStatus::kNotFound;
    return out;
  }
  const FamilySafeSnapshotStore store(profile_path.AsUTF8Unsafe(),
                                      is_off_the_record);
  return store.Load();
}

FamilySafeStoreStatus SaveFamilySafeSnapshotOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    FamilySafeModeSnapshot snapshot) {
  if (is_off_the_record) {
    return FamilySafeStoreStatus::kReadOnlyOtr;
  }
  if (profile_path.empty()) {
    return FamilySafeStoreStatus::kIoError;
  }
  const FamilySafeSnapshotStore store(profile_path.AsUTF8Unsafe(),
                                      /*is_off_the_record=*/false);
  return store.Save(snapshot);
}

base::DictValue BuildFamilySafeModeDict(const PrefService* prefs,
                                        const FamilySafeLoadResult& loaded,
                                        bool is_off_the_record) {
  const PrefServiceFamilySafeAdapter adapter(prefs);
  const FamilySafeModeStatus status = EvaluateFamilySafeMode(
      prefs ? &adapter : nullptr, loaded.snapshot, is_off_the_record,
      loaded.can_safely_overwrite());

  base::DictValue out;
  out.Set("active", status.active);
  out.Set("canRevert", status.can_revert);
  out.Set("allUnlockedHardened", status.all_unlocked_hardened);
  out.Set("drifted", status.drifted);
  out.Set("isOffTheRecord", status.is_off_the_record);
  out.Set("newerSchemaVersion", status.newer_schema_version);
  out.Set("canChange", status.can_change);
  out.Set("enabledAtEpochSec", static_cast<double>(status.enabled_at_epoch_sec));
  out.Set("enabledAtUtc",
          status.enabled_at_epoch_sec > 0
              ? FormatUtcTimestampIso8601(status.enabled_at_epoch_sec)
              : std::string());
  out.Set("totalPrefs", static_cast<int>(status.total_prefs));
  out.Set("hardenedPrefs", static_cast<int>(status.hardened_prefs));
  out.Set("managedPrefs", static_cast<int>(status.managed_prefs));
  out.Set("status", FamilySafeStoreStatusToString(loaded.status));

  base::ListValue pref_rows;
  for (const FamilySafePrefLiveState& item : status.prefs) {
    base::DictValue row;
    row.Set("prefName", item.pref_name);
    row.Set("label", item.label);
    row.Set("description", item.description);
    row.Set("targetValue", item.target_value);
    row.Set("currentValue", item.current_value);
    row.Set("managed", item.managed);
    row.Set("available", item.available);
    row.Set("hardened", item.hardened);
    pref_rows.Append(std::move(row));
  }
  out.Set("prefs", std::move(pref_rows));
  return out;
}

FamilySafeModeSnapshot BuildEnableFamilySafeSnapshotOnUi(
    const PrefService* prefs,
    const FamilySafeLoadResult& loaded) {
  const PrefServiceFamilySafeAdapter adapter(prefs);
  return BuildEnableFamilySafeSnapshot(prefs ? &adapter : nullptr,
                                       loaded.snapshot);
}

size_t ApplyFamilySafeHardeningOnUi(PrefService* prefs,
                                    bool is_off_the_record,
                                    size_t* out_skipped_managed) {
  PrefServiceFamilySafeAdapter adapter(prefs, prefs);
  return ApplyFamilySafeHardening(prefs ? &adapter : nullptr, is_off_the_record,
                                  out_skipped_managed);
}

size_t ApplyFamilySafeRevertOnUi(PrefService* prefs,
                                 const FamilySafeModeSnapshot& snapshot,
                                 bool is_off_the_record,
                                 size_t* out_skipped_managed) {
  PrefServiceFamilySafeAdapter adapter(prefs, prefs);
  return ApplyFamilySafeRevert(prefs ? &adapter : nullptr, snapshot,
                               is_off_the_record, out_skipped_managed);
}

base::DictValue LoadSafetyLogOnWorker(const base::FilePath& profile_path,
                                      bool is_off_the_record) {
  if (is_off_the_record) {
    SafetyLogLoadResult otr;
    otr.status = SafetyLogStatus::kReadOnlyOtr;
    return BuildSafetyLogDict(otr, /*is_off_the_record=*/true);
  }
  if (profile_path.empty()) {
    SafetyLogLoadResult empty;
    empty.status = SafetyLogStatus::kNotFound;
    return BuildSafetyLogDict(empty, /*is_off_the_record=*/false);
  }
  const SafetyLogStore store(profile_path.AsUTF8Unsafe(),
                             /*is_off_the_record=*/false);
  return BuildSafetyLogDict(store.Load(), /*is_off_the_record=*/false);
}

base::DictValue ClearSafetyLogOnWorker(const base::FilePath& profile_path,
                                       bool is_off_the_record) {
  base::DictValue reply;
  if (is_off_the_record) {
    reply.Set("ok", false);
    reply.Set("status", "read_only_otr");
    reply.Set("error",
              "Safety log is not recorded or cleared in a private window.");
    reply.Set("state", LoadSafetyLogOnWorker(profile_path, true));
    return reply;
  }
  if (profile_path.empty()) {
    reply.Set("ok", false);
    reply.Set("status", "io_error");
    reply.Set("error", "Profile path is unavailable.");
    reply.Set("state", LoadSafetyLogOnWorker(profile_path, false));
    return reply;
  }
  const SafetyLogStore store(profile_path.AsUTF8Unsafe(),
                             /*is_off_the_record=*/false);
  const SafetyLogStatus cleared = store.Clear();
  reply.Set("ok", cleared == SafetyLogStatus::kOk);
  reply.Set("status", SafetyLogStatusToString(cleared));
  if (cleared == SafetyLogStatus::kOk) {
    reply.Set("error", "");
  } else if (cleared == SafetyLogStatus::kNewerSchemaVersion) {
    reply.Set("error",
              "The safety log was written by a newer version of Boring Browser "
              "and is read-only.");
  } else {
    reply.Set("error", "Could not clear the local safety log.");
  }
  reply.Set("state", LoadSafetyLogOnWorker(profile_path, false));
  return reply;
}

base::DictValue ExportSafetyLogOnWorker(const base::FilePath& profile_path,
                                        bool is_off_the_record,
                                        std::string format) {
  base::DictValue reply;
  const bool as_markdown =
      (format == "markdown" || format == "md");
  const std::string normalized_format = as_markdown ? "markdown" : "json";
  reply.Set("format", normalized_format);
  reply.Set("filename",
            as_markdown ? "boring-safety-log.md" : "boring-safety-log.json");
  reply.Set("mimeType", as_markdown ? "text/markdown;charset=utf-8"
                                    : "application/json;charset=utf-8");

  if (is_off_the_record) {
    reply.Set("ok", false);
    reply.Set("content", "");
    reply.Set("entryCount", 0);
    reply.Set("error", "Safety log export is unavailable in private windows.");
    return reply;
  }
  if (profile_path.empty()) {
    reply.Set("ok", false);
    reply.Set("content", "");
    reply.Set("entryCount", 0);
    reply.Set("error", "Profile path is unavailable.");
    return reply;
  }

  const SafetyLogStore store(profile_path.AsUTF8Unsafe(),
                             /*is_off_the_record=*/false);
  const SafetyLogLoadResult loaded = store.Load();
  const std::string content = as_markdown
                                  ? ExportSafetyLogMarkdown(loaded.entries)
                                  : ExportSafetyLogJson(loaded.entries);
  reply.Set("ok", true);
  reply.Set("content", content);
  reply.Set("entryCount", static_cast<int>(loaded.entries.size()));
  reply.Set("error", "");
  return reply;
}

void SiteRulesHandler::RegisterMessages() {
  web_ui()->RegisterMessageCallback(
      kGetMessage, base::BindRepeating(&SiteRulesHandler::HandleGet,
                                       base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSetMessage, base::BindRepeating(&SiteRulesHandler::HandleSet,
                                       base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncGetStatusMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncGetStatus,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncPickFolderMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncPickFolder,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncUnlockMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncUnlock,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncNowMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncSyncNow,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncRotatePassphraseMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncRotatePassphrase,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncConfirmWipeOverrideMessage,
      base::BindRepeating(
          &SiteRulesHandler::HandleFolderSyncConfirmWipeOverride,
          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncLockMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncLock,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncDisableMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncDisable,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSyncSetAutoSyncMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFolderSyncSetAutoSync,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kReadingComfortGetStateMessage,
      base::BindRepeating(&SiteRulesHandler::HandleReadingComfortGetState,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kReadingComfortApplyPresetMessage,
      base::BindRepeating(&SiteRulesHandler::HandleReadingComfortApplyPreset,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kReadingComfortResetMessage,
      base::BindRepeating(&SiteRulesHandler::HandleReadingComfortReset,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kReadingComfortUpdateMessage,
      base::BindRepeating(&SiteRulesHandler::HandleReadingComfortUpdate,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kPrivacyControlsGetStateMessage,
      base::BindRepeating(&SiteRulesHandler::HandlePrivacyControlsGetState,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSetWebRtcPolicyMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSetWebRtcPolicy,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSetDohProviderMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSetDohProvider,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kResetDohProviderMessage,
      base::BindRepeating(&SiteRulesHandler::HandleResetDohProvider,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kAddFingerprintAllowlistMessage,
      base::BindRepeating(&SiteRulesHandler::HandleAddFingerprintAllowlist,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kRemoveFingerprintAllowlistMessage,
      base::BindRepeating(&SiteRulesHandler::HandleRemoveFingerprintAllowlist,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kAddLnaAllowlistMessage,
      base::BindRepeating(&SiteRulesHandler::HandleAddLnaAllowlist,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kRemoveLnaAllowlistMessage,
      base::BindRepeating(&SiteRulesHandler::HandleRemoveLnaAllowlist,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kGetExtensionInventoryMessage,
      base::BindRepeating(&SiteRulesHandler::HandleGetExtensionInventory,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncGetStatusMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncGetStatus,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncSaveConfigMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncSaveConfig,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncClearTokenMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncClearToken,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncTestConnectionMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncTestConnection,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncPushVaultMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncPushVault,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncPullVaultMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncPullVault,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kGetShortcutsMessage,
      base::BindRepeating(&SiteRulesHandler::HandleGetShortcuts,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSaveShortcutMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSaveShortcut,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kResetShortcutsMessage,
      base::BindRepeating(&SiteRulesHandler::HandleResetShortcuts,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kGetReaderAppearanceMessage,
      base::BindRepeating(&SiteRulesHandler::HandleGetReaderAppearance,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSaveReaderAppearanceMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSaveReaderAppearance,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kResetReaderAppearanceMessage,
      base::BindRepeating(&SiteRulesHandler::HandleResetReaderAppearance,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kFamilySafeModeGetStateMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFamilySafeModeGetState,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kFamilySafeModeEnableMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFamilySafeModeEnable,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kFamilySafeModeRevertMessage,
      base::BindRepeating(&SiteRulesHandler::HandleFamilySafeModeRevert,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSafetyLogGetStateMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSafetyLogGetState,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSafetyLogClearMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSafetyLogClear,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSafetyLogExportMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSafetyLogExport,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kProfileBackupExportMessage,
      base::BindRepeating(&SiteRulesHandler::HandleProfileBackupExport,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kProfileBackupPreviewMessage,
      base::BindRepeating(&SiteRulesHandler::HandleProfileBackupPreview,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kProfileBackupRestoreMessage,
      base::BindRepeating(&SiteRulesHandler::HandleProfileBackupRestore,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncConfigureAutoSyncMessage,
      base::BindRepeating(
          &SiteRulesHandler::HandleSelfHostSyncConfigureAutoSync,
          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncResumeAutoSyncMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncResumeAutoSync,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kSelfHostSyncBuildPairingQrMessage,
      base::BindRepeating(&SiteRulesHandler::HandleSelfHostSyncBuildPairingQr,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kGetPermissionsAuditMessage,
      base::BindRepeating(&SiteRulesHandler::HandleGetPermissionsAudit,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kRevokeSitePermissionMessage,
      base::BindRepeating(&SiteRulesHandler::HandleRevokeSitePermission,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kBulkRevokePermissionsMessage,
      base::BindRepeating(&SiteRulesHandler::HandleBulkRevokePermissions,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kGetStorageFootprintMessage,
      base::BindRepeating(&SiteRulesHandler::HandleGetStorageFootprint,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kCleanStorageBloatMessage,
      base::BindRepeating(&SiteRulesHandler::HandleCleanStorageBloat,
                          base::Unretained(this)));
  web_ui()->RegisterMessageCallback(
      kClearSiteCookiesMessage,
      base::BindRepeating(&SiteRulesHandler::HandleClearSiteCookies,
                          base::Unretained(this)));
}

void SiteRulesHandler::OnJavascriptAllowed() {
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (prefs) {
    a11y_registrar_ = std::make_unique<PrefChangeRegistrar>();
    a11y_registrar_->Init(prefs);
    for (const char* pref : {prefs::kBoringA11yDefaultZoomPct,
                             prefs::kBoringA11yMinFontSizePx,
                             prefs::kBoringA11yAlwaysShowFocusRing,
                             prefs::kBoringA11yForceReducedMotion,
                             prefs::kBoringA11yHighLegibilityFont,
                             prefs::kBoringA11yUnderlineAllLinks}) {
      if (prefs->FindPreference(pref)) {
        a11y_registrar_->Add(
            pref,
            base::BindRepeating(&SiteRulesHandler::OnReadingComfortChanged,
                                base::Unretained(this)));
      }
    }
    privacy_registrar_ = std::make_unique<PrefChangeRegistrar>();
    privacy_registrar_->Init(prefs);
    for (const char* pref : {kWebRtcIpHandlingPolicyPref,
                             prefs::kFingerprintNoise,
                             prefs::kBoringFingerprintAllowlist,
                             prefs::kBoringLnaAllowlist,
                             prefs::kBoringDohCaptivePortalBanner}) {
      if (prefs->FindPreference(pref)) {
        privacy_registrar_->Add(
            pref,
            base::BindRepeating(&SiteRulesHandler::OnPrivacyControlsChanged,
                                base::Unretained(this)));
      }
    }
  }
  if (folder_copy::FolderSyncService::GetForBrowserContext(context) ||
      (prefs && prefs->GetBoolean(prefs::kBoringFolderSyncEnabled))) {
    EnsureSyncSubscription();
  }
}

void SiteRulesHandler::OnJavascriptDisallowed() {
  a11y_registrar_.reset();
  privacy_registrar_.reset();
  sync_subscription_ = {};
  sync_folder_picker_.reset();
  if (self_host_sync_client_) {
    self_host_sync_client_->Cancel();
  }
  family_safe_busy_ = false;
  weak_factory_.InvalidateWeakPtrs();
}

// [callback id, origin]
void SiteRulesHandler::HandleGet(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const GURL url(args[1].GetString());
  base::DictValue out;
  out.Set("site", GetBlockingSite(url));
  out.Set("blockingOff",
          IsBlockingOffForSite(user_prefs::UserPrefs::Get(context), url));
  out.Set("neverSleep", performance::IsNeverSleep(context, url));
  ResolveJavascriptCallback(args[0], out);
}

// [origin, "blocking" | "neverSleep", on]
void SiteRulesHandler::HandleSet(const base::ListValue& args) {
  if (args.size() != 3 || !args[0].is_string() || !args[1].is_string() ||
      !args[2].is_bool()) {
    return;
  }
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  const GURL url(args[0].GetString());
  const std::string& rule = args[1].GetString();
  const bool on = args[2].GetBool();
  if (rule == "blocking") {
    SetBlockingOffForSite(user_prefs::UserPrefs::Get(context),
                          GetBlockingSite(url), !on);
    // Bring the copy the renderer checks read up to date now, the way the
    // shield's panel does, rather than at the next page's first request.
    BlockingOffSites::ForContext(context);
  } else if (rule == "neverSleep") {
    performance::SetNeverSleep(context, url, on);
  }
}

PrefService* SiteRulesHandler::GetPrefs() {
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  if (!context || !user_prefs::UserPrefs::IsInitialized(context)) {
    return nullptr;
  }
  return user_prefs::UserPrefs::Get(context);
}

folder_copy::FolderSyncService* SiteRulesHandler::GetFolderSync() {
  return EnsureFolderSyncService(
      web_ui()->GetWebContents()->GetBrowserContext());
}

sync::SelfHostSyncClient* SiteRulesHandler::GetSelfHostSyncClient() {
  if (!self_host_sync_client_) {
    self_host_sync_client_ = std::make_unique<sync::SelfHostSyncClient>();
  }
  return self_host_sync_client_.get();
}

void SiteRulesHandler::EnsureSyncSubscription() {
  if (sync_subscription_) {
    return;
  }
  if (folder_copy::FolderSyncService* sync = GetFolderSync()) {
    sync_subscription_ = sync->Subscribe(base::BindRepeating(
        &SiteRulesHandler::OnFolderSyncChanged, base::Unretained(this)));
  }
}

base::DictValue SiteRulesHandler::GetFolderSyncStatusDict() {
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  return BuildFolderSyncStatusDict(context, GetPrefs(), GetFolderSync());
}

void SiteRulesHandler::OnFolderSyncChanged() {
  MirrorFolderSyncMetadataToPrefs(GetPrefs(), GetFolderSync());
  if (IsJavascriptAllowed()) {
    FireWebUIListener(kSyncChangedEvent, GetFolderSyncStatusDict());
  }
}

void SiteRulesHandler::OnReadingComfortChanged() {
  if (IsJavascriptAllowed()) {
    FireWebUIListener(kReadingComfortChangedEvent,
                      BuildReadingComfortDict(GetPrefs()));
  }
}

void SiteRulesHandler::OnPrivacyControlsChanged() {
  if (IsJavascriptAllowed()) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    FireWebUIListener(kPrivacyControlsChangedEvent,
                      BuildPrivacyControlsDict(context, GetPrefs()));
  }
}

// [callback id]
void SiteRulesHandler::HandleFolderSyncGetStatus(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
}

// [callback id]
void SiteRulesHandler::HandleFolderSyncPickFolder(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  folder_copy::FolderSyncService* sync = GetFolderSync();
  if (!sync || sync_folder_picker_) {
    ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
    return;
  }
  sync_folder_picker_ = std::make_unique<folder_copy::FolderPicker>(
      web_ui()->GetWebContents(), sync->SyncDir(),
      base::BindOnce(&SiteRulesHandler::OnSyncFolderPicked,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnSyncFolderPicked(std::string callback_id,
                                          const base::FilePath& dir) {
  sync_folder_picker_.reset();
  folder_copy::FolderSyncService* sync = GetFolderSync();
  PrefService* prefs = GetPrefs();
  if (sync && !dir.empty()) {
    if (!sync->SyncDir().empty() && sync->SyncDir() != dir) {
      sync->Lock();
    }
    sync->SetSyncDir(dir);
    if (prefs) {
      prefs->SetFilePath(prefs::kBoringFolderSyncDir, dir);
      prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, true);
    }
    MirrorFolderSyncMetadataToPrefs(prefs, sync);
  }
  if (IsJavascriptAllowed()) {
    ResolveJavascriptCallback(base::Value(callback_id),
                              GetFolderSyncStatusDict());
  }
}

// [callback id, passphrase]
void SiteRulesHandler::HandleFolderSyncUnlock(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  std::string secret = args[1].GetString();
  folder_copy::FolderSyncService* sync = GetFolderSync();
  PrefService* prefs = GetPrefs();
  if (!sync || sync->SyncDir().empty() || secret.empty() ||
      secret.size() > folder_copy::kMaxPassphraseBytes) {
    CleanseSecretBuffer(&secret);
    ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
    return;
  }
  if (prefs) {
    prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, true);
  }
  const bool accepted = sync->SetPassphrase(secret);
  CleanseSecretBuffer(&secret);
  if (!accepted) {
    ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
    return;
  }
  sync->SyncNow(/*force_allow_wipe=*/false,
                base::BindOnce(&SiteRulesHandler::OnSyncActionDone,
                               weak_factory_.GetWeakPtr(),
                               args[0].GetString()));
}

// [callback id]
void SiteRulesHandler::HandleFolderSyncSyncNow(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  folder_copy::FolderSyncService* sync = GetFolderSync();
  if (!sync) {
    ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
    return;
  }
  sync->SyncNow(/*force_allow_wipe=*/false,
                base::BindOnce(&SiteRulesHandler::OnSyncActionDone,
                               weak_factory_.GetWeakPtr(),
                               args[0].GetString()));
}

// [callback id, new passphrase]
void SiteRulesHandler::HandleFolderSyncRotatePassphrase(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  std::string secret = args[1].GetString();
  folder_copy::FolderSyncService* sync = GetFolderSync();
  if (!sync || !sync->IsUnlocked() ||
      sync->last_status().state == folder_copy::SyncState::kWrongPassphrase ||
      secret.empty() || secret.size() > folder_copy::kMaxPassphraseBytes) {
    CleanseSecretBuffer(&secret);
    ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
    return;
  }
  sync->RotatePassphrase(
      secret, base::BindOnce(&SiteRulesHandler::OnSyncActionDone,
                             weak_factory_.GetWeakPtr(), args[0].GetString()));
  CleanseSecretBuffer(&secret);
}

// [callback id, confirmed]
void SiteRulesHandler::HandleFolderSyncConfirmWipeOverride(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_bool()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  folder_copy::FolderSyncService* sync = GetFolderSync();
  const bool wipe_blocked =
      sync && (sync->last_status().wipe_guard_triggered ||
               sync->last_status().state ==
                   folder_copy::SyncState::kBlockedAccidentalWipe);
  if (!sync || !args[1].GetBool() || !sync->IsUnlocked() || !wipe_blocked) {
    ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
    return;
  }
  sync->SyncNow(/*force_allow_wipe=*/true,
                base::BindOnce(&SiteRulesHandler::OnSyncActionDone,
                               weak_factory_.GetWeakPtr(),
                               args[0].GetString()));
}

// [callback id]
void SiteRulesHandler::HandleFolderSyncLock(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  if (folder_copy::FolderSyncService* sync = GetFolderSync()) {
    sync->Lock();
    MirrorFolderSyncMetadataToPrefs(GetPrefs(), sync);
  }
  ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
}

// [callback id]
void SiteRulesHandler::HandleFolderSyncDisable(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  PrefService* prefs = GetPrefs();
  if (prefs) {
    prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, false);
    prefs->SetFilePath(prefs::kBoringFolderSyncDir, base::FilePath());
  }
  if (folder_copy::FolderSyncService* sync = GetFolderSync()) {
    sync->Lock();
    sync->SetSyncDir(base::FilePath());
    MirrorFolderSyncMetadataToPrefs(prefs, sync);
  }
  ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
}

// [callback id, enabled]
void SiteRulesHandler::HandleFolderSyncSetAutoSync(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_bool()) {
    return;
  }
  AllowJavascript();
  EnsureSyncSubscription();
  const bool enabled = args[1].GetBool();
  if (PrefService* prefs = GetPrefs()) {
    prefs->SetBoolean(prefs::kBoringFolderSyncAutoSync, enabled);
  }
  if (folder_copy::FolderSyncService* sync = GetFolderSync()) {
    sync->SetAutoSyncEnabled(enabled);
  }
  ResolveJavascriptCallback(args[0], GetFolderSyncStatusDict());
}

// [callback id]
void SiteRulesHandler::HandleReadingComfortGetState(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  ResolveJavascriptCallback(args[0], BuildReadingComfortDict(GetPrefs()));
}

// [callback id, preset id]
void SiteRulesHandler::HandleReadingComfortApplyPreset(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  PrefService* prefs = GetPrefs();
  if (prefs) {
    if (const std::optional<accessibility::ComfortPreset> preset =
            accessibility::PresetFromString(args[1].GetString())) {
      accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
      accessibility::ApplyPreset(&current, *preset);
      WriteAccessibilityPrefs(prefs, current);
    }
  }
  ResolveJavascriptCallback(args[0], BuildReadingComfortDict(prefs));
}

// [callback id]
void SiteRulesHandler::HandleReadingComfortReset(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  PrefService* prefs = GetPrefs();
  if (prefs) {
    accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
    accessibility::ResetToStandard(&current);
    WriteAccessibilityPrefs(prefs, current);
  }
  ResolveJavascriptCallback(args[0], BuildReadingComfortDict(prefs));
}

// [callback id, updates dict]
void SiteRulesHandler::HandleReadingComfortUpdate(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_dict()) {
    return;
  }
  AllowJavascript();
  PrefService* prefs = GetPrefs();
  if (prefs) {
    const base::DictValue& updates = args[1].GetDict();
    accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
    if (std::optional<int> zoom = updates.FindInt("defaultZoomPct")) {
      current.default_zoom_pct = accessibility::ClampZoomPct(*zoom);
    }
    if (std::optional<int> min_font = updates.FindInt("minFontSizePx")) {
      current.min_font_size_px = accessibility::ClampMinFontSizePx(*min_font);
    }
    if (std::optional<bool> focus = updates.FindBool("alwaysShowFocusRing")) {
      current.always_show_focus_ring = *focus;
    }
    if (std::optional<bool> motion = updates.FindBool("forceReducedMotion")) {
      current.force_reduced_motion = *motion;
    }
    if (std::optional<bool> legible = updates.FindBool("highLegibilityFont")) {
      current.high_legibility_font = *legible;
    }
    if (std::optional<bool> links = updates.FindBool("underlineAllLinks")) {
      current.underline_all_links = *links;
    }
    WriteAccessibilityPrefs(prefs, current);
  }
  ResolveJavascriptCallback(args[0], BuildReadingComfortDict(prefs));
}

// [callback id]
void SiteRulesHandler::HandlePrivacyControlsGetState(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  ResolveJavascriptCallback(args[0],
                            BuildPrivacyControlsDict(context, GetPrefs()));
}

// [callback id, policy]
void SiteRulesHandler::HandleSetWebRtcPolicy(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (context && !context->IsOffTheRecord()) {
    WriteWebRtcPolicy(prefs, args[1].GetString());
  }
  ResolveJavascriptCallback(args[0], BuildPrivacyControlsDict(context, prefs));
}

// [callback id, providerId, customTemplate]
void SiteRulesHandler::HandleSetDohProvider(const base::ListValue& args) {
  if (args.size() < 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  const std::string custom_template =
      (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const SetDohProviderResult res =
      SetSecureDnsProvider(context, args[1].GetString(), custom_template);
  base::DictValue reply;
  reply.Set("ok", res.ok);
  reply.Set("providerId", res.provider_id);
  reply.Set("template", res.normalized_template);
  reply.Set("error", res.error);
  reply.Set("state", BuildPrivacyControlsDict(context, GetPrefs()));
  ResolveJavascriptCallback(args[0], reply);
}

// [callback id]
void SiteRulesHandler::HandleResetDohProvider(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const SetDohProviderResult res = ResetSecureDnsProvider(context);
  base::DictValue reply;
  reply.Set("ok", res.ok);
  reply.Set("providerId", res.provider_id);
  reply.Set("template", res.normalized_template);
  reply.Set("error", res.error);
  reply.Set("state", BuildPrivacyControlsDict(context, GetPrefs()));
  ResolveJavascriptCallback(args[0], reply);
}

// [callback id, host]
void SiteRulesHandler::HandleAddFingerprintAllowlist(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (!context || context->IsOffTheRecord()) {
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("host", std::string());
    reply.Set("error",
              "Site exceptions cannot be changed in a private window.");
    reply.Set("state", BuildPrivacyControlsDict(context, prefs));
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  if (IsFingerprintAllowlistManaged(prefs)) {
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("host", std::string());
    reply.Set("error",
              "Fingerprint protection is managed by your organization's "
              "policy.");
    reply.Set("state", BuildPrivacyControlsDict(context, prefs));
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  ResolveJavascriptCallback(
      args[0],
      BuildAllowlistMutationResponse(
          context, prefs, prefs::kBoringFingerprintAllowlist,
          args[1].GetString(), /*allow_ip_literals=*/false,
          "Enter a valid site name, such as example.com."));
}

// [callback id, host]
void SiteRulesHandler::HandleRemoveFingerprintAllowlist(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (context && !context->IsOffTheRecord() &&
      !IsFingerprintAllowlistManaged(prefs)) {
    RemovePrivacyAllowlistHost(prefs, prefs::kBoringFingerprintAllowlist,
                               args[1].GetString(),
                               /*allow_ip_literals=*/false);
  }
  ResolveJavascriptCallback(args[0], BuildPrivacyControlsDict(context, prefs));
}

// [callback id, host]
void SiteRulesHandler::HandleAddLnaAllowlist(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (!context || context->IsOffTheRecord()) {
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("host", std::string());
    reply.Set("error",
              "Site exceptions cannot be changed in a private window.");
    reply.Set("state", BuildPrivacyControlsDict(context, prefs));
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  ResolveJavascriptCallback(
      args[0],
      BuildAllowlistMutationResponse(
          context, prefs, prefs::kBoringLnaAllowlist, args[1].GetString(),
          /*allow_ip_literals=*/true,
          "Enter a valid hostname or local IP, such as 192.168.1.1 or "
          "nas.local."));
}

// [callback id, host]
void SiteRulesHandler::HandleRemoveLnaAllowlist(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (context && !context->IsOffTheRecord()) {
    RemovePrivacyAllowlistHost(prefs, prefs::kBoringLnaAllowlist,
                               args[1].GetString(), /*allow_ip_literals=*/true);
  }
  ResolveJavascriptCallback(args[0], BuildPrivacyControlsDict(context, prefs));
}

void SiteRulesHandler::OnSyncActionDone(std::string callback_id,
                                        folder_copy::SyncStatus status) {
  MirrorFolderSyncMetadataToPrefs(GetPrefs(), GetFolderSync());
  if (status.ok() && status.remote_changed_local) {
    ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
  }
  if (IsJavascriptAllowed()) {
    ResolveJavascriptCallback(base::Value(callback_id),
                              GetFolderSyncStatusDict());
  }
}

// [callback id]
void SiteRulesHandler::HandleGetExtensionInventory(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&ScanInstalledBrowserExtensions),
      base::BindOnce(&SiteRulesHandler::OnExtensionInventoryScanned,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnExtensionInventoryScanned(
    std::string callback_id,
    std::vector<InstalledExtensionRecord> records) {
  if (IsJavascriptAllowed()) {
    ResolveJavascriptCallback(base::Value(callback_id),
                              BuildExtensionInventoryDict(records));
  }
}

// [callback id]
void SiteRulesHandler::HandleSelfHostSyncGetStatus(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  if (!context || context->IsOffTheRecord()) {
    ResolveJavascriptCallback(
        args[0], BuildSelfHostSyncStatusDict(context, GetPrefs(),
                                             /*has_token=*/false,
                                             /*busy=*/false));
    return;
  }
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&sync::HasBearerTokenDpapi, context->GetPath()),
      base::BindOnce(&SiteRulesHandler::OnSelfHostTokenChecked,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnSelfHostTokenChecked(std::string callback_id,
                                              bool has_token) {
  self_host_has_token_ = has_token;
  if (!IsJavascriptAllowed()) {
    return;
  }
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const bool busy =
      self_host_sync_client_ && self_host_sync_client_->in_flight();
  ResolveJavascriptCallback(
      base::Value(callback_id),
      BuildSelfHostSyncStatusDict(context, GetPrefs(), self_host_has_token_,
                                  busy));
}

// [callback id, endpoint_url, bearer_token_or_empty, enabled]
void SiteRulesHandler::HandleSelfHostSyncSaveConfig(
    const base::ListValue& args) {
  if (args.size() != 4 || !args[0].is_string() || !args[1].is_string() ||
      !args[2].is_string() || !args[3].is_bool()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  std::string token_copy = args[2].GetString();

  auto reply_error = [&](std::string_view error_text) {
    CleanseSecretBuffer(&token_copy);
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("error", error_text);
    reply.Set("state", BuildSelfHostSyncStatusDict(
                           context, prefs, self_host_has_token_,
                           self_host_sync_client_ &&
                               self_host_sync_client_->in_flight()));
    ResolveJavascriptCallback(args[0], reply);
  };

  if (!context || context->IsOffTheRecord() || !prefs) {
    reply_error("Self-hosted sync is not available in private windows.");
    return;
  }
  if (prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
      !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled)) {
    reply_error("Self-hosted sync is disabled by your organization's policy.");
    return;
  }

  const sync::EndpointValidationResult url_check =
      sync::ValidateSelfHostSyncUrl(args[1].GetString());
  if (!url_check.valid) {
    reply_error(url_check.error);
    return;
  }

  const bool enabled = args[3].GetBool();
  if (!token_copy.empty()) {
    const sync::TokenValidationResult token_check =
        sync::ValidateBearerToken(token_copy);
    if (!token_check.valid) {
      reply_error(token_check.error);
      return;
    }
    sync::ScopedSyncSecret secret(token_copy);
    CleanseSecretBuffer(&token_copy);
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&SaveTokenOnWorker, context->GetPath(),
                       std::move(secret)),
        base::BindOnce(
            [](base::WeakPtr<SiteRulesHandler> self, std::string cb_id,
               std::string normalized_url, bool enable_flag,
               TokenSaveResult save_res) {
              if (!self) {
                return;
              }
              self->OnSelfHostConfigSaved(
                  std::move(cb_id), std::move(normalized_url), enable_flag,
                  save_res.ok, std::move(save_res.error));
            },
            weak_factory_.GetWeakPtr(), args[0].GetString(),
            url_check.normalized_base_url, enabled));
    return;
  }

  CleanseSecretBuffer(&token_copy);
  if (enabled && !self_host_has_token_) {
    reply_error(
        "Enter a bearer token (16+ characters) before enabling self-hosted "
        "sync.");
    return;
  }
  OnSelfHostConfigSaved(args[0].GetString(), url_check.normalized_base_url,
                        enabled, self_host_has_token_, std::string());
}

void SiteRulesHandler::OnSelfHostConfigSaved(std::string callback_id,
                                             std::string normalized_url,
                                             bool enabled,
                                             bool saved_token,
                                             std::string save_error) {
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  base::DictValue reply;
  if (!save_error.empty()) {
    reply.Set("ok", false);
    reply.Set("error", save_error);
  } else if (prefs &&
             prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
             !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled)) {
    reply.Set("ok", false);
    reply.Set("error",
              "Self-hosted sync is disabled by your organization's policy.");
  } else {
    self_host_has_token_ = saved_token;
    if (prefs) {
      prefs->SetString(prefs::kBoringSelfHostSyncUrl, normalized_url);
      prefs->SetBoolean(prefs::kBoringSelfHostSyncEnabled,
                        enabled && self_host_has_token_);
      prefs->SetString(
          prefs::kBoringSelfHostSyncLastStatus,
          enabled && self_host_has_token_
              ? "Configuration saved. Click Test connection or Push / Pull."
              : "Self-hosted sync saved (currently off).");
    }
    reply.Set("ok", true);
    reply.Set("error", std::string());
  }
  reply.Set("state", BuildSelfHostSyncStatusDict(
                         context, prefs, self_host_has_token_,
                         self_host_sync_client_ &&
                             self_host_sync_client_->in_flight()));
  if (IsJavascriptAllowed()) {
    ResolveJavascriptCallback(base::Value(callback_id), reply);
  }
}

// [callback id]
void SiteRulesHandler::HandleSelfHostSyncClearToken(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  if (!context || context->IsOffTheRecord()) {
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("error", "Not available in a private window.");
    reply.Set("state", BuildSelfHostSyncStatusDict(context, GetPrefs(), false,
                                                   false));
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  if (self_host_sync_client_) {
    self_host_sync_client_->Cancel();
  }
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(&sync::ClearBearerTokenDpapi, context->GetPath()),
      base::BindOnce(&SiteRulesHandler::OnSelfHostTokenCleared,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnSelfHostTokenCleared(std::string callback_id,
                                              bool cleared) {
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (cleared) {
    self_host_has_token_ = false;
    if (prefs) {
      prefs->SetBoolean(prefs::kBoringSelfHostSyncEnabled, false);
      prefs->SetString(prefs::kBoringSelfHostSyncLastStatus,
                       "Bearer token removed and self-hosted sync turned off.");
    }
  }
  base::DictValue reply;
  reply.Set("ok", cleared);
  reply.Set("error",
            cleared ? std::string()
                    : std::string("Could not remove stored bearer token."));
  reply.Set("state", BuildSelfHostSyncStatusDict(
                         context, prefs, self_host_has_token_,
                         self_host_sync_client_ &&
                             self_host_sync_client_->in_flight()));
  if (IsJavascriptAllowed()) {
    ResolveJavascriptCallback(base::Value(callback_id), reply);
  }
}

// [callback id, endpoint_url]
void SiteRulesHandler::HandleSelfHostSyncTestConnection(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (prefs &&
      prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
      !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled)) {
    sync::SelfHostSyncResult err;
    err.message =
        "Self-hosted sync is disabled by your organization's policy.";
    OnSelfHostSyncActionDone(args[0].GetString(), std::move(err));
    return;
  }
  GetSelfHostSyncClient()->TestConnection(
      context, args[1].GetString(), /*explicit_user_click=*/true,
      base::BindOnce(&SiteRulesHandler::OnSelfHostSyncActionDone,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, passphrase]
void SiteRulesHandler::HandleSelfHostSyncPushVault(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  std::string secret = args[1].GetString();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (prefs &&
      prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
      !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled)) {
    CleanseSecretBuffer(&secret);
    sync::SelfHostSyncResult err;
    err.message =
        "Self-hosted sync is disabled by your organization's policy.";
    OnSelfHostSyncActionDone(args[0].GetString(), std::move(err));
    return;
  }
  if (!context || context->IsOffTheRecord() || !prefs || secret.empty() ||
      secret.size() > folder_copy::kMaxPassphraseBytes) {
    CleanseSecretBuffer(&secret);
    sync::SelfHostSyncResult err;
    err.message =
        context && context->IsOffTheRecord()
            ? "Self-hosted sync is not available in private windows."
            : "Enter a vault passphrase before pushing.";
    OnSelfHostSyncActionDone(args[0].GetString(), std::move(err));
    return;
  }
  sync::ScopedSyncSecret scoped_passphrase(secret);
  CleanseSecretBuffer(&secret);
  const std::string endpoint = prefs->GetString(prefs::kBoringSelfHostSyncUrl);
  GetSelfHostSyncClient()->PushEncryptedVault(
      context, endpoint, std::move(scoped_passphrase),
      /*explicit_user_click=*/true,
      base::BindOnce(&SiteRulesHandler::OnSelfHostSyncActionDone,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, passphrase]
void SiteRulesHandler::HandleSelfHostSyncPullVault(
    const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  std::string secret = args[1].GetString();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  if (prefs &&
      prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
      !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled)) {
    CleanseSecretBuffer(&secret);
    sync::SelfHostSyncResult err;
    err.message =
        "Self-hosted sync is disabled by your organization's policy.";
    OnSelfHostSyncActionDone(args[0].GetString(), std::move(err));
    return;
  }
  if (!context || context->IsOffTheRecord() || !prefs || secret.empty() ||
      secret.size() > folder_copy::kMaxPassphraseBytes) {
    CleanseSecretBuffer(&secret);
    sync::SelfHostSyncResult err;
    err.message =
        context && context->IsOffTheRecord()
            ? "Self-hosted sync is not available in private windows."
            : "Enter a vault passphrase before pulling.";
    OnSelfHostSyncActionDone(args[0].GetString(), std::move(err));
    return;
  }
  sync::ScopedSyncSecret scoped_passphrase(secret);
  CleanseSecretBuffer(&secret);
  const std::string endpoint = prefs->GetString(prefs::kBoringSelfHostSyncUrl);
  GetSelfHostSyncClient()->PullEncryptedVault(
      context, endpoint, std::move(scoped_passphrase),
      /*explicit_user_click=*/true,
      base::BindOnce(&SiteRulesHandler::OnSelfHostSyncActionDone,
                     weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnSelfHostSyncActionDone(
    std::string callback_id,
    sync::SelfHostSyncResult result) {
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  if (result.ok && result.applied_remote_changes && context &&
      !context->IsOffTheRecord()) {
    ApplyCustomRules(context);
  }
  if (!IsJavascriptAllowed()) {
    return;
  }
  base::DictValue reply;
  reply.Set("ok", result.ok);
  reply.Set("httpStatus", result.http_status);
  reply.Set("remoteVersion", static_cast<double>(result.remote_version));
  reply.Set("bookmarksCount", static_cast<int>(result.bookmarks_count));
  reply.Set("settingsCount", static_cast<int>(result.settings_count));
  reply.Set("rulesCount", static_cast<int>(result.rules_count));
  reply.Set("message", result.message);
  reply.Set("state", BuildSelfHostSyncStatusDict(
                         context, GetPrefs(), self_host_has_token_,
                         self_host_sync_client_ &&
                             self_host_sync_client_->in_flight()));
  ResolveJavascriptCallback(base::Value(callback_id), reply);
}

// [callback id]
void SiteRulesHandler::HandleGetShortcuts(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetBoringShortcutsTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&LoadShortcutsSummaryOnWorker, profile_path, is_otr),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, action_id, chord]
void SiteRulesHandler::HandleSaveShortcut(const base::ListValue& args) {
  if (args.size() != 3 || !args[0].is_string() || !args[1].is_string() ||
      !args[2].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  auto on_saved = +[](base::WeakPtr<SiteRulesHandler> self,
                      std::string callback_id,
                      base::FilePath path,
                      base::DictValue result) {
    if (result.FindBool("ok").value_or(false) && !path.empty()) {
      ReloadBoringAcceleratorsForProfile(path);
    }
    if (self) {
      self->OnDictCallbackResult(std::move(callback_id), std::move(result));
    }
  };
  GetBoringShortcutsTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&SaveShortcutOverrideOnWorker, profile_path, is_otr,
                         args[1].GetString(), args[2].GetString()),
          base::BindOnce(on_saved, weak_factory_.GetWeakPtr(),
                         args[0].GetString(), profile_path));
}

// [callback id]
void SiteRulesHandler::HandleResetShortcuts(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  auto on_reset = +[](base::WeakPtr<SiteRulesHandler> self,
                      std::string callback_id,
                      base::FilePath path,
                      base::DictValue result) {
    if (result.FindBool("ok").value_or(false) && !path.empty()) {
      ReloadBoringAcceleratorsForProfile(path);
    }
    if (self) {
      self->OnDictCallbackResult(std::move(callback_id), std::move(result));
    }
  };
  GetBoringShortcutsTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&ResetShortcutsOnWorker, profile_path, is_otr),
          base::BindOnce(on_reset, weak_factory_.GetWeakPtr(),
                         args[0].GetString(), profile_path));
}

// [callback id]
void SiteRulesHandler::HandleGetReaderAppearance(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetReaderAppearanceTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&LoadReaderAppearanceOnWorker, profile_path, is_otr),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, updates dict]
void SiteRulesHandler::HandleSaveReaderAppearance(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_dict()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetReaderAppearanceTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&SaveReaderAppearanceOnWorker, profile_path, is_otr,
                         args[1].GetDict().Clone(),
                         /*reset_to_defaults=*/false),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id]
void SiteRulesHandler::HandleResetReaderAppearance(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetReaderAppearanceTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&SaveReaderAppearanceOnWorker, profile_path, is_otr,
                         base::DictValue(), /*reset_to_defaults=*/true),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnDictCallbackResult(std::string callback_id,
                                            base::DictValue result) {
  if (IsJavascriptAllowed()) {
    ResolveJavascriptCallback(base::Value(callback_id), result);
  }
}

// [callback id]
void SiteRulesHandler::HandleFamilySafeModeGetState(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetFamilySafeModeTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path, is_otr),
          base::BindOnce(&SiteRulesHandler::OnFamilySafeStateLoaded,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

void SiteRulesHandler::OnFamilySafeStateLoaded(std::string callback_id,
                                               FamilySafeLoadResult loaded) {
  if (!IsJavascriptAllowed()) {
    return;
  }
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const bool is_otr = !context || context->IsOffTheRecord();
  ResolveJavascriptCallback(
      base::Value(callback_id),
      BuildFamilySafeModeDict(GetPrefs(), loaded, is_otr));
}

// [callback id]
void SiteRulesHandler::HandleFamilySafeModeEnable(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  if (is_otr) {
    FamilySafeLoadResult loaded;
    loaded.status = FamilySafeStoreStatus::kReadOnlyOtr;
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("status", "read_only_otr");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error",
              "Extra Protection cannot be changed in a private window.");
    reply.Set("state",
              BuildFamilySafeModeDict(GetPrefs(), loaded,
                                      /*is_off_the_record=*/true));
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  if (family_safe_busy_) {
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("status", "busy");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error", "Another Extra Protection update is in progress.");
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  family_safe_busy_ = true;
  GetFamilySafeModeTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                         /*is_off_the_record=*/false),
          base::BindOnce(&SiteRulesHandler::OnFamilySafeEnableLoaded,
                         weak_factory_.GetWeakPtr(), args[0].GetString(),
                         profile_path));
}

void SiteRulesHandler::OnFamilySafeEnableLoaded(std::string callback_id,
                                                base::FilePath profile_path,
                                                FamilySafeLoadResult loaded) {
  if (!IsJavascriptAllowed()) {
    family_safe_busy_ = false;
    return;
  }
  PrefService* prefs = GetPrefs();
  if (!loaded.can_safely_overwrite()) {
    family_safe_busy_ = false;
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("status", "newer_schema_version");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error",
              "Extra Protection settings were saved by a newer version of "
              "Boring Browser and are read-only.");
    reply.Set("state",
              BuildFamilySafeModeDict(prefs, loaded, /*is_off_the_record=*/false));
    ResolveJavascriptCallback(base::Value(callback_id), reply);
    return;
  }
  FamilySafeModeSnapshot next = BuildEnableFamilySafeSnapshotOnUi(prefs, loaded);
  GetFamilySafeModeTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&SaveFamilySafeSnapshotOnWorker, profile_path,
                         /*is_off_the_record=*/false, next),
          base::BindOnce(&SiteRulesHandler::OnFamilySafeEnableSaved,
                         weak_factory_.GetWeakPtr(), std::move(callback_id),
                         std::move(next)));
}

void SiteRulesHandler::OnFamilySafeEnableSaved(
    std::string callback_id,
    FamilySafeModeSnapshot snapshot,
    FamilySafeStoreStatus saved_status) {
  family_safe_busy_ = false;
  if (!IsJavascriptAllowed()) {
    return;
  }
  PrefService* prefs = GetPrefs();
  size_t changed = 0;
  size_t skipped = 0;
  FamilySafeLoadResult live_loaded;
  live_loaded.status = saved_status;
  if (saved_status == FamilySafeStoreStatus::kOk) {
    changed = ApplyFamilySafeHardeningOnUi(prefs, /*is_off_the_record=*/false,
                                           &skipped);
    live_loaded.snapshot = std::move(snapshot);
  }
  base::DictValue reply;
  reply.Set("ok", saved_status == FamilySafeStoreStatus::kOk);
  reply.Set("status", FamilySafeStoreStatusToString(saved_status));
  reply.Set("changedPrefs", static_cast<int>(changed));
  reply.Set("skippedManagedPrefs", static_cast<int>(skipped));
  reply.Set("error",
            saved_status == FamilySafeStoreStatus::kOk
                ? std::string()
                : std::string("Could not save Extra Protection snapshot."));
  reply.Set("state", BuildFamilySafeModeDict(prefs, live_loaded,
                                             /*is_off_the_record=*/false));
  ResolveJavascriptCallback(base::Value(callback_id), reply);
}

// [callback id]
void SiteRulesHandler::HandleFamilySafeModeRevert(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  if (is_otr) {
    FamilySafeLoadResult loaded;
    loaded.status = FamilySafeStoreStatus::kReadOnlyOtr;
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("status", "read_only_otr");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error",
              "Extra Protection cannot be changed in a private window.");
    reply.Set("state",
              BuildFamilySafeModeDict(GetPrefs(), loaded,
                                      /*is_off_the_record=*/true));
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  if (family_safe_busy_) {
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("status", "busy");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error", "Another Extra Protection update is in progress.");
    ResolveJavascriptCallback(args[0], reply);
    return;
  }
  family_safe_busy_ = true;
  GetFamilySafeModeTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                         /*is_off_the_record=*/false),
          base::BindOnce(&SiteRulesHandler::OnFamilySafeRevertLoaded,
                         weak_factory_.GetWeakPtr(), args[0].GetString(),
                         profile_path));
}

void SiteRulesHandler::OnFamilySafeRevertLoaded(std::string callback_id,
                                                base::FilePath profile_path,
                                                FamilySafeLoadResult loaded) {
  if (!IsJavascriptAllowed()) {
    family_safe_busy_ = false;
    return;
  }
  PrefService* prefs = GetPrefs();
  if (!loaded.can_safely_overwrite()) {
    family_safe_busy_ = false;
    base::DictValue reply;
    reply.Set("ok", false);
    reply.Set("status", "newer_schema_version");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error",
              "Extra Protection settings were saved by a newer version of "
              "Boring Browser and are read-only.");
    reply.Set("state",
              BuildFamilySafeModeDict(prefs, loaded, /*is_off_the_record=*/false));
    ResolveJavascriptCallback(base::Value(callback_id), reply);
    return;
  }
  if (!loaded.snapshot.active) {
    family_safe_busy_ = false;
    base::DictValue reply;
    reply.Set("ok", true);
    reply.Set("status", "ok");
    reply.Set("changedPrefs", 0);
    reply.Set("skippedManagedPrefs", 0);
    reply.Set("error", "");
    reply.Set("state",
              BuildFamilySafeModeDict(prefs, loaded, /*is_off_the_record=*/false));
    ResolveJavascriptCallback(base::Value(callback_id), reply);
    return;
  }

  size_t skipped = 0;
  const size_t changed = ApplyFamilySafeRevertOnUi(
      prefs, loaded.snapshot, /*is_off_the_record=*/false, &skipped);
  FamilySafeModeSnapshot cleared;
  cleared.schema_version = kFamilySafeModeSchemaVersion;
  cleared.active = false;
  cleared.enabled_at_epoch_sec = 0;
  GetFamilySafeModeTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&SaveFamilySafeSnapshotOnWorker, profile_path,
                         /*is_off_the_record=*/false, cleared),
          base::BindOnce(&SiteRulesHandler::OnFamilySafeRevertSaved,
                         weak_factory_.GetWeakPtr(), std::move(callback_id),
                         changed, skipped, std::move(cleared)));
}

void SiteRulesHandler::OnFamilySafeRevertSaved(
    std::string callback_id,
    size_t changed_prefs,
    size_t skipped_managed,
    FamilySafeModeSnapshot cleared_snapshot,
    FamilySafeStoreStatus saved_status) {
  family_safe_busy_ = false;
  if (!IsJavascriptAllowed()) {
    return;
  }
  FamilySafeLoadResult live_loaded;
  live_loaded.status = saved_status;
  live_loaded.snapshot = std::move(cleared_snapshot);
  base::DictValue reply;
  reply.Set("ok", saved_status == FamilySafeStoreStatus::kOk);
  reply.Set("status", FamilySafeStoreStatusToString(saved_status));
  reply.Set("changedPrefs", static_cast<int>(changed_prefs));
  reply.Set("skippedManagedPrefs", static_cast<int>(skipped_managed));
  reply.Set("error",
            saved_status == FamilySafeStoreStatus::kOk
                ? std::string()
                : std::string("Could not clear Extra Protection snapshot."));
  reply.Set("state", BuildFamilySafeModeDict(GetPrefs(), live_loaded,
                                             /*is_off_the_record=*/false));
  ResolveJavascriptCallback(base::Value(callback_id), reply);
}

// [callback id]
void SiteRulesHandler::HandleSafetyLogGetState(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetSafetyLogTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&LoadSafetyLogOnWorker, profile_path, is_otr),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id]
void SiteRulesHandler::HandleSafetyLogClear(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetSafetyLogTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&ClearSafetyLogOnWorker, profile_path, is_otr),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, format ("json" | "markdown")]
void SiteRulesHandler::HandleSafetyLogExport(const base::ListValue& args) {
  if (args.size() < 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  const std::string format =
      (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "json";
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetSafetyLogTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&ExportSafetyLogOnWorker, profile_path, is_otr,
                         format),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

scoped_refptr<base::SequencedTaskRunner> GetProfileBackupTaskRunner(
    const base::FilePath& profile_path) {
  static std::mutex lock;
  static base::NoDestructor<
      std::map<base::FilePath, scoped_refptr<base::SequencedTaskRunner>>>
      runners;
  std::lock_guard<std::mutex> guard(lock);
  auto& slot = (*runners)[profile_path];
  if (!slot) {
    slot = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN});
  }
  return slot;
}

folder_copy::ProfileBackupManifest BuildProfileBackupManifestOnUi(
    const PrefService* prefs) {
  folder_copy::ProfileBackupManifest manifest;
  manifest.schema_version = folder_copy::kProfileBackupSchemaVersion;
  manifest.created_at_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  if (!prefs) {
    return manifest;
  }

  static constexpr const char* kAllowlistedSettings[] = {
      prefs::kStopTakeovers,
      prefs::kWarnScamTricks,
      prefs::kNoScamBypass,
      prefs::kEarlierEnabled,
      prefs::kHideSponsoredResults,
      prefs::kListUpdates,
      prefs::kFingerprintNoise,
      prefs::kStripTrackingParams,
      prefs::kSkipRedirects,
      prefs::kBoringBlockCookieBanners,
      prefs::kBoringDohCaptivePortalBanner,
      prefs::kBoringEphemeralGlobal,
      prefs::kBoringRegionalLists,
      prefs::kBoringBlockingLevel,
      prefs::kBoringScriptletHotUpdates,
      prefs::kAppearanceLook,
      prefs::kAppearanceAccent,
      prefs::kAppearanceGlass,
      prefs::kAppearanceGradient,
      prefs::kAppearanceGradientColors,
      prefs::kBoringA11yDefaultZoomPct,
      prefs::kBoringA11yMinFontSizePx,
      prefs::kBoringA11yAlwaysShowFocusRing,
      prefs::kBoringA11yForceReducedMotion,
      prefs::kBoringA11yHighLegibilityFont,
      prefs::kBoringA11yUnderlineAllLinks,
  };
  for (const char* pref_name : kAllowlistedSettings) {
    if (!folder_copy::IsAllowedBackupSettingKey(pref_name)) {
      continue;
    }
    const base::Value* user_val = prefs->GetUserPrefValue(pref_name);
    if (!user_val) {
      continue;
    }
    std::optional<std::string> encoded = base::WriteJson(*user_val);
    if (encoded && !encoded->empty()) {
      manifest.settings[pref_name] = std::move(*encoded);
    }
  }

  if (prefs->FindPreference(prefs::kBoringCustomRules)) {
    const std::string& raw = prefs->GetString(prefs::kBoringCustomRules);
    for (std::string_view line : base::SplitStringPiece(
             raw, "\n", base::TRIM_WHITESPACE, base::SPLIT_WANT_NONEMPTY)) {
      if (line.size() <= 4096 &&
          manifest.filters.custom_rules.size() <
              folder_copy::kMaxBackupCustomRules) {
        manifest.filters.custom_rules.emplace_back(line);
      }
    }
  }

  if (prefs->FindPreference(prefs::kBoringUserLists)) {
    for (const base::Value& entry : prefs->GetList(prefs::kBoringUserLists)) {
      if (!entry.is_dict()) {
        continue;
      }
      const std::string* url = entry.GetDict().FindString("url");
      if (url && !url->empty() &&
          manifest.filters.user_list_urls.size() <
              folder_copy::kMaxBackupUserListUrls) {
        manifest.filters.user_list_urls.push_back(*url);
      }
    }
  }

  AppendPrefStringList(prefs, prefs::kBlockingOffSites,
                       &manifest.per_site_lists.blocking_off_sites);
  AppendPrefStringList(prefs, prefs::kBoringFingerprintAllowlist,
                       &manifest.per_site_lists.fingerprint_allowlist);
  AppendPrefStringList(prefs, prefs::kBoringLnaAllowlist,
                       &manifest.per_site_lists.lna_allowlist);
  AppendPrefStringList(prefs, prefs::kBoringEphemeralSites,
                       &manifest.per_site_lists.ephemeral_sites);
  AppendPrefStringList(prefs, prefs::kBoringEphemeralKeepSites,
                       &manifest.per_site_lists.ephemeral_keep_sites);
  AppendPrefStringList(prefs, prefs::kBoringNeverSleepSites,
                       &manifest.per_site_lists.never_sleep_sites);
  return manifest;
}

base::DictValue ExportProfileBackupOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    folder_copy::ProfileBackupManifest manifest,
    sync::ScopedSyncSecret passphrase) {
  base::DictValue reply;
  if (is_off_the_record || profile_path.empty()) {
    passphrase.Scrub();
    reply.Set("ok", false);
    reply.Set("status", "off_the_record_refused");
    reply.Set("message",
              "Profile backup is not available in private windows.");
    return reply;
  }

  static constexpr const char* kProfileLocalJsonFiles[] = {
      "boring_containers.json",
      "boring_shortcuts.json",
      "boring_workspaces.json",
      "Boring Reader Prefs",
      "Boring Notes",
      "Boring Search Bangs",
      "boring_named_sessions.json",
      "boring_family_safe_mode.json",
      "boring_translate_prefs.json",
      "Boring Accessibility",
  };
  for (const char* name : kProfileLocalJsonFiles) {
    const base::FilePath src = profile_path.AppendASCII(name);
    std::string raw;
    if (base::ReadFileToStringWithMaxSize(
            src, &raw, folder_copy::kMaxBackupLocalFileBytes) &&
        !raw.empty()) {
      manifest.local_files.push_back({name, std::move(raw)});
    }
  }

  const base::FilePath out_path =
      profile_path.Append(kDefaultProfileBackupFileName);
  const folder_copy::BackupCreateResult created =
      folder_copy::ExportProfileBackupFile(
          out_path.AsUTF8Unsafe(), manifest, passphrase.value(),
          folder_copy::DefaultProfileBackupEncryptOptions(),
          /*is_off_the_record=*/false);
  passphrase.Scrub();

  reply.Set("ok", created.ok());
  reply.Set("status", folder_copy::BackupErrorToString(created.error));
  reply.Set("message", created.message);
  reply.Set("path", out_path.AsUTF8Unsafe());
  reply.Set("counts", BackupCountsToDict(created.counts));
  return reply;
}

base::DictValue PreviewProfileBackupOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    sync::ScopedSyncSecret passphrase) {
  base::DictValue reply;
  if (is_off_the_record || profile_path.empty()) {
    passphrase.Scrub();
    reply.Set("ok", false);
    reply.Set("status", is_off_the_record ? "off_the_record_refused"
                                          : "invalid_profile_dir");
    reply.Set("message",
              is_off_the_record
                  ? "Profile backup preview is not available in private "
                    "windows."
                  : "Profile directory is unavailable.");
    return reply;
  }
  const base::FilePath archive_path =
      profile_path.Append(kDefaultProfileBackupFileName);
  const folder_copy::BackupPreviewResult preview =
      folder_copy::PreviewProfileBackupFile(archive_path.AsUTF8Unsafe(),
                                            passphrase.value());
  passphrase.Scrub();

  reply.Set("ok", preview.ok());
  reply.Set("status", folder_copy::BackupErrorToString(preview.error));
  reply.Set("message", preview.message);
  reply.Set("schemaVersion", static_cast<int>(preview.schema_version));
  reply.Set("decryptedBytes", static_cast<int>(preview.decrypted_bytes));
  reply.Set("counts", BackupCountsToDict(preview.counts));
  base::ListValue files;
  for (const std::string& name : preview.local_file_names) {
    files.Append(name);
  }
  reply.Set("localFiles", std::move(files));
  return reply;
}

base::DictValue RestoreProfileBackupOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    sync::ScopedSyncSecret passphrase) {
  base::DictValue reply;
  if (is_off_the_record || profile_path.empty()) {
    passphrase.Scrub();
    reply.Set("ok", false);
    reply.Set("status", "off_the_record_refused");
    reply.Set("message",
              "Profile restore is not available in private windows.");
    return reply;
  }

  folder_copy::RestoreProfileOptions opts;
  opts.profile_dir_utf8 = profile_path.AsUTF8Unsafe();
  opts.is_off_the_record = false;
  const base::FilePath archive_path =
      profile_path.Append(kDefaultProfileBackupFileName);
  const folder_copy::BackupRestoreResult restored =
      folder_copy::RestoreProfileBackupFile(archive_path.AsUTF8Unsafe(),
                                            passphrase.value(), opts);
  passphrase.Scrub();

  reply.Set("ok", restored.ok());
  reply.Set("status", folder_copy::BackupErrorToString(restored.error));
  reply.Set("message", restored.message);
  reply.Set("rolledBack", restored.rolled_back);
  reply.Set("rollbackSucceeded", restored.rollback_succeeded);
  reply.Set("filesWritten", static_cast<int>(restored.files_written));
  reply.Set("counts", BackupCountsToDict(restored.counts));
  return reply;
}

base::DictValue BuildAutoSyncStatusDict(
    content::BrowserContext* context,
    const PrefService* prefs,
    const sync::SelfHostSyncClient* client) {
  const bool is_otr = !context || context->IsOffTheRecord();
  const bool managed_disabled = sync::IsSelfHostSyncPolicyBlocked(prefs);
  const sync::AutoSyncStatus status =
      client ? client->GetAutoSyncStatus() : sync::AutoSyncStatus{};
  const std::string server_url =
      (prefs && prefs->FindPreference(prefs::kBoringSelfHostSyncUrl))
          ? prefs->GetString(prefs::kBoringSelfHostSyncUrl)
          : std::string();

  base::DictValue out;
  out.Set("isOffTheRecord", is_otr);
  out.Set("managedDisabled", managed_disabled);
  out.Set("enabled", !is_otr && !managed_disabled && status.enabled);
  out.Set("state",
          is_otr ? "paused"
                 : (managed_disabled ? "paused"
                                     : sync::AutoSyncStateToString(
                                           status.state)));
  out.Set("pauseReason",
          is_otr ? "off_the_record"
                 : (managed_disabled
                        ? "policy_disabled"
                        : sync::AutoSyncPauseReasonToString(
                              status.pause_reason)));
  out.Set("intervalMinutes", status.interval_minutes);
  out.Set("nextDelayMinutes", status.next_delay_minutes);
  out.Set("consecutiveFailures", static_cast<int>(status.consecutive_failures));
  out.Set("completedCycles", static_cast<int>(status.completed_cycles));
  out.Set("serverUrl", server_url);
  out.Set("message",
          is_otr ? "Auto-sync is not available in private windows."
                 : (managed_disabled
                        ? "Self-hosted sync is disabled by your organization's "
                          "policy."
                        : status.message));
  return out;
}

base::DictValue BuildPairingQrDict(content::BrowserContext* context,
                                   const PrefService* prefs,
                                   std::string_view server_url,
                                   std::string_view vault_id,
                                   std::string_view key_fingerprint) {
  base::DictValue out;
  if (!context || context->IsOffTheRecord()) {
    out.Set("ok", false);
    out.Set("error", "Device pairing QR is not available in private windows.");
    return out;
  }
  if (sync::IsSelfHostSyncPolicyBlocked(prefs)) {
    out.Set("ok", false);
    out.Set("error",
            "Self-hosted sync is disabled by your organization's policy.");
    return out;
  }

  std::string resolved_url(server_url);
  if (resolved_url.empty() && prefs &&
      prefs->FindPreference(prefs::kBoringSelfHostSyncUrl)) {
    resolved_url = prefs->GetString(prefs::kBoringSelfHostSyncUrl);
  }
  std::string resolved_vid(vault_id);
  if (resolved_vid.empty() && prefs &&
      prefs->FindPreference(prefs::kBoringFolderSyncDeviceId)) {
    resolved_vid = prefs->GetString(prefs::kBoringFolderSyncDeviceId);
  }
  if (resolved_vid.empty()) {
    resolved_vid = "boring-vault-01";
  }

  std::string resolved_fp(key_fingerprint);
  if (resolved_fp.empty()) {
    const std::string seed = resolved_url + "|" + resolved_vid;
    resolved_fp = sync::ComputeKeyFingerprintHex(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(seed.data()), seed.size()));
  }

  sync::PairingBundleInput input;
  input.server_url = std::move(resolved_url);
  input.vault_id = std::move(resolved_vid);
  input.key_fingerprint = std::move(resolved_fp);
  // Never embed raw server auth tokens by default.
  input.include_ephemeral_token = false;
  input.acknowledged_short_lived_warning = false;

  const sync::PairingQrSvgResult qr = sync::BuildPairingQrSvg(input, 4, 4);
  if (!qr.ok()) {
    out.Set("ok", false);
    out.Set("error", qr.error_message);
    return out;
  }

  std::string modules_bits;
  modules_bits.reserve(qr.matrix.modules.size());
  for (uint8_t m : qr.matrix.modules) {
    modules_bits.push_back(m != 0 ? '1' : '0');
  }
  out.Set("ok", true);
  out.Set("error", "");
  out.Set("bundleText", qr.bundle_text);
  out.Set("qrVersion", qr.matrix.version);
  out.Set("qrSize", qr.matrix.size);
  out.Set("qrModules", std::move(modules_bits));
  out.Set("includesToken", qr.includes_ephemeral_token);
  return out;
}

// [callback id, passphrase]
void SiteRulesHandler::HandleProfileBackupExport(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  std::string secret = args[1].GetString();
  sync::ScopedSyncSecret scoped_pass(secret);
  CleanseSecretBuffer(&secret);

  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  folder_copy::ProfileBackupManifest manifest =
      BuildProfileBackupManifestOnUi(GetPrefs());
  GetProfileBackupTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&ExportProfileBackupOnWorker, profile_path, is_otr,
                         std::move(manifest), std::move(scoped_pass)),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, passphrase]
void SiteRulesHandler::HandleProfileBackupPreview(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  std::string secret = args[1].GetString();
  sync::ScopedSyncSecret scoped_pass(secret);
  CleanseSecretBuffer(&secret);

  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetProfileBackupTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&PreviewProfileBackupOnWorker, profile_path, is_otr,
                         std::move(scoped_pass)),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, passphrase]
void SiteRulesHandler::HandleProfileBackupRestore(const base::ListValue& args) {
  if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  std::string secret = args[1].GetString();
  sync::ScopedSyncSecret scoped_pass(secret);
  CleanseSecretBuffer(&secret);

  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const base::FilePath profile_path =
      context ? context->GetPath() : base::FilePath();
  const bool is_otr = !context || context->IsOffTheRecord();
  GetProfileBackupTaskRunner(profile_path)
      ->PostTaskAndReplyWithResult(
          FROM_HERE,
          base::BindOnce(&RestoreProfileBackupOnWorker, profile_path, is_otr,
                         std::move(scoped_pass)),
          base::BindOnce(&SiteRulesHandler::OnDictCallbackResult,
                         weak_factory_.GetWeakPtr(), args[0].GetString()));
}

// [callback id, enabled, interval_minutes, passphrase]
void SiteRulesHandler::HandleSelfHostSyncConfigureAutoSync(
    const base::ListValue& args) {
  if (args.size() < 3 || !args[0].is_string() || !args[1].is_bool() ||
      !args[2].is_int()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  PrefService* prefs = GetPrefs();
  std::string secret =
      (args.size() >= 4 && args[3].is_string()) ? args[3].GetString() : "";
  sync::ScopedSyncSecret scoped_pass(secret);
  CleanseSecretBuffer(&secret);

  sync::AutoSyncScheduleConfig cfg;
  cfg.enabled = args[1].GetBool();
  cfg.interval_minutes = args[2].GetInt();
  const std::string endpoint =
      (prefs && prefs->FindPreference(prefs::kBoringSelfHostSyncUrl))
          ? prefs->GetString(prefs::kBoringSelfHostSyncUrl)
          : std::string();
  GetSelfHostSyncClient()->ConfigureAutoSync(
      context, cfg, endpoint, std::move(scoped_pass),
      /*explicit_user_click=*/true);

  base::DictValue reply;
  reply.Set("ok", !cfg.enabled || GetSelfHostSyncClient()->IsAutoSyncEnabled());
  reply.Set("state",
            BuildAutoSyncStatusDict(context, prefs, GetSelfHostSyncClient()));
  ResolveJavascriptCallback(base::Value(args[0].GetString()), reply);
}

// [callback id]
void SiteRulesHandler::HandleSelfHostSyncResumeAutoSync(
    const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const bool resumed = GetSelfHostSyncClient()->ResumeAutoSync(
      context, /*explicit_user_click=*/true);
  base::DictValue reply;
  reply.Set("ok", resumed);
  reply.Set("state", BuildAutoSyncStatusDict(context, GetPrefs(),
                                             GetSelfHostSyncClient()));
  ResolveJavascriptCallback(base::Value(args[0].GetString()), reply);
}

// [callback id, server_url, vault_id, key_fingerprint]
void SiteRulesHandler::HandleSelfHostSyncBuildPairingQr(
    const base::ListValue& args) {
  if (args.size() < 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const std::string url =
      (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
  const std::string vid =
      (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
  const std::string fp =
      (args.size() >= 4 && args[3].is_string()) ? args[3].GetString() : "";
  ResolveJavascriptCallback(
      base::Value(args[0].GetString()),
      BuildPairingQrDict(context, GetPrefs(), url, vid, fp));
}

base::DictValue BuildPermissionsAuditDict(content::BrowserContext* context) {
  return PermissionsAuditReportToDict(
      permissions::GetSitePermissionsAudit(context));
}

base::DictValue RevokeSitePermissionToDict(content::BrowserContext* context,
                                           std::string_view primary_pattern,
                                           std::string_view secondary_pattern,
                                           std::string_view type_id) {
  base::DictValue reply;
  const bool is_otr = !context || context->IsOffTheRecord();
  const std::optional<permissions::PermissionType> parsed_type =
      permissions::PermissionTypeFromId(type_id);
  if (!parsed_type.has_value()) {
    reply.Set("ok", false);
    reply.Set("refusedOffTheRecord", is_otr);
    reply.Set("revokedCount", 0);
    reply.Set("skippedPolicyManaged", 0);
    reply.Set("error", "Unknown permission type.");
    reply.Set("state", BuildPermissionsAuditDict(context));
    return reply;
  }

  const permissions::PermissionRevokeResult res =
      permissions::RevokeSitePermission(context, primary_pattern,
                                        secondary_pattern, *parsed_type);
  reply.Set("ok", res.ok);
  reply.Set("refusedOffTheRecord", res.refused_off_the_record);
  reply.Set("revokedCount", static_cast<int>(res.revoked_count));
  reply.Set("skippedPolicyManaged",
            static_cast<int>(res.skipped_policy_managed));
  reply.Set("error", res.error);
  reply.Set("state", PermissionsAuditReportToDict(res.updated_report));
  return reply;
}

base::DictValue BulkRevokePermissionsToDict(content::BrowserContext* context,
                                            std::string_view mode,
                                            std::string_view site_filter) {
  base::DictValue reply;
  const bool is_otr = !context || context->IsOffTheRecord();
  const std::optional<permissions::BulkRevokeMode> parsed_mode =
      permissions::BulkRevokeModeFromString(mode);
  if (!parsed_mode.has_value()) {
    reply.Set("ok", false);
    reply.Set("refusedOffTheRecord", is_otr);
    reply.Set("mode", std::string(mode));
    reply.Set("revokedCount", 0);
    reply.Set("skippedPolicyManaged", 0);
    reply.Set("error", "Unsupported bulk revoke mode.");
    reply.Set("state", BuildPermissionsAuditDict(context));
    return reply;
  }

  const permissions::PermissionRevokeResult res =
      permissions::BulkRevokeSitePermissions(context, *parsed_mode,
                                             site_filter);
  reply.Set("ok", res.ok);
  reply.Set("refusedOffTheRecord", res.refused_off_the_record);
  reply.Set("mode", std::string(permissions::BulkRevokeModeToString(*parsed_mode)));
  reply.Set("revokedCount", static_cast<int>(res.revoked_count));
  reply.Set("skippedPolicyManaged",
            static_cast<int>(res.skipped_policy_managed));
  reply.Set("error", res.error);
  reply.Set("state", PermissionsAuditReportToDict(res.updated_report));
  return reply;
}

// [callback id]
void SiteRulesHandler::HandleGetPermissionsAudit(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  ResolveJavascriptCallback(args[0], BuildPermissionsAuditDict(context));
}

// [callback id, primary_pattern, secondary_pattern, type_id]
void SiteRulesHandler::HandleRevokeSitePermission(const base::ListValue& args) {
  if (args.size() != 4 || !args[0].is_string() || !args[1].is_string() ||
      !args[2].is_string() || !args[3].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  ResolveJavascriptCallback(
      args[0],
      RevokeSitePermissionToDict(context, args[1].GetString(),
                                 args[2].GetString(), args[3].GetString()));
}

// [callback id, mode, site_filter]
void SiteRulesHandler::HandleBulkRevokePermissions(
    const base::ListValue& args) {
  if (args.size() < 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const std::string site_filter =
      (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
  ResolveJavascriptCallback(
      args[0],
      BulkRevokePermissionsToDict(context, args[1].GetString(), site_filter));
}

base::DictValue StorageFootprintReportToDict(
    const storage::StorageFootprintReport& report) {
  base::DictValue out;
  out.Set("isOffTheRecord", report.is_off_the_record);
  out.Set("scannedAtMs", static_cast<double>(report.scanned_at_ms));
  out.Set("totalReclaimableBloatBytes",
          static_cast<double>(report.total_reclaimable_bloat_bytes));
  out.Set("formattedTotalBloatSize", report.formatted_total_bloat_size);
  out.Set("totalCacheBytes", static_cast<double>(report.total_cache_bytes));
  out.Set("totalDomStorageBytes",
          static_cast<double>(report.total_dom_storage_bytes));
  out.Set("totalServiceWorkerBytes",
          static_cast<double>(report.total_service_worker_bytes));
  out.Set("totalCacheStorageBytes",
          static_cast<double>(report.total_cache_storage_bytes));
  out.Set("totalIndexedDbBytes",
          static_cast<double>(report.total_indexed_db_bytes));
  out.Set("totalFileSystemBytes",
          static_cast<double>(report.total_file_system_bytes));
  out.Set("totalSitesCount", static_cast<int>(report.total_sites_count));
  out.Set("sitesWithBloatCount",
          static_cast<int>(report.sites_with_bloat_count));
  out.Set("sitesWithCookiesCount",
          static_cast<int>(report.sites_with_cookies_count));
  out.Set("truncatedSitesCount",
          static_cast<int>(report.truncated_sites_count));
  out.Set("maxDisplayedSites",
          static_cast<int>(storage::kMaxDisplayedStorageSites));

  base::ListValue sites;
  for (const storage::SiteStorageFootprint& item : report.sites) {
    base::DictValue site;
    site.Set("site", item.site);
    site.Set("totalBloatBytes", static_cast<double>(item.total_bloat_bytes));
    site.Set("formattedBloatSize", item.formatted_bloat_size);
    site.Set("cacheBytes", static_cast<double>(item.cache_bytes));
    site.Set("domStorageBytes", static_cast<double>(item.dom_storage_bytes));
    site.Set("serviceWorkerBytes",
             static_cast<double>(item.service_worker_bytes));
    site.Set("cacheStorageBytes",
             static_cast<double>(item.cache_storage_bytes));
    site.Set("indexedDbBytes", static_cast<double>(item.indexed_db_bytes));
    site.Set("fileSystemBytes", static_cast<double>(item.file_system_bytes));
    site.Set("cookieCount", static_cast<int>(item.cookie_count));
    site.Set("persistentCookieCount",
             static_cast<int>(item.persistent_cookie_count));
    site.Set("sessionCookieCount", static_cast<int>(item.session_cookie_count));
    site.Set("longLivedCookieCount",
             static_cast<int>(item.long_lived_cookie_count));
    site.Set("staleCookieCount", static_cast<int>(item.stale_cookie_count));
    site.Set("thirdPartyOrLongLivedCount",
             static_cast<int>(item.third_party_or_long_lived_count));
    site.Set("lastAccessMs", static_cast<double>(item.last_access_ms));
    site.Set("hasReclaimableBloat", item.has_reclaimable_bloat);
    site.Set("hasLoginCookies", item.has_login_cookies);
    sites.Append(std::move(site));
  }
  out.Set("sites", std::move(sites));

  base::DictValue cookie_jar;
  cookie_jar.Set("totalCookies",
                 static_cast<int>(report.cookie_jar.total_cookies));
  cookie_jar.Set("persistentCookies",
                 static_cast<int>(report.cookie_jar.persistent_cookies));
  cookie_jar.Set("sessionCookies",
                 static_cast<int>(report.cookie_jar.session_cookies));
  cookie_jar.Set("longLivedCookies",
                 static_cast<int>(report.cookie_jar.long_lived_cookies));
  cookie_jar.Set("staleCookies",
                 static_cast<int>(report.cookie_jar.stale_cookies));
  cookie_jar.Set(
      "thirdPartyOrLongLivedCookies",
      static_cast<int>(report.cookie_jar.third_party_or_long_lived_cookies));
  cookie_jar.Set("totalDomains",
                 static_cast<int>(report.cookie_jar.total_domains));
  base::ListValue top_domains;
  for (const storage::CookieDomainSummary& dom :
       report.cookie_jar.top_domains) {
    base::DictValue d;
    d.Set("domain", dom.domain);
    d.Set("totalCookies", static_cast<int>(dom.total_cookies));
    d.Set("persistentCookies", static_cast<int>(dom.persistent_cookies));
    d.Set("sessionCookies", static_cast<int>(dom.session_cookies));
    d.Set("longLivedCookies", static_cast<int>(dom.long_lived_cookies));
    d.Set("staleCookies", static_cast<int>(dom.stale_cookies));
    d.Set("thirdPartyOrLongLivedCookies",
          static_cast<int>(dom.third_party_or_long_lived_cookies));
    d.Set("lastAccessMs", static_cast<double>(dom.last_access_ms));
    top_domains.Append(std::move(d));
  }
  cookie_jar.Set("topDomains", std::move(top_domains));
  out.Set("cookieJar", std::move(cookie_jar));

  base::DictValue profile_health;
  profile_health.Set("isOffTheRecord", report.profile_health.is_off_the_record);
  profile_health.Set("profileDirAvailable",
                     report.profile_health.profile_dir_available);
  profile_health.Set("totalBytes",
                     static_cast<double>(report.profile_health.total_bytes));
  profile_health.Set("formattedTotalSize",
                     report.profile_health.formatted_total_size);
  profile_health.Set("overallStatus",
                     std::string(storage::ProfileHealthStatusToString(
                         report.profile_health.overall_status)));
  profile_health.Set("overallStatusLabel",
                     std::string(storage::ProfileHealthStatusDisplayLabel(
                         report.profile_health.overall_status)));
  profile_health.Set("existingStoreCount",
                     static_cast<int>(report.profile_health.existing_store_count));
  profile_health.Set("largeCount",
                     static_cast<int>(report.profile_health.large_count));
  profile_health.Set("attentionCount",
                     static_cast<int>(report.profile_health.attention_count));
  base::ListValue stores;
  for (const storage::ProfileStoreFileEntry& store :
       report.profile_health.stores) {
    base::DictValue s;
    s.Set("relativePath", store.relative_path);
    s.Set("label", store.label);
    s.Set("isDirectory", store.is_directory);
    s.Set("exists", store.exists);
    s.Set("sizeBytes", static_cast<double>(store.size_bytes));
    s.Set("fileCount", static_cast<int>(store.file_count));
    s.Set("walkTruncated", store.walk_truncated);
    s.Set("formattedSize", store.formatted_size);
    s.Set("status",
          std::string(storage::ProfileHealthStatusToString(store.status)));
    s.Set("statusLabel",
          std::string(storage::ProfileHealthStatusDisplayLabel(store.status)));
    stores.Append(std::move(s));
  }
  profile_health.Set("stores", std::move(stores));
  out.Set("profileHealth", std::move(profile_health));
  return out;
}

base::DictValue StorageCleanResultToDict(
    const storage::StorageCleanResult& result) {
  base::DictValue out;
  out.Set("ok", result.ok);
  out.Set("refusedOffTheRecord", result.refused_off_the_record);
  out.Set("preservedLogins", result.preserved_logins);
  out.Set("scope", result.scope);
  out.Set("action", result.action);
  out.Set("estimatedReclaimedBytes",
          static_cast<double>(result.estimated_reclaimed_bytes));
  out.Set("cookiesDeleted", static_cast<int>(result.cookies_deleted));
  out.Set("error", result.error);
  if (result.has_updated_report) {
    out.Set("state", StorageFootprintReportToDict(result.updated_report));
  }
  return out;
}

// [callback id]
void SiteRulesHandler::HandleGetStorageFootprint(const base::ListValue& args) {
  if (args.size() != 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  std::string callback_id = args[0].GetString();
  storage::GetStorageFootprintAsync(
      context,
      [weak = weak_factory_.GetWeakPtr(), cb_id = std::move(callback_id)](
          storage::StorageFootprintReport report) {
        if (weak) {
          weak->OnDictCallbackResult(cb_id,
                                     StorageFootprintReportToDict(report));
        }
      });
}

// [callback id, site_or_all]
void SiteRulesHandler::HandleCleanStorageBloat(const base::ListValue& args) {
  if (args.size() < 1 || !args[0].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const std::string site_or_all =
      (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
  if (!context || context->IsOffTheRecord()) {
    storage::StorageCleanResult refused;
    refused.ok = false;
    refused.refused_off_the_record = true;
    refused.preserved_logins = true;
    refused.scope = site_or_all.empty() ? "all" : site_or_all;
    refused.action = "clean_bloat";
    refused.error = "Storage cleanup is not available in private windows.";
    refused.has_updated_report = true;
    refused.updated_report = storage::BuildStorageFootprintReport(
        {}, {},
        storage::ScanBoringProfileStoreHealth("", /*is_off_the_record=*/true),
        0, /*is_off_the_record=*/true);
    ResolveJavascriptCallback(args[0], StorageCleanResultToDict(refused));
    return;
  }
  std::string callback_id = args[0].GetString();
  storage::CleanStorageBloatKeepLoginsAsync(
      context, site_or_all,
      [weak = weak_factory_.GetWeakPtr(), cb_id = std::move(callback_id)](
          storage::StorageCleanResult result) {
        if (weak) {
          weak->OnDictCallbackResult(cb_id, StorageCleanResultToDict(result));
        }
      });
}

// [callback id, site, mode]
void SiteRulesHandler::HandleClearSiteCookies(const base::ListValue& args) {
  if (args.size() < 2 || !args[0].is_string() || !args[1].is_string()) {
    return;
  }
  AllowJavascript();
  content::BrowserContext* context =
      web_ui()->GetWebContents()->GetBrowserContext();
  const std::string site = args[1].GetString();
  const std::string mode_str =
      (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "all";
  if (!context || context->IsOffTheRecord()) {
    storage::StorageCleanResult refused;
    refused.ok = false;
    refused.refused_off_the_record = true;
    refused.preserved_logins = true;
    refused.scope = site;
    refused.action = "clear_cookies";
    refused.error = "Site cookies cannot be cleared here in private windows.";
    refused.has_updated_report = true;
    refused.updated_report = storage::BuildStorageFootprintReport(
        {}, {},
        storage::ScanBoringProfileStoreHealth("", /*is_off_the_record=*/true),
        0, /*is_off_the_record=*/true);
    ResolveJavascriptCallback(args[0], StorageCleanResultToDict(refused));
    return;
  }
  const std::optional<storage::ClearCookiesMode> parsed_mode =
      storage::ClearCookiesModeFromString(mode_str);
  if (!parsed_mode.has_value()) {
    storage::StorageCleanResult invalid;
    invalid.ok = false;
    invalid.preserved_logins = true;
    invalid.scope = site;
    invalid.action = "clear_cookies";
    invalid.error = "Unsupported cookie removal mode.";
    ResolveJavascriptCallback(args[0], StorageCleanResultToDict(invalid));
    return;
  }
  std::string callback_id = args[0].GetString();
  storage::ClearSiteCookiesAsync(
      context, site, *parsed_mode,
      [weak = weak_factory_.GetWeakPtr(), cb_id = std::move(callback_id)](
          storage::StorageCleanResult result) {
        if (weak) {
          weak->OnDictCallbackResult(cb_id, StorageCleanResultToDict(result));
        }
      });
}

}  // namespace boring
