// Copyright 2026 boring. BSD style license.

#include "components/boring/protection/site_rules_handler.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "base/functional/bind.h"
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
#include "components/boring/performance/never_sleep_sites.h"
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
  }
  if (folder_copy::FolderSyncService::GetForBrowserContext(context) ||
      (prefs && prefs->GetBoolean(prefs::kBoringFolderSyncEnabled))) {
    EnsureSyncSubscription();
  }
}

void SiteRulesHandler::OnJavascriptDisallowed() {
  a11y_registrar_.reset();
  sync_subscription_ = {};
  sync_folder_picker_.reset();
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
  return user_prefs::UserPrefs::Get(
      web_ui()->GetWebContents()->GetBrowserContext());
}

folder_copy::FolderSyncService* SiteRulesHandler::GetFolderSync() {
  return EnsureFolderSyncService(
      web_ui()->GetWebContents()->GetBrowserContext());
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

}  // namespace boring
