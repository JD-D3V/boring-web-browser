// Copyright 2026 boring. BSD style license.

#include "components/boring/protection/protection_ui.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/memory/ref_counted_memory.h"
#include "base/memory/weak_ptr.h"
#include "base/no_destructor.h"
#include "base/scoped_observation.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "chrome/browser/extensions/extension_uninstall_dialog.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/adblock/adblock_service.h"
#include "components/boring/adblock/blocking_off_sites.h"
#include "components/boring/adblock/custom_rules.h"
#include "components/boring/ai/ai_prefs.h"
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_copy.h"
#include "components/boring/folder_copy/folder_picker.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/lists/list_paths.h"
#include "components/boring/lists/list_updater.h"
#include "components/boring/lists/scriptlet_updater.h"
#include "components/boring/performance/gpu_diagnostics.h"
#include "components/boring/performance/never_sleep_sites.h"
#include "components/boring/permissions/permissions_audit.h"
#include "components/boring/permissions/permissions_bridge.h"
#include "components/boring/privacy/doh_providers.h"
#include "components/boring/privacy/ephemeral_policy.h"
#include "components/boring/privacy/privacy_state.h"
#include "components/boring/protection/apps_data.h"
#include "components/boring/protection/connections_data.h"
#include "components/boring/protection/memory_saver.h"
#include "components/boring/protection/native_hosts.h"
#include "components/boring/protection/password_health_bridge.h"
#include "components/boring/protection/protection_assets.h"
#include "components/boring/protection/site_rules_handler.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/scam_service.h"
#include "components/boring/shortcuts/shortcut_registry.h"
#include "components/boring/storage/storage_bridge.h"
#include "components/boring/storage/storage_footprint.h"
#include "components/boring/sync/self_host_sync_client.h"
#include "components/boring/sync/self_host_sync_scheduler.h"
#include "components/boring/update/browser_updater.h"
#include "components/boring/webstore/extension_auditor.h"
#include "components/password_manager/core/common/password_manager_pref_names.h"
#include "components/prefs/pref_change_registrar.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_data_source.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/url_constants.h"
#include "extensions/browser/disable_reason.h"
#include "extensions/browser/extension_prefs.h"
#include "extensions/browser/extension_registrar.h"
#include "extensions/browser/extension_registry.h"
#include "extensions/browser/extension_registry_observer.h"
#include "extensions/browser/extension_system.h"
#include "extensions/browser/management_policy.h"
#include "extensions/browser/pref_names.h"
#include "extensions/browser/permissions_manager.h"
#include "extensions/browser/uninstall_reason.h"
#include "extensions/browser/unloaded_extension_reason.h"
#include "extensions/common/extension.h"
#include "extensions/common/manifest.h"
#include "extensions/common/mojom/manifest.mojom-shared.h"
#include "extensions/common/permissions/permission_message.h"
#include "extensions/common/permissions/permission_message_provider.h"
#include "extensions/common/permissions/permission_set.h"
#include "extensions/common/permissions/permissions_data.h"
#include "extensions/common/url_pattern.h"
#include "extensions/common/url_pattern_set.h"
#include "url/gurl.h"

namespace boring {

namespace {

// My filters is a text box, not a file; far more than anyone types.
constexpr size_t kMaxCustomRulesLength = 256 * 1024;

i18n::Locale CurrentProtectionLocale() {
  const std::string locale =
      g_browser_process ? g_browser_process->GetApplicationLocale() : "en";
  return i18n::ResolveLocaleOrDefault(locale);
}

base::DictValue MemoryDict(bool is_off_the_record) {
  const MemorySaverState state = GetMemorySaverState();
  return base::DictValue()
      .Set("available", state.available)
      .Set("on", state.on)
      .Set("level", static_cast<int>(state.level))
      .Set("managed", state.managed)
      .Set("discardTimeoutMinutes", state.discard_timeout_minutes)
      .Set("discardTimeoutManaged", state.discard_timeout_managed)
      .Set("minDiscardMinutes", kMinDiscardTimeoutMinutes)
      .Set("maxDiscardMinutes", kMaxDiscardTimeoutMinutes)
      .Set("isOffTheRecord", is_off_the_record);
}

const char* UpdateStateName(BrowserUpdater::State state) {
  switch (state) {
    case BrowserUpdater::State::kStarting:
      return "starting";
    case BrowserUpdater::State::kReady:
      return "ready";
    case BrowserUpdater::State::kNoKey:
      return "nokey";
    case BrowserUpdater::State::kNotInstalled:
      return "portable";
    case BrowserUpdater::State::kNoLibrary:
      return "missing";
    case BrowserUpdater::State::kDisabled:
      return "off";
  }
  return "starting";
}

// Both services describe themselves with the same three states.
template <typename Status>
const char* StatusName(Status status) {
  switch (status) {
    case Status::kReady:
      return "ready";
    case Status::kFailed:
      return "failed";
    case Status::kLoading:
      return "loading";
  }
  return "loading";
}

// The rows of "On its own": connections.json, compiled in as
// kConnectionsJson. Null only if the file is broken, which
// tools/check_connections.py stops at push time.
const base::ListValue* ConnectionList() {
  static const base::NoDestructor<std::optional<base::DictValue>> root(
      base::JSONReader::ReadDict(kConnectionsJson, base::JSON_PARSE_RFC));
  return root->has_value() ? (*root)->FindList("connections") : nullptr;
}

// The Chromium Web Store extension we bundle (NeverDecaf, pinned by
// tools/get_chromium_web_store.py). It asks Google about installed store
// extensions, so the page says whether it is there.
constexpr char kWebStoreExtensionId[] = "ocaahdebbfolfmndjeplogmgcagdmblk";

class ProtectionMessageHandler : public content::WebUIMessageHandler,
                                 public content::WebContentsObserver,
                                 public extensions::ExtensionRegistryObserver,
                                 public extensions::PermissionsManager::Observer,
                                 public extensions::ExtensionUninstallDialog::Delegate {
 public:
  ProtectionMessageHandler() = default;
  ~ProtectionMessageHandler() override = default;

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "getProtection",
        base::BindRepeating(&ProtectionMessageHandler::HandleGet,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setStopTakeovers",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetStopTakeovers,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setWarnScamTricks",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetWarnScamTricks,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setNoScamBypass",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetNoScamBypass,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setHideSponsored",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetHide,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setStripParams",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetStripParams,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setSkipRedirects",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetSkipRedirects,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setFingerprintNoise",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetFingerprint,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setAutoUpdate",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetAutoUpdate,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "checkUpdateNow",
        base::BindRepeating(&ProtectionMessageHandler::HandleCheckUpdateNow,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setListUpdates",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetListUpdates,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setConnection",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetConnection,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addUserList",
        base::BindRepeating(&ProtectionMessageHandler::HandleAddUserList,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeUserList",
        base::BindRepeating(&ProtectionMessageHandler::HandleRemoveUserList,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setApp",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetApp,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setNativeHost",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetNativeHost,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeApp",
        base::BindRepeating(&ProtectionMessageHandler::HandleRemoveApp,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setStopSavingPasswords",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetStopSavingPasswords,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setAiOff",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetAiOff,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setHideCookieNotices",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetHideCookies,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setRegionalList",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetRegionalList,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setSiteBlocking",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetSiteBlocking,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setBlockingLevel",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetBlockingLevel,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setCustomRules",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetCustomRules,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setMemorySaver",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetMemorySaver,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setMemorySaverLevel",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetMemorySaverLevel,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setMemorySaverDiscardMinutes",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetMemorySaverDiscardMinutes,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setNeverSleep",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetNeverSleep,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "refreshGpuDiagnostics",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRefreshGpuDiagnostics,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setHardwareAcceleration",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetHardwareAcceleration,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "chooseFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleChooseFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "clearFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleClearFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "loadFromFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleLoadFromFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveOverFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleSaveOverFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "applyFolderSettings",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleApplyFolderSettings,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "skipFolderSettings",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSkipFolderSettings,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getFolderSyncStatus",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetFolderSyncStatus,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "chooseSyncFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleChooseSyncFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "unlockFolderSync",
        base::BindRepeating(&ProtectionMessageHandler::HandleUnlockFolderSync,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "syncFolderNow",
        base::BindRepeating(&ProtectionMessageHandler::HandleSyncFolderNow,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "rotateFolderSyncPassphrase",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRotateFolderSyncPassphrase,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "confirmFolderSyncWipeOverride",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleConfirmFolderSyncWipeOverride,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "lockFolderSync",
        base::BindRepeating(&ProtectionMessageHandler::HandleLockFolderSync,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "disableFolderSync",
        base::BindRepeating(&ProtectionMessageHandler::HandleDisableFolderSync,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setFolderSyncAutoSync",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetFolderSyncAutoSync,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getReadingComfort",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetReadingComfort,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "applyReadingComfortPreset",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleApplyReadingComfortPreset,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetReadingComfort",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleResetReadingComfort,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortZoom",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortZoom,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortMinFontSize",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortMinFontSize,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortFocusRing",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortFocusRing,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortReduceMotion",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortReduceMotion,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortLegibleFont",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortLegibleFont,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortUnderlineLinks",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortUnderlineLinks,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setWebRtcPolicy",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetWebRtcPolicy,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setDohCaptivePortalBanner",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetDohCaptivePortalBanner,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setDohProvider",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetDohProvider,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetDohProvider",
        base::BindRepeating(&ProtectionMessageHandler::HandleResetDohProvider,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addFingerprintAllowlist",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleAddFingerprintAllowlist,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeFingerprintAllowlist",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRemoveFingerprintAllowlist,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addLnaAllowlist",
        base::BindRepeating(&ProtectionMessageHandler::HandleAddLnaAllowlist,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeLnaAllowlist",
        base::BindRepeating(&ProtectionMessageHandler::HandleRemoveLnaAllowlist,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getSessionRecovery",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetSessionRecovery,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "restoreSessionTabs",
        base::BindRepeating(&ProtectionMessageHandler::HandleRestoreSessionTabs,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "dismissSessionRecovery",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleDismissSessionRecovery,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "refreshPasswordHealth",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRefreshPasswordHealth,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "refreshPasskeyHealth",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRefreshPasskeyHealth,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "checkPasswordBreaches",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleCheckPasswordBreaches,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setScriptletHotUpdates",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetScriptletHotUpdates,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setEphemeralGlobal",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetEphemeralGlobal,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addEphemeralSite",
        base::BindRepeating(&ProtectionMessageHandler::HandleAddEphemeralSite,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeEphemeralSite",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRemoveEphemeralSite,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addEphemeralKeepSite",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleAddEphemeralKeepSite,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeEphemeralKeepSite",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRemoveEphemeralKeepSite,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getShortcuts",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetShortcuts,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveShortcut",
        base::BindRepeating(&ProtectionMessageHandler::HandleSaveShortcut,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetShortcuts",
        base::BindRepeating(&ProtectionMessageHandler::HandleResetShortcuts,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getReaderAppearance",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetReaderAppearance,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveReaderAppearance",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSaveReaderAppearance,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetReaderAppearance",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleResetReaderAppearance,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getFamilySafeMode",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetFamilySafeMode,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "enableFamilySafeMode",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleEnableFamilySafeMode,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "revertFamilySafeMode",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRevertFamilySafeMode,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getSafetyLog",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetSafetyLog,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "clearSafetyLog",
        base::BindRepeating(&ProtectionMessageHandler::HandleClearSafetyLog,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "exportSafetyLog",
        base::BindRepeating(&ProtectionMessageHandler::HandleExportSafetyLog,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getBackupAndSyncAutoState",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetBackupAndSyncAutoState,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "exportProfileBackup",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleExportProfileBackup,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "previewProfileBackup",
        base::BindRepeating(
            &ProtectionMessageHandler::HandlePreviewProfileBackup,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "restoreProfileBackup",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRestoreProfileBackup,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "configureSelfHostAutoSync",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleConfigureSelfHostAutoSync,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resumeSelfHostAutoSync",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleResumeSelfHostAutoSync,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "generatePairingQr",
        base::BindRepeating(&ProtectionMessageHandler::HandleGeneratePairingQr,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringGetPermissionsAudit",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetPermissionsAudit,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringRevokeSitePermission",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRevokeSitePermission,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringBulkRevokePermissions",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleBulkRevokePermissions,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringGetStorageFootprint",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetStorageFootprint,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringCleanStorageBloat",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleCleanStorageBloat,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringClearSiteCookies",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleClearSiteCookies,
            base::Unretained(this)));
  }

  // The list of sites can change from the shield while this page is
  // open, in this window or another, so follow the pref while the page
  // can be told.
  void OnJavascriptAllowed() override {
    Observe(web_ui()->GetWebContents());
    PrefService* prefs = GetPrefs();
    if (!prefs) {
      return;
    }
    registrar_.Init(prefs);
    registrar_.Add(prefs::kBlockingOffSites,
                   base::BindRepeating(&ProtectionMessageHandler::SendOffSites,
                                       base::Unretained(this)));
    registrar_.Add(prefs::kBoringRegionalLists,
                   base::BindRepeating(&ProtectionMessageHandler::SendRegional,
                                       base::Unretained(this)));
    // Both also change from the shield in any window.
    registrar_.Add(prefs::kBoringBlockingLevel,
                   base::BindRepeating(&ProtectionMessageHandler::SendLevel,
                                       base::Unretained(this)));
    registrar_.Add(
        prefs::kBoringNeverSleepSites,
        base::BindRepeating(&ProtectionMessageHandler::SendNeverSleep,
                            base::Unretained(this)));
    for (const char* pref : {password_manager::prefs::kCredentialsEnableService,
                             ai::prefs::kProvider, ai::prefs::kOllamaUrl}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref, base::BindRepeating(&ProtectionMessageHandler::SendApps,
                                      base::Unretained(this)));
      }
    }
    registrar_.Add(prefs::kNativeHostsAllowed,
                   base::BindRepeating(&ProtectionMessageHandler::SendHosts,
                                       base::Unretained(this)));
    for (const char* pref : {prefs::kBoringFolderSyncEnabled,
                             prefs::kBoringFolderSyncDir,
                             prefs::kBoringFolderSyncAutoSync}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref, base::BindRepeating(&ProtectionMessageHandler::SendFolderSync,
                                      base::Unretained(this)));
      }
    }
    for (const char* pref : {prefs::kBoringA11yDefaultZoomPct,
                             prefs::kBoringA11yMinFontSizePx,
                             prefs::kBoringA11yAlwaysShowFocusRing,
                             prefs::kBoringA11yForceReducedMotion,
                             prefs::kBoringA11yHighLegibilityFont,
                             prefs::kBoringA11yUnderlineAllLinks}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref,
            base::BindRepeating(&ProtectionMessageHandler::SendReadingComfort,
                                base::Unretained(this)));
      }
    }
    for (const char* pref : {kWebRtcIpHandlingPolicyPref,
                             prefs::kFingerprintNoise,
                             prefs::kBoringFingerprintAllowlist,
                             prefs::kBoringLnaAllowlist,
                             prefs::kBoringDohCaptivePortalBanner}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref,
            base::BindRepeating(&ProtectionMessageHandler::SendPrivacyControls,
                                base::Unretained(this)));
      }
    }
    if (prefs->FindPreference(prefs::kBoringScriptletHotUpdates)) {
      registrar_.Add(
          prefs::kBoringScriptletHotUpdates,
          base::BindRepeating(
              &ProtectionMessageHandler::RequestScriptletStatus,
              base::Unretained(this)));
    }
    for (const char* pref : {prefs::kBoringEphemeralGlobal,
                             prefs::kBoringEphemeralSites,
                             prefs::kBoringEphemeralKeepSites}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref,
            base::BindRepeating(&ProtectionMessageHandler::SendEphemeralStorage,
                                base::Unretained(this)));
      }
    }
    for (const FamilySafePrefSpec& spec : GetFamilySafePrefSpecs()) {
      if (prefs->FindPreference(spec.pref_name)) {
        registrar_.Add(
            std::string(spec.pref_name),
            base::BindRepeating(
                &ProtectionMessageHandler::RequestFamilySafeMode,
                base::Unretained(this)));
      }
    }
    if (extensions::ExtensionRegistry* registry = GetExtensionRegistry()) {
      extensions_observation_.Observe(registry);
    }
    if (extensions::PermissionsManager* permissions =
            extensions::PermissionsManager::Get(
                web_ui()->GetWebContents()->GetBrowserContext())) {
      permissions_observation_.Observe(permissions);
    }
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder_subscription_ = folder->Subscribe(base::BindRepeating(
          &ProtectionMessageHandler::SendFolder, base::Unretained(this)));
    }
    if (folder_copy::FolderSyncService* sync = FolderSync()) {
      sync_subscription_ = sync->Subscribe(base::BindRepeating(
          &ProtectionMessageHandler::OnFolderSyncChanged,
          base::Unretained(this)));
    }
    updater_subscription_ = BrowserUpdater::Subscribe(base::BindRepeating(
        &ProtectionMessageHandler::OnUpdaterChanged, base::Unretained(this)));
    if (PrefService* local_state =
            g_browser_process ? g_browser_process->local_state() : nullptr) {
      local_state_registrar_.Init(local_state);
      for (const char* pref :
           {"dns_over_https.mode", "dns_over_https.templates"}) {
        if (local_state->FindPreference(pref)) {
          local_state_registrar_.Add(
              pref,
              base::BindRepeating(
                  &ProtectionMessageHandler::SendPrivacyControls,
                  base::Unretained(this)));
        }
      }
    }
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
    folder_subscription_ = {};
    sync_subscription_ = {};
    updater_subscription_ = {};
    folder_picker_.reset();
    sync_folder_picker_.reset();
    registrar_.RemoveAll();
    local_state_registrar_.RemoveAll();
    extensions_observation_.Reset();
    permissions_observation_.Reset();
    family_safe_busy_ = false;
    if (self_host_sync_client_) {
      self_host_sync_client_->Cancel();
    }
    weak_factory_.InvalidateWeakPtrs();
  }

  void OnColorProviderChanged() override {
    if (IsJavascriptAllowed()) {
      CallJavascriptFunction("refreshThemeColors");
    }
  }

  // extensions::ExtensionRegistryObserver:
  // Turned on, off, added or removed on chrome://extensions while this
  // page is open: say so here too.
  void OnExtensionLoaded(content::BrowserContext* context,
                         const extensions::Extension* extension) override {
    SendWebStoreIfOurs(extension);
    SendApps();
  }
  void OnExtensionUnloaded(
      content::BrowserContext* context,
      const extensions::Extension* extension,
      extensions::UnloadedExtensionReason reason) override {
    SendWebStoreIfOurs(extension);
    SendApps();
  }
  void OnExtensionInstalled(content::BrowserContext* context,
                            const extensions::Extension* extension,
                            bool is_update) override {
    SendApps();
  }
  void OnExtensionUninstalled(content::BrowserContext* context,
                              const extensions::Extension* extension,
                              extensions::UninstallReason reason) override {
    SendWebStoreIfOurs(extension);
    SendApps();
  }
  void OnShutdown(extensions::ExtensionRegistry* registry) override {
    extensions_observation_.Reset();
  }

  // extensions::PermissionsManager::Observer:
  // Site access changed on chrome://extensions or by policy: the rows
  // quote Chromium's permission text, so repaint them.
  void OnExtensionPermissionsUpdated(
      const extensions::Extension& extension,
      const extensions::PermissionSet& permissions,
      extensions::PermissionsManager::UpdateReason reason) override {
    SendApps();
  }

 private:
  bool IsOffTheRecord() {
    if (!web_ui() || !web_ui()->GetWebContents()) {
      return true;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    return !context || context->IsOffTheRecord();
  }

  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  // How many days old the oldest list in use is, or -1 when that
  // cannot be told. Both services answer for the copies they actually
  // loaded, so the page cannot claim the lists are fresher than they
  // are. A copy that shipped counts from the day it was made, which is
  // written beside it, and one that was downloaded from its file time:
  // see GetListMadeAt(). The scam list only counts when this build
  // ships one.
  static int ListAgeInDays(const AdblockService* ads, const ScamService* scam) {
    const base::Time ads_at = ads->list_time();
    if (ads_at.is_null()) {
      return -1;
    }
    base::Time oldest = ads_at;
    if (kScamBlockingAvailable) {
      const base::Time scam_at = scam->list_time();
      if (scam_at.is_null()) {
        return -1;
      }
      oldest = std::min(oldest, scam_at);
    }
    const base::TimeDelta age = base::Time::Now() - oldest;
    return std::max(0, age.InDays());
  }

  // The profile's own list, as it is right now.
  base::ListValue OffSites() {
    base::ListValue sites;
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& site : prefs->GetList(prefs::kBlockingOffSites)) {
        if (site.is_string()) {
          sites.Append(site.GetString());
        }
      }
    }
    return sites;
  }

  extensions::ExtensionRegistry* GetExtensionRegistry() {
    return extensions::ExtensionRegistry::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  // "on", "off" or "removed", read from the registry each time.
  const char* WebStoreState() {
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!registry) {
      return "removed";
    }
    if (registry->enabled_extensions().Contains(kWebStoreExtensionId)) {
      return "on";
    }
    return registry->GetInstalledExtension(kWebStoreExtensionId) ? "off"
                                                                 : "removed";
  }

  void SendWebStoreIfOurs(const extensions::Extension* extension) {
    if (extension && extension->id() == kWebStoreExtensionId &&
        IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showWebStore",
                                             base::Value(WebStoreState()));
    }
  }

  static bool IsListedAddon(const extensions::Extension& extension) {
    return extension.is_extension() && extension.id() != kWebStoreExtensionId &&
           !extensions::Manifest::IsComponentLocation(extension.location());
  }

  extensions::ManagementPolicy* AddonPolicy() {
    if (IsOffTheRecord()) {
      return nullptr;
    }
    auto* context = web_ui()->GetWebContents()->GetBrowserContext();
    auto* system = extensions::ExtensionSystem::Get(context);
    return system ? system->management_policy() : nullptr;
  }

  bool CanSwitchAddon(const extensions::Extension& extension, bool on) {
    if (IsOffTheRecord()) {
      return false;
    }
    auto* policy = AddonPolicy();
    if (!policy || !policy->UserMayModifySettings(&extension, nullptr)) {
      return false;
    }
    if (on) {
      return !policy->MustRemainEnabled(&extension, nullptr);
    }
    // Anything Chromium disabled for a reason other than a user choosing
    // Off must go through Chromium's own review and recovery flow.
    auto* registry = GetExtensionRegistry();
    auto* prefs = extensions::ExtensionPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
    return !policy->MustRemainDisabled(&extension, nullptr) && prefs &&
           registry->disabled_extensions().Contains(extension.id()) &&
           prefs->HasOnlyDisableReason(
               extension.id(), extensions::disable_reason::DISABLE_USER_ACTION);
  }

  bool CanRemoveAddon(const extensions::Extension& extension) {
    if (IsOffTheRecord()) {
      return false;
    }
    auto* policy = AddonPolicy();
    return policy && policy->UserMayModifySettings(&extension, nullptr) &&
           !policy->MustRemainInstalled(&extension, nullptr);
  }

  static webstore::ExtensionInstallSource MapManifestLocation(
      extensions::mojom::ManifestLocation loc) {
    switch (loc) {
      case extensions::mojom::ManifestLocation::kInternal:
        return webstore::ExtensionInstallSource::kInternal;
      case extensions::mojom::ManifestLocation::kUnpacked:
        return webstore::ExtensionInstallSource::kUnpacked;
      case extensions::mojom::ManifestLocation::kExternalPref:
        return webstore::ExtensionInstallSource::kExternalPref;
      case extensions::mojom::ManifestLocation::kExternalRegistry:
        return webstore::ExtensionInstallSource::kExternalRegistry;
      case extensions::mojom::ManifestLocation::kExternalPrefDownload:
        return webstore::ExtensionInstallSource::kExternalPrefDownload;
      case extensions::mojom::ManifestLocation::kExternalPolicy:
        return webstore::ExtensionInstallSource::kExternalPolicy;
      case extensions::mojom::ManifestLocation::kExternalPolicyDownload:
        return webstore::ExtensionInstallSource::kExternalPolicyDownload;
      case extensions::mojom::ManifestLocation::kCommandLine:
        return webstore::ExtensionInstallSource::kCommandLine;
      case extensions::mojom::ManifestLocation::kComponent:
      case extensions::mojom::ManifestLocation::kExternalComponent:
        return webstore::ExtensionInstallSource::kComponent;
      case extensions::mojom::ManifestLocation::kInvalidLocation:
        return webstore::ExtensionInstallSource::kUnknown;
    }
    return webstore::ExtensionInstallSource::kUnknown;
  }

  base::ListValue AppRows() {
    base::ListValue rows;
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!registry) {
      return rows;
    }
    extensions::ExtensionPrefs* ext_prefs = extensions::ExtensionPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
    std::vector<std::pair<std::string, base::DictValue>> found;
    const extensions::PermissionMessageProvider* provider =
        extensions::PermissionMessageProvider::Get();
    for (const auto& extension : registry->GenerateInstalledExtensionsSet()) {
      if (!IsListedAddon(*extension)) {
        continue;
      }
      base::ListValue perms;
      for (const extensions::PermissionMessage& message :
           provider->GetPermissionMessages(provider->GetAllPermissionIDs(
               extension->permissions_data()->active_permissions(),
               extension->GetType()))) {
        perms.Append(base::UTF16ToUTF8(message.message()));
        for (const auto& detail : message.submessages()) {
          perms.Append(base::UTF16ToUTF8(detail));
        }
      }
      const bool on = registry->enabled_extensions().Contains(extension->id());

      webstore::ExtensionAuditInput audit_input;
      audit_input.extension_id = extension->id();
      audit_input.extension_name = extension->name();
      audit_input.install_source = MapManifestLocation(extension->location());
      audit_input.from_webstore = extension->from_webstore();
      audit_input.enabled = on;
      if (const extensions::PermissionsData* perm_data =
              extension->permissions_data()) {
        const std::set<std::string> api_names =
            perm_data->active_permissions().GetAPIsAsStrings();
        audit_input.active_api_permissions.assign(api_names.begin(),
                                                  api_names.end());
        const extensions::URLPatternSet effective_hosts =
            perm_data->GetEffectiveHostPermissions();
        for (const URLPattern& pattern : effective_hosts) {
          audit_input.active_host_permissions.push_back(pattern.GetAsString());
        }
      }
      if (ext_prefs) {
        if (std::unique_ptr<extensions::PermissionSet> granted =
                ext_prefs->GetGrantedPermissions(extension->id())) {
          audit_input.has_granted_permissions = true;
          const std::set<std::string> granted_apis =
              granted->GetAPIsAsStrings();
          audit_input.granted_api_permissions.assign(granted_apis.begin(),
                                                     granted_apis.end());
          for (const URLPattern& pattern : granted->effective_hosts()) {
            audit_input.granted_host_permissions.push_back(
                pattern.GetAsString());
          }
        }
        audit_input.escalated_permissions_flag =
            ext_prefs->DidExtensionEscalatePermissions(extension->id());
        const extensions::DisableReasonSet disable_reasons =
            ext_prefs->GetDisableReasons(extension->id());
        audit_input.disabled_for_permission_increase = disable_reasons.contains(
            extensions::disable_reason::DISABLE_PERMISSIONS_INCREASE);
        audit_input.disabled_unverified_or_corrupted =
            disable_reasons.contains(
                extensions::disable_reason::DISABLE_CORRUPTED) ||
            disable_reasons.contains(
                extensions::disable_reason::DISABLE_NOT_VERIFIED) ||
            disable_reasons.contains(
                extensions::disable_reason::DISABLE_SIDELOAD_WIPEOUT);
      }
      const webstore::ExtensionAuditReport audit =
          webstore::AuditInstalledExtension(audit_input);
      base::ListValue risk_reasons;
      for (const std::string& reason : audit.plain_reasons) {
        risk_reasons.Append(reason);
      }

      const KnownAddon* known = FindKnownAddon(extension->id());
      base::DictValue row;
      row.Set("id", extension->id());
      row.Set("name", extension->name());
      row.Set("group", AddonGroupKey(GroupForAddon(extension->id())));
      row.Set("line", known ? known->line : "");
      row.Set("perms", std::move(perms));
      row.Set("riskLevel",
              webstore::ExtensionRiskLevelToString(audit.risk_level));
      row.Set("riskLabel", audit.badge_label);
      row.Set("riskScore", audit.risk_score);
      row.Set("riskSummary", audit.summary);
      row.Set("riskReasons", std::move(risk_reasons));
      row.Set("isSideloaded", audit.is_sideloaded);
      row.Set("hasEscalation", audit.has_permission_escalation);
      row.Set("installSource", webstore::ExtensionInstallSourceToString(
                                   audit_input.install_source));
      row.Set("on", on);
      row.Set("canSwitch", CanSwitchAddon(*extension, on));
      row.Set("canRemove", CanRemoveAddon(*extension));
      found.emplace_back(extension->name(), std::move(row));
    }
    std::sort(found.begin(), found.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    for (auto& entry : found) {
      rows.Append(std::move(entry.second));
    }
    return rows;
  }

  // The AI assistant row, read from what chrome://boring-ai saved.
  base::DictValue AiRowValue() {
    std::string provider;
    std::string host;
    bool on_this_computer = false;
    bool can_change = false;
    if (PrefService* prefs = GetPrefs()) {
      if (const auto* pref = prefs->FindPreference(ai::prefs::kProvider)) {
        provider = prefs->GetString(ai::prefs::kProvider);
        can_change = pref->IsUserModifiable() && !IsOffTheRecord();
      }
      if (prefs->FindPreference(ai::prefs::kOllamaUrl)) {
        const GURL url(prefs->GetString(ai::prefs::kOllamaUrl));
        if (url.SchemeIsHTTPOrHTTPS()) {
          host = url.host();
        }
        on_this_computer = ai::OllamaStaysOnThisMachine(prefs);
      }
    }
    const AiRow row = DescribeAiRow(provider, host, on_this_computer);
    base::DictValue out;
    out.Set("on", row.on);
    out.Set("label", row.label);
    out.Set("host", row.host);
    out.Set("canTurnOff", row.on && can_change);
    return out;
  }

  bool HasEnabledPasswordAddon() {
    if (auto* registry = GetExtensionRegistry()) {
      for (const auto& extension : registry->enabled_extensions()) {
        if (GroupForAddon(extension->id()) == AddonGroup::kPasswordManager) {
          return true;
        }
      }
    }
    return false;
  }

  base::DictValue PasswordRowValue() {
    PrefService* prefs = GetPrefs();
    const auto* pref = prefs ? prefs->FindPreference(
                                   password_manager::prefs::kCredentialsEnableService)
                             : nullptr;
    base::DictValue out;
    out.Set("show", pref && HasEnabledPasswordAddon());
    out.Set("stopped", pref && !pref->GetValue()->GetBool());
    out.Set("canChange", pref && pref->IsUserModifiable() &&
                             !web_ui()->GetWebContents()->GetBrowserContext()
                                  ->IsOffTheRecord());
    return out;
  }

  void SendApps() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showApps", AppRows(),
                                             AiRowValue(), PasswordRowValue());
    }
    SendHosts();
  }

  // Native messaging hosts. The registry and the manifests are read off
  // the UI thread each time the page opens; the rows are rebuilt from that
  // result whenever the list, the add-ons or a policy change.
  void ScanHosts() {
    hosts_scanning_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE,
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
        base::BindOnce(&ScanNativeHosts),
        base::BindOnce(&ProtectionMessageHandler::OnHostsScanned,
                       weak_factory_.GetWeakPtr()));
  }

  void OnHostsScanned(std::vector<NativeHost> hosts) {
    hosts_ = std::move(hosts);
    hosts_scanned_ = true;
    SendHosts();
  }

  // Enterprise policy decides for itself, see ChromeMessagingDelegate.
  bool HostsManaged() {
    PrefService* prefs = GetPrefs();
    return prefs && (prefs->IsManagedPreference(
                         extensions::pref_names::kNativeMessagingBlocklist) ||
                     prefs->IsManagedPreference(
                         extensions::pref_names::kNativeMessagingAllowlist));
  }

  bool HostBlockedByPolicy(const std::string& name) {
    PrefService* prefs = GetPrefs();
    if (!prefs || !prefs->IsManagedPreference(
                      extensions::pref_names::kNativeMessagingBlocklist)) {
      return false;
    }
    const base::ListValue& blocklist =
        prefs->GetList(extensions::pref_names::kNativeMessagingBlocklist);
    if (!blocklist.contains(name) && !blocklist.contains("*")) {
      return false;
    }
    return !(prefs->IsManagedPreference(
                 extensions::pref_names::kNativeMessagingAllowlist) &&
             prefs->GetList(extensions::pref_names::kNativeMessagingAllowlist)
                 .contains(name));
  }

  bool CanSwitchHosts() {
    if (IsOffTheRecord()) {
      return false;
    }
    PrefService* prefs = GetPrefs();
    const auto* pref =
        prefs ? prefs->FindPreference(prefs::kNativeHostsAllowed) : nullptr;
    return pref && pref->IsUserModifiable() && !HostsManaged();
  }

  base::ListValue HostRows() {
    base::ListValue rows;
    PrefService* prefs = GetPrefs();
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!prefs) {
      return rows;
    }
    const bool managed = HostsManaged();
    const bool can_switch = CanSwitchHosts();
    const base::ListValue& allowed = prefs->GetList(prefs::kNativeHostsAllowed);
    for (const NativeHost& host : hosts_) {
      base::ListValue addons;
      for (const std::string& id : host.add_on_ids) {
        const extensions::Extension* extension =
            registry ? registry->GetInstalledExtension(id) : nullptr;
        if (extension) {
          addons.Append(extension->name());
        }
      }
      base::DictValue row;
      row.Set("name", host.name);
      row.Set("title", host.description);
      row.Set("app", host.app.AsUTF8Unsafe());
      row.Set("addons", std::move(addons));
      row.Set("on", managed ? !HostBlockedByPolicy(host.name)
                            : allowed.contains(host.name));
      row.Set("managed", managed);
      row.Set("canSwitch", can_switch);
      rows.Append(std::move(row));
    }
    return rows;
  }

  void SendHosts() {
    if (IsJavascriptAllowed() && hosts_scanned_) {
      web_ui()->CallJavascriptFunctionUnsafe("showHosts", HostRows());
    }
  }

  // The switch behind one host row. Only a host this page listed can be
  // switched on, never one the page names by guess.
  void HandleSetNativeHost(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && CanSwitchHosts() && args.size() == 2 &&
        args[0].is_string() && args[1].is_bool()) {
      const std::string& name = args[0].GetString();
      const bool on = args[1].GetBool();
      const bool listed =
          std::any_of(hosts_.begin(), hosts_.end(),
                      [&](const NativeHost& h) { return h.name == name; });
      const bool allowed =
          prefs->GetList(prefs::kNativeHostsAllowed).contains(name);
      if (on != allowed && (listed || !on)) {
        ScopedListPrefUpdate update(prefs, prefs::kNativeHostsAllowed);
        if (on) {
          update->Append(name);
        } else {
          update->EraseValue(base::Value(name));
        }
      }
    }
    SendHosts();
  }

  // The switch behind one add-on row. Only an add-on that has a row can be
  // switched from here, never one the page names by guess.
  void HandleSetApp(const base::ListValue& args) {
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!IsOffTheRecord() && registry && args.size() == 2 &&
        args[0].is_string() && args[1].is_bool()) {
      const std::string& id = args[0].GetString();
      const extensions::Extension* extension =
          registry->GetInstalledExtension(id);
      extensions::ExtensionRegistrar* registrar =
          extensions::ExtensionRegistrar::Get(
              web_ui()->GetWebContents()->GetBrowserContext());
      const bool on = registry->enabled_extensions().Contains(id);
      if (extension && registrar && IsListedAddon(*extension) &&
          on != args[1].GetBool() && CanSwitchAddon(*extension, on)) {
        if (args[1].GetBool()) {
          registrar->EnableExtension(id);
        } else {
          registrar->DisableExtension(
              id, {extensions::disable_reason::DISABLE_USER_ACTION});
        }
      }
    }
    SendApps();
  }

  void HandleRemoveApp(const base::ListValue& args) {
    auto* registry = GetExtensionRegistry();
    if (IsOffTheRecord() || uninstall_dialog_open_ || !registry ||
        args.size() != 1 || !args[0].is_string()) {
      return;
    }
    const auto* extension = registry->GetInstalledExtension(args[0].GetString());
    if (!extension || !IsListedAddon(*extension) || !CanRemoveAddon(*extension)) {
      return;
    }
    auto* contents = web_ui()->GetWebContents();
    auto parent = contents->GetTopLevelNativeWindow();
    if (!parent) {
      return;
    }
    uninstall_dialog_ = extensions::ExtensionUninstallDialog::Create(
        Profile::FromBrowserContext(contents->GetBrowserContext()), parent, this);
    uninstall_dialog_open_ = true;
    uninstall_dialog_->ConfirmUninstall(
        base::WrapRefCounted(extension), extensions::UNINSTALL_REASON_USER_INITIATED,
        extensions::UNINSTALL_SOURCE_CHROME_EXTENSIONS_PAGE);
  }

  void OnExtensionUninstallDialogClosed(bool did_start_uninstall,
                                       const std::u16string& error) override {
    uninstall_dialog_open_ = false;
  }

  void HandleSetStopSavingPasswords(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    const auto settings = PasswordRowValue();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_bool() &&
        settings.FindBool("show").value_or(false) &&
        settings.FindBool("canChange").value_or(false)) {
      prefs->SetBoolean(password_manager::prefs::kCredentialsEnableService,
                        !args[0].GetBool());
    }
    SendApps();
  }

  // The AI switch only turns the assistant off. Choosing a provider and
  // typing a key stay on chrome://boring-ai.
  void HandleSetAiOff(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && args.empty() && prefs &&
        AiRowValue().FindBool("canTurnOff").value_or(false)) {
      prefs->SetString(ai::prefs::kProvider, "off");
    }
    SendApps();
  }

  // "Keep a copy in a folder", see components/boring/folder_copy.
  folder_copy::FolderCopy* Folder() {
    return folder_copy::FolderCopy::Get(Profile::FromBrowserContext(
        web_ui()->GetWebContents()->GetBrowserContext()));
  }

  base::DictValue FolderValue() {
    if (folder_copy::FolderCopy* folder = Folder()) {
      return folder->UiState();
    }
    base::DictValue state;
    state.Set("available", false);
    return state;
  }

  void SendFolder() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showFolder", FolderValue());
    }
  }

  // Chromium's folder picker. Turning the row on and "Change folder" both
  // come here; closing the picker leaves things as they were.
  void HandleChooseFolder(const base::ListValue& args) {
    folder_copy::FolderCopy* folder = Folder();
    if (folder && !folder_picker_) {
      folder_picker_ = std::make_unique<folder_copy::FolderPicker>(
          web_ui()->GetWebContents(), folder->Dir(),
          base::BindOnce(&ProtectionMessageHandler::OnFolderChosen,
                         weak_factory_.GetWeakPtr()));
    }
  }

  void OnFolderChosen(const base::FilePath& dir) {
    folder_picker_.reset();
    folder_copy::FolderCopy* folder = Folder();
    if (folder && !dir.empty()) {
      folder->SetDir(dir);
    }
    SendFolder();
  }

  void HandleClearFolder(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->SetDir(base::FilePath());
    }
    SendFolder();
  }

  void HandleLoadFromFolder(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->Load();
    }
  }

  void HandleSaveOverFolder(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->SaveOver();
    }
  }

  void HandleApplyFolderSettings(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->ApplyPending();
    }
    // New filter rules get their engine now rather than at the next page.
    ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
    // The switches above changed too.
    HandleGet(args);
  }

  void HandleSkipFolderSettings(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->DropPending();
    }
  }

  // Encrypted bidirectional BYO-folder sync, see
  // components/boring/folder_copy/folder_sync_service.{h,cc}.
  folder_copy::FolderSyncService* FolderSync() {
    return EnsureFolderSyncService(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  base::DictValue FolderSyncValue() {
    return BuildFolderSyncStatusDict(
        web_ui()->GetWebContents()->GetBrowserContext(), GetPrefs(),
        FolderSync());
  }

  void SendFolderSync() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showFolderSync",
                                             FolderSyncValue());
    }
  }

  void OnFolderSyncChanged() {
    MirrorFolderSyncMetadataToPrefs(GetPrefs(), FolderSync());
    SendFolderSync();
  }

  void HandleGetFolderSyncStatus(const base::ListValue& args) {
    AllowJavascript();
    SendFolderSync();
  }

  void HandleChooseSyncFolder(const base::ListValue& args) {
    folder_copy::FolderSyncService* sync = FolderSync();
    if (sync && !sync_folder_picker_) {
      sync_folder_picker_ = std::make_unique<folder_copy::FolderPicker>(
          web_ui()->GetWebContents(), sync->SyncDir(),
          base::BindOnce(&ProtectionMessageHandler::OnSyncFolderChosen,
                         weak_factory_.GetWeakPtr()));
    } else {
      SendFolderSync();
    }
  }

  void OnSyncFolderChosen(const base::FilePath& dir) {
    sync_folder_picker_.reset();
    folder_copy::FolderSyncService* sync = FolderSync();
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
    SendFolderSync();
  }

  // [passphrase]. Held in memory only and scrubbed immediately after handoff.
  void HandleUnlockFolderSync(const base::ListValue& args) {
    if (args.size() != 1 || !args[0].is_string()) {
      SendFolderSync();
      return;
    }
    std::string secret = args[0].GetString();
    folder_copy::FolderSyncService* sync = FolderSync();
    PrefService* prefs = GetPrefs();
    if (!sync || sync->SyncDir().empty() || secret.empty() ||
        secret.size() > folder_copy::kMaxPassphraseBytes) {
      CleanseSecretBuffer(&secret);
      SendFolderSync();
      return;
    }
    if (prefs) {
      prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, true);
    }
    const bool accepted = sync->SetPassphrase(secret);
    CleanseSecretBuffer(&secret);
    if (!accepted) {
      SendFolderSync();
      return;
    }
    sync->SyncNow(
        /*force_allow_wipe=*/false,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
  }

  void HandleSyncFolderNow(const base::ListValue& args) {
    folder_copy::FolderSyncService* sync = FolderSync();
    if (!sync) {
      SendFolderSync();
      return;
    }
    sync->SyncNow(
        /*force_allow_wipe=*/false,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
  }

  // [new passphrase]. Scrubbed immediately after handoff to FolderSyncService.
  void HandleRotateFolderSyncPassphrase(const base::ListValue& args) {
    if (args.size() != 1 || !args[0].is_string()) {
      SendFolderSync();
      return;
    }
    std::string secret = args[0].GetString();
    folder_copy::FolderSyncService* sync = FolderSync();
    if (!sync || !sync->IsUnlocked() ||
        sync->last_status().state == folder_copy::SyncState::kWrongPassphrase ||
        secret.empty() || secret.size() > folder_copy::kMaxPassphraseBytes) {
      CleanseSecretBuffer(&secret);
      SendFolderSync();
      return;
    }
    sync->RotatePassphrase(
        secret,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
    CleanseSecretBuffer(&secret);
  }

  // [true]. Only honors an explicit confirmation while wipe guard is active.
  void HandleConfirmFolderSyncWipeOverride(const base::ListValue& args) {
    folder_copy::FolderSyncService* sync = FolderSync();
    const bool wipe_blocked =
        sync && (sync->last_status().wipe_guard_triggered ||
                 sync->last_status().state ==
                     folder_copy::SyncState::kBlockedAccidentalWipe);
    if (!sync || args.size() != 1 || !args[0].is_bool() || !args[0].GetBool() ||
        !sync->IsUnlocked() || !wipe_blocked) {
      SendFolderSync();
      return;
    }
    sync->SyncNow(
        /*force_allow_wipe=*/true,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
  }

  void HandleLockFolderSync(const base::ListValue& args) {
    if (folder_copy::FolderSyncService* sync = FolderSync()) {
      sync->Lock();
      MirrorFolderSyncMetadataToPrefs(GetPrefs(), sync);
    }
    SendFolderSync();
  }

  void HandleDisableFolderSync(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs) {
      prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, false);
      prefs->SetFilePath(prefs::kBoringFolderSyncDir, base::FilePath());
    }
    if (folder_copy::FolderSyncService* sync = FolderSync()) {
      sync->Lock();
      sync->SetSyncDir(base::FilePath());
      MirrorFolderSyncMetadataToPrefs(prefs, sync);
    }
    SendFolderSync();
  }

  void HandleSetFolderSyncAutoSync(const base::ListValue& args) {
    if (args.size() == 1 && args[0].is_bool()) {
      const bool enabled = args[0].GetBool();
      if (PrefService* prefs = GetPrefs()) {
        prefs->SetBoolean(prefs::kBoringFolderSyncAutoSync, enabled);
      }
      if (folder_copy::FolderSyncService* sync = FolderSync()) {
        sync->SetAutoSyncEnabled(enabled);
      }
    }
    SendFolderSync();
  }

  void OnFolderSyncActionDone(folder_copy::SyncStatus status) {
    MirrorFolderSyncMetadataToPrefs(GetPrefs(), FolderSync());
    if (status.ok() && status.remote_changed_local) {
      ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
    }
    SendFolderSync();
  }

  base::ListValue NeverSleepSites() {
    base::ListValue sites;
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& site :
           prefs->GetList(prefs::kBoringNeverSleepSites)) {
        if (site.is_string()) {
          sites.Append(site.GetString());
        }
      }
    }
    return sites;
  }

  void SendNeverSleep() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showNeverSleep",
                                             NeverSleepSites());
    }
  }

  void SendLevel() {
    PrefService* prefs = GetPrefs();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (prefs && IsJavascriptAllowed()) {
      const bool locked =
          prefs->IsManagedPreference(prefs::kBoringBlockingLevel) ||
          !context || context->IsOffTheRecord();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showLevel",
          base::Value(prefs->GetInteger(prefs::kBoringBlockingLevel)),
          base::Value(locked));
    }
  }

  void SendOffSites() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showOffSites", OffSites());
    }
  }

  // The shipped index is read once per page, off the UI thread.
  void LoadRegionalIndex() {
    if (regional_requested_) {
      SendRegional();
      return;
    }
    regional_requested_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&ReadRegionalIndex),
        base::BindOnce(&ProtectionMessageHandler::OnRegionalIndex,
                       weak_factory_.GetWeakPtr()));
  }

  void OnRegionalIndex(std::vector<RegionalListInfo> lists) {
    regional_ = std::move(lists);
    SendRegional();
  }

  bool ShipsRegionalList(const std::string& id) const {
    return std::ranges::any_of(
        regional_, [&id](const RegionalListInfo& l) { return l.id == id; });
  }

  // The lists this build ships, and which of them this profile chose.
  // An id left in the pref by an older build that no longer ships it is
  // not shown, and does nothing.
  void SendRegional() {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue lists;
    for (const RegionalListInfo& info : regional_) {
      lists.Append(
          base::DictValue().Set("id", info.id).Set("title", info.title));
    }
    base::ListValue chosen;
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& id :
           prefs->GetList(prefs::kBoringRegionalLists)) {
        if (id.is_string() && ShipsRegionalList(id.GetString())) {
          chosen.Append(id.GetString());
        }
      }
    }
    web_ui()->CallJavascriptFunctionUnsafe("showRegional", lists, chosen);
  }

  // Switch kinds that change state shared by every profile.
  static bool IsBrowserWideKind(const std::string& kind) {
    return kind == "local_state" || kind == "updater";
  }

  // The switch behind one "On its own" row. The row's kind and pref come
  // from the compiled-in file, never from the page.
  void ApplyConnection(const std::string& id, bool on) {
    const base::ListValue* list = ConnectionList();
    if (!list) {
      return;
    }
    for (const base::Value& item : *list) {
      const base::DictValue* entry = item.GetIfDict();
      const std::string* entry_id = entry ? entry->FindString("id") : nullptr;
      const base::DictValue* sw = entry ? entry->FindDict("switch") : nullptr;
      const std::string* kind = sw ? sw->FindString("kind") : nullptr;
      if (!entry_id || *entry_id != id || !kind) {
        continue;
      }
      content::BrowserContext* context =
          web_ui()->GetWebContents()->GetBrowserContext();
      // Secure DNS and automatic updates are shared by every profile, so a
      // guest or incognito window may not change them.
      if (IsBrowserWideKind(*kind) && context->IsOffTheRecord()) {
        return;
      }
      if (*kind == "local_state") {
        SetSecureDnsEnabled(on);
      } else if (*kind == "profile") {
        const std::string* pref = sw->FindString("pref");
        PrefService* prefs = GetPrefs();
        if (pref && prefs && !context->IsOffTheRecord() &&
            !prefs->IsManagedPreference(*pref)) {
          prefs->SetBoolean(*pref, on);
        }
      } else if (*kind == "updater") {
        PrefService* local_state =
            g_browser_process ? g_browser_process->local_state() : nullptr;
        if (!(local_state &&
              local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled))) {
          BrowserUpdater::SetAutomatic(on);
        }
      } else if (*kind == "extension") {
        const std::string* ext = sw->FindString("extension_id");
        extensions::ExtensionRegistrar* registrar =
            extensions::ExtensionRegistrar::Get(context);
        if (ext && registrar && std::string(WebStoreState()) != "removed") {
          if (on) {
            registrar->EnableExtension(*ext);
          } else {
            registrar->DisableExtension(
                *ext, {extensions::disable_reason::DISABLE_USER_ACTION});
          }
        }
      }
      return;
    }
  }

  void HandleAddUserList(const base::ListValue& args) {
    std::string problem = "Could not add the list.";
    if (args.size() == 1 && args[0].is_string()) {
      problem = AddUserList(web_ui()->GetWebContents()->GetBrowserContext(),
                            args[0].GetString());
    }
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("showUserListStatus",
                                           base::Value(problem));
    HandleGet(args);
  }

  void HandleRemoveUserList(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showUserListStatus",
          base::Value("Change filter lists in a normal window."));
      HandleGet(args);
      return;
    }
    if (args.size() == 1 && args[0].is_string()) {
      RemoveUserList(context, args[0].GetString());
    }
    HandleGet(args);
  }

  // The lists added by address, as the page draws them.
  base::ListValue UserListRows() {
    base::ListValue rows;
    int id = 0;
    for (const UserListInfo& list : GetUserLists(
             web_ui()->GetWebContents()->GetBrowserContext())) {
      base::DictValue row;
      row.Set("id", id++);
      row.Set("url", list.url);
      row.Set("host", list.host);
      row.Set("updated",
              list.updated.is_null()
                  ? 0.0
                  : list.updated.InMillisecondsFSinceUnixEpochIgnoringNull());
      row.Set("error", list.error);
      row.Set("busy", list.busy);
      rows.Append(std::move(row));
    }
    return rows;
  }

  void HandleSetConnection(const base::ListValue& args) {
    if (args.size() >= 2 && args[0].is_string() && args[1].is_bool()) {
      ApplyConnection(args[0].GetString(), args[1].GetBool());
    }
    HandleGet(args);
  }

  // What each "On its own" row shows: its text from the file and the
  // real state of its switch, read fresh each time.
  base::ListValue OwnConnections() {
    base::ListValue rows;
    const base::ListValue* list = ConnectionList();
    if (!list) {
      return rows;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    for (const base::Value& item : *list) {
      const base::DictValue* entry = item.GetIfDict();
      const base::DictValue* sw = entry ? entry->FindDict("switch") : nullptr;
      const std::string* kind = sw ? sw->FindString("kind") : nullptr;
      if (!kind) {
        continue;
      }
      bool on = false;
      bool can_switch = true;
      std::string detail;
      if (*kind == "local_state") {
        const PrivacyState privacy = GetPrivacyState(context);
        on = !privacy.dns_mode.empty() && privacy.dns_mode != "off";
        can_switch = !privacy.dns_managed;
        if (privacy.dns_managed) {
          detail = "Set by your administrator.";
        } else if (privacy.dns_mode == "automatic") {
          // The switch shows on, but scam blocking and the check for
          // trackers hidden behind a site's own address run only in
          // secure mode.
          detail = "Secure DNS is set to automatic in Settings. Scam "
                   "blocking and the check for trackers hidden behind a "
                   "site's own address need secure mode.";
        }
      } else if (*kind == "profile") {
        const std::string* pref = sw->FindString("pref");
        on = pref && prefs && prefs->GetBoolean(*pref);
        if (pref && prefs && prefs->IsManagedPreference(*pref)) {
          can_switch = false;
          detail = "Set by your administrator.";
        } else if (context->IsOffTheRecord()) {
          can_switch = false;
          detail = "Change this in a normal window.";
        } else if (!ListUpdater::CanUpdate()) {
          detail = "This copy gets new lists when you install a newer version.";
        }
      } else if (*kind == "updater") {
        const BrowserUpdater::State state = BrowserUpdater::GetState();
        const bool ready = state == BrowserUpdater::State::kReady;
        PrefService* local_state =
            g_browser_process ? g_browser_process->local_state() : nullptr;
        const bool updates_managed =
            local_state &&
            local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled);
        on = ready && BrowserUpdater::IsAutomatic();
        can_switch = ready && !updates_managed;
        if (updates_managed) {
          detail = "Set by your administrator.";
        } else if (state == BrowserUpdater::State::kNoKey) {
          detail = "This preview does not update itself.";
        } else if (state == BrowserUpdater::State::kNotInstalled) {
          detail = "This copy was unpacked from a zip, so it does not "
                   "update itself.";
        } else if (state == BrowserUpdater::State::kNoLibrary) {
          detail = "The updater is missing from this copy.";
        } else if (state == BrowserUpdater::State::kDisabled) {
          detail = "Updates are turned off for this session.";
        }
      } else if (*kind == "extension") {
        const std::string state = WebStoreState();
        on = state == "on";
        can_switch = state != "removed";
        if (state == "removed") {
          detail = "The store is not installed.";
        }
      }
      if (can_switch && IsBrowserWideKind(*kind) &&
          context->IsOffTheRecord()) {
        can_switch = false;
        detail = "Change this in a normal window.";
      }
      base::DictValue row = entry->Clone();
      row.Remove("switch");
      row.Remove("code");
      row.Remove("scenario");
      row.Set("on", on);
      row.Set("canSwitch", can_switch);
      row.Set("unavailable", detail);
      rows.Append(std::move(row));
    }
    return rows;
  }

  void HandleGet(const base::ListValue& args) {
    // Opening this page is a good moment to make sure the lists are
    // loading, so the answer is about the lists and not about timing.
    ScamService* scam = ScamService::GetInstance();
    AdblockService* ads = AdblockService::GetInstance();
    // Only start the scam service when there is a list for it to
    // load; otherwise it would log a missing-list error on a build
    // that is not supposed to have one.
    if (kScamBlockingAvailable) {
      scam->EnsureLoading();
    }
    ads->EnsureLoading();
    if (!hosts_scanned_ && !hosts_scanning_) {
      ScanHosts();
    }

    PrefService* prefs = GetPrefs();

    // And a good moment to look for newer ones, unless this is an
    // incognito window, whose network session should not carry it.
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context->IsOffTheRecord()) {
      BrowserUpdater::AttachBrowserContext(context);
      ListUpdater::GetInstance()->MaybeCheck(
          prefs, context->GetDefaultStoragePartition()
                     ->GetURLLoaderFactoryForBrowserProcess());
      ScriptletUpdater::GetInstance()->MaybeCheck(
          prefs, context->GetDefaultStoragePartition()
                     ->GetURLLoaderFactoryForBrowserProcess());
    }
    base::DictValue out;
    out.Set("scam",
            kScamBlockingAvailable ? StatusName(scam->status()) : "off");
    out.Set("scamProblem", scam->status_message());
    // Turned off for this run by a switch: the engine may still load,
    // but no request is checked, so say off rather than on.
    out.Set("ads",
            AdblockService::IsDisabled() ? "off" : StatusName(ads->status()));
    out.Set("offSites", OffSites());
    out.Set("webStore", WebStoreState());
    out.Set("connections", OwnConnections());
    out.Set("userLists", UserListRows());
    out.Set("apps", AppRows());
    out.Set("ai", AiRowValue());
    out.Set("passwords", PasswordRowValue());
    out.Set("folder", FolderValue());
    out.Set("folderSync", FolderSyncValue());
    out.Set("adsProblem", ads->status_message());
    PrefService* local_state =
        g_browser_process ? g_browser_process->local_state() : nullptr;
    const bool is_otr = context->IsOffTheRecord();
    out.Set("isOffTheRecord", is_otr);
    out.Set("stopTakeovers",
            prefs && prefs->GetBoolean(prefs::kStopTakeovers));
    out.Set("stopTakeoversManaged",
            prefs && prefs->IsManagedPreference(prefs::kStopTakeovers));
    out.Set("warnScamTricks",
            prefs && prefs->GetBoolean(prefs::kWarnScamTricks));
    out.Set("warnScamTricksManaged",
            prefs && prefs->IsManagedPreference(prefs::kWarnScamTricks));
    out.Set("noBypass", prefs && prefs->GetBoolean(prefs::kNoScamBypass));
    out.Set("noBypassManaged",
            prefs && prefs->IsManagedPreference(prefs::kNoScamBypass));
    out.Set("hideSponsored",
            prefs && prefs->GetBoolean(prefs::kHideSponsoredResults));
    out.Set("listDays", ListAgeInDays(ads, scam));
    out.Set("listUpdates", ListUpdater::IsEnabled(prefs));
    out.Set("listUpdatesManaged",
            prefs && prefs->IsManagedPreference(prefs::kListUpdates));
    out.Set("listUpdatesAvailable", ListUpdater::CanUpdate());
    out.Set("scriptletHotUpdatesManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringScriptletHotUpdates));
    const PrivacyState privacy = GetPrivacyState(context);
    out.Set("httpsFirst", privacy.https_first);
    out.Set("httpsBalanced", privacy.https_balanced);
    out.Set("webrtc", privacy.webrtc_policy);
    out.Set("stripParams",
            prefs && prefs->GetBoolean(prefs::kStripTrackingParams));
    out.Set("stripParamsManaged",
            prefs && prefs->IsManagedPreference(prefs::kStripTrackingParams));
    out.Set("skipRedirects",
            prefs && prefs->GetBoolean(prefs::kSkipRedirects));
    out.Set("skipRedirectsManaged",
            prefs && prefs->IsManagedPreference(prefs::kSkipRedirects));
    out.Set("fingerprint",
            prefs && prefs->GetBoolean(prefs::kFingerprintNoise));
    out.Set("fingerprintManaged",
            prefs && prefs->IsManagedPreference(prefs::kFingerprintNoise));
    out.Set("hideCookies",
            prefs && prefs->GetBoolean(prefs::kBoringBlockCookieBanners));
    out.Set("hideCookiesManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringBlockCookieBanners));
    out.Set("ephemeralGlobalManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal));
    out.Set("selfHostSyncManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled));
    out.Set("containerProxyManaged",
            prefs && prefs->IsManagedPreference(
                         prefs::kBoringContainerProxyAllowed));
    out.Set("webAppInstallApisManaged",
            local_state &&
                local_state->IsManagedPreference(
                    prefs::kBoringWebAppInstallApis));
    out.Set("updatesManaged",
            local_state &&
                local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled));
    out.Set("update", UpdateStateName(BrowserUpdater::GetState()));
    out.Set("updateAuto", BrowserUpdater::IsAutomatic());
    out.Set("version", BrowserUpdater::BuildVersion());
    out.Set("updateRecovery", UpdateRecoveryDict());
    out.Set("portableUpdate", PortableUpdateDict());
    out.Set("sessionRecovery", SessionRecoveryDict());
    out.Set("level",
            prefs ? prefs->GetInteger(prefs::kBoringBlockingLevel) : 0);
    out.Set("levelManaged",
            prefs && prefs->IsManagedPreference(prefs::kBoringBlockingLevel));
    out.Set("customRules", prefs ? prefs->GetString(prefs::kBoringCustomRules)
                                 : std::string());
    out.Set("memory", MemoryDict(is_otr));
    out.Set("neverSleep", NeverSleepSites());
    out.Set("gpuDiagnostics", GpuDiagnosticsDict());
    out.Set("readingComfort", ReadingComfortValue());
    out.Set("privacyControls", PrivacyControlsValue());
    out.Set("scriptletStatus", ScriptletStatusBaseValue(prefs));
    out.Set("ephemeralStorage", EphemeralStorageValue());
    out.Set("permissionsAudit", BuildPermissionsAuditDict(context));
    out.Set("backupSyncAuto",
            BuildAutoSyncStatusDict(context, prefs,
                                    self_host_sync_client_.get()));
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadProtection", out);
    LoadRegionalIndex();
    RequestScriptletStatus();
    RequestShortcuts();
    RequestReaderAppearance();
    RequestFamilySafeMode();
    RequestSafetyLog();
    RequestStorageFootprint();
    if (!password_health_requested_) {
      password_health_requested_ = true;
      RequestPasswordAuditInternal();
    }
    if (!passkey_health_requested_) {
      passkey_health_requested_ = true;
      RequestPasskeyDiagnosticsInternal();
    }
  }

  void HandleSetStopTakeovers(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kStopTakeovers)) {
      prefs->SetBoolean(prefs::kStopTakeovers, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetWarnScamTricks(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kWarnScamTricks)) {
      prefs->SetBoolean(prefs::kWarnScamTricks, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetNoScamBypass(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kNoScamBypass)) {
      prefs->SetBoolean(prefs::kNoScamBypass, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetHide(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool()) {
      prefs->SetBoolean(prefs::kHideSponsoredResults, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetStripParams(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kStripTrackingParams)) {
      prefs->SetBoolean(prefs::kStripTrackingParams, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetSkipRedirects(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kSkipRedirects)) {
      prefs->SetBoolean(prefs::kSkipRedirects, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetFingerprint(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kFingerprintNoise)) {
      prefs->SetBoolean(prefs::kFingerprintNoise, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetAutoUpdate(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* local_state =
        g_browser_process ? g_browser_process->local_state() : nullptr;
    if (context && !context->IsOffTheRecord() &&
        !(local_state &&
          local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled)) &&
        !args.empty() && args[0].is_bool()) {
      BrowserUpdater::SetAutomatic(args[0].GetBool());
    }
    HandleGet(args);
  }

  // Runs update_policy appcast pre-flight first: installed copies only invoke
  // WinSparkle after ValidateUpdateOffer passes; portable copies refresh
  // read-only update availability without modifying files.
  void HandleCheckUpdateNow(const base::ListValue& args) {
    BrowserUpdater::CheckNowForContext(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void OnUpdaterChanged() {
    if (IsJavascriptAllowed()) {
      HandleGet(base::ListValue());
    }
  }

  base::DictValue UpdateRecoveryDict() {
    const BrowserUpdater::RecoveryStatus status =
        BrowserUpdater::GetRecoveryStatus();
    return base::DictValue()
        .Set("checked", status.checked)
        .Set("checking", status.checking)
        .Set("heldByPolicy", status.held_by_policy)
        .Set("hasUpdate", status.has_update)
        .Set("phase", status.phase)
        .Set("lastFailure", status.last_failure)
        .Set("decision", status.decision)
        .Set("latestVersion", status.latest_version)
        .Set("message", status.message)
        .Set("guidance", status.guidance)
        .Set("consecutiveFailures",
             static_cast<int>(status.consecutive_failures));
  }

  base::DictValue PortableUpdateDict() {
    const BrowserUpdater::PortableUpdateStatus status =
        BrowserUpdater::GetPortableUpdateStatus();
    return base::DictValue()
        .Set("checked", status.checked)
        .Set("checking", status.checking)
        .Set("hasUpdate", status.has_update)
        .Set("latestVersion", status.latest_version)
        .Set("releaseUrl", status.release_url)
        .Set("recoveryPhase", status.recovery_phase)
        .Set("recoveryMessage", status.recovery_message)
        .Set("recoveryGuidance", status.recovery_guidance);
  }

  base::DictValue SessionRecoveryDict() {
    const SafeRestoreState state =
        GetSafeRestoreState(web_ui()->GetWebContents()->GetBrowserContext());
    base::ListValue tabs;
    for (const SafeRestoreTab& tab : state.tabs) {
      tabs.Append(base::DictValue()
                      .Set("url", tab.url)
                      .Set("title", tab.title)
                      .Set("pinned", tab.pinned)
                      .Set("tabGroupId", tab.tab_group_id)
                      .Set("windowId", static_cast<double>(tab.window_id)));
    }
    return base::DictValue()
        .Set("available", state.available)
        .Set("pickerActive", state.picker_active)
        .Set("crashLoopDetected", state.crash_loop_detected)
        .Set("usedPreviousBackup", state.used_previous_backup)
        .Set("recentCrashCount", static_cast<int>(state.recent_crash_count))
        .Set("capturedAtMs", static_cast<double>(state.captured_at_ms))
        .Set("tabs", std::move(tabs));
  }

  void SendSessionRecovery() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSessionRecovery",
                                             SessionRecoveryDict());
    }
  }

  void HandleGetSessionRecovery(const base::ListValue& args) {
    AllowJavascript();
    SendSessionRecovery();
  }

  void HandleRestoreSessionTabs(const base::ListValue& args) {
    AllowJavascript();
    std::vector<std::string> urls;
    if (args.size() == 1 && args[0].is_list()) {
      for (const base::Value& item : args[0].GetList()) {
        if (item.is_string()) {
          urls.push_back(item.GetString());
        }
      }
    }
    RestoreSelectedSessionTabs(web_ui()->GetWebContents()->GetBrowserContext(),
                               urls);
    SendSessionRecovery();
  }

  void HandleDismissSessionRecovery(const base::ListValue& args) {
    AllowJavascript();
    DismissSafeRestorePicker(web_ui()->GetWebContents()->GetBrowserContext());
    SendSessionRecovery();
  }

  void RequestPasswordAuditInternal() {
    RequestPasswordHealthAudit(
        web_ui()->GetWebContents()->GetBrowserContext(),
        base::BindOnce(&ProtectionMessageHandler::OnPasswordHealthReady,
                       weak_factory_.GetWeakPtr()));
  }

  void OnPasswordHealthReady(PasswordHealthSummary summary) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue weak_sites;
    for (const PasswordWeakSiteSummary& item : summary.weak_sites) {
      base::ListValue tips;
      for (const std::string& tip : item.tips) {
        tips.Append(tip);
      }
      weak_sites.Append(base::DictValue()
                            .Set("site", item.site)
                            .Set("strength", item.strength_label)
                            .Set("tips", std::move(tips)));
    }
    base::ListValue reused_groups;
    for (const PasswordReuseGroupSummary& group : summary.reused_groups) {
      base::ListValue sites;
      for (const std::string& site : group.sites) {
        sites.Append(site);
      }
      reused_groups.Append(base::DictValue().Set("sites", std::move(sites)));
    }
    base::DictValue out;
    out.Set("available", summary.available);
    out.Set("loaded", summary.loaded);
    out.Set("error", summary.error);
    out.Set("totalSaved", static_cast<int>(summary.total_saved));
    out.Set("weakCount", static_cast<int>(summary.weak_count));
    out.Set("fairCount", static_cast<int>(summary.fair_count));
    out.Set("strongCount", static_cast<int>(summary.strong_count));
    out.Set("reusedGroupCount", static_cast<int>(summary.reused_group_count));
    out.Set("reusedSiteCount", static_cast<int>(summary.reused_site_count));
    out.Set("weakSites", std::move(weak_sites));
    out.Set("reusedGroups", std::move(reused_groups));
    out.Set("summary", summary.summary);
    web_ui()->CallJavascriptFunctionUnsafe("showPasswordHealth", out);
  }

  void HandleRefreshPasswordHealth(const base::ListValue& args) {
    AllowJavascript();
    RequestPasswordAuditInternal();
  }

  void RequestPasskeyDiagnosticsInternal() {
    RequestPasskeyHealthDiagnostics(
        web_ui()->GetWebContents()->GetBrowserContext(),
        base::BindOnce(&ProtectionMessageHandler::OnPasskeyHealthReady,
                       weak_factory_.GetWeakPtr()));
  }

  void OnPasskeyHealthReady(PasskeyHealthSummary summary) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue managers;
    for (const PasskeyManagerEntrySummary& mgr : summary.managers) {
      managers.Append(base::DictValue()
                          .Set("displayName", mgr.display_name)
                          .Set("enabled", mgr.enabled)
                          .Set("ready", mgr.ready)
                          .Set("nativeHostState", mgr.native_host_state));
    }
    base::ListValue checks;
    for (const PasskeyHealthCheckSummary& check : summary.checks) {
      checks.Append(base::DictValue()
                        .Set("code", check.code)
                        .Set("severity", check.severity)
                        .Set("title", check.title)
                        .Set("detail", check.detail)
                        .Set("action", check.action));
    }
    base::DictValue out;
    out.Set("available", summary.available);
    out.Set("overallStatus", summary.overall_status);
    out.Set("passkeysReady", summary.passkeys_ready);
    out.Set("platformAuthenticatorReady", summary.platform_authenticator_ready);
    out.Set("hasActiveExternalManager", summary.has_active_external_manager);
    out.Set("hasConflictingManagers", summary.has_conflicting_managers);
    out.Set("hasNativeHostIssue", summary.has_native_host_issue);
    out.Set("webauthnApiVersion", static_cast<int>(summary.webauthn_api_version));
    out.Set("managers", std::move(managers));
    out.Set("checks", std::move(checks));
    out.Set("summary", summary.summary);
    web_ui()->CallJavascriptFunctionUnsafe("showPasskeyHealth", out);
  }

  void HandleRefreshPasskeyHealth(const base::ListValue& args) {
    AllowJavascript();
    RequestPasskeyDiagnosticsInternal();
  }

  // Strictly opt-in HIBP k-Anonymity check: requires explicit [true] click
  // payload from user button click; never invoked automatically on page load.
  void HandleCheckPasswordBreaches(const base::ListValue& args) {
    AllowJavascript();
    const bool explicit_click =
        args.size() == 1 && args[0].is_bool() && args[0].GetBool();
    RequestOptInBreachCheck(
        web_ui()->GetWebContents()->GetBrowserContext(), explicit_click,
        base::BindOnce(&ProtectionMessageHandler::OnBreachCheckReady,
                       weak_factory_.GetWeakPtr()));
  }

  void OnBreachCheckReady(BreachCheckSummary summary) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue breached_sites;
    for (const std::string& site : summary.breached_sites) {
      breached_sites.Append(site);
    }
    base::DictValue out;
    out.Set("available", summary.available);
    out.Set("ran", summary.ran);
    out.Set("inProgress", summary.in_progress);
    out.Set("error", summary.error);
    out.Set("checkedCount", static_cast<int>(summary.checked_count));
    out.Set("breachedCount", static_cast<int>(summary.breached_count));
    out.Set("prefixesQueried", static_cast<int>(summary.prefixes_queried));
    out.Set("breachedSites", std::move(breached_sites));
    out.Set("statusMessage", summary.status_message);
    web_ui()->CallJavascriptFunctionUnsafe("showBreachCheck", out);
  }

  void HandleSetListUpdates(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kListUpdates)) {
      prefs->SetBoolean(prefs::kListUpdates, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetHideCookies(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kBoringBlockCookieBanners)) {
      prefs->SetBoolean(prefs::kBoringBlockCookieBanners, args[0].GetBool());
    }
    HandleGet(args);
  }

  // [id, on]. Only ids this build ships are written to the pref.
  void HandleSetRegionalList(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (!context || context->IsOffTheRecord() || !prefs || args.size() != 2 ||
        !args[0].is_string() || !args[1].is_bool() ||
        !ShipsRegionalList(args[0].GetString())) {
      SendRegional();
      return;
    }
    const std::string& id = args[0].GetString();
    const bool on = args[1].GetBool();
    if (prefs->GetList(prefs::kBoringRegionalLists).contains(id) != on) {
      ScopedListPrefUpdate update(prefs, prefs::kBoringRegionalLists);
      if (on) {
        update->Append(id);
      } else {
        update->EraseValue(base::Value(id));
      }
    }
    // The pref observer repaints; this covers a request that changed
    // nothing.
    SendRegional();
  }

  // [site, on]. Only turning blocking back on is offered here; a site is
  // added from the shield, on the site itself.
  void HandleSetSiteBlocking(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 2 &&
        args[0].is_string() && args[1].is_bool() && args[1].GetBool()) {
      SetBlockingOffForSite(prefs, args[0].GetString(), /*off=*/false);
      BlockingOffSites::ForContext(context);
    }
    // The pref observer repaints the list; this covers a request that
    // changed nothing.
    SendOffSites();
  }

  // [0 or 1]. The pref observer repaints.
  void HandleSetBlockingLevel(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_int() && (args[0].GetInt() == 0 || args[0].GetInt() == 1) &&
        !prefs->IsManagedPreference(prefs::kBoringBlockingLevel)) {
      prefs->SetInteger(prefs::kBoringBlockingLevel, args[0].GetInt());
    }
    SendLevel();
  }

  // [text]. Saved as typed, applied at once, then checked off the UI
  // thread so the page can list the lines the engine will not use.
  void HandleSetCustomRules(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (!context || context->IsOffTheRecord() || !prefs || args.size() != 1 ||
        !args[0].is_string() ||
        args[0].GetString().size() > kMaxCustomRulesLength) {
      return;
    }
    const std::string text = args[0].GetString();
    prefs->SetString(prefs::kBoringCustomRules, text);
    ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(
            [](const std::string& rules) { return CheckCustomRules(rules); },
            text),
        base::BindOnce(&ProtectionMessageHandler::OnCustomRulesChecked,
                       weak_factory_.GetWeakPtr()));
  }

  void OnCustomRulesChecked(std::vector<CustomRuleProblem> problems) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue list;
    for (const CustomRuleProblem& problem : problems) {
      list.Append(base::DictValue()
                      .Set("line", static_cast<int>(problem.line))
                      .Set("rule", problem.rule)
                      .Set("error", problem.error));
    }
    web_ui()->CallJavascriptFunctionUnsafe("showFilterProblems", list);
  }

  void HandleSetMemorySaver(const base::ListValue& args) {
    if (args.size() == 1 && args[0].is_bool()) {
      SetMemorySaverOn(args[0].GetBool());
    }
    HandleGet(args);
  }

  // [0, 1 or 2]: Chromium's Moderate, Balanced and Maximum.
  void HandleSetMemorySaverLevel(const base::ListValue& args) {
    if (args.size() == 1 && args[0].is_int() && args[0].GetInt() >= 0 &&
        args[0].GetInt() <= static_cast<int>(MemorySaverLevel::kMaximum)) {
      SetMemorySaverLevel(static_cast<MemorySaverLevel>(args[0].GetInt()));
    }
    HandleGet(args);
  }

  // [minutes]: Clamped custom idle discard timeout in Local State.
  // Ignored when managed by enterprise policy or in Off-The-Record windows.
  void HandleSetMemorySaverDiscardMinutes(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (args.size() == 1 && args[0].is_int() && context) {
      SetMemorySaverDiscardMinutes(args[0].GetInt(),
                                   context->IsOffTheRecord());
    }
    HandleGet(args);
  }

  // [site, false]. Only taking a site off is offered here; a site is
  // added from the shield, on the site itself.
  void HandleSetNeverSleep(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (context && !context->IsOffTheRecord() && args.size() == 2 &&
        args[0].is_string() && args[1].is_bool() && !args[1].GetBool()) {
      const GURL site(args[0].GetString());
      if (site.is_valid() && site.SchemeIsHTTPOrHTTPS()) {
        performance::SetNeverSleep(context, site, false);
      }
    }
    // The pref observer repaints; this covers a request that changed
    // nothing.
    SendNeverSleep();
  }

  static base::DictValue GpuFeatureDict(performance::GpuFeatureState state) {
    return base::DictValue()
        .Set("state", std::string(performance::GpuFeatureStateToString(state)))
        .Set("label",
             std::string(performance::GpuFeatureStatePillLabel(state)));
  }

  base::DictValue GpuDiagnosticsDict() {
    const bool is_otr =
        web_ui()->GetWebContents()->GetBrowserContext()->IsOffTheRecord();
    const performance::GpuDiagnosticsReport report =
        performance::GetGpuDiagnosticsReport();
    base::DictValue features;
    features.Set("canvas2d", GpuFeatureDict(report.features.canvas_2d));
    features.Set("webgl", GpuFeatureDict(report.features.webgl));
    features.Set("webgl2", GpuFeatureDict(report.features.webgl2));
    features.Set("videoDecode", GpuFeatureDict(report.features.video_decode));
    features.Set("rasterization",
                 GpuFeatureDict(report.features.rasterization));
    features.Set("skiaGraphite", GpuFeatureDict(report.features.skia_graphite));

    base::DictValue out;
    out.Set("available", report.available);
    out.Set("mode", report.mode_id);
    out.Set("badgeLabel", report.badge_label);
    out.Set("warning", report.warning);
    out.Set("webglAvailable", report.webgl_available);
    out.Set("skiaGraphiteEnabled", report.skia_graphite_enabled);
    out.Set("virtualOrSoftwareAdapter", report.virtual_or_software_adapter);
    out.Set("hardwareAccelerationPrefEnabled",
            report.hardware_acceleration_pref_enabled);
    out.Set("hardwareAccelerationManaged",
            report.hardware_acceleration_managed);
    out.Set("hardwareAccelerationActive", report.hardware_acceleration_active);
    out.Set("gpuRasterizationForUi", report.gpu_rasterization_for_ui);
    out.Set("restartRequired", report.restart_required);
    out.Set("isOffTheRecord", is_otr);
    out.Set("canChange", !is_otr && !report.hardware_acceleration_managed);
    out.Set("adapterSummary", report.adapter_summary);
    out.Set("skiaBackend", report.skia_backend);
    out.Set("summary", report.summary);
    out.Set("guidance", report.guidance);
    out.Set("features", std::move(features));
    return out;
  }

  void SendGpuDiagnostics() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showGpuDiagnostics",
                                             GpuDiagnosticsDict());
    }
  }

  void HandleRefreshGpuDiagnostics(const base::ListValue& args) {
    AllowJavascript();
    SendGpuDiagnostics();
  }

  void HandleSetHardwareAcceleration(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context->IsOffTheRecord() && args.size() == 1 && args[0].is_bool()) {
      performance::SetHardwareAccelerationEnabled(args[0].GetBool());
    }
    SendGpuDiagnostics();
  }

  base::DictValue ReadingComfortValue() {
    base::DictValue out = BuildReadingComfortDict(GetPrefs());
    const bool is_otr = IsOffTheRecord();
    out.Set("isOffTheRecord", is_otr);
    out.Set("canChange", !is_otr);
    return out;
  }

  void SendReadingComfort() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showReadingComfort",
                                             ReadingComfortValue());
    }
  }

  void HandleGetReadingComfort(const base::ListValue& args) {
    AllowJavascript();
    SendReadingComfort();
  }

  void HandleApplyReadingComfortPreset(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_string()) {
      if (const std::optional<accessibility::ComfortPreset> preset =
              accessibility::PresetFromString(args[0].GetString())) {
        accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
        accessibility::ApplyPreset(&current, *preset);
        WriteAccessibilityPrefs(prefs, current);
      }
    }
    SendReadingComfort();
  }

  void HandleResetReadingComfort(const base::ListValue& args) {
    if (!IsOffTheRecord()) {
      if (PrefService* prefs = GetPrefs()) {
        accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
        accessibility::ResetToStandard(&current);
        WriteAccessibilityPrefs(prefs, current);
      }
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortZoom(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_int() &&
        prefs->FindPreference(prefs::kBoringA11yDefaultZoomPct)) {
      prefs->SetInteger(prefs::kBoringA11yDefaultZoomPct,
                        accessibility::ClampZoomPct(args[0].GetInt()));
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortMinFontSize(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_int() &&
        prefs->FindPreference(prefs::kBoringA11yMinFontSizePx)) {
      prefs->SetInteger(prefs::kBoringA11yMinFontSizePx,
                        accessibility::ClampMinFontSizePx(args[0].GetInt()));
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortFocusRing(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yAlwaysShowFocusRing)) {
      prefs->SetBoolean(prefs::kBoringA11yAlwaysShowFocusRing,
                        args[0].GetBool());
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortReduceMotion(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yForceReducedMotion)) {
      prefs->SetBoolean(prefs::kBoringA11yForceReducedMotion,
                        args[0].GetBool());
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortLegibleFont(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yHighLegibilityFont)) {
      prefs->SetBoolean(prefs::kBoringA11yHighLegibilityFont,
                        args[0].GetBool());
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortUnderlineLinks(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!IsOffTheRecord() && prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yUnderlineAllLinks)) {
      prefs->SetBoolean(prefs::kBoringA11yUnderlineAllLinks, args[0].GetBool());
    }
    SendReadingComfort();
  }

  base::DictValue PrivacyControlsValue() {
    return BuildPrivacyControlsDict(
        web_ui()->GetWebContents()->GetBrowserContext(), GetPrefs());
  }

  void SendPrivacyControls() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showPrivacyControls",
                                             PrivacyControlsValue());
    }
  }

  void HandleSetWebRtcPolicy(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (context && !context->IsOffTheRecord() && args.size() == 1 &&
        args[0].is_string()) {
      WriteWebRtcPolicy(GetPrefs(), args[0].GetString());
    }
    HandleGet(args);
  }

  void HandleSetDohCaptivePortalBanner(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringDohCaptivePortalBanner)) {
      prefs->SetBoolean(prefs::kBoringDohCaptivePortalBanner,
                        args[0].GetBool());
    }
    SendPrivacyControls();
  }

  void HandleSetDohProvider(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    SetDohProviderResult res;
    if (args.size() >= 1 && args[0].is_string()) {
      const std::string custom_template =
          (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
      res = SetSecureDnsProvider(context, args[0].GetString(), custom_template);
    } else {
      res.error = "Choose a supported Secure DNS provider or custom URL.";
    }
    const std::string status_text =
        res.ok ? "Secure DNS provider updated." : res.error;
    web_ui()->CallJavascriptFunctionUnsafe(
        "showDohProviderStatus", base::Value(status_text), base::Value(res.ok));
    HandleGet(args);
  }

  void HandleResetDohProvider(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const SetDohProviderResult res = ResetSecureDnsProvider(context);
    const std::string status_text =
        res.ok ? "Secure DNS reset to default." : res.error;
    web_ui()->CallJavascriptFunctionUnsafe(
        "showDohProviderStatus", base::Value(status_text), base::Value(res.ok));
    HandleGet(args);
  }

  void HandleAddPrivacyAllowlist(const base::ListValue& args,
                                 const char* pref_name,
                                 bool allow_ip_literals,
                                 const char* status_js_fn,
                                 const char* invalid_msg) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      web_ui()->CallJavascriptFunctionUnsafe(
          status_js_fn,
          base::Value("Site exceptions cannot be changed in a private window."),
          base::Value(false));
      SendPrivacyControls();
      return;
    }
    PrefService* prefs = GetPrefs();
    std::string status_text = invalid_msg;
    bool clear_input = false;
    if (prefs && args.size() == 1 && args[0].is_string()) {
      const std::string normalized =
          NormalizePrivacyAllowlistHost(args[0].GetString(), allow_ip_literals);
      if (!normalized.empty()) {
        const bool already_present =
            prefs->FindPreference(pref_name) &&
            prefs->GetList(pref_name).contains(normalized);
        if (!already_present && prefs->FindPreference(pref_name) &&
            prefs->GetList(pref_name).size() >= kMaxPrivacyAllowlistEntries) {
          status_text =
              "The exception list is full (128 entries max). Remove one first.";
        } else if (AddPrivacyAllowlistHost(prefs, pref_name, normalized,
                                           allow_ip_literals)) {
          status_text = already_present ? (normalized + " is already listed.")
                                        : ("Added " + normalized + ".");
          clear_input = true;
        }
      }
    }
    web_ui()->CallJavascriptFunctionUnsafe(
        status_js_fn, base::Value(status_text), base::Value(clear_input));
    SendPrivacyControls();
  }

  void HandleAddFingerprintAllowlist(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showFingerprintAllowlistStatus",
          base::Value("Site exceptions cannot be changed in a private window."),
          base::Value(false));
      SendPrivacyControls();
      return;
    }
    PrefService* prefs = GetPrefs();
    if (prefs &&
        (prefs->IsManagedPreference(prefs::kFingerprintNoise) ||
         prefs->IsManagedPreference(prefs::kBoringFingerprintAllowlist))) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showFingerprintAllowlistStatus",
          base::Value(
              "Fingerprint protection is managed by your organization's "
              "policy."),
          base::Value(false));
      SendPrivacyControls();
      return;
    }
    HandleAddPrivacyAllowlist(args, prefs::kBoringFingerprintAllowlist,
                              /*allow_ip_literals=*/false,
                              "showFingerprintAllowlistStatus",
                              "Enter a valid site name, such as example.com.");
  }

  void HandleRemoveFingerprintAllowlist(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (!context || context->IsOffTheRecord() ||
        (prefs &&
         (prefs->IsManagedPreference(prefs::kFingerprintNoise) ||
          prefs->IsManagedPreference(prefs::kBoringFingerprintAllowlist)))) {
      SendPrivacyControls();
      return;
    }
    if (args.size() == 1 && args[0].is_string()) {
      RemovePrivacyAllowlistHost(prefs, prefs::kBoringFingerprintAllowlist,
                                 args[0].GetString(),
                                 /*allow_ip_literals=*/false);
    }
    SendPrivacyControls();
  }

  void HandleAddLnaAllowlist(const base::ListValue& args) {
    HandleAddPrivacyAllowlist(
        args, prefs::kBoringLnaAllowlist, /*allow_ip_literals=*/true,
        "showLnaAllowlistStatus",
        "Enter a valid hostname or local IP, such as 192.168.1.1 or "
        "nas.local.");
  }

  void HandleRemoveLnaAllowlist(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (context && !context->IsOffTheRecord() && args.size() == 1 &&
        args[0].is_string()) {
      RemovePrivacyAllowlistHost(GetPrefs(), prefs::kBoringLnaAllowlist,
                                 args[0].GetString(),
                                 /*allow_ip_literals=*/true);
    }
    SendPrivacyControls();
  }

  base::DictValue ScriptletStatusBaseValue(const PrefService* prefs) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    base::DictValue out;
    out.Set("enabled", ScriptletUpdater::IsEnabled(prefs));
    out.Set("available", ScriptletUpdater::CanUpdate());
    out.Set("managed",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringScriptletHotUpdates));
    out.Set("isOffTheRecord", !context || context->IsOffTheRecord());
    out.Set("usingHotUpdate", false);
    out.Set("activeVersion", 0);
    out.Set("activeTag", std::string());
    out.Set("shippedVersion", 0);
    out.Set("shippedTag", std::string());
    out.Set("outcome", std::string());
    return out;
  }

  void RequestScriptletStatus() {
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
        base::BindOnce(&ScriptletUpdater::ReadStatus),
        base::BindOnce(&ProtectionMessageHandler::OnScriptletStatusLoaded,
                       weak_factory_.GetWeakPtr()));
  }

  void OnScriptletStatusLoaded(ScriptletUpdater::Status status) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    const PrefService* prefs = GetPrefs();
    base::DictValue out = ScriptletStatusBaseValue(prefs);
    out.Set("usingHotUpdate", status.using_hot_update);
    out.Set("activeVersion", status.active_version);
    out.Set("activeTag", status.active_tag);
    out.Set("shippedVersion", status.shipped_version);
    out.Set("shippedTag", status.shipped_tag);
    out.Set("downloadedVersion", status.downloaded_version);
    out.Set("downloadedTag", status.downloaded_tag);
    out.Set("outcome", status.outcome);
    web_ui()->CallJavascriptFunctionUnsafe("showScriptletStatus", out);
  }

  void HandleSetScriptletHotUpdates(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringScriptletHotUpdates) &&
        !prefs->IsManagedPreference(prefs::kBoringScriptletHotUpdates)) {
      prefs->SetBoolean(prefs::kBoringScriptletHotUpdates, args[0].GetBool());
    }
    if (context && !context->IsOffTheRecord() && prefs &&
        ScriptletUpdater::IsEnabled(prefs)) {
      ScriptletUpdater::GetInstance()->MaybeCheck(
          prefs, context->GetDefaultStoragePartition()
                     ->GetURLLoaderFactoryForBrowserProcess());
    }
    RequestScriptletStatus();
  }

  base::ListValue ReadNormalizedEphemeralList(const PrefService* prefs,
                                              const char* pref_name) {
    base::ListValue out;
    if (!prefs || !prefs->FindPreference(pref_name)) {
      return out;
    }
    std::vector<std::string> sorted;
    for (const base::Value& item : prefs->GetList(pref_name)) {
      if (!item.is_string()) {
        continue;
      }
      const std::string normalized =
          privacy::NormalizeEphemeralSite(item.GetString());
      if (!normalized.empty()) {
        sorted.push_back(normalized);
      }
    }
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    for (const std::string& site : sorted) {
      out.Append(site);
    }
    return out;
  }

  base::DictValue EphemeralStorageValue() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const PrefService* prefs = GetPrefs();
    const bool is_otr = !context || context->IsOffTheRecord();
    const bool global_managed =
        prefs && prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal);
    base::DictValue out;
    out.Set("globalEnabled",
            prefs && prefs->FindPreference(prefs::kBoringEphemeralGlobal) &&
                prefs->GetBoolean(prefs::kBoringEphemeralGlobal));
    out.Set("globalManaged", global_managed);
    out.Set("keepSitesManaged", global_managed);
    out.Set("isOffTheRecord", is_otr);
    out.Set("canChange", !is_otr && !global_managed);
    out.Set("ephemeralSites",
            ReadNormalizedEphemeralList(prefs, prefs::kBoringEphemeralSites));
    out.Set("keepSites", ReadNormalizedEphemeralList(
                             prefs, prefs::kBoringEphemeralKeepSites));
    return out;
  }

  void SendEphemeralStorage() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showEphemeralStorage",
                                             EphemeralStorageValue());
    }
  }

  void HandleSetEphemeralGlobal(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringEphemeralGlobal) &&
        !prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal)) {
      prefs->SetBoolean(prefs::kBoringEphemeralGlobal, args[0].GetBool());
    }
    SendEphemeralStorage();
  }

  void HandleAddEphemeralSiteToPref(const base::ListValue& args,
                                    const char* target_pref,
                                    const char* opposite_pref,
                                    const char* status_js_fn) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      web_ui()->CallJavascriptFunctionUnsafe(
          status_js_fn,
          base::Value(
              "Site storage rules cannot be changed in a private window."),
          base::Value(false));
      SendEphemeralStorage();
      return;
    }
    PrefService* prefs = GetPrefs();
    std::string status_text =
        "Enter a public website domain, such as example.com.";
    bool clear_input = false;
    if (prefs && args.size() == 1 && args[0].is_string() &&
        prefs->FindPreference(target_pref)) {
      const std::string normalized =
          privacy::NormalizeEphemeralSite(args[0].GetString());
      if (!normalized.empty()) {
        const base::ListValue& current = prefs->GetList(target_pref);
        const bool already_present = current.contains(normalized);
        if (!already_present &&
            current.size() >= privacy::kMaxEphemeralSiteEntries) {
          status_text =
              "The site list is full (500 entries max). Remove one first.";
        } else {
          if (!already_present) {
            ScopedListPrefUpdate update(prefs, target_pref);
            update->Append(normalized);
          }
          if (opposite_pref && prefs->FindPreference(opposite_pref) &&
              prefs->GetList(opposite_pref).contains(normalized)) {
            ScopedListPrefUpdate opposite(prefs, opposite_pref);
            opposite->EraseValue(base::Value(normalized));
          }
          status_text = already_present ? (normalized + " is already listed.")
                                        : ("Added " + normalized + ".");
          clear_input = true;
        }
      }
    }
    web_ui()->CallJavascriptFunctionUnsafe(
        status_js_fn, base::Value(status_text), base::Value(clear_input));
    SendEphemeralStorage();
  }

  void HandleRemoveEphemeralSiteFromPref(const base::ListValue& args,
                                         const char* target_pref) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_string() && prefs->FindPreference(target_pref)) {
      const std::string normalized =
          privacy::NormalizeEphemeralSite(args[0].GetString());
      ScopedListPrefUpdate update(prefs, target_pref);
      update->EraseValue(base::Value(args[0].GetString()));
      if (!normalized.empty()) {
        update->EraseValue(base::Value(normalized));
      }
    }
    SendEphemeralStorage();
  }

  void HandleAddEphemeralSite(const base::ListValue& args) {
    HandleAddEphemeralSiteToPref(args, prefs::kBoringEphemeralSites,
                                 prefs::kBoringEphemeralKeepSites,
                                 "showEphemeralSiteStatus");
  }

  void HandleRemoveEphemeralSite(const base::ListValue& args) {
    HandleRemoveEphemeralSiteFromPref(args, prefs::kBoringEphemeralSites);
  }

  void HandleAddEphemeralKeepSite(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showEphemeralKeepSiteStatus",
          base::Value(
              "Site storage rules cannot be changed in a private window."),
          base::Value(false));
      SendEphemeralStorage();
      return;
    }
    PrefService* prefs = GetPrefs();
    if (prefs && prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal)) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showEphemeralKeepSiteStatus",
          base::Value(
              "Forget sites when closed is managed by your organization's "
              "policy."),
          base::Value(false));
      SendEphemeralStorage();
      return;
    }
    HandleAddEphemeralSiteToPref(args, prefs::kBoringEphemeralKeepSites,
                                 prefs::kBoringEphemeralSites,
                                 "showEphemeralKeepSiteStatus");
  }

  void HandleRemoveEphemeralKeepSite(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal)) {
      SendEphemeralStorage();
      return;
    }
    HandleRemoveEphemeralSiteFromPref(args, prefs::kBoringEphemeralKeepSites);
  }

  void RequestShortcuts() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetBoringShortcutsTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadShortcutsSummaryOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnShortcutsLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnShortcutsLoaded(base::DictValue summary) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showShortcuts", summary);
    }
  }

  void HandleGetShortcuts(const base::ListValue& args) {
    AllowJavascript();
    RequestShortcuts();
  }

  void HandleSaveShortcut(const base::ListValue& args) {
    AllowJavascript();
    if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
      RequestShortcuts();
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    auto on_saved = +[](base::WeakPtr<ProtectionMessageHandler> self,
                        base::FilePath path,
                        base::DictValue reply) {
      if (reply.FindBool("ok").value_or(false) && !path.empty()) {
        ReloadBoringAcceleratorsForProfile(path);
      }
      if (self) {
        self->OnShortcutSaved(std::move(reply));
      }
    };
    GetBoringShortcutsTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveShortcutOverrideOnWorker, profile_path, is_otr,
                           args[0].GetString(), args[1].GetString()),
            base::BindOnce(on_saved, weak_factory_.GetWeakPtr(), profile_path));
  }

  void HandleResetShortcuts(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    auto on_reset = +[](base::WeakPtr<ProtectionMessageHandler> self,
                        base::FilePath path,
                        base::DictValue reply) {
      if (reply.FindBool("ok").value_or(false) && !path.empty()) {
        ReloadBoringAcceleratorsForProfile(path);
      }
      if (self) {
        self->OnShortcutSaved(std::move(reply));
      }
    };
    GetBoringShortcutsTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&ResetShortcutsOnWorker, profile_path, is_otr),
            base::BindOnce(on_reset, weak_factory_.GetWeakPtr(), profile_path));
  }

  void OnShortcutSaved(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showShortcutSaveResult", reply);
    }
  }

  void RequestReaderAppearance() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetReaderAppearanceTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadReaderAppearanceOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnReaderAppearanceLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnReaderAppearanceLoaded(base::DictValue state) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showReaderAppearance", state);
    }
  }

  void HandleGetReaderAppearance(const base::ListValue& args) {
    AllowJavascript();
    RequestReaderAppearance();
  }

  void HandleSaveReaderAppearance(const base::ListValue& args) {
    AllowJavascript();
    if (args.size() != 1 || !args[0].is_dict()) {
      RequestReaderAppearance();
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetReaderAppearanceTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveReaderAppearanceOnWorker, profile_path, is_otr,
                           args[0].GetDict().Clone(),
                           /*reset_to_defaults=*/false),
            base::BindOnce(&ProtectionMessageHandler::OnReaderAppearanceSaved,
                           weak_factory_.GetWeakPtr()));
  }

  void HandleResetReaderAppearance(const base::ListValue& args) {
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
            base::BindOnce(&ProtectionMessageHandler::OnReaderAppearanceSaved,
                           weak_factory_.GetWeakPtr()));
  }

  void OnReaderAppearanceSaved(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showReaderAppearanceSaveResult",
                                             reply);
    }
  }

  void RequestFamilySafeMode() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                           is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeModeLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnFamilySafeModeLoaded(FamilySafeLoadResult loaded) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const bool is_otr = !context || context->IsOffTheRecord();
    web_ui()->CallJavascriptFunctionUnsafe(
        "showFamilySafeMode",
        BuildFamilySafeModeDict(GetPrefs(), loaded, is_otr));
  }

  void HandleGetFamilySafeMode(const base::ListValue& args) {
    AllowJavascript();
    RequestFamilySafeMode();
  }

  void HandleEnableFamilySafeMode(const base::ListValue& args) {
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
      reply.Set("action", "enable");
      reply.Set("status", "read_only_otr");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection cannot be changed in a private window.");
      reply.Set("state",
                BuildFamilySafeModeDict(GetPrefs(), loaded,
                                        /*is_off_the_record=*/true));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    if (family_safe_busy_) {
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "enable");
      reply.Set("status", "busy");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error", "Another Extra Protection update is in progress.");
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    family_safe_busy_ = true;
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeEnableLoaded,
                           weak_factory_.GetWeakPtr(), profile_path));
  }

  void OnFamilySafeEnableLoaded(base::FilePath profile_path,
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
      reply.Set("action", "enable");
      reply.Set("status", "newer_schema_version");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection snapshot was created by a newer version of "
                "Boring Browser and is read-only.");
      reply.Set("state", BuildFamilySafeModeDict(prefs, loaded,
                                                 /*is_off_the_record=*/false));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    FamilySafeModeSnapshot next =
        BuildEnableFamilySafeSnapshotOnUi(prefs, loaded);
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false, next),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeEnableSaved,
                           weak_factory_.GetWeakPtr(), std::move(next)));
  }

  void OnFamilySafeEnableSaved(FamilySafeModeSnapshot snapshot,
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
    reply.Set("action", "enable");
    reply.Set("status", FamilySafeStoreStatusToString(saved_status));
    reply.Set("changedPrefs", static_cast<int>(changed));
    reply.Set("skippedManagedPrefs", static_cast<int>(skipped));
    reply.Set("error",
              saved_status == FamilySafeStoreStatus::kOk
                  ? std::string()
                  : std::string("Could not save Extra Protection snapshot."));
    reply.Set("state", BuildFamilySafeModeDict(prefs, live_loaded,
                                               /*is_off_the_record=*/false));
    if (saved_status == FamilySafeStoreStatus::kOk) {
      HandleGet(base::ListValue());
    }
    web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
  }

  void HandleRevertFamilySafeMode(const base::ListValue& args) {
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
      reply.Set("action", "revert");
      reply.Set("status", "read_only_otr");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection cannot be changed in a private window.");
      reply.Set("state",
                BuildFamilySafeModeDict(GetPrefs(), loaded,
                                        /*is_off_the_record=*/true));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    if (family_safe_busy_) {
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "revert");
      reply.Set("status", "busy");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error", "Another Extra Protection update is in progress.");
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    family_safe_busy_ = true;
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeRevertLoaded,
                           weak_factory_.GetWeakPtr(), profile_path));
  }

  void OnFamilySafeRevertLoaded(base::FilePath profile_path,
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
      reply.Set("action", "revert");
      reply.Set("status", "newer_schema_version");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection snapshot was created by a newer version of "
                "Boring Browser and is read-only.");
      reply.Set("state", BuildFamilySafeModeDict(prefs, loaded,
                                                 /*is_off_the_record=*/false));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    if (!loaded.snapshot.active) {
      family_safe_busy_ = false;
      base::DictValue reply;
      reply.Set("ok", true);
      reply.Set("action", "revert");
      reply.Set("status", "ok");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error", "");
      reply.Set("state", BuildFamilySafeModeDict(prefs, loaded,
                                                 /*is_off_the_record=*/false));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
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
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeRevertSaved,
                           weak_factory_.GetWeakPtr(), changed, skipped,
                           std::move(cleared)));
  }

  void OnFamilySafeRevertSaved(size_t changed_prefs,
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
    reply.Set("action", "revert");
    reply.Set("status", FamilySafeStoreStatusToString(saved_status));
    reply.Set("changedPrefs", static_cast<int>(changed_prefs));
    reply.Set("skippedManagedPrefs", static_cast<int>(skipped_managed));
    reply.Set("error",
              saved_status == FamilySafeStoreStatus::kOk
                  ? std::string()
                  : std::string("Could not clear Extra Protection snapshot."));
    reply.Set("state", BuildFamilySafeModeDict(GetPrefs(), live_loaded,
                                               /*is_off_the_record=*/false));
    if (saved_status == FamilySafeStoreStatus::kOk) {
      HandleGet(base::ListValue());
    }
    web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
  }

  void RequestSafetyLog() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetSafetyLogTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadSafetyLogOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnSafetyLogLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnSafetyLogLoaded(base::DictValue state) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSafetyLog", state);
    }
  }

  void HandleGetSafetyLog(const base::ListValue& args) {
    AllowJavascript();
    RequestSafetyLog();
  }

  void HandleClearSafetyLog(const base::ListValue& args) {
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
            base::BindOnce(&ProtectionMessageHandler::OnSafetyLogCleared,
                           weak_factory_.GetWeakPtr()));
  }

  void OnSafetyLogCleared(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSafetyLogClearResult", reply);
    }
  }

  void HandleExportSafetyLog(const base::ListValue& args) {
    AllowJavascript();
    const std::string format =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "json";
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
            base::BindOnce(&ProtectionMessageHandler::OnSafetyLogExported,
                           weak_factory_.GetWeakPtr()));
  }

  void OnSafetyLogExported(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSafetyLogExport", reply);
    }
  }

  sync::SelfHostSyncClient* GetSelfHostSyncClient() {
    if (!self_host_sync_client_) {
      self_host_sync_client_ = std::make_unique<sync::SelfHostSyncClient>();
    }
    return self_host_sync_client_.get();
  }

  void SendBackupAndSyncAutoState() {
    if (!IsJavascriptAllowed()) {
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    web_ui()->CallJavascriptFunctionUnsafe(
        "showBackupSyncAutoState",
        BuildAutoSyncStatusDict(context, GetPrefs(),
                                self_host_sync_client_.get()));
  }

  void HandleGetBackupAndSyncAutoState(const base::ListValue& args) {
    AllowJavascript();
    SendBackupAndSyncAutoState();
  }

  void HandleExportProfileBackup(const base::ListValue& args) {
    AllowJavascript();
    std::string secret =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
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
            base::BindOnce(&ProtectionMessageHandler::OnProfileBackupDone,
                           weak_factory_.GetWeakPtr()));
  }

  void HandlePreviewProfileBackup(const base::ListValue& args) {
    AllowJavascript();
    std::string secret =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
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
            base::BindOnce(&ProtectionMessageHandler::OnProfileBackupDone,
                           weak_factory_.GetWeakPtr()));
  }

  void HandleRestoreProfileBackup(const base::ListValue& args) {
    AllowJavascript();
    std::string secret =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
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
            base::BindOnce(&ProtectionMessageHandler::OnProfileBackupDone,
                           weak_factory_.GetWeakPtr()));
  }

  void OnProfileBackupDone(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showProfileBackupResult", reply);
    }
  }

  void HandleConfigureSelfHostAutoSync(const base::ListValue& args) {
    AllowJavascript();
    if (args.size() < 2 || !args[0].is_bool() || !args[1].is_int()) {
      SendBackupAndSyncAutoState();
      return;
    }
    std::string secret =
        (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
    sync::ScopedSyncSecret scoped_pass(secret);
    CleanseSecretBuffer(&secret);

    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    sync::AutoSyncScheduleConfig cfg;
    cfg.enabled = args[0].GetBool();
    cfg.interval_minutes = args[1].GetInt();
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
    web_ui()->CallJavascriptFunctionUnsafe("showAutoSyncResult", reply);
  }

  void HandleResumeSelfHostAutoSync(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const bool resumed = GetSelfHostSyncClient()->ResumeAutoSync(
        context, /*explicit_user_click=*/true);
    base::DictValue reply;
    reply.Set("ok", resumed);
    reply.Set("state", BuildAutoSyncStatusDict(context, GetPrefs(),
                                               GetSelfHostSyncClient()));
    web_ui()->CallJavascriptFunctionUnsafe("showAutoSyncResult", reply);
  }

  void HandleGeneratePairingQr(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const std::string url =
        (args.size() >= 1 && args[0].is_string()) ? args[0].GetString() : "";
    const std::string vid =
        (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
    const std::string fp =
        (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
    web_ui()->CallJavascriptFunctionUnsafe(
        "showPairingQrResult",
        BuildPairingQrDict(context, GetPrefs(), url, vid, fp));
  }

  void SendPermissionsAudit() {
    if (!IsJavascriptAllowed()) {
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    web_ui()->CallJavascriptFunctionUnsafe("showPermissionsAudit",
                                           BuildPermissionsAuditDict(context));
  }

  void HandleGetPermissionsAudit(const base::ListValue& args) {
    AllowJavascript();
    SendPermissionsAudit();
  }

  void HandleRevokeSitePermission(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (args.size() != 3 || !args[0].is_string() || !args[1].is_string() ||
        !args[2].is_string()) {
      SendPermissionsAudit();
      return;
    }
    web_ui()->CallJavascriptFunctionUnsafe(
        "showPermissionsRevokeResult",
        RevokeSitePermissionToDict(context, args[0].GetString(),
                                   args[1].GetString(), args[2].GetString()));
  }

  void HandleBulkRevokePermissions(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (args.size() < 1 || !args[0].is_string()) {
      SendPermissionsAudit();
      return;
    }
    const std::string site_filter =
        (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
    web_ui()->CallJavascriptFunctionUnsafe(
        "showPermissionsRevokeResult",
        BulkRevokePermissionsToDict(context, args[0].GetString(), site_filter));
  }

  void RequestStorageFootprint() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    storage::GetStorageFootprintAsync(
        context, [weak = weak_factory_.GetWeakPtr()](
                     storage::StorageFootprintReport report) {
          if (weak) {
            weak->OnStorageFootprintLoaded(
                StorageFootprintReportToDict(report));
          }
        });
  }

  void OnStorageFootprintLoaded(base::DictValue state) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showStorageFootprint", state);
    }
  }

  void OnStorageCleanDone(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showStorageCleanResult", reply);
    }
  }

  void HandleGetStorageFootprint(const base::ListValue& args) {
    AllowJavascript();
    RequestStorageFootprint();
  }

  void HandleCleanStorageBloat(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const std::string site_or_all =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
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
      OnStorageCleanDone(StorageCleanResultToDict(refused));
      return;
    }
    storage::CleanStorageBloatKeepLoginsAsync(
        context, site_or_all,
        [weak = weak_factory_.GetWeakPtr()](
            storage::StorageCleanResult result) {
          if (weak) {
            weak->OnStorageCleanDone(StorageCleanResultToDict(result));
          }
        });
  }

  void HandleClearSiteCookies(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const std::string site =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
    const std::string mode_str =
        (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "all";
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
      OnStorageCleanDone(StorageCleanResultToDict(refused));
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
      OnStorageCleanDone(StorageCleanResultToDict(invalid));
      return;
    }
    storage::ClearSiteCookiesAsync(
        context, site, *parsed_mode,
        [weak = weak_factory_.GetWeakPtr()](
            storage::StorageCleanResult result) {
          if (weak) {
            weak->OnStorageCleanDone(StorageCleanResultToDict(result));
          }
        });
  }

  PrefChangeRegistrar registrar_;
  PrefChangeRegistrar local_state_registrar_;
  base::ScopedObservation<extensions::ExtensionRegistry,
                          extensions::ExtensionRegistryObserver>
      extensions_observation_{this};
  base::ScopedObservation<extensions::PermissionsManager,
                          extensions::PermissionsManager::Observer>
      permissions_observation_{this};
  // The regional lists this build ships, once read.
  std::vector<RegionalListInfo> regional_;
  bool regional_requested_ = false;
  bool uninstall_dialog_open_ = false;
  std::unique_ptr<folder_copy::FolderPicker> folder_picker_;
  base::CallbackListSubscription folder_subscription_;
  std::unique_ptr<folder_copy::FolderPicker> sync_folder_picker_;
  base::CallbackListSubscription sync_subscription_;
  base::CallbackListSubscription updater_subscription_;
  bool password_health_requested_ = false;
  bool passkey_health_requested_ = false;
  std::unique_ptr<extensions::ExtensionUninstallDialog> uninstall_dialog_;
  std::vector<NativeHost> hosts_;
  bool hosts_scanning_ = false;
  bool hosts_scanned_ = false;
  bool family_safe_busy_ = false;
  std::unique_ptr<sync::SelfHostSyncClient> self_host_sync_client_;
  base::WeakPtrFactory<ProtectionMessageHandler> weak_factory_{this};
};

bool ShouldHandle(const std::string& path) {
  return path.empty() || path == "protection.js" || path == "i18n.js" ||
         path == "brand.svg";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  // The script is its own file so the page's security rules can stay
  // strict about inline script.
  // brand.svg is the tab icon; its type comes from the .svg ending
  // (WebUIDataSourceImpl::GetMimeType).
  const i18n::Locale locale = CurrentProtectionLocale();
  std::string body;
  if (path == "protection.js") {
    body = kScript;
  } else if (path == "i18n.js") {
    body = "window.BORING_I18N = " +
           i18n::SerializeWebUiStringsJson(locale, "protection.") + ";\n";
  } else if (path == "brand.svg") {
    body = branding::kBrandTileSvg;
  } else {
    body = i18n::LocalizeHtmlLang(kPage, locale);
  }
  std::move(callback).Run(
      base::MakeRefCounted<base::RefCountedString>(std::move(body)));
}

}  // namespace

BoringProtectionUI::BoringProtectionUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::WebUIDataSource* source = content::WebUIDataSource::CreateAndAdd(
      web_ui->GetWebContents()->GetBrowserContext(), kBoringProtectionHost);
  source->SetRequestFilter(base::BindRepeating(&ShouldHandle),
                           base::BindRepeating(&Handle));
  web_ui->AddMessageHandler(std::make_unique<ProtectionMessageHandler>());
}

BoringProtectionUI::~BoringProtectionUI() = default;

BoringProtectionUIConfig::BoringProtectionUIConfig()
    : content::DefaultWebUIConfig<BoringProtectionUI>(content::kChromeUIScheme,
                                                      kBoringProtectionHost) {}

}  // namespace boring
