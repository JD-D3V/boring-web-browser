// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PROTECTION_SITE_RULES_HANDLER_H_
#define COMPONENTS_BORING_PROTECTION_SITE_RULES_HANDLER_H_

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "base/callback_list.h"
#include "base/files/file_path.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/task/sequenced_task_runner.h"
#include "base/values.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/storage/storage_bridge.h"
#include "components/boring/sync/self_host_sync_client.h"
#include "content/public/browser/web_ui_message_handler.h"

class PrefChangeRegistrar;
class PrefService;

namespace content {
class BrowserContext;
}

namespace boring {

namespace accessibility {
struct A11yPrefs;
}  // namespace accessibility

namespace folder_copy {
class FolderPicker;
class FolderSyncService;
enum class SyncState;
struct SyncStatus;
}  // namespace folder_copy

namespace sync {
class SelfHostSyncClient;
struct SelfHostSyncResult;
}  // namespace sync

struct InstalledExtensionRecord;

// Lazily starts FolderSyncService for a regular (non-OTR) profile and hydrates
// its saved sync folder path from profile prefs when encrypted sync is enabled.
// Returns nullptr for private windows or when encrypted sync is unavailable.
folder_copy::FolderSyncService* EnsureFolderSyncService(
    content::BrowserContext* context);

// Plain-language short badge label for a FolderSyncService SyncState.
const char* FolderSyncStatusLabel(folder_copy::SyncState state, bool syncing);

// Mirrors non-secret audit/status metadata (device ID, last state, message,
// last sync time) into profile prefs. Never stores any passphrase or key data.
void MirrorFolderSyncMetadataToPrefs(
    PrefService* prefs,
    const folder_copy::FolderSyncService* sync);

// Builds the live UI status dictionary for encrypted folder sync (SyncState,
// plain-language status string, device ID, item counts, auto-sync pref).
// Never includes passphrase or secret material.
base::DictValue BuildFolderSyncStatusDict(
    content::BrowserContext* context,
    PrefService* prefs,
    const folder_copy::FolderSyncService* sync);

// Overwrites and clears a temporary secret string buffer with OPENSSL_cleanse.
void CleanseSecretBuffer(std::string* secret);

// Reads and sanitizes global reading comfort & accessibility preferences from
// `prefs` (falling back to Standard defaults when `prefs` is null).
accessibility::A11yPrefs ReadAccessibilityPrefs(const PrefService* prefs);

// Sanitizes and writes global reading comfort & accessibility preferences to
// `prefs`.
void WriteAccessibilityPrefs(PrefService* prefs,
                             const accessibility::A11yPrefs& values);

// Builds the plain-language WebUI state dictionary for Reading comfort &
// accessibility (active preset, clamped zoom & min font size, individual
// comfort switches, bounds, and preset catalog). Zero network calls.
base::DictValue BuildReadingComfortDict(const PrefService* prefs);

// Chromium's WebRTC IP handling policy pref name (chrome/common/pref_names.h),
// named by string literal so components/boring/protection avoids a chrome/common
// dependency edge.
inline constexpr char kWebRtcIpHandlingPolicyPref[] =
    "webrtc.ip_handling_policy";

// Reads Chromium's WebRTC IP handling policy pref from `prefs`, defaulting to
// Boring Browser's calls-compatible `default_public_interface_only`.
std::string ReadWebRtcPolicy(const PrefService* prefs);

// Validates `policy` strictly against Boring Browser's privacy-preserving
// choices (`default_public_interface_only` or `disable_non_proxied_udp`) and
// updates `webrtc.ip_handling_policy` when the pref is user-modifiable.
bool WriteWebRtcPolicy(PrefService* prefs, std::string_view policy);

// Builds the live privacy controls dictionary shared by
// chrome://boring-protection and Settings WebUI handlers (WebRTC policy,
// per-site Fingerprint Shield allowlist, Local Network Access allowlist,
// DoH mode & provider, ECH status, and captive-portal hint preference).
base::DictValue BuildPrivacyControlsDict(content::BrowserContext* context,
                                         const PrefService* prefs);

// Builds the read-only extension migration assistant dictionary from metadata
// records scanned from other installed browsers (zero .crx/.xpi copying).
base::DictValue BuildExtensionInventoryDict(
    const std::vector<InstalledExtensionRecord>& records);

// Profile-local JSON filename storing Reader Mode typography, theme,
// column-width, and TTS preferences read by ReaderScrollKeeper.
inline constexpr char kBoringReaderPrefsFileName[] = "Boring Reader Prefs";

// Worker-thread helpers backing custom keyboard shortcuts and Reader Mode
// appearance preferences for both chrome://boring-protection and
// SiteRulesHandler. Always off-the-record read-only with zero disk writes in
// private windows.
base::DictValue LoadShortcutsSummaryOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record);
base::DictValue SaveShortcutOverrideOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record,
                                             std::string action_id,
                                             std::string chord_text);
base::DictValue ResetShortcutsOnWorker(const base::FilePath& profile_path,
                                       bool is_off_the_record);

// Returns the process-wide per-profile MayBlock SequencedTaskRunner that
// serializes all Boring Reader Prefs reads and writes for |profile_path|
// (eliminating concurrent ThreadPool RMW races on rapid slider/dropdown edits).
scoped_refptr<base::SequencedTaskRunner> GetReaderAppearanceTaskRunner(
    const base::FilePath& profile_path);

base::DictValue LoadReaderAppearanceOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record);
base::DictValue SaveReaderAppearanceOnWorker(const base::FilePath& profile_path,
                                             bool is_off_the_record,
                                             base::DictValue updates,
                                             bool reset_to_defaults);

// Returns the process-wide per-profile MayBlock SequencedTaskRunner that
// serializes all boring_family_safe_mode.json snapshot reads and writes.
scoped_refptr<base::SequencedTaskRunner> GetFamilySafeModeTaskRunner(
    const base::FilePath& profile_path);

// Worker-thread helpers for Family Safe Mode snapshot disk I/O (strictly
// read-only with zero disk writes in OTR mode).
FamilySafeLoadResult LoadFamilySafeSnapshotOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record);
FamilySafeStoreStatus SaveFamilySafeSnapshotOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    FamilySafeModeSnapshot snapshot);

// UI-thread helpers for Family Safe Mode pref inspection and mutation
// (respecting IsManagedPreference and OTR read-only invariants).
base::DictValue BuildFamilySafeModeDict(const PrefService* prefs,
                                        const FamilySafeLoadResult& loaded,
                                        bool is_off_the_record);
FamilySafeModeSnapshot BuildEnableFamilySafeSnapshotOnUi(
    const PrefService* prefs,
    const FamilySafeLoadResult& loaded);
size_t ApplyFamilySafeHardeningOnUi(PrefService* prefs,
                                    bool is_off_the_record,
                                    size_t* out_skipped_managed = nullptr);
size_t ApplyFamilySafeRevertOnUi(PrefService* prefs,
                                 const FamilySafeModeSnapshot& snapshot,
                                 bool is_off_the_record,
                                 size_t* out_skipped_managed = nullptr);

// Worker-thread helpers for Local Safety Log (<Profile>/boring_safety_log.json)
// executed on GetSafetyLogTaskRunner(profile_path). Strictly non-OTR with zero
// disk writes or PII in private windows.
base::DictValue LoadSafetyLogOnWorker(const base::FilePath& profile_path,
                                      bool is_off_the_record);
base::DictValue ClearSafetyLogOnWorker(const base::FilePath& profile_path,
                                       bool is_off_the_record);
base::DictValue ExportSafetyLogOnWorker(const base::FilePath& profile_path,
                                        bool is_off_the_record,
                                        std::string format);

// Builds the non-secret status dictionary for opt-in self-hosted sync setup.
// Never includes bearer tokens, passphrases, or decrypted vault data.
base::DictValue BuildSelfHostSyncStatusDict(content::BrowserContext* context,
                                            const PrefService* prefs,
                                            bool has_token,
                                            bool busy);

// Returns the process-wide per-profile MayBlock SequencedTaskRunner that
// serializes all portable encrypted .bbackup export, preview, and restore I/O.
scoped_refptr<base::SequencedTaskRunner> GetProfileBackupTaskRunner(
    const base::FilePath& profile_path);

// Captures portable non-sensitive profile sections (allowlisted settings,
// custom filter rules, HTTPS user list URLs, and per-site lists) on the UI
// thread. Strictly excludes cookies, saved passwords, tokens, and history.
folder_copy::ProfileBackupManifest BuildProfileBackupManifestOnUi(
    const PrefService* prefs);

// Worker-thread helpers for portable encrypted .bbackup archives (strictly
// refused in OTR for export, preview, and restore; cleanses temporary
// passphrases on exit).
base::DictValue ExportProfileBackupOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    folder_copy::ProfileBackupManifest manifest,
    sync::ScopedSyncSecret passphrase);
base::DictValue PreviewProfileBackupOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    sync::ScopedSyncSecret passphrase);
base::DictValue RestoreProfileBackupOnWorker(
    const base::FilePath& profile_path,
    bool is_off_the_record,
    sync::ScopedSyncSecret passphrase);

// Live Site Permissions & Privacy Audit helpers backed by
// components/boring/permissions/permissions_bridge.h (OTR read-only;
// policy-managed grants are strictly preserved and never revoked).
base::DictValue BuildPermissionsAuditDict(content::BrowserContext* context);
base::DictValue RevokeSitePermissionToDict(content::BrowserContext* context,
                                           std::string_view primary_pattern,
                                           std::string_view secondary_pattern,
                                           std::string_view type_id);
base::DictValue BulkRevokePermissionsToDict(content::BrowserContext* context,
                                            std::string_view mode,
                                            std::string_view site_filter);

// Serializers for Profile Health, Per-Site Storage Footprint ("Clean Bloat,
// Keep Logins"), and metadata-only Cookie-Jar Audit (zero cookie values or
// secret tokens ever serialized).
base::DictValue StorageFootprintReportToDict(
    const storage::StorageFootprintReport& report);
base::DictValue StorageCleanResultToDict(
    const storage::StorageCleanResult& result);

// Non-secret UI state for opt-in Self-Host Sync Auto-Scheduler (default OFF)
// and zero-network offline BORING-PAIR-V1 pairing QR bundle generator.
base::DictValue BuildAutoSyncStatusDict(
    content::BrowserContext* context,
    const PrefService* prefs,
    const sync::SelfHostSyncClient* client);
base::DictValue BuildPairingQrDict(content::BrowserContext* context,
                                   const PrefService* prefs,
                                   std::string_view server_url,
                                   std::string_view vault_id,
                                   std::string_view key_fingerprint);

// Answers the rows we add to Chromium's own site details page
// (chrome://settings/content/siteDetails?site=...), exposes encrypted
// BYO-folder sync actions, and exposes Reading comfort & accessibility
// preset controls to Settings WebUI surfaces:
//
//   boringGetSiteRules(origin) -> {site, blockingOff, neverSleep}
//       `site` is empty when the origin is not a web page, and then the
//       page hides the rows.
//   boringSetSiteRule(origin, "blocking" | "neverSleep", on)
//
//   boringFolderSyncGetStatus() -> FolderSyncStatusDict
//   boringFolderSyncPickFolder() -> FolderSyncStatusDict
//   boringFolderSyncUnlock(passphrase) -> FolderSyncStatusDict
//   boringFolderSyncSyncNow() -> FolderSyncStatusDict
//   boringFolderSyncRotatePassphrase(newPassphrase) -> FolderSyncStatusDict
//   boringFolderSyncConfirmWipeOverride(confirmed) -> FolderSyncStatusDict
//   boringFolderSyncLock() -> FolderSyncStatusDict
//   boringFolderSyncDisable() -> FolderSyncStatusDict
//   boringFolderSyncSetAutoSync(enabled) -> FolderSyncStatusDict
//
//   boringReadingComfortGetState() -> ReadingComfortDict
//   boringReadingComfortApplyPreset(preset) -> ReadingComfortDict
//   boringReadingComfortReset() -> ReadingComfortDict
//   boringReadingComfortUpdate(updatesDict) -> ReadingComfortDict
//
//   boringPrivacyControlsGetState() -> PrivacyControlsDict
//   boringSetWebRtcPolicy(policy) -> PrivacyControlsDict
//   boringSetDohProvider(providerId, customTemplate) -> {ok, providerId, template, error, state}
//   boringResetDohProvider() -> {ok, providerId, template, error, state}
//   boringAddFingerprintAllowlist(host) -> {ok, host, error, state}
//   boringRemoveFingerprintAllowlist(host) -> PrivacyControlsDict
//   boringAddLnaAllowlist(host) -> {ok, host, error, state}
//   boringRemoveLnaAllowlist(host) -> PrivacyControlsDict
//
//   boringGetExtensionInventory() -> ExtensionInventoryDict
//
//   boringSelfHostSyncGetStatus() -> SelfHostSyncStatusDict
//   boringSelfHostSyncSaveConfig(url, token, enabled) -> {ok, error, state}
//   boringSelfHostSyncClearToken() -> {ok, error, state}
//   boringSelfHostSyncTestConnection(url) -> {ok, message, state}
//   boringSelfHostSyncPushVault(passphrase) -> {ok, message, state}
//   boringSelfHostSyncPullVault(passphrase) -> {ok, message, state}
//
//   getShortcuts() -> ShortcutSummaryDict
//   saveShortcut(actionId, chord) -> {ok, status, error, state}
//   resetShortcuts() -> {ok, status, error, state}
//
//   getReaderAppearance() -> ReaderAppearanceDict
//   saveReaderAppearance(updatesDict) -> {ok, status, error, state}
//   resetReaderAppearance() -> {ok, status, error, state}
//
//   boringFamilySafeModeGetState() -> FamilySafeModeDict
//   boringFamilySafeModeEnable() -> {ok, status, changedPrefs, skippedManagedPrefs, error, state}
//   boringFamilySafeModeRevert() -> {ok, status, changedPrefs, skippedManagedPrefs, error, state}
//
//   boringSafetyLogGetState() -> SafetyLogDict
//   boringSafetyLogClear() -> {ok, status, error, state}
//   boringSafetyLogExport(format) -> {ok, format, filename, mimeType, content, entryCount, error}
//
//   boringGetPermissionsAudit() -> PermissionsAuditDict
//   boringRevokeSitePermission(primaryPattern, secondaryPattern, typeId) -> {ok, refusedOffTheRecord, revokedCount, skippedPolicyManaged, error, state}
//   boringBulkRevokePermissions(mode, siteFilter) -> {ok, refusedOffTheRecord, mode, revokedCount, skippedPolicyManaged, error, state}
//
//   boringGetStorageFootprint() -> StorageFootprintDict
//   boringCleanStorageBloat(siteOrAll) -> {ok, refusedOffTheRecord, preservedLogins, scope, action, estimatedReclaimedBytes, cookiesDeleted, error, state}
//   boringClearSiteCookies(site, mode) -> {ok, refusedOffTheRecord, preservedLogins, scope, action, estimatedReclaimedBytes, cookiesDeleted, error, state}
class SiteRulesHandler : public content::WebUIMessageHandler {
 public:
  SiteRulesHandler();
  ~SiteRulesHandler() override;

  SiteRulesHandler(const SiteRulesHandler&) = delete;
  SiteRulesHandler& operator=(const SiteRulesHandler&) = delete;

  // content::WebUIMessageHandler:
  void RegisterMessages() override;
  void OnJavascriptAllowed() override;
  void OnJavascriptDisallowed() override;

 private:
  void HandleGet(const base::ListValue& args);
  void HandleSet(const base::ListValue& args);

  void HandleFolderSyncGetStatus(const base::ListValue& args);
  void HandleFolderSyncPickFolder(const base::ListValue& args);
  void HandleFolderSyncUnlock(const base::ListValue& args);
  void HandleFolderSyncSyncNow(const base::ListValue& args);
  void HandleFolderSyncRotatePassphrase(const base::ListValue& args);
  void HandleFolderSyncConfirmWipeOverride(const base::ListValue& args);
  void HandleFolderSyncLock(const base::ListValue& args);
  void HandleFolderSyncDisable(const base::ListValue& args);
  void HandleFolderSyncSetAutoSync(const base::ListValue& args);

  void HandleReadingComfortGetState(const base::ListValue& args);
  void HandleReadingComfortApplyPreset(const base::ListValue& args);
  void HandleReadingComfortReset(const base::ListValue& args);
  void HandleReadingComfortUpdate(const base::ListValue& args);

  void HandlePrivacyControlsGetState(const base::ListValue& args);
  void HandleSetWebRtcPolicy(const base::ListValue& args);
  void HandleSetDohProvider(const base::ListValue& args);
  void HandleResetDohProvider(const base::ListValue& args);
  void HandleAddFingerprintAllowlist(const base::ListValue& args);
  void HandleRemoveFingerprintAllowlist(const base::ListValue& args);
  void HandleAddLnaAllowlist(const base::ListValue& args);
  void HandleRemoveLnaAllowlist(const base::ListValue& args);

  void HandleGetExtensionInventory(const base::ListValue& args);

  void HandleSelfHostSyncGetStatus(const base::ListValue& args);
  void HandleSelfHostSyncSaveConfig(const base::ListValue& args);
  void HandleSelfHostSyncClearToken(const base::ListValue& args);
  void HandleSelfHostSyncTestConnection(const base::ListValue& args);
  void HandleSelfHostSyncPushVault(const base::ListValue& args);
  void HandleSelfHostSyncPullVault(const base::ListValue& args);

  void HandleGetShortcuts(const base::ListValue& args);
  void HandleSaveShortcut(const base::ListValue& args);
  void HandleResetShortcuts(const base::ListValue& args);

  void HandleGetReaderAppearance(const base::ListValue& args);
  void HandleSaveReaderAppearance(const base::ListValue& args);
  void HandleResetReaderAppearance(const base::ListValue& args);

  void HandleFamilySafeModeGetState(const base::ListValue& args);
  void HandleFamilySafeModeEnable(const base::ListValue& args);
  void HandleFamilySafeModeRevert(const base::ListValue& args);

  void HandleSafetyLogGetState(const base::ListValue& args);
  void HandleSafetyLogClear(const base::ListValue& args);
  void HandleSafetyLogExport(const base::ListValue& args);

  void HandleProfileBackupExport(const base::ListValue& args);
  void HandleProfileBackupPreview(const base::ListValue& args);
  void HandleProfileBackupRestore(const base::ListValue& args);
  void HandleSelfHostSyncConfigureAutoSync(const base::ListValue& args);
  void HandleSelfHostSyncResumeAutoSync(const base::ListValue& args);
  void HandleSelfHostSyncBuildPairingQr(const base::ListValue& args);

  void HandleGetPermissionsAudit(const base::ListValue& args);
  void HandleRevokeSitePermission(const base::ListValue& args);
  void HandleBulkRevokePermissions(const base::ListValue& args);

  void HandleGetStorageFootprint(const base::ListValue& args);
  void HandleCleanStorageBloat(const base::ListValue& args);
  void HandleClearSiteCookies(const base::ListValue& args);

  PrefService* GetPrefs();
  folder_copy::FolderSyncService* GetFolderSync();
  sync::SelfHostSyncClient* GetSelfHostSyncClient();
  void EnsureSyncSubscription();
  base::DictValue GetFolderSyncStatusDict();
  void OnFolderSyncChanged();
  void OnReadingComfortChanged();
  void OnPrivacyControlsChanged();
  void OnSyncFolderPicked(std::string callback_id, const base::FilePath& dir);
  void OnSyncActionDone(std::string callback_id,
                        folder_copy::SyncStatus status);
  void OnExtensionInventoryScanned(
      std::string callback_id,
      std::vector<InstalledExtensionRecord> records);
  void OnSelfHostTokenChecked(std::string callback_id, bool has_token);
  void OnSelfHostConfigSaved(std::string callback_id,
                             std::string normalized_url,
                             bool enabled,
                             bool saved_token,
                             std::string save_error);
  void OnSelfHostTokenCleared(std::string callback_id, bool cleared);
  void OnSelfHostSyncActionDone(std::string callback_id,
                                sync::SelfHostSyncResult result);
  void OnDictCallbackResult(std::string callback_id, base::DictValue result);
  void OnFamilySafeStateLoaded(std::string callback_id,
                               FamilySafeLoadResult loaded);
  void OnFamilySafeEnableLoaded(std::string callback_id,
                                base::FilePath profile_path,
                                FamilySafeLoadResult loaded);
  void OnFamilySafeEnableSaved(std::string callback_id,
                               FamilySafeModeSnapshot snapshot,
                               FamilySafeStoreStatus saved_status);
  void OnFamilySafeRevertLoaded(std::string callback_id,
                                base::FilePath profile_path,
                                FamilySafeLoadResult loaded);
  void OnFamilySafeRevertSaved(std::string callback_id,
                               size_t changed_prefs,
                               size_t skipped_managed,
                               FamilySafeModeSnapshot cleared_snapshot,
                               FamilySafeStoreStatus saved_status);

  std::unique_ptr<PrefChangeRegistrar> a11y_registrar_;
  std::unique_ptr<PrefChangeRegistrar> privacy_registrar_;
  std::unique_ptr<folder_copy::FolderPicker> sync_folder_picker_;
  std::unique_ptr<sync::SelfHostSyncClient> self_host_sync_client_;
  bool self_host_has_token_ = false;
  bool family_safe_busy_ = false;
  base::CallbackListSubscription sync_subscription_;
  base::WeakPtrFactory<SiteRulesHandler> weak_factory_{this};
};

}  // namespace boring

#endif  // COMPONENTS_BORING_PROTECTION_SITE_RULES_HANDLER_H_
