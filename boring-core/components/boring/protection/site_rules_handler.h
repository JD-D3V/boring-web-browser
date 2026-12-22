// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PROTECTION_SITE_RULES_HANDLER_H_
#define COMPONENTS_BORING_PROTECTION_SITE_RULES_HANDLER_H_

#include <memory>
#include <string>

#include "base/callback_list.h"
#include "base/files/file_path.h"
#include "base/memory/weak_ptr.h"
#include "base/values.h"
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

  PrefService* GetPrefs();
  folder_copy::FolderSyncService* GetFolderSync();
  void EnsureSyncSubscription();
  base::DictValue GetFolderSyncStatusDict();
  void OnFolderSyncChanged();
  void OnReadingComfortChanged();
  void OnSyncFolderPicked(std::string callback_id, const base::FilePath& dir);
  void OnSyncActionDone(std::string callback_id,
                        folder_copy::SyncStatus status);

  std::unique_ptr<PrefChangeRegistrar> a11y_registrar_;
  std::unique_ptr<folder_copy::FolderPicker> sync_folder_picker_;
  base::CallbackListSubscription sync_subscription_;
  base::WeakPtrFactory<SiteRulesHandler> weak_factory_{this};
};

}  // namespace boring

#endif  // COMPONENTS_BORING_PROTECTION_SITE_RULES_HANDLER_H_
