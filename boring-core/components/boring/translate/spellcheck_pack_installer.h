// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_SPELLCHECK_PACK_INSTALLER_H_
#define COMPONENTS_BORING_TRANSLATE_SPELLCHECK_PACK_INSTALLER_H_

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/sequence_checker.h"
#include "components/boring/translate/model_store.h"
#include "components/boring/translate/pack_downloader.h"

class PrefService;

namespace boring::translate {

// Subdirectory under chrome::DIR_USER_DATA where opt-in downloaded Hunspell
// .bdic packs are stored on Windows (matching SpellcheckHunspellDictionary's
// lookup order before falling back to shipped <DIR_MODULE>/Dictionaries).
inline constexpr base::FilePath::CharType kSpellcheckDictionariesSubdir[] =
    FILE_PATH_LITERAL("Dictionaries");

// Installs and removes opt-in multi-language Hunspell .bdic dictionary packs.
//
// Reuses PackDownloader's ECDSA P-256 signed packs.json pipeline, verifies
// BDic binary magic + header bounds + MD5 integrity (via hunspell::BDict) and
// SHA-256 checksum, writes atomically into the user-writable Dictionaries
// directory (<chrome::DIR_USER_DATA>/Dictionaries on Windows, where
// SpellcheckHunspellDictionary::OpenDictionaryFile checks first before falling
// back to shipped <chrome::DIR_APP_DICTIONARIES>), and updates
// spellcheck::prefs::kSpellCheckDictionaries (triggering
// SpellcheckService::OnSpellCheckDictionariesChanged()).
class SpellcheckPackInstaller {
 public:
  using InstallDoneCallback =
      base::OnceCallback<void(StoreError error, std::string locale)>;

  explicit SpellcheckPackInstaller(PackDownloader* downloader,
                                   PrefService* prefs = nullptr);
  ~SpellcheckPackInstaller();

  SpellcheckPackInstaller(const SpellcheckPackInstaller&) = delete;
  SpellcheckPackInstaller& operator=(const SpellcheckPackInstaller&) = delete;

  // Resolves the user-writable Hunspell dictionary directory under
  // |user_data_dir|: <user_data_dir>/Dictionaries (or empty if |user_data_dir|
  // is empty).
  static base::FilePath ResolveSpellcheckTargetDir(
      const base::FilePath& user_data_dir);

  // Pure validation helpers (zero network calls).
  static bool IsSafeBdicFileName(std::string_view file_name);
  static bool ValidateBdicBytes(std::span<const uint8_t> data);

  // Atomically installs verified .bdic bytes into |target_dir|/<file_name>.
  // Must be called on a MayBlock sequence.
  static StoreError InstallVerifiedBdicToDir(const SpellcheckPackSpec& spec,
                                             std::span<const uint8_t> bytes,
                                             const base::FilePath& target_dir);

  // Returns true if |target_dir|/<file_name> exists on disk and passes BDic
  // validation.
  static bool IsPackInstalledOnDisk(const SpellcheckPackSpec& spec,
                                    const base::FilePath& target_dir);

  // Pref helpers updating spellcheck::prefs::kSpellCheckDictionaries.
  static bool IsLocaleEnabledInPrefs(const PrefService* prefs,
                                     std::string_view locale);
  static bool EnableLocaleInPrefs(PrefService* prefs, std::string_view locale);
  static bool DisableLocaleInPrefs(PrefService* prefs, std::string_view locale);

  // Removes the .bdic file from |target_dir| (if present) and removes |locale|
  // from spellcheck::prefs::kSpellCheckDictionaries (preserving en-US if it is
  // the last remaining dictionary).
  static StoreError RemovePack(const SpellcheckPackSpec& spec,
                               const base::FilePath& target_dir,
                               PrefService* prefs);

  // Explicit user-click opt-in install: downloads the signed .bdic pack via
  // PackDownloader, verifies BDic magic + SHA-256, writes atomically to
  // |target_dir|, and adds |locale| to prefs::kSpellCheckDictionaries using
  // the guarded |prefs_| member (never capturing a raw PrefService pointer
  // across async callbacks).
  void InstallPack(std::string_view locale_or_lang,
                   const DownloadRequest& request,
                   const base::FilePath& target_dir,
                   PrefService* prefs,
                   InstallDoneCallback done_cb);

  // Updates the non-owning PrefService* used on install completion (ignored
  // once DetachPrefService() has marked profile teardown).
  void SetPrefService(PrefService* prefs);

  // Cancels any pending download/disk install callbacks (used during profile
  // shutdown so PrefService* is never touched after teardown starts).
  void CancelPending();

  // Called from TranslateRuntimeBinder::OnProfileWillBeDestroyed BEFORE
  // ProfileImpl::~ProfileImpl() frees PrefService: nulls |prefs_|, marks
  // teardown, and invalidates all pending async callbacks.
  void DetachPrefService();

  bool has_valid_prefs() const { return !profile_shutting_down_ && prefs_; }
  bool is_shutting_down() const { return profile_shutting_down_; }

 private:
  void OnPackBytesDownloaded(base::FilePath target_dir,
                             InstallDoneCallback done_cb,
                             StoreError error,
                             SpellcheckPackSpec spec,
                             std::vector<uint8_t> bytes);

  void OnPackInstalledToDisk(std::string locale,
                             InstallDoneCallback done_cb,
                             StoreError error);

  raw_ptr<PackDownloader> downloader_ = nullptr;
  raw_ptr<PrefService> prefs_ = nullptr;
  bool profile_shutting_down_ = false;
  SEQUENCE_CHECKER(sequence_checker_);
  base::WeakPtrFactory<SpellcheckPackInstaller> weak_factory_{this};
};

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_SPELLCHECK_PACK_INSTALLER_H_
