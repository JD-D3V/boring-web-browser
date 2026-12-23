// Copyright 2026 boring. BSD style license.

#include "components/boring/translate/spellcheck_pack_installer.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/location.h"
#include "base/strings/string_util.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/values.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/spellcheck/browser/pref_names.h"
#include "third_party/hunspell/google/bdict.h"

namespace boring::translate {

namespace {

constexpr size_t kMaxBdicFileBytes = 32 * 1024 * 1024;
constexpr uint8_t kBdicMagic[4] = {'B', 'D', 'i', 'c'};

}  // namespace

SpellcheckPackInstaller::SpellcheckPackInstaller(PackDownloader* downloader,
                                                 PrefService* prefs)
    : downloader_(downloader), prefs_(prefs) {}

SpellcheckPackInstaller::~SpellcheckPackInstaller() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  DetachPrefService();
}

void SpellcheckPackInstaller::SetPrefService(PrefService* prefs) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (profile_shutting_down_) {
    prefs_ = nullptr;
    return;
  }
  prefs_ = prefs;
}

void SpellcheckPackInstaller::CancelPending() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  weak_factory_.InvalidateWeakPtrs();
}

void SpellcheckPackInstaller::DetachPrefService() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  profile_shutting_down_ = true;
  prefs_ = nullptr;
  CancelPending();
}

// static
base::FilePath SpellcheckPackInstaller::ResolveSpellcheckTargetDir(
    const base::FilePath& user_data_dir) {
  if (user_data_dir.empty()) {
    return base::FilePath();
  }
  return user_data_dir.Append(kSpellcheckDictionariesSubdir);
}

// static
bool SpellcheckPackInstaller::IsSafeBdicFileName(std::string_view file_name) {
  if (file_name.size() < 7 || file_name.size() > 64 ||
      !file_name.ends_with(".bdic")) {
    return false;
  }
  if (file_name.find('/') != std::string_view::npos ||
      file_name.find('\\') != std::string_view::npos ||
      file_name.find("..") != std::string_view::npos) {
    return false;
  }
  return IsSafeModelRelativePath(file_name);
}

// static
bool SpellcheckPackInstaller::ValidateBdicBytes(std::span<const uint8_t> data) {
  if (data.size() <= sizeof(hunspell::BDict::Header) ||
      data.size() > kMaxBdicFileBytes) {
    return false;
  }
  if (data[0] != kBdicMagic[0] || data[1] != kBdicMagic[1] ||
      data[2] != kBdicMagic[2] || data[3] != kBdicMagic[3]) {
    return false;
  }
  return hunspell::BDict::Verify(
      base::span<const uint8_t>(data.data(), data.size()));
}

// static
StoreError SpellcheckPackInstaller::InstallVerifiedBdicToDir(
    const SpellcheckPackSpec& spec,
    std::span<const uint8_t> bytes,
    const base::FilePath& target_dir) {
  if (target_dir.empty() || !IsSafeBdicFileName(spec.file_name)) {
    return StoreError::kPathTraversal;
  }
  if (spec.size_bytes == 0 || bytes.size() != spec.size_bytes) {
    return StoreError::kSizeMismatch;
  }
  if (!IsValidSha256Hex(spec.sha256_hex)) {
    return StoreError::kChecksumInvalid;
  }
  if (!VerifySha256Hex(bytes, spec.sha256_hex)) {
    return StoreError::kChecksumMismatch;
  }
  if (!ValidateBdicBytes(bytes)) {
    return StoreError::kInvalidManifest;
  }
  if (!base::CreateDirectory(target_dir)) {
    return StoreError::kIoError;
  }

  const base::FilePath final_path = target_dir.AppendASCII(spec.file_name);
  const base::FilePath part_path = final_path.AddExtensionASCII(".part");
  if (!base::WriteFile(part_path,
                       base::span<const uint8_t>(bytes.data(), bytes.size()))) {
    base::DeleteFile(part_path);
    return StoreError::kIoError;
  }
  if (!base::ReplaceFile(part_path, final_path, nullptr)) {
    base::DeleteFile(part_path);
    return StoreError::kIoError;
  }
  return StoreError::kOk;
}

// static
bool SpellcheckPackInstaller::IsPackInstalledOnDisk(
    const SpellcheckPackSpec& spec,
    const base::FilePath& target_dir) {
  if (target_dir.empty() || !IsSafeBdicFileName(spec.file_name)) {
    return false;
  }
  const base::FilePath path = target_dir.AppendASCII(spec.file_name);
  std::string raw;
  if (!base::ReadFileToStringWithMaxSize(path, &raw, kMaxBdicFileBytes)) {
    return false;
  }
  const auto span = base::as_byte_span(raw);
  return ValidateBdicBytes(std::span<const uint8_t>(span.data(), span.size()));
}

// static
bool SpellcheckPackInstaller::IsLocaleEnabledInPrefs(
    const PrefService* prefs,
    std::string_view locale) {
  if (!prefs || locale.empty() ||
      !prefs->FindPreference(spellcheck::prefs::kSpellCheckDictionaries)) {
    return false;
  }
  const base::ListValue& list =
      prefs->GetList(spellcheck::prefs::kSpellCheckDictionaries);
  for (const base::Value& entry : list) {
    if (entry.is_string() &&
        base::EqualsCaseInsensitiveASCII(entry.GetString(), locale)) {
      return true;
    }
  }
  return false;
}

// static
bool SpellcheckPackInstaller::EnableLocaleInPrefs(PrefService* prefs,
                                                  std::string_view locale) {
  if (!prefs || locale.empty() ||
      !prefs->FindPreference(spellcheck::prefs::kSpellCheckDictionaries)) {
    return false;
  }
  if (IsLocaleEnabledInPrefs(prefs, locale)) {
    return true;
  }
  {
    ScopedListPrefUpdate update(prefs,
                                spellcheck::prefs::kSpellCheckDictionaries);
    update->Append(std::string(locale));
  }
  if (prefs->FindPreference(spellcheck::prefs::kSpellCheckEnable) &&
      !prefs->GetBoolean(spellcheck::prefs::kSpellCheckEnable)) {
    prefs->SetBoolean(spellcheck::prefs::kSpellCheckEnable, true);
  }
  return true;
}

// static
bool SpellcheckPackInstaller::DisableLocaleInPrefs(PrefService* prefs,
                                                   std::string_view locale) {
  if (!prefs || locale.empty() ||
      !prefs->FindPreference(spellcheck::prefs::kSpellCheckDictionaries)) {
    return false;
  }
  ScopedListPrefUpdate update(prefs,
                              spellcheck::prefs::kSpellCheckDictionaries);
  base::ListValue& list = update.Get();
  const size_t before = list.size();
  list.EraseIf([locale](const base::Value& v) {
    return v.is_string() &&
           base::EqualsCaseInsensitiveASCII(v.GetString(), locale);
  });
  return list.size() != before;
}

// static
StoreError SpellcheckPackInstaller::RemovePack(
    const SpellcheckPackSpec& spec,
    const base::FilePath& target_dir,
    PrefService* prefs) {
  if (!IsSafeBdicFileName(spec.file_name)) {
    return StoreError::kPathTraversal;
  }
  if (prefs) {
    DisableLocaleInPrefs(prefs, spec.locale);
  }
  if (!target_dir.empty()) {
    const base::FilePath path = target_dir.AppendASCII(spec.file_name);
    if (base::PathExists(path) && !base::DeleteFile(path)) {
      return StoreError::kIoError;
    }
  }
  return StoreError::kOk;
}

void SpellcheckPackInstaller::InstallPack(std::string_view locale_or_lang,
                                          const DownloadRequest& request,
                                          const base::FilePath& target_dir,
                                          PrefService* prefs,
                                          InstallDoneCallback done_cb) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);

  if (profile_shutting_down_) {
    std::move(done_cb).Run(StoreError::kDownloadFailed,
                           std::string(locale_or_lang));
    return;
  }
  // Strictly require explicit user click + confirmed gesture.
  if (request.trigger != DownloadTrigger::kExplicitUserRequest ||
      !request.user_gesture_confirmed) {
    std::move(done_cb).Run(StoreError::kDownloadRequiresExplicitUserRequest,
                           std::string(locale_or_lang));
    return;
  }
  if (!downloader_ || target_dir.empty() || locale_or_lang.empty()) {
    std::move(done_cb).Run(StoreError::kInvalidConfig,
                           std::string(locale_or_lang));
    return;
  }

  if (prefs) {
    prefs_ = prefs;
  }

  downloader_->DownloadSpellcheckPack(
      locale_or_lang, request,
      base::BindOnce(&SpellcheckPackInstaller::OnPackBytesDownloaded,
                     weak_factory_.GetWeakPtr(), target_dir,
                     std::move(done_cb)));
}

void SpellcheckPackInstaller::OnPackBytesDownloaded(
    base::FilePath target_dir,
    InstallDoneCallback done_cb,
    StoreError error,
    SpellcheckPackSpec spec,
    std::vector<uint8_t> bytes) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (profile_shutting_down_) {
    std::move(done_cb).Run(StoreError::kDownloadFailed, spec.locale);
    return;
  }
  if (error != StoreError::kOk) {
    std::move(done_cb).Run(error, spec.locale);
    return;
  }
  const std::string locale = spec.locale;
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
      base::BindOnce(
          [](SpellcheckPackSpec s, std::vector<uint8_t> b,
             base::FilePath dir) -> StoreError {
            return SpellcheckPackInstaller::InstallVerifiedBdicToDir(s, b, dir);
          },
          std::move(spec), std::move(bytes), std::move(target_dir)),
      base::BindOnce(&SpellcheckPackInstaller::OnPackInstalledToDisk,
                     weak_factory_.GetWeakPtr(), locale, std::move(done_cb)));
}

void SpellcheckPackInstaller::OnPackInstalledToDisk(std::string locale,
                                                    InstallDoneCallback done_cb,
                                                    StoreError error) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (error == StoreError::kOk && !profile_shutting_down_ && prefs_) {
    EnableLocaleInPrefs(prefs_.get(), locale);
  }
  std::move(done_cb).Run(error, std::move(locale));
}

}  // namespace boring::translate
