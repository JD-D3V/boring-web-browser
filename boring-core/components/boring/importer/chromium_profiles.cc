// Copyright 2026 boring. BSD style license.

#include "components/boring/importer/chromium_profiles.h"

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/base_paths.h"
#include "base/command_line.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/json/json_reader.h"
#include "base/path_service.h"
#include "base/strings/utf_string_conversions.h"
#include "base/threading/scoped_blocking_call.h"
#include "base/values.h"
#include "build/build_config.h"
#include "components/boring/importer/chromium_profile_rules.h"
#include "components/user_data_importer/common/importer_type.h"

namespace boring {

namespace {

static_assert(kImportItemNone == user_data_importer::NONE);
static_assert(kImportItemHistory == user_data_importer::HISTORY);
static_assert(kImportItemFavorites == user_data_importer::FAVORITES);
static_assert(kImportItemSearchEngines == user_data_importer::SEARCH_ENGINES);
static_assert((kImportItemAllowedMask & user_data_importer::PASSWORDS) == 0);
static_assert((kImportItemAllowedMask & user_data_importer::COOKIES) == 0);
static_assert((kImportItemAllowedMask &
               user_data_importer::AUTOFILL_FORM_DATA) == 0);

// Local State is a few kilobytes. Anything past this is not one.
constexpr size_t kMaxLocalStateSize = 16 * 1024 * 1024;

base::FilePath UserDataDir(const BrowserSourceSpec& source) {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (command_line->HasSwitch(source.dir_switch)) {
    return command_line->GetSwitchValuePath(source.dir_switch);
  }
#if BUILDFLAG(IS_WIN)
  const int base_key = source.root == BrowserAppDataRoot::kRoaming
                           ? base::DIR_ROAMING_APP_DATA
                           : base::DIR_LOCAL_APP_DATA;
  base::FilePath app_data;
  if (!base::PathService::Get(base_key, &app_data)) {
    return base::FilePath();
  }
  return app_data.Append(base::FilePath::FromUTF8Unsafe(source.relative_path));
#else
  // Windows is the only platform we build.
  return base::FilePath();
#endif
}

class ChromiumProfileFs final : public ProfileFs {
 public:
  bool DirectoryExists(std::string_view path) const override {
    return base::DirectoryExists(base::FilePath::FromUTF8Unsafe(path));
  }

  bool PathExists(std::string_view path) const override {
    return base::PathExists(base::FilePath::FromUTF8Unsafe(path));
  }

  std::vector<LocalStateProfileEntry> ReadLocalStateProfiles(
      std::string_view user_data_dir) const override {
    std::vector<LocalStateProfileEntry> entries;
    const base::FilePath dir = base::FilePath::FromUTF8Unsafe(user_data_dir);
    std::string json;
    if (!base::ReadFileToStringWithMaxSize(
            dir.Append(FILE_PATH_LITERAL("Local State")), &json,
            kMaxLocalStateSize)) {
      return entries;
    }
    std::optional<base::DictValue> local_state =
        base::JSONReader::ReadDict(json, base::JSON_PARSE_RFC);
    const base::DictValue* info_cache =
        local_state ? local_state->FindDictByDottedPath("profile.info_cache")
                    : nullptr;
    if (!info_cache) {
      return entries;
    }
    for (const auto [key, value] : *info_cache) {
      // Defense in depth alongside IsSafeProfileFolderName: confirm Chromium's
      // own path parser also treats the key as a single path component.
      const base::FilePath name = base::FilePath::FromUTF8Unsafe(key);
      if (name.empty() || name.BaseName() != name ||
          name.value() == FILE_PATH_LITERAL(".") ||
          name.value() == FILE_PATH_LITERAL("..")) {
        continue;
      }
      const std::string* display =
          value.is_dict() ? value.GetDict().FindString("name") : nullptr;
      LocalStateProfileEntry entry;
      entry.folder_key = key;
      if (display) {
        entry.display_name = *display;
      }
      entries.push_back(std::move(entry));
    }
    return entries;
  }
};

}  // namespace

void DetectChromiumProfiles(
    std::vector<user_data_importer::SourceProfile>* profiles) {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  if (!profiles) {
    return;
  }
  std::vector<std::pair<const BrowserSourceSpec*, std::string>> source_dirs;
  const auto sources = KnownBrowserSources();
  source_dirs.reserve(sources.size());
  for (const BrowserSourceSpec& source : sources) {
    const base::FilePath dir = UserDataDir(source);
    source_dirs.emplace_back(&source, dir.AsUTF8Unsafe());
  }

  ChromiumProfileFs fs;
  const std::vector<DiscoveredProfile> discovered =
      DiscoverAllProfiles(source_dirs, fs);
  for (const DiscoveredProfile& found : discovered) {
    const uint16_t safe_items =
        found.services_supported & kImportItemAllowedMask;
    if (safe_items == user_data_importer::NONE) {
      continue;
    }
    user_data_importer::SourceProfile profile;
    profile.importer_name = base::UTF8ToUTF16(found.importer_name);
#if BUILDFLAG(IS_WIN)
    profile.importer_type = user_data_importer::TYPE_CHROMIUM;
#endif
    profile.source_path = base::FilePath::FromUTF8Unsafe(found.source_path);
    profile.services_supported = safe_items;
    profile.profile = base::UTF8ToUTF16(found.profile_label);
    profiles->push_back(std::move(profile));
  }
}

bool HasChromiumProfiles() {
  std::vector<user_data_importer::SourceProfile> profiles;
  DetectChromiumProfiles(&profiles);
  return !profiles.empty();
}

}  // namespace boring
