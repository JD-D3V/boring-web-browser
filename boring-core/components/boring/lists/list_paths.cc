// Copyright 2026 boring. BSD style license.

#include "components/boring/lists/list_paths.h"

#include <algorithm>
#include <utility>

#include "base/base_paths.h"
#include "base/command_line.h"
#include "base/files/file.h"
#include "base/files/file_util.h"
#include "base/json/json_reader.h"
#include "base/notreached.h"
#include "base/path_service.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/time/time.h"
#include "base/values.h"
#include "build/build_config.h"
#include "components/boring/lists/list_versions.h"
#include "crypto/sha2.h"

namespace boring {

namespace {

// Lists sit in a folder called boring, both next to the browser and in
// the per machine folder.
constexpr base::FilePath::CharType kListDir[] = FILE_PATH_LITERAL("boring");
constexpr base::FilePath::CharType kDownloadDir[] = FILE_PATH_LITERAL("lists");
constexpr base::FilePath::CharType kRegionalDir[] =
    FILE_PATH_LITERAL("regional");
constexpr base::FilePath::CharType kScriptletsSubdir[] =
    FILE_PATH_LITERAL("scriptlets");
constexpr base::FilePath::CharType kScriptletMarkerName[] =
    FILE_PATH_LITERAL("verified-marker");
constexpr char kRegionalPath[] = "regional/";

// Keep downloaded lists somewhere else. The smoke test points
// this at a temporary folder so a test run never touches the
// lists the person on this machine is actually browsing with.
constexpr char kListDirSwitch[] = "boring-list-dir";

constexpr char kFiltersFile[] = "easylist.txt";
constexpr char kScamFile[] = "scamlist.txt";
constexpr char kUboFile[] = "ubo.txt";
constexpr char kCookiesFile[] = "cookies.txt";
constexpr char kResourcesFile[] = "resources.json";
constexpr char kAggressiveUboFile[] = "aggressive-ubo.txt";
constexpr char kAggressiveFanboyFile[] = "aggressive-fanboy.txt";
constexpr char kRegionalIndexFile[] = "index.json";

// Beside the shipped lists: what each one was made from and, under
// "version", the day. The tools that stage the lists write it in the same
// step (tools/get_filterlists.py, get_scamlist.py), and check_package.py
// refuses a package where a list has no version or another file's.
constexpr char kSourcesFile[] = "sources.json";

// A file whose timestamp is when the updater last looked and whose
// contents are what it has. One plain file rather than a state format, so
// there is nothing that can drift out of step with the lists.
constexpr base::FilePath::CharType kMarkerFile[] =
    FILE_PATH_LITERAL("last-check");

// How regional files are named in a list update manifest.
constexpr std::string_view kRegionalBundlePrefix = "regional-";
constexpr std::string_view kRegionalBundleSuffix = ".txt";
constexpr char kRegionalIndexBundleName[] = "regional-index.json";

// The index is about a kilobyte. This is what we refuse to read, not
// what we expect.
constexpr size_t kMaxRegionalIndexBytes = 64 * 1024;
// About 12 kilobytes, and well under one.
constexpr size_t kMaxSourcesBytes = 1024 * 1024;
constexpr size_t kMaxMarkerBytes = 64 * 1024;
constexpr size_t kMaxRegionalIdLength = 32;

// The folder the shipped lists are in, beside the browser.
base::FilePath ShippedDir() {
  base::FilePath dir;
  if (!base::PathService::Get(base::DIR_MODULE, &dir)) {
    return base::FilePath();
  }
  return dir.Append(kListDir);
}

int Today() {
  return ListDayNumber(base::Time::Now().InMillisecondsSinceUnixEpoch() / 1000);
}

// What sources.json says about each shipped list, by its path below the
// lists folder with forward slashes. Empty when the file is missing or
// cannot be read, and the lists then go by their file times.
base::DictValue ReadShippedSources() {
  const base::FilePath dir = ShippedDir();
  std::string text;
  if (dir.empty() ||
      !base::ReadFileToStringWithMaxSize(dir.AppendASCII(kSourcesFile), &text,
                                         kMaxSourcesBytes)) {
    return base::DictValue();
  }
  // Strict JSON: we write this file.
  std::optional<base::DictValue> parsed =
      base::JSONReader::ReadDict(text, base::JSON_PARSE_RFC);
  base::DictValue* lists = parsed ? parsed->FindDict("lists") : nullptr;
  return lists ? std::move(*lists) : base::DictValue();
}

// The version one of those entries gives, when it can be a real one. A
// number from a build machine with a wrong clock must not hold back every
// update there will ever be.
std::optional<int> VersionOf(const base::DictValue* entry, int today) {
  const std::optional<int> version =
      entry ? entry->FindInt("version") : std::nullopt;
  return version && IsRealListVersion(*version, today) ? version : std::nullopt;
}

// The name in a list update manifest of the list at this path below the
// lists folder. See GetDownloadTarget().
std::string BundleName(std::string_view relative) {
  std::string name(relative);
  std::ranges::replace(name, '/', '-');
  return name;
}

// Which copy to read of the list at this path below the lists folder, in
// either place, with forward slashes. See GetListPath().
base::FilePath CopyToUse(std::string_view relative) {
  const base::FilePath shipped_dir = ShippedDir();
  const base::FilePath downloaded_dir = GetDownloadedListDir();
  const base::FilePath shipped =
      shipped_dir.empty()
          ? base::FilePath()
          : shipped_dir.AppendASCII(relative).NormalizePathSeparators();
  const base::FilePath downloaded =
      downloaded_dir.empty()
          ? base::FilePath()
          : downloaded_dir.AppendASCII(relative).NormalizePathSeparators();
  const base::Time shipped_at = GetWrittenAt(shipped);
  const base::Time downloaded_at = GetWrittenAt(downloaded);
  if (downloaded_at.is_null()) {
    return shipped_at.is_null() ? base::FilePath() : shipped;
  }
  if (shipped_at.is_null()) {
    return downloaded;
  }
  const base::DictValue sources = ReadShippedSources();
  const bool use_downloaded = UseDownloadedCopy(
      {.exists = true,
       .written = shipped_at.ToDeltaSinceWindowsEpoch().InMicroseconds(),
       .version = VersionOf(sources.FindDict(relative), Today())},
      {.exists = true,
       .written = downloaded_at.ToDeltaSinceWindowsEpoch().InMicroseconds(),
       .version =
           DownloadedListVersion(ReadListMarker(), BundleName(relative))});
  return use_downloaded ? downloaded : shipped;
}

}  // namespace

base::Time GetWrittenAt(const base::FilePath& path) {
  base::File::Info info;
  if (path.empty() || !base::GetFileInfo(path, &info)) {
    return base::Time();
  }
  return info.last_modified;
}

const char* ListFileName(ListKind kind) {
  switch (kind) {
    case ListKind::kFilters:
      return kFiltersFile;
    case ListKind::kScam:
      return kScamFile;
    case ListKind::kUbo:
      return kUboFile;
    case ListKind::kCookies:
      return kCookiesFile;
    case ListKind::kResources:
      return kResourcesFile;
    case ListKind::kAggressiveUbo:
      return kAggressiveUboFile;
    case ListKind::kAggressiveFanboy:
      return kAggressiveFanboyFile;
  }
  NOTREACHED();
}

std::optional<ListKind> ListKindFromName(std::string_view name) {
  for (ListKind kind : kAllListKinds) {
    if (name == ListFileName(kind)) {
      return kind;
    }
  }
  return std::nullopt;
}

base::FilePath GetShippedListPath(ListKind kind) {
  const base::FilePath dir = ShippedDir();
  return dir.empty() ? base::FilePath() : dir.AppendASCII(ListFileName(kind));
}

base::FilePath GetDownloadedListDir() {
  const base::CommandLine* command_line =
      base::CommandLine::ForCurrentProcess();
  if (command_line->HasSwitch(kListDirSwitch)) {
    return command_line->GetSwitchValuePath(kListDirSwitch);
  }
#if BUILDFLAG(IS_WIN)
  base::FilePath dir;
  // Local rather than roaming. These files are large and can always be
  // fetched again, so they have no business being copied around a
  // domain with someone's roaming profile.
  if (!base::PathService::Get(base::DIR_LOCAL_APP_DATA, &dir)) {
    return base::FilePath();
  }
  return dir.Append(kListDir).Append(kDownloadDir);
#else
  // Windows is the only platform we build today. Returning nothing
  // leaves the browser on its shipped lists, which is better than
  // guessing at a folder nobody has tested.
  return base::FilePath();
#endif
}

base::FilePath GetDownloadedListPath(ListKind kind) {
  const base::FilePath dir = GetDownloadedListDir();
  return dir.empty() ? base::FilePath() : dir.AppendASCII(ListFileName(kind));
}

base::FilePath GetListPath(ListKind kind) {
  return CopyToUse(ListFileName(kind));
}

int GetShippedListVersion() {
  const int today = Today();
  int newest = 0;
  for (const auto [relative, entry] : ReadShippedSources()) {
    if (GetDownloadTarget(BundleName(relative))) {
      newest =
          std::max(newest, VersionOf(entry.GetIfDict(), today).value_or(0));
    }
  }
  return newest;
}

base::Time GetListMadeAt(const base::FilePath& path, base::Time written) {
  const base::FilePath shipped_dir = ShippedDir();
  base::FilePath relative;
  if (written.is_null() || shipped_dir.empty() ||
      !shipped_dir.AppendRelativePath(path, &relative)) {
    return written;
  }
  const base::DictValue sources = ReadShippedSources();
  const int today = Today();
  return base::Time::UnixEpoch() +
         base::Seconds(ShippedListMadeAt(
             (written - base::Time::UnixEpoch()).InSeconds(),
             VersionOf(sources.FindDict(relative.NormalizePathSeparatorsTo('/')
                                            .MaybeAsASCII()),
                       today),
             today));
}

base::Time GetListFreshAt(ListKind kind) {
  const base::FilePath shipped = GetShippedListPath(kind);
  const base::Time shipped_at = GetWrittenAt(shipped);
  return std::max({shipped_at, GetListMadeAt(shipped, shipped_at),
                   GetWrittenAt(GetDownloadedListPath(kind))});
}

base::FilePath GetListMarkerPath() {
  const base::FilePath dir = GetDownloadedListDir();
  return dir.empty() ? base::FilePath() : dir.Append(kMarkerFile);
}

std::string ReadListMarker() {
  std::string text;
  const base::FilePath path = GetListMarkerPath();
  if (path.empty() ||
      !base::ReadFileToStringWithMaxSize(path, &text, kMaxMarkerBytes)) {
    return std::string();
  }
  return text;
}

bool IsValidRegionalListId(std::string_view id) {
  if (id.empty() || id.size() > kMaxRegionalIdLength || id.front() == '-') {
    return false;
  }
  for (char c : id) {
    if (!base::IsAsciiLower(c) && !base::IsAsciiDigit(c) && c != '-') {
      return false;
    }
  }
  return true;
}

base::FilePath GetRegionalListPath(std::string_view id) {
  if (!IsValidRegionalListId(id)) {
    return base::FilePath();
  }
  return CopyToUse(base::StrCat({kRegionalPath, id, ".txt"}));
}

base::FilePath GetRegionalIndexPath() {
  return CopyToUse(base::StrCat({kRegionalPath, kRegionalIndexFile}));
}

std::optional<base::FilePath> GetDownloadTarget(std::string_view name) {
  if (const std::optional<ListKind> kind = ListKindFromName(name)) {
    if (*kind == ListKind::kResources) {
      return std::nullopt;
    }
    return base::FilePath().AppendASCII(name);
  }
  if (name == kRegionalIndexBundleName) {
    return base::FilePath(kRegionalDir).AppendASCII(kRegionalIndexFile);
  }
  if (name.starts_with(kRegionalBundlePrefix) &&
      name.ends_with(kRegionalBundleSuffix)) {
    const std::string_view id =
        name.substr(kRegionalBundlePrefix.size(),
                    name.size() - kRegionalBundlePrefix.size() -
                        kRegionalBundleSuffix.size());
    if (IsValidRegionalListId(id)) {
      return base::FilePath(kRegionalDir)
          .AppendASCII(base::StrCat({id, kRegionalBundleSuffix}));
    }
  }
  return std::nullopt;
}

RegionalListInfo::RegionalListInfo() = default;
RegionalListInfo::RegionalListInfo(const RegionalListInfo&) = default;
RegionalListInfo& RegionalListInfo::operator=(const RegionalListInfo&) =
    default;
RegionalListInfo::~RegionalListInfo() = default;

std::vector<RegionalListInfo> ReadRegionalIndex() {
  std::vector<RegionalListInfo> lists;
  const base::FilePath path = GetRegionalIndexPath();
  std::string text;
  if (path.empty() ||
      !base::ReadFileToStringWithMaxSize(path, &text, kMaxRegionalIndexBytes)) {
    return lists;
  }
  // Strict JSON: tools/get_filterlists.py writes this file.
  const std::optional<base::ListValue> parsed =
      base::JSONReader::ReadList(text, base::JSON_PARSE_RFC);
  if (!parsed) {
    return lists;
  }
  for (const base::Value& item : *parsed) {
    const base::DictValue* entry = item.GetIfDict();
    if (!entry) {
      continue;
    }
    const std::string* id = entry->FindString("id");
    const std::string* title = entry->FindString("title");
    if (!id || !title || title->empty() || !IsValidRegionalListId(*id)) {
      continue;
    }
    RegionalListInfo info;
    info.id = *id;
    info.title = *title;
    if (const base::ListValue* locales = entry->FindList("locales")) {
      for (const base::Value& locale : *locales) {
        if (locale.is_string()) {
          info.locales.push_back(locale.GetString());
        }
      }
    }
    lists.push_back(std::move(info));
  }
  return lists;
}

base::FilePath GetDownloadedScriptletsDir() {
  const base::FilePath dir = GetDownloadedListDir();
  return dir.empty() ? base::FilePath() : dir.Append(kScriptletsSubdir);
}

base::FilePath GetDownloadedScriptletPath() {
  const base::FilePath dir = GetDownloadedScriptletsDir();
  return dir.empty() ? base::FilePath() : dir.AppendASCII(kResourcesFile);
}

base::FilePath GetScriptletMarkerPath() {
  const base::FilePath dir = GetDownloadedScriptletsDir();
  return dir.empty() ? base::FilePath() : dir.Append(kScriptletMarkerName);
}

std::string ReadScriptletMarker() {
  std::string text;
  const base::FilePath path = GetScriptletMarkerPath();
  if (path.empty() ||
      !base::ReadFileToStringWithMaxSize(path, &text, kMaxMarkerBytes)) {
    return std::string();
  }
  return text;
}

int GetShippedScriptletVersion() {
  const int today = Today();
  int floor_version = GetShippedListVersion();
  const base::DictValue sources = ReadShippedSources();
  const base::DictValue* entry = sources.FindDict(kResourcesFile);
  if (!entry) {
    return floor_version;
  }
  if (const std::optional<int> explicit_version = VersionOf(entry, today)) {
    floor_version = std::max(floor_version, *explicit_version);
  }
  if (const std::string* fetched = entry->FindString("fetched")) {
    base::Time fetched_time;
    if (base::Time::FromString(fetched->c_str(), &fetched_time) &&
        !fetched_time.is_null()) {
      const int fetched_day = ListDayNumber(
          fetched_time.InMillisecondsSinceUnixEpoch() / 1000);
      if (IsRealListVersion(fetched_day, today)) {
        floor_version = std::max(floor_version, fetched_day);
      }
    }
  }
  return floor_version;
}

std::string GetShippedScriptletTag() {
  const base::DictValue sources = ReadShippedSources();
  const base::DictValue* entry = sources.FindDict(kResourcesFile);
  const base::ListValue* list = entry ? entry->FindList("sources") : nullptr;
  if (!list || list->empty()) {
    return std::string();
  }
  const base::DictValue* first = (*list)[0].GetIfDict();
  const std::string* tag = first ? first->FindString("tag") : nullptr;
  return tag ? *tag : std::string();
}

base::FilePath GetVerifiedScriptletPath() {
  const base::FilePath path = GetDownloadedScriptletPath();
  if (path.empty()) {
    return base::FilePath();
  }
  const std::string marker = ReadScriptletMarker();
  if (marker.empty() || MarkerValue(marker, "verified") != "1") {
    return base::FilePath();
  }
  int version = 0;
  if (!base::StringToInt(MarkerValue(marker, kMarkerVersionKey), &version)) {
    return base::FilePath();
  }
  const int today = Today();
  if (!IsRealListVersion(version, today) ||
      version <= GetShippedScriptletVersion()) {
    return base::FilePath();
  }
  int64_t expected_size = 0;
  if (!base::StringToInt64(MarkerValue(marker, "size"), &expected_size) ||
      expected_size <= 0 ||
      static_cast<size_t>(expected_size) > kMaxScriptletBytes) {
    return base::FilePath();
  }
  const std::string expected_sha256 =
      base::ToLowerASCII(MarkerValue(marker, "sha256"));
  if (expected_sha256.size() != 64) {
    return base::FilePath();
  }
  std::string body;
  if (!base::ReadFileToStringWithMaxSize(path, &body, kMaxScriptletBytes)) {
    return base::FilePath();
  }
  if (static_cast<int64_t>(body.size()) != expected_size) {
    return base::FilePath();
  }
  const std::string actual_sha256 =
      base::HexEncodeLower(crypto::SHA256HashString(body));
  if (actual_sha256 != expected_sha256) {
    return base::FilePath();
  }
  return path;
}

}  // namespace boring
