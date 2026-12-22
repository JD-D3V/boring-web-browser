// Copyright 2026 boring. BSD style license.

#include "components/boring/importer/firefox_profile_discovery.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/importer/chromium_profile_rules.h"

#if !defined(BORING_IMPORTER_STANDALONE)
#include "base/base_paths.h"
#include "base/command_line.h"
#include "base/files/file_enumerator.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/path_service.h"
#include "base/threading/scoped_blocking_call.h"
#include "build/build_config.h"
#endif

namespace boring {

namespace {

constexpr size_t kMaxRelativePathLength = 512;
constexpr size_t kMaxAbsolutePathLength = 1024;
constexpr size_t kMaxPathSegments = 32;

struct RawProfileSection {
  std::string section_name;
  int section_index = std::numeric_limits<int>::max();
  std::string name;
  std::string path;
  std::string is_relative;
  bool is_default = false;
};

bool IsAsciiSpace(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAscii(std::string_view s) {
  size_t start = 0;
  while (start < s.size() &&
         IsAsciiSpace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  size_t end = s.size();
  while (end > start &&
         IsAsciiSpace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

bool StartsWithAsciiCaseInsensitive(std::string_view value,
                                    std::string_view prefix) {
  if (value.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    const unsigned char a = static_cast<unsigned char>(value[i]);
    const unsigned char b = static_cast<unsigned char>(prefix[i]);
    if (std::tolower(a) != std::tolower(b)) {
      return false;
    }
  }
  return true;
}

bool HasControlChars(std::string_view value) {
  for (unsigned char c : value) {
    if (c < 0x20 || c == 0x7f) {
      return true;
    }
  }
  return false;
}

char PathSeparatorFor(std::string_view base) {
  const bool has_backslash = base.find('\\') != std::string_view::npos;
  const bool has_slash = base.find('/') != std::string_view::npos;
  return (!has_backslash && has_slash) ? '/' : '\\';
}

std::string JoinMultiSegmentPath(std::string_view base,
                                 std::string_view rel_path) {
  std::string out(base);
  size_t pos = 0;
  while (pos < rel_path.size()) {
    const size_t next = rel_path.find_first_of("/\\", pos);
    const std::string_view seg =
        next == std::string_view::npos ? rel_path.substr(pos)
                                       : rel_path.substr(pos, next - pos);
    if (!seg.empty()) {
      out = JoinProfilePath(out, seg);
    }
    if (next == std::string_view::npos) {
      break;
    }
    pos = next + 1;
  }
  return out;
}

std::string NormalizeAbsoluteSeparators(std::string_view abs_path) {
  std::string out(abs_path);
  const bool windows_drive =
      out.size() >= 3 && std::isalpha(static_cast<unsigned char>(out[0])) &&
      out[1] == ':' && (out[2] == '\\' || out[2] == '/');
  if (windows_drive) {
    std::replace(out.begin(), out.end(), '/', '\\');
  }
  while (out.size() > 1 && (out.back() == '\\' || out.back() == '/')) {
    if (windows_drive && out.size() == 3) {
      break;
    }
    out.pop_back();
  }
  return out;
}

std::string ExtractBasename(std::string_view path) {
  std::string_view trimmed = path;
  while (!trimmed.empty() &&
         (trimmed.back() == '\\' || trimmed.back() == '/')) {
    trimmed.remove_suffix(1);
  }
  const size_t sep = trimmed.find_last_of("/\\");
  if (sep == std::string_view::npos) {
    return std::string(trimmed);
  }
  return std::string(trimmed.substr(sep + 1));
}

std::string FormatFirefoxProfileName(std::string_view raw_name,
                                     std::string_view fallback) {
  std::string replaced(raw_name);
  std::replace(replaced.begin(), replaced.end(), '-', ' ');
  return CleanProfileLabel(replaced, fallback);
}

bool TryParseProfileSectionIndex(std::string_view section, int* index_out) {
  static constexpr std::string_view kPrefix = "Profile";
  if (section.size() <= kPrefix.size() ||
      section.compare(0, kPrefix.size(), kPrefix) != 0) {
    return false;
  }
  const std::string_view suffix = section.substr(kPrefix.size());
  if (suffix.empty()) {
    return false;
  }
  int parsed = -1;
  const auto [ptr, ec] =
      std::from_chars(suffix.data(), suffix.data() + suffix.size(), parsed);
  if (ec == std::errc() && ptr == suffix.data() + suffix.size() &&
      parsed >= 0) {
    *index_out = parsed;
    return true;
  }
  *index_out = std::numeric_limits<int>::max() - 1;
  return true;
}

void DisambiguateFirefoxLabels(std::vector<FirefoxProfileCandidate>* profiles) {
  if (!profiles || profiles->size() <= 1) {
    return;
  }
  std::map<std::string, size_t> counts;
  for (const FirefoxProfileCandidate& item : *profiles) {
    if (!item.profile_name.empty()) {
      ++counts[item.profile_name];
    }
  }
  for (FirefoxProfileCandidate& item : *profiles) {
    if (item.profile_name.empty() || counts[item.profile_name] <= 1) {
      continue;
    }
    if (item.is_store_package) {
      item.profile_name += " (Microsoft Store)";
    } else if (!item.folder_name.empty()) {
      item.profile_name += " (" + item.folder_name + ")";
    }
  }
}

#if !defined(BORING_IMPORTER_STANDALONE)
constexpr char kFirefoxRoamingDirSwitch[] = "boring-import-firefox-roaming-dir";
constexpr char kFirefoxLocalDirSwitch[] = "boring-import-firefox-local-dir";

class ChromiumFirefoxDiscoveryFs final : public FirefoxDiscoveryFs {
 public:
  bool DirectoryExists(std::string_view path) const override {
    return base::DirectoryExists(base::FilePath::FromUTF8Unsafe(path));
  }

  bool FileExists(std::string_view path) const override {
    const base::FilePath fp = base::FilePath::FromUTF8Unsafe(path);
    return base::PathExists(fp) && !base::DirectoryExists(fp);
  }

  bool ReadTextFile(std::string_view path,
                    size_t max_bytes,
                    std::string* out) const override {
    if (!out) {
      return false;
    }
    return base::ReadFileToStringWithMaxSize(
        base::FilePath::FromUTF8Unsafe(path), out, max_bytes);
  }

  std::vector<std::string> ListSubdirectories(
      std::string_view dir) const override {
    std::vector<std::string> results;
    const base::FilePath root = base::FilePath::FromUTF8Unsafe(dir);
    if (!base::DirectoryExists(root)) {
      return results;
    }
    base::FileEnumerator enumerator(root, /*recursive=*/false,
                                    base::FileEnumerator::DIRECTORIES);
    for (base::FilePath entry = enumerator.Next(); !entry.empty();
         entry = enumerator.Next()) {
      results.push_back(entry.BaseName().AsUTF8Unsafe());
    }
    return results;
  }
};

std::string ResolveDirOrSwitch(const char* dir_switch, int path_service_key) {
  const base::CommandLine* cmd = base::CommandLine::ForCurrentProcess();
  if (cmd && cmd->HasSwitch(dir_switch)) {
    return cmd->GetSwitchValuePath(dir_switch).AsUTF8Unsafe();
  }
#if BUILDFLAG(IS_WIN)
  base::FilePath dir;
  if (!base::PathService::Get(path_service_key, &dir)) {
    return std::string();
  }
  return dir.AsUTF8Unsafe();
#else
  return std::string();
#endif
}
#endif

}  // namespace

bool IsSafeFirefoxRelativePath(std::string_view rel_path) {
  if (rel_path.empty() || rel_path.size() > kMaxRelativePathLength ||
      HasControlChars(rel_path)) {
    return false;
  }
  // Reject leading separators and Windows drive/stream colons.
  if (rel_path.front() == '/' || rel_path.front() == '\\' ||
      rel_path.find(':') != std::string_view::npos) {
    return false;
  }

  // Strip a single trailing separator if present.
  std::string_view work = rel_path;
  if (work.back() == '/' || work.back() == '\\') {
    work.remove_suffix(1);
  }
  if (work.empty()) {
    return false;
  }

  size_t segments = 0;
  size_t pos = 0;
  while (pos <= work.size()) {
    const size_t next = work.find_first_of("/\\", pos);
    const std::string_view seg = next == std::string_view::npos
                                     ? work.substr(pos)
                                     : work.substr(pos, next - pos);
    if (!IsSafeProfileFolderName(seg)) {
      return false;
    }
    ++segments;
    if (segments > kMaxPathSegments) {
      return false;
    }
    if (next == std::string_view::npos) {
      break;
    }
    pos = next + 1;
  }
  return segments > 0;
}

bool IsSafeFirefoxAbsolutePath(std::string_view abs_path) {
  if (abs_path.empty() || abs_path.size() > kMaxAbsolutePathLength ||
      HasControlChars(abs_path)) {
    return false;
  }
  // Block UNC network paths (\\server\share), device paths (\\?\), and //.
  if (abs_path.size() >= 2 &&
      ((abs_path[0] == '\\' && abs_path[1] == '\\') ||
       (abs_path[0] == '/' && abs_path[1] == '/'))) {
    return false;
  }

  size_t pos = 0;
  if (abs_path.size() >= 3 &&
      std::isalpha(static_cast<unsigned char>(abs_path[0])) &&
      abs_path[1] == ':' && (abs_path[2] == '\\' || abs_path[2] == '/')) {
    pos = 3;
  } else if (abs_path.front() == '/') {
    pos = 1;
  } else {
    return false;
  }

  std::string_view rest = abs_path.substr(pos);
  while (!rest.empty() && (rest.back() == '\\' || rest.back() == '/')) {
    rest.remove_suffix(1);
  }
  if (rest.empty()) {
    return false;
  }

  size_t segments = 0;
  size_t seg_pos = 0;
  while (seg_pos <= rest.size()) {
    const size_t next = rest.find_first_of("/\\", seg_pos);
    const std::string_view seg = next == std::string_view::npos
                                     ? rest.substr(seg_pos)
                                     : rest.substr(seg_pos, next - seg_pos);
    if (!IsSafeProfileFolderName(seg)) {
      return false;
    }
    ++segments;
    if (segments > kMaxPathSegments) {
      return false;
    }
    if (next == std::string_view::npos) {
      break;
    }
    seg_pos = next + 1;
  }
  return segments > 0;
}

bool HasFirefoxImportableData(std::string_view profile_path,
                              const FirefoxDiscoveryFs& fs) {
  if (profile_path.empty() || !fs.DirectoryExists(profile_path)) {
    return false;
  }
  return fs.FileExists(JoinProfilePath(profile_path, kFirefoxPlacesFileName)) ||
         fs.FileExists(JoinProfilePath(profile_path, kFirefoxLoginsFileName));
}

std::vector<FirefoxProfileCandidate> ParseFirefoxProfilesIni(
    std::string_view ini_content,
    std::string_view ini_dir,
    bool is_store_package,
    const FirefoxDiscoveryFs& fs) {
  std::vector<FirefoxProfileCandidate> out;
  if (ini_content.empty() || ini_dir.empty() ||
      ini_content.size() > kMaxFirefoxProfilesIniBytes) {
    return out;
  }

  // Strip optional UTF-8 BOM.
  if (ini_content.size() >= 3 &&
      static_cast<unsigned char>(ini_content[0]) == 0xEF &&
      static_cast<unsigned char>(ini_content[1]) == 0xBB &&
      static_cast<unsigned char>(ini_content[2]) == 0xBF) {
    ini_content.remove_prefix(3);
  }

  std::vector<RawProfileSection> sections;
  RawProfileSection* current = nullptr;

  size_t line_start = 0;
  while (line_start <= ini_content.size()) {
    const size_t nl = ini_content.find('\n', line_start);
    const std::string_view raw_line =
        nl == std::string_view::npos
            ? ini_content.substr(line_start)
            : ini_content.substr(line_start, nl - line_start);
    const std::string_view line = TrimAscii(raw_line);

    if (!line.empty() && line.front() != '#' && line.front() != ';') {
      if (line.front() == '[' && line.back() == ']' && line.size() >= 3) {
        const std::string_view header =
            TrimAscii(line.substr(1, line.size() - 2));
        int section_index = -1;
        if (TryParseProfileSectionIndex(header, &section_index)) {
          sections.emplace_back();
          current = &sections.back();
          current->section_name = std::string(header);
          current->section_index = section_index;
        } else {
          current = nullptr;
        }
      } else if (current != nullptr) {
        const size_t eq = line.find('=');
        if (eq != std::string_view::npos) {
          const std::string_view key = TrimAscii(line.substr(0, eq));
          const std::string_view val = TrimAscii(line.substr(eq + 1));
          if (key == "Name") {
            current->name = std::string(val);
          } else if (key == "Path") {
            current->path = std::string(val);
          } else if (key == "IsRelative") {
            current->is_relative = std::string(val);
          } else if (key == "Default") {
            current->is_default = (val == "1");
          }
        }
      }
    }

    if (nl == std::string_view::npos) {
      break;
    }
    line_start = nl + 1;
  }

  std::stable_sort(sections.begin(), sections.end(),
                   [](const RawProfileSection& a, const RawProfileSection& b) {
                     if (a.is_default != b.is_default) {
                       return a.is_default;
                     }
                     if (a.section_index != b.section_index) {
                       return a.section_index < b.section_index;
                     }
                     return a.section_name < b.section_name;
                   });

  std::set<std::string> seen_paths;
  for (const RawProfileSection& sec : sections) {
    if (out.size() >= kMaxDiscoveredFirefoxProfiles) {
      break;
    }
    if (sec.path.empty()) {
      continue;
    }

    std::string resolved;
    if (sec.is_relative == "1") {
      if (!IsSafeFirefoxRelativePath(sec.path)) {
        continue;
      }
      resolved = JoinMultiSegmentPath(ini_dir, sec.path);
    } else if (sec.is_relative == "0") {
      if (!IsSafeFirefoxAbsolutePath(sec.path)) {
        continue;
      }
      resolved = NormalizeAbsoluteSeparators(sec.path);
    } else {
      continue;
    }

    if (resolved.empty() || !fs.DirectoryExists(resolved)) {
      continue;
    }

    const bool has_places =
        fs.FileExists(JoinProfilePath(resolved, kFirefoxPlacesFileName));
    const bool has_logins =
        fs.FileExists(JoinProfilePath(resolved, kFirefoxLoginsFileName));
    if (!has_places && !has_logins) {
      continue;
    }

    const std::string norm = NormalizeProfilePathKey(resolved);
    if (norm.empty() || !seen_paths.insert(norm).second) {
      continue;
    }

    FirefoxProfileCandidate candidate;
    candidate.folder_name = ExtractBasename(resolved);
    candidate.profile_name =
        FormatFirefoxProfileName(sec.name, candidate.folder_name);
    candidate.profile_path = std::move(resolved);
    candidate.is_store_package = is_store_package;
    candidate.is_default = sec.is_default;
    candidate.has_places = has_places;
    candidate.has_logins = has_logins;
    candidate.has_extensions = fs.FileExists(
        JoinProfilePath(candidate.profile_path, kFirefoxExtensionsFileName));
    candidate.section_index = sec.section_index;
    out.push_back(std::move(candidate));
  }

  return out;
}

std::vector<std::string> FindFirefoxMsixIniDirs(
    std::string_view local_app_data,
    const FirefoxDiscoveryFs& fs) {
  std::vector<std::string> ini_dirs;
  if (local_app_data.empty()) {
    return ini_dirs;
  }

  const std::string packages_dir = JoinProfilePath(local_app_data, "Packages");
  if (!fs.DirectoryExists(packages_dir)) {
    return ini_dirs;
  }

  std::vector<std::string> subdirs = fs.ListSubdirectories(packages_dir);
  std::sort(subdirs.begin(), subdirs.end());

  const char sep = PathSeparatorFor(local_app_data);
  const std::string rel_suffix = std::string("LocalCache") + sep + "Roaming" +
                                 sep + "Mozilla" + sep + "Firefox";

  for (const std::string& pkg_name : subdirs) {
    if (!IsSafeProfileFolderName(pkg_name) ||
        !StartsWithAsciiCaseInsensitive(pkg_name, kFirefoxMsixPackagePrefix)) {
      continue;
    }
    const std::string pkg_dir = JoinProfilePath(packages_dir, pkg_name);
    const std::string firefox_dir = JoinMultiSegmentPath(pkg_dir, rel_suffix);
    if (fs.DirectoryExists(firefox_dir)) {
      ini_dirs.push_back(firefox_dir);
    }
  }
  return ini_dirs;
}

std::vector<FirefoxProfileCandidate> DiscoverFirefoxProfiles(
    std::string_view roaming_app_data,
    std::string_view local_app_data,
    const FirefoxDiscoveryFs& fs) {
  std::vector<FirefoxProfileCandidate> out;
  std::set<std::string> seen_paths;

  auto scan_dir = [&](std::string_view firefox_dir, bool is_store_package) {
    if (firefox_dir.empty() || !fs.DirectoryExists(firefox_dir)) {
      return;
    }
    const std::string ini_path =
        JoinProfilePath(firefox_dir, kFirefoxProfilesIniFileName);
    std::string ini_content;
    if (!fs.ReadTextFile(ini_path, kMaxFirefoxProfilesIniBytes, &ini_content)) {
      return;
    }
    std::vector<FirefoxProfileCandidate> found = ParseFirefoxProfilesIni(
        ini_content, firefox_dir, is_store_package, fs);
    for (FirefoxProfileCandidate& candidate : found) {
      if (out.size() >= kMaxDiscoveredFirefoxProfiles) {
        break;
      }
      const std::string norm = NormalizeProfilePathKey(candidate.profile_path);
      if (norm.empty() || !seen_paths.insert(norm).second) {
        continue;
      }
      out.push_back(std::move(candidate));
    }
  };

  if (!roaming_app_data.empty()) {
    const std::string standard_dir =
        JoinMultiSegmentPath(roaming_app_data, "Mozilla\\Firefox");
    scan_dir(standard_dir, /*is_store_package=*/false);
  }

  for (const std::string& msix_dir :
       FindFirefoxMsixIniDirs(local_app_data, fs)) {
    scan_dir(msix_dir, /*is_store_package=*/true);
  }

  DisambiguateFirefoxLabels(&out);
  return out;
}

#if !defined(BORING_IMPORTER_STANDALONE)
std::vector<FirefoxProfileCandidate> DetectWindowsFirefoxProfiles() {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  const std::string roaming_dir =
      ResolveDirOrSwitch(kFirefoxRoamingDirSwitch, base::DIR_ROAMING_APP_DATA);
  const std::string local_dir =
      ResolveDirOrSwitch(kFirefoxLocalDirSwitch, base::DIR_LOCAL_APP_DATA);
  ChromiumFirefoxDiscoveryFs fs;
  return DiscoverFirefoxProfiles(roaming_dir, local_dir, fs);
}

bool HasWindowsFirefoxProfiles() {
  return !DetectWindowsFirefoxProfiles().empty();
}
#endif

}  // namespace boring
