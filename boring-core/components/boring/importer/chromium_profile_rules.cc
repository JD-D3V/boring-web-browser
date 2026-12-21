// Copyright 2026 boring. BSD style license.

#include "components/boring/importer/chromium_profile_rules.h"

#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring {

namespace {

constexpr BrowserSourceSpec kBrowserSources[] = {
    {"chrome", "Google Chrome", "boring-import-chrome-dir",
     BrowserAppDataRoot::kLocal, "Google\\Chrome\\User Data",
     ProfileLayout::kMultiProfile},
    {"edge", "Microsoft Edge", "boring-import-edge-dir",
     BrowserAppDataRoot::kLocal, "Microsoft\\Edge\\User Data",
     ProfileLayout::kMultiProfile},
    {"brave", "Brave", "boring-import-brave-dir", BrowserAppDataRoot::kLocal,
     "BraveSoftware\\Brave-Browser\\User Data", ProfileLayout::kMultiProfile},
    {"vivaldi", "Vivaldi", "boring-import-vivaldi-dir",
     BrowserAppDataRoot::kLocal, "Vivaldi\\User Data",
     ProfileLayout::kMultiProfile},
    {"opera", "Opera", "boring-import-opera-dir", BrowserAppDataRoot::kRoaming,
     "Opera Software\\Opera Stable", ProfileLayout::kRootOrMultiProfile},
    {"opera_gx", "Opera GX", "boring-import-opera-gx-dir",
     BrowserAppDataRoot::kRoaming, "Opera Software\\Opera GX Stable",
     ProfileLayout::kRootOrMultiProfile},
    {"chromium", "Chromium", "boring-import-chromium-dir",
     BrowserAppDataRoot::kLocal, "Chromium\\User Data",
     ProfileLayout::kMultiProfile},
};

bool IsAsciiSpace(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool IsSeparator(char c) {
  return c == '\\' || c == '/';
}

std::string CleanSingleLabel(std::string_view input) {
  std::string filtered;
  filtered.reserve(input.size());
  for (unsigned char c : input) {
    if (c < 0x20 || c == 0x7f) {
      if (IsAsciiSpace(c)) {
        filtered.push_back(' ');
      }
      continue;
    }
    filtered.push_back(static_cast<char>(c));
  }
  size_t start = 0;
  while (start < filtered.size() &&
         IsAsciiSpace(static_cast<unsigned char>(filtered[start]))) {
    ++start;
  }
  size_t end = filtered.size();
  while (end > start &&
         IsAsciiSpace(static_cast<unsigned char>(filtered[end - 1]))) {
    --end;
  }
  return filtered.substr(start, end - start);
}

bool TryAddProfile(const BrowserSourceSpec& source,
                   const std::string& profile_dir,
                   const std::string& display_name,
                   const ProfileFs& fs,
                   std::set<std::string>* seen_paths,
                   std::vector<DiscoveredProfile>* out) {
  if (profile_dir.empty() || !fs.DirectoryExists(profile_dir)) {
    return false;
  }
  const std::string norm = NormalizeProfilePathKey(profile_dir);
  if (norm.empty() || seen_paths->count(norm) != 0) {
    return false;
  }
  const uint16_t items = DetectImportableItems(profile_dir, fs);
  if (items == kImportItemNone) {
    return false;
  }
  seen_paths->insert(norm);
  DiscoveredProfile profile;
  profile.browser_id = source.id;
  profile.importer_name = source.name;
  profile.source_path = profile_dir;
  profile.profile_label = display_name;
  profile.services_supported = items;
  out->push_back(std::move(profile));
  return true;
}

// Orders Local State entries deterministically with "Default" first, then
// remaining profile folders in lexicographical order.
std::vector<LocalStateProfileEntry> SortProfileEntries(
    std::vector<LocalStateProfileEntry> entries) {
  std::stable_sort(entries.begin(), entries.end(),
                   [](const LocalStateProfileEntry& a,
                      const LocalStateProfileEntry& b) {
                     const bool a_default =
                         a.folder_key == kDefaultProfileDirName;
                     const bool b_default =
                         b.folder_key == kDefaultProfileDirName;
                     if (a_default != b_default) {
                       return a_default;
                     }
                     return a.folder_key < b.folder_key;
                   });
  return entries;
}

// Disambiguates duplicate display labels within the same browser source
// (for example, if two distinct profile folders are both named "Work").
void DisambiguateDuplicateLabels(
    size_t first_index,
    const std::vector<std::string>& folder_keys,
    std::vector<DiscoveredProfile>* out) {
  if (out->size() <= first_index + 1) {
    return;
  }
  std::map<std::string, size_t> counts;
  for (size_t i = first_index; i < out->size(); ++i) {
    const std::string& label = (*out)[i].profile_label;
    if (!label.empty()) {
      ++counts[label];
    }
  }
  for (size_t i = first_index; i < out->size(); ++i) {
    std::string& label = (*out)[i].profile_label;
    const size_t key_idx = i - first_index;
    if (!label.empty() && counts[label] > 1 && key_idx < folder_keys.size() &&
        !folder_keys[key_idx].empty()) {
      label += " (" + folder_keys[key_idx] + ")";
    }
  }
}

}  // namespace

std::span<const BrowserSourceSpec> KnownBrowserSources() {
  return kBrowserSources;
}

bool IsSafeProfileFolderName(std::string_view key) {
  if (key.empty() || key == "." || key == "..") {
    return false;
  }
  // Windows rejects trailing dots and spaces in path components and could
  // silently alias names like "Default." to "Default".
  if (key.back() == '.' || key.back() == ' ') {
    return false;
  }
  for (unsigned char c : key) {
    if (c < 0x20 || c == 0x7f || c == '/' || c == '\\' || c == ':') {
      return false;
    }
  }
  return true;
}

std::string CleanProfileLabel(std::string_view raw_name,
                              std::string_view fallback) {
  std::string cleaned = CleanSingleLabel(raw_name);
  if (!cleaned.empty()) {
    return cleaned;
  }
  return CleanSingleLabel(fallback);
}

std::string NormalizeProfilePathKey(std::string_view path) {
  std::string out;
  out.reserve(path.size());
  bool prev_sep = false;
  for (size_t i = 0; i < path.size(); ++i) {
    char c = path[i];
    if (c == '/') {
      c = '\\';
    }
    if (c == '\\') {
      // Preserve leading UNC double-backslash (\\server\share), collapse later
      // repeated separators.
      if (prev_sep && !(i == 1 && out.size() == 1 && out[0] == '\\')) {
        continue;
      }
      prev_sep = true;
    } else {
      prev_sep = false;
      if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c - 'A' + 'a');
      }
    }
    out.push_back(c);
  }
  // Strip trailing separators, except for a root like "c:\" or "\".
  while (out.size() > 1 && out.back() == '\\') {
    if (out.size() == 3 && out[1] == ':') {
      break;
    }
    out.pop_back();
  }
  return out;
}

std::string JoinProfilePath(std::string_view base, std::string_view child) {
  if (base.empty()) {
    return std::string(child);
  }
  if (child.empty()) {
    return std::string(base);
  }
  const bool has_backslash = base.find('\\') != std::string_view::npos;
  const bool has_slash = base.find('/') != std::string_view::npos;
  const char sep = (!has_backslash && has_slash) ? '/' : '\\';
  std::string result(base);
  if (!IsSeparator(result.back())) {
    result.push_back(sep);
  }
  result.append(child);
  return result;
}

uint16_t DetectImportableItems(std::string_view profile_dir,
                               const ProfileFs& fs) {
  uint16_t items = kImportItemNone;
  if (fs.PathExists(JoinProfilePath(profile_dir, kBookmarksFileName)) ||
      fs.PathExists(JoinProfilePath(profile_dir, kAccountBookmarksFileName))) {
    items |= kImportItemFavorites;
  }
  if (fs.PathExists(JoinProfilePath(profile_dir, kHistoryFileName))) {
    items |= kImportItemHistory;
  }
  if (fs.PathExists(JoinProfilePath(profile_dir, kWebDataFileName))) {
    items |= kImportItemSearchEngines;
  }
  return items & kImportItemAllowedMask;
}

void DiscoverProfilesForSource(const BrowserSourceSpec& source,
                               std::string_view user_data_dir,
                               const ProfileFs& fs,
                               std::set<std::string>* seen_paths,
                               std::vector<DiscoveredProfile>* out) {
  if (user_data_dir.empty() || !seen_paths || !out ||
      !fs.DirectoryExists(user_data_dir)) {
    return;
  }

  const size_t first_index = out->size();
  std::vector<std::string> added_keys;
  bool added_root = false;

  // Opera and Opera GX store single-profile data directly at the root folder.
  if (source.layout == ProfileLayout::kRootOrMultiProfile) {
    if (TryAddProfile(source, std::string(user_data_dir), std::string(), fs,
                      seen_paths, out)) {
      added_root = true;
      added_keys.emplace_back();
    }
  }

  std::vector<LocalStateProfileEntry> entries =
      SortProfileEntries(fs.ReadLocalStateProfiles(user_data_dir));

  bool added_from_local_state = false;
  for (const LocalStateProfileEntry& entry : entries) {
    if (!IsSafeProfileFolderName(entry.folder_key)) {
      continue;
    }
    const std::string profile_dir =
        JoinProfilePath(user_data_dir, entry.folder_key);
    const std::string label =
        CleanProfileLabel(entry.display_name, entry.folder_key);
    if (TryAddProfile(source, profile_dir, label, fs, seen_paths, out)) {
      added_from_local_state = true;
      added_keys.push_back(entry.folder_key);
    }
  }

  if (!added_root && !added_from_local_state && entries.empty()) {
    // No Local State profile list: fall back to the initial Default folder.
    const std::string default_dir =
        JoinProfilePath(user_data_dir, kDefaultProfileDirName);
    if (TryAddProfile(source, default_dir, std::string(), fs, seen_paths,
                      out)) {
      added_keys.emplace_back(kDefaultProfileDirName);
    }
  }

  DisambiguateDuplicateLabels(first_index, added_keys, out);
}

std::vector<DiscoveredProfile> DiscoverAllProfiles(
    const std::vector<std::pair<const BrowserSourceSpec*, std::string>>&
        source_dirs,
    const ProfileFs& fs) {
  std::vector<DiscoveredProfile> profiles;
  std::set<std::string> seen_paths;
  for (const auto& [source, dir] : source_dirs) {
    if (!source) {
      continue;
    }
    DiscoverProfilesForSource(*source, dir, fs, &seen_paths, &profiles);
  }
  return profiles;
}

}  // namespace boring
