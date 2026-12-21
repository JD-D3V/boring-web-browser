// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_IMPORTER_CHROMIUM_PROFILE_RULES_H_
#define COMPONENTS_BORING_IMPORTER_CHROMIUM_PROFILE_RULES_H_

#include <cstdint>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring {

// Pure C++20 profile discovery and labeling rules for Chromium-based browsers.
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production rules directly.
//
// Passwords and cookies are intentionally omitted from the importable bitmask.

inline constexpr uint16_t kImportItemNone = 0;
inline constexpr uint16_t kImportItemHistory = 1 << 0;
inline constexpr uint16_t kImportItemFavorites = 1 << 1;
inline constexpr uint16_t kImportItemSearchEngines = 1 << 4;
inline constexpr uint16_t kImportItemAllowedMask =
    kImportItemHistory | kImportItemFavorites | kImportItemSearchEngines;

inline constexpr std::string_view kBookmarksFileName = "Bookmarks";
inline constexpr std::string_view kAccountBookmarksFileName =
    "AccountBookmarks";
inline constexpr std::string_view kHistoryFileName = "History";
inline constexpr std::string_view kWebDataFileName = "Web Data";
inline constexpr std::string_view kLocalStateFileName = "Local State";
inline constexpr std::string_view kDefaultProfileDirName = "Default";

// Windows AppData base folder where a browser stores its user data.
enum class BrowserAppDataRoot {
  kLocal,    // %LOCALAPPDATA%
  kRoaming,  // %APPDATA%
};

// How a browser organizes profile folders inside its data root.
enum class ProfileLayout {
  // Standard Chromium "User Data" directory with Local State profile.info_cache
  // and one folder per profile (Default, Profile 1, ...).
  kMultiProfile,
  // Opera and Opera GX: classic single-profile installs store Bookmarks,
  // History and Web Data directly at the root (e.g. Opera Stable/), while
  // multi-profile installs store profiles in subdirectories listed in
  // Local State (or Default/).
  kRootOrMultiProfile,
};

struct BrowserSourceSpec {
  const char* id;
  const char* name;
  const char* dir_switch;
  BrowserAppDataRoot root;
  const char* relative_path;
  ProfileLayout layout;
};

struct LocalStateProfileEntry {
  std::string folder_key;
  std::string display_name;
};

struct DiscoveredProfile {
  std::string browser_id;
  std::string importer_name;
  std::string source_path;
  std::string profile_label;
  uint16_t services_supported = kImportItemNone;
};

// Minimal filesystem abstraction so discovery rules work identically in
// Chromium (backed by //base) and in standalone C++ unit tests.
class ProfileFs {
 public:
  virtual ~ProfileFs() = default;
  virtual bool DirectoryExists(std::string_view path) const = 0;
  virtual bool PathExists(std::string_view path) const = 0;
  virtual std::vector<LocalStateProfileEntry> ReadLocalStateProfiles(
      std::string_view user_data_dir) const = 0;
};

// All supported Chromium-based browsers in display priority order.
std::span<const BrowserSourceSpec> KnownBrowserSources();

// True only for a plain single-segment folder name that cannot escape
// its parent User Data directory.
bool IsSafeProfileFolderName(std::string_view key);

// Trims whitespace and removes control characters from a profile label,
// falling back to |fallback| when the cleaned name is empty.
std::string CleanProfileLabel(std::string_view raw_name,
                              std::string_view fallback);

// Normalizes a directory path for case-insensitive, slash-insensitive
// deduplication on Windows.
std::string NormalizeProfilePathKey(std::string_view path);

// Joins a base directory and a single child component using the path's
// existing separator convention (backslash on Windows paths, slash otherwise).
std::string JoinProfilePath(std::string_view base, std::string_view child);

// Returns the bitmask of importable items (favorites, history, search engines)
// present in |profile_dir|. Never sets password or cookie bits.
uint16_t DetectImportableItems(std::string_view profile_dir,
                               const ProfileFs& fs);

// Discovers all valid profiles for one browser source under |user_data_dir|,
// deduplicating against |seen_paths| and appending to |out|.
void DiscoverProfilesForSource(const BrowserSourceSpec& source,
                               std::string_view user_data_dir,
                               const ProfileFs& fs,
                               std::set<std::string>* seen_paths,
                               std::vector<DiscoveredProfile>* out);

// Runs discovery across an ordered list of (source, user_data_dir) pairs,
// deduplicating paths globally across all sources.
std::vector<DiscoveredProfile> DiscoverAllProfiles(
    const std::vector<std::pair<const BrowserSourceSpec*, std::string>>&
        source_dirs,
    const ProfileFs& fs);

}  // namespace boring

#endif  // COMPONENTS_BORING_IMPORTER_CHROMIUM_PROFILE_RULES_H_
