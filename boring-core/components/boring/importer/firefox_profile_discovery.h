// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_IMPORTER_FIREFOX_PROFILE_DISCOVERY_H_
#define COMPONENTS_BORING_IMPORTER_FIREFOX_PROFILE_DISCOVERY_H_

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 Firefox profile discovery rules for Windows desktop and
// Microsoft Store (MSIX) installations. Kept free of Chromium headers when
// BORING_IMPORTER_STANDALONE is defined so offline C++20 unit tests compile
// and execute the exact production rules directly.

inline constexpr size_t kMaxFirefoxProfilesIniBytes = 2 * 1024 * 1024;
inline constexpr size_t kMaxDiscoveredFirefoxProfiles = 64;

inline constexpr std::string_view kFirefoxProfilesIniFileName = "profiles.ini";
inline constexpr std::string_view kFirefoxPlacesFileName = "places.sqlite";
inline constexpr std::string_view kFirefoxLoginsFileName = "logins.json";
inline constexpr std::string_view kFirefoxExtensionsFileName =
    "extensions.json";
inline constexpr std::string_view kFirefoxMsixPackagePrefix =
    "Mozilla.Firefox_";

struct FirefoxProfileCandidate {
  std::string profile_name;
  std::string profile_path;
  std::string folder_name;
  bool is_store_package = false;
  bool is_default = false;
  bool has_places = false;
  bool has_logins = false;
  bool has_extensions = false;
  int section_index = -1;
};

// Minimal read-only filesystem abstraction so discovery rules work identically
// inside Chromium (backed by //base) and in standalone C++20 tests.
class FirefoxDiscoveryFs {
 public:
  virtual ~FirefoxDiscoveryFs() = default;
  virtual bool DirectoryExists(std::string_view path) const = 0;
  virtual bool FileExists(std::string_view path) const = 0;
  virtual bool ReadTextFile(std::string_view path,
                            size_t max_bytes,
                            std::string* out) const = 0;
  virtual std::vector<std::string> ListSubdirectories(
      std::string_view dir) const = 0;
};

// True only for a safe relative profile path inside profiles.ini (one or more
// safe single-component segments; rejects empty paths, control characters,
// drive letters, leading slashes, UNC prefixes, ".", "..", and Windows
// trailing dots or spaces).
bool IsSafeFirefoxRelativePath(std::string_view rel_path);

// True only for a safe local absolute path inside profiles.ini when
// IsRelative=0. Rejects UNC network paths (\\server\share), Windows extended
// device paths (\\?\), control characters, and any "." or ".." traversal
// segment.
bool IsSafeFirefoxAbsolutePath(std::string_view abs_path);

// True when |profile_path| contains at least one readable Firefox data file
// (places.sqlite or logins.json).
bool HasFirefoxImportableData(std::string_view profile_path,
                              const FirefoxDiscoveryFs& fs);

// Parses a Firefox profiles.ini file, handling non-contiguous Profile*
// sections, validating every path against traversal, and verifying directory
// plus places.sqlite / logins.json existence.
std::vector<FirefoxProfileCandidate> ParseFirefoxProfilesIni(
    std::string_view ini_content,
    std::string_view ini_dir,
    bool is_store_package,
    const FirefoxDiscoveryFs& fs);

// Returns candidate Mozilla\Firefox directories inside Microsoft Store MSIX
// packages under <local_app_data>\Packages\Mozilla.Firefox_*.
std::vector<std::string> FindFirefoxMsixIniDirs(
    std::string_view local_app_data,
    const FirefoxDiscoveryFs& fs);

// Discovers all valid Firefox profiles across both standard
// %APPDATA%\Mozilla\Firefox\profiles.ini and Microsoft Store MSIX packages
// under %LOCALAPPDATA%\Packages\Mozilla.Firefox_*, deduplicated by normalized
// path.
std::vector<FirefoxProfileCandidate> DiscoverFirefoxProfiles(
    std::string_view roaming_app_data,
    std::string_view local_app_data,
    const FirefoxDiscoveryFs& fs);

#if !defined(BORING_IMPORTER_STANDALONE)
// Detects valid Windows Firefox profiles (standard %APPDATA% + MSIX Store).
// Blocks on disk: call from a blocking ThreadPool task or importer worker.
std::vector<FirefoxProfileCandidate> DetectWindowsFirefoxProfiles();

// True when at least one valid Windows Firefox profile is detected.
bool HasWindowsFirefoxProfiles();
#endif

}  // namespace boring

#endif  // COMPONENTS_BORING_IMPORTER_FIREFOX_PROFILE_DISCOVERY_H_
