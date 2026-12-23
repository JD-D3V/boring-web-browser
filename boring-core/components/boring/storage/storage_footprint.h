// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_STORAGE_STORAGE_FOOTPRINT_H_
#define COMPONENTS_BORING_STORAGE_STORAGE_FOOTPRINT_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::storage {

// Pure C++20 Profile Health, Per-Site Storage Footprint ("Clean Bloat, Keep
// Logins") and Cookie-Jar Audit engine (zero //chrome/, //content/, //base/,
// //net/, or //url/ dependencies).
//
// Privacy and safety invariants:
//   - Cookie inspection operates strictly on metadata (registrable domain,
//     persistent flag, expiry, last-access timestamp). Cookie names, values,
//     and secret tokens are never accepted, stored, or serialized.
//   - PlanCleanBloatKeepLogins strictly targets ONLY non-cookie storage
//     categories (Cache, LocalStorage/DOMStorage, ServiceWorkers, CacheStorage,
//     IndexedDB, FileSystems) and NEVER includes kCookies.
//   - Off-the-record (Incognito / Guest) contexts are strictly read-only:
//     all cleanup/clear plans are refused and profile store scanning performs
//     zero filesystem I/O.

inline constexpr size_t kMaxDisplayedStorageSites = 200;
inline constexpr size_t kMaxCookieAuditDomains = 50;
inline constexpr size_t kMaxRawStorageEntries = 50000;
inline constexpr size_t kMaxRawCookieEntries = 100000;
inline constexpr size_t kMaxHostDisplayLength = 253;
inline constexpr size_t kMaxProfileDirEntriesWalked = 2048;
inline constexpr int kMaxProfileDirWalkDepth = 4;

inline constexpr int64_t kLongLivedCookieDays = 90;
inline constexpr int64_t kStaleCookieDays = 90;
inline constexpr int64_t kMsPerSecond = 1000LL;
inline constexpr int64_t kMsPerDay = 86400LL * 1000LL;

inline constexpr uint64_t kProfileTotalLargeBytes = 32ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kProfileTotalAttentionBytes =
    128ULL * 1024ULL * 1024ULL;

// Bitmask of storage categories tracked and planned for cleanup.
enum StorageCategoryMask : uint32_t {
  kNone = 0u,
  kCache = 1u << 0,
  kDomStorage = 1u << 1,
  kServiceWorkers = 1u << 2,
  kCacheStorage = 1u << 3,
  kIndexedDb = 1u << 4,
  kFileSystems = 1u << 5,
  kCookies = 1u << 6,

  // Non-cookie reclaimable site bloat categories.
  kReclaimableBloatMask = kCache | kDomStorage | kServiceWorkers |
                          kCacheStorage | kIndexedDb | kFileSystems,
};

static_assert((kReclaimableBloatMask & kCookies) == 0u,
              "Reclaimable bloat mask must never include kCookies.");

enum class StorageItemKind {
  kCache = 0,
  kDomStorage,
  kServiceWorkers,
  kCacheStorage,
  kIndexedDb,
  kFileSystems,
  kOtherBloat,
};

enum class ProfileHealthStatus {
  kHealthy = 0,
  kLarge = 1,
  kAttention = 2,
};

enum class CleanBloatScope {
  kAllSites = 0,
  kSingleSite = 1,
};

enum class ClearCookiesMode {
  kStaleOnly = 0,
  kAllForSite = 1,
};

// Static metadata describing each Boring-owned profile store file/directory.
struct ProfileStoreSpec {
  std::string_view relative_path;
  std::string_view label;
  bool is_directory;
  uint64_t large_threshold_bytes;
  uint64_t attention_threshold_bytes;
};

// Raw non-cookie storage observation collected from Chromium's BrowsingDataModel
// (or synthesized in offline unit tests).
struct RawSiteStorageEntry {
  std::string host;
  StorageItemKind kind = StorageItemKind::kCache;
  uint64_t bytes = 0;
  // Unix epoch milliseconds (0 means unknown / not recorded).
  int64_t last_access_ms = 0;
};

// Metadata-only cookie observation. Intentionally omits cookie name, value,
// path, and secret tokens so sensitive cookie payloads never enter this layer.
struct RawCookieMeta {
  std::string domain;
  bool is_persistent = false;
  bool is_third_party = false;
  // Unix epoch milliseconds (0 for session cookies or unknown).
  int64_t expiry_ms = 0;
  int64_t last_access_ms = 0;
};

struct SiteStorageFootprint {
  std::string site;
  uint64_t total_bloat_bytes = 0;
  uint64_t cache_bytes = 0;
  uint64_t dom_storage_bytes = 0;
  uint64_t service_worker_bytes = 0;
  uint64_t cache_storage_bytes = 0;
  uint64_t indexed_db_bytes = 0;
  uint64_t file_system_bytes = 0;
  uint64_t other_bloat_bytes = 0;
  uint32_t bloat_categories_mask = kNone;
  size_t cookie_count = 0;
  size_t persistent_cookie_count = 0;
  size_t session_cookie_count = 0;
  size_t long_lived_cookie_count = 0;
  size_t stale_cookie_count = 0;
  size_t third_party_or_long_lived_count = 0;
  int64_t last_access_ms = 0;
  bool has_reclaimable_bloat = false;
  bool has_login_cookies = false;
  std::string formatted_bloat_size;
};

struct CookieDomainSummary {
  std::string domain;
  size_t total_cookies = 0;
  size_t persistent_cookies = 0;
  size_t session_cookies = 0;
  size_t long_lived_cookies = 0;
  size_t stale_cookies = 0;
  size_t third_party_or_long_lived_cookies = 0;
  int64_t last_access_ms = 0;
};

struct CookieJarAuditSummary {
  size_t total_cookies = 0;
  size_t persistent_cookies = 0;
  size_t session_cookies = 0;
  size_t long_lived_cookies = 0;
  size_t stale_cookies = 0;
  size_t third_party_or_long_lived_cookies = 0;
  size_t total_domains = 0;
  std::vector<CookieDomainSummary> top_domains;
};

struct ProfileStoreFileEntry {
  std::string relative_path;
  std::string label;
  bool is_directory = false;
  bool exists = false;
  uint64_t size_bytes = 0;
  size_t file_count = 0;
  bool walk_truncated = false;
  std::string formatted_size;
  ProfileHealthStatus status = ProfileHealthStatus::kHealthy;
};

struct ProfileStoreHealthReport {
  bool is_off_the_record = false;
  bool profile_dir_available = false;
  uint64_t total_bytes = 0;
  std::string formatted_total_size;
  ProfileHealthStatus overall_status = ProfileHealthStatus::kHealthy;
  size_t existing_store_count = 0;
  size_t large_count = 0;
  size_t attention_count = 0;
  std::vector<ProfileStoreFileEntry> stores;
};

struct StorageFootprintReport {
  bool is_off_the_record = false;
  int64_t scanned_at_ms = 0;
  uint64_t total_reclaimable_bloat_bytes = 0;
  std::string formatted_total_bloat_size;
  uint64_t total_cache_bytes = 0;
  uint64_t total_dom_storage_bytes = 0;
  uint64_t total_service_worker_bytes = 0;
  uint64_t total_cache_storage_bytes = 0;
  uint64_t total_indexed_db_bytes = 0;
  uint64_t total_file_system_bytes = 0;
  uint64_t total_other_bloat_bytes = 0;
  size_t total_sites_count = 0;
  size_t sites_with_bloat_count = 0;
  size_t sites_with_cookies_count = 0;
  size_t truncated_sites_count = 0;
  std::vector<SiteStorageFootprint> sites;
  CookieJarAuditSummary cookie_jar;
  ProfileStoreHealthReport profile_health;
};

struct CleanBloatPlan {
  bool ok = false;
  bool refused_off_the_record = false;
  CleanBloatScope scope = CleanBloatScope::kAllSites;
  std::string target_site;
  uint32_t remove_category_mask = kNone;
  bool preserves_cookies = true;
  uint64_t estimated_reclaim_bytes = 0;
  size_t affected_site_count = 0;
  std::string error;
};

struct ClearSiteCookiesPlan {
  bool ok = false;
  bool refused_off_the_record = false;
  ClearCookiesMode mode = ClearCookiesMode::kAllForSite;
  std::string target_site;
  uint32_t remove_category_mask = kNone;
  size_t estimated_cookie_count = 0;
  std::string confirmation_label;
  std::string error;
};

// Catalog & formatting helpers.
std::span<const ProfileStoreSpec> GetBoringProfileStoreSpecs();
std::string FormatByteSize(uint64_t bytes);
std::string_view ProfileHealthStatusToString(ProfileHealthStatus status);
std::string_view ProfileHealthStatusDisplayLabel(ProfileHealthStatus status);
std::optional<ClearCookiesMode> ClearCookiesModeFromString(
    std::string_view mode);
std::string_view ClearCookiesModeToString(ClearCookiesMode mode);

// Validates and normalizes a host or URL (strips scheme, userinfo, path,
// port, leading/trailing dots, and lowercases ASCII) while preserving all
// valid domain labels intact. Used when Chromium's full Public Suffix List
// has already resolved the registrable host.
std::string SanitizePreResolvedHost(std::string_view raw);

// Sanitizes a URL, origin, or hostname into a lowercase registrable host
// (eTLD+1 for standard domains; preserves IP literals and single-label hosts
// such as localhost). Returns empty string for invalid/unparseable input.
std::string ExtractRegistrableHost(std::string_view raw);

// Classifies an individual store size against its thresholds.
ProfileHealthStatus ClassifyStoreHealth(uint64_t size_bytes,
                                        uint64_t large_threshold_bytes,
                                        uint64_t attention_threshold_bytes);

// Bounded off-UI filesystem inventory of Boring's own profile stores inside
// |profile_dir_utf8|. Strictly performs zero filesystem I/O when
// |is_off_the_record| is true or |profile_dir_utf8| is empty.
ProfileStoreHealthReport ScanBoringProfileStoreHealth(
    std::string_view profile_dir_utf8,
    bool is_off_the_record);

// Builds a bounded, sorted per-site storage footprint report separating
// reclaimable non-cookie bloat from login-bearing cookie metadata, along with
// a metadata-only cookie-jar audit summary. When |hosts_pre_resolved| is true,
// input hostnames are validated via SanitizePreResolvedHost without collapsing
// multi-label PSL domains.
StorageFootprintReport BuildStorageFootprintReport(
    const std::vector<RawSiteStorageEntry>& raw_storage,
    const std::vector<RawCookieMeta>& raw_cookies,
    ProfileStoreHealthReport profile_health,
    int64_t now_ms,
    bool is_off_the_record,
    bool hosts_pre_resolved = false);

// Plans a login-safe bloat purge for all sites (when |site_or_all| is empty,
// "all", or "*") or a single registrable host. Strictly refuses OTR profiles
// and guarantees (plan.remove_category_mask & kCookies) == 0.
CleanBloatPlan PlanCleanBloatKeepLogins(
    const StorageFootprintReport& report,
    std::string_view site_or_all = std::string_view(),
    bool site_pre_resolved = false);

// Plans an explicit separate cookie clear for one specific registrable site
// (never wildcard/all-sites). Refuses OTR profiles and provides a clear
// confirmation label explaining sign-out impact.
ClearSiteCookiesPlan PlanClearSiteCookies(
    const StorageFootprintReport& report,
    std::string_view site,
    ClearCookiesMode mode = ClearCookiesMode::kAllForSite,
    bool site_pre_resolved = false);

}  // namespace boring::storage

#endif  // COMPONENTS_BORING_STORAGE_STORAGE_FOOTPRINT_H_
