// Copyright 2026 boring. BSD style license.

#include "components/boring/storage/storage_footprint.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>
#include <limits>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::storage {

namespace {

inline constexpr uint64_t kKiB = 1024ULL;
inline constexpr uint64_t kMiB = 1024ULL * 1024ULL;
inline constexpr uint64_t kGiB = 1024ULL * 1024ULL * 1024ULL;

inline constexpr std::array<ProfileStoreSpec, 8> kBoringProfileStores = {{
    {"boring_containers.json", "Containers", false, 2ULL * kMiB, 8ULL * kMiB},
    {"boring_safety_log.json", "Local safety log", false, 4ULL * kMiB,
     16ULL * kMiB},
    {"Boring Notes", "Sidebar notes", false, 2ULL * kMiB, 8ULL * kMiB},
    {"Boring Search Bangs", "Custom search bangs", false, 1ULL * kMiB,
     4ULL * kMiB},
    {"boring_named_sessions.json", "Named sessions", false, 4ULL * kMiB,
     16ULL * kMiB},
    {"boring_session_backup.json", "Session crash backup", false, 4ULL * kMiB,
     16ULL * kMiB},
    {"Boring Reader Prefs", "Reader preferences", false, 512ULL * kKiB,
     2ULL * kMiB},
    {"Dictionaries/", "Spellcheck dictionaries", true, 64ULL * kMiB,
     256ULL * kMiB},
}};

// Common multi-label public suffixes for standalone C++20 eTLD+1 grouping.
// Live Chromium builds also pass hosts through Chromium's full Public Suffix
// List before invoking BuildStorageFootprintReport.
inline constexpr std::array<std::string_view, 46> kMultiPartPublicSuffixes = {{
    "ac.uk",      "amazonaws.com", "appspot.com", "cloudfront.net", "co.id",
    "co.il",      "co.in",         "co.jp",       "co.kr",          "co.nz",
    "co.uk",      "co.za",         "com.ar",      "com.au",         "com.br",
    "com.cn",     "com.eg",        "com.hk",      "com.mx",         "com.my",
    "com.ng",     "com.ph",        "com.pk",      "com.pl",         "com.sa",
    "com.sg",     "com.tr",        "com.tw",      "com.ua",         "com.vn",
    "edu.au",     "github.io",     "gov.au",      "gov.uk",         "herokuapp.com",
    "me.uk",      "ne.jp",         "net.au",      "netlify.app",    "or.jp",
    "org.au",     "org.uk",        "pages.dev",   "plc.uk",         "sch.uk",
    "vercel.app",
}};

uint64_t SaturatingAdd(uint64_t a, uint64_t b) {
  const uint64_t max_val = std::numeric_limits<uint64_t>::max();
  if (a > max_val - b) {
    return max_val;
  }
  return a + b;
}

std::string_view TrimAsciiWhitespace(std::string_view input) {
  size_t start = 0;
  size_t end = input.size();
  while (start < end &&
         (input[start] == ' ' || input[start] == '\t' || input[start] == '\r' ||
          input[start] == '\n')) {
    ++start;
  }
  while (end > start &&
         (input[end - 1] == ' ' || input[end - 1] == '\t' ||
          input[end - 1] == '\r' || input[end - 1] == '\n')) {
    --end;
  }
  return input.substr(start, end - start);
}

std::string AsciiLower(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char ch : input) {
    if (ch >= 'A' && ch <= 'Z') {
      out.push_back(static_cast<char>(ch - 'A' + 'a'));
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

bool IsAsciiDigit(char ch) {
  return ch >= '0' && ch <= '9';
}

bool IsAsciiLowerAlpha(char ch) {
  return ch >= 'a' && ch <= 'z';
}

bool IsValidHostChar(char ch) {
  return IsAsciiLowerAlpha(ch) || IsAsciiDigit(ch) || ch == '-' || ch == '.' ||
         ch == '_';
}

bool IsIpv4Literal(std::string_view host) {
  int octets = 0;
  size_t pos = 0;
  while (pos < host.size()) {
    if (octets >= 4) {
      return false;
    }
    const size_t dot = host.find('.', pos);
    const std::string_view part = (dot == std::string_view::npos)
                                      ? host.substr(pos)
                                      : host.substr(pos, dot - pos);
    if (part.empty() || part.size() > 3) {
      return false;
    }
    int val = 0;
    for (char ch : part) {
      if (!IsAsciiDigit(ch)) {
        return false;
      }
      val = val * 10 + (ch - '0');
    }
    if (val > 255) {
      return false;
    }
    ++octets;
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
    if (pos == host.size()) {
      return false;
    }
  }
  return octets == 4;
}

bool IsIpv6Literal(std::string_view host) {
  if (host.size() < 2 || host.find(':') == std::string_view::npos) {
    return false;
  }
  for (char ch : host) {
    const bool ok = IsAsciiDigit(ch) || (ch >= 'a' && ch <= 'f') || ch == ':' ||
                    ch == '.' || ch == '[' || ch == ']';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool IsKnownMultiPartSuffix(std::string_view suffix) {
  for (std::string_view known : kMultiPartPublicSuffixes) {
    if (known == suffix) {
      return true;
    }
  }
  return false;
}

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(std::u8string_view(
      reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
}

int HealthRank(ProfileHealthStatus status) {
  switch (status) {
    case ProfileHealthStatus::kHealthy:
      return 0;
    case ProfileHealthStatus::kLarge:
      return 1;
    case ProfileHealthStatus::kAttention:
      return 2;
  }
  return 0;
}

ProfileHealthStatus MaxHealthStatus(ProfileHealthStatus a,
                                    ProfileHealthStatus b) {
  return HealthRank(a) >= HealthRank(b) ? a : b;
}

uint32_t KindToCategoryMask(StorageItemKind kind) {
  switch (kind) {
    case StorageItemKind::kCache:
      return kCache;
    case StorageItemKind::kDomStorage:
      return kDomStorage;
    case StorageItemKind::kServiceWorkers:
      return kServiceWorkers;
    case StorageItemKind::kCacheStorage:
      return kCacheStorage;
    case StorageItemKind::kIndexedDb:
      return kIndexedDb;
    case StorageItemKind::kFileSystems:
      return kFileSystems;
    case StorageItemKind::kOtherBloat:
      return kCache;
  }
  return kCache;
}

}  // namespace

std::span<const ProfileStoreSpec> GetBoringProfileStoreSpecs() {
  return kBoringProfileStores;
}

std::string FormatByteSize(uint64_t bytes) {
  char buf[48];
  if (bytes < kKiB) {
    std::snprintf(buf, sizeof(buf), "%llu B",
                  static_cast<unsigned long long>(bytes));
    return std::string(buf);
  }
  if (bytes < kMiB) {
    const double kb = static_cast<double>(bytes) / static_cast<double>(kKiB);
    std::snprintf(buf, sizeof(buf), "%.1f KB", kb);
    return std::string(buf);
  }
  if (bytes < kGiB) {
    const double mb = static_cast<double>(bytes) / static_cast<double>(kMiB);
    std::snprintf(buf, sizeof(buf), "%.1f MB", mb);
    return std::string(buf);
  }
  const double gb = static_cast<double>(bytes) / static_cast<double>(kGiB);
  std::snprintf(buf, sizeof(buf), "%.2f GB", gb);
  return std::string(buf);
}

std::string_view ProfileHealthStatusToString(ProfileHealthStatus status) {
  switch (status) {
    case ProfileHealthStatus::kHealthy:
      return "healthy";
    case ProfileHealthStatus::kLarge:
      return "large";
    case ProfileHealthStatus::kAttention:
      return "attention";
  }
  return "healthy";
}

std::string_view ProfileHealthStatusDisplayLabel(ProfileHealthStatus status) {
  switch (status) {
    case ProfileHealthStatus::kHealthy:
      return "Healthy";
    case ProfileHealthStatus::kLarge:
      return "Large";
    case ProfileHealthStatus::kAttention:
      return "Needs attention";
  }
  return "Healthy";
}

std::optional<ClearCookiesMode> ClearCookiesModeFromString(
    std::string_view mode) {
  const std::string lower = AsciiLower(mode);
  if (lower == "stale" || lower == "stale_only") {
    return ClearCookiesMode::kStaleOnly;
  }
  if (lower == "all" || lower == "all_for_site" || lower.empty()) {
    return ClearCookiesMode::kAllForSite;
  }
  return std::nullopt;
}

std::string_view ClearCookiesModeToString(ClearCookiesMode mode) {
  switch (mode) {
    case ClearCookiesMode::kStaleOnly:
      return "stale";
    case ClearCookiesMode::kAllForSite:
      return "all";
  }
  return "all";
}

std::string SanitizePreResolvedHost(std::string_view raw) {
  std::string_view view = TrimAsciiWhitespace(raw);
  if (view.empty()) {
    return {};
  }
  for (unsigned char ch : view) {
    if (ch < 0x20u || ch == 0x7fu) {
      return {};
    }
  }

  // Strip scheme (e.g. https://).
  const size_t scheme_pos = view.find("://");
  if (scheme_pos != std::string_view::npos) {
    view = view.substr(scheme_pos + 3);
  }

  // Strip path, query, and fragment.
  const size_t delim = view.find_first_of("/?#");
  if (delim != std::string_view::npos) {
    view = view.substr(0, delim);
  }

  // Strip userinfo (user:pass@) so credentials can never leak into site keys.
  const size_t at_pos = view.rfind('@');
  if (at_pos != std::string_view::npos) {
    view = view.substr(at_pos + 1);
  }
  if (view.empty()) {
    return {};
  }

  // Handle bracketed IPv6 literals such as [::1]:8443.
  if (view.front() == '[') {
    const size_t close = view.find(']');
    if (close == std::string_view::npos || close <= 1) {
      return {};
    }
    const std::string lower_v6 = AsciiLower(view.substr(0, close + 1));
    if (lower_v6.size() > kMaxHostDisplayLength || !IsIpv6Literal(lower_v6)) {
      return {};
    }
    return lower_v6;
  }

  // Handle unbracketed IPv6 literals (two or more colons).
  const size_t first_colon = view.find(':');
  if (first_colon != std::string_view::npos) {
    const size_t second_colon = view.find(':', first_colon + 1);
    if (second_colon != std::string_view::npos) {
      const std::string lower_v6 = AsciiLower(view);
      if (lower_v6.size() > kMaxHostDisplayLength || !IsIpv6Literal(lower_v6)) {
        return {};
      }
      return "[" + lower_v6 + "]";
    }
    // Single colon: strip port number.
    view = view.substr(0, first_colon);
  }

  // Strip leading and trailing dots (cookie domains often begin with '.').
  while (!view.empty() && view.front() == '.') {
    view.remove_prefix(1);
  }
  while (!view.empty() && view.back() == '.') {
    view.remove_suffix(1);
  }
  if (view.empty() || view.size() > kMaxHostDisplayLength) {
    return {};
  }

  const std::string host = AsciiLower(view);
  if (host == "*") {
    return {};
  }
  for (size_t i = 0; i < host.size(); ++i) {
    if (!IsValidHostChar(host[i])) {
      return {};
    }
    if (host[i] == '.' && i + 1 < host.size() && host[i + 1] == '.') {
      return {};
    }
  }
  return host;
}

std::string ExtractRegistrableHost(std::string_view raw) {
  const std::string host = SanitizePreResolvedHost(raw);
  if (host.empty()) {
    return {};
  }

  // Preserve IPv6, IPv4, and single-label internal hosts (e.g. localhost).
  if (host.front() == '[' || IsIpv4Literal(host) ||
      host.find('.') == std::string::npos) {
    return host;
  }

  // Split labels to compute eTLD+1.
  std::vector<std::string_view> labels;
  size_t pos = 0;
  while (pos < host.size()) {
    const size_t dot = host.find('.', pos);
    if (dot == std::string_view::npos) {
      labels.push_back(std::string_view(host).substr(pos));
      break;
    }
    labels.push_back(std::string_view(host).substr(pos, dot - pos));
    pos = dot + 1;
  }
  if (labels.size() <= 2) {
    return host;
  }

  const std::string last_two =
      std::string(labels[labels.size() - 2]) + "." + std::string(labels.back());
  if (IsKnownMultiPartSuffix(last_two)) {
    return std::string(labels[labels.size() - 3]) + "." + last_two;
  }
  return last_two;
}

ProfileHealthStatus ClassifyStoreHealth(uint64_t size_bytes,
                                        uint64_t large_threshold_bytes,
                                        uint64_t attention_threshold_bytes) {
  if (attention_threshold_bytes > 0 &&
      size_bytes >= attention_threshold_bytes) {
    return ProfileHealthStatus::kAttention;
  }
  if (large_threshold_bytes > 0 && size_bytes >= large_threshold_bytes) {
    return ProfileHealthStatus::kLarge;
  }
  return ProfileHealthStatus::kHealthy;
}

ProfileStoreHealthReport ScanBoringProfileStoreHealth(
    std::string_view profile_dir_utf8,
    bool is_off_the_record) {
  ProfileStoreHealthReport report;
  report.is_off_the_record = is_off_the_record;
  report.formatted_total_size = FormatByteSize(0);
  report.stores.reserve(kBoringProfileStores.size());

  // In off-the-record profiles (or when no profile dir is provided), NEVER
  // touch the filesystem. Still emit the canonical store list with 0 bytes so
  // the UI layout stays deterministic and informative.
  if (is_off_the_record || profile_dir_utf8.empty()) {
    report.profile_dir_available = false;
    for (const ProfileStoreSpec& spec : kBoringProfileStores) {
      ProfileStoreFileEntry entry;
      entry.relative_path = std::string(spec.relative_path);
      entry.label = std::string(spec.label);
      entry.is_directory = spec.is_directory;
      entry.exists = false;
      entry.size_bytes = 0;
      entry.file_count = 0;
      entry.formatted_size = FormatByteSize(0);
      entry.status = ProfileHealthStatus::kHealthy;
      report.stores.push_back(std::move(entry));
    }
    return report;
  }

  const std::filesystem::path root = Utf8ToPath(profile_dir_utf8);
  std::error_code root_ec;
  const std::filesystem::file_status root_status =
      std::filesystem::symlink_status(root, root_ec);
  const bool root_ok = !root_ec && std::filesystem::is_directory(root_status) &&
                       !std::filesystem::is_symlink(root_status);
  report.profile_dir_available = root_ok;

  for (const ProfileStoreSpec& spec : kBoringProfileStores) {
    ProfileStoreFileEntry entry;
    entry.relative_path = std::string(spec.relative_path);
    entry.label = std::string(spec.label);
    entry.is_directory = spec.is_directory;

    if (root_ok) {
      std::string_view rel = spec.relative_path;
      while (!rel.empty() && (rel.back() == '/' || rel.back() == '\\')) {
        rel.remove_suffix(1);
      }
      const std::filesystem::path target = root / Utf8ToPath(rel);
      std::error_code ec;
      const std::filesystem::file_status st =
          std::filesystem::symlink_status(target, ec);
      if (!ec && !std::filesystem::is_symlink(st)) {
        if (!spec.is_directory && std::filesystem::is_regular_file(st)) {
          const uint64_t sz = std::filesystem::file_size(target, ec);
          if (!ec) {
            entry.exists = true;
            entry.size_bytes = sz;
            entry.file_count = 1;
          }
        } else if (spec.is_directory && std::filesystem::is_directory(st)) {
          entry.exists = true;
          // Manual bounded iterative directory walk (never follows symlinks,
          // capped by both depth and total entries examined).
          struct DirFrame {
            std::filesystem::path dir;
            int depth;
          };
          std::vector<DirFrame> stack;
          stack.push_back({target, 0});
          size_t walked = 0;
          while (!stack.empty()) {
            DirFrame frame = std::move(stack.back());
            stack.pop_back();
            std::error_code iter_ec;
            std::filesystem::directory_iterator it(
                frame.dir,
                std::filesystem::directory_options::skip_permission_denied,
                iter_ec);
            if (iter_ec) {
              continue;
            }
            std::filesystem::directory_iterator end_it;
            for (; it != end_it; it.increment(iter_ec)) {
              if (iter_ec) {
                iter_ec.clear();
                break;
              }
              if (walked >= kMaxProfileDirEntriesWalked) {
                entry.walk_truncated = true;
                stack.clear();
                break;
              }
              ++walked;
              std::error_code item_ec;
              const std::filesystem::path item_path = it->path();
              const std::filesystem::file_status item_st =
                  std::filesystem::symlink_status(item_path, item_ec);
              if (item_ec || std::filesystem::is_symlink(item_st)) {
                continue;
              }
              if (std::filesystem::is_regular_file(item_st)) {
                const uint64_t item_sz =
                    std::filesystem::file_size(item_path, item_ec);
                if (!item_ec) {
                  entry.size_bytes = SaturatingAdd(entry.size_bytes, item_sz);
                  ++entry.file_count;
                }
              } else if (std::filesystem::is_directory(item_st) &&
                         frame.depth < kMaxProfileDirWalkDepth) {
                stack.push_back({item_path, frame.depth + 1});
              }
            }
          }
        }
      }
    }

    entry.formatted_size = FormatByteSize(entry.size_bytes);
    entry.status = ClassifyStoreHealth(
        entry.size_bytes, spec.large_threshold_bytes,
        spec.attention_threshold_bytes);
    if (entry.exists) {
      ++report.existing_store_count;
    }
    if (entry.status == ProfileHealthStatus::kLarge) {
      ++report.large_count;
    } else if (entry.status == ProfileHealthStatus::kAttention) {
      ++report.attention_count;
    }
    report.total_bytes = SaturatingAdd(report.total_bytes, entry.size_bytes);
    report.overall_status = MaxHealthStatus(report.overall_status, entry.status);
    report.stores.push_back(std::move(entry));
  }

  const ProfileHealthStatus total_status = ClassifyStoreHealth(
      report.total_bytes, kProfileTotalLargeBytes, kProfileTotalAttentionBytes);
  report.overall_status = MaxHealthStatus(report.overall_status, total_status);
  report.formatted_total_size = FormatByteSize(report.total_bytes);
  return report;
}

StorageFootprintReport BuildStorageFootprintReport(
    const std::vector<RawSiteStorageEntry>& raw_storage,
    const std::vector<RawCookieMeta>& raw_cookies,
    ProfileStoreHealthReport profile_health,
    int64_t now_ms,
    bool is_off_the_record,
    bool hosts_pre_resolved) {
  StorageFootprintReport report;
  report.is_off_the_record = is_off_the_record;
  report.scanned_at_ms = now_ms;
  report.profile_health = std::move(profile_health);
  if (is_off_the_record) {
    report.profile_health.is_off_the_record = true;
  }

  std::map<std::string, SiteStorageFootprint> by_site;
  std::map<std::string, CookieDomainSummary> cookies_by_domain;

  const size_t storage_limit =
      std::min(raw_storage.size(), kMaxRawStorageEntries);
  for (size_t i = 0; i < storage_limit; ++i) {
    const RawSiteStorageEntry& raw = raw_storage[i];
    const std::string site = hosts_pre_resolved
                                 ? SanitizePreResolvedHost(raw.host)
                                 : ExtractRegistrableHost(raw.host);
    if (site.empty()) {
      continue;
    }
    SiteStorageFootprint& agg = by_site[site];
    if (agg.site.empty()) {
      agg.site = site;
    }

    switch (raw.kind) {
      case StorageItemKind::kCache:
        agg.cache_bytes = SaturatingAdd(agg.cache_bytes, raw.bytes);
        report.total_cache_bytes =
            SaturatingAdd(report.total_cache_bytes, raw.bytes);
        break;
      case StorageItemKind::kDomStorage:
        agg.dom_storage_bytes = SaturatingAdd(agg.dom_storage_bytes, raw.bytes);
        report.total_dom_storage_bytes =
            SaturatingAdd(report.total_dom_storage_bytes, raw.bytes);
        break;
      case StorageItemKind::kServiceWorkers:
        agg.service_worker_bytes =
            SaturatingAdd(agg.service_worker_bytes, raw.bytes);
        report.total_service_worker_bytes =
            SaturatingAdd(report.total_service_worker_bytes, raw.bytes);
        break;
      case StorageItemKind::kCacheStorage:
        agg.cache_storage_bytes =
            SaturatingAdd(agg.cache_storage_bytes, raw.bytes);
        report.total_cache_storage_bytes =
            SaturatingAdd(report.total_cache_storage_bytes, raw.bytes);
        break;
      case StorageItemKind::kIndexedDb:
        agg.indexed_db_bytes = SaturatingAdd(agg.indexed_db_bytes, raw.bytes);
        report.total_indexed_db_bytes =
            SaturatingAdd(report.total_indexed_db_bytes, raw.bytes);
        break;
      case StorageItemKind::kFileSystems:
        agg.file_system_bytes = SaturatingAdd(agg.file_system_bytes, raw.bytes);
        report.total_file_system_bytes =
            SaturatingAdd(report.total_file_system_bytes, raw.bytes);
        break;
      case StorageItemKind::kOtherBloat:
        agg.other_bloat_bytes = SaturatingAdd(agg.other_bloat_bytes, raw.bytes);
        report.total_other_bloat_bytes =
            SaturatingAdd(report.total_other_bloat_bytes, raw.bytes);
        break;
    }

    agg.total_bloat_bytes = SaturatingAdd(agg.total_bloat_bytes, raw.bytes);
    report.total_reclaimable_bloat_bytes =
        SaturatingAdd(report.total_reclaimable_bloat_bytes, raw.bytes);
    agg.bloat_categories_mask |=
        (KindToCategoryMask(raw.kind) & kReclaimableBloatMask);
    if (raw.last_access_ms > agg.last_access_ms) {
      agg.last_access_ms = raw.last_access_ms;
    }
  }

  const size_t cookie_limit = std::min(raw_cookies.size(), kMaxRawCookieEntries);
  const int64_t long_lived_horizon_ms = kLongLivedCookieDays * kMsPerDay;
  const int64_t stale_horizon_ms = kStaleCookieDays * kMsPerDay;

  for (size_t i = 0; i < cookie_limit; ++i) {
    const RawCookieMeta& cookie = raw_cookies[i];
    const std::string domain = hosts_pre_resolved
                                   ? SanitizePreResolvedHost(cookie.domain)
                                   : ExtractRegistrableHost(cookie.domain);
    if (domain.empty()) {
      continue;
    }

    const bool persistent = cookie.is_persistent || cookie.expiry_ms > 0;
    const bool long_lived = persistent && now_ms > 0 &&
                            cookie.expiry_ms > now_ms &&
                            (cookie.expiry_ms - now_ms) > long_lived_horizon_ms;
    const bool stale = now_ms > 0 && cookie.last_access_ms > 0 &&
                       now_ms > cookie.last_access_ms &&
                       (now_ms - cookie.last_access_ms) > stale_horizon_ms;
    const bool third_party_or_long_lived = cookie.is_third_party || long_lived;

    SiteStorageFootprint& site_agg = by_site[domain];
    if (site_agg.site.empty()) {
      site_agg.site = domain;
    }
    ++site_agg.cookie_count;
    if (persistent) {
      ++site_agg.persistent_cookie_count;
    } else {
      ++site_agg.session_cookie_count;
    }
    if (long_lived) {
      ++site_agg.long_lived_cookie_count;
    }
    if (stale) {
      ++site_agg.stale_cookie_count;
    }
    if (third_party_or_long_lived) {
      ++site_agg.third_party_or_long_lived_count;
    }
    if (cookie.last_access_ms > site_agg.last_access_ms) {
      site_agg.last_access_ms = cookie.last_access_ms;
    }

    CookieDomainSummary& dom_agg = cookies_by_domain[domain];
    if (dom_agg.domain.empty()) {
      dom_agg.domain = domain;
    }
    ++dom_agg.total_cookies;
    if (persistent) {
      ++dom_agg.persistent_cookies;
    } else {
      ++dom_agg.session_cookies;
    }
    if (long_lived) {
      ++dom_agg.long_lived_cookies;
    }
    if (stale) {
      ++dom_agg.stale_cookies;
    }
    if (third_party_or_long_lived) {
      ++dom_agg.third_party_or_long_lived_cookies;
    }
    if (cookie.last_access_ms > dom_agg.last_access_ms) {
      dom_agg.last_access_ms = cookie.last_access_ms;
    }

    ++report.cookie_jar.total_cookies;
    if (persistent) {
      ++report.cookie_jar.persistent_cookies;
    } else {
      ++report.cookie_jar.session_cookies;
    }
    if (long_lived) {
      ++report.cookie_jar.long_lived_cookies;
    }
    if (stale) {
      ++report.cookie_jar.stale_cookies;
    }
    if (third_party_or_long_lived) {
      ++report.cookie_jar.third_party_or_long_lived_cookies;
    }
  }

  std::vector<SiteStorageFootprint> all_sites;
  all_sites.reserve(by_site.size());
  for (auto& [key, item] : by_site) {
    (void)key;
    item.bloat_categories_mask &= kReclaimableBloatMask;
    item.has_reclaimable_bloat =
        item.total_bloat_bytes > 0 || item.bloat_categories_mask != kNone;
    item.has_login_cookies = item.cookie_count > 0;
    item.formatted_bloat_size = FormatByteSize(item.total_bloat_bytes);
    if (item.has_reclaimable_bloat) {
      ++report.sites_with_bloat_count;
    }
    if (item.has_login_cookies) {
      ++report.sites_with_cookies_count;
    }
    all_sites.push_back(std::move(item));
  }

  std::sort(all_sites.begin(), all_sites.end(),
            [](const SiteStorageFootprint& a, const SiteStorageFootprint& b) {
              if (a.total_bloat_bytes != b.total_bloat_bytes) {
                return a.total_bloat_bytes > b.total_bloat_bytes;
              }
              if (a.cookie_count != b.cookie_count) {
                return a.cookie_count > b.cookie_count;
              }
              return a.site < b.site;
            });

  report.total_sites_count = all_sites.size();
  if (all_sites.size() > kMaxDisplayedStorageSites) {
    report.truncated_sites_count = all_sites.size() - kMaxDisplayedStorageSites;
    all_sites.resize(kMaxDisplayedStorageSites);
  }
  report.sites = std::move(all_sites);
  report.formatted_total_bloat_size =
      FormatByteSize(report.total_reclaimable_bloat_bytes);

  std::vector<CookieDomainSummary> all_cookie_domains;
  all_cookie_domains.reserve(cookies_by_domain.size());
  for (auto& [key, dom] : cookies_by_domain) {
    (void)key;
    all_cookie_domains.push_back(std::move(dom));
  }
  std::sort(all_cookie_domains.begin(), all_cookie_domains.end(),
            [](const CookieDomainSummary& a, const CookieDomainSummary& b) {
              if (a.total_cookies != b.total_cookies) {
                return a.total_cookies > b.total_cookies;
              }
              if (a.long_lived_cookies != b.long_lived_cookies) {
                return a.long_lived_cookies > b.long_lived_cookies;
              }
              return a.domain < b.domain;
            });
  report.cookie_jar.total_domains = all_cookie_domains.size();
  if (all_cookie_domains.size() > kMaxCookieAuditDomains) {
    all_cookie_domains.resize(kMaxCookieAuditDomains);
  }
  report.cookie_jar.top_domains = std::move(all_cookie_domains);
  return report;
}

CleanBloatPlan PlanCleanBloatKeepLogins(const StorageFootprintReport& report,
                                        std::string_view site_or_all,
                                        bool site_pre_resolved) {
  CleanBloatPlan plan;
  plan.preserves_cookies = true;
  if (report.is_off_the_record) {
    plan.ok = false;
    plan.refused_off_the_record = true;
    plan.remove_category_mask = kNone;
    plan.error = "Storage cleanup is not available in private windows.";
    return plan;
  }

  const std::string_view trimmed = TrimAsciiWhitespace(site_or_all);
  const std::string lower_arg = AsciiLower(trimmed);
  if (lower_arg.empty() || lower_arg == "all" || lower_arg == "*") {
    plan.ok = true;
    plan.scope = CleanBloatScope::kAllSites;
    plan.remove_category_mask = kReclaimableBloatMask;
    plan.estimated_reclaim_bytes = report.total_reclaimable_bloat_bytes;
    plan.affected_site_count = report.sites_with_bloat_count;
    return plan;
  }

  const std::string normalized_site = site_pre_resolved
                                          ? SanitizePreResolvedHost(trimmed)
                                          : ExtractRegistrableHost(trimmed);
  if (normalized_site.empty()) {
    plan.ok = false;
    plan.remove_category_mask = kNone;
    plan.error = "Invalid site hostname for storage cleanup.";
    return plan;
  }

  plan.ok = true;
  plan.scope = CleanBloatScope::kSingleSite;
  plan.target_site = normalized_site;
  // Strictly non-cookie categories only: never include kCookies.
  plan.remove_category_mask = kReclaimableBloatMask & ~kCookies;
  for (const SiteStorageFootprint& item : report.sites) {
    if (item.site == normalized_site) {
      plan.estimated_reclaim_bytes = item.total_bloat_bytes;
      plan.affected_site_count = item.has_reclaimable_bloat ? 1 : 0;
      break;
    }
  }
  return plan;
}

ClearSiteCookiesPlan PlanClearSiteCookies(const StorageFootprintReport& report,
                                          std::string_view site,
                                          ClearCookiesMode mode,
                                          bool site_pre_resolved) {
  ClearSiteCookiesPlan plan;
  plan.mode = mode;
  if (report.is_off_the_record) {
    plan.ok = false;
    plan.refused_off_the_record = true;
    plan.remove_category_mask = kNone;
    plan.error = "Site cookies cannot be cleared here in private windows.";
    return plan;
  }

  const std::string_view trimmed = TrimAsciiWhitespace(site);
  const std::string lower_arg = AsciiLower(trimmed);
  if (lower_arg.empty() || lower_arg == "*" || lower_arg == "all") {
    plan.ok = false;
    plan.remove_category_mask = kNone;
    plan.error = "Choose a specific website before clearing cookies.";
    return plan;
  }

  const std::string normalized_site = site_pre_resolved
                                          ? SanitizePreResolvedHost(trimmed)
                                          : ExtractRegistrableHost(trimmed);
  if (normalized_site.empty()) {
    plan.ok = false;
    plan.remove_category_mask = kNone;
    plan.error = "Invalid site hostname for cookie removal.";
    return plan;
  }

  plan.ok = true;
  plan.target_site = normalized_site;
  plan.remove_category_mask = kCookies;
  for (const SiteStorageFootprint& item : report.sites) {
    if (item.site == normalized_site) {
      plan.estimated_cookie_count = (mode == ClearCookiesMode::kStaleOnly)
                                        ? item.stale_cookie_count
                                        : item.cookie_count;
      break;
    }
  }
  if (mode == ClearCookiesMode::kStaleOnly) {
    plan.confirmation_label =
        "Clear stale cookies (>90d) for " + normalized_site;
  } else {
    plan.confirmation_label =
        "Clear all cookies for " + normalized_site + " (signs you out)";
  }
  return plan;
}

}  // namespace boring::storage
