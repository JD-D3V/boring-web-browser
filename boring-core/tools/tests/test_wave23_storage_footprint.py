#!/usr/bin/env python3
"""Offline tests for Wave 23C: Profile Health, Per-Site Storage Footprint
Manager ("Clean Bloat, Keep Logins") & Cookie-Jar Audit.

Compiles and executes the real production C++20 module directly:
  - components/boring/storage/storage_footprint.cc

Also verifies:
  - Interactive Node DOM tests for `#storage-footprint-box` inside
    `chrome://boring-protection` (profile health stores, cookie-jar audit,
    top storage sites with bloat vs cookies badges, 1-click Clean bloat
    (keep logins), per-site bloat clear, explicit confirmed per-site stale/all
    cookie clear, OTR disabled state, partial-DOM null safety, zero innerHTML)
  - Static source contracts for `storage_bridge_impl.cc` (Chromium 159
    BrowsingDataModel, CookieManager, off-UI ThreadPool MayBlock scan,
    BrowsingDataRemover DATA_TYPE_CACHE | DATA_TYPE_DOM_STORAGE strictly
    excluding DATA_TYPE_COOKIES, zero cookie.Value()/cookie.Name() reads,
    strict OTR/Guest guards) and `protection_ui.cc` / `site_rules_handler.cc`
  - Pure C++20 dep hygiene, `gn format --dry-run`, `patch_budget.py`,
    `check_connections.py`, zero em dashes, zero BOMs, zero zero-byte files,
    zero forbidden word, zero Quad9 inside `function load(s)`
  - Standalone and read-only Chromium 159 `clang-cl /Zs /WX` on
    `storage_footprint.cc`, `storage_bridge_impl.cc`,
    `site_rules_handler.cc`, and `protection_ui.cc`

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_storage_footprint.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"

STORAGE_DIR = BORING / "storage"
STORAGE_H = STORAGE_DIR / "storage_footprint.h"
STORAGE_CC = STORAGE_DIR / "storage_footprint.cc"
STORAGE_BRIDGE_H = STORAGE_DIR / "storage_bridge.h"
STORAGE_GN = STORAGE_DIR / "BUILD.gn"

STORAGE_BRIDGE_IMPL_CC = (
    CORE / "chromium_src" / "chrome" / "browser" / "boring" / "storage_bridge_impl.cc"
)

PROTECTION_DIR = BORING / "protection"
PROTECTION_UI_CC = PROTECTION_DIR / "protection_ui.cc"
SITE_RULES_H = PROTECTION_DIR / "site_rules_handler.h"
SITE_RULES_CC = PROTECTION_DIR / "site_rules_handler.cc"
PROTECTION_GN = PROTECTION_DIR / "BUILD.gn"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

EM_DASH_RE = re.compile(
    "(?:"
    + chr(0x2014)
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;"
    + "|"
    + "\\\\"
    + "u"
    + "2014)",
    re.IGNORECASE,
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import page_checks  # noqa: E402
import patch_budget  # noqa: E402

PROBE_SOURCE = r"""
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/storage/storage_footprint.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using namespace boring::storage;

void WriteBytes(const std::filesystem::path& path, size_t count) {
  std::filesystem::create_directories(path.parent_path());
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  std::string chunk(4096, 'x');
  size_t remaining = count;
  while (remaining > 0) {
    const size_t n = remaining < chunk.size() ? remaining : chunk.size();
    out.write(chunk.data(), static_cast<std::streamsize>(n));
    remaining -= n;
  }
}

void TestRegistrableHostAndFormatting() {
  CHECK(ExtractRegistrableHost("https://cdn.app.example.com:8443/a?b=1") ==
        "example.com");
  CHECK(ExtractRegistrableHost("https://user:pass@mail.example.org/inbox") ==
        "example.org");
  CHECK(ExtractRegistrableHost(".sub.bbc.co.uk.") == "bbc.co.uk");
  CHECK(ExtractRegistrableHost("docs.project.github.io") ==
        "project.github.io");
  CHECK(ExtractRegistrableHost("127.0.0.1:8080") == "127.0.0.1");
  CHECK(ExtractRegistrableHost("https://[::1]:3000/test") == "[::1]");
  CHECK(ExtractRegistrableHost("LOCALHOST") == "localhost");
  CHECK(ExtractRegistrableHost("*").empty());
  CHECK(ExtractRegistrableHost("").empty());
  CHECK(ExtractRegistrableHost("bad\nhost.com").empty());
  CHECK(ExtractRegistrableHost("bad..example.com").empty());

  // Pre-resolved PSL domains (e.g. private or multi-label public suffixes not
  // in the standalone fallback table) MUST stay intact without truncation.
  CHECK(SanitizePreResolvedHost("https://MYBLOG.BLOGSPOT.COM:443/post") ==
        "myblog.blogspot.com");
  CHECK(SanitizePreResolvedHost("c.k12.ca.us") == "c.k12.ca.us");
  CHECK(SanitizePreResolvedHost("store.myshopify.com") ==
        "store.myshopify.com");
  CHECK(SanitizePreResolvedHost("api.workers.dev") == "api.workers.dev");
  CHECK(SanitizePreResolvedHost("  myapp.web.app  ") == "myapp.web.app");

  CHECK(FormatByteSize(0) == "0 B");
  CHECK(FormatByteSize(512) == "512 B");
  CHECK(FormatByteSize(2048) == "2.0 KB");
  CHECK(FormatByteSize(5ULL * 1024ULL * 1024ULL) == "5.0 MB");
  CHECK(FormatByteSize(2ULL * 1024ULL * 1024ULL * 1024ULL) == "2.00 GB");

  CHECK(ClearCookiesModeFromString("stale") == ClearCookiesMode::kStaleOnly);
  CHECK(ClearCookiesModeFromString("ALL") == ClearCookiesMode::kAllForSite);
  CHECK(ClearCookiesModeFromString("") == ClearCookiesMode::kAllForSite);
  CHECK(!ClearCookiesModeFromString("invalid_mode").has_value());
}

void TestGroupingBloatVsCookiesAndKeepLoginsInvariant() {
  const int64_t now_ms = 1766500000000LL;
  const int64_t day = kMsPerDay;

  std::vector<RawSiteStorageEntry> storage;
  // Subdomains of video.example.com group under example.com.
  storage.push_back({"cdn.example.com", StorageItemKind::kCache,
                     10ULL * 1024ULL * 1024ULL, now_ms - 2 * day});
  storage.push_back({"app.example.com", StorageItemKind::kIndexedDb,
                     15ULL * 1024ULL * 1024ULL, now_ms - 1 * day});
  storage.push_back({"sw.example.com", StorageItemKind::kServiceWorkers,
                     2ULL * 1024ULL * 1024ULL, now_ms - 5 * day});
  storage.push_back({"fs.example.com", StorageItemKind::kFileSystems,
                     3ULL * 1024ULL * 1024ULL, now_ms - 3 * day});
  // Second smaller site: news.bbc.co.uk -> bbc.co.uk.
  storage.push_back({"news.bbc.co.uk", StorageItemKind::kCacheStorage,
                     4ULL * 1024ULL * 1024ULL, now_ms - 10 * day});
  storage.push_back({"sport.bbc.co.uk", StorageItemKind::kDomStorage,
                     1ULL * 1024ULL * 1024ULL, now_ms - 4 * day});
  // Invalid entry ignored cleanly.
  storage.push_back({"*", StorageItemKind::kCache, 999999ULL, now_ms});

  std::vector<RawCookieMeta> cookies;
  // example.com: 1 recent persistent short-lived, 1 long-lived (>90d) stale,
  // 1 session cookie, 1 third-party partitioned cookie.
  cookies.push_back({".example.com", true, false, now_ms + 30 * day,
                     now_ms - 1 * day});
  cookies.push_back({"auth.example.com", true, false, now_ms + 180 * day,
                     now_ms - 120 * day});
  cookies.push_back({"www.example.com", false, false, 0, now_ms - 2 * day});
  cookies.push_back({"embed.example.com", true, true, now_ms + 10 * day,
                     now_ms - 5 * day});
  // bank.example.org: login cookies only (0 bloat bytes).
  cookies.push_back({"login.bank.example.org", true, false, now_ms + 120 * day,
                     now_ms - 1 * day});
  cookies.push_back({"api.bank.example.org", false, false, 0, now_ms});

  const ProfileStoreHealthReport empty_health =
      ScanBoringProfileStoreHealth("", /*is_off_the_record=*/false);
  const StorageFootprintReport report = BuildStorageFootprintReport(
      storage, cookies, empty_health, now_ms, /*is_off_the_record=*/false);

  CHECK(!report.is_off_the_record);
  CHECK(report.total_sites_count == 3);
  CHECK(report.sites_with_bloat_count == 2);
  CHECK(report.sites_with_cookies_count == 2);
  CHECK(report.truncated_sites_count == 0);
  CHECK(report.total_reclaimable_bloat_bytes == 35ULL * 1024ULL * 1024ULL);
  CHECK(report.total_cache_bytes == 10ULL * 1024ULL * 1024ULL);
  CHECK(report.total_indexed_db_bytes == 15ULL * 1024ULL * 1024ULL);
  CHECK(report.total_service_worker_bytes == 2ULL * 1024ULL * 1024ULL);
  CHECK(report.total_file_system_bytes == 3ULL * 1024ULL * 1024ULL);
  CHECK(report.total_cache_storage_bytes == 4ULL * 1024ULL * 1024ULL);
  CHECK(report.total_dom_storage_bytes == 1ULL * 1024ULL * 1024ULL);

  // Sorted largest bloat first: example.com (30MB) -> bbc.co.uk (5MB) -> example.org (0B, 2 cookies).
  CHECK(report.sites.size() == 3);
  CHECK(report.sites[0].site == "example.com");
  CHECK(report.sites[0].total_bloat_bytes == 30ULL * 1024ULL * 1024ULL);
  CHECK(report.sites[0].cookie_count == 4);
  CHECK(report.sites[0].persistent_cookie_count == 3);
  CHECK(report.sites[0].session_cookie_count == 1);
  CHECK(report.sites[0].long_lived_cookie_count == 1);
  CHECK(report.sites[0].stale_cookie_count == 1);
  CHECK(report.sites[0].third_party_or_long_lived_count == 2);
  CHECK(report.sites[0].has_reclaimable_bloat);
  CHECK(report.sites[0].has_login_cookies);
  CHECK((report.sites[0].bloat_categories_mask & kCookies) == 0u);

  CHECK(report.sites[1].site == "bbc.co.uk");
  CHECK(report.sites[1].total_bloat_bytes == 5ULL * 1024ULL * 1024ULL);
  CHECK(report.sites[1].cookie_count == 0);

  CHECK(report.sites[2].site == "example.org");
  CHECK(report.sites[2].total_bloat_bytes == 0);
  CHECK(!report.sites[2].has_reclaimable_bloat);
  CHECK(report.sites[2].cookie_count == 2);
  CHECK(report.sites[2].has_login_cookies);

  // Cookie-jar audit summary.
  CHECK(report.cookie_jar.total_cookies == 6);
  CHECK(report.cookie_jar.persistent_cookies == 4);
  CHECK(report.cookie_jar.session_cookies == 2);
  CHECK(report.cookie_jar.long_lived_cookies == 2);
  CHECK(report.cookie_jar.stale_cookies == 1);
  CHECK(report.cookie_jar.third_party_or_long_lived_cookies == 3);
  CHECK(report.cookie_jar.total_domains == 2);
  CHECK(report.cookie_jar.top_domains.size() == 2);
  CHECK(report.cookie_jar.top_domains[0].domain == "example.com");
  CHECK(report.cookie_jar.top_domains[0].total_cookies == 4);

  // PlanCleanBloatKeepLogins: all sites MUST exclude kCookies!
  {
    const CleanBloatPlan all_plan = PlanCleanBloatKeepLogins(report, "");
    CHECK(all_plan.ok);
    CHECK(!all_plan.refused_off_the_record);
    CHECK(all_plan.scope == CleanBloatScope::kAllSites);
    CHECK(all_plan.preserves_cookies);
    CHECK((all_plan.remove_category_mask & kCookies) == 0u);
    CHECK((all_plan.remove_category_mask & kCache) != 0u);
    CHECK((all_plan.remove_category_mask & kDomStorage) != 0u);
    CHECK((all_plan.remove_category_mask & kServiceWorkers) != 0u);
    CHECK((all_plan.remove_category_mask & kCacheStorage) != 0u);
    CHECK((all_plan.remove_category_mask & kIndexedDb) != 0u);
    CHECK((all_plan.remove_category_mask & kFileSystems) != 0u);
    CHECK(all_plan.estimated_reclaim_bytes == 35ULL * 1024ULL * 1024ULL);
    CHECK(all_plan.affected_site_count == 2);
  }

  // PlanCleanBloatKeepLogins: single site canonicalizes & excludes kCookies!
  {
    const CleanBloatPlan site_plan =
        PlanCleanBloatKeepLogins(report, "https://sub.example.com/page");
    CHECK(site_plan.ok);
    CHECK(site_plan.scope == CleanBloatScope::kSingleSite);
    CHECK(site_plan.target_site == "example.com");
    CHECK(site_plan.preserves_cookies);
    CHECK((site_plan.remove_category_mask & kCookies) == 0u);
    CHECK(site_plan.estimated_reclaim_bytes == 30ULL * 1024ULL * 1024ULL);
  }

  // PlanClearSiteCookies: rejects wildcard/empty (including whitespace-padded),
  // plans explicit per-site clear.
  {
    CHECK(!PlanClearSiteCookies(report, "").ok);
    CHECK(!PlanClearSiteCookies(report, "   ").ok);
    CHECK(!PlanClearSiteCookies(report, "*").ok);
    CHECK(!PlanClearSiteCookies(report, " * ").ok);
    CHECK(!PlanClearSiteCookies(report, "all").ok);
    CHECK(!PlanClearSiteCookies(report, " all ").ok);
    CHECK(!PlanClearSiteCookies(report, "\tALL\n").ok);

    const CleanBloatPlan padded_all = PlanCleanBloatKeepLogins(report, " all ");
    CHECK(padded_all.ok && padded_all.scope == CleanBloatScope::kAllSites);
    CHECK((padded_all.remove_category_mask & kCookies) == 0u);

    const ClearSiteCookiesPlan stale_plan = PlanClearSiteCookies(
        report, "auth.example.com", ClearCookiesMode::kStaleOnly);
    CHECK(stale_plan.ok);
    CHECK(stale_plan.target_site == "example.com");
    CHECK(stale_plan.remove_category_mask == kCookies);
    CHECK(stale_plan.estimated_cookie_count == 1);
    CHECK(stale_plan.confirmation_label.find("stale") != std::string::npos);

    const ClearSiteCookiesPlan all_site_plan = PlanClearSiteCookies(
        report, "example.com", ClearCookiesMode::kAllForSite);
    CHECK(all_site_plan.ok);
    CHECK(all_site_plan.target_site == "example.com");
    CHECK(all_site_plan.remove_category_mask == kCookies);
    CHECK(all_site_plan.estimated_cookie_count == 4);
    CHECK(all_site_plan.confirmation_label.find("signs you out") !=
          std::string::npos);
  }

  // Pre-resolved PSL hosts stay distinct and intact across report & planners.
  {
    std::vector<RawSiteStorageEntry> psl_storage;
    psl_storage.push_back({"myblog.blogspot.com", StorageItemKind::kCache,
                           5ULL * 1024ULL * 1024ULL, now_ms});
    psl_storage.push_back({"other.blogspot.com", StorageItemKind::kIndexedDb,
                           2ULL * 1024ULL * 1024ULL, now_ms});
    psl_storage.push_back({"c.k12.ca.us", StorageItemKind::kDomStorage,
                           1ULL * 1024ULL * 1024ULL, now_ms});
    std::vector<RawCookieMeta> psl_cookies;
    psl_cookies.push_back({"myblog.blogspot.com", true, false,
                           now_ms + 120 * day, now_ms - 100 * day});
    psl_cookies.push_back({"c.k12.ca.us", true, false, now_ms + 30 * day,
                           now_ms - 1 * day});
    const StorageFootprintReport psl_report = BuildStorageFootprintReport(
        psl_storage, psl_cookies, empty_health, now_ms,
        /*is_off_the_record=*/false, /*hosts_pre_resolved=*/true);
    CHECK(psl_report.total_sites_count == 3);
    CHECK(psl_report.sites[0].site == "myblog.blogspot.com");
    CHECK(psl_report.sites[1].site == "other.blogspot.com");
    CHECK(psl_report.sites[2].site == "c.k12.ca.us");

    const CleanBloatPlan psl_bloat = PlanCleanBloatKeepLogins(
        psl_report, "myblog.blogspot.com", /*site_pre_resolved=*/true);
    CHECK(psl_bloat.ok && psl_bloat.target_site == "myblog.blogspot.com");
    CHECK((psl_bloat.remove_category_mask & kCookies) == 0u);
    CHECK(psl_bloat.estimated_reclaim_bytes == 5ULL * 1024ULL * 1024ULL);

    const ClearSiteCookiesPlan psl_clear = PlanClearSiteCookies(
        psl_report, "c.k12.ca.us", ClearCookiesMode::kAllForSite,
        /*site_pre_resolved=*/true);
    CHECK(psl_clear.ok && psl_clear.target_site == "c.k12.ca.us");
    CHECK(psl_clear.estimated_cookie_count == 1);
  }

  // OTR refusal for both bloat cleanup and cookie clearing.
  {
    const StorageFootprintReport otr = BuildStorageFootprintReport(
        storage, cookies, empty_health, now_ms, /*is_off_the_record=*/true);
    CHECK(otr.is_off_the_record);
    const CleanBloatPlan p1 = PlanCleanBloatKeepLogins(otr, "");
    CHECK(!p1.ok && p1.refused_off_the_record && p1.remove_category_mask == 0u);
    const CleanBloatPlan p2 = PlanCleanBloatKeepLogins(otr, "example.com");
    CHECK(!p2.ok && p2.refused_off_the_record && p2.remove_category_mask == 0u);
    const ClearSiteCookiesPlan p3 =
        PlanClearSiteCookies(otr, "example.com", ClearCookiesMode::kAllForSite);
    CHECK(!p3.ok && p3.refused_off_the_record && p3.remove_category_mask == 0u);
  }
}

void TestStrictBounds() {
  const int64_t now_ms = 1766500000000LL;
  std::vector<RawSiteStorageEntry> storage;
  std::vector<RawCookieMeta> cookies;
  for (int i = 0; i < 260; ++i) {
    const std::string host = "site" + std::to_string(i) + ".example" +
                             std::to_string(i) + ".com";
    storage.push_back({host, StorageItemKind::kCache,
                       static_cast<uint64_t>(i + 1) * 1024ULL, now_ms});
    cookies.push_back({host, true, false, now_ms + 100 * kMsPerDay, now_ms});
  }
  const StorageFootprintReport report = BuildStorageFootprintReport(
      storage, cookies,
      ScanBoringProfileStoreHealth("", /*is_off_the_record=*/false), now_ms,
      /*is_off_the_record=*/false);
  CHECK(report.total_sites_count == 260);
  CHECK(report.sites.size() == kMaxDisplayedStorageSites);
  CHECK(report.truncated_sites_count == 60);
  // Largest site (i=259 -> 260 KB) must be sorted first.
  CHECK(report.sites[0].total_bloat_bytes == 260ULL * 1024ULL);
  CHECK(report.cookie_jar.total_domains == 260);
  CHECK(report.cookie_jar.top_domains.size() == kMaxCookieAuditDomains);
}

void TestProfileStoreHealthScanner(const std::string& profile_dir) {
  const std::filesystem::path root(
      std::u8string_view(reinterpret_cast<const char8_t*>(profile_dir.data()),
                         profile_dir.size()));

  WriteBytes(root / "boring_containers.json", 4096);
  WriteBytes(root / "boring_safety_log.json", 8192);
  WriteBytes(root / "Boring Notes", 16384);
  WriteBytes(root / "Boring Search Bangs", 2048);
  WriteBytes(root / "boring_named_sessions.json", 12288);
  WriteBytes(root / "boring_session_backup.json", 10240);
  // 600 KiB > 512 KiB large threshold for Boring Reader Prefs -> kLarge.
  WriteBytes(root / "Boring Reader Prefs", 600ULL * 1024ULL);
  WriteBytes(root / "Dictionaries" / "en-US.bdic", 32768);
  WriteBytes(root / "Dictionaries" / "sub" / "es-ES.bdic", 16384);

  const ProfileStoreHealthReport health =
      ScanBoringProfileStoreHealth(profile_dir, /*is_off_the_record=*/false);
  CHECK(!health.is_off_the_record);
  CHECK(health.profile_dir_available);
  CHECK(health.stores.size() == 8);
  CHECK(health.existing_store_count == 8);
  CHECK(health.large_count == 1);
  CHECK(health.attention_count == 0);
  CHECK(health.overall_status == ProfileHealthStatus::kLarge);

  bool checked_dicts = false;
  bool checked_reader = false;
  for (const ProfileStoreFileEntry& s : health.stores) {
    if (s.relative_path == "Dictionaries/") {
      CHECK(s.is_directory && s.exists);
      CHECK(s.file_count == 2);
      CHECK(s.size_bytes == 32768ULL + 16384ULL);
      CHECK(s.status == ProfileHealthStatus::kHealthy);
      checked_dicts = true;
    } else if (s.relative_path == "Boring Reader Prefs") {
      CHECK(s.exists && s.size_bytes == 600ULL * 1024ULL);
      CHECK(s.status == ProfileHealthStatus::kLarge);
      checked_reader = true;
    }
  }
  CHECK(checked_dicts);
  CHECK(checked_reader);

  // Grow Boring Reader Prefs past 2 MiB attention threshold -> kAttention.
  WriteBytes(root / "Boring Reader Prefs", 2200ULL * 1024ULL);
  const ProfileStoreHealthReport attention_health =
      ScanBoringProfileStoreHealth(profile_dir, /*is_off_the_record=*/false);
  CHECK(attention_health.attention_count == 1);
  CHECK(attention_health.overall_status == ProfileHealthStatus::kAttention);

  // OTR scan on the SAME populated directory MUST perform zero disk I/O.
  const ProfileStoreHealthReport otr_health =
      ScanBoringProfileStoreHealth(profile_dir, /*is_off_the_record=*/true);
  CHECK(otr_health.is_off_the_record);
  CHECK(!otr_health.profile_dir_available);
  CHECK(otr_health.total_bytes == 0);
  CHECK(otr_health.existing_store_count == 0);
  CHECK(otr_health.stores.size() == 8);
  for (const ProfileStoreFileEntry& s : otr_health.stores) {
    CHECK(!s.exists && s.size_bytes == 0);
  }
}

}  // namespace

int main(int argc, char** argv) {
  TestRegistrableHostAndFormatting();
  TestGroupingBloatVsCookiesAndKeepLoginsInvariant();
  TestStrictBounds();
  if (argc >= 2) {
    TestProfileStoreHealthScanner(argv[1]);
  }
  if (g_failures == 0) {
    std::cout << "WAVE23_STORAGE_FOOTPRINT_PROBE_OK\n";
    return 0;
  }
  return 1;
}
"""


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def extract_protection_script() -> str:
    return page_checks.protection_js()


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    if CHROMIUM_159_GN.is_file():
        return CHROMIUM_159_GN
    found = shutil.which("gn")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def _resolve_chromium_cmd(
    base_cmd: list[str],
    src: Path,
    gen_include: Path | None,
) -> list[str]:
    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_include)
    if "--" in cmd and (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ):
        cmd = cmd[cmd.index("--") + 1 :]
    if "/" in cmd[0] or "\\" in cmd[0]:
        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
    if gen_include is not None:
        remapped: list[str] = []
        for arg in cmd:
            if arg in ("-Igen", "/Igen"):
                remapped.append(f"-I{gen_include.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                remapped.append(f"-I{(gen_include / arg[6:]).as_posix()}")
            else:
                remapped.append(arg)
        cmd = remapped
    cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
    cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
    return cmd


class CompiledStorageFootprintProbeTest(unittest.TestCase):
    def test_storage_footprint_cpp20_runtime_probe(self) -> None:
        base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        with tempfile.TemporaryDirectory(prefix="boring-w23c-probe-", dir=base) as td:
            probe_cc = Path(td) / "wave23_storage_probe.cc"
            profile_dir = Path(td) / "fake_profile"
            profile_dir.mkdir(parents=True, exist_ok=True)
            probe_cc.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave23_storage_footprint_probe",
                [probe_cc, STORAGE_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe, str(profile_dir)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("WAVE23_STORAGE_FOOTPRINT_PROBE_OK", done.stdout)


class ProtectionUiStorageFootprintNodeTest(unittest.TestCase):
    def test_node_storage_footprint_ui_and_otr_guards(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")

        script = extract_protection_script()
        harness = r"""
const payload = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const byId = new Map();
const sent = [];

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class FakeElement {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this._id = '';
    this.className = '';
    this.classList = new FakeClassList();
    this.children = [];
    this.parentNode = null;
    this.dataset = {};
    this.attrs = {};
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.type = '';
    this.name = '';
    this.href = '';
    this.placeholder = '';
    this.htmlFor = '';
    this._text = '';
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id && byId.get(this._id) === this) byId.delete(this._id);
    this._id = String(v);
    if (this._id) byId.set(this._id, this);
  }
  get firstChild() { return this.children[0] || null; }
  get textContent() { return this._text; }
  set textContent(v) {
    this._text = String(v);
    if (this._text === '') {
      for (const ch of this.children) ch._unregister();
      this.children = [];
    }
  }
  _unregister() {
    if (this._id && byId.get(this._id) === this) byId.delete(this._id);
    for (const ch of this.children) ch._unregister();
  }
  append(...items) {
    for (const item of items) {
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.push(item);
      } else {
        this._text += String(item);
      }
    }
  }
  appendChild(item) { this.append(item); return item; }
  prepend(...items) {
    for (let i = items.length - 1; i >= 0; i--) {
      const item = items[i];
      if (item instanceof FakeElement) {
        item.parentNode = this;
        this.children.unshift(item);
      }
    }
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  dispatch(type, extra) {
    const ev = Object.assign({target: this, preventDefault() {}}, extra || {});
    for (const fn of (this.listeners[type] || [])) fn(ev);
  }
  click() { this.dispatch('click'); }
  focus() { document.activeElement = this; }
  blur() { if (document.activeElement === this) document.activeElement = null; }
  contains(node) {
    let cur = node;
    while (cur) { if (cur === this) return true; cur = cur.parentNode; }
    return false;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  querySelectorAll(sel) {
    const out = [];
    const walk = (n) => {
      for (const ch of n.children) {
        if (sel.startsWith('.')) {
          const cls = sel.slice(1);
          if (ch.className.split(/\s+/).includes(cls)) out.push(ch);
        } else if (ch.tagName === sel.toUpperCase()) {
          out.push(ch);
        }
        walk(ch);
      }
    };
    walk(this);
    return out;
  }
}

Object.defineProperty(FakeElement.prototype, 'innerHTML', {
  set() { throw new Error('innerHTML is forbidden in Protection UI'); },
  get() { return ''; },
});
FakeElement.prototype.insertAdjacentHTML = function() {
  throw new Error('insertAdjacentHTML is forbidden in Protection UI');
};

const root = new FakeElement('div');
function seed(id) {
  const n = new FakeElement('div');
  n.id = id;
  root.append(n);
  return n;
}
for (const id of [
  'scam-state', 'scam-desc', 'ads-state', 'ads-desc', 'off-sites-state',
  'off-sites', 'https-state', 'https-desc', 'webrtc-state', 'webrtc-desc',
  'webstore-state', 'lists-state', 'lists-age', 'hide-cookies', 'regional',
  'regional-lists', 'level-choice', 'level-standard', 'level-aggressive',
  'my-filters', 'save-filters', 'my-filters-status', 'filter-problems',
  'filter-problems-list', 'update-state', 'update-desc', 'check-update-row',
  'check-update', 'strip-params', 'skip-redirects', 'fingerprint',
  'stop-takeovers', 'warn-scam-tricks', 'no-bypass', 'confirm-off', 'keep-on',
  'turn-off', 'hide-ads', 'connections-own', 'user-list-rows',
  'user-list-address', 'add-user-list', 'user-list-status', 'connections-apps',
  'connections-hosts', 'memory-saver', 'memory-saver-desc', 'memory-level',
  'memory-moderate', 'memory-balanced', 'memory-maximum', 'never-sleep-state',
  'never-sleep', 'status',
]) seed(id);

const document = {
  activeElement: null,
  getElementById(id) { return byId.get(id) || null; },
  createElement(tag) { return new FakeElement(tag); },
  createElementNS(ns, tag) { return new FakeElement(tag); },
  querySelector(sel) { return root.querySelector(sel); },
  querySelectorAll(sel) { return root.querySelectorAll(sel); },
};
const chrome = { send(msg, args) { sent.push([msg, args || []]); } };
const window = {};
new Function('window', 'document', 'chrome', 'setInterval', 'clearInterval', payload.script)(
  window, document, chrome, () => 1, () => {}
);

function assert(cond, msg) {
  if (!cond) throw new Error('ASSERT FAILED: ' + msg);
}

function makeStorageState(isOtr) {
  return {
    isOffTheRecord: !!isOtr,
    scannedAtMs: 1766500000000,
    totalReclaimableBloatBytes: isOtr ? 0 : 26214400,
    formattedTotalBloatSize: isOtr ? '0 B' : '25.0 MB',
    totalSitesCount: isOtr ? 0 : 2,
    sitesWithBloatCount: isOtr ? 0 : 1,
    sitesWithCookiesCount: isOtr ? 0 : 2,
    truncatedSitesCount: 0,
    maxDisplayedSites: 200,
    sites: isOtr ? [] : [
      {
        site: 'video.example.com',
        totalBloatBytes: 26214400,
        formattedBloatSize: '25.0 MB',
        cacheBytes: 10485760,
        domStorageBytes: 1048576,
        serviceWorkerBytes: 0,
        cacheStorageBytes: 0,
        indexedDbBytes: 14680064,
        fileSystemBytes: 0,
        cookieCount: 5,
        persistentCookieCount: 4,
        sessionCookieCount: 1,
        longLivedCookieCount: 2,
        staleCookieCount: 1,
        thirdPartyOrLongLivedCount: 2,
        lastAccessMs: 1766400000000,
        hasReclaimableBloat: true,
        hasLoginCookies: true,
      },
      {
        site: 'xss-<img src=x onerror=alert(1)>.example.org',
        totalBloatBytes: 0,
        formattedBloatSize: '0 B',
        cacheBytes: 0,
        domStorageBytes: 0,
        serviceWorkerBytes: 0,
        cacheStorageBytes: 0,
        indexedDbBytes: 0,
        fileSystemBytes: 0,
        cookieCount: 2,
        persistentCookieCount: 2,
        sessionCookieCount: 0,
        longLivedCookieCount: 1,
        staleCookieCount: 0,
        thirdPartyOrLongLivedCount: 1,
        lastAccessMs: 1766450000000,
        hasReclaimableBloat: false,
        hasLoginCookies: true,
      },
    ],
    cookieJar: {
      totalCookies: isOtr ? 0 : 7,
      persistentCookies: isOtr ? 0 : 6,
      sessionCookies: isOtr ? 0 : 1,
      longLivedCookies: isOtr ? 0 : 3,
      staleCookies: isOtr ? 0 : 1,
      thirdPartyOrLongLivedCookies: isOtr ? 0 : 3,
      totalDomains: isOtr ? 0 : 2,
      topDomains: isOtr ? [] : [
        {domain: 'video.example.com', totalCookies: 5, persistentCookies: 4, sessionCookies: 1, longLivedCookies: 2, staleCookies: 1, thirdPartyOrLongLivedCookies: 2},
      ],
    },
    profileHealth: {
      isOffTheRecord: !!isOtr,
      profileDirAvailable: !isOtr,
      totalBytes: isOtr ? 0 : 524288,
      formattedTotalSize: isOtr ? '0 B' : '512.0 KB',
      overallStatus: 'healthy',
      overallStatusLabel: 'Healthy',
      existingStoreCount: isOtr ? 0 : 3,
      largeCount: 0,
      attentionCount: 0,
      stores: [
        {relativePath: 'boring_containers.json', label: 'Containers', isDirectory: false, exists: !isOtr, sizeBytes: isOtr ? 0 : 4096, fileCount: isOtr ? 0 : 1, formattedSize: isOtr ? '0 B' : '4.0 KB', status: 'healthy', statusLabel: 'Healthy'},
        {relativePath: 'Dictionaries/', label: 'Spellcheck dictionaries', isDirectory: true, exists: !isOtr, sizeBytes: isOtr ? 0 : 520192, fileCount: isOtr ? 0 : 2, formattedSize: isOtr ? '0 B' : '508.0 KB', status: 'healthy', statusLabel: 'Healthy'},
      ],
    },
  };
}

function makeBaseState(storage) {
  return {
    scam: 'ready', scamProblem: '', ads: 'ready', adsProblem: '',
    offSites: [], webStore: 'on', connections: [], userLists: [], apps: [],
    ai: {on: false, label: 'Off', host: '', canTurnOff: false},
    passwords: {show: false, stopped: false, canChange: false},
    folder: {available: true, dir: '', on: false, waiting: false, loading: false, savedAt: 0, error: '', message: '', changes: []},
    folderSync: {available: true, enabled: false, autoSync: true, dir: '', unlocked: false, syncing: false, state: 'disabled', statusLabel: 'Off', message: '', deviceId: '', lastSyncTimeMs: 0, syncCount: 0},
    isOffTheRecord: !!(storage && storage.isOffTheRecord),
    stopTakeovers: true, warnScamTricks: true, noBypass: false, hideSponsored: true,
    listDays: 0, listUpdates: true, listUpdatesAvailable: true,
    httpsFirst: true, httpsBalanced: true, webrtc: 'default_public_interface_only',
    stripParams: true, skipRedirects: true, fingerprint: true, hideCookies: true,
    update: 'ready', updateAuto: true, version: '1.0.0', level: 0, customRules: '',
    memory: {available: true, on: true, level: 1, managed: false}, neverSleep: [],
    storageFootprint: storage,
  };
}

// 1. Partial DOM null-safety: loadProtection works when #storage-footprint-box is absent.
window.loadProtection(makeBaseState(makeStorageState(false)));

// 2. Mount #storage-footprint-box and verify full interactive flow.
seed('storage-footprint-box');
sent.length = 0;
window.loadProtection(makeBaseState(makeStorageState(false)));

assert(byId.get('storage-footprint-badge').textContent === '25.0 MB bloat', 'badge text');
assert(byId.get('storage-footprint-summary').textContent.includes('25.0 MB reclaimable bloat'), 'summary bloat');
assert(byId.get('storage-footprint-summary').textContent.includes('7 cookies'), 'summary cookies');
assert(byId.get('storage-footprint-otr-note').hidden === true, 'normal window hides OTR note');
assert(byId.get('storage-profile-health-list').querySelectorAll('.storage-health-row').length === 2, 'profile health stores rendered');
assert(byId.get('storage-cookie-jar-list').querySelectorAll('.storage-cookie-row').length === 1, 'cookie jar domains rendered');

const siteRows = byId.get('storage-sites-list').querySelectorAll('.storage-site-item');
assert(siteRows.length === 2, '2 sites rendered');

// 1-click Clean bloat (keep logins).
sent.length = 0;
byId.get('storage-clean-bloat-all').click();
assert(sent.some(([m, a]) => m === 'boringCleanStorageBloat' && a[0] === ''), 'clean bloat all sent');

// Refresh button.
sent.length = 0;
byId.get('storage-footprint-refresh').click();
assert(sent.some(([m]) => m === 'boringGetStorageFootprint'), 'refresh sent');

// Per-site Clear non-login bloat.
const firstCleanBtn = siteRows[0].querySelector('.storage-site-clean-btn');
const secondCleanBtn = siteRows[1].querySelector('.storage-site-clean-btn');
assert(firstCleanBtn.disabled === false, 'site with bloat enabled');
assert(secondCleanBtn.disabled === true, 'site with 0 bloat disabled');
sent.length = 0;
firstCleanBtn.click();
assert(sent.some(([m, a]) => m === 'boringCleanStorageBloat' && a[0] === 'video.example.com'), 'per-site bloat clean sent');

// Explicit separate per-site cookie clear requires confirmation row click.
const cookieToggleBtn = siteRows[0].querySelector('.storage-site-cookies-btn');
const confirmRow = siteRows[0].querySelector('.storage-confirm-row');
assert(confirmRow.hidden === true, 'confirm row hidden initially');
sent.length = 0;
cookieToggleBtn.click();
assert(confirmRow.hidden === false, 'confirm row revealed on click');
assert(sent.length === 0, 'opening cookie confirmation sends nothing');

// Stale cookies clear.
siteRows[0].querySelector('.storage-site-cookies-stale-btn').click();
assert(sent.some(([m, a]) => m === 'boringClearSiteCookies' && a[0] === 'video.example.com' && a[1] === 'stale'), 'stale cookie clear sent');

// All cookies clear (signs out).
cookieToggleBtn.click();
sent.length = 0;
siteRows[0].querySelector('.storage-site-cookies-confirm-btn').click();
assert(sent.some(([m, a]) => m === 'boringClearSiteCookies' && a[0] === 'video.example.com' && a[1] === 'all'), 'all cookie clear sent');

// Clean result feedback messages.
window.showStorageCleanResult({
  ok: true, action: 'clean_bloat', scope: 'all', preservedLogins: true,
  state: makeStorageState(false),
});
assert(byId.get('storage-footprint-status').textContent.includes('cookies and logins kept'), 'bloat clean result status');

window.showStorageCleanResult({
  ok: true, action: 'clear_cookies', scope: 'video.example.com', cookiesDeleted: 5,
  state: makeStorageState(false),
});
assert(byId.get('storage-footprint-status').textContent.includes('Cleared 5 cookies for video.example.com.'), 'cookie clear result status');

// Error result without state must NOT wipe previously rendered sites or profile health.
window.showStorageCleanResult({
  ok: false, action: 'clear_cookies', scope: 'video.example.com',
  error: 'Unsupported cookie removal mode.',
});
assert(byId.get('storage-footprint-status').textContent === 'Unsupported cookie removal mode.', 'error status shown');
assert(byId.get('storage-sites-list').querySelectorAll('.storage-site-item').length === 2, 'sites preserved on error without state');
assert(byId.get('storage-profile-health-list').querySelectorAll('.storage-health-row').length === 2, 'profile health preserved on error without state');

// 3. OTR mode: read-only notice visible, all cleanup buttons disabled.
window.loadProtection(makeBaseState(makeStorageState(true)));
assert(byId.get('storage-footprint-otr-note').hidden === false, 'OTR note visible');
assert(byId.get('storage-clean-bloat-all').disabled === true, 'OTR disables clean bloat');
sent.length = 0;
byId.get('storage-clean-bloat-all').click();
assert(sent.length === 0, 'disabled clean bloat sends nothing in OTR');

console.log('WAVE23C_UI_OK');
"""
        done = subprocess.run(
            [node, "-e", harness],
            input=json.dumps({"script": script}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        self.assertEqual(
            done.returncode, 0, f"stdout={done.stdout}\nstderr={done.stderr}"
        )
        self.assertEqual(done.stdout.strip(), "WAVE23C_UI_OK")


class SecurityContractsHygieneAndBuildTest(unittest.TestCase):
    def test_storage_bridge_and_protection_ui_security_contracts(self) -> None:
        bridge = read(STORAGE_BRIDGE_IMPL_CC)
        prot = read(PROTECTION_UI_CC)
        srh = read(SITE_RULES_CC)

        # Bridge Chromium 159 APIs & strict login-safe / zero-secret invariants.
        for needle in (
            "BrowsingDataModel::BuildFromDisk",
            "ChromeBrowsingDataModelDelegate::CreateForProfile",
            "GetCookieManagerForBrowserProcess",
            "GetAllCookies",
            "base::MayBlock()",
            "BrowsingDataRemover::DATA_TYPE_CACHE",
            "BrowsingDataRemover::DATA_TYPE_DOM_STORAGE",
            "DATA_TYPE_COOKIES",
            "static_assert(",
            "CHECK_EQ(",
            "RemoveWithFilterAndReply",
            "IsOffTheRecord()",
            "IsGuestSession()",
            "IsPersistent()",
            "ExpiryDate()",
            "LastAccessDate()",
        ):
            self.assertIn(needle, bridge, f"Missing {needle} in storage_bridge_impl.cc")

        # Strict zero-cookie-secret guarantee: NEVER read cookie values or names!
        bridge_code = "\n".join(line.split("//", 1)[0] for line in bridge.splitlines())
        self.assertNotRegex(bridge_code, r"\b\.?Value\s*\(")
        self.assertNotRegex(bridge_code, r"\b\.?Name\s*\(")

        # Pre-resolved Chromium PSL domains must never be re-collapsed through
        # ExtractRegistrableHost, and error replies must gate state serialization.
        self.assertIn("SanitizePreResolvedHost(psl_domain)", bridge)
        self.assertNotIn("ExtractRegistrableHost(psl_domain)", bridge)
        self.assertIn("if (result.has_updated_report)", srh)

        # Handlers registered in both protection_ui.cc and site_rules_handler.cc.
        for msg in (
            '"boringGetStorageFootprint"',
            '"boringCleanStorageBloat"',
            '"boringClearSiteCookies"',
        ):
            self.assertIn(msg, prot)
            self.assertIn(msg, srh)

        # Strict OTR guards on every mutating handler in both files.
        for fn_name in (
            "void HandleCleanStorageBloat(",
            "void HandleClearSiteCookies(",
        ):
            idx = prot.index(fn_name)
            self.assertIn("IsOffTheRecord()", prot[idx : idx + 700])
        for fn_name in (
            "void SiteRulesHandler::HandleCleanStorageBloat(",
            "void SiteRulesHandler::HandleClearSiteCookies(",
        ):
            idx = srh.index(fn_name)
            self.assertIn("IsOffTheRecord()", srh[idx : idx + 700])

        # Protection UI hygiene: zero Quad9 inside load(s), zero innerHTML.
        prot_js = page_checks.protection_js()
        prot_html = page_checks.protection_html()
        load_start = prot_js.index("function load(s) {")
        load_end = prot_js.index("function say(", load_start)
        self.assertNotIn("Quad9", prot_js[load_start:load_end])
        self.assertNotIn("innerHTML", prot)
        self.assertNotIn("innerHTML", prot_js)
        self.assertNotIn("insertAdjacentHTML", prot)
        self.assertNotIn("insertAdjacentHTML", prot_js)
        self.assertIn('id="storage-footprint-box"', prot_html)

    def test_pure_cpp20_hygiene_gn_format_and_patch_budget(self) -> None:
        for path in (STORAGE_H, STORAGE_CC, STORAGE_BRIDGE_H):
            text = read(path)
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "net/',
                '#include "url/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} in {path.name}")

        gn_text = read(STORAGE_GN)
        self.assertIn('source_set("storage_footprint")', gn_text)
        self.assertIn('source_set("storage")', gn_text)
        gn_code = "\n".join(line.split("#", 1)[0] for line in gn_text.splitlines())
        self.assertNotIn("//chrome/", gn_code)
        self.assertNotIn("//content/", gn_code)
        self.assertNotIn("//base", gn_code)

        prot_gn = read(PROTECTION_GN)
        self.assertIn('"//components/boring/storage"', prot_gn)

        gn_exe = find_gn()
        if gn_exe is not None:
            for gn_file in (STORAGE_GN, PROTECTION_GN):
                done = subprocess.run(
                    [str(gn_exe), "format", "--dry-run", str(gn_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                    check=False,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed on {gn_file}: {done.stdout}{done.stderr}",
                )

        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"])
        self.assertEqual(report["check"]["violations"], [])

    def test_zero_em_dashes_zero_boms_zero_forbidden_word_and_connections(
        self,
    ) -> None:
        files = (
            STORAGE_H,
            STORAGE_CC,
            STORAGE_BRIDGE_H,
            STORAGE_GN,
            STORAGE_BRIDGE_IMPL_CC,
            PROTECTION_UI_CC,
            SITE_RULES_H,
            SITE_RULES_CC,
            PROTECTION_GN,
            Path(__file__).resolve(),
        )
        forbidden = "sen" + "ior"
        legacy_pref = f"boring.{forbidden}_safe_mode"
        for path in files:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            if path != Path(__file__).resolve():
                self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {path}")
            cleaned = text.replace(legacy_pref, "")
            self.assertNotRegex(
                cleaned, rf"(?i)\b{forbidden}\b", f"forbidden word in {path}"
            )

        self.assertEqual(check_connections.check(CORE), [])

    def test_clang_cl_strict_standalone_syntax_check(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed here")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 headers are not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)
        cmd = [
            str(clang_cl),
            "/nologo",
            "/Zs",
            "/std:c++20",
            "/EHsc",
            "/W4",
            "/WX",
            "/clang:-Wall",
            "/clang:-Wextra",
            "/clang:-Wexit-time-destructors",
            "/clang:-Wshadow",
            "/clang:-Werror",
            f"/I{CORE}",
            str(STORAGE_CC),
        ]
        done = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"standalone clang-cl /Zs /WX failed on storage_footprint.cc:\n"
            f"{done.stdout}\n{done.stderr}",
        )

    def test_clang_cl_strict_chromium_159_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (
                STORAGE_CC,
                "obj/components/boring/privacy/privacy/tracking_params.obj",
            ),
            (STORAGE_BRIDGE_IMPL_CC, "obj/chrome/browser/core/privacy_bridge.obj"),
            (
                SITE_RULES_CC,
                "obj/components/boring/protection/protection/site_rules_handler.obj",
            ),
            (
                PROTECTION_UI_CC,
                "obj/components/boring/protection/protection/protection_ui.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = _resolve_chromium_cmd(base_cmd, src, gen_include)
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wexit-time-destructors",
                        "/clang:-Wshadow",
                    ]
                )
                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                    check=False,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
