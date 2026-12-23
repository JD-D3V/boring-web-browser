// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_STORAGE_STORAGE_BRIDGE_H_
#define COMPONENTS_BORING_STORAGE_STORAGE_BRIDGE_H_

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

#include "components/boring/storage/storage_footprint.h"

namespace content {
class BrowserContext;
}

namespace boring::storage {

// GN-cycle-free bridge interface between chrome://boring-protection (in
// //components/boring/protection) and Chromium's BrowsingDataModel,
// CookieManager, and BrowsingDataRemover (implemented in
// chrome/browser/boring/storage_bridge_impl.cc inside chrome/browser:core).
//
// Security and privacy invariants:
//   - Strictly read-only in off-the-record (Incognito / Guest) profiles:
//     all cleanup/clear requests are unconditionally refused with zero writes
//     and profile store scanning performs zero disk I/O.
//   - CleanStorageBloatKeepLoginsAsync strictly excludes DATA_TYPE_COOKIES so
//     cleaning cached site bloat never signs users out.
//   - Zero cookie values or secret tokens are ever read, copied, or returned.

struct StorageCleanResult {
  bool ok = false;
  bool refused_off_the_record = false;
  bool preserved_logins = true;
  std::string scope;
  std::string action;
  uint64_t estimated_reclaimed_bytes = 0;
  uint32_t cookies_deleted = 0;
  std::string error;
  bool has_updated_report = false;
  StorageFootprintReport updated_report;
};

using StorageFootprintCallback = std::function<void(StorageFootprintReport)>;
using StorageCleanCallback = std::function<void(StorageCleanResult)>;

// Collects live per-site storage bloat, metadata-only cookie-jar audit stats,
// and off-UI Boring profile store sizes for |context|.
void GetStorageFootprintAsync(content::BrowserContext* context,
                              StorageFootprintCallback callback);

// Removes non-cookie reclaimable storage bloat (Cache + DOM storage /
// IndexedDB / ServiceWorkers / CacheStorage / FileSystems) for all sites
// (when |site_or_all| is empty, "all", or "*") or a single registrable host,
// strictly preserving all cookies and login sessions.
void CleanStorageBloatKeepLoginsAsync(content::BrowserContext* context,
                                      std::string_view site_or_all,
                                      StorageCleanCallback callback);

// Explicitly removes stale (>90d) or all cookies for one specific registrable
// |site| (never wildcard/all-sites). Refuses mutations in OTR profiles.
void ClearSiteCookiesAsync(content::BrowserContext* context,
                           std::string_view site,
                           ClearCookiesMode mode,
                           StorageCleanCallback callback);

}  // namespace boring::storage

#endif  // COMPONENTS_BORING_STORAGE_STORAGE_BRIDGE_H_
