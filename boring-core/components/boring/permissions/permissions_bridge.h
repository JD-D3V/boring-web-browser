// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PERMISSIONS_PERMISSIONS_BRIDGE_H_
#define COMPONENTS_BORING_PERMISSIONS_PERMISSIONS_BRIDGE_H_

#include <cstddef>
#include <string>
#include <string_view>

#include "components/boring/permissions/permissions_audit.h"

namespace content {
class BrowserContext;
}

namespace boring::permissions {

// GN-cycle-free bridge interface between chrome://boring-protection (in
// //components/boring/protection) and Chromium's HostContentSettingsMapFactory
// (implemented in chrome/browser/boring/permissions_bridge_impl.cc inside
// chrome/browser:core).
//
// Security and privacy invariants:
//   - Strictly read-only in off-the-record (Incognito / Guest) profiles:
//     all revocation requests are unconditionally refused with zero writes.
//   - Strictly preserves policy-managed (SettingSource::kPolicy) grants:
//     enterprise rules are surfaced as read-only and never revoked.

struct PermissionRevokeResult {
  bool ok = false;
  bool refused_off_the_record = false;
  size_t revoked_count = 0;
  size_t skipped_policy_managed = 0;
  std::string error;
  PermissionsAuditReport updated_report;
};

// Collects and audits active site permission grants for |context|.
PermissionsAuditReport GetSitePermissionsAudit(
    content::BrowserContext* context);

// Revokes one specific user-modifiable site permission grant for |context|.
// Refuses mutations in OTR profiles and skips policy-managed rules.
PermissionRevokeResult RevokeSitePermission(content::BrowserContext* context,
                                            std::string_view primary_pattern,
                                            std::string_view secondary_pattern,
                                            PermissionType type);

// Revokes matching user-modifiable site permission grants for |context|
// according to |mode| (and optional |site_filter| for kSingleSite).
// Refuses mutations in OTR profiles and skips policy-managed rules.
PermissionRevokeResult BulkRevokeSitePermissions(
    content::BrowserContext* context,
    BulkRevokeMode mode,
    std::string_view site_filter = std::string_view());

}  // namespace boring::permissions

#endif  // COMPONENTS_BORING_PERMISSIONS_PERMISSIONS_BRIDGE_H_
