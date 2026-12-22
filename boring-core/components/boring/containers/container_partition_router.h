// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_PARTITION_ROUTER_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_PARTITION_ROUTER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "components/boring/containers/container_model.h"

#if !defined(BORING_CONTAINERS_STANDALONE)
#include "base/functional/callback_forward.h"
#include "content/public/browser/storage_partition_config.h"
#include "url/gurl.h"

namespace content {
class BrowserContext;
}  // namespace content
#endif  // !defined(BORING_CONTAINERS_STANDALONE)

namespace boring::containers {

// Dedicated Chromium StoragePartition domain for Cookie Containers.
// Contains an underscore so it can never collide with:
//   - Chromium's default partition (empty domain "")
//   - Chrome Extension IDs (32-character lowercase [a-p] strings)
//   - Isolated Web App / GuestView / WebUI partition domains
inline constexpr std::string_view kContainerPartitionDomain =
    "boring_container";
inline constexpr size_t kMaxPartitionIdLength = kMaxIdLength;

// Pure C++20 description of the resolved StoragePartition target.
struct PartitionDescriptor {
  // True when routing stays in Chromium's standard default StoragePartition
  // (for example, the Personal "default" container or non-HTTP(S) URLs).
  bool is_default = true;
  // Empty when is_default is true; kContainerPartitionDomain otherwise.
  std::string partition_domain;
  // Empty when is_default is true; strictly lowercase [a-z0-9_-] starting
  // with [a-z0-9] otherwise.
  std::string partition_name;
  // Resolved container ID ("default" when is_default is true).
  std::string container_id = std::string(kDefaultContainerId);
  // True when an explicit site auto-open rule determined the container.
  bool matched_rule = false;
  std::string matched_rule_host;

  bool operator==(const PartitionDescriptor& other) const = default;
};

// Sanitizes |raw_id| into a strict lowercase [a-z0-9_-] partition ID starting
// with [a-z0-9] and capped at kMaxPartitionIdLength.
// Returns an empty string for "default" (case-insensitive) or inputs that
// sanitize to empty (signaling non-isolated standard default partition).
std::string SanitizePartitionId(std::string_view raw_id);

// Returns true iff |partition_id| is a valid non-default partition name
// (strictly lowercase [a-z0-9_-], starts with [a-z0-9], 1..kMaxPartitionIdLength,
// and never "default").
bool IsValidPartitionId(std::string_view partition_id);

// Returns true if |domain| could collide with Chromium's empty/default,
// extension (32-char [a-p]), IWA/app, or internal partition domains.
bool IsReservedChromiumPartitionDomain(std::string_view domain);

// Builds a strict PartitionDescriptor for |container_id|.
// "default" (case-insensitive) or invalid/empty IDs always resolve to the
// standard non-isolated default partition (is_default == true).
PartitionDescriptor BuildPartitionDescriptor(std::string_view container_id);

// Builds a PartitionDescriptor only if |container_id| exists in |model| and is
// non-default; otherwise resolves cleanly to the standard default partition.
PartitionDescriptor BuildPartitionDescriptorForContainer(
    const ContainerModel& model,
    std::string_view container_id);

// Resolves the target PartitionDescriptor for |host| using |model|'s site
// auto-open rules (longest dot-boundary host wins). If no rule matches and
// |current_container_id| names a valid non-default container in |model|, keeps
// |current_container_id|; otherwise returns the standard default partition.
PartitionDescriptor ResolvePartitionDescriptorForHost(
    const ContainerModel& model,
    std::string_view host,
    std::string_view current_container_id = "");

// Pure C++20 URL string wrapper over ResolvePartitionDescriptorForHost.
// Only http:// and https:// URLs route into isolated container partitions;
// chrome://, about:, file://, data:, javascript:, and invalid URLs always stay
// on the standard default partition.
PartitionDescriptor ResolvePartitionDescriptorForUrlString(
    const ContainerModel& model,
    std::string_view url_utf8,
    std::string_view current_container_id = "");

#if !defined(BORING_CONTAINERS_STANDALONE)

// Creates the Chromium 159 content::StoragePartitionConfig for |container_id|.
// "default" or invalid IDs return StoragePartitionConfig::CreateDefault().
// Non-default IDs return StoragePartitionConfig::Create() under
// kContainerPartitionDomain ("boring_container") and the sanitized partition
// name, forcing in_memory when |browser_context| is off-the-record.
content::StoragePartitionConfig CreateContainerPartitionConfig(
    content::BrowserContext* browser_context,
    std::string_view container_id,
    bool in_memory = false);

// Resolves the Chromium 159 content::StoragePartitionConfig for |url| against
// |model|'s site auto-open rules and optional |current_container_id|.
// Non-HTTP(S) URLs and the default container always resolve to
// StoragePartitionConfig::CreateDefault().
content::StoragePartitionConfig ResolveStoragePartitionConfigForUrl(
    content::BrowserContext* browser_context,
    const ContainerModel& model,
    const GURL& url,
    std::string_view current_container_id = "",
    bool in_memory = false);

// Explicitly clears cookies, DOM storage, IndexedDB, CacheStorage, Service
// Workers, and related site data inside the isolated StoragePartition for
// |container_id| via BrowserContext::GetStoragePartition() and
// StoragePartition::ClearData().
//
// Safety invariants:
//   - Refuses to clear Chromium's standard default partition ("default" or
//     invalid IDs), invokes |callback| if non-null, and returns false.
//   - When |remove_mask| is 0, clears all container browsing data except the
//     shared shader cache (~StoragePartition::REMOVE_DATA_MASK_SHADER_CACHE).
//   - Zero automatic network calls.
bool ClearContainerStorageData(content::BrowserContext* browser_context,
                               std::string_view container_id,
                               base::OnceClosure callback,
                               uint32_t remove_mask = 0,
                               bool in_memory = false,
                               bool create_if_unloaded = true);

#endif  // !defined(BORING_CONTAINERS_STANDALONE)

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_PARTITION_ROUTER_H_
