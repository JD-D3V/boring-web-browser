// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_

#include <memory>
#include <string>
#include <string_view>

#include "base/functional/callback_forward.h"
#include "base/memory/scoped_refptr.h"
#include "base/supports_user_data.h"
#include "components/boring/containers/container_model.h"
#include "content/public/browser/storage_partition_config.h"
#include "url/gurl.h"

namespace base {
class SequencedTaskRunner;
}  // namespace base

namespace content {
class BrowserContext;
}  // namespace content

namespace boring::containers {

// Per-BrowserContext Cookie Container cache and persistence coordinator.
//
// Design invariants:
//   - Loads `<profile>/boring_containers.json` once when first attached to a
//     BrowserContext so ChromeContentBrowserClient::GetStoragePartitionConfigForSite
//     performs zero disk I/O on the navigation hot path.
//   - Off-the-record (Incognito / Guest OTR) contexts receive a read-only
//     in-memory snapshot: they never write `boring_containers.json`, never
//     create `.corrupt.bak` files, reject all rule mutations, and force
//     `in_memory = true` on every resolved non-default StoragePartitionConfig.
//   - Non-HTTP(S) URLs (chrome://, chrome-extension://, isolated-app://, etc.)
//     always resolve to Chromium's standard default StoragePartitionConfig.
class ContainerService : public base::SupportsUserData::Data {
 public:
  // Returns the per-BrowserContext service, creating and attaching it on first
  // use. Returns nullptr when |browser_context| is null.
  static ContainerService* GetForBrowserContext(
      content::BrowserContext* browser_context);

  // Extracts the active container ID from a live StoragePartitionConfig.
  // Returns kDefaultContainerId ("default") when |config| is default or does
  // not belong to kContainerPartitionDomain ("boring_container").
  static std::string ContainerIdForStoragePartitionConfig(
      const content::StoragePartitionConfig& config);

  ContainerService(const ContainerService&) = delete;
  ContainerService& operator=(const ContainerService&) = delete;
  ~ContainerService() override;

  const ContainerModel& model() const { return model_; }
  bool is_off_the_record() const { return is_off_the_record_; }
  bool can_safely_overwrite() const { return can_safely_overwrite_; }
  const std::string& store_path() const { return store_path_; }

  // Resolves the StoragePartitionConfig for |site| from the cached model with
  // zero disk I/O. Forces `in_memory = true` whenever this context or
  // |browser_context| is off-the-record.
  content::StoragePartitionConfig ResolvePartitionConfigForSite(
      content::BrowserContext* browser_context,
      const GURL& site) const;

  // Builds a StoragePartitionConfig for an explicit container selection (such
  // as "Open link in container" or the LocationBarView container menu).
  // Unknown or default IDs resolve to StoragePartitionConfig::CreateDefault().
  content::StoragePartitionConfig BuildPartitionConfigForContainer(
      content::BrowserContext* browser_context,
      std::string_view container_id) const;

  // Updates or removes a site auto-open rule in the cached model and schedules
  // an atomic background save on regular profiles. Refuses all mutations and
  // disk writes when off-the-record.
  bool SetSiteRule(std::string_view raw_host,
                   std::string_view container_id,
                   bool include_subdomains = true);
  bool RemoveSiteRule(std::string_view raw_host);

  // Clears isolated browsing data for a non-default container partition via
  // ClearContainerStorageData(). Never clears Chromium's default partition.
  bool ClearContainerData(content::BrowserContext* browser_context,
                          std::string_view container_id,
                          base::OnceClosure callback);

 private:
  explicit ContainerService(content::BrowserContext* browser_context);

  void PersistAsync();

  ContainerModel model_;
  std::string store_path_;
  bool is_off_the_record_ = false;
  bool can_safely_overwrite_ = false;
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;
};

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_
