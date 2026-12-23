// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_

#include <cstddef>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "base/functional/callback_forward.h"
#include "base/memory/scoped_refptr.h"
#include "base/supports_user_data.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_proxy.h"
#include "content/public/browser/storage_partition_config.h"
#include "mojo/public/cpp/bindings/remote_set.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "services/network/public/mojom/network_context.mojom-forward.h"
#include "services/network/public/mojom/proxy_config_with_annotation.mojom.h"
#include "url/gurl.h"

namespace base {
class FilePath;
class SequencedTaskRunner;
}  // namespace base

namespace content {
class BrowserContext;
}  // namespace content

namespace boring::containers {

// Per-BrowserContext Cookie Container cache, persistence coordinator, and live
// per-container ProxyConfigClient isolation controller.
//
// Design invariants:
//   - Loads `<profile>/boring_containers.json` once when first attached to a
//     BrowserContext so ChromeContentBrowserClient::GetStoragePartitionConfigForSite
//     and ConfigureNetworkContextParams perform zero disk I/O on hot paths.
//   - Off-the-record (Incognito / Guest OTR) contexts receive a read-only
//     in-memory snapshot: they never write `boring_containers.json`, never
//     create `.corrupt.bak` files, reject all rule and proxy mutations, and
//     force `in_memory = true` on every resolved non-default
//     StoragePartitionConfig.
//   - Non-HTTP(S) URLs (chrome://, chrome-extension://, isolated-app://, etc.)
//     always resolve to Chromium's standard default StoragePartitionConfig.
//   - Containers with mode != kInherit receive an isolated ProxyConfigClient
//     pipe owned by this service so OS/profile proxy updates never clobber the
//     container's proxy and container proxy edits apply live without restart.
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

  // Maps a Chromium StoragePartition relative path
  // (`Storage/ext/boring_container/<UPPER_HEX_12>`) back to its container ID
  // using the cached SHA-256[:6] lookup index.
  std::optional<std::string> FindContainerIdForRelativePartitionPath(
      const base::FilePath& relative_partition_path) const;

  // Returns the configured proxy for |container_id|, or kInherit when unknown.
  ContainerProxyConfig GetContainerProxy(std::string_view container_id) const;

  // Updates |container_id|'s proxy configuration, persists atomically on
  // regular profiles, and pushes a live OnProxyConfigUpdated() message to all
  // bound ProxyConfigClient remotes for that container.
  // Rejects all mutations when off-the-record or when |config| fails strict
  // validation (e.g. embedded credentials, PAC URLs, invalid ports).
  bool SetContainerProxy(std::string_view container_id,
                         const ContainerProxyConfig& config);

  // Applies per-container proxy routing to |network_context_params| when
  // |relative_partition_path| matches a non-default boring_container partition
  // whose proxy mode is not kInherit:
  //   - Sets initial_proxy_config with a validated ProxyConfigWithAnnotation.
  //   - Resets proxy_config_poller_client so OS proxy polling stops.
  //   - Replaces proxy_config_client_receiver with a new remote tracked in
  //     proxy_clients_[container_id] for live OnProxyConfigUpdated pushes.
  // Returns true iff a container proxy override was applied.
  bool MaybeApplyContainerProxyToNetworkContextParams(
      const base::FilePath& relative_partition_path,
      network::mojom::NetworkContextParams* network_context_params);

  // Returns the number of live ProxyConfigClient remotes bound to
  // |container_id|.
  size_t ActiveProxyClientCount(std::string_view container_id) const;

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

  void RebuildPartitionHashIndex();
  void PruneEmptyProxyClients();
  void PushLiveProxyConfigUpdate(const std::string& container_id,
                                 const ContainerProxyConfig& config);
  void PersistAsync();

  ContainerModel model_;
  std::string store_path_;
  bool is_off_the_record_ = false;
  bool can_safely_overwrite_ = false;
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;

  // UPPER_HEX_12(SHA256(container_id)[0..6]) -> container_id.
  std::map<std::string, std::string> partition_hash_to_container_id_;
  // Per-container live NetworkContext ProxyConfigClient remotes.
  std::map<std::string, mojo::RemoteSet<network::mojom::ProxyConfigClient>>
      proxy_clients_;
  // Last observed profile/OS initial proxy config used when an already-bound
  // container switches back to kInherit at runtime.
  std::optional<net::ProxyConfigWithAnnotation> last_profile_proxy_config_;
};

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_
