// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_

#include <cstddef>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/functional/callback_forward.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/supports_user_data.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_proxy.h"
#include "components/boring/containers/container_store.h"
#include "content/public/browser/storage_partition_config.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "services/network/public/mojom/network_context.mojom-forward.h"
#include "services/network/public/mojom/proxy_config_with_annotation.mojom.h"
#include "url/gurl.h"

class PrefService;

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
  bool is_loaded() const { return is_loaded_; }
  bool can_safely_overwrite() const { return can_safely_overwrite_; }
  const std::string& store_path() const { return store_path_; }

  // Registers a one-shot observer invoked once asynchronous loading of
  // `boring_containers.json` finishes on `io_task_runner_`. Invokes |callback|
  // immediately if the store has already finished loading.
  void AddReadyCallback(base::OnceClosure callback);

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

  // Returns true when enterprise policy forbids per-container proxy overrides
  // (either Chromium's corporate proxy pref `proxy_config::prefs::kProxy` is
  // managed OR `BoringContainerProxyAllowed` / `boring.containers.proxy_allowed`
  // is locked/set to false).
  static bool IsContainerProxyDisallowedByPolicy(const PrefService* prefs);
  bool IsContainerProxyDisallowedByPolicy() const;

  // Attaches an explicit PrefService* for unit tests (production callers pass
  // PrefService* directly or resolve via user_prefs::UserPrefs::Get()).
  void SetPrefServiceForTesting(const PrefService* prefs);

  // Updates |container_id|'s proxy configuration, persists atomically on
  // regular profiles, and pushes a live OnProxyConfigUpdated() message through
  // all bound ContainerProxyBridge instances for that container.
  // Rejects all mutations when off-the-record, when |config| fails strict
  // validation (e.g. embedded credentials, PAC URLs, invalid ports), or when
  // enterprise proxy policy forbids container proxy overrides.
  bool SetContainerProxy(std::string_view container_id,
                         const ContainerProxyConfig& config,
                         const PrefService* prefs = nullptr);

  // Interposes a live forwarding ContainerProxyBridge on
  // |network_context_params| for EVERY non-default boring_container partition
  // (including containers starting in kInherit) while preserving
  // |proxy_config_poller_client| so Windows OS/VPN proxy polling stays alive:
  //   - In kInherit mode (or when enterprise proxy GPO disallows overrides),
  //     leaves initial_proxy_config untouched and forwards every live
  //     ProxyConfigMonitor::OnProxyConfigUpdated directly to the
  //     NetworkContext.
  //   - In kFixedServer / kDirect mode (when allowed by policy), sets
  //     initial_proxy_config and absorbs upstream OS proxy updates while
  //     caching them so reverting to kInherit immediately forwards the latest
  //     live profile proxy config.
  // Returns true iff a container proxy override was applied to
  // |network_context_params->initial_proxy_config|.
  bool MaybeApplyContainerProxyToNetworkContextParams(
      const base::FilePath& relative_partition_path,
      network::mojom::NetworkContextParams* network_context_params,
      const PrefService* prefs = nullptr);

  // Returns the number of live ContainerProxyBridge clients bound to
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
  class ContainerProxyBridge;
  struct PendingSiteRuleUpdate {
    bool remove = false;
    std::string raw_host;
    std::string container_id;
    bool include_subdomains = true;
    int64_t now_ms = 0;
  };
  struct PendingProxyUpdate {
    std::string container_id;
    ContainerProxyConfig config;
    int64_t now_ms = 0;
  };

  explicit ContainerService(content::BrowserContext* browser_context);

  static void DispatchAsyncLoadResult(std::shared_ptr<bool> alive,
                                      ContainerService* service,
                                      StoreLoadResult loaded);
  static void LoadContainerStoreOnBackgroundSequence(
      std::string store_path,
      int64_t now_ms,
      bool is_off_the_record,
      scoped_refptr<base::SequencedTaskRunner> reply_runner,
      std::shared_ptr<bool> alive,
      ContainerService* service);
  void StartAsyncLoad(int64_t now_ms);
  void LoadSynchronously(int64_t now_ms);
  void OnAsyncLoadComplete(StoreLoadResult loaded);
  const PrefService* ResolvePrefs(
      const PrefService* explicit_prefs = nullptr) const;
  bool EnsureIoTaskRunner();
  void RebuildPartitionHashIndex();
  void PruneEmptyProxyClients();
  void RemoveBridge(ContainerProxyBridge* bridge);
  bool ShouldForwardProfileProxy(std::string_view container_id,
                                 const PrefService* explicit_prefs = nullptr)
      const;
  void RecordLatestProfileProxyConfig(
      const net::ProxyConfigWithAnnotation& config);
  void PushLiveProxyConfigUpdate(const std::string& container_id,
                                 const ContainerProxyConfig& config,
                                 const PrefService* explicit_prefs = nullptr);
  void PersistAsync();

  raw_ptr<content::BrowserContext> browser_context_ = nullptr;
  raw_ptr<const PrefService> prefs_override_for_testing_ = nullptr;
  ContainerModel model_;
  std::string store_path_;
  bool is_off_the_record_ = false;
  bool is_loaded_ = false;
  bool can_safely_overwrite_ = false;
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;
  std::shared_ptr<bool> alive_token_;
  std::vector<PendingProxyUpdate> pending_proxy_updates_;
  std::vector<PendingSiteRuleUpdate> pending_site_rule_updates_;
  std::vector<base::OnceClosure> ready_callbacks_;

  // UPPER_HEX_12(SHA256(container_id)[0..6]) -> container_id.
  std::map<std::string, std::string> partition_hash_to_container_id_;
  // Per-container live forwarding ProxyConfigClient bridges (one per active
  // NetworkContext created for that non-default container partition).
  std::map<std::string, std::vector<std::unique_ptr<ContainerProxyBridge>>>
      proxy_bridges_;
  // Last observed profile/OS proxy config from ProxyConfigMonitor or initial
  // NetworkContextParams, forwarded live whenever a container is in kInherit
  // mode or reverts from an override back to kInherit.
  std::optional<net::ProxyConfigWithAnnotation> last_profile_proxy_config_;
};

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_SERVICE_H_
