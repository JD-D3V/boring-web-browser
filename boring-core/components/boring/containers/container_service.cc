// Copyright 2026 boring. BSD style license.

#include "components/boring/containers/container_service.h"

#include <algorithm>
#include <utility>

#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/memory/ptr_util.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "base/time/time.h"
#include "components/boring/containers/container_partition_router.h"
#include "components/boring/containers/container_proxy.h"
#include "components/boring/containers/container_store.h"
#include "components/boring/core/boring_prefs.h"
#include "components/prefs/pref_service.h"
#include "components/proxy_config/proxy_config_pref_names.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "mojo/public/cpp/bindings/pending_receiver.h"
#include "mojo/public/cpp/bindings/pending_remote.h"
#include "mojo/public/cpp/bindings/receiver.h"
#include "mojo/public/cpp/bindings/remote.h"
#include "net/proxy_resolution/proxy_config.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "services/network/public/mojom/network_context.mojom.h"

namespace boring::containers {

namespace {

constexpr char kContainerServiceUserDataKey[] = "boring_container_service";

void PersistModelOnBackgroundSequence(std::string store_path,
                                      ContainerModel snapshot,
                                      bool can_safely_overwrite) {
  if (!can_safely_overwrite || store_path.empty()) {
    return;
  }
  SaveContainerStoreFile(store_path, snapshot, can_safely_overwrite);
}

void QuarantineStoreOnBackgroundSequence(std::string store_path) {
  if (store_path.empty()) {
    return;
  }
  QuarantineContainerStoreFile(store_path);
}

net::NetworkTrafficAnnotationTag ContainerProxyTrafficAnnotation() {
  return net::DefineNetworkTrafficAnnotation("boring_container_proxy", R"(
      semantics {
        sender: "Boring Browser Container Proxy"
        description:
          "Routes requests inside a user-configured Cookie Container through "
          "the HTTP, HTTPS, SOCKS4, or SOCKS5 proxy server explicitly entered "
          "by the user for that container, or forces direct connections for "
          "that container."
        trigger:
          "User explicitly configures a per-container proxy or Direct mode "
          "and browses inside that Cookie Container."
        data:
          "Standard web requests initiated by pages loaded inside the "
          "configured Cookie Container. Boring Browser never stores or embeds "
          "proxy passwords."
        destination: OTHER
        destination_other:
          "The local, VPN, or proxy server address explicitly configured by "
          "the user for this Cookie Container."
      }
      policy {
        cookies_allowed: YES
        cookies_store: "Isolated Cookie Container StoragePartition"
        setting:
          "Off by default (containers inherit system or profile proxy "
          "settings). Configured per container from the container badge menu."
        policy_exception_justification:
          "Strictly opt-in per-container routing with zero default hosts and "
          "zero unsolicited connections."
      })");
}

net::ProxyConfigWithAnnotation BuildProxyConfigWithAnnotation(
    const ContainerProxyConfig& proxy) {
  if (proxy.mode == ContainerProxyMode::kDirect) {
    return net::ProxyConfigWithAnnotation(net::ProxyConfig::CreateDirect(),
                                          ContainerProxyTrafficAnnotation());
  }
  if (proxy.mode == ContainerProxyMode::kFixedServer &&
      ValidateContainerProxyConfig(proxy).ok()) {
    net::ProxyConfig config;
    config.set_from_system(false);
    config.ClearAutomaticSettings();
    config.proxy_rules().ParseFromString(FormatChromiumProxyRules(proxy));
    const std::string bypass = FormatBypassRules(proxy);
    if (!bypass.empty()) {
      config.proxy_rules().bypass_rules.ParseFromString(bypass);
    }
    return net::ProxyConfigWithAnnotation(config,
                                          ContainerProxyTrafficAnnotation());
  }
  return net::ProxyConfigWithAnnotation::CreateDirect();
}

}  // namespace

// Forwarding ProxyConfigClient bridge sitting between the profile's
// ProxyConfigMonitor (upstream_receiver_) and a non-default container
// NetworkContext (downstream_remote_).
//
// Invariants:
//   - Always records the latest profile/OS ProxyConfigWithAnnotation received
//     from ProxyConfigMonitor so switching back to kInherit forwards the live
//     OS/VPN proxy config instead of forcing DIRECT.
//   - Forwards upstream updates directly to downstream when the container is
//     in kInherit mode OR when enterprise proxy policy forbids container proxy
//     overrides.
//   - Absorbs upstream updates while an allowed container override
//     (kFixedServer or kDirect) is active so OS proxy updates cannot clobber
//     container isolation.
//   - Automatically removes itself from ContainerService when the downstream
//     NetworkContext pipe closes.
class ContainerService::ContainerProxyBridge
    : public network::mojom::ProxyConfigClient {
 public:
  ContainerProxyBridge(
      ContainerService* owner,
      std::string container_id,
      mojo::PendingReceiver<network::mojom::ProxyConfigClient>
          upstream_receiver,
      mojo::PendingRemote<network::mojom::ProxyConfigClient> downstream_remote,
      std::optional<net::ProxyConfigWithAnnotation> initial_profile_config)
      : owner_(owner),
        container_id_(std::move(container_id)),
        latest_profile_config_(std::move(initial_profile_config)) {
    if (upstream_receiver.is_valid()) {
      upstream_receiver_.Bind(std::move(upstream_receiver));
      upstream_receiver_.set_disconnect_handler(
          base::BindOnce(&ContainerProxyBridge::OnUpstreamDisconnected,
                         base::Unretained(this)));
    }
    if (downstream_remote.is_valid()) {
      downstream_remote_.Bind(std::move(downstream_remote));
      downstream_remote_.set_disconnect_handler(
          base::BindOnce(&ContainerProxyBridge::OnDownstreamDisconnected,
                         base::Unretained(this)));
    }
  }

  ContainerProxyBridge(const ContainerProxyBridge&) = delete;
  ContainerProxyBridge& operator=(const ContainerProxyBridge&) = delete;
  ~ContainerProxyBridge() override = default;

  const std::string& container_id() const { return container_id_; }
  bool is_downstream_bound() const { return downstream_remote_.is_bound(); }

  // network::mojom::ProxyConfigClient:
  void OnProxyConfigUpdated(
      const net::ProxyConfigWithAnnotation& proxy_config) override {
    latest_profile_config_ = proxy_config;
    if (owner_) {
      owner_->RecordLatestProfileProxyConfig(proxy_config);
    }
    if (owner_ && owner_->ShouldForwardProfileProxy(container_id_) &&
        downstream_remote_.is_bound()) {
      downstream_remote_->OnProxyConfigUpdated(proxy_config);
    }
  }

  void FlushProxyConfig(FlushProxyConfigCallback callback) override {
    if (downstream_remote_.is_bound()) {
      downstream_remote_->FlushProxyConfig(std::move(callback));
    } else if (callback) {
      std::move(callback).Run();
    }
  }

  void ApplyEffectiveProxy(const ContainerProxyConfig& config,
                           bool policy_disallows_override) {
    if (!downstream_remote_.is_bound()) {
      return;
    }
    if (policy_disallows_override ||
        config.mode == ContainerProxyMode::kInherit) {
      if (latest_profile_config_.has_value()) {
        downstream_remote_->OnProxyConfigUpdated(*latest_profile_config_);
      } else if (owner_ && owner_->last_profile_proxy_config_.has_value()) {
        downstream_remote_->OnProxyConfigUpdated(
            *owner_->last_profile_proxy_config_);
      } else {
        downstream_remote_->OnProxyConfigUpdated(
            net::ProxyConfigWithAnnotation::CreateDirect());
      }
      return;
    }
    if (ValidateContainerProxyConfig(config).ok()) {
      downstream_remote_->OnProxyConfigUpdated(
          BuildProxyConfigWithAnnotation(config));
    }
  }

 private:
  void OnUpstreamDisconnected() { upstream_receiver_.reset(); }

  void OnDownstreamDisconnected() {
    downstream_remote_.reset();
    if (owner_) {
      // Erases `this` from owner_->proxy_bridges_; do not access members after.
      owner_->RemoveBridge(this);
    }
  }

  raw_ptr<ContainerService> owner_;
  std::string container_id_;
  mojo::Receiver<network::mojom::ProxyConfigClient> upstream_receiver_{this};
  mojo::Remote<network::mojom::ProxyConfigClient> downstream_remote_;
  std::optional<net::ProxyConfigWithAnnotation> latest_profile_config_;
};

// static
bool ContainerService::IsContainerProxyDisallowedByPolicy(
    const PrefService* prefs) {
  if (!prefs) {
    return false;
  }
  if (prefs->IsManagedPreference(proxy_config::prefs::kProxy)) {
    return true;
  }
  if (prefs->FindPreference(boring::prefs::kBoringContainerProxyAllowed) &&
      !prefs->GetBoolean(boring::prefs::kBoringContainerProxyAllowed)) {
    return true;
  }
  return false;
}

bool ContainerService::IsContainerProxyDisallowedByPolicy() const {
  return IsContainerProxyDisallowedByPolicy(ResolvePrefs());
}

void ContainerService::SetPrefServiceForTesting(const PrefService* prefs) {
  prefs_override_for_testing_ = prefs;
}

// static
ContainerService* ContainerService::GetForBrowserContext(
    content::BrowserContext* browser_context) {
  if (!browser_context) {
    return nullptr;
  }
  auto* service = static_cast<ContainerService*>(
      browser_context->GetUserData(kContainerServiceUserDataKey));
  if (!service) {
    auto owned = base::WrapUnique(new ContainerService(browser_context));
    service = owned.get();
    browser_context->SetUserData(kContainerServiceUserDataKey, std::move(owned));
  }
  return service;
}

// static
std::string ContainerService::ContainerIdForStoragePartitionConfig(
    const content::StoragePartitionConfig& config) {
  if (config.is_default() ||
      config.partition_domain() != kContainerPartitionDomain ||
      config.partition_name().empty()) {
    return std::string(kDefaultContainerId);
  }
  return config.partition_name();
}

ContainerService::ContainerService(content::BrowserContext* browser_context)
    : browser_context_(browser_context),
      is_off_the_record_(browser_context->IsOffTheRecord()) {
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  const base::FilePath profile_path = browser_context->GetPath();
  if (!profile_path.empty()) {
    store_path_ = ProfileStorePathUtf8(profile_path.AsUTF8Unsafe());
  }

  bool needs_async_quarantine = false;
  if (!store_path_.empty()) {
    LoadOptions options;
    // Never execute synchronous std::filesystem::copy_file on the UI thread
    // during construction; defer corrupt-file quarantine onto the MayBlock
    // ThreadPool sequence below (and never quarantine from OTR profiles).
    options.quarantine_corrupt_file = false;
    options.seed_default_presets_if_missing = true;
    options.now_ms = now_ms;
    StoreLoadResult loaded = LoadContainerStoreFile(store_path_, options);
    model_ = std::move(loaded.model);
    can_safely_overwrite_ =
        !is_off_the_record_ && loaded.can_safely_overwrite();
    needs_async_quarantine =
        !is_off_the_record_ &&
        (loaded.status == StoreIoStatus::kRecoveredPartial ||
         loaded.status == StoreIoStatus::kFallbackToDefault);
  } else {
    model_ = ContainerModel::CreateWithDefaultPresets(now_ms);
    can_safely_overwrite_ = false;
  }
  RebuildPartitionHashIndex();
  if (needs_async_quarantine) {
    ScheduleQuarantineAsync();
  }
}

ContainerService::~ContainerService() {
  proxy_bridges_.clear();
}

content::StoragePartitionConfig ContainerService::ResolvePartitionConfigForSite(
    content::BrowserContext* browser_context,
    const GURL& site) const {
  if (!browser_context || !site.is_valid() || !site.SchemeIsHTTPOrHTTPS()) {
    return content::StoragePartitionConfig::CreateDefault(browser_context);
  }
  return ResolveStoragePartitionConfigForUrl(
      browser_context, model_, site, /*current_container_id=*/"",
      /*in_memory=*/is_off_the_record_ || browser_context->IsOffTheRecord());
}

content::StoragePartitionConfig
ContainerService::BuildPartitionConfigForContainer(
    content::BrowserContext* browser_context,
    std::string_view container_id) const {
  if (!browser_context) {
    return content::StoragePartitionConfig::CreateDefault(nullptr);
  }
  const PartitionDescriptor desc =
      BuildPartitionDescriptorForContainer(model_, container_id);
  if (desc.is_default) {
    return content::StoragePartitionConfig::CreateDefault(browser_context);
  }
  return CreateContainerPartitionConfig(
      browser_context, desc.container_id,
      /*in_memory=*/is_off_the_record_ || browser_context->IsOffTheRecord());
}

std::optional<std::string>
ContainerService::FindContainerIdForRelativePartitionPath(
    const base::FilePath& relative_partition_path) const {
  if (relative_partition_path.empty()) {
    return std::nullopt;
  }
  const std::optional<std::string> hash_hex =
      ExtractContainerHashFromRelativePartitionPath(
          relative_partition_path.AsUTF8Unsafe());
  if (!hash_hex.has_value()) {
    return std::nullopt;
  }
  const auto it = partition_hash_to_container_id_.find(*hash_hex);
  if (it == partition_hash_to_container_id_.end()) {
    return std::nullopt;
  }
  return it->second;
}

ContainerProxyConfig ContainerService::GetContainerProxy(
    std::string_view container_id) const {
  const Container* container = model_.FindContainer(container_id);
  if (!container) {
    return MakeInheritProxyConfig();
  }
  return container->proxy;
}

bool ContainerService::SetContainerProxy(std::string_view container_id,
                                         const ContainerProxyConfig& config,
                                         const PrefService* prefs) {
  if (is_off_the_record_) {
    return false;
  }
  const PrefService* effective_prefs = ResolvePrefs(prefs);
  if (config.mode != ContainerProxyMode::kInherit &&
      IsContainerProxyDisallowedByPolicy(effective_prefs)) {
    return false;
  }
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  if (model_.SetContainerProxy(container_id, config, now_ms) !=
      ContainerStatus::kOk) {
    return false;
  }
  const Container* updated = model_.FindContainer(container_id);
  if (!updated) {
    return false;
  }
  PersistAsync();
  PushLiveProxyConfigUpdate(updated->id, updated->proxy, effective_prefs);
  return true;
}

bool ContainerService::MaybeApplyContainerProxyToNetworkContextParams(
    const base::FilePath& relative_partition_path,
    network::mojom::NetworkContextParams* network_context_params,
    const PrefService* prefs) {
  if (!network_context_params || relative_partition_path.empty()) {
    return false;
  }

  // Capture the profile's initial proxy config before potentially overriding
  // it so live kInherit transitions have the latest known profile config.
  std::optional<net::ProxyConfigWithAnnotation> initial_profile_config;
  if (network_context_params->initial_proxy_config.has_value()) {
    initial_profile_config = network_context_params->initial_proxy_config;
    last_profile_proxy_config_ = initial_profile_config;
  }

  const std::optional<std::string> container_id =
      FindContainerIdForRelativePartitionPath(relative_partition_path);
  if (!container_id.has_value()) {
    return false;
  }

  const Container* container = model_.FindContainer(*container_id);
  if (!container || container->is_default) {
    return false;
  }

  PruneEmptyProxyClients();

  // Interpose a forwarding ContainerProxyBridge on EVERY non-default container
  // partition (including containers starting in kInherit) while keeping
  // proxy_config_poller_client intact so Windows OS/VPN proxy polling stays
  // alive and live kInherit <-> kFixedServer/kDirect switches work immediately.
  mojo::PendingReceiver<network::mojom::ProxyConfigClient> upstream_receiver =
      std::move(network_context_params->proxy_config_client_receiver);
  mojo::PendingRemote<network::mojom::ProxyConfigClient> downstream_remote;
  network_context_params->proxy_config_client_receiver =
      downstream_remote.InitWithNewPipeAndPassReceiver();

  auto bridge = std::make_unique<ContainerProxyBridge>(
      this, *container_id, std::move(upstream_receiver),
      std::move(downstream_remote),
      initial_profile_config.has_value() ? initial_profile_config
                                         : last_profile_proxy_config_);
  proxy_bridges_[*container_id].push_back(std::move(bridge));

  const PrefService* effective_prefs = ResolvePrefs(prefs);
  const bool policy_disallows =
      IsContainerProxyDisallowedByPolicy(effective_prefs);
  if (policy_disallows ||
      container->proxy.mode == ContainerProxyMode::kInherit ||
      !ValidateContainerProxyConfig(container->proxy).ok()) {
    return false;
  }

  network_context_params->initial_proxy_config =
      BuildProxyConfigWithAnnotation(container->proxy);
  return true;
}

size_t ContainerService::ActiveProxyClientCount(
    std::string_view container_id) const {
  const auto it = proxy_bridges_.find(std::string(container_id));
  if (it == proxy_bridges_.end()) {
    return 0;
  }
  size_t count = 0;
  for (const auto& bridge : it->second) {
    if (bridge && bridge->is_downstream_bound()) {
      ++count;
    }
  }
  return count;
}

bool ContainerService::SetSiteRule(std::string_view raw_host,
                                   std::string_view container_id,
                                   bool include_subdomains) {
  if (is_off_the_record_) {
    return false;
  }
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  if (model_.SetSiteRule(raw_host, container_id, include_subdomains, now_ms) !=
      ContainerStatus::kOk) {
    return false;
  }
  PersistAsync();
  return true;
}

bool ContainerService::RemoveSiteRule(std::string_view raw_host) {
  if (is_off_the_record_) {
    return false;
  }
  if (model_.RemoveSiteRule(raw_host) != ContainerStatus::kOk) {
    return false;
  }
  PersistAsync();
  return true;
}

bool ContainerService::ClearContainerData(
    content::BrowserContext* browser_context,
    std::string_view container_id,
    base::OnceClosure callback) {
  return ClearContainerStorageData(
      browser_context, container_id, std::move(callback), /*remove_mask=*/0,
      /*in_memory=*/is_off_the_record_ ||
          (browser_context && browser_context->IsOffTheRecord()));
}

const PrefService* ContainerService::ResolvePrefs(
    const PrefService* explicit_prefs) const {
  if (explicit_prefs) {
    return explicit_prefs;
  }
  if (prefs_override_for_testing_) {
    return prefs_override_for_testing_.get();
  }
  if (browser_context_ &&
      user_prefs::UserPrefs::IsInitialized(browser_context_.get())) {
    return user_prefs::UserPrefs::Get(browser_context_.get());
  }
  return nullptr;
}

bool ContainerService::EnsureIoTaskRunner() {
  if (io_task_runner_) {
    return true;
  }
  if (!base::ThreadPoolInstance::Get()) {
    return false;
  }
  io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
      {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
       base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  return static_cast<bool>(io_task_runner_);
}

void ContainerService::ScheduleQuarantineAsync() {
  if (is_off_the_record_ || store_path_.empty()) {
    return;
  }
  if (!EnsureIoTaskRunner()) {
    return;
  }
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&QuarantineStoreOnBackgroundSequence, store_path_));
}

void ContainerService::RebuildPartitionHashIndex() {
  partition_hash_to_container_id_.clear();
  for (const Container& container : model_.containers()) {
    if (container.is_default || container.id == kDefaultContainerId) {
      continue;
    }
    const std::string hash_hex = ComputeContainerPartitionPathHex(container.id);
    if (!hash_hex.empty()) {
      partition_hash_to_container_id_[hash_hex] = container.id;
    }
  }
}

void ContainerService::PruneEmptyProxyClients() {
  for (auto it = proxy_bridges_.begin(); it != proxy_bridges_.end();) {
    auto& bridges = it->second;
    std::erase_if(bridges, [](const std::unique_ptr<ContainerProxyBridge>& b) {
      return !b || !b->is_downstream_bound();
    });
    if (bridges.empty()) {
      it = proxy_bridges_.erase(it);
    } else {
      ++it;
    }
  }
}

void ContainerService::RemoveBridge(ContainerProxyBridge* bridge) {
  if (!bridge) {
    return;
  }
  auto it = proxy_bridges_.find(bridge->container_id());
  if (it == proxy_bridges_.end()) {
    return;
  }
  auto& bridges = it->second;
  std::erase_if(bridges,
                [bridge](const std::unique_ptr<ContainerProxyBridge>& entry) {
                  return entry.get() == bridge;
                });
  if (bridges.empty()) {
    proxy_bridges_.erase(it);
  }
}

bool ContainerService::ShouldForwardProfileProxy(
    std::string_view container_id,
    const PrefService* explicit_prefs) const {
  if (IsContainerProxyDisallowedByPolicy(ResolvePrefs(explicit_prefs))) {
    return true;
  }
  const Container* container = model_.FindContainer(container_id);
  return !container || container->is_default ||
         container->proxy.mode == ContainerProxyMode::kInherit ||
         !ValidateContainerProxyConfig(container->proxy).ok();
}

void ContainerService::RecordLatestProfileProxyConfig(
    const net::ProxyConfigWithAnnotation& config) {
  last_profile_proxy_config_ = config;
}

void ContainerService::PushLiveProxyConfigUpdate(
    const std::string& container_id,
    const ContainerProxyConfig& config,
    const PrefService* explicit_prefs) {
  PruneEmptyProxyClients();
  const auto it = proxy_bridges_.find(container_id);
  if (it == proxy_bridges_.end() || it->second.empty()) {
    return;
  }
  const bool policy_disallows =
      IsContainerProxyDisallowedByPolicy(ResolvePrefs(explicit_prefs));
  for (const auto& bridge : it->second) {
    if (bridge) {
      bridge->ApplyEffectiveProxy(config, policy_disallows);
    }
  }
}

void ContainerService::PersistAsync() {
  if (is_off_the_record_ || !can_safely_overwrite_ || store_path_.empty()) {
    return;
  }
  if (!EnsureIoTaskRunner()) {
    return;
  }
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&PersistModelOnBackgroundSequence, store_path_, model_,
                     can_safely_overwrite_));
}

}  // namespace boring::containers
