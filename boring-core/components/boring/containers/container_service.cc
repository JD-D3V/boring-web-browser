// Copyright 2026 boring. BSD style license.

#include "components/boring/containers/container_service.h"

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
#include "content/public/browser/browser_context.h"
#include "mojo/public/cpp/bindings/pending_remote.h"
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
    : is_off_the_record_(browser_context->IsOffTheRecord()) {
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  const base::FilePath profile_path = browser_context->GetPath();
  if (!profile_path.empty()) {
    store_path_ = ProfileStorePathUtf8(profile_path.AsUTF8Unsafe());
  }

  if (!store_path_.empty()) {
    LoadOptions options;
    // Never write a `.corrupt.bak` quarantine file from an off-the-record
    // profile.
    options.quarantine_corrupt_file = !is_off_the_record_;
    options.seed_default_presets_if_missing = true;
    options.now_ms = now_ms;
    StoreLoadResult loaded = LoadContainerStoreFile(store_path_, options);
    model_ = std::move(loaded.model);
    can_safely_overwrite_ =
        !is_off_the_record_ && loaded.can_safely_overwrite();
  } else {
    model_ = ContainerModel::CreateWithDefaultPresets(now_ms);
    can_safely_overwrite_ = false;
  }
  RebuildPartitionHashIndex();
}

ContainerService::~ContainerService() {
  proxy_clients_.clear();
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
                                         const ContainerProxyConfig& config) {
  if (is_off_the_record_) {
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
  PushLiveProxyConfigUpdate(updated->id, updated->proxy);
  return true;
}

bool ContainerService::MaybeApplyContainerProxyToNetworkContextParams(
    const base::FilePath& relative_partition_path,
    network::mojom::NetworkContextParams* network_context_params) {
  if (!network_context_params || relative_partition_path.empty()) {
    return false;
  }

  // Capture the profile's initial proxy config before overriding so a live
  // switch back to kInherit can restore it without waiting for restart.
  if (network_context_params->initial_proxy_config.has_value()) {
    last_profile_proxy_config_ = network_context_params->initial_proxy_config;
  }

  const std::optional<std::string> container_id =
      FindContainerIdForRelativePartitionPath(relative_partition_path);
  if (!container_id.has_value()) {
    return false;
  }

  const Container* container = model_.FindContainer(*container_id);
  if (!container || container->is_default ||
      container->proxy.mode == ContainerProxyMode::kInherit) {
    return false;
  }
  if (!ValidateContainerProxyConfig(container->proxy).ok()) {
    return false;
  }

  PruneEmptyProxyClients();

  const net::ProxyConfigWithAnnotation proxy_config =
      BuildProxyConfigWithAnnotation(container->proxy);
  network_context_params->initial_proxy_config = proxy_config;
  // Stop OS/profile proxy polling so OS proxy changes never clobber this
  // container's explicit routing policy.
  network_context_params->proxy_config_poller_client.reset();

  mojo::PendingRemote<network::mojom::ProxyConfigClient> proxy_client;
  network_context_params->proxy_config_client_receiver =
      proxy_client.InitWithNewPipeAndPassReceiver();
  proxy_clients_[*container_id].Add(std::move(proxy_client));
  return true;
}

size_t ContainerService::ActiveProxyClientCount(
    std::string_view container_id) const {
  const auto it = proxy_clients_.find(std::string(container_id));
  if (it == proxy_clients_.end()) {
    return 0;
  }
  return it->second.size();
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
  for (auto it = proxy_clients_.begin(); it != proxy_clients_.end();) {
    if (it->second.empty()) {
      it = proxy_clients_.erase(it);
    } else {
      ++it;
    }
  }
}

void ContainerService::PushLiveProxyConfigUpdate(
    const std::string& container_id,
    const ContainerProxyConfig& config) {
  PruneEmptyProxyClients();
  const auto it = proxy_clients_.find(container_id);
  if (it == proxy_clients_.end() || it->second.empty()) {
    return;
  }
  const net::ProxyConfigWithAnnotation next_config =
      (config.mode == ContainerProxyMode::kInherit)
          ? last_profile_proxy_config_.value_or(
                net::ProxyConfigWithAnnotation::CreateDirect())
          : BuildProxyConfigWithAnnotation(config);
  for (const auto& proxy_client : it->second) {
    proxy_client->OnProxyConfigUpdated(next_config);
  }
}

void ContainerService::PersistAsync() {
  if (is_off_the_record_ || !can_safely_overwrite_ || store_path_.empty()) {
    return;
  }
  if (!io_task_runner_) {
    if (!base::ThreadPoolInstance::Get()) {
      return;
    }
    io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
         base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  }
  io_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(&PersistModelOnBackgroundSequence, store_path_, model_,
                     can_safely_overwrite_));
}

}  // namespace boring::containers
