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
#include "components/boring/containers/container_store.h"
#include "content/public/browser/browser_context.h"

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
}

ContainerService::~ContainerService() = default;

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
