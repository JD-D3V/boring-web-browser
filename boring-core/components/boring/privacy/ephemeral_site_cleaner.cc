// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/ephemeral_site_cleaner.h"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/tab_list/tab_removed_reason.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_service.h"
#include "components/boring/core/boring_prefs.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/browsing_data_filter_builder.h"
#include "content/public/browser/browsing_data_remover.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/security_principal.h"
#include "content/public/browser/site_instance.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"
#include "url/gurl.h"

namespace boring {

namespace {

constexpr char kEphemeralSiteCleanerUserDataKey[] =
    "boring_privacy_ephemeral_site_cleaner";

std::vector<std::string> ReadStringListPref(const PrefService* prefs,
                                            const char* pref_name) {
  std::vector<std::string> out;
  if (!prefs || !prefs->FindPreference(pref_name)) {
    return out;
  }
  const base::ListValue& list = prefs->GetList(pref_name);
  out.reserve(list.size());
  for (const base::Value& entry : list) {
    if (entry.is_string()) {
      out.push_back(entry.GetString());
    }
  }
  return out;
}

std::string NormalizeDomainForChromiumFilter(const std::string& domain) {
  if (domain.empty()) {
    return {};
  }
  const std::string chromium_reg =
      net::registry_controlled_domains::GetDomainAndRegistry(
          domain,
          net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
  return chromium_reg.empty() ? domain : chromium_reg;
}

}  // namespace

class EphemeralSiteCleaner::TabNavigationObserver
    : public content::WebContentsObserver {
 public:
  TabNavigationObserver(content::WebContents* web_contents,
                        EphemeralSiteCleaner* cleaner)
      : content::WebContentsObserver(web_contents), cleaner_(cleaner) {}

  TabNavigationObserver(const TabNavigationObserver&) = delete;
  TabNavigationObserver& operator=(const TabNavigationObserver&) = delete;
  ~TabNavigationObserver() override = default;

  // content::WebContentsObserver:
  void DidFinishNavigation(
      content::NavigationHandle* navigation_handle) override {
    if (!cleaner_ || !navigation_handle ||
        !navigation_handle->IsInPrimaryMainFrame() ||
        !navigation_handle->HasCommitted() ||
        navigation_handle->IsSameDocument()) {
      return;
    }
    cleaner_->OnTabNavigated(web_contents(), navigation_handle->GetURL());
  }

  void WebContentsDestroyed() override {
    content::WebContents* contents = web_contents();
    EphemeralSiteCleaner* cleaner = cleaner_.get();
    cleaner_ = nullptr;
    if (cleaner && contents) {
      cleaner->OnTabWebContentsDestroyed(contents);
    }
  }

 private:
  raw_ptr<EphemeralSiteCleaner> cleaner_;
};

// static
void EphemeralSiteCleaner::StartForProfile(Profile* profile) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  // Strictly never attach SupportsUserData or PrefChangeRegistrar to OTR.
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  if (GetForProfile(profile)) {
    return;
  }
  auto owned = std::make_unique<EphemeralSiteCleaner>(profile);
  profile->SetUserData(kEphemeralSiteCleanerUserDataKey, std::move(owned));
}

// static
void EphemeralSiteCleaner::TrackTabForProfile(
    Profile* profile,
    content::WebContents* web_contents) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (EphemeralSiteCleaner* cleaner = GetForProfile(profile)) {
    cleaner->TrackWebContents(web_contents);
  }
}

// static
EphemeralSiteCleaner* EphemeralSiteCleaner::GetForProfile(Profile* profile) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!profile || profile->IsOffTheRecord()) {
    return nullptr;
  }
  return static_cast<EphemeralSiteCleaner*>(
      profile->GetUserData(kEphemeralSiteCleanerUserDataKey));
}

// static
uint64_t EphemeralSiteCleaner::TabKey(const content::WebContents* web_contents) {
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(web_contents));
}

EphemeralSiteCleaner::EphemeralSiteCleaner(Profile* profile)
    : profile_(profile) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!profile_ || profile_->IsOffTheRecord()) {
    profile_ = nullptr;
    shutting_down_ = true;
    return;
  }

  profile_observation_.Observe(profile_);

  if (user_prefs::UserPrefs::IsInitialized(profile_)) {
    if (PrefService* prefs = user_prefs::UserPrefs::Get(profile_)) {
      pref_registrar_.Init(prefs);
      auto reload = base::BindRepeating(
          &EphemeralSiteCleaner::ReloadPolicyFromPrefs, base::Unretained(this));
      for (const char* pref_name :
           {prefs::kBoringEphemeralGlobal, prefs::kBoringEphemeralSites,
            prefs::kBoringEphemeralKeepSites}) {
        if (prefs->FindPreference(pref_name)) {
          pref_registrar_.Add(pref_name, reload);
        }
      }
    }
  }
  ReloadPolicyFromPrefs();
}

EphemeralSiteCleaner::~EphemeralSiteCleaner() {
  Shutdown();
}

void EphemeralSiteCleaner::OnProfileWillBeDestroyed(Profile* profile) {
  if (profile == profile_) {
    Shutdown();
  }
}

void EphemeralSiteCleaner::OnBrowserCreated(BrowserWindowInterface* browser) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (shutting_down_) {
    return;
  }
  TrackBrowser(browser);
}

void EphemeralSiteCleaner::OnBrowserClosed(BrowserWindowInterface* browser) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  UntrackBrowser(browser);
}

void EphemeralSiteCleaner::OnTabStripModelChanged(
    TabStripModel* tab_strip_model,
    const TabStripModelChange& change,
    const TabStripSelectionChange& selection) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (shutting_down_ || !profile_ || !tab_strip_model ||
      tab_strip_model->profile() != profile_ ||
      tab_strip_model->profile()->IsOffTheRecord()) {
    return;
  }

  switch (change.type()) {
    case TabStripModelChange::kInserted: {
      const TabStripModelChange::Insert* insert = change.GetInsert();
      if (!insert) {
        return;
      }
      for (const TabStripModelChange::ContentsWithIndex& entry :
           insert->contents) {
        TrackWebContents(entry.contents);
      }
      break;
    }
    case TabStripModelChange::kRemoved: {
      const TabStripModelChange::Remove* remove = change.GetRemove();
      if (!remove) {
        return;
      }
      for (const TabStripModelChange::RemovedTab& entry : remove->contents) {
        // Dragging a tab into another window or moving it into the side panel
        // keeps the same WebContents alive; only decrement when the tab is
        // actually closing.
        if (entry.remove_reason != TabRemovedReason::kDeleted &&
            entry.remove_reason !=
                TabRemovedReason::kDeletedAndExpandSidePanel) {
          continue;
        }
        UntrackWebContents(entry.contents, /*notify_closed=*/true);
      }
      break;
    }
    case TabStripModelChange::kReplaced: {
      const TabStripModelChange::Replace* replace = change.GetReplace();
      if (!replace) {
        return;
      }
      // Track the replacement WebContents before removing the discarded one so
      // sleeping/prerendered swaps never dip the site ref-count to 0.
      TrackWebContents(replace->new_contents);
      UntrackWebContents(replace->old_contents, /*notify_closed=*/true);
      break;
    }
    case TabStripModelChange::kSelectionOnly:
    case TabStripModelChange::kMoved:
      break;
  }
}

void EphemeralSiteCleaner::OnTabStripModelDestroyed(
    TabStripModel* tab_strip_model) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!tab_strip_model) {
    return;
  }
  observed_tab_strips_.erase(tab_strip_model);
}

bool EphemeralSiteCleaner::HasActiveEphemeralTargets() const {
  const privacy::EphemeralPolicyConfig& policy = tracker_.policy();
  return policy.global_enabled || !policy.ephemeral_sites.empty();
}

void EphemeralSiteCleaner::AttachObserversIfNeeded() {
  if (shutting_down_ || !profile_ || profile_->IsOffTheRecord() ||
      observers_attached_) {
    return;
  }
  observers_attached_ = true;
  if (GlobalBrowserCollection* collection =
          GlobalBrowserCollection::GetInstance()) {
    browser_collection_observation_.Observe(collection);
    collection->ForEach([this](BrowserWindowInterface* browser) {
      TrackBrowser(browser);
      return true;
    });
  }
}

void EphemeralSiteCleaner::DetachObservers() {
  observers_attached_ = false;
  pending_purges_.clear();
  tab_observers_.clear();
  auto strips = std::move(observed_tab_strips_);
  observed_tab_strips_.clear();
  for (TabStripModel* tab_strip : strips) {
    if (tab_strip) {
      tab_strip->RemoveObserver(this);
    }
  }
  browser_collection_observation_.Reset();
  partition_site_ref_counts_.clear();
  tab_partition_sites_.clear();
}

void EphemeralSiteCleaner::ReloadPolicyFromPrefs() {
  if (shutting_down_ || !profile_ || profile_->IsOffTheRecord() ||
      !user_prefs::UserPrefs::IsInitialized(profile_)) {
    return;
  }
  const PrefService* prefs = user_prefs::UserPrefs::Get(profile_);
  if (!prefs) {
    return;
  }
  const bool global_enabled =
      prefs->FindPreference(prefs::kBoringEphemeralGlobal) &&
      prefs->GetBoolean(prefs::kBoringEphemeralGlobal);
  tracker_.SetPolicy(privacy::BuildEphemeralPolicy(
      global_enabled, ReadStringListPref(prefs, prefs::kBoringEphemeralSites),
      ReadStringListPref(prefs, prefs::kBoringEphemeralKeepSites)));

  if (!HasActiveEphemeralTargets()) {
    if (observers_attached_ || !pending_purges_.empty() ||
        !tab_observers_.empty()) {
      DetachObservers();
    }
    return;
  }

  AttachObserversIfNeeded();

  // Cancel any pending timer whose site is no longer eligible under the
  // updated policy (e.g., user toggled off or added site to Keep signed in).
  for (auto it = pending_purges_.begin(); it != pending_purges_.end();) {
    if (!privacy::ShouldForgetSite(it->first.site, tracker_.policy())) {
      it = pending_purges_.erase(it);
    } else {
      ++it;
    }
  }
}

void EphemeralSiteCleaner::TrackBrowser(BrowserWindowInterface* browser) {
  if (shutting_down_ || !browser || !profile_) {
    return;
  }
  Profile* browser_profile = browser->GetProfile();
  if (!browser_profile || browser_profile->IsOffTheRecord() ||
      browser_profile != profile_) {
    return;
  }
  TabStripModel* tab_strip = browser->GetTabStripModel();
  if (!tab_strip) {
    return;
  }
  if (observed_tab_strips_.insert(tab_strip).second) {
    tab_strip->AddObserver(this);
  }
  const int tab_count = tab_strip->count();
  for (int i = 0; i < tab_count; ++i) {
    TrackWebContents(tab_strip->GetWebContentsAt(i));
  }
}

void EphemeralSiteCleaner::UntrackBrowser(BrowserWindowInterface* browser) {
  if (!browser) {
    return;
  }
  TabStripModel* tab_strip = browser->GetTabStripModel();
  if (!tab_strip) {
    return;
  }
  if (observed_tab_strips_.erase(tab_strip) > 0) {
    tab_strip->RemoveObserver(this);
  }
}

void EphemeralSiteCleaner::TrackWebContents(
    content::WebContents* web_contents) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (shutting_down_ || !profile_ || !web_contents ||
      !HasActiveEphemeralTargets()) {
    return;
  }
  if (web_contents->GetBrowserContext() != profile_ ||
      web_contents->GetBrowserContext()->IsOffTheRecord()) {
    return;
  }
  if (!tab_observers_.contains(web_contents)) {
    tab_observers_.emplace(
        web_contents,
        std::make_unique<TabNavigationObserver>(web_contents, this));
  }
  const GURL& current_url = web_contents->GetLastCommittedURL();
  if (current_url.is_valid() && current_url.SchemeIsHTTPOrHTTPS()) {
    const std::string next_site =
        privacy::NormalizeEphemeralUrl(current_url.spec());
    RecordTabPartitionSite(TabKey(web_contents),
                           ResolveTabPartitionKey(web_contents, current_url),
                           next_site);
  }
}

void EphemeralSiteCleaner::UntrackWebContents(
    content::WebContents* web_contents,
    bool notify_closed) {
  if (!web_contents) {
    return;
  }
  tab_observers_.erase(web_contents);
  if (notify_closed && !shutting_down_) {
    RecordTabClosed(TabKey(web_contents));
  }
}

void EphemeralSiteCleaner::OnTabNavigated(content::WebContents* web_contents,
                                          const GURL& url) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (shutting_down_ || !profile_ || !web_contents ||
      !HasActiveEphemeralTargets()) {
    return;
  }
  if (url.is_valid() && url.SchemeIsHTTPOrHTTPS()) {
    const std::string next_site = privacy::NormalizeEphemeralUrl(url.spec());
    RecordTabPartitionSite(TabKey(web_contents),
                           ResolveTabPartitionKey(web_contents, url),
                           next_site);
  } else {
    // Navigated away to chrome://, chrome-extension://, about:blank, etc.:
    // leaves the previous HTTP(S) site cleanly without tracking the internal
    // page.
    RecordTabPartitionSite(TabKey(web_contents),
                           std::string(containers::kDefaultContainerId), "");
  }
}

void EphemeralSiteCleaner::OnTabWebContentsDestroyed(
    content::WebContents* web_contents) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  UntrackWebContents(web_contents, /*notify_closed=*/true);
}

std::string EphemeralSiteCleaner::ResolveTabPartitionKey(
    content::WebContents* web_contents,
    const GURL& url) const {
  if (web_contents) {
    content::SiteInstance* site_instance = nullptr;
    if (content::RenderFrameHost* rfh = web_contents->GetPrimaryMainFrame()) {
      site_instance = rfh->GetSiteInstance();
    }
    if (!site_instance) {
      site_instance = web_contents->GetSiteInstance();
    }
    if (site_instance) {
      const std::string active_id =
          containers::ContainerService::ContainerIdForStoragePartitionConfig(
              site_instance->GetSecurityPrincipal()
                  .GetStoragePartitionConfig());
      if (!active_id.empty() && active_id != containers::kDefaultContainerId) {
        return active_id;
      }
    }
  }
  if (profile_ && url.is_valid() && url.SchemeIsHTTPOrHTTPS()) {
    if (containers::ContainerService* container_service =
            containers::ContainerService::GetForBrowserContext(profile_)) {
      const content::StoragePartitionConfig routed =
          container_service->ResolvePartitionConfigForSite(profile_, url);
      const std::string routed_id =
          containers::ContainerService::ContainerIdForStoragePartitionConfig(
              routed);
      if (!routed_id.empty()) {
        return routed_id;
      }
    }
  }
  return std::string(containers::kDefaultContainerId);
}

size_t EphemeralSiteCleaner::OpenTabCountForPartitionSite(
    const PartitionSiteKey& key) const {
  const auto it = partition_site_ref_counts_.find(key);
  return it != partition_site_ref_counts_.end() ? it->second : 0u;
}

void EphemeralSiteCleaner::RecordTabPartitionSite(
    uint64_t tab_id,
    const std::string& partition_key,
    const std::string& next_site) {
  const PartitionSiteKey next_key{
      partition_key.empty() ? std::string(containers::kDefaultContainerId)
                            : partition_key,
      next_site};

  auto existing = tab_partition_sites_.find(tab_id);
  const bool had_prev = existing != tab_partition_sites_.end();
  const PartitionSiteKey prev_key =
      had_prev ? existing->second : PartitionSiteKey{};

  if (had_prev && prev_key == next_key) {
    return;
  }

  // Open the new (partition_key, site) first so grace timers cancel on 0 -> 1.
  if (!next_key.site.empty()) {
    if (had_prev) {
      existing->second = next_key;
    } else if (tab_partition_sites_.size() <
               privacy::kMaxTrackedEphemeralTabs) {
      tab_partition_sites_.emplace(tab_id, next_key);
    } else {
      return;
    }
    auto ref_it = partition_site_ref_counts_.find(next_key);
    if (ref_it == partition_site_ref_counts_.end()) {
      if (partition_site_ref_counts_.size() <
          privacy::kMaxTrackedEphemeralDomains) {
        partition_site_ref_counts_.emplace(next_key, 1u);
        CancelPendingPurge(next_key);
      }
    } else {
      ++(ref_it->second);
    }
  } else if (had_prev) {
    tab_partition_sites_.erase(existing);
  }

  // Leave the previous (partition_key, site); schedule purge only on 1 -> 0.
  if (had_prev && !prev_key.site.empty()) {
    auto prev_it = partition_site_ref_counts_.find(prev_key);
    if (prev_it != partition_site_ref_counts_.end()) {
      if (prev_it->second > 1u) {
        --(prev_it->second);
      } else {
        partition_site_ref_counts_.erase(prev_it);
        if (privacy::ShouldForgetSite(prev_key.site, tracker_.policy())) {
          SchedulePurge(prev_key);
        }
      }
    }
  }
}

void EphemeralSiteCleaner::RecordTabClosed(uint64_t tab_id) {
  auto existing = tab_partition_sites_.find(tab_id);
  if (existing == tab_partition_sites_.end()) {
    return;
  }
  const PartitionSiteKey prev_key = std::move(existing->second);
  tab_partition_sites_.erase(existing);
  if (prev_key.site.empty()) {
    return;
  }
  auto prev_it = partition_site_ref_counts_.find(prev_key);
  if (prev_it == partition_site_ref_counts_.end()) {
    return;
  }
  if (prev_it->second > 1u) {
    --(prev_it->second);
    return;
  }
  partition_site_ref_counts_.erase(prev_it);
  if (privacy::ShouldForgetSite(prev_key.site, tracker_.policy())) {
    SchedulePurge(prev_key);
  }
}

void EphemeralSiteCleaner::SchedulePurge(const PartitionSiteKey& key) {
  if (shutting_down_ || key.site.empty()) {
    return;
  }
  auto timer = std::make_unique<base::OneShotTimer>();
  timer->Start(FROM_HERE, base::Seconds(privacy::kDefaultEphemeralGraceSeconds),
               base::BindOnce(&EphemeralSiteCleaner::ExecutePurge,
                              base::Unretained(this), key));
  pending_purges_[key] = std::move(timer);
}

void EphemeralSiteCleaner::CancelPendingPurge(const PartitionSiteKey& key) {
  pending_purges_.erase(key);
}

void EphemeralSiteCleaner::ExecutePurge(const PartitionSiteKey& key) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  pending_purges_.erase(key);
  if (shutting_down_ || !profile_ || profile_->IsOffTheRecord()) {
    return;
  }
  // Re-check open tab count for this (partition_key, site) and live policy
  // right before purging.
  if (OpenTabCountForPartitionSite(key) > 0 ||
      !privacy::ShouldForgetSite(key.site, tracker_.policy())) {
    return;
  }

  content::BrowsingDataRemover* remover = profile_->GetBrowsingDataRemover();
  if (!remover) {
    return;
  }
  const std::string normalized = NormalizeDomainForChromiumFilter(key.site);
  if (normalized.empty()) {
    return;
  }

  constexpr uint64_t kEphemeralPurgeDataMask =
      content::BrowsingDataRemover::DATA_TYPE_COOKIES |
      content::BrowsingDataRemover::DATA_TYPE_DOM_STORAGE |
      content::BrowsingDataRemover::DATA_TYPE_CACHE;

  auto purge_partition =
      [&](const std::optional<content::StoragePartitionConfig>& config) {
        std::unique_ptr<content::BrowsingDataFilterBuilder> filter =
            content::BrowsingDataFilterBuilder::Create(
                content::BrowsingDataFilterBuilder::Mode::kDelete);
        filter->AddRegisterableDomain(normalized);
        if (filter->MatchesNothing()) {
          return;
        }
        if (config.has_value()) {
          filter->SetStoragePartitionConfig(*config);
        }
        remover->RemoveWithFilter(
            base::Time(), base::Time::Max(), kEphemeralPurgeDataMask,
            content::BrowsingDataRemover::ORIGIN_TYPE_UNPROTECTED_WEB,
            std::move(filter));
      };

  const PartitionSiteKey default_key{
      std::string(containers::kDefaultContainerId), key.site};
  const bool is_default_key =
      key.partition_key.empty() ||
      key.partition_key == containers::kDefaultContainerId;

  // Purge the default partition when no open tab still holds this site in the
  // default partition.
  if (is_default_key || OpenTabCountForPartitionSite(default_key) == 0u) {
    purge_partition(std::nullopt);
  }

  // Purge matching site data from active non-default boring_container
  // StoragePartitions so isolated container cookies/storage never leak.
  if (containers::ContainerService* container_service =
          containers::ContainerService::GetForBrowserContext(profile_)) {
    if (!is_default_key) {
      const content::StoragePartitionConfig target_config =
          container_service->BuildPartitionConfigForContainer(
              profile_, key.partition_key);
      if (!target_config.is_default()) {
        purge_partition(target_config);
      }
    } else {
      for (const containers::Container& container :
           container_service->model().containers()) {
        if (container.is_default || container.id.empty() ||
            container.id == containers::kDefaultContainerId) {
          continue;
        }
        const PartitionSiteKey container_key{container.id, key.site};
        if (OpenTabCountForPartitionSite(container_key) > 0u) {
          continue;
        }
        const content::StoragePartitionConfig config =
            container_service->BuildPartitionConfigForContainer(profile_,
                                                                container.id);
        if (!config.is_default()) {
          purge_partition(config);
        }
      }
    }
  }
}

void EphemeralSiteCleaner::Shutdown() {
  shutting_down_ = true;
  observers_attached_ = false;
  pending_purges_.clear();
  tab_observers_.clear();
  auto strips = std::move(observed_tab_strips_);
  observed_tab_strips_.clear();
  for (TabStripModel* tab_strip : strips) {
    if (tab_strip) {
      tab_strip->RemoveObserver(this);
    }
  }
  browser_collection_observation_.Reset();
  pref_registrar_.RemoveAll();
  profile_observation_.Reset();
  profile_ = nullptr;
  partition_site_ref_counts_.clear();
  tab_partition_sites_.clear();
  tracker_.Reset();
}

}  // namespace boring
