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
#include "components/boring/core/boring_prefs.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/browsing_data_filter_builder.h"
#include "content/public/browser/browsing_data_remover.h"
#include "content/public/browser/navigation_handle.h"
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

  if (GlobalBrowserCollection* collection =
          GlobalBrowserCollection::GetInstance()) {
    browser_collection_observation_.Observe(collection);
    collection->ForEach([this](BrowserWindowInterface* browser) {
      TrackBrowser(browser);
      return true;
    });
  }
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

  // Cancel any pending timer whose site is no longer eligible under the
  // updated policy (e.g., user toggled off or added site to Keep signed in).
  for (auto it = pending_purges_.begin(); it != pending_purges_.end();) {
    if (!privacy::ShouldForgetSite(it->first, tracker_.policy())) {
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
  if (shutting_down_ || !profile_ || !web_contents) {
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
    ApplyTransition(
        tracker_.OnTabNavigated(TabKey(web_contents), current_url.spec()));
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
    ApplyTransition(tracker_.OnTabClosed(TabKey(web_contents)));
  }
}

void EphemeralSiteCleaner::OnTabNavigated(content::WebContents* web_contents,
                                          const GURL& url) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (shutting_down_ || !profile_ || !web_contents) {
    return;
  }
  if (url.is_valid() && url.SchemeIsHTTPOrHTTPS()) {
    ApplyTransition(tracker_.OnTabNavigated(TabKey(web_contents), url.spec()));
  } else {
    // Navigated away to chrome://, chrome-extension://, about:blank, etc.:
    // leaves the previous HTTP(S) site cleanly without tracking the internal
    // page.
    ApplyTransition(tracker_.OnTabNavigated(TabKey(web_contents), ""));
  }
}

void EphemeralSiteCleaner::OnTabWebContentsDestroyed(
    content::WebContents* web_contents) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  UntrackWebContents(web_contents, /*notify_closed=*/true);
}

void EphemeralSiteCleaner::ApplyTransition(
    const privacy::EphemeralSiteTransition& transition) {
  if (transition.cancel_pending_purge) {
    CancelPendingPurge(*transition.cancel_pending_purge);
  }
  if (transition.purge_candidate) {
    SchedulePurge(*transition.purge_candidate);
  }
}

void EphemeralSiteCleaner::SchedulePurge(const std::string& site) {
  if (shutting_down_ || site.empty()) {
    return;
  }
  auto timer = std::make_unique<base::OneShotTimer>();
  timer->Start(FROM_HERE, base::Seconds(privacy::kDefaultEphemeralGraceSeconds),
               base::BindOnce(&EphemeralSiteCleaner::ExecutePurge,
                              base::Unretained(this), site));
  pending_purges_[site] = std::move(timer);
}

void EphemeralSiteCleaner::CancelPendingPurge(const std::string& site) {
  pending_purges_.erase(site);
}

void EphemeralSiteCleaner::ExecutePurge(const std::string& site) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  pending_purges_.erase(site);
  if (shutting_down_ || !profile_ || profile_->IsOffTheRecord()) {
    return;
  }
  // Re-check open tab count and live policy right before purging.
  if (tracker_.OpenTabCountForSite(site) > 0 ||
      !privacy::ShouldForgetSite(site, tracker_.policy())) {
    return;
  }

  content::BrowsingDataRemover* remover = profile_->GetBrowsingDataRemover();
  if (!remover) {
    return;
  }
  const std::string normalized = NormalizeDomainForChromiumFilter(site);
  if (normalized.empty()) {
    return;
  }

  std::unique_ptr<content::BrowsingDataFilterBuilder> filter =
      content::BrowsingDataFilterBuilder::Create(
          content::BrowsingDataFilterBuilder::Mode::kDelete);
  filter->AddRegisterableDomain(normalized);
  if (filter->MatchesNothing()) {
    return;
  }

  constexpr uint64_t kEphemeralPurgeDataMask =
      content::BrowsingDataRemover::DATA_TYPE_COOKIES |
      content::BrowsingDataRemover::DATA_TYPE_DOM_STORAGE |
      content::BrowsingDataRemover::DATA_TYPE_CACHE;

  remover->RemoveWithFilter(
      base::Time(), base::Time::Max(), kEphemeralPurgeDataMask,
      content::BrowsingDataRemover::ORIGIN_TYPE_UNPROTECTED_WEB,
      std::move(filter));
}

void EphemeralSiteCleaner::Shutdown() {
  shutting_down_ = true;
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
  tracker_.Reset();
}

}  // namespace boring
