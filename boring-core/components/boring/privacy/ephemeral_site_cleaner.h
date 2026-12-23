// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_EPHEMERAL_SITE_CLEANER_H_
#define COMPONENTS_BORING_PRIVACY_EPHEMERAL_SITE_CLEANER_H_

#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>

#include "base/memory/raw_ptr.h"
#include "base/scoped_observation.h"
#include "base/supports_user_data.h"
#include "base/timer/timer.h"
#include "chrome/browser/profiles/profile_observer.h"
#include "chrome/browser/ui/browser_window/public/browser_collection_observer.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/tabs/tab_strip_model_observer.h"
#include "components/boring/privacy/ephemeral_policy.h"
#include "components/prefs/pref_change_registrar.h"

class BrowserWindowInterface;
class GURL;
class Profile;
class TabStripModel;

namespace content {
class WebContents;
}  // namespace content

namespace boring {

// Per-Profile runtime controller for Ephemeral "Forget me when I close this
// site" storage auto-purge.
//
// Security and lifetime invariants:
//   - Strictly non-OTR only: NEVER attaches SupportsUserData, PrefChangeRegistrar,
//     or any observer to an off-the-record / incognito Profile or its windows/tabs.
//   - Lazily attaches GlobalBrowserCollection, TabStripModelObserver, and
//     per-tab WebContentsObservers ONLY when ephemeral_global is enabled or
//     ephemeral_sites is non-empty (zero per-tab observer overhead on default
//     configuration).
//   - Tracks (partition_key, eTLD+1) open-tab ref counts and purges matching
//     site data from BOTH the default StoragePartition and active non-default
//     boring_container StoragePartitions via
//     BrowsingDataFilterBuilder::SetStoragePartitionConfig().
//   - Uses a 5-second base::OneShotTimer grace period per pending
//     (partition_key, eTLD+1), immediately cancelled if the user refreshes,
//     navigates back, or reopens the tab (Ctrl+Shift+T) before the timer fires.
//   - Executes fire-and-forget BrowsingDataRemover::RemoveWithFilter() with
//     AddRegisterableDomain(site), DATA_TYPE_COOKIES | DATA_TYPE_DOM_STORAGE |
//     DATA_TYPE_CACHE, and ORIGIN_TYPE_UNPROTECTED_WEB.
//   - Tears down all timers, tab observers, TabStripModel observers,
//     GlobalBrowserCollection observation, and PrefChangeRegistrar cleanly on
//     OnProfileWillBeDestroyed() so zero raw_ptr<Profile> or observer pointers
//     can ever dangle.
class EphemeralSiteCleaner : public base::SupportsUserData::Data,
                             public ProfileObserver,
                             public BrowserCollectionObserver,
                             public TabStripModelObserver {
 public:
  // Starts the cleaner for a regular (non-OTR) Profile. Safe to call
  // repeatedly; strictly a no-op for null or OTR profiles.
  static void StartForProfile(Profile* profile);

  // Idempotently tracks `web_contents` under `profile`'s cleaner if regular.
  static void TrackTabForProfile(Profile* profile,
                                 content::WebContents* web_contents);

  // Returns the cleaner attached to `profile`, or nullptr if none is active
  // (always nullptr for null or OTR profiles).
  static EphemeralSiteCleaner* GetForProfile(Profile* profile);

  explicit EphemeralSiteCleaner(Profile* profile);
  EphemeralSiteCleaner(const EphemeralSiteCleaner&) = delete;
  EphemeralSiteCleaner& operator=(const EphemeralSiteCleaner&) = delete;
  ~EphemeralSiteCleaner() override;

  // Idempotently ensures `web_contents` is observed if it belongs to this
  // regular profile.
  void TrackWebContents(content::WebContents* web_contents);

  size_t PendingPurgeCountForTesting() const { return pending_purges_.size(); }
  bool ObserversAttachedForTesting() const { return observers_attached_; }

  // ProfileObserver:
  void OnProfileWillBeDestroyed(Profile* profile) override;

  // BrowserCollectionObserver:
  void OnBrowserCreated(BrowserWindowInterface* browser) override;
  void OnBrowserClosed(BrowserWindowInterface* browser) override;

  // TabStripModelObserver:
  void OnTabStripModelChanged(
      TabStripModel* tab_strip_model,
      const TabStripModelChange& change,
      const TabStripSelectionChange& selection) override;
  void OnTabStripModelDestroyed(TabStripModel* tab_strip_model) override;

 private:
  class TabNavigationObserver;

  struct PartitionSiteKey {
    std::string partition_key;
    std::string site;

    auto operator<=>(const PartitionSiteKey&) const = default;
  };

  bool HasActiveEphemeralTargets() const;
  void AttachObserversIfNeeded();
  void DetachObservers();
  void ReloadPolicyFromPrefs();
  void TrackBrowser(BrowserWindowInterface* browser);
  void UntrackBrowser(BrowserWindowInterface* browser);
  void UntrackWebContents(content::WebContents* web_contents,
                          bool notify_closed);
  void OnTabNavigated(content::WebContents* web_contents, const GURL& url);
  void OnTabWebContentsDestroyed(content::WebContents* web_contents);
  std::string ResolveTabPartitionKey(content::WebContents* web_contents,
                                     const GURL& url) const;
  size_t OpenTabCountForPartitionSite(const PartitionSiteKey& key) const;
  void RecordTabPartitionSite(uint64_t tab_id,
                              const std::string& partition_key,
                              const std::string& next_site);
  void RecordTabClosed(uint64_t tab_id);
  void SchedulePurge(const PartitionSiteKey& key);
  void CancelPendingPurge(const PartitionSiteKey& key);
  void ExecutePurge(const PartitionSiteKey& key);
  void Shutdown();

  static uint64_t TabKey(const content::WebContents* web_contents);

  raw_ptr<Profile> profile_ = nullptr;
  bool shutting_down_ = false;
  bool observers_attached_ = false;
  privacy::EphemeralSiteTracker tracker_;
  std::map<PartitionSiteKey, size_t> partition_site_ref_counts_;
  std::map<uint64_t, PartitionSiteKey> tab_partition_sites_;
  PrefChangeRegistrar pref_registrar_;
  base::ScopedObservation<Profile, ProfileObserver> profile_observation_{this};
  base::ScopedObservation<GlobalBrowserCollection, BrowserCollectionObserver>
      browser_collection_observation_{this};
  std::set<raw_ptr<TabStripModel>> observed_tab_strips_;
  std::map<content::WebContents*, std::unique_ptr<TabNavigationObserver>>
      tab_observers_;
  std::map<PartitionSiteKey, std::unique_ptr<base::OneShotTimer>>
      pending_purges_;
};

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_EPHEMERAL_SITE_CLEANER_H_
