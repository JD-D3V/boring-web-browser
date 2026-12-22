// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_EPHEMERAL_SITE_CLEANER_H_
#define COMPONENTS_BORING_PRIVACY_EPHEMERAL_SITE_CLEANER_H_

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
//   - Observes regular browser windows via Chromium 159's
//     GlobalBrowserCollection::GetInstance() + BrowserCollectionObserver (never
//     deprecated BrowserList), plus TabStripModelObserver and per-tab
//     WebContentsObserver::DidFinishNavigation().
//   - Uses a 5-second base::OneShotTimer grace period per pending eTLD+1,
//     immediately cancelled if the user refreshes, navigates back, or reopens
//     the tab (Ctrl+Shift+T) before the timer fires.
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

  void ReloadPolicyFromPrefs();
  void TrackBrowser(BrowserWindowInterface* browser);
  void UntrackBrowser(BrowserWindowInterface* browser);
  void UntrackWebContents(content::WebContents* web_contents,
                          bool notify_closed);
  void OnTabNavigated(content::WebContents* web_contents, const GURL& url);
  void OnTabWebContentsDestroyed(content::WebContents* web_contents);
  void ApplyTransition(const privacy::EphemeralSiteTransition& transition);
  void SchedulePurge(const std::string& site);
  void CancelPendingPurge(const std::string& site);
  void ExecutePurge(const std::string& site);
  void Shutdown();

  static uint64_t TabKey(const content::WebContents* web_contents);

  raw_ptr<Profile> profile_ = nullptr;
  bool shutting_down_ = false;
  privacy::EphemeralSiteTracker tracker_;
  PrefChangeRegistrar pref_registrar_;
  base::ScopedObservation<Profile, ProfileObserver> profile_observation_{this};
  base::ScopedObservation<GlobalBrowserCollection, BrowserCollectionObserver>
      browser_collection_observation_{this};
  std::set<raw_ptr<TabStripModel>> observed_tab_strips_;
  std::map<content::WebContents*, std::unique_ptr<TabNavigationObserver>>
      tab_observers_;
  std::map<std::string, std::unique_ptr<base::OneShotTimer>, std::less<>>
      pending_purges_;
};

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_EPHEMERAL_SITE_CLEANER_H_
