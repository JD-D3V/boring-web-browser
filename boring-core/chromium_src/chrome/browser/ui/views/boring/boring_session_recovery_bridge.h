// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_SESSION_RECOVERY_BRIDGE_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_SESSION_RECOVERY_BRIDGE_H_

#include <atomic>
#include <cstdint>
#include <memory>

#include "base/callback_list.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "base/supports_user_data.h"
#include "base/task/sequenced_task_runner.h"
#include "base/timer/timer.h"
#include "chrome/browser/profiles/profile_observer.h"
#include "chrome/browser/ui/browser_window/public/browser_collection_observer.h"
#include "chrome/browser/ui/tabs/tab_strip_model_observer.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "components/boring/session_guard/session_recovery_store.h"

class BrowserWindowInterface;
class Profile;
class ProfileBrowserCollection;
class TabStripModel;

namespace boring {

// Per-profile Chromium bridge for boring::session_guard::SessionRecoveryStore.
// Keeps components/boring/session_guard 100% pure C++20 while wiring live
// startup crash-loop detection, debounced background snapshots, clean shutdown
// recording, Forget-this-session timer cancellation, and the Safe Restore
// Picker UI on chrome://boring-protection#session-recovery.
//
// Privacy and lifetime invariants:
//   - Never attaches to or records Incognito / Guest / Off-The-Record profiles.
//   - Snapshots retain HTTP/HTTPS URLs only (userinfo stripped by
//     session_guard).
//   - All steady-state snapshot writes, stability updates, and shutdown writes
//     run off the UI thread on a dedicated ThreadPool SequencedTaskRunner.
//   - Cancels pending debounced writes before Forget-this-session purge and
//     tears down all observations on OnProfileWillBeDestroyed (zero dangling
//     raw_ptr / UAF).
class BoringSessionRecoveryBridge : public base::SupportsUserData::Data,
                                    public ProfileObserver,
                                    public BrowserCollectionObserver,
                                    public TabStripModelObserver {
 public:
  // Called from StartupBrowserCreatorImpl::Launch for non-OTR profiles.
  // Runs SessionRecoveryStore::BeginSession(now_ms) once per profile startup,
  // arms the 60-second stability timer, attaches tab/shutdown observers, and
  // returns true iff RecoveryAction::kOfferSafeRestorePicker was triggered
  // (>= 3 crashes within 60 seconds) so startup suppresses auto-restore and
  // opens chrome://boring-protection#session-recovery instead.
  static bool OnProfileStartup(Profile* profile, bool is_process_startup);

  // Cancels any pending debounced snapshot write, invalidates queued worker
  // snapshot saves, and returns the bridge's sequenced I/O runner (or nullptr
  // if no bridge is attached) so Forget-this-session can run
  // PurgeForForgetSession() strictly after any already-started worker write.
  static scoped_refptr<base::SequencedTaskRunner>
  CancelPendingWritesForForgetSession(Profile* profile);

  static BoringSessionRecoveryBridge* FromProfile(Profile* profile);

  // Captures all normal non-OTR TYPE_NORMAL browser windows belonging to
  // |profile| via GlobalBrowserCollection (strictly filtering out
  // TYPE_DEVTOOLS, TYPE_POPUP, TYPE_APP_POPUP, and any OTR/Guest browsers)
  // into a sanitized, bounded SessionSnapshot. Returns empty snapshot for
  // Incognito/Guest profiles.
  static session_guard::SessionSnapshot CaptureNormalWindowsSnapshot(
      Profile* profile);

  // Restores a saved named session into new TYPE_NORMAL browser window(s) for
  // |profile|. Enforces strict OTR/Guest refusal, HTTP(S)-only URL re-check,
  // opener_suppressed WebContents creation, active tab restoration, and
  // bounded window/tab caps. Returns count of restored tabs.
  static size_t RestoreNamedSession(
      Profile* profile,
      const session_guard::NamedSession& session);

  explicit BoringSessionRecoveryBridge(Profile* profile);
  BoringSessionRecoveryBridge(const BoringSessionRecoveryBridge&) = delete;
  BoringSessionRecoveryBridge& operator=(const BoringSessionRecoveryBridge&) =
      delete;
  ~BoringSessionRecoveryBridge() override;

  bool picker_active() const { return picker_active_; }
  const session_guard::StartupRecoveryResult& startup_result() const {
    return startup_result_;
  }
  const session_guard::SessionSnapshot& latest_snapshot() const {
    return latest_snapshot_;
  }

  void ClearPickerState();

  // Asynchronous off-UI-thread Named Session Snapshots operations running on
  // the bridge's MayBlock SequencedTaskRunner with WeakPtr + alive guard
  // (strictly refused in OTR/Guest).
  void LoadNamedSessionsAsync(
      base::OnceCallback<void(session_guard::NamedSessionsLoadResult)>
          callback);
  void SaveCurrentSessionAsNamedAsync(
      std::string name,
      base::OnceCallback<void(session_guard::NamedSessionMutationResult)>
          callback);
  void DeleteNamedSessionAsync(
      std::string session_id,
      base::OnceCallback<void(session_guard::NamedSessionsStatus)> callback);

 private:
  bool RunStartupOnce(bool is_process_startup);
  void AttachObservers();
  void ObserveBrowser(BrowserWindowInterface* browser);
  void ScheduleDebouncedSnapshot();
  void FlushDebouncedSnapshot();
  void OnStabilityTimerFired();
  void RecordCleanShutdownOnce();
  void CancelPendingWritesForForget();
  void ShutdownAndDetach();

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
  void OnTabChangedAt(tabs::TabInterface* tab,
                      TabChangeType change_type) override;
  void OnTabPinnedStateChanged(tabs::TabInterface* tab, int index) override;
  void TabGroupedStateChanged(TabStripModel* tab_strip_model,
                              std::optional<tab_groups::TabGroupId> old_group,
                              std::optional<tab_groups::TabGroupId> new_group,
                              tabs::TabInterface* tab,
                              int index) override;
  void OnTabStripModelDestroyed(TabStripModel* tab_strip_model) override;

  raw_ptr<Profile> profile_ = nullptr;
  bool startup_completed_ = false;
  bool picker_active_ = false;
  bool clean_shutdown_recorded_ = false;
  bool forget_purge_active_ = false;
  bool shutting_down_ = false;
  uint64_t next_snapshot_seq_ = 1;

  session_guard::StartupRecoveryResult startup_result_;
  session_guard::SessionSnapshot latest_snapshot_;

  // Shared monotonically-increasing write generation used to cancel in-flight
  // worker snapshot writes atomically when Forget-this-session runs.
  std::shared_ptr<std::atomic<uint64_t>> write_generation_;
  std::shared_ptr<std::atomic<bool>> alive_guard_;
  std::shared_ptr<session_guard::SessionRecoveryStore> store_;
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;

  base::OneShotTimer snapshot_debounce_timer_;
  base::OneShotTimer stability_timer_;
  base::CallbackListSubscription app_terminating_subscription_;

  base::ScopedObservation<Profile, ProfileObserver> profile_observation_{this};
  base::ScopedObservation<ProfileBrowserCollection, BrowserCollectionObserver>
      browser_collection_observation_{this};

  base::WeakPtrFactory<BoringSessionRecoveryBridge> weak_factory_{this};
};

}  // namespace boring

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_SESSION_RECOVERY_BRIDGE_H_
