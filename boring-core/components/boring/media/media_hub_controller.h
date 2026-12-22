// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_MEDIA_MEDIA_HUB_CONTROLLER_H_
#define COMPONENTS_BORING_MEDIA_MEDIA_HUB_CONTROLLER_H_

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/media/media_hub_model.h"

#if !defined(BORING_MEDIA_STANDALONE)
#include "base/files/file_path.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/no_destructor.h"
#include "base/observer_list.h"
#include "base/observer_list_types.h"
#include "base/task/sequenced_task_runner.h"
#include "base/timer/timer.h"
#include "chrome/browser/profiles/profile_keyed_service_factory.h"
#include "components/keyed_service/core/keyed_service.h"

class Profile;

namespace content {
class BrowserContext;
class WebContents;
}
#endif  // !defined(BORING_MEDIA_STANDALONE)

namespace boring::media {

// Profile-local JSON store filename managed by MediaHubController.
inline constexpr std::string_view kControllerStoreFileName =
    "boring_media_hub.json";

// Debounce intervals for coalescing rapid persistent settings/rule edits into
// atomic background writes without stalling the UI thread.
inline constexpr int64_t kDefaultSaveDebounceMs = 400;
inline constexpr int64_t kDefaultMaxSaveDelayMs = 2000;

// Returns the next autoplay policy when cycling per-site autoplay rules:
// kAllow -> kMuteAutoplay -> kBlockAutoplay -> kAllow.
AutoplayPolicy NextAutoplayPolicy(AutoplayPolicy current);

// Result of cycling a per-site autoplay policy.
struct CycleAutoplayResult {
  MediaHubStatus status = MediaHubStatus::kOk;
  std::string normalized_host;
  AutoplayPolicy policy = AutoplayPolicy::kAllow;

  bool ok() const { return status == MediaHubStatus::kOk; }
};

// Lightweight display snapshot consumed by BoringMediaPopup so Views code does
// not duplicate host normalization or rule resolution.
struct MediaTabRowSummary {
  TabId tab_id = kInvalidTabId;
  std::string title;
  std::string artist;
  std::string origin;
  std::string host;
  PlaybackState playback_state = PlaybackState::kPaused;
  bool audible = false;
  bool muted = false;
  bool in_pip = false;
  bool has_video = false;
  bool is_active_tab = false;
  bool background_video_keep_alive = false;
  AutoplayPolicy effective_autoplay_policy = AutoplayPolicy::kAllow;
  bool has_explicit_autoplay_rule = false;
  int64_t last_updated_ms = 0;

  bool is_playing() const { return playback_state == PlaybackState::kPlaying; }
  bool is_paused() const { return playback_state == PlaybackState::kPaused; }
  bool is_audible_unmuted() const { return audible && !muted; }

  bool operator==(const MediaTabRowSummary& other) const = default;
};

// Pure standard C++20 coordinator managing MediaHubModel, live media tab
// tracking, mute/unmute/MuteAllExcept/undo restore, per-site autoplay and
// background-video keep-alive rules, PiP preferences, and debounced atomic
// persistence.
//
// Free of Chromium headers so offline standalone probes compile and test the
// exact production implementation directly.
class MediaHubCoordinator {
 public:
  explicit MediaHubCoordinator(
      std::string store_path_utf8 = {},
      int64_t save_debounce_ms = kDefaultSaveDebounceMs,
      int64_t max_save_delay_ms = kDefaultMaxSaveDelayMs);
  ~MediaHubCoordinator();

  MediaHubCoordinator(const MediaHubCoordinator&) = delete;
  MediaHubCoordinator& operator=(const MediaHubCoordinator&) = delete;
  MediaHubCoordinator(MediaHubCoordinator&&) noexcept = default;
  MediaHubCoordinator& operator=(MediaHubCoordinator&&) noexcept = default;

  // Loads persisted settings and rules from `store_path_utf8_`. Live tracked
  // tabs are preserved when `preserve_live_tabs` is true.
  MediaHubLoadResult LoadFromDisk(int64_t now_ms,
                                  bool preserve_live_tabs = true);

  // Adopts an already-parsed load result (used by the async Chromium wrapper
  // after background file I/O finishes on a ThreadPool sequence). Preserves any
  // live media tabs registered before disk load completed, and replays any
  // pre-load persistent rule/preference edits when `merge_pre_load_edits` is
  // true and the loaded file is writable.
  void AdoptLoadedState(const MediaHubLoadResult& loaded,
                        int64_t now_ms,
                        bool preserve_live_tabs = true,
                        bool merge_pre_load_edits = true);

  // Replaces the underlying model directly (for tests or reset).
  void ResetToModel(MediaHubModel model,
                    bool mark_dirty = true,
                    int64_t now_ms = 0);

  // Debounced atomic persistence (persistent rules and PiP preferences only).
  MediaHubIoStatus MaybeFlushDebouncedSave(int64_t now_ms);
  MediaHubIoStatus FlushNow();

  // Marks state cleanly saved after an external background atomic write
  // completes for `saved_persistent_revision`.
  void OnExternalSaveCompleted(uint64_t saved_persistent_revision, bool ok);

  // Active media tab lifecycle (volatile runtime state; never thrashes disk).
  MediaHubStatus UpsertMediaTab(MediaTabSession session);
  MediaHubStatus RemoveMediaTab(TabId tab_id);
  void ClearMediaTabs();
  void ReconcileLiveTabs(const std::vector<MediaTabSession>& live_tabs);

  MediaHubStatus SetTabPlaybackState(TabId tab_id,
                                     PlaybackState state,
                                     int64_t updated_ms = -1);
  MediaHubStatus SetTabAudible(TabId tab_id,
                               bool audible,
                               int64_t updated_ms = -1);
  MediaHubStatus SetTabMuted(TabId tab_id, bool muted);
  MediaHubStatus ToggleTabMuted(TabId tab_id);
  MediaHubStatus SetTabInPip(TabId tab_id, bool in_pip);
  MediaHubStatus SetTabBackgroundVideoKeepAlive(TabId tab_id, bool keep_alive);

  // Quick actions.
  MuteActionResult MuteAll();
  MuteActionResult MuteAllExcept(TabId tab_id);
  MuteActionResult RestorePreviousMuteState();
  bool CanRestorePreviousMuteState() const {
    return model_.CanRestorePreviousMuteState();
  }
  TabId SelectPrimaryMediaTab() const { return model_.SelectPrimaryMediaTab(); }

  // Persistent per-site autoplay policies.
  void SetDefaultAutoplayPolicy(AutoplayPolicy policy, int64_t now_ms = 0);
  MediaHubStatus SetSiteAutoplayPolicy(std::string_view host_or_url,
                                       AutoplayPolicy policy,
                                       int64_t now_ms = 0);
  MediaHubStatus RemoveSiteAutoplayPolicy(std::string_view host_or_url,
                                          int64_t now_ms = 0);
  CycleAutoplayResult CycleSiteAutoplayPolicy(std::string_view host_or_url,
                                              int64_t now_ms = 0);
  AutoplayPolicy ResolveAutoplayPolicy(std::string_view host_or_url) const {
    return model_.ResolveAutoplayPolicy(host_or_url);
  }
  // Returns the effective autoplay policy when a matching per-site rule
  // exists (longest dot-boundary match) OR the global default autoplay policy
  // has been changed away from kAllow. Returns std::nullopt when no explicit
  // rule applies and the default is kAllow, letting Chromium's default policy
  // flow run unmodified.
  std::optional<AutoplayPolicy> ResolveAutoplayPolicyOverride(
      std::string_view host_or_url) const;

  // Tracks tabs auto-muted when cycling a site's autoplay policy to
  // kMuteAutoplay so cycling back to kAllow cleanly unmutes only tabs that
  // were auto-muted (and never overrides manual user mutes).
  void MarkTabAutoMutedByAutoplay(TabId tab_id);
  bool ConsumeTabAutoMutedByAutoplay(TabId tab_id);
  bool IsTabAutoMutedByAutoplay(TabId tab_id) const {
    return auto_muted_tabs_.find(tab_id) != auto_muted_tabs_.end();
  }

  // Persistent per-site background-video keep-alive rules.
  void SetDefaultBackgroundVideoKeepAlive(bool enabled, int64_t now_ms = 0);
  MediaHubStatus SetSiteBackgroundVideoKeepAlive(std::string_view host_or_url,
                                                 bool enabled,
                                                 int64_t now_ms = 0);
  MediaHubStatus RemoveSiteBackgroundVideoKeepAlive(
      std::string_view host_or_url,
      int64_t now_ms = 0);
  bool ResolveBackgroundVideoKeepAlive(std::string_view host_or_url) const {
    return model_.ResolveBackgroundVideoKeepAlive(host_or_url);
  }
  bool EffectiveBackgroundVideoKeepAlive(TabId tab_id) const {
    return model_.EffectiveBackgroundVideoKeepAlive(tab_id);
  }

  // Persistent Picture-in-Picture preferences.
  void SetPipPreferences(PipPreferences prefs, int64_t now_ms = 0);
  void SetPipSeekStepSeconds(int seconds, int64_t now_ms = 0);
  void SetPipPlaybackRateStep(double step, int64_t now_ms = 0);
  void SetDefaultCaptionsEnabled(bool enabled, int64_t now_ms = 0);
  void SetAutoPipOnTabSwitch(bool enabled, int64_t now_ms = 0);
  bool ShouldAutoEnterPipOnTabSwitch(TabId tab_id) const {
    return model_.ShouldAutoEnterPipOnTabSwitch(tab_id);
  }

  // Display snapshots and read-only inspection.
  std::vector<MediaTabRowSummary> GetOrderedTabSummaries() const;
  const MediaHubModel& model() const { return model_; }
  const std::string& store_path_utf8() const { return store_path_utf8_; }
  void set_store_path_utf8(std::string path_utf8) {
    store_path_utf8_ = std::move(path_utf8);
  }
  bool dirty() const { return dirty_; }
  bool read_only() const { return read_only_; }
  bool has_pending_save() const { return dirty_ && !read_only_; }
  int64_t next_save_due_ms() const { return next_save_due_ms_; }
  int64_t save_debounce_ms() const { return save_debounce_ms_; }
  uint64_t revision() const { return revision_; }
  uint64_t persistent_revision() const { return persistent_revision_; }
  uint64_t completed_save_count() const { return completed_save_count_; }
  bool CheckInvariants(std::string* error_out = nullptr) const {
    return model_.CheckInvariants(error_out);
  }

  void SetChangeCallback(std::function<void()> callback) {
    on_change_ = std::move(callback);
  }

 private:
  struct PreLoadEdits {
    std::optional<AutoplayPolicy> default_autoplay_policy;
    std::optional<bool> default_background_video_keep_alive;
    std::optional<int> pip_seek_step_seconds;
    std::optional<double> pip_playback_rate_step;
    std::optional<bool> pip_default_captions_enabled;
    std::optional<bool> pip_auto_pip_on_tab_switch;
    std::map<std::string, std::optional<AutoplayPolicy>> site_autoplay_edits;
    std::map<std::string, std::optional<bool>> site_bg_edits;

    bool empty() const {
      return !default_autoplay_policy.has_value() &&
             !default_background_video_keep_alive.has_value() &&
             !pip_seek_step_seconds.has_value() &&
             !pip_playback_rate_step.has_value() &&
             !pip_default_captions_enabled.has_value() &&
             !pip_auto_pip_on_tab_switch.has_value() &&
             site_autoplay_edits.empty() && site_bg_edits.empty();
    }

    void Clear() {
      default_autoplay_policy.reset();
      default_background_video_keep_alive.reset();
      pip_seek_step_seconds.reset();
      pip_playback_rate_step.reset();
      pip_default_captions_enabled.reset();
      pip_auto_pip_on_tab_switch.reset();
      site_autoplay_edits.clear();
      site_bg_edits.clear();
    }
  };

  void MarkLiveStateChanged();
  void MarkPersistentDirty(int64_t now_ms);

  MediaHubModel model_;
  std::string store_path_utf8_;
  int64_t save_debounce_ms_ = kDefaultSaveDebounceMs;
  int64_t max_save_delay_ms_ = kDefaultMaxSaveDelayMs;
  bool has_adopted_load_ = false;
  bool dirty_ = false;
  bool read_only_ = false;
  int64_t first_dirty_at_ms_ = 0;
  int64_t next_save_due_ms_ = 0;
  uint64_t revision_ = 0;
  uint64_t persistent_revision_ = 0;
  uint64_t completed_save_count_ = 0;
  std::set<TabId> auto_muted_tabs_;
  PreLoadEdits pre_load_edits_;
  std::function<void()> on_change_;
};

#if !defined(BORING_MEDIA_STANDALONE)

// Chromium 159 Profile-scoped KeyedService owning MediaHubCoordinator and
// performing all `<profile>/boring_media_hub.json` reads and debounced atomic
// writes off the UI thread on a dedicated sequenced ThreadPool task runner.
//
// Only instantiated for regular profiles; Incognito (OTR), Guest, and System
// profiles return nullptr from MediaHubController::GetForProfile().
class MediaHubController : public KeyedService {
 public:
  class Observer : public base::CheckedObserver {
   public:
    virtual void OnMediaHubChanged() {}
  };

  static MediaHubController* GetForProfile(Profile* profile);

  explicit MediaHubController(Profile* profile);
  MediaHubController(const MediaHubController&) = delete;
  MediaHubController& operator=(const MediaHubController&) = delete;
  ~MediaHubController() override;

  // KeyedService:
  void Shutdown() override;

  void AddObserver(Observer* observer);
  void RemoveObserver(Observer* observer);

  bool is_loaded() const { return loaded_; }
  bool is_read_only() const { return coordinator_.read_only(); }
  const base::FilePath& store_path() const { return store_path_; }
  const MediaHubModel& model() const { return coordinator_.model(); }
  const MediaHubCoordinator& coordinator() const { return coordinator_; }

  std::vector<MediaTabRowSummary> GetOrderedTabSummaries() const;
  size_t ActiveMediaTabCount() const {
    return coordinator_.model().ActiveMediaTabCount();
  }
  size_t PlayingTabCount() const {
    return coordinator_.model().PlayingTabCount();
  }
  size_t AudibleTabCount() const {
    return coordinator_.model().AudibleTabCount();
  }
  bool CanRestorePreviousMuteState() const {
    return coordinator_.CanRestorePreviousMuteState();
  }
  TabId SelectPrimaryMediaTab() const {
    return coordinator_.SelectPrimaryMediaTab();
  }

  // Live active tab audio/video updates.
  MediaHubStatus UpsertMediaTab(MediaTabSession session);
  MediaHubStatus RemoveMediaTab(TabId tab_id);
  void ClearMediaTabs();
  void ReconcileLiveTabs(const std::vector<MediaTabSession>& live_tabs);
  MediaHubStatus SetTabPlaybackState(TabId tab_id, PlaybackState state);
  MediaHubStatus SetTabAudible(TabId tab_id, bool audible);
  MediaHubStatus SetTabMuted(TabId tab_id, bool muted);
  MediaHubStatus ToggleTabMuted(TabId tab_id);
  MediaHubStatus SetTabInPip(TabId tab_id, bool in_pip);
  MediaHubStatus SetTabBackgroundVideoKeepAlive(TabId tab_id, bool keep_alive);

  // Quick mute actions + undo restore.
  MuteActionResult MuteAll();
  MuteActionResult MuteAllExcept(TabId tab_id);
  MuteActionResult RestorePreviousMuteState();

  // Per-site autoplay and background-video rules.
  void SetDefaultAutoplayPolicy(AutoplayPolicy policy);
  MediaHubStatus SetSiteAutoplayPolicy(std::string_view host_or_url,
                                       AutoplayPolicy policy);
  MediaHubStatus RemoveSiteAutoplayPolicy(std::string_view host_or_url);
  CycleAutoplayResult CycleSiteAutoplayPolicy(std::string_view host_or_url);
  AutoplayPolicy ResolveAutoplayPolicy(std::string_view host_or_url) const;
  std::optional<AutoplayPolicy> ResolveAutoplayPolicyOverride(
      std::string_view host_or_url) const;
  void MarkTabAutoMutedByAutoplay(TabId tab_id);
  bool ConsumeTabAutoMutedByAutoplay(TabId tab_id);
  bool IsTabAutoMutedByAutoplay(TabId tab_id) const {
    return coordinator_.IsTabAutoMutedByAutoplay(tab_id);
  }

  void SetDefaultBackgroundVideoKeepAlive(bool enabled);
  MediaHubStatus SetSiteBackgroundVideoKeepAlive(std::string_view host_or_url,
                                                 bool enabled);
  MediaHubStatus RemoveSiteBackgroundVideoKeepAlive(
      std::string_view host_or_url);
  bool ResolveBackgroundVideoKeepAlive(std::string_view host_or_url) const;
  bool EffectiveBackgroundVideoKeepAlive(TabId tab_id) const;

  // Picture-in-Picture preferences.
  const PipPreferences& pip_preferences() const {
    return coordinator_.model().pip_preferences();
  }
  void SetPipPreferences(PipPreferences prefs);
  void SetPipSeekStepSeconds(int seconds);
  void SetPipPlaybackRateStep(double step);
  void SetDefaultCaptionsEnabled(bool enabled);
  void SetAutoPipOnTabSwitch(bool enabled);
  bool ShouldAutoEnterPipOnTabSwitch(TabId tab_id) const;

  // Builds the isolated-world script wrapping the embedded pip_controls.js
  // helper with the given PiP preferences, optionally toggling PiP immediately.
  static std::string BuildInjectPipControlsScript(const PipPreferences& prefs,
                                                  bool toggle_pip);

  // Injects the embedded pip_controls.js playback controls helper into the
  // primary main frame of `web_contents` inside a dedicated isolated world
  // and optionally toggles Picture-in-Picture on the primary video element.
  bool InjectPipControlsIntoWebContents(content::WebContents* web_contents,
                                        bool toggle_pip = true) const;

  // Flushes any pending debounced write immediately on the background sequence.
  // Protected by the `!loaded_` pre-load flush guard so startup disk state is
  // never overwritten before the initial load finishes.
  void FlushPendingSave();

 private:
  static int64_t NowMs();
  static MediaHubLoadResult ReadStoreFileOnIoThread(const base::FilePath& path);
  static bool WriteStoreFileOnIoThread(const base::FilePath& path,
                                       std::string payload);

  void OnStoreLoaded(MediaHubLoadResult result);
  void ScheduleDebouncedSave();
  void DispatchSaveNow();
  void OnSaveFinished(uint64_t saved_persistent_revision, bool ok);
  void NotifyMediaHubChanged();

  const raw_ptr<Profile> profile_;
  const base::FilePath store_path_;
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;

  MediaHubCoordinator coordinator_;
  bool loaded_ = false;
  bool mutated_before_load_ = false;
  bool shutdown_ = false;
  base::OneShotTimer save_timer_;
  base::ObserverList<Observer> observers_;
  base::WeakPtrFactory<MediaHubController> weak_factory_{this};
};

// ProfileKeyedServiceFactory for MediaHubController (regular profiles only).
class MediaHubControllerFactory : public ProfileKeyedServiceFactory {
 public:
  static MediaHubController* GetForProfile(Profile* profile);
  static MediaHubControllerFactory* GetInstance();

  MediaHubControllerFactory(const MediaHubControllerFactory&) = delete;
  MediaHubControllerFactory& operator=(const MediaHubControllerFactory&) =
      delete;

 private:
  friend class base::NoDestructor<MediaHubControllerFactory>;

  MediaHubControllerFactory();
  ~MediaHubControllerFactory() override;

  // BrowserContextKeyedServiceFactory:
  std::unique_ptr<KeyedService> BuildServiceInstanceForBrowserContext(
      content::BrowserContext* context) const override;
};

#endif  // !defined(BORING_MEDIA_STANDALONE)

}  // namespace boring::media

#endif  // COMPONENTS_BORING_MEDIA_MEDIA_HUB_CONTROLLER_H_
