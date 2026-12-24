// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_MEDIA_MEDIA_HUB_MODEL_H_
#define COMPONENTS_BORING_MEDIA_MEDIA_HUB_MODEL_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring::media {

// Pure C++20 Enhanced Media Hub and Picture-in-Picture state model.
//
// Responsibilities:
//   - Track active media tab sessions (playing/paused/stopped, audible, muted,
//     in-PiP, background-video keep-alive, title/artist/origin/host, recency).
//   - Provide deterministic quick actions: MuteAll(), MuteAllExcept(tab_id),
//     RestorePreviousMuteState(), and SelectPrimaryMediaTab().
//   - Manage per-site autoplay policies (kAllow, kMuteAutoplay, kBlockAutoplay)
//     and per-site background-video keep-alive rules using dot-boundary host
//     normalization with most-specific subdomain precedence.
//   - Store and clamp Picture-in-Picture preferences (seek step 5..30s default
//     10s, playback rate step 0.05..0.5 default 0.25, default captions
//     preference, auto-PiP on tab switch opt-in default false).
//   - Provide canonical, byte-for-byte deterministic JSON persistence, a
//     bounded JSON parser with corrupt-payload recovery, and atomic disk
//     save/load with `.corrupt.bak` quarantine.
//
// Kept free of Chromium headers so offline C++20 unit probes and Chromium 159
// builds compile and exercise the exact same production code directly.

inline constexpr uint32_t kMediaHubSchemaVersion = 1;
inline constexpr std::string_view kStoreFileName = "Boring Media Hub";

inline constexpr size_t kMaxTrackedTabs = 256;
inline constexpr size_t kMaxAutoplayRules = 512;
inline constexpr size_t kMaxBackgroundVideoRules = 512;
inline constexpr size_t kMaxHostLength = 253;
inline constexpr size_t kMaxTitleLength = 256;
inline constexpr size_t kMaxArtistLength = 256;
inline constexpr size_t kMaxOriginLength = 512;

inline constexpr size_t kMaxJsonPayloadBytes = 2 * 1024 * 1024;
inline constexpr size_t kMaxJsonDepth = 16;

inline constexpr int kMinPipSeekStepSeconds = 5;
inline constexpr int kMaxPipSeekStepSeconds = 30;
inline constexpr int kDefaultPipSeekStepSeconds = 10;

inline constexpr double kMinPlaybackRate = 0.5;
inline constexpr double kMaxPlaybackRate = 2.0;
inline constexpr double kDefaultPlaybackRate = 1.0;

inline constexpr double kMinPipPlaybackRateStep = 0.05;
inline constexpr double kMaxPipPlaybackRateStep = 0.5;
inline constexpr double kDefaultPipPlaybackRateStep = 0.25;

using TabId = uint64_t;
inline constexpr TabId kInvalidTabId = 0;

enum class PlaybackState {
  kStopped = 0,
  kPaused,
  kPlaying,
};

enum class AutoplayPolicy {
  kAllow = 0,
  kMuteAutoplay,
  kBlockAutoplay,
};

enum class MediaHubStatus {
  kOk = 0,
  kInvalidTabId,
  kNotFound,
  kInvalidHost,
  kLimitReached,
  kNoPreviousMuteState,
};

struct MediaTabSession {
  TabId tab_id = kInvalidTabId;
  PlaybackState playback_state = PlaybackState::kPaused;
  bool audible = false;
  bool muted = false;
  bool in_pip = false;
  bool background_video_keep_alive = false;
  bool has_video = false;
  bool is_active_tab = false;
  std::string title;
  std::string artist;
  std::string origin;
  std::string host;
  int64_t last_updated_ms = 0;

  bool is_playing() const { return playback_state == PlaybackState::kPlaying; }
  bool is_paused() const { return playback_state == PlaybackState::kPaused; }
  bool is_audible_unmuted() const { return audible && !muted; }

  bool operator==(const MediaTabSession& other) const = default;
};

struct MuteActionResult {
  MediaHubStatus status = MediaHubStatus::kOk;
  size_t affected_tabs = 0;
  size_t total_tabs = 0;

  bool ok() const { return status == MediaHubStatus::kOk; }
};

struct PipPreferences {
  int seek_step_seconds = kDefaultPipSeekStepSeconds;
  double playback_rate_step = kDefaultPipPlaybackRateStep;
  bool default_captions_enabled = false;
  bool auto_pip_on_tab_switch = false;

  bool operator==(const PipPreferences& other) const = default;
};

enum class MediaHubParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
};

enum class MediaHubIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kFallbackToDefault,
  kIoError,
};

struct MediaHubLoadOptions {
  // When true, a corrupt or partially corrupted file on disk is backed up to
  // `<path>.corrupt.bak` before recovery.
  bool quarantine_corrupt_file = true;
};

// Enum string conversions.
std::string_view AutoplayPolicyToString(AutoplayPolicy policy);
std::optional<AutoplayPolicy> AutoplayPolicyFromString(std::string_view value);
std::string_view PlaybackStateToString(PlaybackState state);

// Host normalization, dot-boundary matching, and text sanitization.
std::string NormalizeMediaHost(std::string_view raw_host_or_url);
bool HostMatchesRule(std::string_view normalized_host,
                     std::string_view normalized_rule_host);
std::string SanitizeMediaText(std::string_view raw, size_t max_len);
std::string SanitizeMediaOrigin(std::string_view raw,
                                size_t max_len = kMaxOriginLength);

// PiP preference clamping helpers.
int ClampPipSeekStepSeconds(int seconds);
double ClampPipPlaybackRateStep(double step);
double ClampPlaybackRate(double rate);
PipPreferences SanitizePipPreferences(PipPreferences prefs,
                                      bool* was_repaired = nullptr);

class MediaHubModel {
 public:
  MediaHubModel();
  ~MediaHubModel();

  MediaHubModel(const MediaHubModel&) = default;
  MediaHubModel& operator=(const MediaHubModel&) = default;
  MediaHubModel(MediaHubModel&&) noexcept = default;
  MediaHubModel& operator=(MediaHubModel&&) noexcept = default;

  bool operator==(const MediaHubModel& other) const = default;
  bool PersistentSettingsEqual(const MediaHubModel& other) const;

  // Active media tab tracking.
  MediaHubStatus UpsertMediaTab(MediaTabSession session);
  MediaHubStatus RemoveMediaTab(TabId tab_id);
  void ClearMediaTabs();

  const MediaTabSession* FindMediaTab(TabId tab_id) const;
  const std::map<TabId, MediaTabSession>& tabs() const { return tabs_; }
  std::vector<MediaTabSession> OrderedMediaTabs() const;

  MediaHubStatus SetTabPlaybackState(TabId tab_id,
                                     PlaybackState state,
                                     int64_t updated_ms = -1);
  MediaHubStatus SetTabAudible(TabId tab_id,
                               bool audible,
                               int64_t updated_ms = -1);
  MediaHubStatus SetTabMuted(TabId tab_id, bool muted);
  MediaHubStatus SetTabInPip(TabId tab_id, bool in_pip);
  MediaHubStatus SetTabBackgroundVideoKeepAlive(TabId tab_id, bool keep_alive);

  size_t ActiveMediaTabCount() const;
  size_t PlayingTabCount() const;
  size_t AudibleTabCount() const;

  // Quick actions.
  MuteActionResult MuteAll();
  MuteActionResult MuteAllExcept(TabId tab_id);
  MuteActionResult RestorePreviousMuteState();
  bool CanRestorePreviousMuteState() const { return has_previous_mute_state_; }
  TabId SelectPrimaryMediaTab() const;

  // Per-site autoplay policy (dot-boundary host matching, longest match wins).
  AutoplayPolicy default_autoplay_policy() const {
    return default_autoplay_policy_;
  }
  void SetDefaultAutoplayPolicy(AutoplayPolicy policy);
  MediaHubStatus SetSiteAutoplayPolicy(std::string_view host_or_url,
                                       AutoplayPolicy policy);
  MediaHubStatus RemoveSiteAutoplayPolicy(std::string_view host_or_url);
  std::optional<AutoplayPolicy> GetExplicitSiteAutoplayPolicy(
      std::string_view host_or_url) const;
  AutoplayPolicy ResolveAutoplayPolicy(std::string_view host_or_url) const;
  const std::map<std::string, AutoplayPolicy>& site_autoplay_policies() const {
    return site_autoplay_policies_;
  }

  // Per-site background-video keep-alive rules (dot-boundary host matching).
  bool default_background_video_keep_alive() const {
    return default_background_video_keep_alive_;
  }
  void SetDefaultBackgroundVideoKeepAlive(bool enabled);
  MediaHubStatus SetSiteBackgroundVideoKeepAlive(std::string_view host_or_url,
                                                 bool enabled);
  MediaHubStatus RemoveSiteBackgroundVideoKeepAlive(
      std::string_view host_or_url);
  std::optional<bool> GetExplicitSiteBackgroundVideoKeepAlive(
      std::string_view host_or_url) const;
  bool ResolveBackgroundVideoKeepAlive(std::string_view host_or_url) const;
  bool EffectiveBackgroundVideoKeepAlive(TabId tab_id) const;
  const std::map<std::string, bool>& site_background_video_rules() const {
    return site_background_video_rules_;
  }

  // Picture-in-Picture preferences.
  const PipPreferences& pip_preferences() const { return pip_preferences_; }
  void SetPipPreferences(PipPreferences prefs);
  void SetPipSeekStepSeconds(int seconds);
  void SetPipPlaybackRateStep(double step);
  void SetDefaultCaptionsEnabled(bool enabled);
  void SetAutoPipOnTabSwitch(bool enabled);
  bool ShouldAutoEnterPipOnTabSwitch(TabId tab_id) const;

  // Verifies all internal invariants. Populates |error_out| on failure.
  bool CheckInvariants(std::string* error_out = nullptr) const;

 private:
  MediaTabSession* FindMediaTabMutable(TabId tab_id);

  std::map<TabId, MediaTabSession> tabs_;
  bool has_previous_mute_state_ = false;
  std::map<TabId, bool> previous_mute_state_;

  AutoplayPolicy default_autoplay_policy_ = AutoplayPolicy::kAllow;
  bool default_background_video_keep_alive_ = false;
  std::map<std::string, AutoplayPolicy> site_autoplay_policies_;
  std::map<std::string, bool> site_background_video_rules_;
  PipPreferences pip_preferences_;
};

struct MediaHubParseResult {
  MediaHubParseStatus status = MediaHubParseStatus::kOk;
  MediaHubModel model;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;

  bool ok() const { return status == MediaHubParseStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != MediaHubParseStatus::kNewerSchemaVersion;
  }
};

struct MediaHubLoadResult {
  MediaHubIoStatus status = MediaHubIoStatus::kOk;
  MediaHubModel model;
  size_t repaired_entries = 0;
  size_t dropped_entries = 0;
  std::string backup_path;

  bool ok() const { return status == MediaHubIoStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != MediaHubIoStatus::kNewerSchemaVersion &&
           status != MediaHubIoStatus::kIoError;
  }
};

// Serializes persistent MediaHubModel settings/rules to deterministic UTF-8
// JSON.
std::string SerializeMediaHubState(const MediaHubModel& model);

// Parses bounded UTF-8 JSON into an invariant-clean MediaHubModel, clamping
// out-of-range preferences, repairing/dropping corrupt rules, or falling back
// cleanly to defaults on unparseable/oversized payloads.
MediaHubParseResult ParseMediaHubState(std::string_view json);

// Atomically writes canonical JSON for |model| to |file_path_utf8|.
MediaHubIoStatus SaveMediaHubFile(std::string_view file_path_utf8,
                                  const MediaHubModel& model);

// Loads and recovers a Media Hub JSON file from |file_path_utf8|.
MediaHubLoadResult LoadMediaHubFile(std::string_view file_path_utf8,
                                    const MediaHubLoadOptions& options = {});

}  // namespace boring::media

#endif  // COMPONENTS_BORING_MEDIA_MEDIA_HUB_MODEL_H_
