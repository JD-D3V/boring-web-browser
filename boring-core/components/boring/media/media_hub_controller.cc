// Copyright 2026 boring. BSD style license.

#include "components/boring/media/media_hub_controller.h"

#include <algorithm>
#include <cmath>
#include <set>
#include <utility>

#if !defined(BORING_MEDIA_STANDALONE)
#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/profiles/profile_selections.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "third_party/blink/public/mojom/frame/user_activation_notification_type.mojom-shared.h"
#if defined(__has_include)
#if __has_include(<components/boring/media/media_scripts.h>)
#include <components/boring/media/media_scripts.h>
#define BORING_HAS_MEDIA_SCRIPTS 1
#endif
#endif
#if defined(BORING_REQUIRE_EMBEDDED_SCRIPTS) && \
    !defined(BORING_HAS_MEDIA_SCRIPTS)
#error "Expected generated components/boring/media/media_scripts.h"
#endif
#endif  // !defined(BORING_MEDIA_STANDALONE)

namespace boring::media {

namespace {

MediaTabSession SanitizeSessionForCompare(MediaTabSession session) {
  session.title = SanitizeMediaText(session.title, kMaxTitleLength);
  session.artist = SanitizeMediaText(session.artist, kMaxArtistLength);
  session.origin = SanitizeMediaOrigin(session.origin, kMaxOriginLength);
  if (!session.host.empty()) {
    session.host = NormalizeMediaHost(session.host);
  }
  if (session.host.empty() && !session.origin.empty()) {
    session.host = NormalizeMediaHost(session.origin);
  }
  if (session.last_updated_ms < 0) {
    session.last_updated_ms = 0;
  }
  return session;
}

}  // namespace

AutoplayPolicy NextAutoplayPolicy(AutoplayPolicy current) {
  switch (current) {
    case AutoplayPolicy::kAllow:
      return AutoplayPolicy::kMuteAutoplay;
    case AutoplayPolicy::kMuteAutoplay:
      return AutoplayPolicy::kBlockAutoplay;
    case AutoplayPolicy::kBlockAutoplay:
      return AutoplayPolicy::kAllow;
  }
  return AutoplayPolicy::kAllow;
}

MediaHubCoordinator::MediaHubCoordinator(std::string store_path_utf8,
                                         int64_t save_debounce_ms,
                                         int64_t max_save_delay_ms)
    : store_path_utf8_(std::move(store_path_utf8)),
      save_debounce_ms_(std::max<int64_t>(0, save_debounce_ms)),
      max_save_delay_ms_(
          std::max<int64_t>(save_debounce_ms_, max_save_delay_ms)) {}

MediaHubCoordinator::~MediaHubCoordinator() = default;

MediaHubLoadResult MediaHubCoordinator::LoadFromDisk(int64_t now_ms,
                                                     bool preserve_live_tabs) {
  MediaHubLoadResult result;
  if (store_path_utf8_.empty()) {
    result.status = MediaHubIoStatus::kNotFound;
    AdoptLoadedState(result, now_ms, preserve_live_tabs,
                     /*merge_pre_load_edits=*/false);
    result.model = model_;
    return result;
  }

  MediaHubLoadOptions opts;
  opts.quarantine_corrupt_file = true;
  result = LoadMediaHubFile(store_path_utf8_, opts);
  AdoptLoadedState(result, now_ms, preserve_live_tabs,
                   /*merge_pre_load_edits=*/false);
  result.model = model_;
  return result;
}

void MediaHubCoordinator::AdoptLoadedState(const MediaHubLoadResult& loaded,
                                           int64_t now_ms,
                                           bool preserve_live_tabs,
                                           bool merge_pre_load_edits) {
  read_only_ = !loaded.can_safely_overwrite();
  bool should_mark_dirty = false;

  const MediaHubModel default_model;
  const MediaHubModel& source_settings =
      loaded.status == MediaHubIoStatus::kNotFound ? default_model
                                                   : loaded.model;
  if (loaded.status == MediaHubIoStatus::kRecoveredPartial ||
      loaded.status == MediaHubIoStatus::kFallbackToDefault) {
    should_mark_dirty = !read_only_;
  }

  if (!preserve_live_tabs) {
    model_ = source_settings;
    auto_muted_tabs_.clear();
  } else {
    // Preserve all live tab sessions and any active mute undo snapshot while
    // adopting persistent settings and per-site rules from disk.
    model_.SetDefaultAutoplayPolicy(source_settings.default_autoplay_policy());
    model_.SetDefaultBackgroundVideoKeepAlive(
        source_settings.default_background_video_keep_alive());
    model_.SetPipPreferences(source_settings.pip_preferences());

    std::vector<std::string> old_autoplay_hosts;
    old_autoplay_hosts.reserve(model_.site_autoplay_policies().size());
    for (const auto& [host, policy] : model_.site_autoplay_policies()) {
      (void)policy;
      old_autoplay_hosts.push_back(host);
    }
    for (const std::string& host : old_autoplay_hosts) {
      model_.RemoveSiteAutoplayPolicy(host);
    }
    for (const auto& [host, policy] :
         source_settings.site_autoplay_policies()) {
      model_.SetSiteAutoplayPolicy(host, policy);
    }

    std::vector<std::string> old_bg_hosts;
    old_bg_hosts.reserve(model_.site_background_video_rules().size());
    for (const auto& [host, enabled] : model_.site_background_video_rules()) {
      (void)enabled;
      old_bg_hosts.push_back(host);
    }
    for (const std::string& host : old_bg_hosts) {
      model_.RemoveSiteBackgroundVideoKeepAlive(host);
    }
    for (const auto& [host, enabled] :
         source_settings.site_background_video_rules()) {
      model_.SetSiteBackgroundVideoKeepAlive(host, enabled);
    }
  }

  if (merge_pre_load_edits && !read_only_ && !pre_load_edits_.empty()) {
    if (pre_load_edits_.default_autoplay_policy.has_value()) {
      model_.SetDefaultAutoplayPolicy(*pre_load_edits_.default_autoplay_policy);
    }
    if (pre_load_edits_.default_background_video_keep_alive.has_value()) {
      model_.SetDefaultBackgroundVideoKeepAlive(
          *pre_load_edits_.default_background_video_keep_alive);
    }
    if (pre_load_edits_.pip_seek_step_seconds.has_value()) {
      model_.SetPipSeekStepSeconds(*pre_load_edits_.pip_seek_step_seconds);
    }
    if (pre_load_edits_.pip_playback_rate_step.has_value()) {
      model_.SetPipPlaybackRateStep(*pre_load_edits_.pip_playback_rate_step);
    }
    if (pre_load_edits_.pip_default_captions_enabled.has_value()) {
      model_.SetDefaultCaptionsEnabled(
          *pre_load_edits_.pip_default_captions_enabled);
    }
    if (pre_load_edits_.pip_auto_pip_on_tab_switch.has_value()) {
      model_.SetAutoPipOnTabSwitch(*pre_load_edits_.pip_auto_pip_on_tab_switch);
    }
    for (const auto& [host, policy_opt] : pre_load_edits_.site_autoplay_edits) {
      if (policy_opt.has_value()) {
        model_.SetSiteAutoplayPolicy(host, *policy_opt);
      } else {
        model_.RemoveSiteAutoplayPolicy(host);
      }
    }
    for (const auto& [host, enabled_opt] : pre_load_edits_.site_bg_edits) {
      if (enabled_opt.has_value()) {
        model_.SetSiteBackgroundVideoKeepAlive(host, *enabled_opt);
      } else {
        model_.RemoveSiteBackgroundVideoKeepAlive(host);
      }
    }
    should_mark_dirty = true;
  }

  pre_load_edits_.Clear();
  has_adopted_load_ = true;
  dirty_ = false;
  first_dirty_at_ms_ = 0;
  next_save_due_ms_ = 0;
  ++revision_;
  if (should_mark_dirty && !read_only_) {
    MarkPersistentDirty(now_ms);
  } else if (on_change_) {
    on_change_();
  }
}

void MediaHubCoordinator::ResetToModel(MediaHubModel model,
                                       bool mark_dirty,
                                       int64_t now_ms) {
  model_ = std::move(model);
  auto_muted_tabs_.clear();
  pre_load_edits_.Clear();
  has_adopted_load_ = true;
  read_only_ = false;
  dirty_ = false;
  first_dirty_at_ms_ = 0;
  next_save_due_ms_ = 0;
  ++revision_;
  if (mark_dirty) {
    MarkPersistentDirty(now_ms);
  } else if (on_change_) {
    on_change_();
  }
}

MediaHubIoStatus MediaHubCoordinator::MaybeFlushDebouncedSave(int64_t now_ms) {
  if (!dirty_ || read_only_ || store_path_utf8_.empty()) {
    return MediaHubIoStatus::kOk;
  }
  const bool debounce_elapsed = now_ms >= next_save_due_ms_;
  const bool max_delay_elapsed =
      max_save_delay_ms_ > 0 &&
      (now_ms - first_dirty_at_ms_) >= max_save_delay_ms_;
  if (!debounce_elapsed && !max_delay_elapsed) {
    return MediaHubIoStatus::kOk;
  }
  return FlushNow();
}

MediaHubIoStatus MediaHubCoordinator::FlushNow() {
  if (!dirty_ || read_only_ || store_path_utf8_.empty()) {
    return MediaHubIoStatus::kOk;
  }
  const MediaHubIoStatus status = SaveMediaHubFile(store_path_utf8_, model_);
  if (status == MediaHubIoStatus::kOk) {
    dirty_ = false;
    first_dirty_at_ms_ = 0;
    next_save_due_ms_ = 0;
    ++completed_save_count_;
  }
  return status;
}

void MediaHubCoordinator::OnExternalSaveCompleted(
    uint64_t saved_persistent_revision,
    bool ok) {
  if (!ok) {
    return;
  }
  ++completed_save_count_;
  if (saved_persistent_revision == persistent_revision_) {
    dirty_ = false;
    first_dirty_at_ms_ = 0;
    next_save_due_ms_ = 0;
  }
}

MediaHubStatus MediaHubCoordinator::UpsertMediaTab(MediaTabSession session) {
  if (session.tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  const MediaTabSession normalized = SanitizeSessionForCompare(session);
  const MediaTabSession* existing = model_.FindMediaTab(normalized.tab_id);
  if (existing && *existing == normalized) {
    return MediaHubStatus::kOk;
  }
  const bool clear_auto_mute =
      !normalized.muted || (existing && existing->host != normalized.host);
  const MediaHubStatus status = model_.UpsertMediaTab(std::move(session));
  if (status == MediaHubStatus::kOk) {
    if (clear_auto_mute) {
      auto_muted_tabs_.erase(normalized.tab_id);
    }
    MarkLiveStateChanged();
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::RemoveMediaTab(TabId tab_id) {
  auto_muted_tabs_.erase(tab_id);
  const MediaHubStatus status = model_.RemoveMediaTab(tab_id);
  if (status == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return status;
}

void MediaHubCoordinator::ClearMediaTabs() {
  if (model_.tabs().empty() && !model_.CanRestorePreviousMuteState() &&
      auto_muted_tabs_.empty()) {
    return;
  }
  model_.ClearMediaTabs();
  auto_muted_tabs_.clear();
  MarkLiveStateChanged();
}

void MediaHubCoordinator::ReconcileLiveTabs(
    const std::vector<MediaTabSession>& live_tabs) {
  std::set<TabId> live_ids;
  bool changed = false;

  for (const MediaTabSession& session : live_tabs) {
    if (session.tab_id == kInvalidTabId) {
      continue;
    }
    live_ids.insert(session.tab_id);
    const MediaTabSession normalized = SanitizeSessionForCompare(session);
    const MediaTabSession* existing = model_.FindMediaTab(normalized.tab_id);
    if (!existing || *existing != normalized) {
      const bool clear_auto_mute =
          !normalized.muted || (existing && existing->host != normalized.host);
      if (model_.UpsertMediaTab(session) == MediaHubStatus::kOk) {
        if (clear_auto_mute) {
          auto_muted_tabs_.erase(normalized.tab_id);
        }
        changed = true;
      }
    }
  }

  std::vector<TabId> stale_ids;
  for (const auto& [tid, session] : model_.tabs()) {
    (void)session;
    if (live_ids.find(tid) == live_ids.end()) {
      stale_ids.push_back(tid);
    }
  }
  for (TabId stale_id : stale_ids) {
    if (model_.RemoveMediaTab(stale_id) == MediaHubStatus::kOk) {
      auto_muted_tabs_.erase(stale_id);
      changed = true;
    }
  }

  if (changed) {
    MarkLiveStateChanged();
  }
}

MediaHubStatus MediaHubCoordinator::SetTabPlaybackState(TabId tab_id,
                                                        PlaybackState state,
                                                        int64_t updated_ms) {
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && existing->playback_state == state &&
      (updated_ms < 0 || existing->last_updated_ms == updated_ms)) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status =
      model_.SetTabPlaybackState(tab_id, state, updated_ms);
  if (status == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::SetTabAudible(TabId tab_id,
                                                  bool audible,
                                                  int64_t updated_ms) {
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && existing->audible == audible &&
      (updated_ms < 0 || existing->last_updated_ms == updated_ms)) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status =
      model_.SetTabAudible(tab_id, audible, updated_ms);
  if (status == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::SetTabMuted(TabId tab_id, bool muted) {
  auto_muted_tabs_.erase(tab_id);
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && existing->muted == muted) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status = model_.SetTabMuted(tab_id, muted);
  if (status == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::ToggleTabMuted(TabId tab_id) {
  if (tab_id == kInvalidTabId) {
    return MediaHubStatus::kInvalidTabId;
  }
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (!existing) {
    return MediaHubStatus::kNotFound;
  }
  return SetTabMuted(tab_id, !existing->muted);
}

MediaHubStatus MediaHubCoordinator::SetTabInPip(TabId tab_id, bool in_pip) {
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && existing->in_pip == in_pip) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status = model_.SetTabInPip(tab_id, in_pip);
  if (status == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::SetTabBackgroundVideoKeepAlive(
    TabId tab_id,
    bool keep_alive) {
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && existing->background_video_keep_alive == keep_alive) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status =
      model_.SetTabBackgroundVideoKeepAlive(tab_id, keep_alive);
  if (status == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return status;
}

MuteActionResult MediaHubCoordinator::MuteAll() {
  const bool had_restore = model_.CanRestorePreviousMuteState();
  const MuteActionResult res = model_.MuteAll();
  if (res.ok() && (res.affected_tabs > 0 ||
                   had_restore != model_.CanRestorePreviousMuteState())) {
    auto_muted_tabs_.clear();
    MarkLiveStateChanged();
  }
  return res;
}

MuteActionResult MediaHubCoordinator::MuteAllExcept(TabId tab_id) {
  const bool had_restore = model_.CanRestorePreviousMuteState();
  const MuteActionResult res = model_.MuteAllExcept(tab_id);
  if (res.ok() && (res.affected_tabs > 0 ||
                   had_restore != model_.CanRestorePreviousMuteState())) {
    auto_muted_tabs_.clear();
    MarkLiveStateChanged();
  }
  return res;
}

MuteActionResult MediaHubCoordinator::RestorePreviousMuteState() {
  const MuteActionResult res = model_.RestorePreviousMuteState();
  if (res.ok()) {
    auto_muted_tabs_.clear();
    MarkLiveStateChanged();
  }
  return res;
}

void MediaHubCoordinator::SetDefaultAutoplayPolicy(AutoplayPolicy policy,
                                                   int64_t now_ms) {
  if (model_.default_autoplay_policy() == policy) {
    return;
  }
  model_.SetDefaultAutoplayPolicy(policy);
  if (!has_adopted_load_) {
    pre_load_edits_.default_autoplay_policy = policy;
  }
  MarkPersistentDirty(now_ms);
}

MediaHubStatus MediaHubCoordinator::SetSiteAutoplayPolicy(
    std::string_view host_or_url,
    AutoplayPolicy policy,
    int64_t now_ms) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  if (const auto existing = model_.GetExplicitSiteAutoplayPolicy(host);
      existing.has_value() && *existing == policy) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status = model_.SetSiteAutoplayPolicy(host, policy);
  if (status == MediaHubStatus::kOk) {
    if (!has_adopted_load_) {
      pre_load_edits_.site_autoplay_edits[host] = policy;
    }
    MarkPersistentDirty(now_ms);
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::RemoveSiteAutoplayPolicy(
    std::string_view host_or_url,
    int64_t now_ms) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  const MediaHubStatus status = model_.RemoveSiteAutoplayPolicy(host);
  if (status == MediaHubStatus::kOk) {
    if (!has_adopted_load_) {
      pre_load_edits_.site_autoplay_edits[host] = std::nullopt;
    }
    MarkPersistentDirty(now_ms);
  }
  return status;
}

CycleAutoplayResult MediaHubCoordinator::CycleSiteAutoplayPolicy(
    std::string_view host_or_url,
    int64_t now_ms) {
  CycleAutoplayResult result;
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    result.status = MediaHubStatus::kInvalidHost;
    return result;
  }
  result.normalized_host = host;
  const AutoplayPolicy current = model_.ResolveAutoplayPolicy(host);
  const AutoplayPolicy next = NextAutoplayPolicy(current);
  result.policy = next;
  result.status = SetSiteAutoplayPolicy(host, next, now_ms);
  return result;
}

std::optional<AutoplayPolicy>
MediaHubCoordinator::ResolveAutoplayPolicyOverride(
    std::string_view host_or_url) const {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return std::nullopt;
  }
  size_t best_len = 0;
  std::optional<AutoplayPolicy> matched;
  for (const auto& [rule_host, policy] : model_.site_autoplay_policies()) {
    if (rule_host.size() > best_len && HostMatchesRule(host, rule_host)) {
      best_len = rule_host.size();
      matched = policy;
    }
  }
  if (matched.has_value()) {
    return matched;
  }
  if (model_.default_autoplay_policy() != AutoplayPolicy::kAllow) {
    return model_.default_autoplay_policy();
  }
  return std::nullopt;
}

void MediaHubCoordinator::MarkTabAutoMutedByAutoplay(TabId tab_id) {
  if (tab_id == kInvalidTabId) {
    return;
  }
  auto_muted_tabs_.insert(tab_id);
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && !existing->muted &&
      model_.SetTabMuted(tab_id, true) == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
}

bool MediaHubCoordinator::ConsumeTabAutoMutedByAutoplay(TabId tab_id) {
  if (tab_id == kInvalidTabId || auto_muted_tabs_.erase(tab_id) == 0) {
    return false;
  }
  const MediaTabSession* existing = model_.FindMediaTab(tab_id);
  if (existing && existing->muted &&
      model_.SetTabMuted(tab_id, false) == MediaHubStatus::kOk) {
    MarkLiveStateChanged();
  }
  return true;
}

void MediaHubCoordinator::SetDefaultBackgroundVideoKeepAlive(bool enabled,
                                                             int64_t now_ms) {
  if (model_.default_background_video_keep_alive() == enabled) {
    return;
  }
  model_.SetDefaultBackgroundVideoKeepAlive(enabled);
  if (!has_adopted_load_) {
    pre_load_edits_.default_background_video_keep_alive = enabled;
  }
  MarkPersistentDirty(now_ms);
}

MediaHubStatus MediaHubCoordinator::SetSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url,
    bool enabled,
    int64_t now_ms) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  if (const auto existing =
          model_.GetExplicitSiteBackgroundVideoKeepAlive(host);
      existing.has_value() && *existing == enabled) {
    return MediaHubStatus::kOk;
  }
  const MediaHubStatus status =
      model_.SetSiteBackgroundVideoKeepAlive(host, enabled);
  if (status == MediaHubStatus::kOk) {
    if (!has_adopted_load_) {
      pre_load_edits_.site_bg_edits[host] = enabled;
    }
    MarkPersistentDirty(now_ms);
  }
  return status;
}

MediaHubStatus MediaHubCoordinator::RemoveSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url,
    int64_t now_ms) {
  const std::string host = NormalizeMediaHost(host_or_url);
  if (host.empty()) {
    return MediaHubStatus::kInvalidHost;
  }
  const MediaHubStatus status = model_.RemoveSiteBackgroundVideoKeepAlive(host);
  if (status == MediaHubStatus::kOk) {
    if (!has_adopted_load_) {
      pre_load_edits_.site_bg_edits[host] = std::nullopt;
    }
    MarkPersistentDirty(now_ms);
  }
  return status;
}

void MediaHubCoordinator::SetPipPreferences(PipPreferences prefs,
                                            int64_t now_ms) {
  const PipPreferences clean = SanitizePipPreferences(prefs);
  if (model_.pip_preferences() == clean) {
    return;
  }
  model_.SetPipPreferences(clean);
  if (!has_adopted_load_) {
    pre_load_edits_.pip_seek_step_seconds = clean.seek_step_seconds;
    pre_load_edits_.pip_playback_rate_step = clean.playback_rate_step;
    pre_load_edits_.pip_default_captions_enabled =
        clean.default_captions_enabled;
    pre_load_edits_.pip_auto_pip_on_tab_switch = clean.auto_pip_on_tab_switch;
  }
  MarkPersistentDirty(now_ms);
}

void MediaHubCoordinator::SetPipSeekStepSeconds(int seconds, int64_t now_ms) {
  const int clamped = ClampPipSeekStepSeconds(seconds);
  if (model_.pip_preferences().seek_step_seconds == clamped) {
    return;
  }
  model_.SetPipSeekStepSeconds(clamped);
  if (!has_adopted_load_) {
    pre_load_edits_.pip_seek_step_seconds = clamped;
  }
  MarkPersistentDirty(now_ms);
}

void MediaHubCoordinator::SetPipPlaybackRateStep(double step, int64_t now_ms) {
  const double clamped = ClampPipPlaybackRateStep(step);
  if (std::fabs(model_.pip_preferences().playback_rate_step - clamped) < 1e-9) {
    return;
  }
  model_.SetPipPlaybackRateStep(clamped);
  if (!has_adopted_load_) {
    pre_load_edits_.pip_playback_rate_step = clamped;
  }
  MarkPersistentDirty(now_ms);
}

void MediaHubCoordinator::SetDefaultCaptionsEnabled(bool enabled,
                                                    int64_t now_ms) {
  if (model_.pip_preferences().default_captions_enabled == enabled) {
    return;
  }
  model_.SetDefaultCaptionsEnabled(enabled);
  if (!has_adopted_load_) {
    pre_load_edits_.pip_default_captions_enabled = enabled;
  }
  MarkPersistentDirty(now_ms);
}

void MediaHubCoordinator::SetAutoPipOnTabSwitch(bool enabled, int64_t now_ms) {
  if (model_.pip_preferences().auto_pip_on_tab_switch == enabled) {
    return;
  }
  model_.SetAutoPipOnTabSwitch(enabled);
  if (!has_adopted_load_) {
    pre_load_edits_.pip_auto_pip_on_tab_switch = enabled;
  }
  MarkPersistentDirty(now_ms);
}

std::vector<MediaTabRowSummary> MediaHubCoordinator::GetOrderedTabSummaries()
    const {
  const std::vector<MediaTabSession> ordered = model_.OrderedMediaTabs();
  std::vector<MediaTabRowSummary> out;
  out.reserve(ordered.size());
  for (const MediaTabSession& tab : ordered) {
    MediaTabRowSummary row;
    row.tab_id = tab.tab_id;
    row.title = tab.title;
    row.artist = tab.artist;
    row.origin = tab.origin;
    row.host = tab.host;
    row.playback_state = tab.playback_state;
    row.audible = tab.audible;
    row.muted = tab.muted;
    row.in_pip = tab.in_pip;
    row.has_video = tab.has_video;
    row.is_active_tab = tab.is_active_tab;
    row.background_video_keep_alive =
        model_.EffectiveBackgroundVideoKeepAlive(tab.tab_id);
    if (!tab.host.empty()) {
      row.effective_autoplay_policy = model_.ResolveAutoplayPolicy(tab.host);
      row.has_explicit_autoplay_rule =
          model_.GetExplicitSiteAutoplayPolicy(tab.host).has_value();
    } else {
      row.effective_autoplay_policy = model_.default_autoplay_policy();
      row.has_explicit_autoplay_rule = false;
    }
    row.last_updated_ms = tab.last_updated_ms;
    out.push_back(std::move(row));
  }
  return out;
}

void MediaHubCoordinator::MarkLiveStateChanged() {
  ++revision_;
  if (on_change_) {
    on_change_();
  }
}

void MediaHubCoordinator::MarkPersistentDirty(int64_t now_ms) {
  ++revision_;
  ++persistent_revision_;
  if (!read_only_) {
    if (!dirty_) {
      first_dirty_at_ms_ = now_ms;
    }
    dirty_ = true;
    next_save_due_ms_ = now_ms + save_debounce_ms_;
  }
  if (on_change_) {
    on_change_();
  }
}

#if !defined(BORING_MEDIA_STANDALONE)

namespace {

// Matches Chromium's ISOLATED_WORLD_ID_CHROME_INTERNAL without pulling
// //chrome/common into //components/boring/media (avoiding collision with
// ISOLATED_WORLD_ID_AUTOFILL_CUSTOM_FORM_CONTROLS at +4).
constexpr int32_t kBoringMediaPipWorldId =
    content::ISOLATED_WORLD_ID_CONTENT_END + 3;

}  // namespace

// static
std::string MediaHubController::BuildInjectPipControlsScript(
    const PipPreferences& prefs,
    bool toggle_pip) {
#if defined(BORING_HAS_MEDIA_SCRIPTS)
  const PipPreferences clean = SanitizePipPreferences(prefs);
  return base::StrCat({
      "(function(){\n"
      "  try {\n"
      "    if (!globalThis.__boringPipApi) {\n"
      "      globalThis.__boringPipApi = ",
      boring::kMediaPipControlsScript,
      ";\n"
      "    }\n"
      "    var api = globalThis.__boringPipApi;\n"
      "    if (!api || typeof api.attachPipControls !== 'function') {\n"
      "      return false;\n"
      "    }\n"
      "    var videos = Array.prototype.slice.call("
      "document.querySelectorAll('video'));\n"
      "    if (!videos.length) {\n"
      "      return false;\n"
      "    }\n"
      "    var target = null;\n"
      "    for (var i = 0; i < videos.length; i++) {\n"
      "      if (!videos[i].paused && !videos[i].ended) {\n"
      "        target = videos[i];\n"
      "        break;\n"
      "      }\n"
      "    }\n"
      "    if (!target) {\n"
      "      target = videos[0];\n"
      "    }\n"
      "    var ctrl = api.attachPipControls(target, {\n"
      "      seekStepSeconds: ",
      base::NumberToString(clean.seek_step_seconds),
      ",\n"
      "      playbackRateStep: ",
      base::NumberToString(clean.playback_rate_step),
      ",\n"
      "      defaultCaptionsEnabled: ",
      clean.default_captions_enabled ? "true" : "false",
      "\n"
      "    });\n",
      toggle_pip ? "    if (ctrl && typeof ctrl.togglePictureInPicture === "
                   "'function') {\n"
                   "      ctrl.togglePictureInPicture();\n"
                   "    }\n"
                 : "",
      "    return true;\n"
      "  } catch (_err) {\n"
      "    return false;\n"
      "  }\n"
      "})()",
  });
#else
  (void)prefs;
  (void)toggle_pip;
  return std::string();
#endif
}

bool MediaHubController::InjectPipControlsIntoWebContents(
    content::WebContents* web_contents,
    bool toggle_pip) const {
  if (shutdown_ || !web_contents || web_contents->IsBeingDestroyed()) {
    return false;
  }
  content::RenderFrameHost* rfh = web_contents->GetPrimaryMainFrame();
  if (!rfh || !rfh->IsRenderFrameLive()) {
    return false;
  }
  const std::string script =
      BuildInjectPipControlsScript(pip_preferences(), toggle_pip);
  if (script.empty()) {
    return false;
  }
  if (toggle_pip) {
    // Native browser UI click (BoringMediaPopup PiP button) grants transient
    // user activation so Blink allows requestPictureInPicture() and
    // documentPictureInPicture.requestWindow().
    rfh->NotifyUserActivation(
        blink::mojom::UserActivationNotificationType::kInteraction);
  }
  rfh->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(script), base::NullCallback(), kBoringMediaPipWorldId);
  return true;
}

// static
MediaHubController* MediaHubController::GetForProfile(Profile* profile) {
  return MediaHubControllerFactory::GetForProfile(profile);
}

// static
int64_t MediaHubController::NowMs() {
  return base::Time::Now().InMillisecondsSinceUnixEpoch();
}

// static
MediaHubLoadResult MediaHubController::ReadStoreFileOnIoThread(
    const base::FilePath& path) {
  MediaHubLoadResult result;
  if (!base::PathExists(path)) {
    result.status = MediaHubIoStatus::kNotFound;
    return result;
  }

  std::string contents;
  if (!base::ReadFileToStringWithMaxSize(path, &contents,
                                         kMaxJsonPayloadBytes)) {
    const base::FilePath backup =
        path.AddExtension(FILE_PATH_LITERAL("corrupt.bak"));
    if (base::CopyFile(path, backup)) {
      result.backup_path = backup.AsUTF8Unsafe();
    }
    result.status = MediaHubIoStatus::kFallbackToDefault;
    result.model = MediaHubModel();
    return result;
  }

  MediaHubParseResult parsed = ParseMediaHubState(contents);
  result.model = std::move(parsed.model);
  result.repaired_entries = parsed.repaired_entries;
  result.dropped_entries = parsed.dropped_entries;
  switch (parsed.status) {
    case MediaHubParseStatus::kOk:
      result.status = MediaHubIoStatus::kOk;
      break;
    case MediaHubParseStatus::kRecoveredPartial: {
      const base::FilePath backup =
          path.AddExtension(FILE_PATH_LITERAL("corrupt.bak"));
      if (base::CopyFile(path, backup)) {
        result.backup_path = backup.AsUTF8Unsafe();
      }
      result.status = MediaHubIoStatus::kRecoveredPartial;
      break;
    }
    case MediaHubParseStatus::kNewerSchemaVersion:
      result.status = MediaHubIoStatus::kNewerSchemaVersion;
      break;
    case MediaHubParseStatus::kFallbackToDefault: {
      const base::FilePath backup =
          path.AddExtension(FILE_PATH_LITERAL("corrupt.bak"));
      if (base::CopyFile(path, backup)) {
        result.backup_path = backup.AsUTF8Unsafe();
      }
      result.status = MediaHubIoStatus::kFallbackToDefault;
      break;
    }
  }
  return result;
}

// static
bool MediaHubController::WriteStoreFileOnIoThread(const base::FilePath& path,
                                                  std::string payload) {
  return base::ImportantFileWriter::WriteFileAtomically(path, payload);
}

MediaHubController::MediaHubController(Profile* profile)
    : profile_(profile),
      store_path_(profile->GetPath().AppendASCII(kControllerStoreFileName)),
      io_task_runner_(base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN})),
      coordinator_(store_path_.AsUTF8Unsafe()) {
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&MediaHubController::ReadStoreFileOnIoThread, store_path_),
      base::BindOnce(&MediaHubController::OnStoreLoaded,
                     weak_factory_.GetWeakPtr()));
}

MediaHubController::~MediaHubController() {
  if (!shutdown_) {
    Shutdown();
  }
}

void MediaHubController::Shutdown() {
  if (shutdown_) {
    return;
  }
  shutdown_ = true;
  save_timer_.Stop();
  if (loaded_ && coordinator_.dirty() && !coordinator_.read_only() &&
      io_task_runner_) {
    std::string payload = SerializeMediaHubState(coordinator_.model());
    io_task_runner_->PostTask(
        FROM_HERE,
        base::BindOnce(
            [](const base::FilePath& path, std::string json) {
              WriteStoreFileOnIoThread(path, std::move(json));
            },
            store_path_, std::move(payload)));
  }
  weak_factory_.InvalidateWeakPtrs();
}

void MediaHubController::AddObserver(Observer* observer) {
  observers_.AddObserver(observer);
}

void MediaHubController::RemoveObserver(Observer* observer) {
  observers_.RemoveObserver(observer);
}

std::vector<MediaTabRowSummary> MediaHubController::GetOrderedTabSummaries()
    const {
  return coordinator_.GetOrderedTabSummaries();
}

MediaHubStatus MediaHubController::UpsertMediaTab(MediaTabSession session) {
  if (session.last_updated_ms <= 0) {
    session.last_updated_ms = NowMs();
  }
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status = coordinator_.UpsertMediaTab(std::move(session));
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::RemoveMediaTab(TabId tab_id) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status = coordinator_.RemoveMediaTab(tab_id);
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

void MediaHubController::ClearMediaTabs() {
  const uint64_t before_rev = coordinator_.revision();
  coordinator_.ClearMediaTabs();
  if (coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
}

void MediaHubController::ReconcileLiveTabs(
    const std::vector<MediaTabSession>& live_tabs) {
  const uint64_t before_rev = coordinator_.revision();
  coordinator_.ReconcileLiveTabs(live_tabs);
  if (coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
}

MediaHubStatus MediaHubController::SetTabPlaybackState(TabId tab_id,
                                                       PlaybackState state) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status =
      coordinator_.SetTabPlaybackState(tab_id, state, NowMs());
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::SetTabAudible(TabId tab_id, bool audible) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status =
      coordinator_.SetTabAudible(tab_id, audible, NowMs());
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::SetTabMuted(TabId tab_id, bool muted) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status = coordinator_.SetTabMuted(tab_id, muted);
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::ToggleTabMuted(TabId tab_id) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status = coordinator_.ToggleTabMuted(tab_id);
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::SetTabInPip(TabId tab_id, bool in_pip) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status = coordinator_.SetTabInPip(tab_id, in_pip);
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::SetTabBackgroundVideoKeepAlive(
    TabId tab_id,
    bool keep_alive) {
  const uint64_t before_rev = coordinator_.revision();
  const MediaHubStatus status =
      coordinator_.SetTabBackgroundVideoKeepAlive(tab_id, keep_alive);
  if (status == MediaHubStatus::kOk && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return status;
}

MuteActionResult MediaHubController::MuteAll() {
  const uint64_t before_rev = coordinator_.revision();
  const MuteActionResult res = coordinator_.MuteAll();
  if (res.ok() && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return res;
}

MuteActionResult MediaHubController::MuteAllExcept(TabId tab_id) {
  const uint64_t before_rev = coordinator_.revision();
  const MuteActionResult res = coordinator_.MuteAllExcept(tab_id);
  if (res.ok() && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return res;
}

MuteActionResult MediaHubController::RestorePreviousMuteState() {
  const uint64_t before_rev = coordinator_.revision();
  const MuteActionResult res = coordinator_.RestorePreviousMuteState();
  if (res.ok() && coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return res;
}

void MediaHubController::SetDefaultAutoplayPolicy(AutoplayPolicy policy) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetDefaultAutoplayPolicy(policy, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

MediaHubStatus MediaHubController::SetSiteAutoplayPolicy(
    std::string_view host_or_url,
    AutoplayPolicy policy) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  const MediaHubStatus status =
      coordinator_.SetSiteAutoplayPolicy(host_or_url, policy, NowMs());
  if (status == MediaHubStatus::kOk &&
      coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::RemoveSiteAutoplayPolicy(
    std::string_view host_or_url) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  const MediaHubStatus status =
      coordinator_.RemoveSiteAutoplayPolicy(host_or_url, NowMs());
  if (status == MediaHubStatus::kOk &&
      coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
  return status;
}

CycleAutoplayResult MediaHubController::CycleSiteAutoplayPolicy(
    std::string_view host_or_url) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  const CycleAutoplayResult res =
      coordinator_.CycleSiteAutoplayPolicy(host_or_url, NowMs());
  if (res.ok() && coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
  return res;
}

AutoplayPolicy MediaHubController::ResolveAutoplayPolicy(
    std::string_view host_or_url) const {
  return coordinator_.ResolveAutoplayPolicy(host_or_url);
}

std::optional<AutoplayPolicy> MediaHubController::ResolveAutoplayPolicyOverride(
    std::string_view host_or_url) const {
  return coordinator_.ResolveAutoplayPolicyOverride(host_or_url);
}

void MediaHubController::MarkTabAutoMutedByAutoplay(TabId tab_id) {
  const uint64_t before_rev = coordinator_.revision();
  coordinator_.MarkTabAutoMutedByAutoplay(tab_id);
  if (coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
}

bool MediaHubController::ConsumeTabAutoMutedByAutoplay(TabId tab_id) {
  const uint64_t before_rev = coordinator_.revision();
  const bool consumed = coordinator_.ConsumeTabAutoMutedByAutoplay(tab_id);
  if (coordinator_.revision() != before_rev) {
    NotifyMediaHubChanged();
  }
  return consumed;
}

void MediaHubController::SetDefaultBackgroundVideoKeepAlive(bool enabled) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetDefaultBackgroundVideoKeepAlive(enabled, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

MediaHubStatus MediaHubController::SetSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url,
    bool enabled) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  const MediaHubStatus status =
      coordinator_.SetSiteBackgroundVideoKeepAlive(host_or_url, enabled,
                                                   NowMs());
  if (status == MediaHubStatus::kOk &&
      coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
  return status;
}

MediaHubStatus MediaHubController::RemoveSiteBackgroundVideoKeepAlive(
    std::string_view host_or_url) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  const MediaHubStatus status =
      coordinator_.RemoveSiteBackgroundVideoKeepAlive(host_or_url, NowMs());
  if (status == MediaHubStatus::kOk &&
      coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
  return status;
}

bool MediaHubController::ResolveBackgroundVideoKeepAlive(
    std::string_view host_or_url) const {
  return coordinator_.ResolveBackgroundVideoKeepAlive(host_or_url);
}

bool MediaHubController::EffectiveBackgroundVideoKeepAlive(TabId tab_id) const {
  return coordinator_.EffectiveBackgroundVideoKeepAlive(tab_id);
}

void MediaHubController::SetPipPreferences(PipPreferences prefs) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetPipPreferences(prefs, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

void MediaHubController::SetPipSeekStepSeconds(int seconds) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetPipSeekStepSeconds(seconds, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

void MediaHubController::SetPipPlaybackRateStep(double step) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetPipPlaybackRateStep(step, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

void MediaHubController::SetDefaultCaptionsEnabled(bool enabled) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetDefaultCaptionsEnabled(enabled, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

void MediaHubController::SetAutoPipOnTabSwitch(bool enabled) {
  const uint64_t before_persist = coordinator_.persistent_revision();
  coordinator_.SetAutoPipOnTabSwitch(enabled, NowMs());
  if (coordinator_.persistent_revision() != before_persist) {
    if (!loaded_) {
      mutated_before_load_ = true;
    }
    ScheduleDebouncedSave();
    NotifyMediaHubChanged();
  }
}

bool MediaHubController::ShouldAutoEnterPipOnTabSwitch(TabId tab_id) const {
  return coordinator_.ShouldAutoEnterPipOnTabSwitch(tab_id);
}

void MediaHubController::FlushPendingSave() {
  save_timer_.Stop();
  DispatchSaveNow();
}

void MediaHubController::OnStoreLoaded(MediaHubLoadResult result) {
  if (shutdown_) {
    return;
  }
  loaded_ = true;
  coordinator_.AdoptLoadedState(result, NowMs(),
                                /*preserve_live_tabs=*/true,
                                /*merge_pre_load_edits=*/mutated_before_load_);
  mutated_before_load_ = false;
  if (coordinator_.has_pending_save()) {
    ScheduleDebouncedSave();
  }
  NotifyMediaHubChanged();
}

void MediaHubController::ScheduleDebouncedSave() {
  if (shutdown_ || !loaded_ || coordinator_.read_only() ||
      !coordinator_.dirty()) {
    return;
  }
  save_timer_.Start(
      FROM_HERE, base::Milliseconds(coordinator_.save_debounce_ms()),
      base::BindOnce(&MediaHubController::DispatchSaveNow,
                     weak_factory_.GetWeakPtr()));
}

void MediaHubController::DispatchSaveNow() {
  if (shutdown_ || !loaded_ || coordinator_.read_only() ||
      !coordinator_.dirty() || !io_task_runner_) {
    return;
  }
  const uint64_t saved_persistent_revision = coordinator_.persistent_revision();
  std::string payload = SerializeMediaHubState(coordinator_.model());
  io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&MediaHubController::WriteStoreFileOnIoThread, store_path_,
                     std::move(payload)),
      base::BindOnce(&MediaHubController::OnSaveFinished,
                     weak_factory_.GetWeakPtr(), saved_persistent_revision));
}

void MediaHubController::OnSaveFinished(uint64_t saved_persistent_revision,
                                        bool ok) {
  coordinator_.OnExternalSaveCompleted(saved_persistent_revision, ok);
  if (!ok && coordinator_.dirty() && !shutdown_) {
    ScheduleDebouncedSave();
  }
}

void MediaHubController::NotifyMediaHubChanged() {
  for (Observer& observer : observers_) {
    observer.OnMediaHubChanged();
  }
}

// static
MediaHubController* MediaHubControllerFactory::GetForProfile(Profile* profile) {
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession() ||
      !profile->IsRegularProfile()) {
    return nullptr;
  }
  return static_cast<MediaHubController*>(
      GetInstance()->GetServiceForBrowserContext(profile, /*create=*/true));
}

// static
MediaHubControllerFactory* MediaHubControllerFactory::GetInstance() {
  static base::NoDestructor<MediaHubControllerFactory> instance;
  return instance.get();
}

MediaHubControllerFactory::MediaHubControllerFactory()
    : ProfileKeyedServiceFactory(
          "BoringMediaHubController",
          ProfileSelections::BuildForRegularProfile()) {}

MediaHubControllerFactory::~MediaHubControllerFactory() = default;

std::unique_ptr<KeyedService>
MediaHubControllerFactory::BuildServiceInstanceForBrowserContext(
    content::BrowserContext* context) const {
  Profile* profile = Profile::FromBrowserContext(context);
  if (!profile || profile->IsOffTheRecord() || profile->IsGuestSession() ||
      !profile->IsRegularProfile()) {
    return nullptr;
  }
  return std::make_unique<MediaHubController>(profile);
}

#endif  // !defined(BORING_MEDIA_STANDALONE)

}  // namespace boring::media
