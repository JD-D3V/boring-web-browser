// Copyright 2026 boring. BSD style license.

#include "components/boring/sync/self_host_sync_scheduler.h"

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>

#if !defined(BORING_SYNC_SCHEDULER_STANDALONE)
#include "base/functional/bind.h"
#include "base/location.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#endif

namespace boring::sync {

namespace {

std::string DefaultPauseMessage(AutoSyncPauseReason reason) {
  switch (reason) {
    case AutoSyncPauseReason::kNone:
      return "Auto-sync is active.";
    case AutoSyncPauseReason::kOffTheRecord:
      return "Auto-sync is unavailable in private windows.";
    case AutoSyncPauseReason::kPolicyDisabled:
      return "Auto-sync is disabled by your organization's policy.";
    case AutoSyncPauseReason::kBirthdayMismatch:
      return "Auto-sync paused because the sync chain was reset on the server.";
    case AutoSyncPauseReason::kConflictDetected:
      return "Auto-sync paused due to a sync conflict requiring your review.";
    case AutoSyncPauseReason::kWipeGuardTriggered:
      return "Auto-sync paused because the remote vault would remove most "
             "local items.";
    case AutoSyncPauseReason::kAuthRejected:
      return "Auto-sync paused because the server rejected your bearer token.";
    case AutoSyncPauseReason::kUserPaused:
      return "Auto-sync is paused.";
  }
  return "Auto-sync is paused.";
}

#if !defined(BORING_SYNC_SCHEDULER_STANDALONE)
bool IsContextPolicyBlockedForAutoSync(content::BrowserContext* context) {
  if (!context || !user_prefs::UserPrefs::IsInitialized(context)) {
    return false;
  }
  const PrefService* prefs = user_prefs::UserPrefs::Get(context);
  return prefs &&
         prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled) &&
         !prefs->GetBoolean(prefs::kBoringSelfHostSyncEnabled);
}
#endif

}  // namespace

const char* AutoSyncStateToString(AutoSyncState state) {
  switch (state) {
    case AutoSyncState::kDisabled:
      return "disabled";
    case AutoSyncState::kScheduled:
      return "scheduled";
    case AutoSyncState::kBackoffScheduled:
      return "backoff_scheduled";
    case AutoSyncState::kRunning:
      return "running";
    case AutoSyncState::kPaused:
      return "paused";
  }
  return "disabled";
}

const char* AutoSyncPauseReasonToString(AutoSyncPauseReason reason) {
  switch (reason) {
    case AutoSyncPauseReason::kNone:
      return "none";
    case AutoSyncPauseReason::kOffTheRecord:
      return "off_the_record";
    case AutoSyncPauseReason::kPolicyDisabled:
      return "policy_disabled";
    case AutoSyncPauseReason::kBirthdayMismatch:
      return "birthday_mismatch";
    case AutoSyncPauseReason::kConflictDetected:
      return "conflict_detected";
    case AutoSyncPauseReason::kWipeGuardTriggered:
      return "wipe_guard_triggered";
    case AutoSyncPauseReason::kAuthRejected:
      return "auth_rejected";
    case AutoSyncPauseReason::kUserPaused:
      return "user_paused";
  }
  return "none";
}

int ClampAutoSyncIntervalMinutes(int minutes) {
  return std::clamp(minutes, kMinAutoSyncIntervalMinutes,
                    kMaxAutoSyncIntervalMinutes);
}

int ComputeAutoSyncBackoffMinutes(uint32_t consecutive_failures) {
  if (consecutive_failures == 0) {
    return kAutoSyncBackoffMinutes[0];
  }
  const size_t idx = std::min<size_t>(
      static_cast<size_t>(consecutive_failures - 1u),
      kAutoSyncBackoffMinutes.size() - 1u);
  return kAutoSyncBackoffMinutes[idx];
}

// --- AutoSyncSchedulerStateMachine ------------------------------------------

AutoSyncSchedulerStateMachine::AutoSyncSchedulerStateMachine() {
  status_.enabled = kDefaultAutoSyncEnabled;
  status_.state = AutoSyncState::kDisabled;
  status_.pause_reason = AutoSyncPauseReason::kNone;
  status_.interval_minutes = kDefaultAutoSyncIntervalMinutes;
  status_.next_delay_minutes = 0;
  status_.message = "Automatic background sync is off.";
}

AutoSyncStatus AutoSyncSchedulerStateMachine::Configure(
    const AutoSyncScheduleConfig& config,
    bool is_off_the_record,
    bool is_policy_blocked) {
  status_.interval_minutes =
      ClampAutoSyncIntervalMinutes(config.interval_minutes);

  if (!config.enabled) {
    return Disable();
  }

  if (is_off_the_record) {
    status_.enabled = false;
    status_.state = AutoSyncState::kPaused;
    status_.pause_reason = AutoSyncPauseReason::kOffTheRecord;
    status_.next_delay_minutes = 0;
    status_.message = DefaultPauseMessage(AutoSyncPauseReason::kOffTheRecord);
    return status_;
  }

  if (is_policy_blocked) {
    status_.enabled = false;
    status_.state = AutoSyncState::kPaused;
    status_.pause_reason = AutoSyncPauseReason::kPolicyDisabled;
    status_.next_delay_minutes = 0;
    status_.message = DefaultPauseMessage(AutoSyncPauseReason::kPolicyDisabled);
    return status_;
  }

  status_.enabled = true;
  status_.pause_reason = AutoSyncPauseReason::kNone;
  status_.consecutive_failures = 0;
  status_.state = AutoSyncState::kScheduled;
  status_.next_delay_minutes = status_.interval_minutes;
  status_.message = "Auto-sync scheduled every " +
                    std::to_string(status_.interval_minutes) + " minutes.";
  return status_;
}

AutoSyncStatus AutoSyncSchedulerStateMachine::Disable() {
  status_.enabled = false;
  status_.state = AutoSyncState::kDisabled;
  status_.pause_reason = AutoSyncPauseReason::kNone;
  status_.consecutive_failures = 0;
  status_.next_delay_minutes = 0;
  status_.message = "Automatic background sync is off.";
  return status_;
}

AutoSyncStatus AutoSyncSchedulerStateMachine::Pause(AutoSyncPauseReason reason,
                                                    std::string_view detail) {
  if (reason == AutoSyncPauseReason::kNone) {
    reason = AutoSyncPauseReason::kUserPaused;
  }
  if (reason == AutoSyncPauseReason::kOffTheRecord ||
      reason == AutoSyncPauseReason::kPolicyDisabled) {
    status_.enabled = false;
  }
  status_.state = AutoSyncState::kPaused;
  status_.pause_reason = reason;
  status_.next_delay_minutes = 0;
  status_.message =
      detail.empty() ? DefaultPauseMessage(reason) : std::string(detail);
  return status_;
}

bool AutoSyncSchedulerStateMachine::Resume(bool explicit_user_click,
                                           bool is_off_the_record,
                                           bool is_policy_blocked) {
  if (!explicit_user_click) {
    return false;
  }
  if (is_off_the_record) {
    Pause(AutoSyncPauseReason::kOffTheRecord);
    return false;
  }
  if (is_policy_blocked) {
    Pause(AutoSyncPauseReason::kPolicyDisabled);
    return false;
  }
  if (!status_.enabled && status_.state != AutoSyncState::kPaused) {
    return false;
  }
  status_.enabled = true;
  status_.pause_reason = AutoSyncPauseReason::kNone;
  status_.consecutive_failures = 0;
  status_.state = AutoSyncState::kScheduled;
  status_.next_delay_minutes = status_.interval_minutes;
  status_.message = "Auto-sync resumed (every " +
                    std::to_string(status_.interval_minutes) + " minutes).";
  return true;
}

bool AutoSyncSchedulerStateMachine::CanDispatchTick(
    bool is_off_the_record,
    bool is_policy_blocked) const {
  if (!status_.enabled || is_off_the_record || is_policy_blocked) {
    return false;
  }
  return status_.state == AutoSyncState::kScheduled ||
         status_.state == AutoSyncState::kBackoffScheduled;
}

bool AutoSyncSchedulerStateMachine::BeginScheduledRun(int64_t now_ms,
                                                      bool is_off_the_record,
                                                      bool is_policy_blocked) {
  if (is_off_the_record) {
    Pause(AutoSyncPauseReason::kOffTheRecord);
    return false;
  }
  if (is_policy_blocked) {
    Pause(AutoSyncPauseReason::kPolicyDisabled);
    return false;
  }
  if (!CanDispatchTick(/*is_off_the_record=*/false,
                       /*is_policy_blocked=*/false)) {
    return false;
  }
  status_.state = AutoSyncState::kRunning;
  status_.last_attempt_ms = now_ms;
  status_.next_delay_minutes = 0;
  status_.message = "Running scheduled encrypted sync.";
  return true;
}

AutoSyncStatus AutoSyncSchedulerStateMachine::RecordOutcome(
    AutoSyncOutcomeKind outcome,
    int64_t now_ms,
    std::string_view detail) {
  status_.last_attempt_ms = now_ms;

  switch (outcome) {
    case AutoSyncOutcomeKind::kOffTheRecord:
      return Pause(AutoSyncPauseReason::kOffTheRecord, detail);
    case AutoSyncOutcomeKind::kPolicyDisabled:
      return Pause(AutoSyncPauseReason::kPolicyDisabled, detail);
    case AutoSyncOutcomeKind::kBirthdayMismatch:
      return Pause(AutoSyncPauseReason::kBirthdayMismatch, detail);
    case AutoSyncOutcomeKind::kConflictDetected:
      return Pause(AutoSyncPauseReason::kConflictDetected, detail);
    case AutoSyncOutcomeKind::kWipeGuardTriggered:
      return Pause(AutoSyncPauseReason::kWipeGuardTriggered, detail);
    case AutoSyncOutcomeKind::kAuthRejected:
      return Pause(AutoSyncPauseReason::kAuthRejected, detail);
    case AutoSyncOutcomeKind::kSuccess:
      if (!status_.enabled) {
        return Disable();
      }
      if (status_.state == AutoSyncState::kPaused) {
        status_.next_delay_minutes = 0;
        return status_;
      }
      status_.consecutive_failures = 0;
      status_.pause_reason = AutoSyncPauseReason::kNone;
      status_.last_success_ms = now_ms;
      ++status_.completed_cycles;
      status_.state = AutoSyncState::kScheduled;
      status_.next_delay_minutes = status_.interval_minutes;
      status_.message = detail.empty()
                            ? "Auto-sync completed. Next run in " +
                                  std::to_string(status_.interval_minutes) +
                                  " minutes."
                            : std::string(detail);
      return status_;
    case AutoSyncOutcomeKind::kTransientFailure: {
      if (!status_.enabled) {
        return Disable();
      }
      if (status_.state == AutoSyncState::kPaused) {
        status_.next_delay_minutes = 0;
        return status_;
      }
      if (status_.consecutive_failures < 1000u) {
        ++status_.consecutive_failures;
      }
      const int backoff_min =
          ComputeAutoSyncBackoffMinutes(status_.consecutive_failures);
      status_.pause_reason = AutoSyncPauseReason::kNone;
      status_.state = AutoSyncState::kBackoffScheduled;
      status_.next_delay_minutes = backoff_min;
      status_.message = detail.empty()
                            ? "Temporary sync error. Retrying in " +
                                  std::to_string(backoff_min) + " minutes."
                            : std::string(detail);
      return status_;
    }
  }
  return status_;
}

#if !defined(BORING_SYNC_SCHEDULER_STANDALONE)

// --- SelfHostSyncScheduler --------------------------------------------------

SelfHostSyncScheduler::SelfHostSyncScheduler(TickCallback on_tick)
    : on_tick_(std::move(on_tick)) {}

SelfHostSyncScheduler::~SelfHostSyncScheduler() {
  timer_.Stop();
  bound_context_ = nullptr;
}

AutoSyncStatus SelfHostSyncScheduler::Configure(
    content::BrowserContext* context,
    const AutoSyncScheduleConfig& config) {
  timer_.Stop();
  bound_context_ = context;

  const bool is_otr = !context || context->IsOffTheRecord();
  const bool is_policy_blocked = IsContextPolicyBlockedForAutoSync(context);
  AutoSyncStatus st =
      state_machine_.Configure(config, is_otr, is_policy_blocked);
  if (!state_machine_.should_arm_timer()) {
    bound_context_ = nullptr;
    return st;
  }
  RearmTimerIfNeeded();
  return st;
}

AutoSyncStatus SelfHostSyncScheduler::Disable() {
  timer_.Stop();
  bound_context_ = nullptr;
  return state_machine_.Disable();
}

AutoSyncStatus SelfHostSyncScheduler::Pause(AutoSyncPauseReason reason,
                                            std::string_view detail) {
  timer_.Stop();
  return state_machine_.Pause(reason, detail);
}

bool SelfHostSyncScheduler::Resume(content::BrowserContext* context,
                                   bool explicit_user_click) {
  timer_.Stop();
  bound_context_ = context;
  const bool is_otr = !context || context->IsOffTheRecord();
  const bool is_policy_blocked = IsContextPolicyBlockedForAutoSync(context);
  if (!state_machine_.Resume(explicit_user_click, is_otr, is_policy_blocked)) {
    return false;
  }
  RearmTimerIfNeeded();
  return true;
}

AutoSyncStatus SelfHostSyncScheduler::RecordSyncOutcome(
    AutoSyncOutcomeKind outcome,
    std::string_view detail) {
  timer_.Stop();
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  AutoSyncStatus st = state_machine_.RecordOutcome(outcome, now_ms, detail);
  RearmTimerIfNeeded();
  return st;
}

scoped_refptr<base::SequencedTaskRunner>
SelfHostSyncScheduler::ResolveStateTaskRunner(
    content::BrowserContext* context) {
  if (context) {
    if (auto* folder_sync =
            folder_copy::FolderSyncService::GetForBrowserContext(context);
        folder_sync && folder_sync->io_task_runner()) {
      return folder_sync->io_task_runner();
    }
  }
  if (!fallback_io_task_runner_) {
    fallback_io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN});
  }
  return fallback_io_task_runner_;
}

void SelfHostSyncScheduler::PostSerializedStateTask(
    content::BrowserContext* context,
    base::OnceClosure task) {
  if (!task) {
    return;
  }
  scoped_refptr<base::SequencedTaskRunner> runner =
      ResolveStateTaskRunner(context);
  if (runner) {
    runner->PostTask(FROM_HERE, std::move(task));
  }
}

void SelfHostSyncScheduler::RearmTimerIfNeeded() {
  timer_.Stop();
  if (!state_machine_.should_arm_timer() || !bound_context_) {
    return;
  }
  const int delay_minutes = std::max(
      kMinAutoSyncIntervalMinutes, state_machine_.status().next_delay_minutes);
  timer_.Start(FROM_HERE, base::Minutes(delay_minutes),
               base::BindRepeating(&SelfHostSyncScheduler::OnTimerFired,
                                   base::Unretained(this)));
}

void SelfHostSyncScheduler::OnTimerFired() {
  const bool is_otr = !bound_context_ || bound_context_->IsOffTheRecord();
  const bool is_policy_blocked =
      IsContextPolicyBlockedForAutoSync(bound_context_);
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  if (!state_machine_.BeginScheduledRun(now_ms, is_otr, is_policy_blocked)) {
    timer_.Stop();
    return;
  }
  if (on_tick_) {
    on_tick_.Run();
  }
}

#endif  // !defined(BORING_SYNC_SCHEDULER_STANDALONE)

}  // namespace boring::sync
