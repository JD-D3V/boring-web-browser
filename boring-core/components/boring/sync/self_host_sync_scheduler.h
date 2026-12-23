// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_SCHEDULER_H_
#define COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_SCHEDULER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#if !defined(BORING_SYNC_SCHEDULER_STANDALONE)
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/task/sequenced_task_runner.h"
#include "base/time/time.h"
#include "base/timer/timer.h"

namespace content {
class BrowserContext;
}
#endif

namespace boring::sync {

// Strictly opt-in background auto-sync scheduler for SelfHostSyncClient.
//
// Privacy and safety invariants:
//   - Default OFF (kDefaultAutoSyncEnabled = false): zero default network
//     traffic until the user explicitly opts in and configures a server +
//     passphrase.
//   - Interval clamped strictly to [5, 1440] minutes (default 30 minutes).
//   - Exponential backoff on transient failures: 5m -> 15m -> 60m -> 240m.
//   - Pauses immediately (stopping the timer until explicit user resume) on:
//       * birthday_mismatch (server sync chain reset)
//       * conflict / wipe-guard triggered
//       * auth rejected (HTTP 401 / missing token)
//       * enterprise GPO BoringSelfHostSyncAllowed == false
//       * off-the-record (private) profile
//   - Serializes all local state work onto FolderSyncService::io_task_runner().

inline constexpr bool kDefaultAutoSyncEnabled = false;
inline constexpr int kMinAutoSyncIntervalMinutes = 5;
inline constexpr int kMaxAutoSyncIntervalMinutes = 1440;
inline constexpr int kDefaultAutoSyncIntervalMinutes = 30;
inline constexpr std::array<int, 4> kAutoSyncBackoffMinutes = {5, 15, 60, 240};

enum class AutoSyncState {
  kDisabled = 0,
  kScheduled,
  kBackoffScheduled,
  kRunning,
  kPaused,
};

enum class AutoSyncPauseReason {
  kNone = 0,
  kOffTheRecord,
  kPolicyDisabled,
  kBirthdayMismatch,
  kConflictDetected,
  kWipeGuardTriggered,
  kAuthRejected,
  kUserPaused,
};

enum class AutoSyncOutcomeKind {
  kSuccess = 0,
  kTransientFailure,
  kBirthdayMismatch,
  kConflictDetected,
  kWipeGuardTriggered,
  kAuthRejected,
  kPolicyDisabled,
  kOffTheRecord,
};

const char* AutoSyncStateToString(AutoSyncState state);
const char* AutoSyncPauseReasonToString(AutoSyncPauseReason reason);

// Clamps |minutes| strictly into [5, 1440].
int ClampAutoSyncIntervalMinutes(int minutes);

// Returns exponential backoff delay in minutes for 1-indexed failure streak:
// 1 -> 5m, 2 -> 15m, 3 -> 60m, 4+ -> 240m.
int ComputeAutoSyncBackoffMinutes(uint32_t consecutive_failures);

struct AutoSyncScheduleConfig {
  bool enabled = kDefaultAutoSyncEnabled;
  int interval_minutes = kDefaultAutoSyncIntervalMinutes;
};

struct AutoSyncStatus {
  bool enabled = false;
  AutoSyncState state = AutoSyncState::kDisabled;
  AutoSyncPauseReason pause_reason = AutoSyncPauseReason::kNone;
  int interval_minutes = kDefaultAutoSyncIntervalMinutes;
  int next_delay_minutes = 0;
  uint32_t consecutive_failures = 0;
  uint64_t completed_cycles = 0;
  int64_t last_attempt_ms = 0;
  int64_t last_success_ms = 0;
  std::string message;
};

// Pure C++20 deterministic scheduler state machine (zero Chromium headers) so
// standalone C++20 runtime probes execute the exact production transitions.
class AutoSyncSchedulerStateMachine {
 public:
  AutoSyncSchedulerStateMachine();

  // Applies configuration. Refuses to enable in OTR or when blocked by GPO
  // policy (immediately transitioning to kPaused with the exact pause reason).
  // Setting config.enabled = false returns cleanly to kDisabled.
  AutoSyncStatus Configure(const AutoSyncScheduleConfig& config,
                           bool is_off_the_record,
                           bool is_policy_blocked);

  // Disables auto-sync and resets transient backoff counters.
  AutoSyncStatus Disable();

  // Pauses auto-sync immediately with |reason| until explicit user resume.
  AutoSyncStatus Pause(AutoSyncPauseReason reason,
                       std::string_view detail = {});

  // Resumes from a paused state ONLY when |explicit_user_click| is true and
  // neither OTR nor GPO policy blocks self-hosted sync.
  bool Resume(bool explicit_user_click,
              bool is_off_the_record,
              bool is_policy_blocked);

  // Returns true only when the scheduler is enabled, not paused, not already
  // running, not OTR, and not blocked by policy.
  bool CanDispatchTick(bool is_off_the_record, bool is_policy_blocked) const;

  // Marks a scheduled sync cycle as started. Returns false (and pauses if OTR
  // or policy-blocked) when dispatch is disallowed.
  bool BeginScheduledRun(int64_t now_ms,
                         bool is_off_the_record,
                         bool is_policy_blocked);

  // Records the outcome of a scheduled sync cycle, either scheduling the next
  // regular interval, stepping exponential backoff (5m -> 15m -> 60m -> 240m),
  // or pausing immediately on fatal/safety conditions.
  AutoSyncStatus RecordOutcome(AutoSyncOutcomeKind outcome,
                               int64_t now_ms,
                               std::string_view detail = {});

  const AutoSyncStatus& status() const { return status_; }
  bool should_arm_timer() const {
    return status_.state == AutoSyncState::kScheduled ||
           status_.state == AutoSyncState::kBackoffScheduled;
  }

 private:
  AutoSyncStatus status_;
};

#if !defined(BORING_SYNC_SCHEDULER_STANDALONE)

// Chromium timer-backed controller driving SelfHostSyncClient's opt-in
// background auto-sync via base::RetainingOneShotTimer and serializing all
// local state operations onto FolderSyncService::io_task_runner().
class SelfHostSyncScheduler {
 public:
  using TickCallback = base::RepeatingClosure;

  explicit SelfHostSyncScheduler(TickCallback on_tick);
  SelfHostSyncScheduler(const SelfHostSyncScheduler&) = delete;
  SelfHostSyncScheduler& operator=(const SelfHostSyncScheduler&) = delete;
  ~SelfHostSyncScheduler();

  // Configures and arms/disarms the background timer for |context|.
  // Strictly enforces default-OFF, OTR refusal, and GPO policy refusal.
  AutoSyncStatus Configure(content::BrowserContext* context,
                           const AutoSyncScheduleConfig& config);

  // Stops the timer and resets to kDisabled.
  AutoSyncStatus Disable();

  // Immediately stops the timer and pauses until explicit user resume.
  AutoSyncStatus Pause(AutoSyncPauseReason reason,
                       std::string_view detail = {});

  // Resumes auto-sync ONLY on explicit user click when OTR/GPO allow it.
  bool Resume(content::BrowserContext* context, bool explicit_user_click);

  // Records the result of a scheduled cycle and either re-arms
  // base::RetainingOneShotTimer or stops it on pause/disable.
  AutoSyncStatus RecordSyncOutcome(AutoSyncOutcomeKind outcome,
                                   std::string_view detail = {});

  // Resolves the serialized MayBlock SequencedTaskRunner used for all local
  // sync state I/O: prefers FolderSyncService::io_task_runner() on |context|,
  // falling back to a dedicated sequenced runner when FolderSyncService is not
  // attached.
  scoped_refptr<base::SequencedTaskRunner> ResolveStateTaskRunner(
      content::BrowserContext* context);

  // Posts a state task serialized on FolderSyncService::io_task_runner().
  void PostSerializedStateTask(content::BrowserContext* context,
                               base::OnceClosure task);

  const AutoSyncStatus& status() const { return state_machine_.status(); }
  bool is_timer_running() const { return timer_.IsRunning(); }
  bool is_enabled() const { return state_machine_.status().enabled; }

 private:
  void RearmTimerIfNeeded();
  void OnTimerFired();

  TickCallback on_tick_;
  AutoSyncSchedulerStateMachine state_machine_;
  raw_ptr<content::BrowserContext> bound_context_ = nullptr;
  scoped_refptr<base::SequencedTaskRunner> fallback_io_task_runner_;
  base::RetainingOneShotTimer timer_;
};

#endif  // !defined(BORING_SYNC_SCHEDULER_STANDALONE)

}  // namespace boring::sync

#endif  // COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_SCHEDULER_H_
