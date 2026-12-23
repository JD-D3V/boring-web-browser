// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_BOUNCE_PURGE_SCHEDULER_H_
#define COMPONENTS_BORING_PRIVACY_BOUNCE_PURGE_SCHEDULER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/privacy_shields_v2.h"

#if !defined(BORING_BOUNCE_PURGE_STANDALONE)
#include "base/memory/raw_ptr.h"
#include "base/supports_user_data.h"
#include "base/timer/timer.h"

namespace content {
class BrowserContext;
}  // namespace content
#endif  // !defined(BORING_BOUNCE_PURGE_STANDALONE)

namespace boring {

// Periodic interval for polling the per-profile BounceTrackerLedger for
// bounce-tracking sites whose grace window has elapsed.
inline constexpr int64_t kDefaultBouncePurgePollIntervalSeconds = 15 * 60;

// Maximum registrable domains submitted in one BrowsingDataRemover purge pass.
inline constexpr size_t kMaxBouncePurgeDomainsPerBatch = 256;

// Returns true when `domain` is a strictly valid registrable domain, IP
// literal, or localhost suitable for BrowsingDataFilterBuilder::
// AddRegisterableDomain(). Rejects wildcards, schemes, paths, ports, and
// control bytes.
bool IsValidBouncePurgeDomain(std::string_view domain);

// Validates, deduplicates, and bounds the registrable domains collected from
// `BounceTrackerLedger::CollectSitesDueForStoragePurge()`.
std::vector<std::string> ExtractValidatedBouncePurgeDomains(
    const std::vector<privacy::BouncePurgeCandidate>& candidates);

#if !defined(BORING_BOUNCE_PURGE_STANDALONE)

// Per-BrowserContext periodic scheduler that polls
// `PrivacyShieldsContextState::CollectSitesDueForStoragePurge()` and purges
// cookies and DOM storage for bounce-tracking sites via Chromium 159's
// `content::BrowsingDataRemover::RemoveWithFilter()`.
//
// Security and lifetime invariants:
//   - Never attaches or runs on off-the-record / incognito BrowserContexts.
//   - Owned via `base::SupportsUserData` on its `BrowserContext` (zero
//     exit-time destructors).
//   - Stops `poll_timer_` in destructor and uses fire-and-forget
//     `RemoveWithFilter()` (no raw `BrowsingDataRemover::Observer*` that could
//     dangle during profile teardown).
//   - Zero network calls, zero disk writes of its own, zero logging.
class BouncePurgeScheduler : public base::SupportsUserData::Data {
 public:
  // Starts the periodic bounce-tracker storage purge scheduler for a regular
  // (non-OTR) BrowserContext. Safe to call repeatedly; no-op for null or OTR.
  static void StartForBrowserContext(content::BrowserContext* context);

  // Returns the scheduler attached to `context`, or nullptr if none is running.
  static BouncePurgeScheduler* GetForBrowserContext(
      content::BrowserContext* context);

  // Arms the lazy purge OneShotTimer when a stateful bounce hop is recorded
  // for `context`. No-op for null or off-the-record contexts.
  static void NotifyBounceRecorded(content::BrowserContext* context);

  explicit BouncePurgeScheduler(content::BrowserContext* context);
  BouncePurgeScheduler(const BouncePurgeScheduler&) = delete;
  BouncePurgeScheduler& operator=(const BouncePurgeScheduler&) = delete;
  ~BouncePurgeScheduler() override;

  // Polls `PrivacyShieldsContextState::CollectSitesDueForStoragePurge(now_ms)`
  // and schedules `BrowsingDataRemover::RemoveWithFilter` for all due sites
  // across the default StoragePartition and active non-default container
  // StoragePartitions. Returns the number of validated domains submitted.
  size_t RunPurgeCycleAt(int64_t now_ms);

  // Arms `poll_timer_` lazily only when `PendingBounceCount() > 0`.
  void ScheduleNextPollIfNeeded();

  bool IsRunning() const { return poll_timer_.IsRunning(); }

 private:
  void OnPollTimer();

  const raw_ptr<content::BrowserContext> browser_context_;
  base::OneShotTimer poll_timer_;
};

#endif  // !defined(BORING_BOUNCE_PURGE_STANDALONE)

}  // namespace boring

#endif  // COMPONENTS_BORING_PRIVACY_BOUNCE_PURGE_SCHEDULER_H_
