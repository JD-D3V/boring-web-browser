// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_ADBLOCK_PRIVACY_ACTIVITY_LOG_H_
#define COMPONENTS_BORING_ADBLOCK_PRIVACY_ACTIVITY_LOG_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Bounded in-memory capacity of the process-wide live privacy audit ring.
// Zero disk persistence, zero query/path/token PII: stores only timestamp,
// event kind, sanitized first-party page host, and sanitized tracker/alias/
// destination host.
inline constexpr size_t kMaxPrivacyActivityEvents = 200;
inline constexpr size_t kMaxPrivacyActivityHostLength = 253;

enum class PrivacyActivityKind {
  kCnameUncloaked = 0,
  kDebounceUnwrapped,
  kBouncePurged,
};

struct PrivacyActivityEvent {
  int64_t timestamp_ms = 0;
  PrivacyActivityKind kind = PrivacyActivityKind::kCnameUncloaked;
  // Strictly sanitized lowercase hostnames only (zero scheme, credentials,
  // port, path, query, fragment, or control bytes).
  std::string page_host;
  std::string detail_host;
};

struct SitePrivacyActivitySummary {
  size_t cname_uncloaked_count = 0;
  size_t debounce_unwrapped_count = 0;
  size_t bounce_purged_count = 0;
  std::vector<PrivacyActivityEvent> recent_events;
};

// Extracts and validates a lowercase host (or canonical IP literal) from a raw
// host or URL string. Strips any scheme, credentials, port, path, query, and
// fragment so PII can never enter the activity log. Returns empty string when
// the input does not contain a valid host.
std::string SanitizePrivacyActivityHost(std::string_view raw_host_or_url);

std::string_view PrivacyActivityKindToString(PrivacyActivityKind kind);

// Thread-safe, lock-guarded in-memory ring buffer of recent privacy audit
// events. Strictly drops off-the-record (Incognito) events so private browsing
// hosts can never leak into regular-profile UI.
class PrivacyActivityLog {
 public:
  // Immortal process-wide instance (zero exit-time destructor).
  static PrivacyActivityLog& GetInstance();

  PrivacyActivityLog() = default;
  PrivacyActivityLog(const PrivacyActivityLog&) = delete;
  PrivacyActivityLog& operator=(const PrivacyActivityLog&) = delete;
  ~PrivacyActivityLog() = default;

  // Records a host-only privacy event. Always returns false and records
  // nothing when `is_otr` is true or when host sanitization fails.
  // When `timestamp_ms <= 0`, uses the current Unix epoch time in ms.
  bool RecordEvent(PrivacyActivityKind kind,
                   std::string_view page_host_or_url,
                   std::string_view detail_host_or_url,
                   bool is_otr,
                   int64_t timestamp_ms = 0);

  // Current number of retained events (<= kMaxPrivacyActivityEvents).
  size_t Size() const;

  // Returns up to `max_events` most-recent events, newest first.
  std::vector<PrivacyActivityEvent> Snapshot(
      size_t max_events = kMaxPrivacyActivityEvents) const;

  // Returns per-site counts and up to `max_recent` newest matching events for
  // `site_or_host` (exact or dot-boundary subdomain match on `page_host`, or
  // `detail_host` for bounce purges).
  SitePrivacyActivitySummary GetSummaryForSite(std::string_view site_or_host,
                                               size_t max_recent = 6) const;

  // Removes all in-memory events.
  void Clear();

 private:
  mutable std::mutex mutex_;
  std::array<PrivacyActivityEvent, kMaxPrivacyActivityEvents> ring_{};
  size_t head_ = 0;
  size_t count_ = 0;
};

}  // namespace boring

#endif  // COMPONENTS_BORING_ADBLOCK_PRIVACY_ACTIVITY_LOG_H_
