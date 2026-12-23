// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PROTECTION_MEMORY_SAVER_H_
#define COMPONENTS_BORING_PROTECTION_MEMORY_SAVER_H_

namespace boring {

// Chromium's Memory Saver, for the Memory section of the Protection
// page. Memory Saver is a browser-wide setting kept in local state and
// run by UserPerformanceTuningManager, both of which live in
// chrome/browser, so these are declared here and defined in
// chrome/browser/ui/views/boring/boring_memory_saver_bridge.cc, built
// into chrome/browser/ui. The same split as search/search_engines.h.

// Chromium's own levels, in its own order and with its own values
// (performance_manager::user_tuning::prefs::MemorySaverModeAggressiveness).
enum class MemorySaverLevel {
  kModerate = 0,
  kBalanced = 1,
  kMaximum = 2,
};

// Custom discard timeout bounds (in minutes) for Local State preference
// performance_manager::user_tuning::prefs::
// kMemorySaverModeTimeBeforeDiscardInMinutes.
inline constexpr int kMinDiscardTimeoutMinutes = 5;
inline constexpr int kMaxDiscardTimeoutMinutes = 720;
inline constexpr int kDefaultDiscardTimeoutMinutes = 120;

constexpr bool IsValidMemorySaverDiscardMinutes(int minutes) {
  return minutes >= kMinDiscardTimeoutMinutes &&
         minutes <= kMaxDiscardTimeoutMinutes;
}

constexpr int ClampMemorySaverDiscardMinutes(int minutes) {
  if (minutes < kMinDiscardTimeoutMinutes) {
    return kMinDiscardTimeoutMinutes;
  }
  if (minutes > kMaxDiscardTimeoutMinutes) {
    return kMaxDiscardTimeoutMinutes;
  }
  return minutes;
}

struct MemorySaverState {
  // False when the browser has no performance tuning manager yet.
  bool available = false;
  bool on = false;
  MemorySaverLevel level = MemorySaverLevel::kBalanced;
  // Set by policy: the page shows it and changes nothing.
  bool managed = false;
  // Clamped custom discard timeout in minutes (Local State).
  int discard_timeout_minutes = kDefaultDiscardTimeoutMinutes;
  bool discard_timeout_managed = false;
};

MemorySaverState GetMemorySaverState();

// Both do nothing when Memory Saver is managed.
void SetMemorySaverOn(bool on);
void SetMemorySaverLevel(MemorySaverLevel level);

// Reads the clamped custom discard timeout in minutes from Local State
// (falling back to kDefaultDiscardTimeoutMinutes when unavailable).
int GetMemorySaverDiscardMinutes();

// Returns true when enterprise policy manages either the custom discard
// timeout preference or Memory Saver mode itself.
bool IsMemorySaverDiscardMinutesManaged();

// Clamps |minutes| into [kMinDiscardTimeoutMinutes, kMaxDiscardTimeoutMinutes]
// and writes Local State kMemorySaverModeTimeBeforeDiscardInMinutes when
// registered, not managed by policy, and not invoked from an Off-The-Record
// or Guest session. Returns true when Local State was updated.
bool SetMemorySaverDiscardMinutes(int minutes, bool is_off_the_record = false);

}  // namespace boring

#endif  // COMPONENTS_BORING_PROTECTION_MEMORY_SAVER_H_
