// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_COMMAND_PALETTE_PANIC_LOCKDOWN_H_
#define COMPONENTS_BORING_COMMAND_PALETTE_PANIC_LOCKDOWN_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::command_palette {

// Pure C++20 emergency 1-click "Panic / Lockdown" planner and strictly
// zero-PII Family Safety Audit formatter.
//
// Design guarantees:
//   - Zero //chrome/, //content/, //base/, or //ui/ dependencies.
//   - Zero regular-expression engine usage (all parsing, scrubbing, and
//     escaping are bounded, linear-time handwritten routines).
//   - Deterministic, ordered lockdown steps that respect OTR read-only
//     boundaries (never mutating persistent preferences in OTR) and enterprise
//     GPO preference locks (never overriding managed policies).
//   - Strictly zero-PII audit output: NEVER emits URLs, hostnames, browsing
//     history, cookies, bearer tokens, credentials, or file paths. Only
//     boolean protection states, GPO lock status, canonical aggregate safety
//     event category counts, and plain-language family recommendations.

inline constexpr int kFamilySafetyAuditSchemaVersion = 1;
inline constexpr size_t kMaxAuditCategoryCounts = 16;
inline constexpr size_t kMaxAuditLabelBytes = 64;
inline constexpr size_t kMaxAuditReportBytes = 64 * 1024;
inline constexpr uint64_t kMaxAuditEventCount = 1000000ULL;

// Enterprise GPO / managed-preference lock bitmask for safety controls.
enum GpoLockFlag : uint32_t {
  kGpoLockNone = 0u,
  kGpoLockStopTakeovers = 1u << 0,
  kGpoLockWarnScamTricks = 1u << 1,
  kGpoLockNoScamBypass = 1u << 2,
  kGpoLockHttpsOnlyMode = 1u << 3,
  kGpoLockHideSponsoredResults = 1u << 4,
  kGpoLockSkipRedirects = 1u << 5,
  kGpoLockFingerprintNoise = 1u << 6,
  kGpoLockStripTrackingParams = 1u << 7,
  kGpoLockBlockCookieBanners = 1u << 8,
  kGpoLockBlockingLevel = 1u << 9,
  kGpoLockListUpdates = 1u << 10,
  kGpoLockForgetSessionDisabled = 1u << 11,
};

inline constexpr uint32_t kCoreSafetyPrefLockMask =
    kGpoLockStopTakeovers | kGpoLockWarnScamTricks | kGpoLockNoScamBypass |
    kGpoLockHttpsOnlyMode | kGpoLockHideSponsoredResults |
    kGpoLockSkipRedirects;

// Ordered panic/lockdown execution phases.
enum class PanicStepKind {
  kDropFullscreen = 0,
  kMuteAllAudioTabs,
  kClearSystemClipboard,
  kHardenUnlockedSafetyPrefs,
  kTriggerForgetSession,
};

// Disposition for each planned lockdown phase.
enum class PanicStepDisposition {
  kExecute = 0,
  kSkippedNotNeeded,
  kSkippedOffTheRecord,
  kSkippedGpoLocked,
};

// Runtime browser posture supplied to PlanPanicLockdown().
struct PanicLockdownPosture {
  bool is_otr = false;
  size_t open_tab_count = 0;
  size_t audible_tab_count = 0;
  bool fullscreen_active = false;
  uint32_t gpo_locked_flags = kGpoLockNone;
  // When true (and !is_otr), also plans hardening of unlocked core safety
  // preferences while strictly preserving GPO-locked preferences.
  bool harden_unlocked_prefs = false;

  bool operator==(const PanicLockdownPosture& other) const = default;
};

// Single ordered step in a PanicLockdownPlan.
struct PanicLockdownStep {
  PanicStepKind kind = PanicStepKind::kDropFullscreen;
  PanicStepDisposition disposition = PanicStepDisposition::kExecute;
  std::string summary;
  std::string skip_reason;

  bool operator==(const PanicLockdownStep& other) const = default;
};

// Deterministic, safety-checked execution plan returned by PlanPanicLockdown().
struct PanicLockdownPlan {
  bool is_otr = false;
  bool drop_fullscreen = false;
  bool mute_audio_tabs = false;
  bool clear_clipboard = false;
  bool mutate_persistent_prefs = false;
  bool trigger_forget_session = false;
  uint32_t writable_safety_pref_mask = kGpoLockNone;
  uint32_t skipped_gpo_pref_mask = kGpoLockNone;
  std::vector<PanicLockdownStep> steps;

  bool operator==(const PanicLockdownPlan& other) const = default;

  bool HasStepToExecute(PanicStepKind kind) const;
  size_t ExecutableStepCount() const;
  bool CheckInvariants(std::string* error_out = nullptr) const;
};

// Boolean posture and GPO lock state for one safety/privacy control.
struct ProtectionSwitchState {
  bool enabled = false;
  bool gpo_locked = false;

  bool operator==(const ProtectionSwitchState& other) const = default;
};

// Aggregate count for a single canonical Boring safety event category.
// Arbitrary strings are never echoed verbatim into audit output.
struct SafetyCategoryCount {
  std::string category_key;
  uint64_t count = 0;

  bool operator==(const SafetyCategoryCount& other) const = default;
};

// Zero-PII input snapshot for Family Safety Audit formatting.
struct FamilySafetyAuditInput {
  bool is_otr = false;
  int64_t generated_at_utc_sec = 0;

  ProtectionSwitchState stop_takeovers;
  ProtectionSwitchState warn_scam_tricks;
  ProtectionSwitchState no_scam_bypass;
  ProtectionSwitchState https_only_mode;
  ProtectionSwitchState hide_sponsored_results;
  ProtectionSwitchState skip_redirects;
  ProtectionSwitchState strip_tracking_params;
  ProtectionSwitchState fingerprint_noise;
  ProtectionSwitchState block_cookie_banners;
  ProtectionSwitchState list_updates;
  bool aggressive_blocking = false;
  bool blocking_level_gpo_locked = false;
  bool family_safe_mode_active = false;

  // Aggregate category counts only (zero origins, URLs, paths, or tokens).
  // Strictly ignored and omitted whenever |is_otr| is true.
  std::vector<SafetyCategoryCount> safety_event_counts;
  bool safety_log_available = true;

  bool operator==(const FamilySafetyAuditInput& other) const = default;
};

// Enum stringifiers.
std::string_view PanicStepKindToString(PanicStepKind kind);
std::string_view PanicStepDispositionToString(PanicStepDisposition disposition);

// Computes an ordered, safe, deterministic Panic / Lockdown execution plan:
//   1. Drop fullscreen across all browser tabs immediately.
//   2. Mute all audible tabs so fake-virus screaming pages go silent.
//   3. Clear the system clipboard to purge any ClickFix/scam payload.
//   4. Optionally harden unlocked safety prefs (NEVER in OTR, NEVER on GPO).
//   5. Close/isolate risky tabs via IDC_BORING_FORGET_SESSION (respecting GPO).
PanicLockdownPlan PlanPanicLockdown(const PanicLockdownPosture& posture);

// Maps an arbitrary input key to a closed allowlist of canonical non-PII
// Boring safety event category keys ("scam_page", "lookalike", "phone_scam",
// "fake_update", "login_impersonation", "download_block", "clipboard_guard",
// "notif_trap", "qr_block", or "other"). Never echoes untrusted input.
std::string_view CanonicalSafetyCategoryKey(std::string_view raw_key);
std::string_view SafetyCategoryDisplayLabel(std::string_view canonical_key);

// Deterministic UTC ISO-8601 timestamp ("YYYY-MM-DDTHH:MM:SSZ"), or empty
// string when |epoch_sec| <= 0.
std::string FormatAuditUtcIso8601(int64_t epoch_sec);

// Escapes a UTF-8 string safely for JSON output (escapes quotes, backslashes,
// HTML metacharacters < > &, and all ASCII control bytes as \u00XX; replaces
// em dashes with ASCII hyphens).
std::string EscapeAuditJsonString(std::string_view raw);

// Scrubs arbitrary text into a bounded single-line ASCII/UTF-8 label free of
// URLs, file paths, credentials, tokens, cookies, HTML tags, control chars,
// and em dashes.
std::string ScrubZeroPiiLine(std::string_view raw,
                             size_t max_len = kMaxAuditLabelBytes);

// Returns true if |text| contains any disallowed PII/leak indicator (URL
// schemes, userinfo credentials, filesystem paths, cookie/bearer/token
// strings, script tags, control chars other than '\n', or UTF-8 em dashes).
bool ContainsDisallowedAuditPii(std::string_view text);

// Generates plain-language checklist recommendations for parents/families
// based solely on boolean protection states and GPO locks.
std::vector<std::string> BuildFamilySafetyRecommendations(
    const FamilySafetyAuditInput& input);

// Formats a calm, readable, strictly zero-PII Markdown Family Safety Audit.
std::string FormatFamilySafetyAuditMarkdown(
    const FamilySafetyAuditInput& input);

// Formats a strictly zero-PII canonical JSON Family Safety Audit.
std::string FormatFamilySafetyAuditJson(const FamilySafetyAuditInput& input);

}  // namespace boring::command_palette

#endif  // COMPONENTS_BORING_COMMAND_PALETTE_PANIC_LOCKDOWN_H_
