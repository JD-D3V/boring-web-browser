// Copyright 2026 boring. BSD style license.

#include "components/boring/command_palette/panic_lockdown.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::command_palette {

namespace {

constexpr int64_t kMaxUtcEpochSec = 4102444800LL;  // 2100-01-01T00:00:00Z

struct CanonicalCategorySpec {
  std::string_view key;
  std::string_view label;
};

constexpr std::array<CanonicalCategorySpec, 10> kCanonicalCategories = {{
    {"scam_page", "Scam page warnings"},
    {"lookalike", "Lookalike site warnings"},
    {"phone_scam", "Tech-support phone scam guards"},
    {"fake_update", "Fake browser update blocks"},
    {"login_impersonation", "Login and wallet impersonation guards"},
    {"download_block", "Risky download blocks"},
    {"clipboard_guard", "Clipboard shell-command blocks"},
    {"notif_trap", "Fake-CAPTCHA and notification trap guards"},
    {"qr_block", "Risky QR code blocks"},
    {"other", "Other safety protections"},
}};

char ToLowerChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

std::string ToLowerAsciiStr(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerChar(c));
  }
  return out;
}

bool ContainsAsciiCaseInsensitive(std::string_view haystack,
                                  std::string_view needle) {
  if (needle.empty() || needle.size() > haystack.size()) {
    return false;
  }
  for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
    bool match = true;
    for (size_t j = 0; j < needle.size(); ++j) {
      if (ToLowerChar(haystack[i + j]) != ToLowerChar(needle[j])) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

bool ContainsUtf8EmDash(std::string_view text) {
  for (size_t i = 0; i + 2 < text.size(); ++i) {
    if (static_cast<unsigned char>(text[i]) == 0xE2u &&
        static_cast<unsigned char>(text[i + 1]) == 0x80u &&
        static_cast<unsigned char>(text[i + 2]) == 0x94u) {
      return true;
    }
  }
  return false;
}

bool HasControlChars(std::string_view text, bool allow_newline) {
  for (unsigned char uc : text) {
    if (allow_newline && uc == '\n') {
      continue;
    }
    if (uc < 0x20u || uc == 0x7Fu) {
      return true;
    }
  }
  return false;
}

std::string TruncateUtf8Clean(std::string_view s, size_t max_len) {
  if (s.size() <= max_len) {
    return std::string(s);
  }
  size_t len = max_len;
  while (len > 0 &&
         (static_cast<unsigned char>(s[len]) & 0xC0u) == 0x80u) {
    --len;
  }
  return std::string(s.substr(0, len));
}

bool ContainsWindowsDrivePath(std::string_view text) {
  for (size_t i = 0; i + 2 < text.size(); ++i) {
    if (IsAsciiAlpha(text[i]) && text[i + 1] == ':' &&
        (text[i + 2] == '\\' || text[i + 2] == '/')) {
      if (i == 0 || !IsAsciiAlnum(text[i - 1])) {
        return true;
      }
    }
  }
  return false;
}

bool ContainsUncPath(std::string_view text) {
  for (size_t i = 0; i + 2 < text.size(); ++i) {
    if (text[i] == '\\' && text[i + 1] == '\\' &&
        (IsAsciiAlnum(text[i + 2]) || text[i + 2] == '.')) {
      return true;
    }
  }
  return false;
}

bool ContainsPosixUserPath(std::string_view text) {
  static constexpr std::string_view kPathPrefixes[] = {
      "/users/", "/home/", "/etc/", "/var/", "/tmp/", "/private/",
  };
  for (std::string_view prefix : kPathPrefixes) {
    if (ContainsAsciiCaseInsensitive(text, prefix)) {
      return true;
    }
  }
  return false;
}

bool ContainsSchemeOrCredential(std::string_view text) {
  static constexpr std::string_view kForbiddenSubstrings[] = {
      "http://",     "https://",    "file://",      "ftp://",
      "ws://",       "wss://",      "chrome://",    "boring://",
      "javascript:", "data:",       "blob:",        "view-source:",
      "mailto:",     "cookie:",     "set-cookie:",  "bearer ",
      "token=",      "access_token=", "password=",  "passwd=",
      "apikey=",     "api_key=",    "sessionid=",   "<script",
      "</script",
  };
  for (std::string_view tok : kForbiddenSubstrings) {
    if (ContainsAsciiCaseInsensitive(text, tok)) {
      return true;
    }
  }
  // Check for userinfo@host email/credential-like tokens.
  for (size_t i = 1; i + 1 < text.size(); ++i) {
    if (text[i] == '@' && !IsAsciiSpace(text[i - 1]) &&
        !IsAsciiSpace(text[i + 1])) {
      return true;
    }
  }
  return false;
}

struct ProtectionRow {
  const char* key;
  const char* label;
  ProtectionSwitchState state;
};

std::array<ProtectionRow, 10> CollectProtectionRows(
    const FamilySafetyAuditInput& input) {
  return {{
      {"stop_takeovers", "Stop screen takeovers", input.stop_takeovers},
      {"warn_scam_tricks", "Warn about scam tricks", input.warn_scam_tricks},
      {"no_scam_bypass", "No way past scam warnings", input.no_scam_bypass},
      {"https_only_mode", "Always use HTTPS", input.https_only_mode},
      {"hide_sponsored_results", "Hide sponsored search ads",
       input.hide_sponsored_results},
      {"skip_redirects", "Skip tracking redirects", input.skip_redirects},
      {"strip_tracking_params", "Strip tracking URL parameters",
       input.strip_tracking_params},
      {"fingerprint_noise", "Fingerprint noise protection",
       input.fingerprint_noise},
      {"block_cookie_banners", "Block cookie banners",
       input.block_cookie_banners},
      {"list_updates", "Automatic filter list updates", input.list_updates},
  }};
}

struct AggregatedCounts {
  std::array<uint64_t, 10> by_index{};
  uint64_t total = 0;
  bool available = false;
};

AggregatedCounts AggregateCategoryCounts(const FamilySafetyAuditInput& input) {
  AggregatedCounts out;
  // Strictly omit safety event counts in Off-the-Record / Guest sessions so
  // private windows never leak regular-profile history or event counts.
  if (input.is_otr || !input.safety_log_available) {
    out.available = false;
    return out;
  }
  out.available = true;

  const size_t limit =
      std::min(input.safety_event_counts.size(), kMaxAuditCategoryCounts * 4);
  for (size_t i = 0; i < limit; ++i) {
    const SafetyCategoryCount& entry = input.safety_event_counts[i];
    if (entry.count == 0) {
      continue;
    }
    const std::string_view canon =
        CanonicalSafetyCategoryKey(entry.category_key);
    size_t idx = kCanonicalCategories.size() - 1;  // "other"
    for (size_t k = 0; k < kCanonicalCategories.size(); ++k) {
      if (kCanonicalCategories[k].key == canon) {
        idx = k;
        break;
      }
    }
    const uint64_t clamped_add = std::min(entry.count, kMaxAuditEventCount);
    if (out.by_index[idx] >= kMaxAuditEventCount - clamped_add) {
      out.by_index[idx] = kMaxAuditEventCount;
    } else {
      out.by_index[idx] += clamped_add;
    }
  }

  uint64_t sum = 0;
  for (uint64_t v : out.by_index) {
    if (sum >= kMaxAuditEventCount - v) {
      sum = kMaxAuditEventCount;
    } else {
      sum += v;
    }
  }
  out.total = sum;
  return out;
}

size_t CountBits32(uint32_t mask) {
  size_t n = 0;
  while (mask != 0u) {
    n += (mask & 1u);
    mask >>= 1;
  }
  return n;
}

}  // namespace

std::string_view PanicStepKindToString(PanicStepKind kind) {
  switch (kind) {
    case PanicStepKind::kDropFullscreen:
      return "drop_fullscreen";
    case PanicStepKind::kMuteAllAudioTabs:
      return "mute_all_audio_tabs";
    case PanicStepKind::kClearSystemClipboard:
      return "clear_system_clipboard";
    case PanicStepKind::kHardenUnlockedSafetyPrefs:
      return "harden_unlocked_safety_prefs";
    case PanicStepKind::kTriggerForgetSession:
      return "trigger_forget_session";
  }
  return "unknown";
}

std::string_view PanicStepDispositionToString(
    PanicStepDisposition disposition) {
  switch (disposition) {
    case PanicStepDisposition::kExecute:
      return "execute";
    case PanicStepDisposition::kSkippedNotNeeded:
      return "skipped_not_needed";
    case PanicStepDisposition::kSkippedOffTheRecord:
      return "skipped_off_the_record";
    case PanicStepDisposition::kSkippedGpoLocked:
      return "skipped_gpo_locked";
  }
  return "unknown";
}

bool PanicLockdownPlan::HasStepToExecute(PanicStepKind kind) const {
  for (const PanicLockdownStep& step : steps) {
    if (step.kind == kind &&
        step.disposition == PanicStepDisposition::kExecute) {
      return true;
    }
  }
  return false;
}

size_t PanicLockdownPlan::ExecutableStepCount() const {
  size_t count = 0;
  for (const PanicLockdownStep& step : steps) {
    if (step.disposition == PanicStepDisposition::kExecute) {
      ++count;
    }
  }
  return count;
}

bool PanicLockdownPlan::CheckInvariants(std::string* error_out) const {
  auto fail = [&](std::string msg) {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (steps.size() != 5u) {
    return fail("expected exactly 5 ordered panic lockdown steps");
  }
  constexpr std::array<PanicStepKind, 5> kExpectedOrder = {
      PanicStepKind::kDropFullscreen,
      PanicStepKind::kMuteAllAudioTabs,
      PanicStepKind::kClearSystemClipboard,
      PanicStepKind::kHardenUnlockedSafetyPrefs,
      PanicStepKind::kTriggerForgetSession,
  };
  for (size_t i = 0; i < kExpectedOrder.size(); ++i) {
    if (steps[i].kind != kExpectedOrder[i]) {
      return fail("panic lockdown steps out of canonical order");
    }
    if (steps[i].summary.empty() ||
        HasControlChars(steps[i].summary, /*allow_newline=*/false) ||
        ContainsUtf8EmDash(steps[i].summary)) {
      return fail("panic step summary violates text hygiene");
    }
    if (HasControlChars(steps[i].skip_reason, /*allow_newline=*/false) ||
        ContainsUtf8EmDash(steps[i].skip_reason)) {
      return fail("panic step skip_reason violates text hygiene");
    }
    if (steps[i].disposition != PanicStepDisposition::kExecute &&
        steps[i].skip_reason.empty()) {
      return fail("skipped panic step missing skip_reason");
    }
  }

  if (!clear_clipboard ||
      !HasStepToExecute(PanicStepKind::kClearSystemClipboard)) {
    return fail("clear_clipboard step must always execute");
  }
  if (drop_fullscreen != HasStepToExecute(PanicStepKind::kDropFullscreen)) {
    return fail("drop_fullscreen flag out of sync with steps");
  }
  if (mute_audio_tabs != HasStepToExecute(PanicStepKind::kMuteAllAudioTabs)) {
    return fail("mute_audio_tabs flag out of sync with steps");
  }
  if (mutate_persistent_prefs !=
      HasStepToExecute(PanicStepKind::kHardenUnlockedSafetyPrefs)) {
    return fail("mutate_persistent_prefs flag out of sync with steps");
  }
  if (trigger_forget_session !=
      HasStepToExecute(PanicStepKind::kTriggerForgetSession)) {
    return fail("trigger_forget_session flag out of sync with steps");
  }

  // Strict OTR boundary: persistent preferences may NEVER be mutated in OTR.
  if (is_otr &&
      (mutate_persistent_prefs || writable_safety_pref_mask != kGpoLockNone)) {
    return fail("OTR plan attempted persistent preference mutation");
  }

  // Strict GPO boundary: never target any bit locked by administrator policy.
  if ((writable_safety_pref_mask & skipped_gpo_pref_mask) != kGpoLockNone) {
    return fail("plan targeted a GPO-locked preference");
  }
  if (mutate_persistent_prefs && writable_safety_pref_mask == kGpoLockNone) {
    return fail("mutate_persistent_prefs true with empty writable mask");
  }

  return true;
}

PanicLockdownPlan PlanPanicLockdown(const PanicLockdownPosture& posture) {
  PanicLockdownPlan plan;
  plan.is_otr = posture.is_otr;
  plan.skipped_gpo_pref_mask =
      posture.gpo_locked_flags & kCoreSafetyPrefLockMask;
  plan.steps.reserve(5);

  // Step 1: Drop fullscreen across all browser tabs immediately.
  {
    PanicLockdownStep step;
    step.kind = PanicStepKind::kDropFullscreen;
    if (posture.fullscreen_active || posture.open_tab_count > 0) {
      step.disposition = PanicStepDisposition::kExecute;
      step.summary = posture.fullscreen_active
                         ? "Drop active fullscreen lockout across open tabs"
                         : "Ensure fullscreen is dropped across open tabs";
      plan.drop_fullscreen = true;
    } else {
      step.disposition = PanicStepDisposition::kSkippedNotNeeded;
      step.summary = "Drop fullscreen across open tabs";
      step.skip_reason = "No active fullscreen state or open tabs.";
      plan.drop_fullscreen = false;
    }
    plan.steps.push_back(std::move(step));
  }

  // Step 2: Mute all audible tabs so fake-virus screaming pages go silent.
  {
    PanicLockdownStep step;
    step.kind = PanicStepKind::kMuteAllAudioTabs;
    if (posture.audible_tab_count > 0) {
      step.disposition = PanicStepDisposition::kExecute;
      step.summary = "Mute all audible tabs immediately (" +
                     std::to_string(posture.audible_tab_count) + " audible)";
      plan.mute_audio_tabs = true;
    } else {
      step.disposition = PanicStepDisposition::kSkippedNotNeeded;
      step.summary = "Mute audible tabs";
      step.skip_reason = "No audible tabs currently playing.";
      plan.mute_audio_tabs = false;
    }
    plan.steps.push_back(std::move(step));
  }

  // Step 3: Always clear the system clipboard to purge any ClickFix/scam
  // command payload regardless of tab count or OTR status.
  {
    PanicLockdownStep step;
    step.kind = PanicStepKind::kClearSystemClipboard;
    step.disposition = PanicStepDisposition::kExecute;
    step.summary = "Clear system clipboard to remove any scam payload";
    plan.clear_clipboard = true;
    plan.steps.push_back(std::move(step));
  }

  // Step 4: Guarded persistent safety preference hardening (strictly blocked
  // in OTR and strictly preserving any GPO-locked preferences).
  {
    PanicLockdownStep step;
    step.kind = PanicStepKind::kHardenUnlockedSafetyPrefs;
    if (posture.is_otr) {
      step.disposition = PanicStepDisposition::kSkippedOffTheRecord;
      step.summary = "Preserve persistent safety preferences";
      step.skip_reason =
          "Off-the-record window: persistent preferences are strictly read-only.";
      plan.mutate_persistent_prefs = false;
      plan.writable_safety_pref_mask = kGpoLockNone;
    } else if (!posture.harden_unlocked_prefs) {
      step.disposition = PanicStepDisposition::kSkippedNotNeeded;
      step.summary = "Preserve persistent safety preferences";
      step.skip_reason =
          "1-click panic lockdown keeps existing user preferences intact.";
      plan.mutate_persistent_prefs = false;
      plan.writable_safety_pref_mask = kGpoLockNone;
    } else {
      const uint32_t writable =
          kCoreSafetyPrefLockMask & ~posture.gpo_locked_flags;
      plan.writable_safety_pref_mask = writable;
      if (writable == kGpoLockNone) {
        step.disposition = PanicStepDisposition::kSkippedGpoLocked;
        step.summary = "Harden unlocked safety preferences";
        step.skip_reason =
            "All core safety preferences are locked by administrator policy.";
        plan.mutate_persistent_prefs = false;
      } else {
        step.disposition = PanicStepDisposition::kExecute;
        const size_t locked_count = CountBits32(plan.skipped_gpo_pref_mask);
        if (locked_count > 0) {
          step.summary =
              "Harden unlocked safety preferences (" +
              std::to_string(locked_count) + " GPO-locked preserved)";
        } else {
          step.summary = "Harden unlocked core safety preferences";
        }
        plan.mutate_persistent_prefs = true;
      }
    }
    plan.steps.push_back(std::move(step));
  }

  // Step 5: Isolate/close risky tabs via IDC_BORING_FORGET_SESSION (respecting
  // GPO lock and tab presence).
  {
    PanicLockdownStep step;
    step.kind = PanicStepKind::kTriggerForgetSession;
    if ((posture.gpo_locked_flags & kGpoLockForgetSessionDisabled) != 0u) {
      step.disposition = PanicStepDisposition::kSkippedGpoLocked;
      step.summary = "Isolate tabs and trigger session forget";
      step.skip_reason =
          "Session forget is restricted by administrator policy.";
      plan.trigger_forget_session = false;
    } else if (posture.open_tab_count == 0) {
      step.disposition = PanicStepDisposition::kSkippedNotNeeded;
      step.summary = "Isolate tabs and trigger session forget";
      step.skip_reason = "No open tabs to isolate or close.";
      plan.trigger_forget_session = false;
    } else {
      step.disposition = PanicStepDisposition::kExecute;
      step.summary =
          posture.is_otr
              ? "Close private tabs via Forget this session (no profile writes)"
              : "Close risky tabs and trigger Forget this session";
      plan.trigger_forget_session = true;
    }
    plan.steps.push_back(std::move(step));
  }

  return plan;
}

std::string_view CanonicalSafetyCategoryKey(std::string_view raw_key) {
  if (raw_key.empty() || raw_key.size() > 48) {
    return "other";
  }
  const std::string lower = ToLowerAsciiStr(raw_key);
  for (const CanonicalCategorySpec& spec : kCanonicalCategories) {
    if (lower == spec.key) {
      return spec.key;
    }
  }
  return "other";
}

std::string_view SafetyCategoryDisplayLabel(std::string_view canonical_key) {
  for (const CanonicalCategorySpec& spec : kCanonicalCategories) {
    if (canonical_key == spec.key) {
      return spec.label;
    }
  }
  return "Other safety protections";
}

std::string FormatAuditUtcIso8601(int64_t epoch_sec) {
  if (epoch_sec <= 0) {
    return {};
  }
  const int64_t clamped = std::clamp<int64_t>(epoch_sec, 1, kMaxUtcEpochSec);
  const int64_t days = clamped / 86400;
  const int64_t rem = clamped % 86400;
  const int hour = static_cast<int>(rem / 3600);
  const int minute = static_cast<int>((rem % 3600) / 60);
  const int second = static_cast<int>(rem % 60);

  // Howard Hinnant's civil-from-days algorithm (pure integer math, UTC only).
  const int64_t z = days + 719468;
  const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const unsigned doe = static_cast<unsigned>(z - era * 146097);
  const unsigned yoe =
      (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t y = static_cast<int64_t>(yoe) + era * 400;
  const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const unsigned mp = (5 * doy + 2) / 153;
  const unsigned d = doy - (153 * mp + 2) / 5 + 1;
  const unsigned m = mp + (mp < 10 ? 3 : -9);
  y += (m <= 2 ? 1 : 0);

  char buf[32];
  std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02uT%02d:%02d:%02dZ",
                static_cast<long long>(y), m, d, hour, minute, second);
  return std::string(buf);
}

std::string EscapeAuditJsonString(std::string_view raw) {
  std::string out;
  out.reserve(raw.size() + 8);
  for (size_t i = 0; i < raw.size(); ++i) {
    const unsigned char uc = static_cast<unsigned char>(raw[i]);
    // Replace UTF-8 em dash (U+2014: E2 80 94) with ASCII hyphen.
    if (uc == 0xE2u && i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i + 1]) == 0x80u &&
        static_cast<unsigned char>(raw[i + 2]) == 0x94u) {
      out += " - ";
      i += 2;
      continue;
    }
    switch (uc) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      case '<':
        out += "\\u003c";
        break;
      case '>':
        out += "\\u003e";
        break;
      case '&':
        out += "\\u0026";
        break;
      default:
        if (uc < 0x20u || uc == 0x7Fu) {
          char hex[7];
          std::snprintf(hex, sizeof(hex), "\\u%04x",
                        static_cast<unsigned>(uc));
          out += hex;
        } else {
          out.push_back(static_cast<char>(uc));
        }
        break;
    }
  }
  return out;
}

std::string ScrubZeroPiiLine(std::string_view raw, size_t max_len) {
  if (raw.empty() || max_len == 0) {
    return {};
  }
  std::string out;
  out.reserve(std::min(raw.size(), max_len));
  bool prev_space = true;

  for (size_t i = 0; i < raw.size() && out.size() < max_len * 2; ++i) {
    const unsigned char uc = static_cast<unsigned char>(raw[i]);
    if (uc == 0xE2u && i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i + 1]) == 0x80u &&
        static_cast<unsigned char>(raw[i + 2]) == 0x94u) {
      if (!prev_space) {
        out.push_back(' ');
      }
      out.push_back('-');
      out.push_back(' ');
      prev_space = true;
      i += 2;
      continue;
    }
    if (uc < 0x20u || uc == 0x7Fu) {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    const char c = static_cast<char>(uc);
    if (IsAsciiSpace(c)) {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    // Strip characters commonly used for HTML/Markdown injection or paths/URLs.
    if (c == '<' || c == '>' || c == '@' || c == '\\' || c == '|' ||
        c == '`') {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    out.push_back(c);
    prev_space = false;
  }

  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  if (out.empty() || ContainsDisallowedAuditPii(out)) {
    return {};
  }
  return TruncateUtf8Clean(out, max_len);
}

bool ContainsDisallowedAuditPii(std::string_view text) {
  if (HasControlChars(text, /*allow_newline=*/true)) {
    return true;
  }
  if (ContainsUtf8EmDash(text)) {
    return true;
  }
  if (ContainsSchemeOrCredential(text)) {
    return true;
  }
  if (ContainsWindowsDrivePath(text) || ContainsUncPath(text) ||
      ContainsPosixUserPath(text)) {
    return true;
  }
  return false;
}

std::vector<std::string> BuildFamilySafetyRecommendations(
    const FamilySafetyAuditInput& input) {
  std::vector<std::string> recs;
  recs.reserve(8);

  auto add_switch_rec = [&](const ProtectionSwitchState& state,
                            const char* unlocked_text,
                            const char* locked_text) {
    if (!state.enabled) {
      recs.emplace_back(state.gpo_locked ? locked_text : unlocked_text);
    }
  };

  add_switch_rec(
      input.stop_takeovers,
      "Turn on Stop screen takeovers in Protection settings so scam pages "
      "cannot lock fullscreen or fake system alerts.",
      "Stop screen takeovers is currently off and locked by device policy; "
      "contact your device administrator to enable it.");
  add_switch_rec(
      input.warn_scam_tricks,
      "Turn on Warn about scam tricks to guard against remote-access tool "
      "downloads, clipboard command traps, and phone scams.",
      "Warn about scam tricks is currently off and locked by device policy; "
      "contact your device administrator to enable it.");
  add_switch_rec(
      input.no_scam_bypass,
      "Turn on No way past scam warnings (or Family Safe Mode) so family "
      "members cannot accidentally click past a scam block page.",
      "No way past scam warnings is currently off and locked by device policy; "
      "ask your administrator if stricter scam blocking is needed.");
  add_switch_rec(
      input.https_only_mode,
      "Turn on Always use HTTPS so unencrypted websites show a warning before "
      "loading.",
      "Always use HTTPS is currently off and locked by device policy.");
  add_switch_rec(
      input.hide_sponsored_results,
      "Turn on Hide sponsored search ads to reduce fake tech-support ads at "
      "the top of search results.",
      "Hide sponsored search ads is currently off and locked by device policy.");
  add_switch_rec(
      input.skip_redirects,
      "Turn on Skip tracking redirects so links open the real destination "
      "directly.",
      "Skip tracking redirects is currently off and locked by device policy.");
  add_switch_rec(
      input.list_updates,
      "Keep automatic filter list updates turned on so newly reported scam "
      "and tracker rules stay current.",
      "Automatic filter list updates are turned off by device policy.");

  if (!input.family_safe_mode_active && !input.is_otr && !recs.empty()) {
    recs.emplace_back(
        "Tip: Open Protection settings and enable 1-click Family Safe Mode to "
        "harden all unlocked safety switches at once (reversible anytime).");
  }

  if (recs.empty()) {
    recs.emplace_back(
        "All core family safety protections are active. No changes needed.");
  }

  recs.emplace_back(
      "If a noisy or suspicious page ever appears, press Ctrl+K and run "
      "Panic / Lockdown Mode to drop fullscreen, mute audio, and clear the "
      "clipboard immediately.");

  return recs;
}

std::string FormatFamilySafetyAuditMarkdown(
    const FamilySafetyAuditInput& input) {
  const auto rows = CollectProtectionRows(input);
  size_t enabled_count = 0;
  size_t locked_count = input.blocking_level_gpo_locked ? 1u : 0u;
  for (const ProtectionRow& row : rows) {
    if (row.state.enabled) {
      ++enabled_count;
    }
    if (row.state.gpo_locked) {
      ++locked_count;
    }
  }
  const AggregatedCounts counts = AggregateCategoryCounts(input);
  const std::vector<std::string> recs = BuildFamilySafetyRecommendations(input);
  const std::string iso_time = FormatAuditUtcIso8601(input.generated_at_utc_sec);

  std::string md;
  md.reserve(2048);
  md += "# Boring Browser Family Safety Audit\n\n";
  md += "Privacy guarantee: Zero URLs, zero browsing history, zero cookies, "
        "zero tokens, and zero filenames.\n\n";
  md += "- Profile mode: ";
  md += input.is_otr
            ? "Private (Off-the-record; history and safety log counts omitted)\n"
            : "Regular\n";
  if (!iso_time.empty()) {
    md += "- Generated (UTC): " + iso_time + "\n";
  }
  md += "- Core protections active: " + std::to_string(enabled_count) + " / " +
        std::to_string(rows.size()) + "\n";
  md += "- Family Safe Mode: ";
  md += input.family_safe_mode_active ? "Active\n" : "Not active\n";
  md += "- Blocking level: ";
  md += input.aggressive_blocking ? "Aggressive" : "Standard";
  if (input.blocking_level_gpo_locked) {
    md += " (Locked by policy)";
  }
  md += "\n";
  md += "- Policy-locked controls (GPO): " + std::to_string(locked_count) +
        "\n\n";

  md += "## Protection Posture\n\n";
  md += "| Protection | Status | Policy Lock |\n";
  md += "| --- | --- | --- |\n";
  for (const ProtectionRow& row : rows) {
    md += "| ";
    md += row.label;
    md += " | ";
    md += row.state.enabled ? "On" : "Off";
    md += " | ";
    md += row.state.gpo_locked ? "Locked (GPO)" : "User-controlled";
    md += " |\n";
  }

  md += "\n## Safety Activity Summary (Aggregate Counts Only)\n\n";
  if (!counts.available) {
    md += input.is_otr
              ? "Omitted in private window (off-the-record sessions never read "
                "or export safety log counts).\n"
              : "Local safety event counts are not available.\n";
  } else if (counts.total == 0) {
    md += "Total recorded safety interventions: 0 (no blocked scam events "
          "recorded yet).\n";
  } else {
    md += "Total recorded safety interventions: " +
          std::to_string(counts.total) + "\n\n";
    for (size_t i = 0; i < kCanonicalCategories.size(); ++i) {
      if (counts.by_index[i] == 0) {
        continue;
      }
      md += "- ";
      md += kCanonicalCategories[i].label;
      md += ": ";
      md += std::to_string(counts.by_index[i]);
      md += "\n";
    }
  }

  md += "\n## Family Safety Checklist\n\n";
  for (const std::string& rec : recs) {
    const bool done =
        rec.starts_with("All core family safety protections are active.");
    md += done ? "- [x] " : "- [ ] ";
    md += rec;
    md += "\n";
  }

  if (md.size() > kMaxAuditReportBytes) {
    md = TruncateUtf8Clean(md, kMaxAuditReportBytes);
  }
  return md;
}

std::string FormatFamilySafetyAuditJson(const FamilySafetyAuditInput& input) {
  const auto rows = CollectProtectionRows(input);
  size_t enabled_count = 0;
  size_t locked_count = input.blocking_level_gpo_locked ? 1u : 0u;
  for (const ProtectionRow& row : rows) {
    if (row.state.enabled) {
      ++enabled_count;
    }
    if (row.state.gpo_locked) {
      ++locked_count;
    }
  }
  const AggregatedCounts counts = AggregateCategoryCounts(input);
  const std::vector<std::string> recs = BuildFamilySafetyRecommendations(input);
  const std::string iso_time = FormatAuditUtcIso8601(input.generated_at_utc_sec);

  std::string out;
  out.reserve(2048);
  out += "{";
  out += "\"schema_version\":" +
         std::to_string(kFamilySafetyAuditSchemaVersion);
  out += ",\"zero_pii\":true";
  out += ",\"is_otr\":";
  out += input.is_otr ? "true" : "false";
  out += ",\"generated_at_utc\":\"" + EscapeAuditJsonString(iso_time) + "\"";
  out += ",\"family_safe_mode_active\":";
  out += input.family_safe_mode_active ? "true" : "false";
  out += ",\"blocking_level\":\"";
  out += input.aggressive_blocking ? "aggressive" : "standard";
  out += "\"";
  out += ",\"blocking_level_gpo_locked\":";
  out += input.blocking_level_gpo_locked ? "true" : "false";
  out += ",\"protections_enabled\":" + std::to_string(enabled_count);
  out += ",\"protections_total\":" + std::to_string(rows.size());
  out += ",\"gpo_locked_count\":" + std::to_string(locked_count);

  out += ",\"protections\":[";
  for (size_t i = 0; i < rows.size(); ++i) {
    if (i > 0) {
      out += ",";
    }
    out += "{\"key\":\"" + EscapeAuditJsonString(rows[i].key) + "\"";
    out += ",\"label\":\"" + EscapeAuditJsonString(rows[i].label) + "\"";
    out += ",\"enabled\":";
    out += rows[i].state.enabled ? "true" : "false";
    out += ",\"gpo_locked\":";
    out += rows[i].state.gpo_locked ? "true" : "false";
    out += "}";
  }
  out += "]";

  out += ",\"safety_log_available\":";
  out += counts.available ? "true" : "false";
  out += ",\"total_safety_events\":" + std::to_string(counts.total);
  out += ",\"safety_event_counts\":{";
  bool first_cat = true;
  if (counts.available) {
    for (size_t i = 0; i < kCanonicalCategories.size(); ++i) {
      if (counts.by_index[i] == 0) {
        continue;
      }
      if (!first_cat) {
        out += ",";
      }
      first_cat = false;
      out += "\"";
      out += EscapeAuditJsonString(kCanonicalCategories[i].key);
      out += "\":";
      out += std::to_string(counts.by_index[i]);
    }
  }
  out += "}";

  out += ",\"recommendations\":[";
  for (size_t i = 0; i < recs.size(); ++i) {
    if (i > 0) {
      out += ",";
    }
    out += "\"" + EscapeAuditJsonString(recs[i]) + "\"";
  }
  out += "]}\n";

  if (out.size() > kMaxAuditReportBytes) {
    out = TruncateUtf8Clean(out, kMaxAuditReportBytes);
  }
  return out;
}

}  // namespace boring::command_palette
