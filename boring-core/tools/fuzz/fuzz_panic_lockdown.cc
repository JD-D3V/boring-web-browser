// Copyright 2026 boring. BSD style license.

#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/command_palette/panic_lockdown.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool VerifyJsonMinimalStructure(std::string_view json) {
  if (json.size() < 2 || json.front() != '{') {
    return false;
  }
  size_t end = json.size();
  while (end > 0 && (json[end - 1] == '\n' || json[end - 1] == '\r')) {
    --end;
  }
  if (end < 2 || json[end - 1] != '}') {
    return false;
  }

  bool in_string = false;
  bool escaped = false;
  int brace_depth = 0;
  int bracket_depth = 0;
  for (size_t i = 0; i < end; ++i) {
    const unsigned char uc = static_cast<unsigned char>(json[i]);
    if (uc < 0x20u || uc == 0x7Fu) {
      return false;
    }
    const char c = static_cast<char>(uc);
    if (in_string) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        in_string = false;
      } else if (c == '<' || c == '>' || c == '&') {
        // Audit JSON strings must escape HTML metacharacters cleanly.
        return false;
      }
    } else {
      if (c == '"') {
        in_string = true;
      } else if (c == '{') {
        ++brace_depth;
      } else if (c == '}') {
        --brace_depth;
        if (brace_depth < 0) {
          return false;
        }
      } else if (c == '[') {
        ++bracket_depth;
      } else if (c == ']') {
        --bracket_depth;
        if (bracket_depth < 0) {
          return false;
        }
      }
    }
  }
  return !in_string && !escaped && brace_depth == 0 && bracket_depth == 0;
}

uint8_t ByteAt(const uint8_t* data, size_t size, size_t idx) {
  return idx < size ? data[idx] : 0u;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  namespace cp = boring::command_palette;

  const std::string_view raw(reinterpret_cast<const char*>(data), size);

  // 1. Fuzz PlanPanicLockdown across arbitrary OTR, tab/audio/fullscreen,
  //    GPO-lock bitmask, and pref-hardening combinations.
  cp::PanicLockdownPosture posture;
  const uint8_t b0 = ByteAt(data, size, 0);
  const uint8_t b1 = ByteAt(data, size, 1);
  const uint8_t b2 = ByteAt(data, size, 2);
  const uint8_t b3 = ByteAt(data, size, 3);
  const uint8_t b4 = ByteAt(data, size, 4);

  posture.is_otr = (b0 & 0x01u) != 0u;
  posture.fullscreen_active = (b0 & 0x02u) != 0u;
  posture.harden_unlocked_prefs = (b0 & 0x04u) != 0u;
  posture.open_tab_count = static_cast<size_t>(b1 % 64u);
  posture.audible_tab_count = static_cast<size_t>(b2 % 16u);
  posture.gpo_locked_flags = static_cast<uint32_t>(b3) |
                             (static_cast<uint32_t>(b4) << 8);

  const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);
  std::string err;
  if (!plan.CheckInvariants(&err)) {
    std::abort();
  }
  // Determinism check.
  if (!(plan == cp::PlanPanicLockdown(posture))) {
    std::abort();
  }
  // Strict OTR enforcement: persistent prefs may NEVER be mutated in OTR.
  if (posture.is_otr && (plan.mutate_persistent_prefs ||
                         plan.writable_safety_pref_mask != cp::kGpoLockNone)) {
    std::abort();
  }
  // Strict GPO lock enforcement: never write a GPO-locked pref or bypass
  // a GPO-disabled session forget policy.
  if ((plan.writable_safety_pref_mask & posture.gpo_locked_flags) !=
      cp::kGpoLockNone) {
    std::abort();
  }
  if ((posture.gpo_locked_flags & cp::kGpoLockForgetSessionDisabled) != 0u &&
      plan.trigger_forget_session) {
    std::abort();
  }
  // Clipboard clear must always execute.
  if (!plan.clear_clipboard) {
    std::abort();
  }

  // 2. Fuzz FormatFamilySafetyAuditMarkdown & FormatFamilySafetyAuditJson
  //    with arbitrary boolean posture, timestamps, and hostile category keys.
  cp::FamilySafetyAuditInput audit;
  audit.is_otr = (b0 & 0x08u) != 0u;
  audit.aggressive_blocking = (b0 & 0x10u) != 0u;
  audit.blocking_level_gpo_locked = (b0 & 0x20u) != 0u;
  audit.family_safe_mode_active = (b0 & 0x40u) != 0u;
  audit.safety_log_available = (b0 & 0x80u) != 0u;

  int64_t ts = 0;
  for (size_t i = 0; i < 8 && i + 5 < size; ++i) {
    ts = (ts << 8) | static_cast<int64_t>(data[i + 5]);
  }
  audit.generated_at_utc_sec = ts;

  const uint16_t enable_bits =
      static_cast<uint16_t>(ByteAt(data, size, 13)) |
      (static_cast<uint16_t>(ByteAt(data, size, 14)) << 8);
  const uint16_t lock_bits =
      static_cast<uint16_t>(ByteAt(data, size, 15)) |
      (static_cast<uint16_t>(ByteAt(data, size, 16)) << 8);
  auto sw = [&](unsigned bit) -> cp::ProtectionSwitchState {
    return {((enable_bits >> bit) & 1u) != 0u, ((lock_bits >> bit) & 1u) != 0u};
  };
  audit.stop_takeovers = sw(0);
  audit.warn_scam_tricks = sw(1);
  audit.no_scam_bypass = sw(2);
  audit.https_only_mode = sw(3);
  audit.hide_sponsored_results = sw(4);
  audit.skip_redirects = sw(5);
  audit.strip_tracking_params = sw(6);
  audit.fingerprint_noise = sw(7);
  audit.block_cookie_banners = sw(8);
  audit.list_updates = sw(9);

  // Feed raw fuzzed strings directly as category keys (simulating hostile
  // URLs, tokens, cookies, file paths, control chars, or script tags).
  const size_t chunk_start = size > 17 ? 17 : size;
  const std::string_view payload = raw.substr(chunk_start);
  audit.safety_event_counts.push_back(
      {std::string(payload.substr(0, payload.size() < 256 ? payload.size()
                                                          : 256)),
       static_cast<uint64_t>(b1) + 1ULL});
  audit.safety_event_counts.push_back({"clipboard_guard", b2});
  audit.safety_event_counts.push_back({"phone_scam", b3});
  audit.safety_event_counts.push_back(
      {"https://alice:hunter2@bank.example.invalid/pay?token=secret", 9999999});

  const std::string md = cp::FormatFamilySafetyAuditMarkdown(audit);
  const std::string js = cp::FormatFamilySafetyAuditJson(audit);

  if (md.empty() || js.empty() || md.size() > cp::kMaxAuditReportBytes ||
      js.size() > cp::kMaxAuditReportBytes) {
    std::abort();
  }
  if (md != cp::FormatFamilySafetyAuditMarkdown(audit) ||
      js != cp::FormatFamilySafetyAuditJson(audit)) {
    std::abort();
  }
  if (cp::ContainsDisallowedAuditPii(md) ||
      cp::ContainsDisallowedAuditPii(js)) {
    std::abort();
  }
  if (!VerifyJsonMinimalStructure(js)) {
    std::abort();
  }
  if (audit.is_otr) {
    if (js.find("\"safety_log_available\":false") == std::string::npos ||
        js.find("\"total_safety_events\":0") == std::string::npos) {
      std::abort();
    }
  }
  // Never echo injected credential/URL strings from hostile category keys.
  for (std::string_view leak : {"hunter2", "bank.example.invalid", "token="}) {
    if (md.find(leak) != std::string::npos ||
        js.find(leak) != std::string::npos) {
      std::abort();
    }
  }

  // 3. Fuzz ScrubZeroPiiLine & EscapeAuditJsonString directly.
  const std::string_view scrub_in =
      raw.substr(0, raw.size() < 512 ? raw.size() : 512);
  const std::string scrubbed = cp::ScrubZeroPiiLine(scrub_in);
  if (scrubbed.size() > cp::kMaxAuditLabelBytes ||
      cp::ContainsDisallowedAuditPii(scrubbed)) {
    std::abort();
  }
  const std::string escaped = cp::EscapeAuditJsonString(scrub_in);
  for (unsigned char uc : escaped) {
    if (uc < 0x20u || uc == 0x7Fu || uc == '<' || uc == '>' || uc == '&') {
      std::abort();
    }
  }
  if (escaped.find("\xE2\x80\x94") != std::string::npos) {
    std::abort();
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds = {
      boring::fuzz::BytesFromString(
          "\x07\x05\x02\x00\x00\x00\x00\x00\x00\x69\x4a\x00\x00\xff\x03\x00\x00"
          "scam_page"),
      boring::fuzz::BytesFromString(
          "\x8f\x10\x04\xff\x0f\x00\x00\x00\x00\x69\x4a\x00\x00\x00\x00\xff\x03"
          "https://user:pass@evil.example.invalid/login?token=abc"),
      boring::fuzz::BytesFromString(
          "\x04\x03\x00\x05\x08\xff\xff\xff\xff\xff\xff\xff\xff\x55\x01\xaa\x02"
          "C:\\Users\\Alice\\Desktop\\secret.pdf"),
      boring::fuzz::BytesFromString(
          "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
          "<script>alert(1)</script>\r\n\xE2\x80\x94"
          "Cookie: sid=12345"),
      boring::fuzz::BytesFromString(
          "\xff\xff\xff\xff\xff\x7f\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
          "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
  };

  return boring::fuzz::RunStandaloneFuzzer("fuzz_panic_lockdown", seeds, argc,
                                           argv, 1000, 0x25b9a11cULL);
}
#endif
