// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Offline Password
// Hygiene auditor and Opt-In k-Anonymity HIBP Breach Checker:
//   - components/boring/password_hygiene/password_strength.cc
//   - components/boring/password_hygiene/hibp_k_anon.cc
// See boring-core/tools/tests/test_password_hygiene.py.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/password_hygiene/hibp_k_anon.h"
#include "components/boring/password_hygiene/password_strength.h"

namespace ph = boring::password_hygiene;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

std::string FromHex(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHex(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0Fu]);
    out.push_back(kHex[c & 0x0Fu]);
  }
  return out;
}

std::string BytesToUpperHex(const uint8_t* data, size_t len) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(data[i] >> 4) & 0x0Fu]);
    out.push_back(kHex[data[i] & 0x0Fu]);
  }
  return out;
}

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    switch (c) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      default:
        if (uc < 0x20u) {
          static constexpr char kHex[] = "0123456789abcdef";
          out.append("\\u00");
          out.push_back(kHex[(uc >> 4) & 0x0Fu]);
          out.push_back(kHex[uc & 0x0Fu]);
        } else {
          out.push_back(c);
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

ph::ReuseKey ParseKeyHex(std::string_view hex) {
  ph::ReuseKey key{};
  if (hex.size() != ph::kReuseKeySize * 2) {
    return key;
  }
  for (size_t i = 0; i < ph::kReuseKeySize; ++i) {
    const int hi = HexVal(hex[i * 2]);
    const int lo = HexVal(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      return ph::ReuseKey{};
    }
    key[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return key;
}

ph::BreachCheckTrigger ParseTrigger(std::string_view name) {
  if (name == "none") {
    return ph::BreachCheckTrigger::kNone;
  }
  if (name == "auto") {
    return ph::BreachCheckTrigger::kAutomaticBackground;
  }
  if (name == "autofill") {
    return ph::BreachCheckTrigger::kAutofillOrFormSubmit;
  }
  if (name == "sync") {
    return ph::BreachCheckTrigger::kVaultSyncOrImport;
  }
  if (name == "click") {
    return ph::BreachCheckTrigger::kExplicitUserClick;
  }
  return ph::BreachCheckTrigger::kNone;
}

std::string SerializeAuditResult(const ph::PasswordAuditResult& r) {
  std::ostringstream os;
  os << "{";
  os << "\"strength\":" << JsonEscape(ph::PasswordStrengthToString(r.strength))
     << ",";
  os << "\"shannon_bits\":" << r.shannon_bits << ",";
  os << "\"effective_bits\":" << r.effective_bits << ",";
  os << "\"finding_mask\":" << r.finding_mask << ",";
  os << "\"findings\":[";
  bool first_f = true;
  for (uint32_t i = 0; i <= static_cast<uint32_t>(ph::PasswordFinding::kLowEntropy);
       ++i) {
    const auto f = static_cast<ph::PasswordFinding>(i);
    if (r.HasFinding(f)) {
      if (!first_f) {
        os << ",";
      }
      first_f = false;
      os << JsonEscape(ph::PasswordFindingToString(f));
    }
  }
  os << "],";
  os << "\"length\":" << r.classes.length << ",";
  os << "\"byte_length\":" << r.classes.byte_length << ",";
  os << "\"lowercase\":" << r.classes.lowercase << ",";
  os << "\"uppercase\":" << r.classes.uppercase << ",";
  os << "\"digits\":" << r.classes.digits << ",";
  os << "\"symbols\":" << r.classes.symbols << ",";
  os << "\"non_ascii\":" << r.classes.non_ascii << ",";
  os << "\"unique_chars\":" << r.classes.unique_chars << ",";
  os << "\"class_count\":" << r.classes.class_count << ",";
  os << "\"input_truncated\":" << (r.input_truncated ? "true" : "false") << ",";
  os << "\"matched_common\":" << (r.matched_common_password ? "true" : "false")
     << ",";
  os << "\"keyboard_walk\":" << (r.has_keyboard_walk ? "true" : "false") << ",";
  os << "\"sequential\":" << (r.has_sequential_pattern ? "true" : "false")
     << ",";
  os << "\"repeated\":" << (r.has_repeated_substring ? "true" : "false") << ",";
  os << "\"calendar_date\":" << (r.has_calendar_date ? "true" : "false") << ",";
  os << "\"personal_info\":"
     << (r.contains_personal_or_site_info ? "true" : "false") << ",";
  os << "\"summary\":" << JsonEscape(r.summary) << ",";
  os << "\"tips\":[";
  for (size_t i = 0; i < r.tips.size(); ++i) {
    if (i > 0) {
      os << ",";
    }
    os << JsonEscape(r.tips[i]);
  }
  os << "]}";
  return os.str();
}

std::string SerializeBreachResult(const ph::BreachCheckResult& r) {
  std::ostringstream os;
  os << "{";
  os << "\"error\":" << JsonEscape(ph::HibpErrorToString(r.error)) << ",";
  os << "\"ok\":" << (r.ok() ? "true" : "false") << ",";
  os << "\"breached\":" << (r.breached ? "true" : "false") << ",";
  os << "\"breach_count\":" << r.breach_count << ",";
  os << "\"lines_parsed\":" << r.lines_parsed << ",";
  os << "\"padded_ignored\":" << r.padded_entries_ignored << ",";
  os << "\"malformed_skipped\":" << r.malformed_lines_skipped << ",";
  os << "\"summary\":" << JsonEscape(r.summary);
  os << "}";
  return os.str();
}

std::string SerializeRangeRequest(const ph::RangeRequestResult& r) {
  std::ostringstream os;
  os << "{";
  os << "\"error\":" << JsonEscape(ph::HibpErrorToString(r.error)) << ",";
  os << "\"ok\":" << (r.ok() ? "true" : "false") << ",";
  os << "\"url\":" << JsonEscape(r.request.url) << ",";
  os << "\"prefix_hex\":" << JsonEscape(r.request.prefix_hex) << ",";
  os << "\"send_cookies\":" << (r.request.send_cookies ? "true" : "false")
     << ",";
  os << "\"send_referrer\":" << (r.request.send_referrer ? "true" : "false")
     << ",";
  os << "\"headers\":[";
  for (size_t i = 0; i < r.request.headers.size(); ++i) {
    if (i > 0) {
      os << ",";
    }
    os << "{\"name\":" << JsonEscape(r.request.headers[i].name)
       << ",\"value\":" << JsonEscape(r.request.headers[i].value) << "}";
  }
  os << "],";
  os << "\"detail\":" << JsonEscape(r.detail);
  os << "}";
  return os.str();
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }

    std::istringstream in(line);
    std::string op;
    in >> op;

    if (op == "AUDIT") {
      std::string pw_hex;
      std::string user_hex;
      std::string email_hex;
      std::string site_hex;
      std::string extra_hex;
      in >> pw_hex >> user_hex >> email_hex >> site_hex >> extra_hex;
      const std::string pw = FromHex(pw_hex);
      const std::string user = FromHex(user_hex);
      const std::string email = FromHex(email_hex);
      const std::string site = FromHex(site_hex);
      const std::string extra = FromHex(extra_hex);
      ph::PasswordAuditContext ctx;
      ctx.username = user;
      ctx.email = email;
      ctx.site_host = site;
      if (!extra.empty()) {
        ctx.extra_context_tokens.push_back(extra);
      }
      const auto res = ph::AuditPasswordStrength(pw, ctx);
      std::cout << ToHex(SerializeAuditResult(res)) << "\n";
    } else if (op == "AUDIT_OVERSIZED") {
      size_t count = 0;
      in >> count;
      std::string huge;
      huge.reserve(count);
      const std::string_view pattern = "X9#kP2$mQ7!vL4@w";
      while (huge.size() < count) {
        huge.push_back(pattern[huge.size() % pattern.size()]);
      }
      const auto res = ph::AuditPasswordStrength(huge);
      std::cout << ToHex(SerializeAuditResult(res)) << "\n";
    } else if (op == "IS_COMMON") {
      std::string pw_hex;
      in >> pw_hex;
      std::cout << (ph::IsCommonBreachedPassword(FromHex(pw_hex)) ? 1 : 0)
                << "\n";
    } else if (op == "KEYED_TAG") {
      std::string key_hex;
      std::string pw_hex;
      in >> key_hex >> pw_hex;
      const ph::ReuseKey key = ParseKeyHex(key_hex);
      const ph::ReuseTag tag = ph::ComputeKeyedPasswordTag(FromHex(pw_hex), key);
      std::cout << ph::ReuseTagToHex(tag) << "\n";
    } else if (op == "EPHEMERAL_KEYS") {
      const ph::ReuseKey k1 = ph::GenerateEphemeralReuseKey();
      const ph::ReuseKey k2 = ph::GenerateEphemeralReuseKey();
      bool k1_nonzero = false;
      bool k2_nonzero = false;
      for (uint8_t b : k1) {
        if (b != 0) {
          k1_nonzero = true;
        }
      }
      for (uint8_t b : k2) {
        if (b != 0) {
          k2_nonzero = true;
        }
      }
      const bool distinct =
          !ph::ConstantTimeEquals(k1.data(), k2.data(), ph::kReuseKeySize);
      std::cout << (k1_nonzero ? 1 : 0) << " " << (k2_nonzero ? 1 : 0) << " "
                << (distinct ? 1 : 0) << "\n";
    } else if (op == "REUSE_SESSION") {
      std::string key_hex;
      size_t pair_count = 0;
      in >> key_hex >> pair_count;
      ph::PasswordReuseAuditor auditor(ParseKeyHex(key_hex));
      size_t added = 0;
      for (size_t i = 0; i < pair_count; ++i) {
        std::string site_hex;
        std::string pw_hex;
        in >> site_hex >> pw_hex;
        if (auditor.AddCredential(FromHex(site_hex), FromHex(pw_hex))) {
          ++added;
        }
      }
      const auto report = auditor.BuildReport();
      auditor.Reset();
      const bool after_reset_add =
          auditor.AddCredential("post-reset.invalid", "SomePass!123");
      std::ostringstream os;
      os << "{";
      os << "\"added\":" << added << ",";
      os << "\"after_reset_add\":" << (after_reset_add ? "true" : "false")
         << ",";
      os << "\"total_entries\":" << report.total_entries << ",";
      os << "\"unique_passwords\":" << report.unique_passwords << ",";
      os << "\"reused_group_count\":" << report.reused_group_count << ",";
      os << "\"affected_site_count\":" << report.affected_site_count << ",";
      os << "\"summary\":" << JsonEscape(report.summary) << ",";
      os << "\"groups\":[";
      for (size_t i = 0; i < report.reused_groups.size(); ++i) {
        if (i > 0) {
          os << ",";
        }
        const auto& g = report.reused_groups[i];
        os << "{\"group_id\":" << JsonEscape(g.group_id) << ",\"sites\":[";
        for (size_t j = 0; j < g.sites.size(); ++j) {
          if (j > 0) {
            os << ",";
          }
          os << JsonEscape(g.sites[j]);
        }
        os << "]}";
      }
      os << "]}";
      std::cout << ToHex(os.str()) << "\n";
    } else if (op == "REUSE_CAP_TEST") {
      ph::PasswordReuseAuditor auditor;
      size_t ok_count = 0;
      for (size_t i = 0; i < ph::kMaxReuseEntries + 5; ++i) {
        if (auditor.AddCredential("site-" + std::to_string(i) + ".invalid",
                                  "pw-" + std::to_string(i))) {
          ++ok_count;
        }
      }
      std::cout << ok_count << " " << ph::kMaxReuseEntries << "\n";
    } else if (op == "SHA1") {
      std::string data_hex;
      in >> data_hex;
      const std::string data = FromHex(data_hex);
      const ph::Sha1Digest d = ph::ComputeSha1Digest(data);
      std::cout << BytesToUpperHex(d.data(), d.size()) << "\n";
    } else if (op == "VALID_HIBP_URL") {
      std::string url_hex;
      in >> url_hex;
      std::cout << (ph::IsValidHibpRangeUrl(FromHex(url_hex)) ? 1 : 0) << "\n";
    } else if (op == "BUILD_RANGE") {
      std::string trig;
      int gesture = 0;
      int allow_auto = 0;
      std::string pw_hex;
      in >> trig >> gesture >> allow_auto >> pw_hex;
      ph::BreachCheckConsent consent;
      consent.trigger = ParseTrigger(trig);
      consent.user_gesture_confirmed = (gesture != 0);
      consent.allow_automatic = (allow_auto != 0);
      const auto res = ph::BuildRangeRequest(FromHex(pw_hex), consent);
      std::cout << ToHex(SerializeRangeRequest(res)) << "\n";
    } else if (op == "BUILD_RANGE_LEN") {
      size_t pw_len = 0;
      in >> pw_len;
      std::string pw(pw_len, 'A');
      ph::BreachCheckConsent consent;
      consent.trigger = ph::BreachCheckTrigger::kExplicitUserClick;
      consent.user_gesture_confirmed = true;
      const auto res = ph::BuildRangeRequest(pw, consent);
      std::cout << ToHex(SerializeRangeRequest(res)) << "\n";
    } else if (op == "EVAL_RANGE") {
      std::string trig;
      int gesture = 0;
      int allow_auto = 0;
      std::string pw_hex;
      std::string body_hex;
      in >> trig >> gesture >> allow_auto >> pw_hex >> body_hex;
      ph::BreachCheckConsent consent;
      consent.trigger = ParseTrigger(trig);
      consent.user_gesture_confirmed = (gesture != 0);
      consent.allow_automatic = (allow_auto != 0);
      const auto res =
          ph::EvaluateRangeResponse(FromHex(pw_hex), FromHex(body_hex), consent);
      std::cout << ToHex(SerializeBreachResult(res)) << "\n";
    } else if (op == "EVAL_RANGE_OVERSIZED") {
      size_t bytes = 0;
      in >> bytes;
      std::string huge(bytes, 'A');
      ph::BreachCheckConsent consent;
      consent.trigger = ph::BreachCheckTrigger::kExplicitUserClick;
      consent.user_gesture_confirmed = true;
      const auto res = ph::EvaluateRangeResponse("password", huge, consent);
      std::cout << ToHex(SerializeBreachResult(res)) << "\n";
    } else if (op == "EVAL_RANGE_TOO_MANY_LINES") {
      size_t line_count = 0;
      in >> line_count;
      std::string body;
      body.reserve(line_count * 40);
      for (size_t i = 0; i < line_count; ++i) {
        body.append("00000000000000000000000000000000001:0\r\n");
      }
      ph::BreachCheckConsent consent;
      consent.trigger = ph::BreachCheckTrigger::kExplicitUserClick;
      consent.user_gesture_confirmed = true;
      const auto res = ph::EvaluateRangeResponse("password", body, consent);
      std::cout << ToHex(SerializeBreachResult(res)) << "\n";
    } else if (op == "SESSION_LIFECYCLE") {
      std::string pw_hex;
      std::string body_hex;
      in >> pw_hex >> body_hex;
      const std::string pw = FromHex(pw_hex);
      const std::string body = FromHex(body_hex);

      ph::BreachCheckConsent good;
      good.trigger = ph::BreachCheckTrigger::kExplicitUserClick;
      good.user_gesture_confirmed = true;

      ph::BreachCheckConsent bad;
      bad.trigger = ph::BreachCheckTrigger::kAutomaticBackground;
      bad.user_gesture_confirmed = true;

      ph::ScopedBreachCheckSession session;
      ph::RangeRequest req;
      req.url = "stale-url";
      const ph::HibpError bad_err = session.Start(pw, bad, &req);
      const bool cleared_on_fail = req.url.empty() && !session.active();

      const ph::HibpError start_err = session.Start(pw, good, &req);
      const bool active_after_start = session.active();

      // Test move semantics scrub source session.
      ph::ScopedBreachCheckSession moved(std::move(session));
      const bool src_inactive_after_move = !session.active();
      const bool dst_active_after_move = moved.active();

      const ph::BreachCheckResult first = moved.Complete(body);
      const bool inactive_after_complete = !moved.active();
      const ph::BreachCheckResult second = moved.Complete(body);

      std::ostringstream os;
      os << "{";
      os << "\"bad_err\":" << JsonEscape(ph::HibpErrorToString(bad_err)) << ",";
      os << "\"cleared_on_fail\":" << (cleared_on_fail ? "true" : "false")
         << ",";
      os << "\"start_err\":" << JsonEscape(ph::HibpErrorToString(start_err))
         << ",";
      os << "\"url\":" << JsonEscape(req.url) << ",";
      os << "\"active_after_start\":"
         << (active_after_start ? "true" : "false") << ",";
      os << "\"src_inactive_after_move\":"
         << (src_inactive_after_move ? "true" : "false") << ",";
      os << "\"dst_active_after_move\":"
         << (dst_active_after_move ? "true" : "false") << ",";
      os << "\"inactive_after_complete\":"
         << (inactive_after_complete ? "true" : "false") << ",";
      os << "\"first\":" << SerializeBreachResult(first) << ",";
      os << "\"second\":" << SerializeBreachResult(second);
      os << "}";
      std::cout << ToHex(os.str()) << "\n";
    } else if (op == "CLEANSE_AND_CT_TEST") {
      std::string secret_hex;
      in >> secret_hex;
      std::string buf = FromHex(secret_hex);
      std::vector<uint8_t> raw(buf.begin(), buf.end());
      ph::CleanseMemory(raw.data(), raw.size());
      volatile uint8_t acc = 0;
      for (uint8_t b : raw) {
        acc = static_cast<uint8_t>(acc | b);
      }
      const bool mem_zeroed = (acc == 0);

      ph::CleanseString(&buf);
      const bool str_cleared = buf.empty();

      std::array<uint8_t, 35> a{};
      std::array<uint8_t, 35> b{};
      a.fill(0x5Au);
      b.fill(0x5Au);
      const bool ct_eq = ph::ConstantTimeEquals(a.data(), b.data(), a.size());
      b[0] ^= 0x01u;
      const bool ct_neq_first =
          !ph::ConstantTimeEquals(a.data(), b.data(), a.size());
      b[0] ^= 0x01u;
      b[17] ^= 0x80u;
      const bool ct_neq_mid =
          !ph::ConstantTimeEquals(a.data(), b.data(), a.size());
      b[17] ^= 0x80u;
      b[34] ^= 0x04u;
      const bool ct_neq_last =
          !ph::ConstantTimeEquals(a.data(), b.data(), a.size());

      std::cout << (mem_zeroed ? 1 : 0) << " " << (str_cleared ? 1 : 0) << " "
                << (ct_eq ? 1 : 0) << " " << (ct_neq_first ? 1 : 0) << " "
                << (ct_neq_mid ? 1 : 0) << " " << (ct_neq_last ? 1 : 0) << "\n";
    } else if (op == "CONSTANTS") {
      std::cout << (ph::kAllowAutomaticBreachChecks ? 1 : 0) << " "
                << ph::kHibpPrefixLength << " " << ph::kHibpSuffixLength << " "
                << ph::kMaxRangeResponseBytes << " "
                << ph::kMaxRangeResponseLines << "\n";
    } else {
      std::cerr << "Unknown op: " << op << "\n";
      return 2;
    }
  }
  return 0;
}
