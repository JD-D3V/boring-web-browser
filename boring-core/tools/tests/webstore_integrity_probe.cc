// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Web Store integrity
// hardening module (`components/boring/webstore/webstore_integrity.cc`).
// See boring-core/tools/tests/test_webstore_integrity.py.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/webstore/webstore_integrity.h"

namespace ws = boring::webstore;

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

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('"');
  for (unsigned char c : s) {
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
        if (c < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out.append(buf);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

void EmitHexLine(std::string_view json) {
  std::cout << ToHex(json) << "\n";
}

void AppendStringArrayJson(std::ostringstream* js,
                           const std::vector<std::string>& items) {
  *js << "[";
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      *js << ",";
    }
    *js << JsonEscape(items[i]);
  }
  *js << "]";
}

void AppendBackoffJson(std::ostringstream* js,
                       const ws::UpdateBackoffDiagnostic& b) {
  *js << "{\"state\":" << JsonEscape(ws::UpdateBackoffStateToString(b.state))
      << ",\"consecutive_failures\":" << b.consecutive_failures
      << ",\"next_retry_delay_seconds\":" << b.next_retry_delay_seconds
      << ",\"next_allowed_at_unix_seconds\":" << b.next_allowed_at_unix_seconds
      << ",\"remaining_wait_seconds\":" << b.remaining_wait_seconds
      << ",\"retry_allowed_now\":" << (b.retry_allowed_now ? "true" : "false")
      << ",\"capped_at_max\":" << (b.capped_at_max ? "true" : "false")
      << ",\"diagnostic_summary\":" << JsonEscape(b.diagnostic_summary) << "}";
}

void EmitFileResult(const ws::FileIntegrityResult& res) {
  std::ostringstream js;
  js << "{\"ok\":" << (res.ok ? "true" : "false")
     << ",\"status\":" << JsonEscape(ws::FileVerifyStatusToString(res.status))
     << ",\"actual_sha256_hex\":" << JsonEscape(res.actual_sha256_hex)
     << ",\"bytes_read\":" << res.bytes_read
     << ",\"detail\":" << JsonEscape(res.detail) << "}";
  EmitHexLine(js.str());
}

void EmitAuditResult(const ws::BundledHelperAuditResult& res) {
  std::ostringstream js;
  js << "{\"ok\":" << (res.ok ? "true" : "false")
     << ",\"observed_version\":" << JsonEscape(res.observed_version)
     << ",\"derived_extension_id\":" << JsonEscape(res.derived_extension_id)
     << ",\"observed_check_interval_minutes\":";
  if (res.observed_check_interval_minutes.has_value()) {
    js << *res.observed_check_interval_minutes;
  } else {
    js << "null";
  }
  js << ",\"verified_file_count\":" << res.verified_file_count
     << ",\"summary\":" << JsonEscape(res.summary) << ",\"findings\":[";
  for (size_t i = 0; i < res.findings.size(); ++i) {
    if (i > 0) {
      js << ",";
    }
    js << "{\"code\":"
       << JsonEscape(ws::BundledAuditFindingCodeToString(res.findings[i].code))
       << ",\"field\":" << JsonEscape(res.findings[i].field)
       << ",\"detail\":" << JsonEscape(res.findings[i].detail) << "}";
  }
  js << "]}";
  EmitHexLine(js.str());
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

    if (op == "SHA256") {
      std::string data_hex;
      in >> data_hex;
      std::cout << ws::ComputeSha256Hex(FromHex(data_hex)) << "\n";
    } else if (op == "CONST_EQ") {
      std::string a_hex;
      std::string b_hex;
      in >> a_hex >> b_hex;
      std::cout << (ws::ConstantTimeEquals(FromHex(a_hex), FromHex(b_hex)) ? "1"
                                                                           : "0")
                << "\n";
    } else if (op == "VERIFY_BYTES") {
      std::string data_hex;
      std::string expected_hex;
      in >> data_hex >> expected_hex;
      EmitFileResult(
          ws::VerifyBytesSha256(FromHex(data_hex), FromHex(expected_hex)));
    } else if (op == "VERIFY_FILE") {
      std::string path_hex;
      std::string expected_hex;
      uint64_t max_bytes = ws::kMaxBundledHelperFileBytes;
      in >> path_hex >> expected_hex >> max_bytes;
      EmitFileResult(ws::VerifyFileSha256(FromHex(path_hex),
                                          FromHex(expected_hex), max_bytes));
    } else if (op == "IS_VALID_ID") {
      std::string id_hex;
      in >> id_hex;
      std::cout << (ws::IsValidCrxExtensionId(FromHex(id_hex)) ? "1" : "0")
                << "\n";
    } else if (op == "DERIVE_ID") {
      std::string key_hex;
      in >> key_hex;
      const std::string derived =
          ws::DeriveExtensionIdFromPublicKey(FromHex(key_hex));
      std::cout << (derived.empty() ? "-" : derived) << "\n";
    } else if (op == "PARSE_VER") {
      std::string ver_hex;
      in >> ver_hex;
      ws::ExtensionVersion parsed;
      if (!ws::ParseExtensionVersion(FromHex(ver_hex), &parsed)) {
        std::cout << "0\n";
      } else {
        std::cout << "1 " << parsed.parts[0] << " " << parsed.parts[1] << " "
                  << parsed.parts[2] << " " << parsed.parts[3] << " "
                  << parsed.component_count << "\n";
      }
    } else if (op == "CMP_VER") {
      std::string a_hex;
      std::string b_hex;
      in >> a_hex >> b_hex;
      const std::string a_str = FromHex(a_hex);
      const std::string b_str = FromHex(b_hex);
      ws::ExtensionVersion a;
      ws::ExtensionVersion b;
      const bool upg = ws::IsStrictVersionUpgrade(a_str, b_str);
      if (!ws::ParseExtensionVersion(a_str, &a) ||
          !ws::ParseExtensionVersion(b_str, &b)) {
        std::cout << "invalid " << (upg ? "1" : "0") << "\n";
      } else {
        std::cout << ws::CompareExtensionVersions(a, b) << " "
                  << (upg ? "1" : "0") << "\n";
      }
    } else if (op == "EXTRACT_INTERVAL") {
      std::string js_hex;
      in >> js_hex;
      const std::optional<int> minutes =
          ws::ExtractBundledUpdateIntervalMinutes(FromHex(js_hex));
      if (minutes.has_value()) {
        std::cout << *minutes << "\n";
      } else {
        std::cout << "none\n";
      }
    } else if (op == "VALIDATE_URL") {
      std::string url_hex;
      std::string exp_id_hex;
      in >> url_hex >> exp_id_hex;
      const auto res =
          ws::ValidateCwsUpdateUrl(FromHex(url_hex), FromHex(exp_id_hex));
      std::ostringstream js;
      js << "{\"valid\":" << (res.valid ? "true" : "false")
         << ",\"reason\":"
         << JsonEscape(ws::UpdateUrlReasonToString(res.reason))
         << ",\"normalized_host\":" << JsonEscape(res.normalized_host)
         << ",\"normalized_path\":" << JsonEscape(res.normalized_path)
         << ",\"detail\":" << JsonEscape(res.detail) << "}";
      EmitHexLine(js.str());
    } else if (op == "BACKOFF") {
      uint32_t failures = 0;
      int64_t last_ts = 0;
      int64_t now_ts = 0;
      ws::UpdateBackoffPolicy pol;
      std::string seed_hex;
      in >> failures >> last_ts >> now_ts >> pol.base_delay_seconds >>
          pol.max_delay_seconds >> pol.max_exponent >> pol.degraded_threshold >>
          pol.jitter_percent >> seed_hex;
      const auto diag = ws::ComputeUpdateBackoff(failures, last_ts, now_ts, pol,
                                                 FromHex(seed_hex));
      std::ostringstream js;
      AppendBackoffJson(&js, diag);
      EmitHexLine(js.str());
    } else if (op == "VALIDATE_UPDATE") {
      ws::ExtensionUpdateRequest req;
      std::string id_hex;
      std::string url_hex;
      std::string cur_hex;
      std::string cand_hex;
      int allow_init = 0;
      size_t redir_count = 0;
      in >> id_hex >> url_hex >> cur_hex >> cand_hex >> allow_init >>
          req.consecutive_failures >> req.last_failure_unix_seconds >>
          req.now_unix_seconds >> redir_count;
      req.extension_id = FromHex(id_hex);
      req.update_url = FromHex(url_hex);
      req.current_version = FromHex(cur_hex);
      req.candidate_version = FromHex(cand_hex);
      req.allow_initial_install = (allow_init != 0);
      for (size_t i = 0; i < redir_count; ++i) {
        std::string hop_hex;
        in >> hop_hex;
        req.redirect_urls.push_back(FromHex(hop_hex));
      }
      const auto res = ws::ValidateExtensionUpdateRequest(req);
      std::ostringstream js;
      js << "{\"allowed\":" << (res.allowed ? "true" : "false")
         << ",\"reason\":"
         << JsonEscape(ws::UpdateValidationReasonToString(res.reason))
         << ",\"primary_url_reason\":"
         << JsonEscape(ws::UpdateUrlReasonToString(res.primary_url.reason))
         << ",\"rejected_redirect_index\":";
      if (res.rejected_redirect_index.has_value()) {
        js << *res.rejected_redirect_index;
      } else {
        js << "null";
      }
      js << ",\"detail\":" << JsonEscape(res.detail) << ",\"backoff\":";
      AppendBackoffJson(&js, res.backoff);
      js << "}";
      EmitHexLine(js.str());
    } else if (op == "AUDIT_HELPER") {
      ws::BundledHelperAuditInput input;
      ws::BundledHelperAuditOptions opts;
      std::string manifest_hex;
      std::string util_js_hex;
      std::string interval_tok;
      std::string root_hex;
      std::string exp_ver_hex;
      std::string exp_key_hex;
      std::string exp_id_hex;
      int req_int = 1;
      int ver_key = 1;
      size_t hash_count = 0;
      in >> manifest_hex >> util_js_hex >> interval_tok >> root_hex >>
          exp_ver_hex >> exp_key_hex >> exp_id_hex >>
          opts.min_check_interval_minutes >> req_int >> ver_key >> hash_count;
      input.manifest_json = FromHex(manifest_hex);
      input.util_js_source = FromHex(util_js_hex);
      if (interval_tok != "none") {
        input.check_interval_minutes = std::stoi(interval_tok);
      }
      input.helper_root_dir = FromHex(root_hex);
      if (exp_ver_hex != "DEFAULT") {
        opts.expected_version = FromHex(exp_ver_hex);
      }
      if (exp_key_hex != "DEFAULT") {
        opts.expected_public_key = FromHex(exp_key_hex);
      }
      if (exp_id_hex != "DEFAULT") {
        opts.expected_extension_id = FromHex(exp_id_hex);
      }
      opts.require_check_interval = (req_int != 0);
      opts.verify_key_and_id = (ver_key != 0);
      for (size_t i = 0; i < hash_count; ++i) {
        std::string rel_hex;
        std::string sha_hex;
        in >> rel_hex >> sha_hex;
        input.expected_file_hashes.push_back(
            ws::ExpectedFileHash{FromHex(rel_hex), FromHex(sha_hex)});
      }
      size_t mem_count = 0;
      in >> mem_count;
      for (size_t i = 0; i < mem_count; ++i) {
        std::string rel_hex;
        std::string body_hex;
        in >> rel_hex >> body_hex;
        input.in_memory_files.push_back(
            ws::InMemoryHelperFile{FromHex(rel_hex), FromHex(body_hex)});
      }
      EmitAuditResult(ws::AuditBundledHelperManifest(input, opts));
    } else if (op == "AUDIT_OVERSIZED") {
      size_t byte_len = 0;
      in >> byte_len;
      ws::BundledHelperAuditInput input;
      input.manifest_json.assign(byte_len, ' ');
      input.check_interval_minutes = 300;
      EmitAuditResult(ws::AuditBundledHelperManifest(input));
    } else if (op == "AUDIT_DEEP_JSON") {
      size_t depth = 0;
      in >> depth;
      ws::BundledHelperAuditInput input;
      input.manifest_json = "{\"a\":";
      for (size_t i = 0; i < depth; ++i) {
        input.manifest_json.push_back('[');
      }
      input.manifest_json.push_back('0');
      for (size_t i = 0; i < depth; ++i) {
        input.manifest_json.push_back(']');
      }
      input.manifest_json.push_back('}');
      input.check_interval_minutes = 300;
      EmitAuditResult(ws::AuditBundledHelperManifest(input));
    } else if (op == "ESCALATION") {
      ws::PermissionEscalationRequest req;
      std::string id_hex;
      std::string name_hex;
      size_t n_old_p = 0;
      size_t n_old_h = 0;
      size_t n_new_p = 0;
      size_t n_new_h = 0;
      in >> id_hex >> name_hex >> n_old_p;
      req.extension_id = FromHex(id_hex);
      req.extension_name = FromHex(name_hex);
      for (size_t i = 0; i < n_old_p; ++i) {
        std::string tok;
        in >> tok;
        req.old_manifest.permissions.push_back(FromHex(tok));
      }
      in >> n_old_h;
      for (size_t i = 0; i < n_old_h; ++i) {
        std::string tok;
        in >> tok;
        req.old_manifest.host_permissions.push_back(FromHex(tok));
      }
      in >> n_new_p;
      for (size_t i = 0; i < n_new_p; ++i) {
        std::string tok;
        in >> tok;
        req.new_manifest.permissions.push_back(FromHex(tok));
      }
      in >> n_new_h;
      for (size_t i = 0; i < n_new_h; ++i) {
        std::string tok;
        in >> tok;
        req.new_manifest.host_permissions.push_back(FromHex(tok));
      }
      const auto rep = ws::AnalyzePermissionEscalation(req);
      std::ostringstream js;
      js << "{\"has_high_risk_escalation\":"
         << (rep.has_high_risk_escalation ? "true" : "false")
         << ",\"block_silent_update\":"
         << (rep.block_silent_update ? "true" : "false")
         << ",\"max_risk\":"
         << JsonEscape(ws::PermissionRiskLevelToString(rep.max_risk))
         << ",\"user_summary\":" << JsonEscape(rep.user_summary)
         << ",\"newly_added_permissions\":";
      AppendStringArrayJson(&js, rep.newly_added_permissions);
      js << ",\"newly_added_host_permissions\":";
      AppendStringArrayJson(&js, rep.newly_added_host_permissions);
      js << ",\"removed_permissions\":";
      AppendStringArrayJson(&js, rep.removed_permissions);
      js << ",\"removed_host_permissions\":";
      AppendStringArrayJson(&js, rep.removed_host_permissions);
      js << ",\"findings\":[";
      for (size_t i = 0; i < rep.findings.size(); ++i) {
        if (i > 0) {
          js << ",";
        }
        js << "{\"capability\":" << JsonEscape(rep.findings[i].capability)
           << ",\"category\":" << JsonEscape(rep.findings[i].category)
           << ",\"risk\":"
           << JsonEscape(ws::PermissionRiskLevelToString(rep.findings[i].risk))
           << ",\"user_warning\":" << JsonEscape(rep.findings[i].user_warning)
           << "}";
      }
      js << "]}";
      EmitHexLine(js.str());
    } else {
      std::cerr << "Unknown op: " << op << "\n";
      return 2;
    }
  }
  return 0;
}
