// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Passkey / Windows
// Hello & Password-Manager Health Diagnostics engine:
//   - components/boring/password_hygiene/passkey_diagnostics.cc
// See boring-core/tools/tests/test_passkey_diagnostics.py.

#include <cstddef>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/password_hygiene/passkey_diagnostics.h"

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

ph::PasskeyPlatformSupport ParsePlatformState(std::string_view name) {
  if (name == "available") {
    return ph::PasskeyPlatformSupport::kAvailable;
  }
  if (name == "not_configured") {
    return ph::PasskeyPlatformSupport::kNotConfigured;
  }
  if (name == "dll_unavailable") {
    return ph::PasskeyPlatformSupport::kDllUnavailable;
  }
  if (name == "api_unavailable") {
    return ph::PasskeyPlatformSupport::kApiUnavailable;
  }
  if (name == "probe_failed") {
    return ph::PasskeyPlatformSupport::kProbeFailed;
  }
  if (name == "unsupported_platform") {
    return ph::PasskeyPlatformSupport::kUnsupportedPlatform;
  }
  return ph::PasskeyPlatformSupport::kUnknown;
}

std::string SerializeProbe(const ph::PlatformAuthenticatorProbe& p) {
  std::ostringstream os;
  os << "{";
  os << "\"state\":" << JsonEscape(ph::PasskeyPlatformSupportToString(p.state))
     << ",";
  os << "\"webauthn_dll_loaded\":"
     << (p.webauthn_dll_loaded ? "true" : "false") << ",";
  os << "\"user_verifying_available\":"
     << (p.user_verifying_available ? "true" : "false") << ",";
  os << "\"webauthn_api_version\":" << p.webauthn_api_version << ",";
  os << "\"status_code\":" << p.status_code;
  os << "}";
  return os.str();
}

std::string SerializeReport(const ph::PasskeyDiagnosticsReport& r) {
  std::ostringstream os;
  os << "{";
  os << "\"overall_status\":"
     << JsonEscape(ph::HealthSeverityToString(r.overall_status)) << ",";
  os << "\"passkeys_ready\":" << (r.passkeys_ready ? "true" : "false") << ",";
  os << "\"platform_authenticator_ready\":"
     << (r.platform_authenticator_ready ? "true" : "false") << ",";
  os << "\"has_active_external_manager\":"
     << (r.has_active_external_manager ? "true" : "false") << ",";
  os << "\"has_conflicting_managers\":"
     << (r.has_conflicting_managers ? "true" : "false") << ",";
  os << "\"has_native_host_issue\":"
     << (r.has_native_host_issue ? "true" : "false") << ",";
  os << "\"active_external_manager_count\":" << r.active_external_manager_count
     << ",";
  os << "\"webauthn_api_version\":" << r.webauthn_api_version << ",";
  os << "\"summary\":" << JsonEscape(r.summary) << ",";
  os << "\"managers\":[";
  for (size_t i = 0; i < r.managers.size(); ++i) {
    if (i > 0) {
      os << ",";
    }
    const auto& m = r.managers[i];
    os << "{";
    os << "\"manager\":"
       << JsonEscape(ph::KnownPasswordManagerToString(m.manager)) << ",";
    os << "\"extension_id\":" << JsonEscape(m.extension_id) << ",";
    os << "\"display_name\":" << JsonEscape(m.display_name) << ",";
    os << "\"enabled\":" << (m.enabled ? "true" : "false") << ",";
    os << "\"supports_passkeys\":" << (m.supports_passkeys ? "true" : "false")
       << ",";
    os << "\"native_host_requirement\":"
       << JsonEscape(
              ph::NativeHostRequirementToString(m.native_host_requirement))
       << ",";
    os << "\"expected_native_host\":" << JsonEscape(m.expected_native_host)
       << ",";
    os << "\"native_host_state\":"
       << JsonEscape(ph::NativeHostStateToString(m.native_host_state)) << ",";
    os << "\"ready\":" << (m.ready ? "true" : "false");
    os << "}";
  }
  os << "],";
  os << "\"checks\":[";
  for (size_t i = 0; i < r.checks.size(); ++i) {
    if (i > 0) {
      os << ",";
    }
    const auto& c = r.checks[i];
    os << "{";
    os << "\"code\":" << JsonEscape(ph::HealthCheckCodeToString(c.code)) << ",";
    os << "\"severity\":" << JsonEscape(ph::HealthSeverityToString(c.severity))
       << ",";
    os << "\"title\":" << JsonEscape(c.title) << ",";
    os << "\"detail\":" << JsonEscape(c.detail) << ",";
    os << "\"action\":" << JsonEscape(c.action);
    os << "}";
  }
  os << "]}";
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

    if (op == "CATALOG") {
      std::ostringstream os;
      os << "[";
      const auto catalog = ph::KnownPasswordManagers();
      for (size_t i = 0; i < catalog.size(); ++i) {
        if (i > 0) {
          os << ",";
        }
        const auto& s = catalog[i];
        os << "{";
        os << "\"id\":" << JsonEscape(ph::KnownPasswordManagerToString(s.id))
           << ",";
        os << "\"extension_id\":" << JsonEscape(s.extension_id) << ",";
        os << "\"display_name\":" << JsonEscape(s.display_name) << ",";
        os << "\"native_host_requirement\":"
           << JsonEscape(
                  ph::NativeHostRequirementToString(s.native_host_requirement))
           << ",";
        os << "\"native_host_name\":" << JsonEscape(s.native_host_name) << ",";
        os << "\"supports_passkeys\":"
           << (s.supports_passkeys ? "true" : "false");
        os << "}";
      }
      os << "]";
      std::cout << ToHex(os.str()) << "\n";
    } else if (op == "FIND") {
      std::string ext_hex;
      in >> ext_hex;
      const auto* spec = ph::FindKnownPasswordManager(FromHex(ext_hex));
      if (!spec) {
        std::cout << "NONE\n";
      } else {
        std::cout << "FOUND " << ph::KnownPasswordManagerToString(spec->id)
                  << "\n";
      }
    } else if (op == "PROBE_LOCAL") {
      const auto probe = ph::ProbePlatformAuthenticator();
      std::cout << ToHex(SerializeProbe(probe)) << "\n";
    } else if (op == "EVAL") {
      ph::PasskeyDiagnosticsInput input;
      std::string state_name;
      int dll_loaded = 0;
      int uvpa_avail = 0;
      uint32_t api_ver = 0;
      uint32_t status_code = 0;
      int webauthn_enabled = 1;
      int builtin_save = 1;
      int builtin_autofill = 1;
      size_t ext_count = 0;
      in >> state_name >> dll_loaded >> uvpa_avail >> api_ver >> status_code >>
          webauthn_enabled >> builtin_save >> builtin_autofill >> ext_count;

      input.platform_authenticator.state = ParsePlatformState(state_name);
      input.platform_authenticator.webauthn_dll_loaded = dll_loaded != 0;
      input.platform_authenticator.user_verifying_available = uvpa_avail != 0;
      input.platform_authenticator.webauthn_api_version = api_ver;
      input.platform_authenticator.status_code = status_code;
      input.webauthn_enabled = webauthn_enabled != 0;
      input.builtin_password_saving_enabled = builtin_save != 0;
      input.builtin_password_autofill_enabled = builtin_autofill != 0;

      input.extensions.reserve(ext_count);
      for (size_t i = 0; i < ext_count; ++i) {
        std::string id_hex, name_hex;
        int enabled = 1;
        in >> id_hex >> name_hex >> enabled;
        input.extensions.push_back(
            {FromHex(id_hex), FromHex(name_hex), enabled != 0});
      }

      size_t host_count = 0;
      in >> host_count;
      input.native_hosts.reserve(host_count);
      for (size_t i = 0; i < host_count; ++i) {
        std::string hname_hex;
        int manifest_ok = 1;
        int exe_ok = 1;
        int allowed = 1;
        size_t orig_count = 0;
        in >> hname_hex >> manifest_ok >> exe_ok >> allowed >> orig_count;
        ph::NativeHostInput h;
        h.name = FromHex(hname_hex);
        h.manifest_valid = manifest_ok != 0;
        h.executable_present = exe_ok != 0;
        h.allowed_by_browser = allowed != 0;
        h.allowed_extension_ids.reserve(orig_count);
        for (size_t j = 0; j < orig_count; ++j) {
          std::string orig_hex;
          in >> orig_hex;
          h.allowed_extension_ids.push_back(FromHex(orig_hex));
        }
        input.native_hosts.push_back(std::move(h));
      }

      const auto report = ph::EvaluatePasskeyAndManagerHealth(input);
      std::cout << ToHex(SerializeReport(report)) << "\n";
    } else if (op == "BOUNDS_TEST") {
      ph::PasskeyDiagnosticsInput input;
      input.platform_authenticator.state =
          ph::PasskeyPlatformSupport::kAvailable;
      input.platform_authenticator.webauthn_dll_loaded = true;
      input.platform_authenticator.user_verifying_available = true;
      input.platform_authenticator.webauthn_api_version = 6;
      input.builtin_password_saving_enabled = false;
      input.builtin_password_autofill_enabled = false;
      for (size_t i = 0; i < 300; ++i) {
        input.extensions.push_back(
            {"aaaaaaaaaaaaaaaaaaaaaaaaaaaa" + std::to_string(1000 + i),
             "Filler", true});
      }
      // Put KeePassXC within the inspected cap, plus 150 native hosts.
      input.extensions[10] = {std::string(ph::kKeePassXCExtensionId),
                              "KeePassXC-Browser", true};
      for (size_t i = 0; i < 150; ++i) {
        input.native_hosts.push_back({"com.filler.host_" + std::to_string(i),
                                      true, true, true, {}});
      }
      input.native_hosts[5] = {std::string(ph::kKeePassXCNativeHostName), true,
                               true, true,
                               {std::string(ph::kKeePassXCExtensionId)}};
      const auto report = ph::EvaluatePasskeyAndManagerHealth(input);
      std::cout << ToHex(SerializeReport(report)) << "\n";
    } else {
      std::cerr << "Unknown op: " << op << "\n";
      return 2;
    }
  }
  return 0;
}
