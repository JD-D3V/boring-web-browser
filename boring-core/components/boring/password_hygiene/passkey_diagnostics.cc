// Copyright 2026 boring. BSD style license.

#include "components/boring/password_hygiene/passkey_diagnostics.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace boring::password_hygiene {

namespace {

inline constexpr std::array<KnownPasswordManagerSpec, 4> kKnownManagers = {{
    {
        KnownPasswordManagerId::kBitwarden,
        kBitwardenExtensionId,
        "Bitwarden",
        NativeHostRequirement::kOptional,
        kBitwardenNativeHostName,
        /*supports_passkeys=*/true,
    },
    {
        KnownPasswordManagerId::kOnePassword,
        kOnePasswordExtensionId,
        "1Password",
        NativeHostRequirement::kOptional,
        kOnePasswordNativeHostName,
        /*supports_passkeys=*/true,
    },
    {
        KnownPasswordManagerId::kKeePassXC,
        kKeePassXCExtensionId,
        "KeePassXC-Browser",
        NativeHostRequirement::kRequired,
        kKeePassXCNativeHostName,
        /*supports_passkeys=*/true,
    },
    {
        KnownPasswordManagerId::kProtonPass,
        kProtonPassExtensionId,
        "Proton Pass",
        NativeHostRequirement::kNone,
        "",
        /*supports_passkeys=*/true,
    },
}};

std::string NormalizeAsciiToken(std::string_view raw) {
  size_t start = 0;
  size_t end = raw.size();
  while (start < end &&
         (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' ||
          raw[start] == '\n')) {
    ++start;
  }
  while (end > start &&
         (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' ||
          raw[end - 1] == '\n')) {
    --end;
  }
  std::string out;
  out.reserve(end - start);
  for (size_t i = start; i < end; ++i) {
    char c = raw[i];
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
    out.push_back(c);
  }
  return out;
}

std::string FormatNameList(const std::vector<std::string>& names) {
  if (names.empty()) {
    return std::string();
  }
  if (names.size() == 1) {
    return names[0];
  }
  if (names.size() == 2) {
    return names[0] + " and " + names[1];
  }
  std::string out;
  for (size_t i = 0; i < names.size(); ++i) {
    if (i > 0) {
      out.append(i + 1 == names.size() ? ", and " : ", ");
    }
    out.append(names[i]);
  }
  return out;
}

HealthSeverity MaxSeverity(HealthSeverity a, HealthSeverity b) {
  return static_cast<int>(a) >= static_cast<int>(b) ? a : b;
}

int NativeHostStateRank(NativeHostState state) {
  switch (state) {
    case NativeHostState::kReady:
      return 4;
    case NativeHostState::kBlockedByAllowlist:
      return 3;
    case NativeHostState::kManifestInvalid:
      return 2;
    case NativeHostState::kMissing:
      return 1;
    case NativeHostState::kNotApplicable:
      return 0;
  }
  return 0;
}

bool HostAuthorizesExtension(const NativeHostInput& host,
                             std::string_view extension_id) {
  const size_t limit =
      std::min(host.allowed_extension_ids.size(), kMaxNativeHostAllowedOrigins);
  for (size_t i = 0; i < limit; ++i) {
    if (NormalizeAsciiToken(host.allowed_extension_ids[i]) == extension_id) {
      return true;
    }
  }
  return false;
}

NativeHostState EvaluateSingleHostEntry(const NativeHostInput& host,
                                        std::string_view extension_id) {
  if (!host.manifest_valid || !host.executable_present ||
      !HostAuthorizesExtension(host, extension_id)) {
    return NativeHostState::kManifestInvalid;
  }
  if (!host.allowed_by_browser) {
    return NativeHostState::kBlockedByAllowlist;
  }
  return NativeHostState::kReady;
}

NativeHostState EvaluateNativeHostForManager(
    const std::map<std::string, std::vector<const NativeHostInput*>>& host_map,
    const KnownPasswordManagerSpec& spec) {
  if (spec.native_host_requirement == NativeHostRequirement::kNone ||
      spec.native_host_name.empty()) {
    return NativeHostState::kNotApplicable;
  }
  const auto it = host_map.find(std::string(spec.native_host_name));
  if (it == host_map.end() || it->second.empty()) {
    return spec.native_host_requirement == NativeHostRequirement::kRequired
               ? NativeHostState::kMissing
               : NativeHostState::kNotApplicable;
  }
  NativeHostState best = NativeHostState::kMissing;
  for (const NativeHostInput* host : it->second) {
    const NativeHostState st =
        EvaluateSingleHostEntry(*host, spec.extension_id);
    if (NativeHostStateRank(st) > NativeHostStateRank(best)) {
      best = st;
    }
  }
  return best;
}

#if defined(_WIN32)
class ScopedHModule {
 public:
  explicit ScopedHModule(HMODULE handle) : handle_(handle) {}
  ScopedHModule(const ScopedHModule&) = delete;
  ScopedHModule& operator=(const ScopedHModule&) = delete;
  ~ScopedHModule() {
    if (handle_) {
      ::FreeLibrary(handle_);
    }
  }

  HMODULE get() const { return handle_; }
  explicit operator bool() const { return handle_ != nullptr; }

 private:
  HMODULE handle_ = nullptr;
};

template <typename FnPtr>
bool LoadProcAddress(HMODULE module, const char* symbol_name, FnPtr* out_fn) {
  *out_fn = nullptr;
  FARPROC raw = ::GetProcAddress(module, symbol_name);
  if (!raw) {
    return false;
  }
  static_assert(sizeof(FnPtr) == sizeof(FARPROC),
                "Function pointer size mismatch");
  std::memcpy(out_fn, &raw, sizeof(FnPtr));
  return *out_fn != nullptr;
}
#endif

}  // namespace

bool PasskeyDiagnosticsReport::HasCheck(HealthCheckCode code) const {
  for (const HealthCheckItem& item : checks) {
    if (item.code == code) {
      return true;
    }
  }
  return false;
}

std::span<const KnownPasswordManagerSpec> KnownPasswordManagers() {
  return kKnownManagers;
}

const KnownPasswordManagerSpec* FindKnownPasswordManager(
    std::string_view extension_id) {
  const std::string normalized = NormalizeAsciiToken(extension_id);
  for (const KnownPasswordManagerSpec& spec : kKnownManagers) {
    if (normalized == spec.extension_id) {
      return &spec;
    }
  }
  return nullptr;
}

PlatformAuthenticatorProbe ProbePlatformAuthenticator() {
  PlatformAuthenticatorProbe out;
#if defined(_WIN32)
  // Restrict DLL resolution strictly to System32 to prevent search-order
  // hijacking. Never prompts the user or reads any stored credentials.
  ScopedHModule webauthn(::LoadLibraryExW(L"webauthn.dll", nullptr,
                                          LOAD_LIBRARY_SEARCH_SYSTEM32));
  if (!webauthn) {
    out.state = PasskeyPlatformSupport::kDllUnavailable;
    out.webauthn_dll_loaded = false;
    out.user_verifying_available = false;
    out.status_code = static_cast<uint32_t>(::GetLastError());
    return out;
  }
  out.webauthn_dll_loaded = true;

  using GetApiVersionFn = DWORD(WINAPI*)();
  GetApiVersionFn get_api_version = nullptr;
  if (LoadProcAddress(webauthn.get(), "WebAuthNGetApiVersionNumber",
                      &get_api_version)) {
    out.webauthn_api_version = static_cast<uint32_t>(get_api_version());
  }

  using IsUvpaAvailableFn = HRESULT(WINAPI*)(BOOL*);
  IsUvpaAvailableFn is_uvpa_available = nullptr;
  if (!LoadProcAddress(
          webauthn.get(),
          "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable",
          &is_uvpa_available)) {
    out.state = PasskeyPlatformSupport::kApiUnavailable;
    out.user_verifying_available = false;
    out.status_code = static_cast<uint32_t>(::GetLastError());
    return out;
  }

  BOOL available = FALSE;
  const HRESULT hr = is_uvpa_available(&available);
  out.status_code = static_cast<uint32_t>(hr);
  if (FAILED(hr)) {
    out.state = PasskeyPlatformSupport::kProbeFailed;
    out.user_verifying_available = false;
    return out;
  }

  out.user_verifying_available = (available != FALSE);
  out.state = out.user_verifying_available
                  ? PasskeyPlatformSupport::kAvailable
                  : PasskeyPlatformSupport::kNotConfigured;
  return out;
#else
  out.state = PasskeyPlatformSupport::kUnsupportedPlatform;
  out.webauthn_dll_loaded = false;
  out.user_verifying_available = false;
  return out;
#endif
}

PasskeyDiagnosticsReport EvaluatePasskeyAndManagerHealth(
    const PasskeyDiagnosticsInput& input) {
  PasskeyDiagnosticsReport report;
  report.webauthn_api_version = input.platform_authenticator.webauthn_api_version;

  // 1. Index installed known password-manager extensions (bounded & deduped).
  std::map<std::string, bool> installed_enabled;
  const size_t ext_limit =
      std::min(input.extensions.size(), kMaxInspectedExtensions);
  for (size_t i = 0; i < ext_limit; ++i) {
    const InstalledExtensionInput& ext = input.extensions[i];
    const std::string norm_id = NormalizeAsciiToken(ext.id);
    if (norm_id.empty()) {
      continue;
    }
    const KnownPasswordManagerSpec* spec = FindKnownPasswordManager(norm_id);
    if (!spec) {
      continue;
    }
    auto it = installed_enabled.find(norm_id);
    if (it == installed_enabled.end()) {
      installed_enabled.emplace(norm_id, ext.enabled);
    } else if (ext.enabled) {
      it->second = true;
    }
  }

  // 2. Index registered native messaging hosts by normalized name (bounded).
  std::map<std::string, std::vector<const NativeHostInput*>> host_map;
  const size_t host_limit =
      std::min(input.native_hosts.size(), kMaxInspectedNativeHosts);
  for (size_t i = 0; i < host_limit; ++i) {
    const NativeHostInput& host = input.native_hosts[i];
    const std::string norm_name = NormalizeAsciiToken(host.name);
    if (norm_name.empty()) {
      continue;
    }
    host_map[norm_name].push_back(&host);
  }

  // 3. Evaluate each installed known manager in stable catalog order.
  std::vector<std::string> active_manager_names;
  std::vector<std::string> disabled_manager_names;
  bool has_ready_passkey_external_manager = false;
  std::vector<HealthCheckItem> manager_checks;

  for (const KnownPasswordManagerSpec& spec : kKnownManagers) {
    const auto it = installed_enabled.find(std::string(spec.extension_id));
    if (it == installed_enabled.end()) {
      continue;
    }

    PasswordManagerStatus st;
    st.manager = spec.id;
    st.extension_id = std::string(spec.extension_id);
    st.display_name = std::string(spec.display_name);
    st.enabled = it->second;
    st.supports_passkeys = spec.supports_passkeys;
    st.native_host_requirement = spec.native_host_requirement;
    st.expected_native_host = std::string(spec.native_host_name);

    if (!st.enabled) {
      st.native_host_state = NativeHostState::kNotApplicable;
      st.ready = false;
      disabled_manager_names.push_back(st.display_name);
      report.managers.push_back(std::move(st));
      continue;
    }

    active_manager_names.push_back(st.display_name);
    st.native_host_state = EvaluateNativeHostForManager(host_map, spec);

    if (spec.native_host_requirement == NativeHostRequirement::kRequired) {
      if (st.native_host_state == NativeHostState::kReady) {
        st.ready = true;
      } else {
        st.ready = false;
        report.has_native_host_issue = true;
        if (st.native_host_state == NativeHostState::kMissing) {
          manager_checks.push_back({
              HealthCheckCode::kMissingRequiredNativeHost,
              HealthSeverity::kActionRequired,
              st.display_name + " needs its desktop helper",
              st.display_name + " is enabled, but the " +
                  st.expected_native_host +
                  " native messaging host was not found on this computer.",
              "Open KeePassXC, enable Chromium browser integration in "
              "settings, and re-run this check.",
          });
        } else if (st.native_host_state == NativeHostState::kManifestInvalid) {
          manager_checks.push_back({
              HealthCheckCode::kNativeHostManifestInvalid,
              HealthSeverity::kActionRequired,
              st.display_name + " helper registration is incomplete",
              "The " + st.expected_native_host +
                  " native host manifest is unreadable, missing its program "
                  "file, or does not authorize " +
                  st.display_name + ".",
              "Turn browser integration off and back on inside KeePassXC "
              "settings to repair the native host manifest.",
          });
        } else if (st.native_host_state ==
                   NativeHostState::kBlockedByAllowlist) {
          manager_checks.push_back({
              HealthCheckCode::kNativeHostBlockedByAllowlist,
              HealthSeverity::kActionRequired,
              st.display_name + " helper is turned off in browser settings",
              "The " + st.expected_native_host +
                  " native helper is installed, but this browser does not "
                  "currently allow it to connect.",
              "Allow " + st.expected_native_host +
                  " under Protection, Apps on this computer.",
          });
        }
      }
    } else if (spec.native_host_requirement ==
               NativeHostRequirement::kOptional) {
      // Browser extension works standalone; native host only adds optional
      // desktop biometric unlock.
      st.ready = true;
      if (st.native_host_state == NativeHostState::kBlockedByAllowlist) {
        manager_checks.push_back({
            HealthCheckCode::kOptionalNativeHostBlocked,
            HealthSeverity::kInfo,
            st.display_name + " desktop unlock helper is turned off",
            st.display_name + " works on its own, though allowing " +
                st.expected_native_host +
                " enables desktop biometric unlock.",
            "Allow " + st.expected_native_host +
                " under Protection, Apps on this computer if you use desktop "
                "biometric unlock.",
        });
      }
    } else {
      st.ready = true;
    }

    if (st.ready && st.supports_passkeys) {
      has_ready_passkey_external_manager = true;
    }
    report.managers.push_back(std::move(st));
  }

  report.active_external_manager_count = active_manager_names.size();
  report.has_active_external_manager = report.active_external_manager_count > 0;

  // 4. Evaluate Windows Hello / platform WebAuthn passkey readiness.
  if (!input.webauthn_enabled) {
    report.platform_authenticator_ready = false;
    report.passkeys_ready = false;
    report.checks.push_back({
        HealthCheckCode::kPasskeysPolicyDisabled,
        HealthSeverity::kWarning,
        "Passkeys are turned off in browser settings",
        "Sites cannot use Windows Hello or passkeys while WebAuthn is "
        "disabled.",
        "Enable passkeys and WebAuthn in browser settings to sign in without "
        "typing passwords.",
    });
  } else {
    const PlatformAuthenticatorProbe& probe = input.platform_authenticator;
    switch (probe.state) {
      case PasskeyPlatformSupport::kAvailable: {
        report.platform_authenticator_ready = true;
        std::string detail =
            "This device can verify passkeys locally with Windows Hello.";
        if (probe.webauthn_api_version > 0) {
          detail = "This device can verify passkeys locally with Windows Hello "
                   "(WebAuthn API v" +
                   std::to_string(probe.webauthn_api_version) + ").";
        }
        report.checks.push_back({
            HealthCheckCode::kWindowsHelloReady,
            HealthSeverity::kHealthy,
            "Windows Hello passkeys are ready",
            std::move(detail),
            "",
        });
        break;
      }
      case PasskeyPlatformSupport::kNotConfigured: {
        const HealthSeverity sev = has_ready_passkey_external_manager
                                       ? HealthSeverity::kInfo
                                       : HealthSeverity::kWarning;
        std::string detail =
            has_ready_passkey_external_manager
                ? "Windows Hello is not set up on this device, though your "
                  "active password manager can still handle passkeys."
                : "Windows supports passkeys on this device, but Windows "
                  "Hello PIN or biometric sign-in is not set up yet.";
        report.checks.push_back({
            HealthCheckCode::kWindowsHelloNotConfigured,
            sev,
            "Windows Hello is not set up yet",
            std::move(detail),
            "Set up a Windows Hello PIN, fingerprint, or face sign-in in "
            "Windows Settings to store passkeys on this device.",
        });
        break;
      }
      case PasskeyPlatformSupport::kDllUnavailable:
      case PasskeyPlatformSupport::kApiUnavailable: {
        const HealthSeverity sev = has_ready_passkey_external_manager
                                       ? HealthSeverity::kInfo
                                       : HealthSeverity::kWarning;
        report.checks.push_back({
            HealthCheckCode::kWindowsHelloUnavailable,
            sev,
            "Windows platform passkey service is unavailable",
            "The system webauthn.dll service was not available on this "
            "version of Windows.",
            "Update Windows to a supported Windows 10 or Windows 11 release, "
            "or use a passkey-capable password manager add-on.",
        });
        break;
      }
      case PasskeyPlatformSupport::kProbeFailed: {
        report.checks.push_back({
            HealthCheckCode::kWindowsHelloProbeError,
            HealthSeverity::kWarning,
            "Could not confirm Windows Hello status",
            "Windows returned an unexpected error while checking platform "
            "authenticator availability.",
            "Check Windows Sign-in options and make sure the WebAuthn service "
            "is allowed to run.",
        });
        break;
      }
      case PasskeyPlatformSupport::kUnsupportedPlatform: {
        report.checks.push_back({
            HealthCheckCode::kWindowsHelloUnsupportedOs,
            HealthSeverity::kInfo,
            "Windows Hello check applies to Windows devices",
            "Platform Windows Hello probing is skipped on non-Windows systems.",
            "",
        });
        break;
      }
      case PasskeyPlatformSupport::kUnknown: {
        report.checks.push_back({
            HealthCheckCode::kWindowsHelloUnavailable,
            HealthSeverity::kInfo,
            "Windows Hello status has not been checked yet",
            "Run the local passkey capability check to inspect Windows Hello "
            "readiness.",
            "Refresh diagnostics to query local Windows Hello availability.",
        });
        break;
      }
    }
    report.passkeys_ready =
        report.platform_authenticator_ready || has_ready_passkey_external_manager;
  }

  // 5. Append native messaging health checks for active managers.
  for (HealthCheckItem& item : manager_checks) {
    report.checks.push_back(std::move(item));
  }

  // 6. Detect duplicate / conflicting password managers and summarize manager
  //    posture.
  const bool builtin_active = input.builtin_password_saving_enabled ||
                              input.builtin_password_autofill_enabled;

  if (report.active_external_manager_count >= 2) {
    report.has_conflicting_managers = true;
    const std::string joined = FormatNameList(active_manager_names);
    const std::string_view verb =
        report.active_external_manager_count == 2 ? " are both enabled. "
                                                  : " are all enabled. ";
    report.checks.push_back({
        HealthCheckCode::kDuplicateExternalManagers,
        HealthSeverity::kWarning,
        "Multiple password manager add-ons are active",
        joined + std::string(verb) +
            "Running more than one password manager at once can cause "
            "overlapping autofill menus and missed passkey prompts.",
        "Keep your primary password manager enabled and turn off the others "
        "in Extensions.",
    });
  }

  if (report.active_external_manager_count >= 1 && builtin_active) {
    report.has_conflicting_managers = true;
    const std::string joined = FormatNameList(active_manager_names);
    report.checks.push_back({
        HealthCheckCode::kBuiltInAndExternalConflict,
        HealthSeverity::kWarning,
        "Built-in password prompts overlap with " + joined,
        "Both the browser's built-in password prompts and " + joined +
            " are active, which can show duplicate save and autofill popups.",
        "Turn off 'Offer to save passwords' and 'Auto Sign-in' in browser "
        "settings so only " +
            joined + " prompts.",
    });
  }

  if (report.active_external_manager_count == 1 && !builtin_active &&
      !report.has_native_host_issue) {
    const PasswordManagerStatus* active = nullptr;
    for (const PasswordManagerStatus& st : report.managers) {
      if (st.enabled) {
        active = &st;
        break;
      }
    }
    if (active) {
      std::string detail =
          active->display_name +
          " is handling logins without overlapping built-in prompts.";
      if (active->native_host_requirement == NativeHostRequirement::kRequired &&
          active->native_host_state == NativeHostState::kReady) {
        detail += " Its local desktop helper is connected.";
      } else if (active->native_host_requirement ==
                     NativeHostRequirement::kOptional &&
                 active->native_host_state == NativeHostState::kReady) {
        detail += " Desktop biometric helper is connected.";
      }
      report.checks.push_back({
          HealthCheckCode::kExternalManagerReady,
          HealthSeverity::kHealthy,
          active->display_name + " is active and ready",
          std::move(detail),
          "",
      });
    }
  } else if (report.active_external_manager_count == 0) {
    if (builtin_active) {
      report.checks.push_back({
          HealthCheckCode::kBuiltInManagerOnly,
          HealthSeverity::kHealthy,
          "Built-in browser password manager is active",
          "No external password manager add-on is enabled, so the browser's "
          "built-in manager is handling logins without conflicts.",
          "",
      });
    } else {
      report.checks.push_back({
          HealthCheckCode::kNoActivePasswordManager,
          HealthSeverity::kInfo,
          "No password manager is active",
          "Built-in password saving is off and no password manager add-on is "
          "currently enabled.",
          "Enable Bitwarden, KeePassXC-Browser, 1Password, or Proton Pass, or "
          "turn on built-in password saving.",
      });
    }
  }

  if (!disabled_manager_names.empty() &&
      report.active_external_manager_count == 0) {
    const std::string joined = FormatNameList(disabled_manager_names);
    const bool plural = disabled_manager_names.size() > 1;
    report.checks.push_back({
        HealthCheckCode::kInstalledManagerDisabled,
        HealthSeverity::kInfo,
        joined + (plural ? " are installed but turned off"
                         : " is installed but turned off"),
        joined + (plural ? " are installed in this profile, but they are "
                           "currently disabled."
                         : " is installed in this profile, but it is "
                           "currently disabled."),
        plural ? "Turn one on in Extensions if you want it to fill logins and "
                 "passkeys."
               : "Turn it on in Extensions if you want it to fill logins and "
                 "passkeys.",
    });
  }

  // 7. Compute overall status and calm plain-language summary.
  HealthSeverity worst = HealthSeverity::kHealthy;
  for (const HealthCheckItem& item : report.checks) {
    worst = MaxSeverity(worst, item.severity);
  }
  report.overall_status = worst;

  if (report.has_native_host_issue) {
    report.summary =
        "A password manager add-on needs its local desktop helper before it "
        "can connect.";
  } else if (report.has_conflicting_managers) {
    report.summary =
        "More than one password manager is active. Turning off overlapping "
        "prompts will prevent duplicate popups.";
  } else if (!input.webauthn_enabled) {
    report.summary =
        "Passkeys are currently disabled in browser settings. Enable WebAuthn "
        "to use Windows Hello and passkeys.";
  } else if (report.overall_status == HealthSeverity::kWarning) {
    report.summary =
        "Password manager setup looks clean, and finishing Windows Hello "
        "setup will enable device passkeys.";
  } else if (report.passkeys_ready) {
    report.summary =
        "Passkeys and password manager settings look healthy with no "
        "conflicting prompts.";
  } else {
    report.summary =
        "No password manager conflicts were found. Set up Windows Hello or "
        "enable a password manager when ready.";
  }

  return report;
}

std::string_view PasskeyPlatformSupportToString(PasskeyPlatformSupport state) {
  switch (state) {
    case PasskeyPlatformSupport::kUnknown:
      return "unknown";
    case PasskeyPlatformSupport::kAvailable:
      return "available";
    case PasskeyPlatformSupport::kNotConfigured:
      return "not_configured";
    case PasskeyPlatformSupport::kDllUnavailable:
      return "dll_unavailable";
    case PasskeyPlatformSupport::kApiUnavailable:
      return "api_unavailable";
    case PasskeyPlatformSupport::kProbeFailed:
      return "probe_failed";
    case PasskeyPlatformSupport::kUnsupportedPlatform:
      return "unsupported_platform";
  }
  return "unknown";
}

std::string_view KnownPasswordManagerToString(KnownPasswordManagerId id) {
  switch (id) {
    case KnownPasswordManagerId::kUnknown:
      return "unknown";
    case KnownPasswordManagerId::kBitwarden:
      return "bitwarden";
    case KnownPasswordManagerId::kOnePassword:
      return "1password";
    case KnownPasswordManagerId::kKeePassXC:
      return "keepassxc";
    case KnownPasswordManagerId::kProtonPass:
      return "proton_pass";
  }
  return "unknown";
}

std::string_view NativeHostRequirementToString(NativeHostRequirement req) {
  switch (req) {
    case NativeHostRequirement::kNone:
      return "none";
    case NativeHostRequirement::kOptional:
      return "optional";
    case NativeHostRequirement::kRequired:
      return "required";
  }
  return "none";
}

std::string_view NativeHostStateToString(NativeHostState state) {
  switch (state) {
    case NativeHostState::kNotApplicable:
      return "not_applicable";
    case NativeHostState::kReady:
      return "ready";
    case NativeHostState::kMissing:
      return "missing";
    case NativeHostState::kManifestInvalid:
      return "manifest_invalid";
    case NativeHostState::kBlockedByAllowlist:
      return "blocked_by_allowlist";
  }
  return "not_applicable";
}

std::string_view HealthSeverityToString(HealthSeverity severity) {
  switch (severity) {
    case HealthSeverity::kHealthy:
      return "healthy";
    case HealthSeverity::kInfo:
      return "info";
    case HealthSeverity::kWarning:
      return "warning";
    case HealthSeverity::kActionRequired:
      return "action_required";
  }
  return "info";
}

std::string_view HealthCheckCodeToString(HealthCheckCode code) {
  switch (code) {
    case HealthCheckCode::kWindowsHelloReady:
      return "windows_hello_ready";
    case HealthCheckCode::kWindowsHelloNotConfigured:
      return "windows_hello_not_configured";
    case HealthCheckCode::kWindowsHelloUnavailable:
      return "windows_hello_unavailable";
    case HealthCheckCode::kWindowsHelloProbeError:
      return "windows_hello_probe_error";
    case HealthCheckCode::kWindowsHelloUnsupportedOs:
      return "windows_hello_unsupported_os";
    case HealthCheckCode::kPasskeysPolicyDisabled:
      return "passkeys_policy_disabled";
    case HealthCheckCode::kExternalManagerReady:
      return "external_manager_ready";
    case HealthCheckCode::kBuiltInManagerOnly:
      return "built_in_manager_only";
    case HealthCheckCode::kNoActivePasswordManager:
      return "no_active_password_manager";
    case HealthCheckCode::kDuplicateExternalManagers:
      return "duplicate_external_managers";
    case HealthCheckCode::kBuiltInAndExternalConflict:
      return "built_in_and_external_conflict";
    case HealthCheckCode::kMissingRequiredNativeHost:
      return "missing_required_native_host";
    case HealthCheckCode::kNativeHostManifestInvalid:
      return "native_host_manifest_invalid";
    case HealthCheckCode::kNativeHostBlockedByAllowlist:
      return "native_host_blocked_by_allowlist";
    case HealthCheckCode::kOptionalNativeHostBlocked:
      return "optional_native_host_blocked";
    case HealthCheckCode::kInstalledManagerDisabled:
      return "installed_manager_disabled";
  }
  return "windows_hello_unavailable";
}

}  // namespace boring::password_hygiene
