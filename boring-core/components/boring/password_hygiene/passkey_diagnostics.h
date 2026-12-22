// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSWORD_HYGIENE_PASSKEY_DIAGNOSTICS_H_
#define COMPONENTS_BORING_PASSWORD_HYGIENE_PASSKEY_DIAGNOSTICS_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::password_hygiene {

// Pure C++20 local-only Passkey / Windows Hello and Password-Manager Health
// Diagnostics engine.
//
// Privacy and safety guarantees:
//   - 100% local capability inspection: zero network calls, zero telemetry,
//     zero credential or vault reads, zero logging, and zero disk writes.
//   - On Windows, probes webauthn.dll exclusively from System32 via
//     LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32) to prevent DLL
//     search-order hijacking, without triggering any user prompt.
//   - Evaluates installed password-manager add-ons (Bitwarden, 1Password,
//     KeePassXC-Browser, Proton Pass) and native messaging readiness, flagging
//     conflicting managers and missing/blocked KeePassXC helpers in calm,
//     plain-language actionable checks (zero em dashes).

inline constexpr size_t kMaxInspectedExtensions = 256;
inline constexpr size_t kMaxInspectedNativeHosts = 128;
inline constexpr size_t kMaxNativeHostAllowedOrigins = 64;

// Known Chrome Web Store extension IDs matching protection/apps_data.h.
inline constexpr std::string_view kBitwardenExtensionId =
    "nngceckbapebfimnlniiiahkandclblb";
inline constexpr std::string_view kOnePasswordExtensionId =
    "aeblfdkhhhdcdjpifhhbdiojplfjncoa";
inline constexpr std::string_view kKeePassXCExtensionId =
    "oboonakemofpalcgghocfoadofidjkkk";
inline constexpr std::string_view kProtonPassExtensionId =
    "ghmbeldphafepmbegfdlkpapadhbakde";

// Official native messaging host names for desktop-backed password managers.
inline constexpr std::string_view kKeePassXCNativeHostName =
    "org.keepassxc.keepassxc_browser";
inline constexpr std::string_view kBitwardenNativeHostName =
    "com.8bit.bitwarden";
inline constexpr std::string_view kOnePasswordNativeHostName =
    "com.1password.1password";

enum class PasskeyPlatformSupport {
  kUnknown = 0,
  kAvailable,
  kNotConfigured,
  kDllUnavailable,
  kApiUnavailable,
  kProbeFailed,
  kUnsupportedPlatform,
};

enum class KnownPasswordManagerId {
  kUnknown = 0,
  kBitwarden,
  kOnePassword,
  kKeePassXC,
  kProtonPass,
};

enum class NativeHostRequirement {
  kNone = 0,
  kOptional,
  kRequired,
};

enum class NativeHostState {
  kNotApplicable = 0,
  kReady,
  kMissing,
  kManifestInvalid,
  kBlockedByAllowlist,
};

enum class HealthSeverity {
  kHealthy = 0,
  kInfo,
  kWarning,
  kActionRequired,
};

enum class HealthCheckCode {
  kWindowsHelloReady = 0,
  kWindowsHelloNotConfigured,
  kWindowsHelloUnavailable,
  kWindowsHelloProbeError,
  kWindowsHelloUnsupportedOs,
  kPasskeysPolicyDisabled,
  kExternalManagerReady,
  kBuiltInManagerOnly,
  kNoActivePasswordManager,
  kDuplicateExternalManagers,
  kBuiltInAndExternalConflict,
  kMissingRequiredNativeHost,
  kNativeHostManifestInvalid,
  kNativeHostBlockedByAllowlist,
  kOptionalNativeHostBlocked,
  kInstalledManagerDisabled,
};

struct KnownPasswordManagerSpec {
  KnownPasswordManagerId id;
  std::string_view extension_id;
  std::string_view display_name;
  NativeHostRequirement native_host_requirement;
  std::string_view native_host_name;
  bool supports_passkeys;
};

struct PlatformAuthenticatorProbe {
  PasskeyPlatformSupport state = PasskeyPlatformSupport::kUnknown;
  bool webauthn_dll_loaded = false;
  bool user_verifying_available = false;
  uint32_t webauthn_api_version = 0;
  // Raw HRESULT cast to uint32_t on Windows (0 == S_OK).
  uint32_t status_code = 0;

  bool operator==(const PlatformAuthenticatorProbe& other) const = default;
};

struct InstalledExtensionInput {
  std::string id;
  std::string name;
  bool enabled = true;
};

struct NativeHostInput {
  std::string name;
  bool manifest_valid = true;
  bool executable_present = true;
  bool allowed_by_browser = true;
  std::vector<std::string> allowed_extension_ids;
};

struct PasskeyDiagnosticsInput {
  PlatformAuthenticatorProbe platform_authenticator;
  // Whether WebAuthn / passkeys are enabled in browser policy/settings.
  bool webauthn_enabled = true;
  // Whether Chromium's built-in "Offer to save passwords" prompt is active.
  bool builtin_password_saving_enabled = true;
  // Whether Chromium's built-in password autofill / auto sign-in is active.
  bool builtin_password_autofill_enabled = true;
  // Local installed extensions (bounded to kMaxInspectedExtensions).
  std::vector<InstalledExtensionInput> extensions;
  // Local registered native messaging hosts (bounded to
  // kMaxInspectedNativeHosts).
  std::vector<NativeHostInput> native_hosts;
};

struct PasswordManagerStatus {
  KnownPasswordManagerId manager = KnownPasswordManagerId::kUnknown;
  std::string extension_id;
  std::string display_name;
  bool enabled = false;
  bool supports_passkeys = true;
  NativeHostRequirement native_host_requirement = NativeHostRequirement::kNone;
  std::string expected_native_host;
  NativeHostState native_host_state = NativeHostState::kNotApplicable;
  bool ready = false;

  bool operator==(const PasswordManagerStatus& other) const = default;
};

struct HealthCheckItem {
  HealthCheckCode code = HealthCheckCode::kWindowsHelloReady;
  HealthSeverity severity = HealthSeverity::kHealthy;
  std::string title;
  std::string detail;
  std::string action;

  bool operator==(const HealthCheckItem& other) const = default;
};

struct PasskeyDiagnosticsReport {
  HealthSeverity overall_status = HealthSeverity::kHealthy;
  bool passkeys_ready = false;
  bool platform_authenticator_ready = false;
  bool has_active_external_manager = false;
  bool has_conflicting_managers = false;
  bool has_native_host_issue = false;
  size_t active_external_manager_count = 0;
  uint32_t webauthn_api_version = 0;
  std::vector<PasswordManagerStatus> managers;
  std::vector<HealthCheckItem> checks;
  std::string summary;

  bool HasCheck(HealthCheckCode code) const;
};

// Catalog lookup matching Chrome Web Store IDs in protection/apps_data.h.
std::span<const KnownPasswordManagerSpec> KnownPasswordManagers();
const KnownPasswordManagerSpec* FindKnownPasswordManager(
    std::string_view extension_id);

// Probes local Windows Hello / platform WebAuthn availability via
// LoadLibraryExW(L"webauthn.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32) on
// Windows. Never reads credentials, never prompts the user, and makes zero
// network calls. Returns kUnsupportedPlatform on non-Windows hosts.
PlatformAuthenticatorProbe ProbePlatformAuthenticator();

// Pure C++20 policy engine evaluating platform passkey readiness, installed
// password managers, native messaging host health, and conflicting prompts.
PasskeyDiagnosticsReport EvaluatePasskeyAndManagerHealth(
    const PasskeyDiagnosticsInput& input);

// Stable ASCII label helpers (zero em dashes).
std::string_view PasskeyPlatformSupportToString(PasskeyPlatformSupport state);
std::string_view KnownPasswordManagerToString(KnownPasswordManagerId id);
std::string_view NativeHostRequirementToString(NativeHostRequirement req);
std::string_view NativeHostStateToString(NativeHostState state);
std::string_view HealthSeverityToString(HealthSeverity severity);
std::string_view HealthCheckCodeToString(HealthCheckCode code);

}  // namespace boring::password_hygiene

#endif  // COMPONENTS_BORING_PASSWORD_HYGIENE_PASSKEY_DIAGNOSTICS_H_
