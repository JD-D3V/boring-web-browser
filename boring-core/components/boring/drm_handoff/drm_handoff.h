// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_H_
#define COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::drm_handoff {

// Safe, explicit-consent Widevine/DRM fallback helper for Windows.
//
// Boring Browser does not ship or download the proprietary Widevine CDM
// (see components/boring/core/boring_capabilities.h). When a person visits
// a known DRM streaming site or a page reports an EME Widevine/PlayReady
// key-system failure, this component builds a strictly validated
// `microsoft-edge:https://...` handoff URI and decides whether to show a
// plain-language prompt.
//
// Security invariants:
//   - Accepts ONLY https:// URLs with valid public DNS hostnames.
//   - Strictly rejects http:, javascript:, file:, data:, edge:, chrome:,
//     microsoft-edge:, credentials (user:pass@), whitespace, control bytes,
//     quotes, backslashes, shell/URI metacharacters, raw IP literals, and
//     localhost / RFC 1918 / link-local / CGNAT / local-TLD hosts.
//   - Respects global and per-site dismiss/never-ask preferences.
//   - NEVER auto-launches Microsoft Edge without explicit user confirmation
//     from a direct user click.
//
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production code directly.

inline constexpr size_t kMaxUrlLength = 2048;
inline constexpr size_t kMaxHostLength = 253;
inline constexpr size_t kMaxDismissedSites = 512;

// Profile preference keys for browser UI integration.
inline constexpr char kPrefDismissedSites[] =
    "boring.drm_handoff.dismissed_sites";
inline constexpr char kPrefNeverAsk[] = "boring.drm_handoff.never_ask";
inline constexpr char kPrefPromptOnKnownSites[] =
    "boring.drm_handoff.prompt_on_known_sites";

inline constexpr std::string_view kEdgeUriPrefix = "microsoft-edge:";

enum class RejectReason {
  kOk = 0,
  kEmptyUrl,
  kUrlTooLong,
  kUnsafeCharacters,
  kUnsupportedScheme,
  kCredentialsNotAllowed,
  kInvalidPort,
  kPrivateOrLocalHost,
  kIpLiteralNotAllowed,
  kInvalidHost,
};

struct UriBuildResult {
  RejectReason reason = RejectReason::kEmptyUrl;
  // Validated `microsoft-edge:https://...` URI. Empty unless ok().
  std::string uri;
  // Canonical lowercase-scheme, lowercase-host HTTPS URL. Empty unless ok().
  std::string normalized_url;
  // Canonical lowercase ASCII hostname. Empty unless ok().
  std::string host;
  // Canonical per-site preference key (e.g. "netflix.com"). Empty unless ok().
  std::string site_key;

  bool ok() const { return reason == RejectReason::kOk; }
};

struct KnownDrmSite {
  // Registrable domain or service subdomain (lowercase ASCII).
  const char* domain;
  // Plain human-readable display name shown in the prompt.
  const char* display_name;
};

enum class PromptTrigger {
  kNone = 0,
  kKnownDrmSite,
  kEmeKeySystemUnavailable,
  kBoth,
};

enum class DecisionReason {
  kPromptEligible = 0,
  kDrmAlreadyAvailable,
  kUnsupportedPlatform,
  kInvalidOrUnsafeUrl,
  kNoDrmSignal,
  kNonProprietaryKeySystem,
  kGloballyDisabled,
  kSiteDismissed,
};

struct PromptCopy {
  std::string title;
  std::string body;
  std::string open_button;
  std::string dismiss_button;
  std::string never_ask_site_button;
};

struct PromptPolicyInput {
  std::string url;
  // Mirrors boring::kDrmPlaybackAvailable. When true, handoff is never shown.
  bool drm_playback_available = false;
  // True when navigator.requestMediaKeySystemAccess failed on the page.
  bool eme_key_system_failed = false;
  // Optional EME key system string (for example "com.widevine.alpha").
  std::string eme_key_system;
  // Whether known DRM streaming sites should trigger a proactive prompt.
  bool prompt_on_known_drm_site = true;
  // Global "never ask to open in Edge" preference.
  bool global_never_ask = false;
  // Per-site dismissed / never-ask preference list.
  std::vector<std::string> dismissed_sites;
  // Incognito/private tabs respect existing dismissals but never persist new
  // per-site entries back to profile prefs.
  bool is_incognito = false;
  // Edge URI handoff is Windows-only.
  bool is_windows = true;
};

struct HandoffDecision {
  bool should_prompt = false;
  bool can_launch_on_user_click = false;
  // Structural safety invariant: automatic launching is permanently forbidden.
  bool auto_launch_allowed = false;
  bool can_persist_dismissal = false;
  PromptTrigger trigger = PromptTrigger::kNone;
  DecisionReason reason = DecisionReason::kNoDrmSignal;
  RejectReason url_reject_reason = RejectReason::kOk;
  std::string site_key;
  std::string site_display_name;
  std::string normalized_url;
  // Populated only when should_prompt is true.
  std::string handoff_uri;
  PromptCopy copy;
};

enum class LaunchStatus {
  kReady = 0,
  kUserConsentRequired,
  kUnsupportedPlatform,
  kInvalidOrUnsafeUrl,
};

struct ExplicitLaunchRequest {
  std::string url;
  // Both flags MUST be true, set directly by the prompt button's click handler.
  bool explicit_user_gesture = false;
  bool user_confirmed_prompt = false;
  bool is_windows = true;
};

struct ExplicitLaunchResult {
  LaunchStatus status = LaunchStatus::kUserConsentRequired;
  RejectReason url_reject_reason = RejectReason::kOk;
  std::string uri;
  std::string normalized_url;

  bool ready() const { return status == LaunchStatus::kReady; }
};

// Catalog of known proprietary-DRM streaming domains.
std::span<const KnownDrmSite> KnownDrmSites();

// Matches |host| against KnownDrmSites() on exact or dot-boundary subdomain.
// Returns nullptr if no known site matches.
const KnownDrmSite* FindKnownDrmSite(std::string_view host);

// Returns true for proprietary DRM key systems (Widevine, PlayReady, FairPlay).
// Returns false for open/non-proprietary systems such as org.w3.clearkey.
bool IsWidevineOrDrmKeySystem(std::string_view key_system);

// Normalizes a hostname into a canonical per-site preference key.
std::string NormalizeSiteKey(std::string_view host);

// Validates |raw_url| against all security invariants and builds a safe
// `microsoft-edge:https://...` URI.
UriBuildResult BuildEdgeHandoffUri(std::string_view raw_url);

// Evaluates whether a prompt should be offered for the given navigation/EME
// state. Never authorizes automatic launching.
HandoffDecision EvaluateHandoffPolicy(const PromptPolicyInput& input);

// Builds plain-language prompt strings with zero em dashes.
PromptCopy BuildPromptCopy(std::string_view site_display_name,
                           PromptTrigger trigger);

// Final safety gate before invoking the Windows URI handler. Requires both
// explicit_user_gesture and user_confirmed_prompt, and re-validates the URL.
ExplicitLaunchResult PrepareExplicitUserLaunch(
    const ExplicitLaunchRequest& request);

// Per-site dismiss/never-ask list helpers.
bool IsSiteDismissed(std::string_view site_key,
                     const std::vector<std::string>& dismissed_sites);
bool AddDismissedSite(std::string_view site_key,
                      std::vector<std::string>* dismissed_sites);
bool RemoveDismissedSite(std::string_view site_key,
                         std::vector<std::string>* dismissed_sites);

}  // namespace boring::drm_handoff

#endif  // COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_H_
