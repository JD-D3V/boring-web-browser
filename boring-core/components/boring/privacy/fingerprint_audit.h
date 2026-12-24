// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PRIVACY_FINGERPRINT_AUDIT_H_
#define COMPONENTS_BORING_PRIVACY_FINGERPRINT_AUDIT_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/privacy_shields_v2.h"
#include "components/boring/privacy/site_troubleshooter.h"

namespace boring::privacy {

// Pure C++20 Offline Fingerprint & Privacy Self-Audit Engine.
//
// Evaluates local browser protection posture plus optional client-side JS
// probe snapshots across 10 concrete fingerprinting and network-privacy
// surfaces into graded per-surface statuses, an overall score (0..100), and
// honest JSON / Markdown / compact clipboard proof reports.
//
// Design guarantees:
//   - Zero //chrome/, //content/, or //base/ dependencies.
//   - Zero regular-expression engine, zero network calls, zero disk I/O, zero
//     exceptions, zero exit-time destructors.
//   - Strictly host-only sanitization (zero URL paths, queries, credentials,
//     cookies, or PII in any emitted report).
//   - Strictly honest reporting: never claims kProtected for surfaces that
//     are unhardened or contradicted by a live API probe.
//   - Strictly OTR-safe and enterprise GPO-aware.

inline constexpr size_t kAuditSurfaceCount = 10u;
inline constexpr size_t kMaxAuditHostLength = 255u;
inline constexpr size_t kMaxAuditFieldLength = 128u;
inline constexpr size_t kMaxProbeJsonBytes = 32768u;
inline constexpr uint32_t kAuditReportSchemaVersion = 1u;

enum class AuditSurfaceId {
  kCanvas2dNoise = 0,
  kWebGlInfo,
  kWebGpuAdapter,
  kAudioContextNoise,
  kFontEnumeration,
  kHardwareScreenUniformity,
  kWebRtcLocalIp,
  kCrossSiteReferer,
  kLocalNetworkAccess,
  kBounceAndDoh,
};

enum class AuditStatus {
  kProtected = 0,
  kCaution,
  kExposed,
  kNotApplicable,
};

// Optional sanitized client-side API snapshot captured locally by
// fingerprint_audit_probe.js (zero network, zero cookies/storage, zero PII).
struct ProbeSnapshot {
  bool canvas_available = false;
  bool canvas_probe_ran = false;
  bool canvas_readback_blocked = false;
  bool canvas_noise_detected = false;

  bool webgl_available = false;
  bool webgl_probe_ran = false;
  std::string webgl_vendor;
  std::string webgl_renderer;

  bool webgpu_available = false;
  bool webgpu_info_resolved = false;
  std::string webgpu_vendor;
  std::string webgpu_architecture;

  bool audio_available = false;
  bool audio_probe_ran = false;
  bool audio_noise_detected = false;

  bool font_probe_ran = false;
  bool font_measure_noise_detected = false;
  bool local_font_access_exposed = false;
  int32_t distinct_font_metric_count = -1;

  bool hardware_probe_ran = false;
  int32_t hardware_concurrency = -1;
  int32_t max_touch_points = -1;
  int32_t screen_width = 0;
  int32_t screen_height = 0;
  int32_t screen_avail_width = 0;
  int32_t screen_avail_height = 0;
  int32_t screen_color_depth = 0;

  bool webrtc_probe_ran = false;
  bool webrtc_api_present = false;
  bool webrtc_local_ip_leaked = false;

  bool referer_probe_ran = false;
  bool referer_present = false;
  bool referer_cross_site_has_path_or_query = false;
};

// Local browser protection posture for the active site and profile.
struct AuditPostureInput {
  // Raw host or URL; sanitized strictly to host-only inside evaluation.
  std::string site_host;
  bool is_otr = false;

  // Fingerprint shield posture (mirrors fingerprint-uniform.patch + prefs).
  bool fingerprint_shield_global_enabled = true;
  bool fingerprint_allowlisted_for_site = false;
  bool js_blocked_for_site = false;

  // True only when an explicit OfflineAudioContext sample-noise mechanism is
  // active in the build/profile. Left false by default so Boring never makes
  // false claims about unhardened OfflineAudioContext DSP output.
  bool audio_noise_enabled = false;

  // WebRTC IP handling policy string (e.g., "disable_non_proxied_udp",
  // "default_public_interface_only", "default").
  std::string webrtc_policy;
  bool webrtc_managed = false;

  // Cross-site Referer trimming posture.
  bool referer_trimming_enabled = true;
  RefererPolicyMode referer_mode = RefererPolicyMode::kStrictOriginCrossSite;

  // Local-Network-Access (PNA/LNA) posture.
  bool lna_blocking_enabled = true;
  bool lna_allowlisted_for_site = false;

  // Bounce-tracker purge + Secure DNS (DoH) posture.
  bool bounce_protection_enabled = true;
  size_t pending_bounce_count = 0u;
  std::string doh_mode;         // "secure", "automatic", "off", or ""
  std::string doh_provider_id;  // "quad9", "cloudflare", "mullvad", "custom"
  bool doh_filters_threats = false;
  bool doh_managed = false;
  bool https_first_enabled = true;

  // Enterprise GPO bitmask from site_troubleshooter.h (GpoLockedFlags).
  uint32_t gpo_locked_flags = kGpoLockNone;
};

struct AuditSurfaceResult {
  AuditSurfaceId id = AuditSurfaceId::kCanvas2dNoise;
  AuditStatus status = AuditStatus::kCaution;
  bool probe_observed = false;
  bool gpo_locked = false;
  std::string key;
  std::string label;
  std::string short_label;
  std::string detail;
};

struct AuditReport {
  uint32_t schema_version = kAuditReportSchemaVersion;
  std::string site_host;
  bool is_otr = false;
  bool has_probe_snapshot = false;
  bool has_gpo_locks = false;
  size_t pending_bounce_count = 0u;

  uint32_t overall_score = 0u;  // 0..100 across applicable surfaces.
  std::string grade;            // "Strong", "Good", "Fair", or "Exposed".
  size_t protected_count = 0u;
  size_t caution_count = 0u;
  size_t exposed_count = 0u;
  size_t not_applicable_count = 0u;

  std::vector<AuditSurfaceResult> surfaces;
};

// Strictly sanitizes a raw host or URL into lowercase host-only form with zero
// scheme, credentials, port, path, query, fragment, or control bytes. Returns
// empty string for non-HTTP(S) schemes or malformed/oversized inputs.
std::string SanitizeAuditHost(std::string_view raw_host_or_url);

// Returns true when (width, height) matches one of Boring's 6 uniform screen
// buckets from fingerprint-uniform.patch and available dimensions equal full
// dimensions (no taskbar/dock height leak).
bool IsUniformScreenGeometry(int32_t width,
                             int32_t height,
                             int32_t avail_width,
                             int32_t avail_height);

// Returns true when WebGL vendor/renderer strings are generic/masked and do
// not expose concrete GPU hardware identifiers.
bool IsNormalizedWebGlInfo(std::string_view vendor, std::string_view renderer);

// Parses a bounded JSON snapshot emitted by fingerprint_audit_probe.js.
// Returns std::nullopt on malformed, oversized (> kMaxProbeJsonBytes), deeply
// nested, or non-object JSON.
std::optional<ProbeSnapshot> ParseProbeSnapshotJson(std::string_view json);

// Evaluates local posture plus optional JS probe snapshot across all 10
// surfaces into a deterministic, honest, OTR-safe, GPO-aware AuditReport.
AuditReport EvaluateFingerprintAudit(
    const AuditPostureInput& posture,
    const std::optional<ProbeSnapshot>& probe = std::nullopt);

// Formats a strictly valid RFC 8259 JSON proof report (schema_version: 1,
// zero PII, zero em dashes).
std::string FormatAuditReportJson(const AuditReport& report);

// Formats a human-readable Markdown proof report (zero PII, zero em dashes).
std::string FormatAuditReportMarkdown(const AuditReport& report);

// Formats a compact clipboard-ready proof summary for the Shields popup
// 1-click "Copy proof summary" action (strictly host-only, zero PII, zero em
// dashes).
std::string FormatCompactProofSummary(const AuditReport& report);

// Stable ASCII label helpers (zero em dashes).
std::string_view AuditSurfaceIdToKey(AuditSurfaceId id);
std::string_view AuditSurfaceIdToLabel(AuditSurfaceId id);
std::string_view AuditSurfaceIdToShortLabel(AuditSurfaceId id);
std::string_view AuditStatusToString(AuditStatus status);
std::string_view AuditStatusToDisplayLabel(AuditStatus status);

}  // namespace boring::privacy

#endif  // COMPONENTS_BORING_PRIVACY_FINGERPRINT_AUDIT_H_
