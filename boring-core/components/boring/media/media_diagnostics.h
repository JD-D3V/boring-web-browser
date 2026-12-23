// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_MEDIA_MEDIA_DIAGNOSTICS_H_
#define COMPONENTS_BORING_MEDIA_MEDIA_DIAGNOSTICS_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

class Profile;

// Pure C++20 hardware media/codec matrix (AV1, HEVC, VP9, H.264), GPU backend
// summary, WebRTC call-readiness classifier, honest DRM/streaming readiness
// summary, and rate-limited GPU/media crash recovery controller.
//
// Zero Chromium headers so offline C++20 unit tests can compile and exercise
// every classification and rate-limiting path directly.
//
// The Chromium-side bridge functions declared at the bottom of this header are
// defined in chrome/browser/ui/views/boring/boring_gpu_diagnostics_bridge.cc
// (built into chrome/browser/ui/views/toolbar:impl).

namespace boring::media {

inline constexpr int64_t kGpuRestartCooldownMs = 10'000;
inline constexpr int64_t kGpuCrashRollingWindowMs = 5 * 60 * 1000;
inline constexpr size_t kMaxTrackedCrashTimestamps = 32;
inline constexpr size_t kRepeatedCrashThreshold = 3;
inline constexpr size_t kTrackedCodecCount = 4;

inline constexpr std::string_view kWebRtcPolicyDefaultPublicInterfaceOnly =
    "default_public_interface_only";
inline constexpr std::string_view kWebRtcPolicyDisableNonProxiedUdp =
    "disable_non_proxied_udp";

enum class MediaCodecFamily {
  kAv1 = 0,
  kHevc,
  kVp9,
  kH264,
  kUnknown,
};

enum class ResolutionTier {
  kNone = 0,
  kSd,
  k720p,
  k1080p,
  k1440p,
  k4K,
  k8K,
};

struct RawCodecProfileEntry {
  MediaCodecFamily codec_family = MediaCodecFamily::kUnknown;
  int max_width = 0;
  int max_height = 0;
  bool encrypted_only = false;
  bool is_software_codec = false;
};

struct CodecSupportEntry {
  MediaCodecFamily family = MediaCodecFamily::kUnknown;
  std::string id;
  std::string label;
  bool hw_decode = false;
  bool hw_encode = false;
  bool decode_encrypted_only = false;
  int max_decode_width = 0;
  int max_decode_height = 0;
  ResolutionTier max_decode_tier = ResolutionTier::kNone;
  int max_encode_width = 0;
  int max_encode_height = 0;
  ResolutionTier max_encode_tier = ResolutionTier::kNone;
  ResolutionTier encrypted_only_max_decode_tier = ResolutionTier::kNone;
  std::string pill_text;
};

struct HardwareCodecMatrix {
  // Ordered deterministically: AV1, HEVC, VP9, H.264.
  std::array<CodecSupportEntry, kTrackedCodecCount> codecs;
  bool any_hw_decode = false;
  bool any_hw_encode = false;

  const CodecSupportEntry* FindCodec(MediaCodecFamily family) const;
};

enum class GpuBackendKind {
  kUnavailable = 0,
  kSoftwareFallback,
  kGraphite,
  kVulkan,
  kDirectML,
  kHardwareDefault,
};

struct GpuBackendSummary {
  GpuBackendKind kind = GpuBackendKind::kUnavailable;
  std::string id;
  std::string label;
  std::string summary;
  bool gpu_data_available = false;
  bool hardware_acceleration_active = false;
  bool software_fallback = false;
  bool directml_supported = false;
  bool vulkan_supported = false;
  bool graphite_enabled = false;
  std::string skia_backend;
  std::string gpu_renderer;
};

enum class WebRtcPolicyMode {
  kDefaultPublicInterfaceOnly = 0,
  kDisableNonProxiedUdp,
  kOther,
  kUnknown,
};

enum class WebRtcCallReadiness {
  kReady = 0,
  kRestrictedUdpPolicy,
  kLimitedDevices,
  kNoDevicesDetected,
};

struct WebRtcReadinessSummary {
  WebRtcCallReadiness readiness = WebRtcCallReadiness::kNoDevicesDetected;
  std::string readiness_id;
  std::string badge_label;
  WebRtcPolicyMode policy_mode = WebRtcPolicyMode::kUnknown;
  std::string policy_label;
  bool devices_enumerated = false;
  size_t audio_input_count = 0;
  size_t video_input_count = 0;
  bool hw_video_encode_available = false;
  bool strict_udp_warning = false;
  bool webrtc_policy_managed = false;
  bool is_off_the_record = false;
  bool can_switch_to_recommended_policy = false;
  std::string summary;
  std::string remediation;
};

enum class DrmReadinessState {
  kNoWidevineEdgeHandoffAvailable = 0,
  kNoWidevineEdgeHandoffDisabled,
  kNoWidevineUnsupportedPlatform,
  kDrmAvailable,
};

struct DrmReadinessSummary {
  DrmReadinessState state = DrmReadinessState::kNoWidevineEdgeHandoffAvailable;
  std::string state_id;
  std::string badge_label;
  bool widevine_cdm_available = false;
  bool edge_handoff_available = false;
  bool edge_handoff_enabled = false;
  std::string summary;
  std::string note;
};

enum class GpuRecoveryBannerState {
  kHealthy = 0,
  kRecoveredRecently,
  kRepeatedCrashFallback,
};

struct GpuRecoveryStatus {
  GpuRecoveryBannerState banner_state = GpuRecoveryBannerState::kHealthy;
  std::string banner_state_id;
  size_t recent_crash_count = 0;
  bool can_restart_now = true;
  int64_t cooldown_remaining_ms = 0;
  bool banner_visible = false;
  std::string banner_text;
};

struct GpuRestartDecision {
  bool allowed = false;
  int64_t cooldown_remaining_ms = 0;
  std::string status_message;
};

// Tracks recent GPU process crashes within a rolling window and enforces a
// strict >= 10s cooldown on manual GPU/media process restarts.
class GpuRecoveryController {
 public:
  GpuRecoveryController();
  ~GpuRecoveryController();

  void RecordGpuCrash(int64_t now_ms);
  GpuRecoveryStatus EvaluateStatus(int64_t now_ms) const;
  GpuRestartDecision RequestGpuRestart(int64_t now_ms);
  void Reset();

 private:
  void PruneExpiredLocked(int64_t now_ms);
  size_t CountRecentCrashes(int64_t now_ms) const;

  std::vector<int64_t> crash_timestamps_ms_;
  bool has_restart_ = false;
  int64_t last_restart_ms_ = 0;
};

struct MediaDiagnosticsInput {
  bool gpu_data_available = false;
  bool hardware_acceleration_active = false;
  bool uses_software_renderer = false;
  bool video_decode_accelerated = true;
  bool video_encode_accelerated = true;
  bool directml_supported = false;
  bool vulkan_supported = false;
  bool skia_graphite_enabled = false;
  std::string skia_backend;
  std::string gpu_renderer;

  std::vector<RawCodecProfileEntry> decode_profiles;
  std::vector<RawCodecProfileEntry> encode_profiles;

  // Read-only capture-device counts ONLY (never device names, IDs, or serials).
  bool capture_devices_enumerated = false;
  size_t audio_input_count = 0;
  size_t video_input_count = 0;
  std::string webrtc_ip_handling_policy;
  bool webrtc_policy_managed = false;
  bool is_off_the_record = false;

  // DRM / streaming capability state.
  bool drm_playback_available = false;
  bool edge_handoff_supported = true;
  bool edge_handoff_globally_disabled = false;

  // Snapshot from GpuRecoveryController::EvaluateStatus().
  GpuRecoveryStatus recovery;
};

struct MediaDiagnosticsReport {
  HardwareCodecMatrix codecs;
  GpuBackendSummary gpu_backend;
  WebRtcReadinessSummary webrtc;
  DrmReadinessSummary drm;
  GpuRecoveryStatus recovery;
  bool has_attention_item = false;
};

// Enum string helpers.
std::string_view MediaCodecFamilyToId(MediaCodecFamily family);
std::string_view MediaCodecFamilyDisplayName(MediaCodecFamily family);
std::string_view ResolutionTierToString(ResolutionTier tier);
std::string_view GpuBackendKindToString(GpuBackendKind kind);
std::string_view WebRtcPolicyModeToString(WebRtcPolicyMode mode);
std::string_view WebRtcCallReadinessToString(WebRtcCallReadiness readiness);
std::string_view DrmReadinessStateToString(DrmReadinessState state);
std::string_view GpuRecoveryBannerStateToString(GpuRecoveryBannerState state);

// Resolution tiering and codec matrix helpers.
ResolutionTier ClassifyResolutionTier(int max_width, int max_height);
HardwareCodecMatrix BuildHardwareCodecMatrix(
    const std::vector<RawCodecProfileEntry>& decode_profiles,
    const std::vector<RawCodecProfileEntry>& encode_profiles,
    bool decode_allowed = true,
    bool encode_allowed = true);

// Individual pure classifiers.
GpuBackendSummary ClassifyGpuBackend(const MediaDiagnosticsInput& input);
WebRtcPolicyMode ParseWebRtcPolicyMode(std::string_view policy);
WebRtcReadinessSummary ClassifyWebRtcReadiness(
    const MediaDiagnosticsInput& input,
    bool hw_video_encode_available);
DrmReadinessSummary ClassifyDrmReadiness(const MediaDiagnosticsInput& input);

// Full pure classifier combining codecs, GPU backend, WebRTC, DRM, and GPU
// crash recovery status.
MediaDiagnosticsReport ClassifyMediaDiagnostics(
    const MediaDiagnosticsInput& input);

// Defined in chrome/browser/ui/views/boring/boring_gpu_diagnostics_bridge.cc.
MediaDiagnosticsReport GetMediaDiagnosticsReport(Profile* profile);
GpuRecoveryStatus GetGpuRecoveryStatus();
GpuRestartDecision TryRestartGpuProcess();
bool SetWebRtcIpHandlingPolicyForProfile(Profile* profile,
                                         std::string_view policy);

}  // namespace boring::media

#endif  // COMPONENTS_BORING_MEDIA_MEDIA_DIAGNOSTICS_H_
