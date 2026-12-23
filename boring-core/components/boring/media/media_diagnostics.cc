// Copyright 2026 boring. BSD style license.

#include "components/boring/media/media_diagnostics.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::media {

namespace {

constexpr size_t kMaxSanitizedFieldLen = 192;
constexpr int kMaxSaneDimension = 65536;

constexpr char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char c : input) {
    out.push_back(AsciiLower(c));
  }
  return out;
}

std::string SanitizeSingleLine(std::string_view raw) {
  std::string out;
  out.reserve(std::min(raw.size(), kMaxSanitizedFieldLen));
  bool prev_space = true;
  for (char c : raw) {
    if (out.size() >= kMaxSanitizedFieldLen) {
      break;
    }
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc < 0x20 || uc == 0x7F || c == ' ') {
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
  return out;
}

int CodecSlotIndex(MediaCodecFamily family) {
  switch (family) {
    case MediaCodecFamily::kAv1:
      return 0;
    case MediaCodecFamily::kHevc:
      return 1;
    case MediaCodecFamily::kVp9:
      return 2;
    case MediaCodecFamily::kH264:
      return 3;
    case MediaCodecFamily::kUnknown:
      return -1;
  }
  return -1;
}

bool IsBetterResolution(int cand_w,
                        int cand_h,
                        ResolutionTier cand_tier,
                        int cur_w,
                        int cur_h,
                        ResolutionTier cur_tier) {
  if (cand_tier != cur_tier) {
    return static_cast<int>(cand_tier) > static_cast<int>(cur_tier);
  }
  const int64_t cand_area =
      static_cast<int64_t>(cand_w) * static_cast<int64_t>(cand_h);
  const int64_t cur_area =
      static_cast<int64_t>(cur_w) * static_cast<int64_t>(cur_h);
  if (cand_area != cur_area) {
    return cand_area > cur_area;
  }
  return std::max(cand_w, cand_h) > std::max(cur_w, cur_h);
}

std::string FormatCodecPillText(const CodecSupportEntry& entry) {
  std::string out = entry.label + ": ";
  if (entry.hw_decode && entry.hw_encode) {
    out += "Dec ";
    out += std::string(ResolutionTierToString(entry.max_decode_tier));
    out += " / Enc ";
    out += std::string(ResolutionTierToString(entry.max_encode_tier));
    return out;
  }
  if (entry.hw_decode) {
    out += "Dec ";
    out += std::string(ResolutionTierToString(entry.max_decode_tier));
    out += " / SW Enc";
    return out;
  }
  if (entry.hw_encode) {
    out += entry.decode_encrypted_only ? "DRM Dec / Enc " : "SW Dec / Enc ";
    out += std::string(ResolutionTierToString(entry.max_encode_tier));
    return out;
  }
  if (entry.decode_encrypted_only) {
    out += "DRM-only (";
    out += std::string(
        ResolutionTierToString(entry.encrypted_only_max_decode_tier));
    out += ")";
    return out;
  }
  out += "Software only";
  return out;
}

std::string PluralizeCount(size_t count,
                           std::string_view singular,
                           std::string_view plural) {
  return std::to_string(count) + " " +
         std::string(count == 1 ? singular : plural);
}

int64_t CooldownSecondsCeil(int64_t remaining_ms) {
  if (remaining_ms <= 0) {
    return 0;
  }
  return (remaining_ms + 999) / 1000;
}

}  // namespace

const CodecSupportEntry* HardwareCodecMatrix::FindCodec(
    MediaCodecFamily family) const {
  const int idx = CodecSlotIndex(family);
  if (idx < 0 || static_cast<size_t>(idx) >= codecs.size()) {
    return nullptr;
  }
  return &codecs[static_cast<size_t>(idx)];
}

std::string_view MediaCodecFamilyToId(MediaCodecFamily family) {
  switch (family) {
    case MediaCodecFamily::kAv1:
      return "av1";
    case MediaCodecFamily::kHevc:
      return "hevc";
    case MediaCodecFamily::kVp9:
      return "vp9";
    case MediaCodecFamily::kH264:
      return "h264";
    case MediaCodecFamily::kUnknown:
      return "unknown";
  }
  return "unknown";
}

std::string_view MediaCodecFamilyDisplayName(MediaCodecFamily family) {
  switch (family) {
    case MediaCodecFamily::kAv1:
      return "AV1";
    case MediaCodecFamily::kHevc:
      return "HEVC";
    case MediaCodecFamily::kVp9:
      return "VP9";
    case MediaCodecFamily::kH264:
      return "H.264";
    case MediaCodecFamily::kUnknown:
      return "Unknown";
  }
  return "Unknown";
}

std::string_view ResolutionTierToString(ResolutionTier tier) {
  switch (tier) {
    case ResolutionTier::kNone:
      return "None";
    case ResolutionTier::kSd:
      return "SD";
    case ResolutionTier::k720p:
      return "720p";
    case ResolutionTier::k1080p:
      return "1080p";
    case ResolutionTier::k1440p:
      return "1440p";
    case ResolutionTier::k4K:
      return "4K";
    case ResolutionTier::k8K:
      return "8K";
  }
  return "None";
}

std::string_view GpuBackendKindToString(GpuBackendKind kind) {
  switch (kind) {
    case GpuBackendKind::kUnavailable:
      return "unavailable";
    case GpuBackendKind::kSoftwareFallback:
      return "software_fallback";
    case GpuBackendKind::kGraphite:
      return "graphite";
    case GpuBackendKind::kVulkan:
      return "vulkan";
    case GpuBackendKind::kDirectML:
      return "directml";
    case GpuBackendKind::kHardwareDefault:
      return "hardware_default";
  }
  return "unavailable";
}

std::string_view WebRtcPolicyModeToString(WebRtcPolicyMode mode) {
  switch (mode) {
    case WebRtcPolicyMode::kDefaultPublicInterfaceOnly:
      return kWebRtcPolicyDefaultPublicInterfaceOnly;
    case WebRtcPolicyMode::kDisableNonProxiedUdp:
      return kWebRtcPolicyDisableNonProxiedUdp;
    case WebRtcPolicyMode::kOther:
      return "other";
    case WebRtcPolicyMode::kUnknown:
      return "unknown";
  }
  return "unknown";
}

std::string_view WebRtcCallReadinessToString(WebRtcCallReadiness readiness) {
  switch (readiness) {
    case WebRtcCallReadiness::kReady:
      return "ready";
    case WebRtcCallReadiness::kRestrictedUdpPolicy:
      return "restricted_udp";
    case WebRtcCallReadiness::kLimitedDevices:
      return "limited_devices";
    case WebRtcCallReadiness::kNoDevicesDetected:
      return "no_devices";
  }
  return "no_devices";
}

std::string_view DrmReadinessStateToString(DrmReadinessState state) {
  switch (state) {
    case DrmReadinessState::kNoWidevineEdgeHandoffAvailable:
      return "no_widevine_edge_handoff_available";
    case DrmReadinessState::kNoWidevineEdgeHandoffDisabled:
      return "no_widevine_edge_handoff_disabled";
    case DrmReadinessState::kNoWidevineUnsupportedPlatform:
      return "no_widevine_unsupported_platform";
    case DrmReadinessState::kDrmAvailable:
      return "drm_available";
  }
  return "no_widevine_unsupported_platform";
}

std::string_view GpuRecoveryBannerStateToString(GpuRecoveryBannerState state) {
  switch (state) {
    case GpuRecoveryBannerState::kHealthy:
      return "healthy";
    case GpuRecoveryBannerState::kRecoveredRecently:
      return "recovered_recently";
    case GpuRecoveryBannerState::kRepeatedCrashFallback:
      return "repeated_crash_fallback";
  }
  return "healthy";
}

ResolutionTier ClassifyResolutionTier(int max_width, int max_height) {
  if (max_width <= 0 || max_height <= 0) {
    return ResolutionTier::kNone;
  }
  const int w = std::min(max_width, kMaxSaneDimension);
  const int h = std::min(max_height, kMaxSaneDimension);
  const int long_side = std::max(w, h);
  const int short_side = std::min(w, h);

  if (long_side >= 7680 && short_side >= 4320) {
    return ResolutionTier::k8K;
  }
  if (long_side >= 3840 && short_side >= 2160) {
    return ResolutionTier::k4K;
  }
  if (long_side >= 2560 && short_side >= 1440) {
    return ResolutionTier::k1440p;
  }
  if (long_side >= 1920 && short_side >= 1080) {
    return ResolutionTier::k1080p;
  }
  if (long_side >= 1280 && short_side >= 720) {
    return ResolutionTier::k720p;
  }
  return ResolutionTier::kSd;
}

HardwareCodecMatrix BuildHardwareCodecMatrix(
    const std::vector<RawCodecProfileEntry>& decode_profiles,
    const std::vector<RawCodecProfileEntry>& encode_profiles,
    bool decode_allowed,
    bool encode_allowed) {
  static constexpr std::array<MediaCodecFamily, kTrackedCodecCount> kOrder = {
      MediaCodecFamily::kAv1,
      MediaCodecFamily::kHevc,
      MediaCodecFamily::kVp9,
      MediaCodecFamily::kH264,
  };

  HardwareCodecMatrix matrix;
  for (size_t i = 0; i < kOrder.size(); ++i) {
    CodecSupportEntry& entry = matrix.codecs[i];
    entry.family = kOrder[i];
    entry.id = std::string(MediaCodecFamilyToId(kOrder[i]));
    entry.label = std::string(MediaCodecFamilyDisplayName(kOrder[i]));
  }

  std::array<bool, kTrackedCodecCount> saw_encrypted_decode = {false, false,
                                                             false, false};

  if (decode_allowed) {
    for (const RawCodecProfileEntry& profile : decode_profiles) {
      if (profile.is_software_codec) {
        continue;
      }
      const int idx = CodecSlotIndex(profile.codec_family);
      if (idx < 0) {
        continue;
      }
      const int w = std::min(profile.max_width, kMaxSaneDimension);
      const int h = std::min(profile.max_height, kMaxSaneDimension);
      const ResolutionTier tier = ClassifyResolutionTier(w, h);
      if (tier == ResolutionTier::kNone) {
        continue;
      }
      CodecSupportEntry& slot = matrix.codecs[static_cast<size_t>(idx)];
      if (profile.encrypted_only) {
        saw_encrypted_decode[static_cast<size_t>(idx)] = true;
        if (static_cast<int>(tier) >
            static_cast<int>(slot.encrypted_only_max_decode_tier)) {
          slot.encrypted_only_max_decode_tier = tier;
        }
        continue;
      }
      if (!slot.hw_decode ||
          IsBetterResolution(w, h, tier, slot.max_decode_width,
                             slot.max_decode_height, slot.max_decode_tier)) {
        slot.hw_decode = true;
        slot.max_decode_width = w;
        slot.max_decode_height = h;
        slot.max_decode_tier = tier;
      }
    }
  }

  if (encode_allowed) {
    for (const RawCodecProfileEntry& profile : encode_profiles) {
      if (profile.is_software_codec || profile.encrypted_only) {
        continue;
      }
      const int idx = CodecSlotIndex(profile.codec_family);
      if (idx < 0) {
        continue;
      }
      const int w = std::min(profile.max_width, kMaxSaneDimension);
      const int h = std::min(profile.max_height, kMaxSaneDimension);
      const ResolutionTier tier = ClassifyResolutionTier(w, h);
      if (tier == ResolutionTier::kNone) {
        continue;
      }
      CodecSupportEntry& slot = matrix.codecs[static_cast<size_t>(idx)];
      if (!slot.hw_encode ||
          IsBetterResolution(w, h, tier, slot.max_encode_width,
                             slot.max_encode_height, slot.max_encode_tier)) {
        slot.hw_encode = true;
        slot.max_encode_width = w;
        slot.max_encode_height = h;
        slot.max_encode_tier = tier;
      }
    }
  }

  for (size_t i = 0; i < matrix.codecs.size(); ++i) {
    CodecSupportEntry& slot = matrix.codecs[i];
    slot.decode_encrypted_only = !slot.hw_decode && saw_encrypted_decode[i];
    if (slot.hw_decode) {
      matrix.any_hw_decode = true;
    }
    if (slot.hw_encode) {
      matrix.any_hw_encode = true;
    }
    slot.pill_text = FormatCodecPillText(slot);
  }
  return matrix;
}

GpuBackendSummary ClassifyGpuBackend(const MediaDiagnosticsInput& input) {
  GpuBackendSummary out;
  out.gpu_data_available = input.gpu_data_available;
  out.hardware_acceleration_active = input.hardware_acceleration_active;
  out.skia_backend = SanitizeSingleLine(input.skia_backend);
  out.gpu_renderer = SanitizeSingleLine(input.gpu_renderer);

  if (!input.gpu_data_available) {
    out.kind = GpuBackendKind::kUnavailable;
    out.id = std::string(GpuBackendKindToString(out.kind));
    out.label = "GPU status unavailable";
    out.summary =
        "Graphics and media capabilities have not been reported yet in this "
        "session.";
    return out;
  }

  const bool software =
      !input.hardware_acceleration_active || input.uses_software_renderer;
  out.software_fallback = software;
  if (software) {
    out.kind = GpuBackendKind::kSoftwareFallback;
    out.id = std::string(GpuBackendKindToString(out.kind));
    out.label = "Software fallback";
    out.summary =
        "Hardware graphics acceleration is not active. Video playback and "
        "calls will use CPU software codecs.";
    return out;
  }

  const std::string lower_skia = ToLowerAscii(out.skia_backend);
  out.graphite_enabled = input.skia_graphite_enabled ||
                         lower_skia.find("graphite") != std::string::npos;
  out.vulkan_supported = input.vulkan_supported ||
                         lower_skia.find("vulkan") != std::string::npos;
  out.directml_supported = input.directml_supported;

  if (out.graphite_enabled) {
    out.kind = GpuBackendKind::kGraphite;
  } else if (out.vulkan_supported) {
    out.kind = GpuBackendKind::kVulkan;
  } else if (out.directml_supported) {
    out.kind = GpuBackendKind::kDirectML;
  } else {
    out.kind = GpuBackendKind::kHardwareDefault;
  }
  out.id = std::string(GpuBackendKindToString(out.kind));

  std::vector<std::string> tags;
  if (out.graphite_enabled) {
    tags.emplace_back("Graphite");
  }
  if (out.directml_supported) {
    tags.emplace_back("DirectML");
  }
  if (out.vulkan_supported) {
    tags.emplace_back("Vulkan");
  }

  if (!tags.empty()) {
    out.label = "Hardware (";
    for (size_t i = 0; i < tags.size(); ++i) {
      if (i > 0) {
        out.label += ", ";
      }
      out.label += tags[i];
    }
    out.label += ")";
  } else if (!out.skia_backend.empty() &&
             ToLowerAscii(out.skia_backend) != "none") {
    out.label = "Hardware (" + out.skia_backend + ")";
  } else {
    out.label = "Hardware accelerated";
  }

  if (!out.gpu_renderer.empty()) {
    out.summary = out.label + " on " + out.gpu_renderer + ".";
  } else {
    out.summary = out.label + " active for compositing and media.";
  }
  return out;
}

WebRtcPolicyMode ParseWebRtcPolicyMode(std::string_view policy) {
  const std::string clean = ToLowerAscii(SanitizeSingleLine(policy));
  if (clean.empty()) {
    return WebRtcPolicyMode::kUnknown;
  }
  if (clean == kWebRtcPolicyDefaultPublicInterfaceOnly) {
    return WebRtcPolicyMode::kDefaultPublicInterfaceOnly;
  }
  if (clean == kWebRtcPolicyDisableNonProxiedUdp) {
    return WebRtcPolicyMode::kDisableNonProxiedUdp;
  }
  return WebRtcPolicyMode::kOther;
}

WebRtcReadinessSummary ClassifyWebRtcReadiness(
    const MediaDiagnosticsInput& input,
    bool hw_video_encode_available) {
  WebRtcReadinessSummary out;
  out.policy_mode = ParseWebRtcPolicyMode(input.webrtc_ip_handling_policy);
  out.devices_enumerated = input.capture_devices_enumerated;
  out.audio_input_count = input.audio_input_count;
  out.video_input_count = input.video_input_count;
  out.hw_video_encode_available = hw_video_encode_available;
  out.webrtc_policy_managed = input.webrtc_policy_managed;
  out.is_off_the_record = input.is_off_the_record;
  out.strict_udp_warning =
      out.policy_mode == WebRtcPolicyMode::kDisableNonProxiedUdp;
  out.can_switch_to_recommended_policy = out.strict_udp_warning &&
                                         !input.webrtc_policy_managed &&
                                         !input.is_off_the_record;

  switch (out.policy_mode) {
    case WebRtcPolicyMode::kDefaultPublicInterfaceOnly:
      out.policy_label = "Recommended (public IP only)";
      break;
    case WebRtcPolicyMode::kDisableNonProxiedUdp:
      out.policy_label = "Strict (non-proxied UDP blocked)";
      break;
    case WebRtcPolicyMode::kOther:
      out.policy_label = "Custom WebRTC policy";
      break;
    case WebRtcPolicyMode::kUnknown:
      out.policy_label = "Default (public IP only)";
      break;
  }

  const std::string device_phrase =
      out.devices_enumerated
          ? (PluralizeCount(out.audio_input_count, "microphone",
                            "microphones") +
             ", " + PluralizeCount(out.video_input_count, "camera", "cameras") +
             " detected.")
          : "Capture devices will be checked when a site asks for permission.";
  const std::string encode_phrase =
      hw_video_encode_available
          ? "Hardware video encode is available for calls."
          : "Video calls will use software encode (higher CPU usage).";

  if (out.strict_udp_warning) {
    out.readiness = WebRtcCallReadiness::kRestrictedUdpPolicy;
    out.readiness_id = std::string(WebRtcCallReadinessToString(out.readiness));
    out.badge_label = "Strict UDP policy";
    out.summary =
        "WebRTC policy disable_non_proxied_udp blocks direct UDP traffic, "
        "which can prevent peer-to-peer calls from connecting on strict "
        "corporate or NAT networks. " +
        device_phrase + " " + encode_phrase;
    if (input.webrtc_policy_managed) {
      out.remediation =
          "Your organization manages this WebRTC policy. Ask your "
          "administrator if voice or video calls fail to connect.";
    } else if (input.is_off_the_record) {
      out.remediation =
          "Open a normal window to switch WebRTC policy to Recommended "
          "(public IP only) if calls fail to connect.";
    } else {
      out.remediation =
          "Switch to Recommended (public IP only) to allow reliable calls "
          "while still hiding your local network IP.";
    }
    return out;
  }

  if (out.devices_enumerated && out.audio_input_count == 0 &&
      out.video_input_count == 0) {
    out.readiness = WebRtcCallReadiness::kNoDevicesDetected;
    out.readiness_id = std::string(WebRtcCallReadinessToString(out.readiness));
    out.badge_label = "No mic or camera";
    out.summary = device_phrase + " " + encode_phrase;
    out.remediation =
        "Connect a microphone or camera and verify OS privacy permissions "
        "before joining a call.";
    return out;
  }

  if (out.devices_enumerated &&
      (out.audio_input_count == 0 || out.video_input_count == 0)) {
    out.readiness = WebRtcCallReadiness::kLimitedDevices;
    out.readiness_id = std::string(WebRtcCallReadinessToString(out.readiness));
    out.badge_label = out.audio_input_count > 0 ? "Audio ready (no camera)"
                                                : "Camera only (no mic)";
    out.summary = device_phrase + " " + encode_phrase;
    out.remediation =
        out.audio_input_count > 0
            ? "Audio calls are ready. Connect a camera if you need video."
            : "No microphone was detected. Connect a microphone for voice "
              "calls.";
    return out;
  }

  out.readiness = WebRtcCallReadiness::kReady;
  out.readiness_id = std::string(WebRtcCallReadinessToString(out.readiness));
  out.badge_label = "Call ready";
  out.summary = device_phrase + " " + encode_phrase;
  if (!hw_video_encode_available) {
    out.remediation =
        "Calls work normally using CPU encoding. Keep other heavy tabs closed "
        "for smoother video.";
  }
  return out;
}

DrmReadinessSummary ClassifyDrmReadiness(const MediaDiagnosticsInput& input) {
  DrmReadinessSummary out;
  if (input.drm_playback_available) {
    out.state = DrmReadinessState::kDrmAvailable;
    out.state_id = std::string(DrmReadinessStateToString(out.state));
    out.badge_label = "DRM available";
    out.widevine_cdm_available = true;
    out.edge_handoff_available = input.edge_handoff_supported;
    out.edge_handoff_enabled = false;
    out.summary = "DRM playback is reported available in this build.";
    return out;
  }

  out.widevine_cdm_available = false;
  out.edge_handoff_available = input.edge_handoff_supported;
  out.edge_handoff_enabled =
      input.edge_handoff_supported && !input.edge_handoff_globally_disabled;

  if (out.edge_handoff_enabled) {
    out.state = DrmReadinessState::kNoWidevineEdgeHandoffAvailable;
    out.state_id = std::string(DrmReadinessStateToString(out.state));
    out.badge_label = "No Widevine CDM";
    out.summary =
        "This open-source build does not include the proprietary Widevine "
        "CDM. DRM streaming sites such as Netflix, Spotify, and Disney+ "
        "cannot play directly here.";
    out.note =
        "Explicit opt-in Microsoft Edge handoff is ready when you choose to "
        "open a DRM page in Edge. Open-web video works normally.";
    return out;
  }

  if (out.edge_handoff_available && input.edge_handoff_globally_disabled) {
    out.state = DrmReadinessState::kNoWidevineEdgeHandoffDisabled;
    out.state_id = std::string(DrmReadinessStateToString(out.state));
    out.badge_label = "No Widevine CDM";
    out.summary =
        "This open-source build does not include the proprietary Widevine "
        "CDM. DRM streaming sites such as Netflix, Spotify, and Disney+ "
        "cannot play directly here.";
    out.note =
        "Opt-in Microsoft Edge handoff prompts are currently turned off in "
        "your profile preferences.";
    return out;
  }

  out.state = DrmReadinessState::kNoWidevineUnsupportedPlatform;
  out.state_id = std::string(DrmReadinessStateToString(out.state));
  out.badge_label = "No Widevine CDM";
  out.summary =
      "This open-source build does not include the proprietary Widevine CDM, "
      "so DRM streaming services (Netflix, Spotify, Disney+) cannot play "
      "directly.";
  out.note = "Microsoft Edge handoff is only available on Windows.";
  return out;
}

GpuRecoveryController::GpuRecoveryController() = default;
GpuRecoveryController::~GpuRecoveryController() = default;

void GpuRecoveryController::PruneExpiredLocked(int64_t now_ms) {
  if (now_ms < 0) {
    return;
  }
  const int64_t cutoff =
      now_ms >= kGpuCrashRollingWindowMs ? now_ms - kGpuCrashRollingWindowMs : 0;
  std::vector<int64_t> kept;
  kept.reserve(crash_timestamps_ms_.size());
  for (int64_t ts : crash_timestamps_ms_) {
    if (ts >= cutoff && ts <= now_ms) {
      kept.push_back(ts);
    }
  }
  crash_timestamps_ms_ = std::move(kept);
}

size_t GpuRecoveryController::CountRecentCrashes(int64_t now_ms) const {
  if (now_ms < 0) {
    return 0;
  }
  const int64_t cutoff =
      now_ms >= kGpuCrashRollingWindowMs ? now_ms - kGpuCrashRollingWindowMs : 0;
  size_t count = 0;
  for (int64_t ts : crash_timestamps_ms_) {
    if (ts >= cutoff && ts <= now_ms) {
      ++count;
    }
  }
  return count;
}

void GpuRecoveryController::RecordGpuCrash(int64_t now_ms) {
  if (now_ms < 0) {
    return;
  }
  PruneExpiredLocked(now_ms);
  if (crash_timestamps_ms_.size() >= kMaxTrackedCrashTimestamps) {
    crash_timestamps_ms_.erase(crash_timestamps_ms_.begin());
  }
  crash_timestamps_ms_.push_back(now_ms);
}

GpuRecoveryStatus GpuRecoveryController::EvaluateStatus(int64_t now_ms) const {
  GpuRecoveryStatus status;
  status.recent_crash_count = CountRecentCrashes(now_ms);

  if (status.recent_crash_count >= kRepeatedCrashThreshold) {
    status.banner_state = GpuRecoveryBannerState::kRepeatedCrashFallback;
    status.banner_visible = true;
    status.banner_text =
        "The graphics process crashed multiple times recently. Pages may fall "
        "back to software rendering; restart the GPU process below or disable "
        "Hardware acceleration in Protection settings.";
  } else if (status.recent_crash_count > 0) {
    status.banner_state = GpuRecoveryBannerState::kRecoveredRecently;
    status.banner_visible = true;
    status.banner_text =
        "The GPU and media process recovered from a recent crash. If video "
        "or WebGL still looks stuck, restart it below.";
  } else {
    status.banner_state = GpuRecoveryBannerState::kHealthy;
    status.banner_visible = false;
  }
  status.banner_state_id =
      std::string(GpuRecoveryBannerStateToString(status.banner_state));

  if (now_ms < 0) {
    status.can_restart_now = false;
    status.cooldown_remaining_ms = kGpuRestartCooldownMs;
    return status;
  }

  if (has_restart_) {
    if (now_ms < last_restart_ms_) {
      // Fail closed on non-monotonic timestamps.
      status.can_restart_now = false;
      status.cooldown_remaining_ms = kGpuRestartCooldownMs;
    } else {
      const int64_t elapsed_ms = now_ms - last_restart_ms_;
      if (elapsed_ms < kGpuRestartCooldownMs) {
        status.can_restart_now = false;
        status.cooldown_remaining_ms = kGpuRestartCooldownMs - elapsed_ms;
      } else {
        status.can_restart_now = true;
        status.cooldown_remaining_ms = 0;
      }
    }
  } else {
    status.can_restart_now = true;
    status.cooldown_remaining_ms = 0;
  }

  return status;
}

GpuRestartDecision GpuRecoveryController::RequestGpuRestart(int64_t now_ms) {
  GpuRestartDecision decision;
  if (now_ms < 0) {
    decision.allowed = false;
    decision.cooldown_remaining_ms = kGpuRestartCooldownMs;
    decision.status_message =
        "GPU restart is temporarily unavailable. Please wait 10s.";
    return decision;
  }

  const GpuRecoveryStatus status = EvaluateStatus(now_ms);
  if (!status.can_restart_now) {
    decision.allowed = false;
    decision.cooldown_remaining_ms = status.cooldown_remaining_ms;
    const int64_t wait_secs =
        std::max<int64_t>(1, CooldownSecondsCeil(status.cooldown_remaining_ms));
    decision.status_message =
        "Please wait " + std::to_string(wait_secs) +
        "s before restarting the GPU process again.";
    return decision;
  }

  has_restart_ = true;
  last_restart_ms_ = now_ms;
  decision.allowed = true;
  decision.cooldown_remaining_ms = kGpuRestartCooldownMs;
  decision.status_message =
      "Restarting GPU and media process. Wait 10s before restarting again.";
  return decision;
}

void GpuRecoveryController::Reset() {
  crash_timestamps_ms_.clear();
  has_restart_ = false;
  last_restart_ms_ = 0;
}

MediaDiagnosticsReport ClassifyMediaDiagnostics(
    const MediaDiagnosticsInput& input) {
  MediaDiagnosticsReport report;
  report.gpu_backend = ClassifyGpuBackend(input);

  const bool hw_active =
      input.gpu_data_available && input.hardware_acceleration_active &&
      !input.uses_software_renderer;
  const bool decode_allowed = hw_active && input.video_decode_accelerated;
  const bool encode_allowed = hw_active && input.video_encode_accelerated;

  report.codecs = BuildHardwareCodecMatrix(
      input.decode_profiles, input.encode_profiles, decode_allowed,
      encode_allowed);
  report.webrtc = ClassifyWebRtcReadiness(input, report.codecs.any_hw_encode);
  report.drm = ClassifyDrmReadiness(input);
  report.recovery = input.recovery;
  if (report.recovery.banner_state_id.empty()) {
    report.recovery.banner_state_id =
        std::string(GpuRecoveryBannerStateToString(report.recovery.banner_state));
  }
  report.has_attention_item = report.recovery.banner_visible ||
                              report.webrtc.strict_udp_warning ||
                              report.gpu_backend.software_fallback;
  return report;
}

}  // namespace boring::media
