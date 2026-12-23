// Copyright 2026 boring. BSD style license.

// The chrome/browser half of components/boring/performance/gpu_diagnostics.h
// and components/boring/media/media_diagnostics.h.
// Built into chrome/browser/ui/views/toolbar:impl (see cui-toolbar.patch),
// mirroring boring_memory_saver_bridge.cc so components/boring/protection and
// BoringMediaPopup can display GPU/WebGL/SkiaGraphite, hardware codec, WebRTC
// call-readiness, DRM status, and crash-recovery controls without GN cycles.

#include "components/boring/performance/gpu_diagnostics.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include "base/no_destructor.h"
#include "base/synchronization/lock.h"
#include "base/time/time.h"
#include "build/build_config.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/media/webrtc/media_capture_devices_dispatcher.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/common/pref_names.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/media/media_diagnostics.h"
#include "components/prefs/pref_service.h"
#include "content/public/browser/gpu_data_manager.h"
#include "content/public/browser/gpu_data_manager_observer.h"
#include "content/public/browser/gpu_utils.h"
#include "gpu/config/gpu_feature_info.h"
#include "gpu/config/gpu_feature_type.h"
#include "gpu/config/gpu_info.h"
#include "gpu/config/gpu_preferences.h"
#include "gpu/vulkan/buildflags.h"
#include "ui/gl/buildflags.h"

namespace boring::performance {

namespace {

GpuFeatureState MapFeatureStatus(gpu::GpuFeatureStatus status) {
  switch (status) {
    case gpu::kGpuFeatureStatusEnabled:
      return GpuFeatureState::kEnabled;
    case gpu::kGpuFeatureStatusSoftware:
      return GpuFeatureState::kSoftware;
    case gpu::kGpuFeatureStatusDisabled:
      return GpuFeatureState::kDisabled;
    case gpu::kGpuFeatureStatusBlocklisted:
      return GpuFeatureState::kBlocklisted;
    case gpu::kGpuFeatureStatusUndefined:
    case gpu::kGpuFeatureStatusMax:
      return GpuFeatureState::kUnknown;
  }
  return GpuFeatureState::kUnknown;
}

}  // namespace

GpuDiagnosticsReport GetGpuDiagnosticsReport() {
  GpuDiagnosticsInput input;
#if BUILDFLAG(ENABLE_SWIFTSHADER)
  input.swiftshader_compiled_in = true;
#else
  input.swiftshader_compiled_in = false;
#endif

  PrefService* local_state =
      g_browser_process ? g_browser_process->local_state() : nullptr;
  if (local_state &&
      local_state->FindPreference(::prefs::kHardwareAccelerationModeEnabled)) {
    input.hardware_acceleration_pref_enabled =
        local_state->GetBoolean(::prefs::kHardwareAccelerationModeEnabled);
    input.hardware_acceleration_managed = local_state->IsManagedPreference(
        ::prefs::kHardwareAccelerationModeEnabled);
    if (local_state->FindPreference(
            ::prefs::kHardwareAccelerationModePrevious)) {
      const bool startup_pref =
          local_state->GetBoolean(::prefs::kHardwareAccelerationModePrevious);
      input.restart_required =
          input.hardware_acceleration_pref_enabled != startup_pref;
    }
  }

  content::GpuDataManager* manager =
      content::GpuDataManager::Initialized()
          ? content::GpuDataManager::GetInstance()
          : nullptr;
  if (!manager) {
    return ClassifyGpuDiagnostics(input);
  }

  input.gpu_data_available = true;
  input.hardware_acceleration_active = manager->HardwareAccelerationEnabled();
  input.gpu_rasterization_for_ui = manager->IsGpuRasterizationForUIEnabled();

  std::string blocked_reason;
  input.gpu_access_allowed = manager->GpuAccessAllowed(&blocked_reason);
  input.gpu_access_blocked_reason = std::move(blocked_reason);

  const gpu::GPUInfo gpu_info = manager->GetGPUInfo();
  const gpu::GPUInfo::GPUDevice& active_gpu = gpu_info.active_gpu();
  input.uses_swiftshader = gpu_info.UsesSwiftShader();
  input.active_gpu_is_software = active_gpu.IsSoftwareRenderer();
  input.gpu_vendor = !active_gpu.vendor_string.empty()
                         ? active_gpu.vendor_string
                         : gpu_info.gl_vendor;
  input.gpu_renderer = !active_gpu.device_string.empty()
                           ? active_gpu.device_string
                           : gpu_info.gl_renderer;
  input.driver_version = active_gpu.driver_version;
  input.skia_backend = gpu::SkiaBackendTypeToString(gpu_info.skia_backend_type);

  input.features.canvas_2d = MapFeatureStatus(
      manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_ACCELERATED_2D_CANVAS));
  input.features.webgl = MapFeatureStatus(
      manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_ACCELERATED_WEBGL));
  input.features.webgl2 = MapFeatureStatus(
      manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_ACCELERATED_WEBGL2));
  input.features.video_decode = MapFeatureStatus(
      manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_ACCELERATED_VIDEO_DECODE));
  input.features.rasterization = MapFeatureStatus(
      manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_GPU_TILE_RASTERIZATION));
  input.features.skia_graphite = MapFeatureStatus(
      manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_SKIA_GRAPHITE));

  return ClassifyGpuDiagnostics(input);
}

bool SetHardwareAccelerationEnabled(bool enabled) {
  PrefService* local_state =
      g_browser_process ? g_browser_process->local_state() : nullptr;
  if (!local_state ||
      !local_state->FindPreference(::prefs::kHardwareAccelerationModeEnabled) ||
      local_state->IsManagedPreference(
          ::prefs::kHardwareAccelerationModeEnabled)) {
    return false;
  }
  const bool current =
      local_state->GetBoolean(::prefs::kHardwareAccelerationModeEnabled);
  if (current == enabled) {
    return false;
  }
  local_state->SetBoolean(::prefs::kHardwareAccelerationModeEnabled, enabled);
  return true;
}

}  // namespace boring::performance

namespace boring::media {

namespace {

// Matches components/boring/drm_handoff/drm_handoff.h without requiring an
// extra GN dependency from chrome/browser/ui/views/toolbar:impl.
constexpr char kDrmHandoffNeverAskPref[] = "boring.drm_handoff.never_ask";

int64_t NowMonotonicMs() {
  return (base::TimeTicks::Now() - base::TimeTicks()).InMilliseconds();
}

MediaCodecFamily MapVideoCodecProfile(gpu::VideoCodecProfile profile) {
  switch (profile) {
    case gpu::H264PROFILE_BASELINE:
    case gpu::H264PROFILE_MAIN:
    case gpu::H264PROFILE_EXTENDED:
    case gpu::H264PROFILE_HIGH:
    case gpu::H264PROFILE_HIGH10PROFILE:
    case gpu::H264PROFILE_HIGH422PROFILE:
    case gpu::H264PROFILE_HIGH444PREDICTIVEPROFILE:
    case gpu::H264PROFILE_SCALABLEBASELINE:
    case gpu::H264PROFILE_SCALABLEHIGH:
    case gpu::H264PROFILE_STEREOHIGH:
    case gpu::H264PROFILE_MULTIVIEWHIGH:
      return MediaCodecFamily::kH264;
    case gpu::VP9PROFILE_PROFILE0:
    case gpu::VP9PROFILE_PROFILE1:
    case gpu::VP9PROFILE_PROFILE2:
    case gpu::VP9PROFILE_PROFILE3:
      return MediaCodecFamily::kVp9;
    case gpu::HEVCPROFILE_MAIN:
    case gpu::HEVCPROFILE_MAIN10:
    case gpu::HEVCPROFILE_MAIN_STILL_PICTURE:
    case gpu::HEVCPROFILE_REXT:
    case gpu::HEVCPROFILE_HIGH_THROUGHPUT:
    case gpu::HEVCPROFILE_MULTIVIEW_MAIN:
    case gpu::HEVCPROFILE_SCALABLE_MAIN:
    case gpu::HEVCPROFILE_3D_MAIN:
    case gpu::HEVCPROFILE_SCREEN_EXTENDED:
    case gpu::HEVCPROFILE_SCALABLE_REXT:
    case gpu::HEVCPROFILE_HIGH_THROUGHPUT_SCREEN_EXTENDED:
      return MediaCodecFamily::kHevc;
    case gpu::AV1PROFILE_PROFILE_MAIN:
    case gpu::AV1PROFILE_PROFILE_HIGH:
    case gpu::AV1PROFILE_PROFILE_PRO:
      return MediaCodecFamily::kAv1;
    default:
      return MediaCodecFamily::kUnknown;
  }
}

// Process-lifetime observer for GPU process crashes plus rate-limited restart
// controller. Lives in base::NoDestructor so it never triggers exit-time
// destructors or leaves a dangling GpuDataManagerObserver pointer.
class GpuCrashRecoveryTracker : public content::GpuDataManagerObserver {
 public:
  static GpuCrashRecoveryTracker* GetInstance() {
    static base::NoDestructor<GpuCrashRecoveryTracker> instance;
    return instance.get();
  }

  void EnsureObserving() {
    if (observing_.load(std::memory_order_acquire)) {
      return;
    }
    if (!content::GpuDataManager::Initialized()) {
      return;
    }
    content::GpuDataManager* manager = content::GpuDataManager::GetInstance();
    if (!manager) {
      return;
    }
    // Register outside lock_ to avoid lock-order inversion with GpuDataManager.
    if (!observing_.exchange(true, std::memory_order_acq_rel)) {
      manager->AddObserver(this);
    }
  }

  // content::GpuDataManagerObserver:
  void OnGpuProcessCrashed() override {
    const int64_t now_ms = NowMonotonicMs();
    base::AutoLock lock(lock_);
    controller_.RecordGpuCrash(now_ms);
  }

  GpuRecoveryStatus GetStatus() {
    EnsureObserving();
    const int64_t now_ms = NowMonotonicMs();
    base::AutoLock lock(lock_);
    return controller_.EvaluateStatus(now_ms);
  }

  GpuRestartDecision TryRestart() {
    EnsureObserving();
    const int64_t now_ms = NowMonotonicMs();
    GpuRestartDecision decision;
    {
      base::AutoLock lock(lock_);
      decision = controller_.RequestGpuRestart(now_ms);
    }
    if (decision.allowed) {
      content::KillGpuProcess();
    }
    return decision;
  }

 private:
  friend class base::NoDestructor<GpuCrashRecoveryTracker>;
  GpuCrashRecoveryTracker() = default;
  ~GpuCrashRecoveryTracker() override = default;

  std::atomic<bool> observing_{false};
  base::Lock lock_;
  GpuRecoveryController controller_;
};

}  // namespace

MediaDiagnosticsReport GetMediaDiagnosticsReport(Profile* profile) {
  MediaDiagnosticsInput input;
  input.drm_playback_available = boring::kDrmPlaybackAvailable;
#if BUILDFLAG(IS_WIN)
  input.edge_handoff_supported = true;
#else
  input.edge_handoff_supported = false;
#endif

  if (profile) {
    input.is_off_the_record = profile->IsOffTheRecord();
    if (PrefService* prefs = profile->GetPrefs()) {
      if (prefs->FindPreference(::prefs::kWebRTCIPHandlingPolicy)) {
        input.webrtc_ip_handling_policy =
            prefs->GetString(::prefs::kWebRTCIPHandlingPolicy);
        input.webrtc_policy_managed =
            prefs->IsManagedPreference(::prefs::kWebRTCIPHandlingPolicy);
      }
      if (prefs->FindPreference(kDrmHandoffNeverAskPref)) {
        input.edge_handoff_globally_disabled =
            prefs->GetBoolean(kDrmHandoffNeverAskPref);
      }
    }
  }

  // Read-only capture-device counts ONLY (.size()); never read device names,
  // IDs, group IDs, or serials to prevent fingerprinting or PII exposure.
  if (MediaCaptureDevicesDispatcher* dispatcher =
          MediaCaptureDevicesDispatcher::GetInstance()) {
    input.capture_devices_enumerated = true;
    input.audio_input_count = dispatcher->GetAudioCaptureDevices().size();
    input.video_input_count = dispatcher->GetVideoCaptureDevices().size();
  }

  GpuCrashRecoveryTracker* tracker = GpuCrashRecoveryTracker::GetInstance();
  input.recovery = tracker->GetStatus();

  content::GpuDataManager* manager =
      content::GpuDataManager::Initialized()
          ? content::GpuDataManager::GetInstance()
          : nullptr;
  if (manager) {
    input.gpu_data_available = true;
    input.hardware_acceleration_active = manager->HardwareAccelerationEnabled();
    input.video_decode_accelerated =
        manager->GetFeatureStatus(
            gpu::GPU_FEATURE_TYPE_ACCELERATED_VIDEO_DECODE) ==
        gpu::kGpuFeatureStatusEnabled;
    input.video_encode_accelerated =
        manager->GetFeatureStatus(
            gpu::GPU_FEATURE_TYPE_ACCELERATED_VIDEO_ENCODE) ==
        gpu::kGpuFeatureStatusEnabled;
    input.skia_graphite_enabled =
        manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_SKIA_GRAPHITE) ==
        gpu::kGpuFeatureStatusEnabled;
    input.vulkan_supported =
        manager->GetFeatureStatus(gpu::GPU_FEATURE_TYPE_VULKAN) ==
        gpu::kGpuFeatureStatusEnabled;

    const gpu::GPUInfo gpu_info = manager->GetGPUInfo();
    const gpu::GPUInfo::GPUDevice& active_gpu = gpu_info.active_gpu();
    input.uses_software_renderer =
        gpu_info.UsesSwiftShader() || active_gpu.IsSoftwareRenderer();
    input.skia_backend =
        gpu::SkiaBackendTypeToString(gpu_info.skia_backend_type);
    input.gpu_renderer = !active_gpu.device_string.empty()
                             ? active_gpu.device_string
                             : gpu_info.gl_renderer;

#if BUILDFLAG(IS_WIN)
    input.directml_supported = gpu_info.directml_feature_level > 0;
    if (gpu_info.vulkan_version > 0) {
      input.vulkan_supported = true;
    }
#endif
#if BUILDFLAG(ENABLE_VULKAN)
    if (gpu_info.hardware_supports_vulkan) {
      input.vulkan_supported = true;
    }
#endif

    input.decode_profiles.reserve(
        gpu_info.video_decode_accelerator_supported_profiles.size());
    for (const gpu::VideoDecodeAcceleratorSupportedProfile& p :
         gpu_info.video_decode_accelerator_supported_profiles) {
      const MediaCodecFamily family = MapVideoCodecProfile(p.profile);
      if (family == MediaCodecFamily::kUnknown) {
        continue;
      }
      RawCodecProfileEntry entry;
      entry.codec_family = family;
      entry.max_width = p.max_resolution.width();
      entry.max_height = p.max_resolution.height();
      entry.encrypted_only = p.encrypted_only;
      entry.is_software_codec = false;
      input.decode_profiles.push_back(entry);
    }

    input.encode_profiles.reserve(
        gpu_info.video_encode_accelerator_supported_profiles.size());
    for (const gpu::VideoEncodeAcceleratorSupportedProfile& p :
         gpu_info.video_encode_accelerator_supported_profiles) {
      const MediaCodecFamily family = MapVideoCodecProfile(p.profile);
      if (family == MediaCodecFamily::kUnknown) {
        continue;
      }
      RawCodecProfileEntry entry;
      entry.codec_family = family;
      entry.max_width = p.max_resolution.width();
      entry.max_height = p.max_resolution.height();
      entry.encrypted_only = false;
      entry.is_software_codec = p.is_software_codec;
      input.encode_profiles.push_back(entry);
    }
  }

  return ClassifyMediaDiagnostics(input);
}

GpuRecoveryStatus GetGpuRecoveryStatus() {
  return GpuCrashRecoveryTracker::GetInstance()->GetStatus();
}

GpuRestartDecision TryRestartGpuProcess() {
  return GpuCrashRecoveryTracker::GetInstance()->TryRestart();
}

bool SetWebRtcIpHandlingPolicyForProfile(Profile* profile,
                                         std::string_view policy) {
  if (!profile || profile->IsOffTheRecord()) {
    return false;
  }
  if (!boring::IsValidBoringWebRtcPolicy(policy)) {
    return false;
  }
  PrefService* prefs = profile->GetPrefs();
  if (!prefs) {
    return false;
  }
  const PrefService::Preference* pref =
      prefs->FindPreference(::prefs::kWebRTCIPHandlingPolicy);
  if (!pref || prefs->IsManagedPreference(::prefs::kWebRTCIPHandlingPolicy) ||
      !pref->IsUserModifiable()) {
    return false;
  }
  if (prefs->GetString(::prefs::kWebRTCIPHandlingPolicy) == policy) {
    return false;
  }
  prefs->SetString(::prefs::kWebRTCIPHandlingPolicy, std::string(policy));
  return true;
}

}  // namespace boring::media
