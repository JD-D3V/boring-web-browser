// Copyright 2026 boring. BSD style license.

// The chrome/browser half of components/boring/performance/gpu_diagnostics.h.
// Built into chrome/browser/ui/views/toolbar:impl (see toolbar-buttons.patch),
// mirroring boring_memory_saver_bridge.cc so components/boring/protection can
// display GPU/WebGL/SkiaGraphite diagnostics and control Local State hardware
// acceleration without a GN cycle back into chrome/browser.

#include "components/boring/performance/gpu_diagnostics.h"

#include <string>

#include "chrome/browser/browser_process.h"
#include "chrome/common/pref_names.h"
#include "components/prefs/pref_service.h"
#include "content/public/browser/gpu_data_manager.h"
#include "gpu/config/gpu_feature_info.h"
#include "gpu/config/gpu_feature_type.h"
#include "gpu/config/gpu_info.h"
#include "gpu/config/gpu_preferences.h"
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
      local_state->FindPreference(prefs::kHardwareAccelerationModeEnabled)) {
    input.hardware_acceleration_pref_enabled =
        local_state->GetBoolean(prefs::kHardwareAccelerationModeEnabled);
    input.hardware_acceleration_managed = local_state->IsManagedPreference(
        prefs::kHardwareAccelerationModeEnabled);
    if (local_state->FindPreference(prefs::kHardwareAccelerationModePrevious)) {
      const bool startup_pref =
          local_state->GetBoolean(prefs::kHardwareAccelerationModePrevious);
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
      !local_state->FindPreference(prefs::kHardwareAccelerationModeEnabled) ||
      local_state->IsManagedPreference(
          prefs::kHardwareAccelerationModeEnabled)) {
    return false;
  }
  const bool current =
      local_state->GetBoolean(prefs::kHardwareAccelerationModeEnabled);
  if (current == enabled) {
    return false;
  }
  local_state->SetBoolean(prefs::kHardwareAccelerationModeEnabled, enabled);
  return true;
}

}  // namespace boring::performance
