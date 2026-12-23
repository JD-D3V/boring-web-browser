// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PERFORMANCE_GPU_DIAGNOSTICS_H_
#define COMPONENTS_BORING_PERFORMANCE_GPU_DIAGNOSTICS_H_

#include <string>
#include <string_view>

// Pure C++20 GPU, WebGL, software-rendering fallback, and SkiaGraphite
// resilience diagnostics. Zero Chromium headers so offline C++20 tests can
// compile and verify every classification path directly.
//
// The Chromium-side bridge functions (GetGpuDiagnosticsReport and
// SetHardwareAccelerationEnabled) are declared at the bottom of this header
// and defined in chrome/browser/ui/views/boring/boring_gpu_diagnostics_bridge.cc
// (built into chrome/browser/ui/views/toolbar:impl, mirroring memory_saver.h).

namespace boring::performance {

enum class GpuFeatureState {
  kEnabled = 0,
  kSoftware,
  kDisabled,
  kBlocklisted,
  kUnavailable,
  kUnknown,
};

enum class GpuHealthMode {
  kHardwareAccelerated = 0,
  kSoftwareFallback,
  kWebGlUnavailable,
  kDisabledByUser,
  kDisabledByPolicy,
  kUnavailable,
};

struct GpuFeatureStatuses {
  GpuFeatureState canvas_2d = GpuFeatureState::kUnknown;
  GpuFeatureState webgl = GpuFeatureState::kUnknown;
  GpuFeatureState webgl2 = GpuFeatureState::kUnknown;
  GpuFeatureState video_decode = GpuFeatureState::kUnknown;
  GpuFeatureState rasterization = GpuFeatureState::kUnknown;
  GpuFeatureState skia_graphite = GpuFeatureState::kUnknown;
};

struct GpuDiagnosticsInput {
  bool gpu_data_available = false;
  bool hardware_acceleration_active = false;
  bool hardware_acceleration_pref_enabled = true;
  bool hardware_acceleration_managed = false;
  bool gpu_access_allowed = true;
  std::string gpu_access_blocked_reason;
  bool gpu_rasterization_for_ui = false;
  bool uses_swiftshader = false;
  bool swiftshader_compiled_in = false;
  bool active_gpu_is_software = false;
  bool restart_required = false;
  std::string gpu_vendor;
  std::string gpu_renderer;
  std::string driver_version;
  std::string skia_backend;
  GpuFeatureStatuses features;
};

struct GpuDiagnosticsReport {
  bool available = false;
  GpuHealthMode mode = GpuHealthMode::kUnavailable;
  std::string mode_id;
  std::string badge_label;
  bool warning = false;
  bool webgl_available = false;
  bool skia_graphite_enabled = false;
  bool virtual_or_software_adapter = false;
  bool hardware_acceleration_pref_enabled = true;
  bool hardware_acceleration_managed = false;
  bool hardware_acceleration_active = false;
  bool gpu_rasterization_for_ui = false;
  bool restart_required = false;
  std::string adapter_summary;
  std::string skia_backend;
  std::string summary;
  std::string guidance;
  GpuFeatureStatuses features;
};

std::string_view GpuFeatureStateToString(GpuFeatureState state);
std::string_view GpuFeatureStatePillLabel(GpuFeatureState state);
std::string_view GpuHealthModeToString(GpuHealthMode mode);

// Returns true when vendor/renderer identifies a software rasterizer, VM
// display driver, or remote desktop basic display adapter.
bool IsSoftwareOrVirtualAdapter(std::string_view vendor,
                                std::string_view renderer);

// Pure classifier translating GpuDataManager + Local State inputs into a calm,
// plain-language diagnostics report with actionable remediation guidance.
GpuDiagnosticsReport ClassifyGpuDiagnostics(const GpuDiagnosticsInput& input);

// Defined in chrome/browser/ui/views/boring/boring_gpu_diagnostics_bridge.cc.
GpuDiagnosticsReport GetGpuDiagnosticsReport();

// Updates Local State prefs::kHardwareAccelerationModeEnabled when not managed
// by enterprise policy. Returns true when the pref value changed.
bool SetHardwareAccelerationEnabled(bool enabled);

}  // namespace boring::performance

#endif  // COMPONENTS_BORING_PERFORMANCE_GPU_DIAGNOSTICS_H_
