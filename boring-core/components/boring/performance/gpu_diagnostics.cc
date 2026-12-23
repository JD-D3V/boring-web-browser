// Copyright 2026 boring. BSD style license.

#include "components/boring/performance/gpu_diagnostics.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace boring::performance {

namespace {

constexpr size_t kMaxSanitizedFieldLen = 192;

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
    if (uc < 0x20 || uc == 0x7F) {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (c == ' ') {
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

bool ContainsAnyMarker(std::string_view haystack,
                       const std::string_view* markers,
                       size_t count) {
  for (size_t i = 0; i < count; ++i) {
    if (haystack.find(markers[i]) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

bool IsFeatureUsable(GpuFeatureState state) {
  return state == GpuFeatureState::kEnabled ||
         state == GpuFeatureState::kSoftware;
}

std::string BuildAdapterSummary(std::string_view vendor,
                                std::string_view renderer,
                                std::string_view driver_version) {
  const std::string clean_vendor = SanitizeSingleLine(vendor);
  const std::string clean_renderer = SanitizeSingleLine(renderer);
  const std::string clean_driver = SanitizeSingleLine(driver_version);

  std::string base;
  if (!clean_renderer.empty()) {
    base = clean_renderer;
  } else if (!clean_vendor.empty()) {
    base = clean_vendor;
  } else {
    return "No hardware graphics adapter reported";
  }

  if (!clean_driver.empty() && base.find(clean_driver) == std::string::npos) {
    base += " (driver ";
    base += clean_driver;
    base += ")";
  }
  return base;
}

}  // namespace

std::string_view GpuFeatureStateToString(GpuFeatureState state) {
  switch (state) {
    case GpuFeatureState::kEnabled:
      return "enabled";
    case GpuFeatureState::kSoftware:
      return "software";
    case GpuFeatureState::kDisabled:
      return "disabled";
    case GpuFeatureState::kBlocklisted:
      return "blocklisted";
    case GpuFeatureState::kUnavailable:
      return "unavailable";
    case GpuFeatureState::kUnknown:
      return "unknown";
  }
  return "unknown";
}

std::string_view GpuFeatureStatePillLabel(GpuFeatureState state) {
  switch (state) {
    case GpuFeatureState::kEnabled:
      return "Hardware";
    case GpuFeatureState::kSoftware:
      return "Software";
    case GpuFeatureState::kDisabled:
      return "Off";
    case GpuFeatureState::kBlocklisted:
      return "Blocklisted";
    case GpuFeatureState::kUnavailable:
      return "Unavailable";
    case GpuFeatureState::kUnknown:
      return "Unknown";
  }
  return "Unknown";
}

std::string_view GpuHealthModeToString(GpuHealthMode mode) {
  switch (mode) {
    case GpuHealthMode::kHardwareAccelerated:
      return "hardware_accelerated";
    case GpuHealthMode::kSoftwareFallback:
      return "software_fallback";
    case GpuHealthMode::kWebGlUnavailable:
      return "webgl_unavailable";
    case GpuHealthMode::kDisabledByUser:
      return "disabled_by_user";
    case GpuHealthMode::kDisabledByPolicy:
      return "disabled_by_policy";
    case GpuHealthMode::kUnavailable:
      return "unavailable";
  }
  return "unavailable";
}

bool IsSoftwareOrVirtualAdapter(std::string_view vendor,
                                std::string_view renderer) {
  static constexpr std::array<std::string_view, 18> kMarkers = {
      "swiftshader",
      "microsoft basic render driver",
      "basic render",
      "warp",
      "llvmpipe",
      "softpipe",
      "lavapipe",
      "software rasterizer",
      "mesa offscreen",
      "subzero",
      "vmware svga",
      "virtualbox",
      "vbox",
      "qemu",
      "parallels",
      "hyper-v",
      "rdpdd",
      "citrix indirect display",
  };
  const std::string combined =
      ToLowerAscii(vendor) + " " + ToLowerAscii(renderer);
  return ContainsAnyMarker(combined, kMarkers.data(), kMarkers.size());
}

GpuDiagnosticsReport ClassifyGpuDiagnostics(const GpuDiagnosticsInput& input) {
  GpuDiagnosticsReport report;
  report.available = input.gpu_data_available;
  report.hardware_acceleration_pref_enabled =
      input.hardware_acceleration_pref_enabled;
  report.hardware_acceleration_managed = input.hardware_acceleration_managed;
  report.hardware_acceleration_active = input.hardware_acceleration_active;
  report.gpu_rasterization_for_ui = input.gpu_rasterization_for_ui;
  report.restart_required = input.restart_required;
  report.features = input.features;
  report.adapter_summary = BuildAdapterSummary(
      input.gpu_vendor, input.gpu_renderer, input.driver_version);
  report.skia_backend = SanitizeSingleLine(input.skia_backend);
  if (report.skia_backend.empty()) {
    report.skia_backend = "Unknown";
  }

  report.webgl_available =
      IsFeatureUsable(input.features.webgl) ||
      IsFeatureUsable(input.features.webgl2);
  report.skia_graphite_enabled =
      input.features.skia_graphite == GpuFeatureState::kEnabled;
  report.virtual_or_software_adapter =
      input.active_gpu_is_software || input.uses_swiftshader ||
      IsSoftwareOrVirtualAdapter(input.gpu_vendor, input.gpu_renderer);

  if (!input.gpu_data_available) {
    report.mode = GpuHealthMode::kUnavailable;
    report.mode_id = std::string(GpuHealthModeToString(report.mode));
    report.badge_label = "Unavailable";
    report.warning = true;
    report.summary =
        "Graphics status is not available yet in this browser session.";
    report.guidance =
        "Wait a moment and click Refresh status, or open chrome://gpu for "
        "detailed driver logs.";
    return report;
  }

  if (!input.hardware_acceleration_pref_enabled &&
      input.hardware_acceleration_managed) {
    report.mode = GpuHealthMode::kDisabledByPolicy;
    report.mode_id = std::string(GpuHealthModeToString(report.mode));
    report.badge_label = "Off by policy";
    report.warning = !report.webgl_available;
    report.summary =
        "Hardware acceleration is turned off by your organization. Everyday "
        "pages and 2D graphics use CPU rendering.";
    if (!report.webgl_available && !input.swiftshader_compiled_in) {
      report.guidance =
          "3D WebGL content is unavailable while hardware acceleration is "
          "disabled because this build does not bundle SwiftShader. Ask your "
          "administrator if you need WebGL sites.";
    } else {
      report.guidance =
          "Your administrator manages this setting. Standard web pages "
          "continue to work normally in software mode.";
    }
    return report;
  }

  if (!input.hardware_acceleration_pref_enabled) {
    report.mode = GpuHealthMode::kDisabledByUser;
    report.mode_id = std::string(GpuHealthModeToString(report.mode));
    report.badge_label = "Turned off";
    report.warning = !report.webgl_available;
    report.summary =
        "Hardware acceleration is turned off. Pages use CPU rendering to "
        "avoid graphics driver issues.";
    if (!report.webgl_available && !input.swiftshader_compiled_in) {
      report.guidance =
          "WebGL 3D maps and games need hardware acceleration on this build. "
          "Turn Hardware acceleration back on below and restart Boring Browser "
          "whenever you want GPU rendering.";
    } else {
      report.guidance =
          "Turn Hardware acceleration back on below and restart Boring Browser "
          "for faster scrolling, video decoding, and 3D graphics.";
    }
    return report;
  }

  const bool webgl_blocked_or_off =
      input.features.webgl == GpuFeatureState::kBlocklisted ||
      input.features.webgl == GpuFeatureState::kDisabled ||
      input.features.webgl == GpuFeatureState::kUnavailable;
  const bool gpu_unavailable_for_webgl =
      !report.webgl_available &&
      (!input.hardware_acceleration_active || !input.gpu_access_allowed ||
       report.virtual_or_software_adapter || webgl_blocked_or_off);

  if (gpu_unavailable_for_webgl) {
    report.mode = GpuHealthMode::kWebGlUnavailable;
    report.mode_id = std::string(GpuHealthModeToString(report.mode));
    report.badge_label = "WebGL unavailable";
    report.warning = true;
    if (report.virtual_or_software_adapter && !input.swiftshader_compiled_in) {
      report.summary =
          "No hardware 3D graphics adapter was detected (common in virtual "
          "machines or basic Remote Desktop sessions), and this build does "
          "not bundle SwiftShader software WebGL.";
      report.guidance =
          "Everyday pages and 2D Canvas work normally. For 3D WebGL maps or "
          "games, enable 3D graphics pass-through in your VM settings, use a "
          "direct desktop session, or install a WDDM graphics driver.";
    } else if (!input.gpu_access_allowed ||
               input.features.webgl == GpuFeatureState::kBlocklisted) {
      const std::string reason =
          SanitizeSingleLine(input.gpu_access_blocked_reason);
      report.summary =
          "WebGL and GPU acceleration were turned off for your current "
          "graphics driver to prevent crashes or blank pages.";
      if (!reason.empty()) {
        report.summary += " Driver note: " + reason + ".";
      }
      report.guidance =
          "Update your graphics driver and restart Boring Browser. If pages "
          "still flicker or render blank, turn off Hardware acceleration "
          "below and restart.";
    } else {
      report.summary =
          "WebGL is currently unavailable in this session, while standard "
          "pages and 2D rendering remain active.";
      report.guidance =
          "Update your graphics driver and restart Boring Browser, or turn "
          "off Hardware acceleration below if your display driver is unstable.";
    }
    return report;
  }

  const bool software_mode =
      !input.hardware_acceleration_active || input.uses_swiftshader ||
      report.virtual_or_software_adapter ||
      (input.features.canvas_2d == GpuFeatureState::kSoftware &&
       input.features.rasterization == GpuFeatureState::kSoftware);
  if (software_mode) {
    report.mode = GpuHealthMode::kSoftwareFallback;
    report.mode_id = std::string(GpuHealthModeToString(report.mode));
    report.badge_label = "Software rendering";
    report.warning = true;
    report.summary =
        "Boring Browser is using software rendering instead of your graphics "
        "card.";
    report.guidance =
        "Pages remain usable, though 3D graphics and high-resolution video "
        "may use more CPU. Updating your GPU driver or leaving a basic "
        "Remote Desktop session usually restores hardware acceleration.";
    return report;
  }

  report.mode = GpuHealthMode::kHardwareAccelerated;
  report.mode_id = std::string(GpuHealthModeToString(report.mode));
  report.badge_label = "Hardware accelerated";
  report.warning = false;
  if (report.skia_graphite_enabled) {
    report.summary =
        "Your graphics card is accelerating pages, Canvas, WebGL, and "
        "SkiaGraphite.";
  } else {
    report.summary =
        "Your graphics card is accelerating pages, Canvas, and WebGL. "
        "SkiaGraphite stays off by default for Windows driver stability.";
  }
  report.guidance =
      "If you see black screens, flickering, or visual glitches on an older "
      "driver, turn off Hardware acceleration below and restart Boring "
      "Browser.";
  return report;
}

}  // namespace boring::performance
