#!/usr/bin/env python3
"""Offline C++20 runtime probe, privacy/GPO/OTR contract, GN formatting, and
read-only Chromium 159 clang-cl /Zs /WX tests for Wave 23D:
Hardware Media / Codec (AV1, HEVC, VP9, H.264) / WebRTC / DRM Readiness
Diagnostics + 1-Click GPU & Media Auto-Recovery.

100% offline: never opens visible browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_media_diagnostics.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
MEDIA_DIR = BORING / "media"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_DIR = CORE / "patches"

MEDIA_DIAG_H = MEDIA_DIR / "media_diagnostics.h"
MEDIA_DIAG_CC = MEDIA_DIR / "media_diagnostics.cc"
MEDIA_GN = MEDIA_DIR / "BUILD.gn"
GPU_BRIDGE_CC = VIEWS_BORING / "boring_gpu_diagnostics_bridge.cc"
MEDIA_POPUP_H = VIEWS_BORING / "boring_media_popup.h"
MEDIA_POPUP_CC = VIEWS_BORING / "boring_media_popup.cc"

OWNED_FILES = (
    MEDIA_DIAG_H,
    MEDIA_DIAG_CC,
    MEDIA_GN,
    GPU_BRIDGE_CC,
    MEDIA_POPUP_H,
    MEDIA_POPUP_CC,
)

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

EM_DASH_RE = re.compile(
    "(?:"
    + chr(0x2014)
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;"
    + "|"
    + "\\\\"
    + "u"
    + "2014)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str = "boring-w23d-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    if CHROMIUM_159_GN.is_file():
        return CHROMIUM_159_GN
    found = shutil.which("gn")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "chrome" / "app" / "vector_icons" / "vector_icons.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "chrome" / "app" / "vector_icons" / "vector_icons.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def compile_with_chromium_159(
    src: Path, like_obj: str
) -> subprocess.CompletedProcess[str]:
    ninja_file = CHROMIUM_159_OUT / "build.ninja"
    if not ninja_file.is_file() or not CHROMIUM_159_CLANG_CL.is_file():
        raise unittest.SkipTest("Read-only Chromium 159 build tree not present")

    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)

    gen_dir = find_chromium_159_gen_dir()
    if gen_dir is not None:
        remapped: list[str] = []
        for arg in cmd:
            if arg in ("-Igen", "/Igen"):
                remapped.append(f"-I{gen_dir.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                remapped.append(f"-I{(gen_dir / arg[6:]).as_posix()}")
            else:
                remapped.append(arg)
        cmd = remapped

    overlay_flags = [
        f"-I{(CORE / 'chromium_src').resolve().as_posix()}",
        f"-I{CORE.resolve().as_posix()}",
        "/Zs",
        "/WX",
        "/clang:-Wall",
        "/clang:-Wextra",
        "/clang:-Wno-unused-parameter",
        "/clang:-Wno-missing-field-initializers",
        "/clang:-Wexit-time-destructors",
        "/clang:-Werror",
    ]
    cmd = [cmd[0], *overlay_flags, *cmd[1:]]
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )


CPP_PROBE_SOURCE = r"""
#include <climits>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/media/media_diagnostics.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

using namespace boring::media;

void CheckNoEmDash(const std::string& s, int line) {
  Check(s.find("\xE2\x80\x94") == std::string::npos, "no em dash", line);
}

#define CHECK_NO_EM_DASH(s) CheckNoEmDash((s), __LINE__)

void TestResolutionTiering() {
  CHECK(ClassifyResolutionTier(0, 0) == ResolutionTier::kNone);
  CHECK(ClassifyResolutionTier(0, 1080) == ResolutionTier::kNone);
  CHECK(ClassifyResolutionTier(1920, 0) == ResolutionTier::kNone);
  CHECK(ClassifyResolutionTier(-1920, 1080) == ResolutionTier::kNone);
  CHECK(ClassifyResolutionTier(1920, -1080) == ResolutionTier::kNone);

  CHECK(ClassifyResolutionTier(640, 480) == ResolutionTier::kSd);
  CHECK(ClassifyResolutionTier(854, 480) == ResolutionTier::kSd);
  CHECK(ClassifyResolutionTier(1280, 720) == ResolutionTier::k720p);
  CHECK(ClassifyResolutionTier(1920, 1080) == ResolutionTier::k1080p);
  CHECK(ClassifyResolutionTier(1920, 1088) == ResolutionTier::k1080p);
  CHECK(ClassifyResolutionTier(2560, 1440) == ResolutionTier::k1440p);
  CHECK(ClassifyResolutionTier(3840, 2160) == ResolutionTier::k4K);
  CHECK(ClassifyResolutionTier(4096, 2160) == ResolutionTier::k4K);
  // Rotated / portrait max resolution classifies symmetrically.
  CHECK(ClassifyResolutionTier(2160, 3840) == ResolutionTier::k4K);
  CHECK(ClassifyResolutionTier(7680, 4320) == ResolutionTier::k8K);
  CHECK(ClassifyResolutionTier(8192, 4320) == ResolutionTier::k8K);
  // Extreme values clamp safely without int32 overflow.
  CHECK(ClassifyResolutionTier(INT_MAX, INT_MAX) == ResolutionTier::k8K);

  CHECK(ResolutionTierToString(ResolutionTier::kNone) == "None");
  CHECK(ResolutionTierToString(ResolutionTier::kSd) == "SD");
  CHECK(ResolutionTierToString(ResolutionTier::k720p) == "720p");
  CHECK(ResolutionTierToString(ResolutionTier::k1080p) == "1080p");
  CHECK(ResolutionTierToString(ResolutionTier::k1440p) == "1440p");
  CHECK(ResolutionTierToString(ResolutionTier::k4K) == "4K");
  CHECK(ResolutionTierToString(ResolutionTier::k8K) == "8K");
}

void TestHardwareCodecMatrixAllFourCodecsAndEncryptedOnly() {
  std::vector<RawCodecProfileEntry> decode = {
      // AV1: multiple profiles -> highest clear resolution (8K) wins.
      {MediaCodecFamily::kAv1, 3840, 2160, false, false},
      {MediaCodecFamily::kAv1, 7680, 4320, false, false},
      // HEVC: ONLY encrypted_only profiles -> MUST NOT claim clear HW decode!
      {MediaCodecFamily::kHevc, 3840, 2160, true, false},
      // VP9: clear 4K + encrypted_only 8K -> clear HW decode stays 4K!
      {MediaCodecFamily::kVp9, 3840, 2160, false, false},
      {MediaCodecFamily::kVp9, 7680, 4320, true, false},
      // H.264: clear 1080p + invalid 0x0 + software codec (ignored).
      {MediaCodecFamily::kH264, 1920, 1080, false, false},
      {MediaCodecFamily::kH264, 0, 0, false, false},
      {MediaCodecFamily::kH264, 7680, 4320, false, true},
      // Unknown codec ignored.
      {MediaCodecFamily::kUnknown, 3840, 2160, false, false},
  };

  std::vector<RawCodecProfileEntry> encode = {
      // AV1: 4K HW encode.
      {MediaCodecFamily::kAv1, 3840, 2160, false, false},
      // HEVC: software-only encode -> MUST NOT mark hw_encode!
      {MediaCodecFamily::kHevc, 3840, 2160, false, true},
      // VP9: 1440p HW encode.
      {MediaCodecFamily::kVp9, 2560, 1440, false, false},
      // H.264: 720p then 1080p -> 1080p wins.
      {MediaCodecFamily::kH264, 1280, 720, false, false},
      {MediaCodecFamily::kH264, 1920, 1080, false, false},
  };

  const HardwareCodecMatrix m =
      BuildHardwareCodecMatrix(decode, encode, true, true);
  CHECK(m.any_hw_decode);
  CHECK(m.any_hw_encode);
  CHECK(m.codecs.size() == 4);
  CHECK(m.codecs[0].family == MediaCodecFamily::kAv1);
  CHECK(m.codecs[1].family == MediaCodecFamily::kHevc);
  CHECK(m.codecs[2].family == MediaCodecFamily::kVp9);
  CHECK(m.codecs[3].family == MediaCodecFamily::kH264);

  const CodecSupportEntry* av1 = m.FindCodec(MediaCodecFamily::kAv1);
  CHECK(av1 != nullptr && av1->hw_decode && av1->hw_encode);
  CHECK(!av1->decode_encrypted_only);
  CHECK(av1->max_decode_tier == ResolutionTier::k8K);
  CHECK(av1->max_encode_tier == ResolutionTier::k4K);
  CHECK(av1->pill_text == "AV1: Dec 8K / Enc 4K");

  const CodecSupportEntry* hevc = m.FindCodec(MediaCodecFamily::kHevc);
  CHECK(hevc != nullptr && !hevc->hw_decode && !hevc->hw_encode);
  CHECK(hevc->decode_encrypted_only);
  CHECK(hevc->max_decode_tier == ResolutionTier::kNone);
  CHECK(hevc->encrypted_only_max_decode_tier == ResolutionTier::k4K);
  CHECK(hevc->pill_text == "HEVC: DRM-only (4K)");

  const CodecSupportEntry* vp9 = m.FindCodec(MediaCodecFamily::kVp9);
  CHECK(vp9 != nullptr && vp9->hw_decode && vp9->hw_encode);
  CHECK(!vp9->decode_encrypted_only);
  CHECK(vp9->max_decode_tier == ResolutionTier::k4K);
  CHECK(vp9->max_encode_tier == ResolutionTier::k1440p);
  CHECK(vp9->pill_text == "VP9: Dec 4K / Enc 1440p");

  const CodecSupportEntry* h264 = m.FindCodec(MediaCodecFamily::kH264);
  CHECK(h264 != nullptr && h264->hw_decode && h264->hw_encode);
  CHECK(h264->max_decode_tier == ResolutionTier::k1080p);
  CHECK(h264->max_encode_tier == ResolutionTier::k1080p);
  CHECK(h264->pill_text == "H.264: Dec 1080p / Enc 1080p");

  // Software fallback zeroes HW capabilities even when stale profiles exist.
  MediaDiagnosticsInput sw_in;
  sw_in.gpu_data_available = true;
  sw_in.hardware_acceleration_active = false;
  sw_in.uses_software_renderer = true;
  sw_in.decode_profiles = decode;
  sw_in.encode_profiles = encode;
  const MediaDiagnosticsReport sw_report = ClassifyMediaDiagnostics(sw_in);
  CHECK(sw_report.gpu_backend.kind == GpuBackendKind::kSoftwareFallback);
  CHECK(sw_report.gpu_backend.software_fallback);
  CHECK(!sw_report.codecs.any_hw_decode);
  CHECK(!sw_report.codecs.any_hw_encode);
  CHECK(sw_report.has_attention_item);
  CHECK_NO_EM_DASH(sw_report.gpu_backend.summary);
}

void TestGpuBackendAndWebRtcAndDrmReadiness() {
  // 1. Healthy GPU (Graphite + DirectML + Vulkan), ready WebRTC, honest DRM.
  {
    MediaDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = true;
    in.directml_supported = true;
    in.vulkan_supported = true;
    in.skia_graphite_enabled = true;
    in.skia_backend = "GraphiteDawnD3D11";
    in.gpu_renderer = "NVIDIA GeForce RTX 4070\n\tExtra";
    in.decode_profiles = {{MediaCodecFamily::kAv1, 3840, 2160, false, false}};
    in.encode_profiles = {{MediaCodecFamily::kH264, 1920, 1080, false, false}};
    in.capture_devices_enumerated = true;
    in.audio_input_count = 2;
    in.video_input_count = 1;
    in.webrtc_ip_handling_policy = "default_public_interface_only";
    in.drm_playback_available = false;
    in.edge_handoff_supported = true;
    in.edge_handoff_globally_disabled = false;

    const MediaDiagnosticsReport r = ClassifyMediaDiagnostics(in);
    CHECK(r.gpu_backend.kind == GpuBackendKind::kGraphite);
    CHECK(r.gpu_backend.directml_supported);
    CHECK(r.gpu_backend.vulkan_supported);
    CHECK(r.gpu_backend.graphite_enabled);
    CHECK(r.gpu_backend.label == "Hardware (Graphite, DirectML, Vulkan)");
    CHECK(r.gpu_backend.gpu_renderer.find('\n') == std::string::npos);

    CHECK(r.webrtc.readiness == WebRtcCallReadiness::kReady);
    CHECK(!r.webrtc.strict_udp_warning);
    CHECK(!r.webrtc.can_switch_to_recommended_policy);
    CHECK(r.webrtc.hw_video_encode_available);
    CHECK(r.webrtc.audio_input_count == 2);
    CHECK(r.webrtc.video_input_count == 1);
    CHECK(r.webrtc.summary.find("2 microphones, 1 camera") != std::string::npos);

    CHECK(r.drm.state == DrmReadinessState::kNoWidevineEdgeHandoffAvailable);
    CHECK(!r.drm.widevine_cdm_available);
    CHECK(r.drm.edge_handoff_available);
    CHECK(r.drm.edge_handoff_enabled);
    CHECK(r.drm.summary.find("Widevine") != std::string::npos);
    CHECK(r.drm.summary.find("Netflix") != std::string::npos);
    CHECK(r.drm.note.find("Edge") != std::string::npos);
    CHECK(!r.has_attention_item);

    CHECK_NO_EM_DASH(r.gpu_backend.summary);
    CHECK_NO_EM_DASH(r.webrtc.summary);
    CHECK_NO_EM_DASH(r.webrtc.remediation);
    CHECK_NO_EM_DASH(r.drm.summary);
    CHECK_NO_EM_DASH(r.drm.note);
  }

  // 2. WebRTC disable_non_proxied_udp: unmanaged vs GPO-managed vs OTR.
  {
    MediaDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = true;
    in.directml_supported = true;
    in.capture_devices_enumerated = true;
    in.audio_input_count = 1;
    in.video_input_count = 1;
    in.webrtc_ip_handling_policy = "disable_non_proxied_udp";
    in.webrtc_policy_managed = false;
    in.is_off_the_record = false;

    const MediaDiagnosticsReport r = ClassifyMediaDiagnostics(in);
    CHECK(r.gpu_backend.kind == GpuBackendKind::kDirectML);
    CHECK(r.webrtc.readiness == WebRtcCallReadiness::kRestrictedUdpPolicy);
    CHECK(r.webrtc.strict_udp_warning);
    CHECK(r.webrtc.can_switch_to_recommended_policy);
    CHECK(r.webrtc.summary.find("disable_non_proxied_udp") != std::string::npos);
    CHECK(r.has_attention_item);

    // GPO managed: strictly blocks switch!
    in.webrtc_policy_managed = true;
    const MediaDiagnosticsReport gpo = ClassifyMediaDiagnostics(in);
    CHECK(gpo.webrtc.strict_udp_warning);
    CHECK(!gpo.webrtc.can_switch_to_recommended_policy);
    CHECK(gpo.webrtc.remediation.find("organization") != std::string::npos);

    // Off-the-record: strictly blocks persistent pref switch!
    in.webrtc_policy_managed = false;
    in.is_off_the_record = true;
    const MediaDiagnosticsReport otr = ClassifyMediaDiagnostics(in);
    CHECK(otr.webrtc.strict_udp_warning);
    CHECK(!otr.webrtc.can_switch_to_recommended_policy);
    CHECK(otr.webrtc.remediation.find("normal window") != std::string::npos);
  }

  // 3. Missing devices and DRM handoff variants.
  {
    MediaDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = true;
    in.vulkan_supported = true;
    in.capture_devices_enumerated = true;
    in.audio_input_count = 0;
    in.video_input_count = 0;
    in.webrtc_ip_handling_policy = "default_public_interface_only";
    in.drm_playback_available = false;
    in.edge_handoff_supported = true;
    in.edge_handoff_globally_disabled = true;

    const MediaDiagnosticsReport r = ClassifyMediaDiagnostics(in);
    CHECK(r.gpu_backend.kind == GpuBackendKind::kVulkan);
    CHECK(r.webrtc.readiness == WebRtcCallReadiness::kNoDevicesDetected);
    CHECK(r.drm.state == DrmReadinessState::kNoWidevineEdgeHandoffDisabled);
    CHECK(r.drm.edge_handoff_available);
    CHECK(!r.drm.edge_handoff_enabled);

    // Audio-only (1 mic, 0 cameras).
    in.audio_input_count = 1;
    in.edge_handoff_supported = false;
    const MediaDiagnosticsReport r2 = ClassifyMediaDiagnostics(in);
    CHECK(r2.webrtc.readiness == WebRtcCallReadiness::kLimitedDevices);
    CHECK(r2.drm.state == DrmReadinessState::kNoWidevineUnsupportedPlatform);
    CHECK(!r2.drm.edge_handoff_available);
  }
}

void TestGpuRecoveryControllerCrashWindowAndCooldown() {
  GpuRecoveryController ctrl;

  // Healthy initial state.
  {
    const GpuRecoveryStatus s = ctrl.EvaluateStatus(10000);
    CHECK(s.banner_state == GpuRecoveryBannerState::kHealthy);
    CHECK(s.banner_state_id == "healthy");
    CHECK(!s.banner_visible);
    CHECK(s.recent_crash_count == 0);
    CHECK(s.can_restart_now);
    CHECK(s.cooldown_remaining_ms == 0);
  }

  // Strict >= 10s cooldown enforcement on RequestGpuRestart.
  {
    const GpuRestartDecision d1 = ctrl.RequestGpuRestart(10000);
    CHECK(d1.allowed);
    CHECK(d1.cooldown_remaining_ms == kGpuRestartCooldownMs);
    CHECK_NO_EM_DASH(d1.status_message);

    // Same ms, +1ms, +5000ms, +9999ms MUST all be rejected!
    const GpuRestartDecision d_same = ctrl.RequestGpuRestart(10000);
    CHECK(!d_same.allowed);
    CHECK(d_same.cooldown_remaining_ms == 10000);

    const GpuRestartDecision d_mid = ctrl.RequestGpuRestart(15000);
    CHECK(!d_mid.allowed);
    CHECK(d_mid.cooldown_remaining_ms == 5000);
    CHECK(d_mid.status_message.find("5s") != std::string::npos);

    const GpuRestartDecision d_edge = ctrl.RequestGpuRestart(19999);
    CHECK(!d_edge.allowed);
    CHECK(d_edge.cooldown_remaining_ms == 1);
    CHECK(d_edge.status_message.find("1s") != std::string::npos);

    // Exact 10s boundary (20000) MUST succeed.
    const GpuRestartDecision d_ok = ctrl.RequestGpuRestart(20000);
    CHECK(d_ok.allowed);
    CHECK(d_ok.cooldown_remaining_ms == 10000);

    // Non-monotonic backward clock jump fails closed (never bypasses cooldown).
    const GpuRestartDecision d_back = ctrl.RequestGpuRestart(15000);
    CHECK(!d_back.allowed);
    CHECK(d_back.cooldown_remaining_ms == kGpuRestartCooldownMs);

    // Negative timestamp rejected.
    const GpuRestartDecision d_neg = ctrl.RequestGpuRestart(-1);
    CHECK(!d_neg.allowed);
  }

  // Crash rolling window transitions: healthy -> recovered -> repeated -> healthy.
  ctrl.Reset();
  ctrl.RecordGpuCrash(100'000);
  {
    const GpuRecoveryStatus s = ctrl.EvaluateStatus(105'000);
    CHECK(s.banner_state == GpuRecoveryBannerState::kRecoveredRecently);
    CHECK(s.banner_state_id == "recovered_recently");
    CHECK(s.banner_visible);
    CHECK(s.recent_crash_count == 1);
    CHECK_NO_EM_DASH(s.banner_text);
  }

  ctrl.RecordGpuCrash(120'000);
  {
    const GpuRecoveryStatus s = ctrl.EvaluateStatus(125'000);
    CHECK(s.banner_state == GpuRecoveryBannerState::kRecoveredRecently);
    CHECK(s.recent_crash_count == 2);
  }

  ctrl.RecordGpuCrash(140'000);
  {
    const GpuRecoveryStatus s = ctrl.EvaluateStatus(145'000);
    CHECK(s.banner_state == GpuRecoveryBannerState::kRepeatedCrashFallback);
    CHECK(s.banner_state_id == "repeated_crash_fallback");
    CHECK(s.banner_visible);
    CHECK(s.recent_crash_count == 3);
    CHECK_NO_EM_DASH(s.banner_text);
  }

  // After 5-minute rolling window expires, state returns to kHealthy.
  {
    const GpuRecoveryStatus s =
        ctrl.EvaluateStatus(140'000 + kGpuCrashRollingWindowMs + 1);
    CHECK(s.banner_state == GpuRecoveryBannerState::kHealthy);
    CHECK(!s.banner_visible);
    CHECK(s.recent_crash_count == 0);
  }

  // Bounded crash history under rapid crash storms.
  ctrl.Reset();
  for (int i = 0; i < 100; ++i) {
    ctrl.RecordGpuCrash(500'000 + i * 100);
  }
  {
    const GpuRecoveryStatus s = ctrl.EvaluateStatus(510'000);
    CHECK(s.banner_state == GpuRecoveryBannerState::kRepeatedCrashFallback);
    CHECK(s.recent_crash_count == kMaxTrackedCrashTimestamps);
  }
}

}  // namespace

int main() {
  TestResolutionTiering();
  TestHardwareCodecMatrixAllFourCodecsAndEncryptedOnly();
  TestGpuBackendAndWebRtcAndDrmReadiness();
  TestGpuRecoveryControllerCrashWindowAndCooldown();
  if (g_failures == 0) {
    std::cout << "WAVE23D_MEDIA_DIAGNOSTICS_PROBE_OK\n";
    return 0;
  }
  return 1;
}
"""


class MediaDiagnosticsCpp20ProbeTest(unittest.TestCase):
    def test_compiled_cpp20_runtime_probe(self) -> None:
        with make_temp_dir("boring-w23d-probe-") as td:
            probe_cc = Path(td) / "wave23d_media_probe.cc"
            probe_cc.write_text(CPP_PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave23d_media_diagnostics_probe",
                [probe_cc, MEDIA_DIAG_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("WAVE23D_MEDIA_DIAGNOSTICS_PROBE_OK", done.stdout)


class HygieneBoundaryAndPrivacyContractsTest(unittest.TestCase):
    def test_hygiene_nonempty_no_bom_no_emdash_no_forbidden_word(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.relative_to(REPO).as_posix()):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte {path}")
                self.assertFalse(
                    raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}"
                )
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path.name}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path.name}"
                )

    def test_media_diagnostics_is_pure_cpp20_and_gn_formatted(self) -> None:
        for path in (MEDIA_DIAG_H, MEDIA_DIAG_CC):
            text = read(path)
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "gpu/',
                '#include "ui/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} found in {path.name}")

        gn = read(MEDIA_GN)
        self.assertIn('source_set("media_diagnostics")', gn)
        self.assertIn('"media_diagnostics.cc"', gn)
        self.assertIn('"media_diagnostics.h"', gn)
        self.assertIn('":media_diagnostics"', gn)

        gn_bin = find_gn()
        if gn_bin is None:
            self.skipTest("gn binary not present")
        done = subprocess.run(
            [str(gn_bin), "format", "--dry-run", str(MEDIA_GN)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"gn format --dry-run failed:\n{done.stdout}\n{done.stderr}",
        )

    def test_bridge_privacy_gpo_otr_and_wave16_compat_contracts(self) -> None:
        bridge = read(GPU_BRIDGE_CC)
        for token in (
            '#include "components/boring/performance/gpu_diagnostics.h"',
            '#include "components/boring/media/media_diagnostics.h"',
            '#include "chrome/browser/media/webrtc/media_capture_devices_dispatcher.h"',
            '#include "content/public/browser/gpu_data_manager.h"',
            '#include "content/public/browser/gpu_data_manager_observer.h"',
            '#include "content/public/browser/gpu_utils.h"',
            '#include "gpu/config/gpu_info.h"',
            '#include "gpu/config/gpu_feature_type.h"',
            "GpuDiagnosticsReport GetGpuDiagnosticsReport()",
            "bool SetHardwareAccelerationEnabled(bool enabled)",
            "MediaDiagnosticsReport GetMediaDiagnosticsReport(Profile* profile)",
            "GpuRestartDecision TryRestartGpuProcess()",
            "content::KillGpuProcess()",
            "void OnGpuProcessCrashed() override",
            "gpu::H264PROFILE_BASELINE",
            "gpu::VP9PROFILE_PROFILE0",
            "gpu::HEVCPROFILE_MAIN",
            "gpu::AV1PROFILE_PROFILE_MAIN",
            "p.encrypted_only",
            "p.is_software_codec",
            "MediaCaptureDevicesDispatcher::GetInstance()",
            "dispatcher->GetAudioCaptureDevices().size()",
            "dispatcher->GetVideoCaptureDevices().size()",
            "::prefs::kWebRTCIPHandlingPolicy",
            "IsManagedPreference(::prefs::kWebRTCIPHandlingPolicy)",
            "profile->IsOffTheRecord()",
            "boring::IsValidBoringWebRtcPolicy(policy)",
            "pref->IsUserModifiable()",
            "boring::kDrmPlaybackAvailable",
            "base::NoDestructor<GpuCrashRecoveryTracker>",
        ):
            self.assertIn(token, bridge, f"Missing token in bridge: {token}")

        # Privacy invariant: capture device list MUST ONLY have .size() read,
        # never device names, IDs, group IDs, or element iteration.
        for forbidden_pii in (
            ".name",
            ".group_id",
            "MediaStreamDevice",
            "GetAudioCaptureDevices()[",
            "GetVideoCaptureDevices()[",
            "GetAudioCaptureDevices().at(",
            "GetVideoCaptureDevices().at(",
        ):
            self.assertNotIn(
                forbidden_pii,
                bridge,
                f"Capture device PII/fingerprint access forbidden: {forbidden_pii}",
            )

    def test_media_popup_readiness_ui_a11y_and_otr_contracts(self) -> None:
        popup_h = read(MEDIA_POPUP_H)
        popup_cc = read(MEDIA_POPUP_CC)
        combined = popup_h + "\n" + popup_cc

        for token in (
            '#include "components/boring/media/media_diagnostics.h"',
            "BuildDiagnosticsSection(",
            "OnToggleDiagnosticsPressed",
            "OnUseRecommendedWebRtcPressed",
            "OnRestartGpuProcessPressed",
            "Media & Call Readiness",
            "Restart GPU & Media Process",
            "GetMediaDiagnosticsReport(profile)",
            "TryRestartGpuProcess()",
            "SetWebRtcIpHandlingPolicyForProfile(",
            "SetFocusBehavior(views::View::FocusBehavior::ALWAYS)",
            "SetIsExpanded()",
            "SetIsCollapsed()",
            "if (!profile || profile->IsOffTheRecord())",
            "cooldown_refresh_timer_.Stop();",
            "report.webrtc.can_switch_to_recommended_policy",
        ):
            self.assertIn(token, combined, f"Missing popup token: {token}")

        # Lifetime invariant preserved: delegate_ declared before widget_.
        self.assertLess(
            popup_h.index("std::unique_ptr<views::BubbleDialogDelegate> delegate_;"),
            popup_h.index("std::unique_ptr<views::Widget> widget_;"),
        )

    def test_connections_and_patch_budget_clean(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])
        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])


class ClangClSyntaxVerificationTest(unittest.TestCase):
    def test_standalone_clang_cl_strict_media_diagnostics(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)
        cmd = [
            str(clang_cl),
            "/nologo",
            "/Zs",
            "/std:c++20",
            "/EHsc",
            "/W4",
            "/WX",
            "/clang:-Wall",
            "/clang:-Wextra",
            "/clang:-Wexit-time-destructors",
            "/clang:-Werror",
            f"/I{CORE}",
            str(MEDIA_DIAG_CC),
        ]
        done = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"Standalone clang-cl /Zs /WX failed:\n{done.stdout}\n{done.stderr}",
        )

    def test_chromium_159_clang_cl_zs_wx_all_three_units(self) -> None:
        targets = (
            (
                MEDIA_DIAG_CC,
                "obj/components/boring/performance/performance/never_sleep_sites.obj",
            ),
            (
                GPU_BRIDGE_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_memory_saver_bridge.obj",
            ),
            (
                MEDIA_POPUP_CC,
                "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                res = compile_with_chromium_159(src, like_obj)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
