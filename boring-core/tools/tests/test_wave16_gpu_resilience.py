#!/usr/bin/env python3
"""Offline unit, C++20 runtime probe, DOM, compat_matrix, and Chromium 159
compile tests for Wave 16D WebGL / Software Rendering Resilience & SkiaGraphite
Hardware Acceleration Diagnostics.

100% offline: never opens visible browser windows, never makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave16_gpu_resilience.py
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from typing import Any

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"
PERF_DIR = BORING / "performance"
PROTECTION_DIR = BORING / "protection"
CHROMIUM_BORING = (
    CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
)
PATCHES_159 = CORE / "patches" / "159"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_compile  # noqa: E402
import check_connections  # noqa: E402
import compat_matrix as cm  # noqa: E402
import page_checks  # noqa: E402
import patch_budget  # noqa: E402

GPU_DIAG_H = PERF_DIR / "gpu_diagnostics.h"
GPU_DIAG_CC = PERF_DIR / "gpu_diagnostics.cc"
PERF_GN = PERF_DIR / "BUILD.gn"
GPU_BRIDGE_CC = CHROMIUM_BORING / "boring_gpu_diagnostics_bridge.cc"
PROTECTION_CC = PROTECTION_DIR / "protection_ui.cc"
TOOLBAR_PATCH = PATCHES_159 / "toolbar-buttons.patch"
COMPAT_MATRIX_PY = TOOLS / "compat_matrix.py"

OWNED_GPU_FILES = (
    GPU_DIAG_H,
    GPU_DIAG_CC,
    PERF_GN,
    GPU_BRIDGE_CC,
    PROTECTION_CC,
    TOOLBAR_PATCH,
    COMPAT_MATRIX_PY,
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

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str = "boring-w16d-gpu-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_standalone_compiler() -> str | None:
    if os.name == "nt":
        if CHROMIUM_159_CLANG_CL.is_file():
            return str(CHROMIUM_159_CLANG_CL)
        for name in ("clang-cl", "clang++"):
            found = shutil.which(name)
            if found:
                return found
        return None
    for name in ("clang++", "g++"):
        found = shutil.which(name)
        if found:
            return found
    return None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def compile_with_chromium_159(src: Path, like_obj: str) -> subprocess.CompletedProcess:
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
        f"-I{(CORE / 'chromium_src').as_posix()}",
        f"-I{CORE.as_posix()}",
        "/Zs",
        "/WX",
    ]
    cmd = [cmd[0], *overlay_flags, *cmd[1:]]
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


class HygieneAndBoundaryTest(unittest.TestCase):
    def test_no_em_dashes_zero_bytes_or_forbidden_word(self) -> None:
        for path in OWNED_GPU_FILES:
            self.assertTrue(path.is_file(), f"Missing {path}")
            self.assertGreater(path.stat().st_size, 0, f"Zero-byte {path}")
            text = read(path)
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path.name}")
        for path in (GPU_DIAG_H, GPU_DIAG_CC, PERF_GN, PROTECTION_CC, TOOLBAR_PATCH):
            self.assertIsNone(
                FORBIDDEN_WORD_RE.search(read(path)),
                f"Forbidden word found in {path}",
            )

    def test_gpu_diagnostics_is_pure_cpp20_without_chromium_headers(self) -> None:
        for path in (GPU_DIAG_H, GPU_DIAG_CC):
            text = read(path)
            for forbidden in (
                '#include "base/',
                '#include "chrome/',
                '#include "content/',
                '#include "gpu/',
            ):
                self.assertNotIn(forbidden, text, f"{forbidden} found in {path.name}")

    def test_protection_ui_load_has_no_quad9_and_no_unsafe_dom_sinks(self) -> None:
        src = read(PROTECTION_CC)
        script = page_checks.raw_string(src, "kScript")
        html = page_checks.raw_string(src, "kPage")
        self.assertIsNotNone(script)
        self.assertIsNotNone(html)
        assert script is not None and html is not None

        load_body = script.split("function load(s) {", 1)[1].split(
            "\nfunction say(", 1
        )[0]
        self.assertNotIn("Quad9", load_body)
        self.assertIn("showGpuDiagnostics", load_body)
        self.assertIn('id="gpu-diagnostics-box"', html)
        for sink in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ):
            self.assertNotIn(sink, script)
        self.assertIsNone(page_checks.js_syntax_error(script))

    def test_toolbar_patch_lf_only_and_patch_budget_within_limits(self) -> None:
        raw = TOOLBAR_PATCH.read_bytes()
        self.assertNotIn(b"\r", raw, "toolbar-buttons.patch must be LF-only")
        patch_text = raw.decode("utf-8")
        self.assertIn("../boring/boring_gpu_diagnostics_bridge.cc", patch_text)
        self.assertIn('"//gpu/config"', patch_text)
        self.assertIn('"//ui/gl:buildflags"', patch_text)

        report = patch_budget.analyze_patch_tree(
            patch_budget.DEFAULT_PATCHES_DIR,
            max_patches=patch_budget.DEFAULT_MAX_PATCHES,
            max_total_hunks=patch_budget.DEFAULT_MAX_TOTAL_HUNKS,
        )
        self.assertTrue(report["check"]["passed"], report["check"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )

    def test_bridge_and_gn_wiring_and_connections_clean(self) -> None:
        self.assertEqual(check_connections.check(), [])
        gn = read(PERF_GN)
        self.assertIn('"gpu_diagnostics.cc"', gn)
        self.assertIn('"gpu_diagnostics.h"', gn)

        bridge = read(GPU_BRIDGE_CC)
        for token in (
            "content::GpuDataManager::GetInstance()",
            "manager->GetGPUInfo()",
            "manager->HardwareAccelerationEnabled()",
            "manager->IsGpuRasterizationForUIEnabled()",
            "manager->GpuAccessAllowed(",
            "gpu::GPU_FEATURE_TYPE_ACCELERATED_2D_CANVAS",
            "gpu::GPU_FEATURE_TYPE_ACCELERATED_WEBGL",
            "gpu::GPU_FEATURE_TYPE_ACCELERATED_WEBGL2",
            "gpu::GPU_FEATURE_TYPE_ACCELERATED_VIDEO_DECODE",
            "gpu::GPU_FEATURE_TYPE_GPU_TILE_RASTERIZATION",
            "gpu::GPU_FEATURE_TYPE_SKIA_GRAPHITE",
            "prefs::kHardwareAccelerationModeEnabled",
            "prefs::kHardwareAccelerationModePrevious",
            "IsManagedPreference(",
            "BUILDFLAG(ENABLE_SWIFTSHADER)",
        ):
            self.assertIn(token, bridge, token)


CPP_PROBE_SOURCE = r"""
#include <cassert>
#include <iostream>
#include <string>

#include "components/boring/performance/gpu_diagnostics.h"

using namespace boring::performance;

static void AssertNoEmDash(const std::string& s) {
  assert(s.find("\xE2\x80\x94") == std::string::npos);
}

int main() {
  // 1. Hardware accelerated (SkiaGraphite default-off).
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = true;
    in.hardware_acceleration_pref_enabled = true;
    in.gpu_vendor = "NVIDIA";
    in.gpu_renderer = "NVIDIA GeForce RTX 4070";
    in.driver_version = "560.94";
    in.skia_backend = "GaneshGL";
    in.features.canvas_2d = GpuFeatureState::kEnabled;
    in.features.webgl = GpuFeatureState::kEnabled;
    in.features.webgl2 = GpuFeatureState::kEnabled;
    in.features.video_decode = GpuFeatureState::kEnabled;
    in.features.rasterization = GpuFeatureState::kEnabled;
    in.features.skia_graphite = GpuFeatureState::kDisabled;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(r.available);
    assert(r.mode == GpuHealthMode::kHardwareAccelerated);
    assert(r.mode_id == "hardware_accelerated");
    assert(!r.warning);
    assert(r.webgl_available);
    assert(!r.skia_graphite_enabled);
    assert(!r.virtual_or_software_adapter);
    assert(r.adapter_summary.find("560.94") != std::string::npos);
    assert(r.summary.find("SkiaGraphite") != std::string::npos);
    AssertNoEmDash(r.summary);
    AssertNoEmDash(r.guidance);
  }

  // 2. VM / RDP with enable_swiftshader=false -> WebGL unavailable.
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = false;
    in.hardware_acceleration_pref_enabled = true;
    in.swiftshader_compiled_in = false;
    in.gpu_vendor = "Microsoft";
    in.gpu_renderer = "Microsoft Basic Render Driver";
    in.skia_backend = "None";
    in.features.canvas_2d = GpuFeatureState::kSoftware;
    in.features.webgl = GpuFeatureState::kDisabled;
    in.features.webgl2 = GpuFeatureState::kDisabled;
    in.features.video_decode = GpuFeatureState::kDisabled;
    in.features.rasterization = GpuFeatureState::kSoftware;
    in.features.skia_graphite = GpuFeatureState::kDisabled;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(r.mode == GpuHealthMode::kWebGlUnavailable);
    assert(r.warning);
    assert(!r.webgl_available);
    assert(r.virtual_or_software_adapter);
    assert(r.summary.find("SwiftShader") != std::string::npos);
    assert(r.guidance.find("VM") != std::string::npos);
    AssertNoEmDash(r.summary);
    AssertNoEmDash(r.guidance);
  }

  // 3. Driver blocklisted WebGL -> WebGL unavailable with driver note.
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = false;
    in.hardware_acceleration_pref_enabled = true;
    in.gpu_access_allowed = false;
    in.gpu_access_blocked_reason = "GPU process crashed\n3 times\tbad";
    in.gpu_vendor = "Intel";
    in.gpu_renderer = "Intel HD Graphics 4000";
    in.features.canvas_2d = GpuFeatureState::kSoftware;
    in.features.webgl = GpuFeatureState::kBlocklisted;
    in.features.webgl2 = GpuFeatureState::kBlocklisted;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(r.mode == GpuHealthMode::kWebGlUnavailable);
    assert(r.warning);
    assert(r.summary.find('\n') == std::string::npos);
    assert(r.summary.find("GPU process crashed 3 times bad") != std::string::npos);
    AssertNoEmDash(r.summary);
    AssertNoEmDash(r.guidance);
  }

  // 4. Software fallback with WebGL available in software (SwiftShader).
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = false;
    in.hardware_acceleration_pref_enabled = true;
    in.uses_swiftshader = true;
    in.swiftshader_compiled_in = true;
    in.gpu_renderer = "Google SwiftShader";
    in.features.canvas_2d = GpuFeatureState::kSoftware;
    in.features.webgl = GpuFeatureState::kSoftware;
    in.features.webgl2 = GpuFeatureState::kSoftware;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(r.mode == GpuHealthMode::kSoftwareFallback);
    assert(r.warning);
    assert(r.webgl_available);
    assert(r.virtual_or_software_adapter);
    AssertNoEmDash(r.summary);
    AssertNoEmDash(r.guidance);
  }

  // 5. Disabled by user (with pending restart).
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = true;
    in.hardware_acceleration_pref_enabled = false;
    in.hardware_acceleration_managed = false;
    in.restart_required = true;
    in.swiftshader_compiled_in = false;
    in.features.webgl = GpuFeatureState::kDisabled;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(r.mode == GpuHealthMode::kDisabledByUser);
    assert(r.restart_required);
    assert(!r.hardware_acceleration_managed);
    assert(r.badge_label == "Turned off");
    AssertNoEmDash(r.summary);
    AssertNoEmDash(r.guidance);
  }

  // 6. Disabled by Enterprise GPO.
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = true;
    in.hardware_acceleration_active = false;
    in.hardware_acceleration_pref_enabled = false;
    in.hardware_acceleration_managed = true;
    in.swiftshader_compiled_in = false;
    in.features.webgl = GpuFeatureState::kDisabled;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(r.mode == GpuHealthMode::kDisabledByPolicy);
    assert(r.hardware_acceleration_managed);
    assert(r.badge_label == "Off by policy");
    assert(r.summary.find("organization") != std::string::npos);
    AssertNoEmDash(r.summary);
    AssertNoEmDash(r.guidance);
  }

  // 7. Unavailable GpuDataManager.
  {
    GpuDiagnosticsInput in;
    in.gpu_data_available = false;
    const auto r = ClassifyGpuDiagnostics(in);
    assert(!r.available);
    assert(r.mode == GpuHealthMode::kUnavailable);
    assert(r.warning);
  }

  // 8. Adapter detection heuristics.
  assert(IsSoftwareOrVirtualAdapter("VMware, Inc.", "VMware SVGA 3D"));
  assert(IsSoftwareOrVirtualAdapter("Microsoft", "Microsoft Basic Render Driver"));
  assert(IsSoftwareOrVirtualAdapter("", "llvmpipe (LLVM 17.0)"));
  assert(IsSoftwareOrVirtualAdapter("", "Citrix Indirect Display Adapter"));
  assert(!IsSoftwareOrVirtualAdapter("NVIDIA", "NVIDIA GeForce RTX 4080"));
  assert(!IsSoftwareOrVirtualAdapter("AMD", "AMD Radeon RX 7800 XT"));

  std::cout << "GPU_DIAGNOSTICS_CPP_OK\n";
  return 0;
}
"""


class GpuDiagnosticsCppRuntimeTest(unittest.TestCase):
    def test_pure_cpp20_classifier_all_modes(self) -> None:
        compiler = find_standalone_compiler()
        if not compiler:
            self.skipTest("No standalone C++20 compiler found")

        with make_temp_dir() as tmp:
            work = Path(tmp)
            probe_cc = work / "probe_gpu_diag.cc"
            probe_cc.write_text(CPP_PROBE_SOURCE, encoding="utf-8")
            exe = work / ("probe_gpu_diag.exe" if os.name == "nt" else "probe_gpu_diag")

            if Path(compiler).stem.lower() == "clang-cl":
                cmd = [
                    compiler,
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/O2",
                    "/W4",
                    "/WX",
                    "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                    f"/I{CORE}",
                    str(probe_cc),
                    str(GPU_DIAG_CC),
                    f"/Fe:{exe}",
                    f"/Fo:{work}{os.sep}",
                ]
            else:
                cmd = [
                    compiler,
                    "-std=c++20",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    f"-I{CORE}",
                    str(probe_cc),
                    str(GPU_DIAG_CC),
                    "-o",
                    str(exe),
                ]

            built = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                built.returncode, 0, f"Compile failed:\n{built.stdout}\n{built.stderr}"
            )
            ran = subprocess.run(
                [str(exe)],
                cwd=work,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(
                ran.returncode, 0, f"Probe failed:\n{ran.stdout}\n{ran.stderr}"
            )
            self.assertIn("GPU_DIAGNOSTICS_CPP_OK", ran.stdout)


class ProtectionUiGpuCardNodeTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_node_exercises_gpu_card_pills_toggle_gpo_otr_and_xss_escaping(
        self,
    ) -> None:
        script = page_checks.raw_string(read(PROTECTION_CC), "kScript")
        assert script is not None

        harness = r"""
const byId = new Map();
const sent = [];

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class FakeElement {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this._id = '';
    this.className = '';
    this.classList = new FakeClassList();
    this.children = [];
    this.parentNode = null;
    this.dataset = {};
    this.attrs = {};
    this.listeners = {};
    this.style = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.type = '';
    this.htmlFor = '';
    this._text = '';
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id) byId.delete(this._id);
    this._id = String(v);
    if (this._id) byId.set(this._id, this);
  }
  get textContent() {
    if (!this.children.length) return this._text;
    return this._text + this.children.map(c => typeof c === 'string' ? c : c.textContent).join('');
  }
  set textContent(v) {
    this._text = String(v);
    this.children = [];
  }
  get firstChild() { return this.children[0] || null; }
  append(...nodes) {
    for (const n of nodes) {
      if (typeof n === 'string') {
        this.children.push(n);
      } else if (n) {
        n.parentNode = this;
        this.children.push(n);
      }
    }
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  addEventListener(ev, fn) {
    if (!this.listeners[ev]) this.listeners[ev] = [];
    this.listeners[ev].push(fn);
  }
  dispatch(ev) {
    if (this.disabled) return;
    for (const fn of (this.listeners[ev] || [])) fn({ target: this });
  }
  focus() { document.activeElement = this; }
}

global.document = {
  activeElement: null,
  getElementById(id) {
    if (!byId.has(id)) {
      const stub = new FakeElement('div');
      stub.id = id;
    }
    return byId.get(id);
  },
  createElement(tag) { return new FakeElement(tag); },
  querySelectorAll() { return []; },
};
global.window = global;
global.location = { hash: '' };
global.chrome = { send(msg, args) { sent.push([msg, args]); } };

__SCRIPT__

const assert = (cond, msg) => {
  if (!cond) throw new Error('ASSERT FAILED: ' + msg);
};

// 1. Hardware accelerated state + 6 feature pills + toggle enabled.
sent.length = 0;
window.showGpuDiagnostics({
  available: true,
  mode: 'hardware_accelerated',
  badgeLabel: 'Hardware accelerated',
  warning: false,
  webglAvailable: true,
  skiaGraphiteEnabled: false,
  hardwareAccelerationPrefEnabled: true,
  hardwareAccelerationManaged: false,
  restartRequired: false,
  isOffTheRecord: false,
  canChange: true,
  adapterSummary: 'NVIDIA GeForce RTX 4070 (driver 560.94)',
  skiaBackend: 'GaneshGL',
  summary: 'Your graphics card is accelerating pages, Canvas, and WebGL.',
  guidance: 'Turn off Hardware acceleration below if you see glitches.',
  features: {
    canvas2d: { state: 'enabled', label: 'Hardware' },
    webgl: { state: 'enabled', label: 'Hardware' },
    webgl2: { state: 'enabled', label: 'Hardware' },
    videoDecode: { state: 'enabled', label: 'Hardware' },
    rasterization: { state: 'enabled', label: 'Hardware' },
    skiaGraphite: { state: 'disabled', label: 'Off' },
  },
});

assert(byId.get('gpu-diagnostics-badge').textContent === 'Hardware accelerated', 'hw badge');
assert(!byId.get('gpu-diagnostics-card').className.includes('warn-card'), 'no warn class');
for (const pid of ['canvas2d', 'webgl', 'webgl2', 'video-decode', 'raster', 'skia-graphite']) {
  assert(byId.has('gpu-pill-' + pid), 'missing pill ' + pid);
}
assert(byId.get('gpu-pill-skia-graphite').textContent.includes('Off'), 'graphite pill off');
assert(byId.get('gpu-hw-accel').checked === true, 'toggle checked');
assert(byId.get('gpu-hw-accel').disabled === false, 'toggle enabled');
assert(!byId.has('gpu-restart-note'), 'no restart note initially');

// Turning toggle off sends setHardwareAcceleration [false].
byId.get('gpu-hw-accel').checked = false;
byId.get('gpu-hw-accel').dispatch('change');
assert(
  sent.length === 1 && sent[0][0] === 'setHardwareAcceleration' && sent[0][1][0] === false,
  'setHardwareAcceleration IPC'
);

// Refresh button sends refreshGpuDiagnostics.
byId.get('gpu-refresh-btn').dispatch('click');
assert(sent.length === 2 && sent[1][0] === 'refreshGpuDiagnostics', 'refreshGpuDiagnostics IPC');

// 2. VM/RDP WebGL unavailable + restart required + XSS canary escaping.
const xssAdapter = 'VMware <img src=x onerror=alert(1)> SVGA';
window.showGpuDiagnostics({
  available: true,
  mode: 'webgl_unavailable',
  badgeLabel: 'WebGL unavailable',
  warning: true,
  webglAvailable: false,
  hardwareAccelerationPrefEnabled: false,
  hardwareAccelerationManaged: false,
  restartRequired: true,
  isOffTheRecord: false,
  canChange: true,
  adapterSummary: xssAdapter,
  skiaBackend: 'None',
  summary: 'No hardware 3D graphics adapter was detected.',
  guidance: 'Enable 3D pass-through in your VM settings.',
  features: {
    canvas2d: { state: 'software', label: 'Software' },
    webgl: { state: 'disabled', label: 'Off' },
    webgl2: { state: 'disabled', label: 'Off' },
    videoDecode: { state: 'disabled', label: 'Off' },
    rasterization: { state: 'software', label: 'Software' },
    skiaGraphite: { state: 'disabled', label: 'Off' },
  },
});
assert(byId.get('gpu-diagnostics-card').className.includes('warn-card'), 'warn card class');
assert(byId.get('gpu-diagnostics-meta').textContent.includes(xssAdapter), 'literal xss text');
assert(byId.get('gpu-diagnostics-meta').children.length === 0, 'zero injected child nodes');
assert(byId.has('gpu-restart-note'), 'restart note visible');
assert(byId.get('gpu-restart-note').textContent.includes('Restart Boring Browser'), 'restart text');

// 3. Enterprise GPO managed -> switch disabled + organisation note.
window.showGpuDiagnostics({
  available: true,
  mode: 'disabled_by_policy',
  badgeLabel: 'Off by policy',
  warning: true,
  hardwareAccelerationPrefEnabled: false,
  hardwareAccelerationManaged: true,
  restartRequired: false,
  isOffTheRecord: false,
  canChange: false,
  adapterSummary: 'Microsoft Basic Render Driver',
  skiaBackend: 'None',
  summary: 'Hardware acceleration is turned off by your organization.',
  guidance: 'Ask your administrator.',
  features: {},
});
assert(byId.get('gpu-hw-accel').disabled === true, 'managed toggle disabled');
assert(byId.get('gpu-hw-accel-desc').textContent.includes('organisation'), 'managed desc');

// 4. Private window -> switch disabled + normal-window note.
window.showGpuDiagnostics({
  available: true,
  mode: 'hardware_accelerated',
  badgeLabel: 'Hardware accelerated',
  warning: false,
  hardwareAccelerationPrefEnabled: true,
  hardwareAccelerationManaged: false,
  restartRequired: false,
  isOffTheRecord: true,
  canChange: false,
  adapterSummary: 'AMD Radeon',
  skiaBackend: 'GaneshGL',
  summary: 'Hardware accelerated.',
  guidance: '',
  features: {},
});
assert(byId.get('gpu-hw-accel').disabled === true, 'OTR toggle disabled');
assert(byId.get('gpu-hw-accel-desc').textContent.includes('normal window'), 'OTR desc');

// Zero em dashes in rendered box.
assert(!/\u2014/.test(byId.get('gpu-diagnostics-box').textContent), 'no em dash in GPU card');

console.log('GPU_CARD_NODE_OK');
""".replace("__SCRIPT__", script)

        res = subprocess.run(
            ["node", "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            res.returncode, 0, f"Node harness failed:\n{res.stdout}\n{res.stderr}"
        )
        self.assertIn("GPU_CARD_NODE_OK", res.stdout)


class CompatMatrixGpuResilienceTest(unittest.TestCase):
    def test_suite_registration_list_and_fixture_route(self) -> None:
        self.assertEqual(cm.GPU_RESILIENCE_SUITE, "gpu_resilience")
        self.assertIn("gpu_resilience", cm.SUITE_METADATA)
        self.assertIn("gpu_resilience", cm.AVAILABLE_SUITES)
        self.assertEqual(cm.parse_suites(None), cm.ALL_SUITES)
        self.assertEqual(cm.parse_suites(["gpu_resilience"]), ("gpu_resilience",))

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cm.main(["--list-suites"])
        self.assertEqual(rc, 0)
        self.assertIn("gpu_resilience", buf.getvalue())

        with cm.CompatFixtureServer() as server:
            url = f"http://127.0.0.1:{server.port}/gpu/resilience"
            with urllib.request.urlopen(url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("__compatRunGpuResilienceProbe", body)
                self.assertIn("WEBGL_lose_context", body)

    def test_evaluator_covers_hardware_software_vm_unavailable_and_broken_2d(
        self,
    ) -> None:
        hw = cm.evaluate_gpu_resilience(
            {
                "canvas_2d_ok": True,
                "webgl1_ok": True,
                "webgl2_ok": True,
                "webgl_available": True,
                "webgl_vendor": "Google Inc. (NVIDIA)",
                "webgl_renderer": "ANGLE (NVIDIA, GeForce RTX 4070 Direct3D11)",
                "webgl_context_lost_handled": True,
                "webgpu_api_present": True,
                "webgpu_adapter_available": True,
            }
        )
        self.assertEqual(hw.status, "pass")
        self.assertEqual(hw.metrics["resilience_mode"], "hardware_accelerated")
        self.assertEqual(hw.metrics["gpu_backend"], "hardware")
        self.assertTrue(any("WEBGL_lose_context" in n for n in hw.notes))

        sw = cm.evaluate_gpu_resilience(
            {
                "canvas_2d_ok": True,
                "webgl1_ok": True,
                "webgl2_ok": True,
                "webgl_available": True,
                "webgl_vendor": "Google Inc. (Google)",
                "webgl_renderer": "Google SwiftShader",
                "webgpu_api_present": True,
                "webgpu_adapter_available": False,
            }
        )
        self.assertEqual(sw.status, "pass")
        self.assertEqual(sw.metrics["resilience_mode"], "software_fallback")

        vm_no_webgl = cm.evaluate_gpu_resilience(
            {
                "canvas_2d_ok": True,
                "webgl1_ok": False,
                "webgl2_ok": False,
                "webgl_available": False,
                "webgl_vendor": "",
                "webgl_renderer": "",
                "webgpu_api_present": True,
                "webgpu_adapter_available": False,
            }
        )
        self.assertEqual(vm_no_webgl.status, "warn")
        self.assertEqual(vm_no_webgl.metrics["resilience_mode"], "webgl_unavailable")
        self.assertIn("enable_swiftshader=false", vm_no_webgl.summary)

        broken = cm.evaluate_gpu_resilience(
            {
                "canvas_2d_ok": False,
                "canvas_error": "getContext('2d') returned null",
                "webgl_available": False,
            }
        )
        self.assertEqual(broken.status, "fail")
        self.assertEqual(broken.metrics["resilience_mode"], "broken")

    def test_end_to_end_mocked_cli_gpu_resilience_suite(self) -> None:
        class _MockGpuSession:
            def __enter__(self) -> _MockGpuSession:
                return self

            def __exit__(self, *exc: object) -> None:
                pass

            def navigate(self, url: str) -> None:
                self.url = url

            def reload(self) -> None:
                pass

            def evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
                if "__compatRunGpuResilienceProbe" in expression:
                    return {
                        "canvas_2d_ok": True,
                        "webgl1_ok": True,
                        "webgl2_ok": True,
                        "webgl_available": True,
                        "webgl_vendor": "Google Inc. (Intel)",
                        "webgl_renderer": "ANGLE (Intel, Intel Iris Xe Direct3D11)",
                        "webgl_context_lost_handled": True,
                        "webgpu_api_present": True,
                        "webgpu_adapter_available": True,
                    }
                return None

            def print_to_pdf(self) -> str:
                return ""

            def grant_permissions(self, origin: str, permissions: Any) -> None:
                pass

            def dispatch_key(
                self, key: str, *, code: str = "", key_code: int = 0
            ) -> None:
                pass

            def dispatch_click(self, x: float, y: float) -> None:
                pass

        with make_temp_dir() as tmp:
            out_json = Path(tmp) / "gpu_resilience.json"
            out_md = Path(tmp) / "gpu_resilience.md"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cm.main(
                    [
                        "--browser",
                        "mock-chrome.exe",
                        "--suite",
                        "gpu_resilience",
                        "--json",
                        str(out_json),
                        "--markdown",
                        str(out_md),
                    ],
                    session_factory=lambda _exe, _extra: _MockGpuSession(),
                )
            self.assertEqual(rc, 0)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["total"], 1)
            self.assertEqual(report["summary"]["passed"], 1)
            self.assertEqual(report["checks"][0]["id"], "gpu_resilience")
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("`gpu_resilience`", md)
            self.assertNotIn("\u2014", md)


class Chromium159CompileCheckTest(unittest.TestCase):
    def _assert_compiles(self, src: Path, like_obj: str) -> None:
        res = compile_with_chromium_159(src, like_obj)
        self.assertEqual(
            res.returncode,
            0,
            f"clang-cl /Zs /WX failed for {src.name}:\n{res.stdout}\n{res.stderr}",
        )

    def test_clang_cl_gpu_diagnostics(self) -> None:
        self._assert_compiles(
            GPU_DIAG_CC,
            "obj/components/boring/performance/performance/never_sleep_sites.obj",
        )

    def test_clang_cl_gpu_diagnostics_bridge(self) -> None:
        self._assert_compiles(
            GPU_BRIDGE_CC,
            "obj/chrome/browser/ui/views/toolbar/impl/boring_memory_saver_bridge.obj",
        )

    def test_clang_cl_protection_ui(self) -> None:
        self._assert_compiles(
            PROTECTION_CC,
            "obj/components/boring/protection/protection/protection_ui.obj",
        )


if __name__ == "__main__":
    unittest.main()
