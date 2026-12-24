#!/usr/bin/env python3
"""Offline tests for Wave 25A: Offline Fingerprint & Privacy Self-Audit Engine
and Live Shields Proof Panel.

100% offline: never launches browser windows, never makes network calls, and
accesses E:\\ung-159-112 strictly READ-ONLY.

Covers:
  1. Compiled C++20 runtime probe for `fingerprint_audit.cc`:
     - All 10 surfaces across kProtected, kCaution, kExposed, kNotApplicable
     - Honest AudioContext reporting (never fakes kProtected without active
       audio noise, verified probe noise, or blocked JS)
     - Live JS probe overriding posture when raw GPU / WebRTC / Referer /
       hardware leaks are observed
     - Strict host-only sanitization (zero URL path/query/credentials/PII)
     - GPO lock flags + OTR mode (zero cross-session pending bounces)
     - Bounded JSON parser + RFC 8259 JSON, Markdown, and compact proof
       formatters (verified via Python json.loads)
  2. End-to-end JS probe -> C++20 engine integration test (Node.js probe JSON
     parsed and evaluated by real compiled fingerprint_audit.cc).
  3. `node --test boring-core/components/boring/privacy/test_fingerprint_audit_probe.js`.
  4. Standalone `fuzz_fingerprint_audit.cc` (/W3 /WX, >= 600 iters) +
     libFuzzer syntax check (/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION).
  5. `gn format --dry-run` on `privacy/BUILD.gn`, pure C++20 / zero `std::regex`
     checks, Shields popup wiring & OTR `scw.MarkAsOffTheRecord()` clipboard
     contracts, `check_connections.py`, `patch_budget.py`, and hygiene checks.
  6. Read-only Chromium 159 `clang-cl /Zs /WX` on `fingerprint_audit.cc` and
     `boring_protection_button.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave25_fingerprint_audit.py -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"
PRIVACY = BORING / "privacy"
TOOLBAR = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "toolbar"

AUDIT_H = PRIVACY / "fingerprint_audit.h"
AUDIT_CC = PRIVACY / "fingerprint_audit.cc"
PROBE_JS = PRIVACY / "fingerprint_audit_probe.js"
PROBE_TEST_JS = PRIVACY / "test_fingerprint_audit_probe.js"
PRIVACY_GN = PRIVACY / "BUILD.gn"

BUTTON_H = TOOLBAR / "boring_protection_button.h"
BUTTON_CC = TOOLBAR / "boring_protection_button.cc"

FUZZ_AUDIT_CC = TOOLS / "fuzz" / "fuzz_fingerprint_audit.cc"

OWNED_FILES = (
    AUDIT_H,
    AUDIT_CC,
    PROBE_JS,
    PROBE_TEST_JS,
    PRIVACY_GN,
    BUTTON_H,
    BUTTON_CC,
    FUZZ_AUDIT_CC,
)

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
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
CHROMIUM_159_GN_CANDIDATES = (
    CHROMIUM_159_OUT / "gn.exe",
    Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe"),
    CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
)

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
    + "2014;)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)

for _p in (str(TESTS), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_gn() -> Path | None:
    for cand in CHROMIUM_159_GN_CANDIDATES:
        if cand.is_file():
            return cand
    found = shutil.which("gn")
    return Path(found) if found else None


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


W25A_PROBE_SOURCE = r"""
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

#include "components/boring/privacy/fingerprint_audit.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

const boring::privacy::AuditSurfaceResult* FindSurface(
    const boring::privacy::AuditReport& r,
    boring::privacy::AuditSurfaceId id) {
  for (const auto& s : r.surfaces) {
    if (s.id == id) {
      return &s;
    }
  }
  return nullptr;
}

bool HasEmDash(std::string_view s) {
  return s.find("\xE2\x80\x94") != std::string_view::npos;
}

void TestHostSanitization() {
  using boring::privacy::SanitizeAuditHost;
  CHECK(SanitizeAuditHost(
            "https://alice:hunter2@Sub.Example.Org:8443/secret?token=99#top") ==
        "sub.example.org");
  CHECK(SanitizeAuditHost("EXAMPLE.ORG.") == "example.org");
  CHECK(SanitizeAuditHost("[2001:DB8::1]:8443/path?x=1") == "2001:db8::1");
  CHECK(SanitizeAuditHost("localhost:3000") == "localhost");
  CHECK(SanitizeAuditHost("javascript:alert(1)") == "");
  CHECK(SanitizeAuditHost("data:text/html,<h1>x</h1>") == "");
  CHECK(SanitizeAuditHost("file:///C:/Windows/win.ini") == "");
  CHECK(SanitizeAuditHost("mailto:user@example.org") == "");
  CHECK(SanitizeAuditHost("bad host\r\n") == "");
  CHECK(SanitizeAuditHost("host:99999") == "");
  CHECK(SanitizeAuditHost("host:0") == "");
  CHECK(SanitizeAuditHost("-bad.example.org") == "");
  CHECK(SanitizeAuditHost("") == "");
}

void TestDefaultHardenedPostureIsHonest() {
  using namespace boring::privacy;

  AuditPostureInput p;
  p.site_host = "https://user:pw@Shop.Example.Org/checkout?sid=SECRET";
  p.fingerprint_shield_global_enabled = true;
  p.fingerprint_allowlisted_for_site = false;
  p.js_blocked_for_site = false;
  p.audio_noise_enabled = false;
  p.webrtc_policy = "disable_non_proxied_udp";
  p.referer_trimming_enabled = true;
  p.referer_mode = RefererPolicyMode::kStrictOriginCrossSite;
  p.lna_blocking_enabled = true;
  p.lna_allowlisted_for_site = false;
  p.bounce_protection_enabled = true;
  p.pending_bounce_count = 2u;
  p.doh_mode = "secure";
  p.doh_provider_id = "quad9";
  p.doh_filters_threats = true;

  const AuditReport r = EvaluateFingerprintAudit(p);
  CHECK(r.site_host == "shop.example.org");
  CHECK(r.surfaces.size() == kAuditSurfaceCount);
  // 9 protected + 1 honest AudioContext caution (0 fake claims!).
  CHECK(r.protected_count == 9u);
  CHECK(r.caution_count == 1u);
  CHECK(r.exposed_count == 0u);
  CHECK(r.not_applicable_count == 0u);
  CHECK(r.overall_score == 96u);
  CHECK(r.grade == "Strong");
  CHECK(r.pending_bounce_count == 2u);

  CHECK(FindSurface(r, AuditSurfaceId::kCanvas2dNoise)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kWebGlInfo)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kWebGpuAdapter)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kAudioContextNoise)->status ==
        AuditStatus::kCaution);
  CHECK(FindSurface(r, AuditSurfaceId::kFontEnumeration)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kHardwareScreenUniformity)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kWebRtcLocalIp)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kCrossSiteReferer)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kLocalNetworkAccess)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kBounceAndDoh)->status ==
        AuditStatus::kProtected);

  const std::string json = FormatAuditReportJson(r);
  const std::string md = FormatAuditReportMarkdown(r);
  const std::string compact = FormatCompactProofSummary(r);
  CHECK(!HasEmDash(json) && !HasEmDash(md) && !HasEmDash(compact));
  CHECK(json.find("SECRET") == std::string::npos);
  CHECK(json.find("checkout") == std::string::npos);
  CHECK(json.find("user:pw") == std::string::npos);
  CHECK(md.find("shop.example.org") != std::string::npos);
  CHECK(compact.find("96/100") != std::string::npos);
}

void TestJsBlockedAndOtrAndGpoLocks() {
  using namespace boring::privacy;

  AuditPostureInput p;
  p.site_host = "private-site.example.org";
  p.is_otr = true;
  p.js_blocked_for_site = true;
  p.fingerprint_shield_global_enabled = true;
  p.webrtc_policy = "default_public_interface_only";
  p.referer_trimming_enabled = true;
  p.lna_blocking_enabled = true;
  p.bounce_protection_enabled = true;
  p.pending_bounce_count = 7u;  // Must be zeroed in OTR!
  p.doh_mode = "secure";
  p.doh_provider_id = "mullvad";
  p.doh_managed = true;
  p.webrtc_managed = true;
  p.gpo_locked_flags = kGpoLockFingerprintShield | kGpoLockLocalNetwork |
                       kGpoLockJavaScript;

  const AuditReport r = EvaluateFingerprintAudit(p);
  CHECK(r.is_otr);
  CHECK(r.has_gpo_locks);
  CHECK(r.pending_bounce_count == 0u);
  CHECK(r.protected_count == 10u);
  CHECK(r.overall_score == 100u);
  CHECK(r.grade == "Strong");
  CHECK(FindSurface(r, AuditSurfaceId::kAudioContextNoise)->status ==
        AuditStatus::kProtected);
  CHECK(FindSurface(r, AuditSurfaceId::kCanvas2dNoise)->gpo_locked);
  CHECK(FindSurface(r, AuditSurfaceId::kLocalNetworkAccess)->gpo_locked);
  CHECK(FindSurface(r, AuditSurfaceId::kWebRtcLocalIp)->gpo_locked);
  CHECK(FindSurface(r, AuditSurfaceId::kBounceAndDoh)->gpo_locked);

  const std::string compact = FormatCompactProofSummary(r);
  CHECK(compact.find("[Private window]") != std::string::npos);
  CHECK(compact.find("[Policy managed]") != std::string::npos);
  CHECK(compact.find("[GPO]") != std::string::npos);
}

void TestProbeOverridesAndExposedAndNotApplicable() {
  using namespace boring::privacy;

  // 1. Live probe showing raw leaks MUST mark exposed even if posture claims on.
  AuditPostureInput p;
  p.site_host = "leak-test.example.org";
  p.fingerprint_shield_global_enabled = true;
  p.webrtc_policy = "disable_non_proxied_udp";
  p.referer_trimming_enabled = true;
  p.lna_blocking_enabled = true;
  p.lna_allowlisted_for_site = true;
  p.bounce_protection_enabled = true;
  p.doh_mode = "automatic";

  ProbeSnapshot exposed;
  exposed.canvas_available = true;
  exposed.canvas_probe_ran = true;
  exposed.canvas_noise_detected = false;
  exposed.webgl_available = true;
  exposed.webgl_probe_ran = true;
  exposed.webgl_vendor = "Google Inc. (NVIDIA)";
  exposed.webgl_renderer = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11)";
  exposed.webgpu_available = true;
  exposed.webgpu_info_resolved = true;
  exposed.webgpu_vendor = "nvidia";
  exposed.webgpu_architecture = "ada";
  exposed.audio_available = true;
  exposed.audio_probe_ran = true;
  exposed.audio_noise_detected = false;
  exposed.font_probe_ran = true;
  exposed.local_font_access_exposed = true;
  exposed.distinct_font_metric_count = 8;
  exposed.hardware_probe_ran = true;
  exposed.hardware_concurrency = 16;
  exposed.max_touch_points = 10;
  exposed.screen_width = 1728;
  exposed.screen_height = 1117;
  exposed.screen_avail_width = 1728;
  exposed.screen_avail_height = 1077;
  exposed.webrtc_probe_ran = true;
  exposed.webrtc_api_present = true;
  exposed.webrtc_local_ip_leaked = true;
  exposed.referer_probe_ran = true;
  exposed.referer_present = true;
  exposed.referer_cross_site_has_path_or_query = true;

  const AuditReport r = EvaluateFingerprintAudit(p, exposed);
  CHECK(r.has_probe_snapshot);
  CHECK(FindSurface(r, AuditSurfaceId::kCanvas2dNoise)->status ==
        AuditStatus::kCaution);
  CHECK(FindSurface(r, AuditSurfaceId::kWebGlInfo)->status ==
        AuditStatus::kExposed);
  CHECK(FindSurface(r, AuditSurfaceId::kWebGpuAdapter)->status ==
        AuditStatus::kExposed);
  CHECK(FindSurface(r, AuditSurfaceId::kAudioContextNoise)->status ==
        AuditStatus::kCaution);
  CHECK(FindSurface(r, AuditSurfaceId::kFontEnumeration)->status ==
        AuditStatus::kCaution);
  CHECK(FindSurface(r, AuditSurfaceId::kHardwareScreenUniformity)->status ==
        AuditStatus::kExposed);
  CHECK(FindSurface(r, AuditSurfaceId::kWebRtcLocalIp)->status ==
        AuditStatus::kExposed);
  CHECK(FindSurface(r, AuditSurfaceId::kCrossSiteReferer)->status ==
        AuditStatus::kExposed);
  CHECK(FindSurface(r, AuditSurfaceId::kLocalNetworkAccess)->status ==
        AuditStatus::kCaution);
  CHECK(FindSurface(r, AuditSurfaceId::kBounceAndDoh)->status ==
        AuditStatus::kCaution);
  CHECK(r.overall_score < 40u);
  CHECK(r.grade == "Exposed");

  // 2. Unavailable APIs cleanly report kNotApplicable and do not penalize score.
  AuditPostureInput p2;
  p2.site_host = "minimal.example.org";
  p2.webrtc_policy = "disable_non_proxied_udp";
  p2.doh_mode = "secure";
  ProbeSnapshot na;
  na.canvas_probe_ran = true;
  na.canvas_available = false;
  na.webgl_probe_ran = true;
  na.webgl_available = false;
  na.webgpu_info_resolved = true;
  na.webgpu_available = false;
  na.audio_probe_ran = true;
  na.audio_available = false;
  const AuditReport r2 = EvaluateFingerprintAudit(p2, na);
  CHECK(r2.not_applicable_count == 4u);
  CHECK(FindSurface(r2, AuditSurfaceId::kCanvas2dNoise)->status ==
        AuditStatus::kNotApplicable);
  CHECK(FindSurface(r2, AuditSurfaceId::kWebGlInfo)->status ==
        AuditStatus::kNotApplicable);
  CHECK(FindSurface(r2, AuditSurfaceId::kWebGpuAdapter)->status ==
        AuditStatus::kNotApplicable);
  CHECK(FindSurface(r2, AuditSurfaceId::kAudioContextNoise)->status ==
        AuditStatus::kNotApplicable);
  CHECK(r2.overall_score == 100u);

  // 3. All 6 uniform screen buckets pass; taskbar height delta fails.
  const int32_t buckets[][2] = {
      {1366, 768},  {1536, 864},  {1600, 900},
      {1920, 1080}, {2560, 1440}, {3840, 2160},
  };
  for (const auto& b : buckets) {
    CHECK(IsUniformScreenGeometry(b[0], b[1], b[0], b[1]));
    CHECK(!IsUniformScreenGeometry(b[0], b[1], b[0], b[1] - 40));
  }
  CHECK(!IsUniformScreenGeometry(1440, 900, 1440, 900));

  // 4. All disabled -> 0/100 Exposed.
  AuditPostureInput off;
  off.site_host = "unprotected.example.org";
  off.fingerprint_shield_global_enabled = false;
  off.webrtc_policy = "default";
  off.referer_trimming_enabled = false;
  off.lna_blocking_enabled = false;
  off.bounce_protection_enabled = false;
  off.doh_mode = "off";
  const AuditReport roff = EvaluateFingerprintAudit(off);
  CHECK(roff.exposed_count == 10u);
  CHECK(roff.overall_score == 0u);
  CHECK(roff.grade == "Exposed");
}

void TestJsonParserBoundsAndRoundTrip() {
  using namespace boring::privacy;

  CHECK(!ParseProbeSnapshotJson("").has_value());
  CHECK(!ParseProbeSnapshotJson("[]").has_value());
  CHECK(!ParseProbeSnapshotJson("{bad").has_value());
  CHECK(!ParseProbeSnapshotJson(std::string(kMaxProbeJsonBytes + 10u, ' '))
             .has_value());
  CHECK(!ParseProbeSnapshotJson("{\"a\":[[[[[[[[[1]]]]]]]]]}").has_value());

  const auto ok = ParseProbeSnapshotJson(
      R"json({"canvasAvailable":true,"canvasProbeRan":true,"canvasNoiseDetected":true,)json"
      R"json("webglAvailable":true,"webglProbeRan":true,"webglVendor":"Google Inc.",)json"
      R"json("webglRenderer":"ANGLE (generic)","hardwareProbeRan":true,)json"
      R"json("hardwareConcurrency":8,"maxTouchPoints":0,"screenWidth":1920,)json"
      R"json("screenHeight":1080,"screenAvailWidth":1920,"screenAvailHeight":1080})json");
  CHECK(ok.has_value());
  CHECK(ok->canvas_noise_detected);
  CHECK(ok->webgl_vendor == "Google Inc.");
  CHECK(ok->webgl_renderer == "ANGLE (generic)");
  CHECK(ok->hardware_concurrency == 8);
  CHECK(ok->screen_width == 1920);
}

}  // namespace

int main(int argc, char** argv) {
  // Optional CLI mode: --eval-stdin evaluates a JSON probe snapshot from stdin
  // and prints the resulting AuditReport JSON for Python end-to-end validation.
  if (argc >= 2 && std::string_view(argv[1]) == "--eval-stdin") {
    std::string input((std::istreambuf_iterator<char>(std::cin)),
                      std::istreambuf_iterator<char>());
    auto snap = boring::privacy::ParseProbeSnapshotJson(input);
    if (!snap.has_value()) {
      std::cerr << "PARSE_FAILED\n";
      return 2;
    }
    boring::privacy::AuditPostureInput p;
    p.site_host = "https://user:pass@probe.example.org/private?key=NO_PII";
    p.fingerprint_shield_global_enabled = true;
    p.webrtc_policy = "disable_non_proxied_udp";
    p.referer_trimming_enabled = true;
    p.lna_blocking_enabled = true;
    p.bounce_protection_enabled = true;
    p.doh_mode = "secure";
    p.doh_provider_id = "quad9";
    p.doh_filters_threats = true;
    const auto report = boring::privacy::EvaluateFingerprintAudit(p, snap);
    std::cout << boring::privacy::FormatAuditReportJson(report);
    return 0;
  }

  TestHostSanitization();
  TestDefaultHardenedPostureIsHonest();
  TestJsBlockedAndOtrAndGpoLocks();
  TestProbeOverridesAndExposedAndNotApplicable();
  TestJsonParserBoundsAndRoundTrip();

  if (g_failures != 0) {
    std::cerr << "TOTAL FAILURES: " << g_failures << "\n";
    return 1;
  }
  std::cout << "WAVE25A_CPP_PROBE_OK\n";
  return 0;
}
"""


class Wave25ACpp20RuntimeAndE2ETest(unittest.TestCase):
    def _build_probe(self) -> str:
        with make_temp_dir("boring-w25a-probe-") as td:
            probe_cc = Path(td) / "w25a_probe.cc"
            probe_cc.write_text(W25A_PROBE_SOURCE, encoding="utf-8", newline="\n")
            return _probe_cache.build_probe(
                "wave25a_fingerprint_audit_probe",
                [probe_cc, AUDIT_CC],
                include_dirs=[CORE],
            )

    def test_cpp20_runtime_probe(self) -> None:
        exe = self._build_probe()
        done = subprocess.run(
            [exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )
        self.assertIn("WAVE25A_CPP_PROBE_OK", done.stdout)

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_end_to_end_js_probe_to_cpp20_audit_json(self) -> None:
        exe = self._build_probe()
        harness = textwrap.dedent(
            """\
            const fs = require('node:fs');
            const vm = require('node:vm');
            const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
            const probe = vm.runInNewContext(fs.readFileSync(cfg.probePath, 'utf8'), {URL});
            let drawCount = 0;
            let measureCount = 0;
            const doc = {
              location: {hostname: 'probe.example.org'},
              referrer: cfg.exposed
                ? 'https://ref.example.net/secret?token=LEAK'
                : 'https://ref.example.net/',
              createElement: () => ({
                width: 0,
                height: 0,
                getContext: (kind) => {
                  if (kind === '2d') {
                    return {
                      clearRect() {}, fillRect() {}, fillText() {},
                      getImageData() {
                        drawCount++;
                        const d = new Uint8Array(1024);
                        d[0] = cfg.exposed ? 7 : drawCount * 13;
                        return {data: d};
                      },
                      measureText() {
                        measureCount++;
                        return {width: cfg.exposed ? 50 + measureCount * 6 : 80 + (measureCount % 2) * 0.5};
                      },
                    };
                  }
                  return {
                    getExtension: () => ({UNMASKED_VENDOR_WEBGL: 0x9245, UNMASKED_RENDERER_WEBGL: 0x9246}),
                    getParameter: (p) => p === 0x9245
                      ? (cfg.exposed ? 'Google Inc. (NVIDIA)' : 'Google Inc.')
                      : (cfg.exposed ? 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090)' : 'ANGLE (generic)'),
                  };
                },
              }),
            };
            const win = {
              location: {hostname: 'probe.example.org'},
              navigator: {
                hardwareConcurrency: cfg.exposed ? 16 : 8,
                maxTouchPoints: cfg.exposed ? 5 : 0,
                gpu: {
                  adapterInfo: cfg.exposed
                    ? {vendor: 'nvidia', architecture: 'ada'}
                    : {vendor: '', architecture: ''},
                },
              },
              screen: cfg.exposed
                ? {width: 1728, height: 1117, availWidth: 1728, availHeight: 1077, colorDepth: 30}
                : {width: 1920, height: 1080, availWidth: 1920, availHeight: 1080, colorDepth: 24},
              OfflineAudioContext: function() {},
              RTCPeerConnection: function() {},
              queryLocalFonts: cfg.exposed ? async () => [] : undefined,
            };
            const opts = cfg.exposed
              ? {localIceCandidates: ['candidate:1 1 udp 1 10.0.0.15 4444 typ host']}
              : {};
            process.stdout.write(probe.collectSnapshotJson(doc, win, opts));
            """
        )

        for exposed_mode in (False, True):
            with self.subTest(exposed=exposed_mode):
                js_res = subprocess.run(
                    ["node", "-e", harness],
                    input=json.dumps(
                        {"probePath": str(PROBE_JS), "exposed": exposed_mode}
                    ),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                    check=True,
                )
                cpp_res = subprocess.run(
                    [exe, "--eval-stdin"],
                    input=js_res.stdout,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                    check=False,
                )
                self.assertEqual(cpp_res.returncode, 0, cpp_res.stderr)
                parsed = json.loads(cpp_res.stdout)
                self.assertEqual(parsed["schema_version"], 1)
                self.assertEqual(parsed["site_host"], "probe.example.org")
                self.assertNotIn("NO_PII", cpp_res.stdout)
                self.assertNotIn("LEAK", cpp_res.stdout)
                self.assertEqual(len(parsed["surfaces"]), 10)
                if not exposed_mode:
                    self.assertGreaterEqual(parsed["overall_score"], 90)
                    self.assertEqual(parsed["grade"], "Strong")
                    self.assertEqual(parsed["counts"]["exposed"], 0)
                else:
                    self.assertLess(parsed["overall_score"], 50)
                    self.assertGreaterEqual(parsed["counts"]["exposed"], 5)


class Wave25AJsProbeNodeTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_fingerprint_audit_probe_node_test_suite(self) -> None:
        done = subprocess.run(
            ["node", "--test", str(PROBE_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class Wave25AFuzzerTest(unittest.TestCase):
    def test_fuzz_fingerprint_audit_standalone_and_libfuzzer(self) -> None:
        clang_cl = find_clang_cl()
        if clang_cl is None:
            self.skipTest("clang-cl is not available")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with make_temp_dir("boring-w25a-fuzz-") as td:
            tdp = Path(td)
            exe_path = tdp / "fuzz_fingerprint_audit.exe"

            # 1. Standalone mode: /W3 /WX, >= 600 iters.
            build = subprocess.run(
                [
                    str(clang_cl),
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/O2",
                    "/W3",
                    "/WX",
                    f"/I{CORE.resolve()}",
                    f"/Fe:{exe_path}",
                    str(FUZZ_AUDIT_CC.resolve()),
                    str(AUDIT_CC.resolve()),
                ],
                cwd=tdp,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                build.returncode,
                0,
                f"Standalone fuzz build failed:\n{build.stdout}\n{build.stderr}",
            )

            run = subprocess.run(
                [str(exe_path), "--iters=800"],
                cwd=tdp,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                run.returncode,
                0,
                f"Standalone fuzz run failed:\n{run.stdout}\n{run.stderr}",
            )
            self.assertIn("fuzz_fingerprint_audit: OK", run.stdout)

            # 2. libFuzzer syntax check: /Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION.
            lf = subprocess.run(
                [
                    str(clang_cl),
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/Zs",
                    "/W4",
                    "/WX",
                    "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                    f"/I{CORE.resolve()}",
                    str(FUZZ_AUDIT_CC.resolve()),
                    str(AUDIT_CC.resolve()),
                ],
                cwd=tdp,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                lf.returncode,
                0,
                f"libFuzzer /Zs /W4 /WX failed:\n{lf.stdout}\n{lf.stderr}",
            )


class Wave25AContractsGnAndHygieneTest(unittest.TestCase):
    def test_pure_cpp20_gn_format_shields_otr_clipboard_and_hygiene(self) -> None:
        # 1. Hygiene invariants across all owned files + this test file.
        for path in (*OWNED_FILES, Path(__file__).resolve()):
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                )

        # 2. Pure C++20 engine: 0 //chrome/, 0 //content/, 0 //base/, 0 std::regex.
        for pure_path in (AUDIT_H, AUDIT_CC):
            text = pure_path.read_text(encoding="utf-8")
            self.assertNotIn('#include "chrome/', text, pure_path.name)
            self.assertNotIn('#include "content/', text, pure_path.name)
            self.assertNotIn('#include "base/', text, pure_path.name)
            self.assertNotIn("<regex>", text, pure_path.name)
            self.assertNotIn("std::regex", text, pure_path.name)

        # 3. privacy/BUILD.gn wiring + gn format --dry-run.
        gn_text = PRIVACY_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("fingerprint_audit")', gn_text)
        self.assertIn('":fingerprint_audit"', gn_text)
        gn_bin = find_gn()
        if gn_bin is not None:
            res = subprocess.run(
                [str(gn_bin), "format", "--dry-run", str(PRIVACY_GN)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        # 4. Shields popup Proof section + OTR-safe ScopedClipboardWriter.
        btn_h = BUTTON_H.read_text(encoding="utf-8")
        btn_cc = BUTTON_CC.read_text(encoding="utf-8")
        self.assertIn("BuildCurrentSiteAuditReport(", btn_h)
        self.assertIn("OnCopyProofSummary(", btn_h)
        self.assertIn("copy_proof_button_", btn_h)

        for needle in (
            '#include "components/boring/privacy/fingerprint_audit.h"',
            '#include "components/boring/privacy/privacy_state.h"',
            '#include "ui/base/clipboard/scoped_clipboard_writer.h"',
            '#include "ui/base/data_transfer_policy/data_transfer_endpoint.h"',
            'u"Privacy & Fingerprint Proof ("',
            'u"Copy proof summary"',
            "boring::GetPrivacyState(profile)",
            "boring::privacy::EvaluateFingerprintAudit(posture)",
            "boring::privacy::FormatCompactProofSummary(report)",
            "ui::DataTransferEndpoint",
            "ui::ScopedClipboardWriter scw(",
            "scw.MarkAsOffTheRecord();",
            "copy_proof_button_ = nullptr;",
        ):
            self.assertIn(needle, btn_cc, needle)
        self.assertNotIn("Weight::NORMAL", btn_cc)

        # 5. Connections + patch budget intact.
        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])


class Wave25AChromium159ClangClTest(unittest.TestCase):
    def test_read_only_chromium_159_clang_cl_zs_wx(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja missing in {CHROMIUM_159_OUT}")
        if not CHROMIUM_159_CLANG_CL.is_file():
            self.skipTest("Chromium 159 clang-cl.exe not present")

        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )

        targets = (
            (
                AUDIT_CC,
                "obj/components/boring/privacy/privacy/tracking_params.obj",
            ),
            (
                BUTTON_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_protection_button.obj",
            ),
        )

        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
                ) and "--" in cmd:
                    cmd = cmd[cmd.index("--") + 1 :]
                cmd[0] = str(CHROMIUM_159_CLANG_CL)
                if fallback_gen is not None:
                    chained: list[str] = []
                    for arg in cmd:
                        chained.append(arg)
                        if arg in ("-Igen", "/Igen"):
                            chained.append(f"-I{fallback_gen.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            chained.append(f"-I{(fallback_gen / arg[6:]).as_posix()}")
                    cmd = chained
                cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
                cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
                cmd.extend(
                    [
                        "/Zs",
                        "/WX",
                        "/clang:-Wexit-time-destructors",
                    ]
                )
                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
