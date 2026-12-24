// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/fingerprint_audit.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool HasEmDash(std::string_view s) {
  return s.find("\xE2\x80\x94") != std::string_view::npos;
}

void VerifyHostInvariants(std::string_view host) {
  if (host.size() > boring::privacy::kMaxAuditHostLength) {
    std::abort();
  }
  for (unsigned char c : host) {
    if (c <= 0x20u || c >= 0x7Fu || c == '/' || c == '?' || c == '#' ||
        c == '@' || c == '\\') {
      std::abort();
    }
    if (c >= 'A' && c <= 'Z') {
      std::abort();
    }
  }
}

void VerifyReportInvariants(const boring::privacy::AuditPostureInput& posture,
                            const boring::privacy::AuditReport& report) {
  if (report.schema_version != boring::privacy::kAuditReportSchemaVersion) {
    std::abort();
  }
  VerifyHostInvariants(report.site_host);
  if (report.surfaces.size() != boring::privacy::kAuditSurfaceCount) {
    std::abort();
  }
  if (report.overall_score > 100u) {
    std::abort();
  }
  if (report.protected_count + report.caution_count + report.exposed_count +
          report.not_applicable_count !=
      boring::privacy::kAuditSurfaceCount) {
    std::abort();
  }
  if (posture.is_otr) {
    if (!report.is_otr || report.pending_bounce_count != 0u) {
      std::abort();
    }
  }

  const std::string json = boring::privacy::FormatAuditReportJson(report);
  const std::string md = boring::privacy::FormatAuditReportMarkdown(report);
  const std::string compact =
      boring::privacy::FormatCompactProofSummary(report);

  if (json.empty() || json.front() != '{' || json.size() > 65536u ||
      HasEmDash(json)) {
    std::abort();
  }
  if (md.empty() || md.size() > 65536u || HasEmDash(md)) {
    std::abort();
  }
  if (compact.empty() || compact.size() > 16384u || HasEmDash(compact)) {
    std::abort();
  }
  for (unsigned char c : json) {
    if (c < 0x20u && c != '\n') {
      std::abort();
    }
  }
  for (unsigned char c : compact) {
    if (c < 0x20u && c != '\n') {
      std::abort();
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view raw(reinterpret_cast<const char*>(data), size);
  const std::string_view bounded =
      raw.substr(0u, size < 8192u ? size : 8192u);

  // 1. Direct fuzzing of host sanitizer.
  VerifyHostInvariants(boring::privacy::SanitizeAuditHost(bounded));

  // 2. Direct fuzzing of JSON probe snapshot parser.
  const std::optional<boring::privacy::ProbeSnapshot> parsed =
      boring::privacy::ParseProbeSnapshotJson(bounded);
  if (parsed.has_value()) {
    if (parsed->webgl_vendor.size() > boring::privacy::kMaxAuditFieldLength ||
        parsed->webgl_renderer.size() > boring::privacy::kMaxAuditFieldLength ||
        parsed->webgpu_vendor.size() > boring::privacy::kMaxAuditFieldLength ||
        parsed->webgpu_architecture.size() >
            boring::privacy::kMaxAuditFieldLength) {
      std::abort();
    }
  }

  // 3. Build fuzzed AuditPostureInput from input bytes and run full evaluator +
  //    JSON/Markdown/compact formatters.
  const uint8_t b0 = size > 0u ? data[0] : 0u;
  const uint8_t b1 = size > 1u ? data[1] : 0u;
  const uint8_t b2 = size > 2u ? data[2] : 0u;

  boring::privacy::AuditPostureInput posture;
  posture.site_host.assign(bounded.substr(0u, bounded.size() < 200u
                                                  ? bounded.size()
                                                  : 200u));
  posture.is_otr = (b0 & 0x01u) != 0u;
  posture.fingerprint_shield_global_enabled = (b0 & 0x02u) != 0u;
  posture.fingerprint_allowlisted_for_site = (b0 & 0x04u) != 0u;
  posture.js_blocked_for_site = (b0 & 0x08u) != 0u;
  posture.audio_noise_enabled = (b0 & 0x10u) != 0u;
  posture.webrtc_managed = (b0 & 0x20u) != 0u;
  posture.referer_trimming_enabled = (b0 & 0x40u) != 0u;
  posture.lna_blocking_enabled = (b0 & 0x80u) != 0u;

  posture.lna_allowlisted_for_site = (b1 & 0x01u) != 0u;
  posture.bounce_protection_enabled = (b1 & 0x02u) != 0u;
  posture.doh_filters_threats = (b1 & 0x04u) != 0u;
  posture.doh_managed = (b1 & 0x08u) != 0u;
  posture.https_first_enabled = (b1 & 0x10u) != 0u;
  posture.pending_bounce_count = static_cast<size_t>(b2 & 0x0Fu);
  posture.gpo_locked_flags = static_cast<uint32_t>(b2 >> 2u);

  switch ((b1 >> 5u) & 0x03u) {
    case 0u:
      posture.webrtc_policy = "disable_non_proxied_udp";
      break;
    case 1u:
      posture.webrtc_policy = "default_public_interface_only";
      break;
    case 2u:
      posture.webrtc_policy = "default";
      break;
    default:
      posture.webrtc_policy = "default_public_and_private_interfaces";
      break;
  }

  switch ((b2 >> 4u) & 0x03u) {
    case 0u:
      posture.doh_mode = "secure";
      posture.doh_provider_id = "quad9";
      break;
    case 1u:
      posture.doh_mode = "automatic";
      posture.doh_provider_id = "cloudflare";
      break;
    case 2u:
      posture.doh_mode = "off";
      posture.doh_provider_id = "";
      break;
    default:
      posture.doh_mode = "secure";
      posture.doh_provider_id = "custom";
      break;
  }

  switch (b1 % 3u) {
    case 0u:
      posture.referer_mode =
          boring::privacy::RefererPolicyMode::kStrictOriginCrossSite;
      break;
    case 1u:
      posture.referer_mode =
          boring::privacy::RefererPolicyMode::kNoCrossSiteReferer;
      break;
    default:
      posture.referer_mode =
          boring::privacy::RefererPolicyMode::kNeverSendReferer;
      break;
  }

  VerifyReportInvariants(
      posture, boring::privacy::EvaluateFingerprintAudit(posture, parsed));

  // Also test posture-only mode without probe snapshot.
  VerifyReportInvariants(posture,
                         boring::privacy::EvaluateFingerprintAudit(posture));

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  seeds.push_back(boring::fuzz::BytesFromString(
      R"json({"canvasAvailable":true,"canvasProbeRan":true,"canvasNoiseDetected":true,)json"
      R"json("webglAvailable":true,"webglProbeRan":true,"webglVendor":"Google Inc.",)json"
      R"json("webglRenderer":"ANGLE (generic)","webgpuAvailable":true,"webgpuInfoResolved":true,)json"
      R"json("webgpuVendor":"","webgpuArchitecture":"","audioAvailable":true,"audioProbeRan":true,)json"
      R"json("audioNoiseDetected":false,"fontProbeRan":true,"fontMeasureNoiseDetected":true,)json"
      R"json("localFontAccessExposed":false,"distinctFontMetricCount":2,"hardwareProbeRan":true,)json"
      R"json("hardwareConcurrency":8,"maxTouchPoints":0,"screenWidth":1920,"screenHeight":1080,)json"
      R"json("screenAvailWidth":1920,"screenAvailHeight":1080,"webrtcProbeRan":true,)json"
      R"json("webrtcApiPresent":true,"webrtcLocalIpLeaked":false,"refererProbeRan":true,)json"
      R"json("refererPresent":true,"refererCrossSiteHasPathOrQuery":false})json"));

  seeds.push_back(boring::fuzz::BytesFromString(
      R"json({"canvasAvailable":true,"canvasProbeRan":true,"canvasNoiseDetected":false,)json"
      R"json("webglAvailable":true,"webglProbeRan":true,"webglVendor":"Google Inc. (NVIDIA)",)json"
      R"json("webglRenderer":"ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11)",)json"
      R"json("webgpuAvailable":true,"webgpuInfoResolved":true,"webgpuVendor":"nvidia",)json"
      R"json("webgpuArchitecture":"ada","audioAvailable":true,"audioProbeRan":true,)json"
      R"json("fontProbeRan":true,"localFontAccessExposed":true,"distinctFontMetricCount":8,)json"
      R"json("hardwareProbeRan":true,"hardwareConcurrency":16,"maxTouchPoints":10,)json"
      R"json("screenWidth":1728,"screenHeight":1117,"screenAvailWidth":1728,"screenAvailHeight":1077,)json"
      R"json("webrtcProbeRan":true,"webrtcLocalIpLeaked":true,"refererProbeRan":true,)json"
      R"json("refererCrossSiteHasPathOrQuery":true})json"));

  seeds.push_back(boring::fuzz::BytesFromString("{}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      R"({"unknown":{"nested":[1,2,true,false,null,"escaped\"\\\u2014"]},"screenWidth":1366})"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://user:pass@Sub.Example.Org:8443/secret?token=123#frag"));
  seeds.push_back(boring::fuzz::BytesFromString("javascript:alert(1)"));
  seeds.push_back(boring::fuzz::BytesFromString("[2001:db8::1]:8080/path"));
  seeds.push_back(boring::fuzz::BytesFromString("{{{{{{{{{{{{{{{{{{{"));
  seeds.push_back(boring::fuzz::BytesFromString(R"({"webglVendor":null,"x":1e99})"));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_fingerprint_audit", seeds,
                                           argc, argv, 2000, 0x25a0f19eULL);
}
#endif
