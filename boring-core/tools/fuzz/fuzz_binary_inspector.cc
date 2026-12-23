// Copyright 2026 boring. BSD style license.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/downloads/binary_inspector.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

void AppendLe16(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 8u) & 0xffu));
}

void WriteLe16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffu);
  buf[off + 1u] = static_cast<uint8_t>((v >> 8u) & 0xffu);
}

void WriteLe32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
  buf[off] = static_cast<uint8_t>(v & 0xffu);
  buf[off + 1u] = static_cast<uint8_t>((v >> 8u) & 0xffu);
  buf[off + 2u] = static_cast<uint8_t>((v >> 16u) & 0xffu);
  buf[off + 3u] = static_cast<uint8_t>((v >> 24u) & 0xffu);
}

std::vector<uint8_t> BuildLnkSeed(std::string_view rel_path,
                                  std::string_view args,
                                  bool unicode,
                                  uint32_t show_cmd) {
  std::vector<uint8_t> buf(76u, 0u);
  WriteLe32(buf, 0u, 0x0000004Cu);
  static constexpr std::array<uint8_t, 16> kClsid = {
      0x01u, 0x14u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
      0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u,
  };
  for (size_t i = 0; i < kClsid.size(); ++i) {
    buf[4u + i] = kClsid[i];
  }
  uint32_t flags = 0x08u | 0x20u;  // HasRelativePath | HasArguments
  if (unicode) {
    flags |= 0x80u;
  }
  WriteLe32(buf, 20u, flags);
  WriteLe32(buf, 60u, show_cmd);

  auto append_str = [&](std::string_view s) {
    AppendLe16(buf, static_cast<uint16_t>(s.size()));
    for (char c : s) {
      buf.push_back(static_cast<uint8_t>(c));
      if (unicode) {
        buf.push_back(0u);
      }
    }
  };
  append_str(rel_path);
  append_str(args);
  return buf;
}

std::vector<uint8_t> BuildPeSeed(bool pe64, bool with_authenticode) {
  std::vector<uint8_t> buf(512u, 0u);
  buf[0] = 'M';
  buf[1] = 'Z';
  const uint32_t pe_off = 0x80u;
  WriteLe32(buf, 0x3Cu, pe_off);
  buf[pe_off] = 'P';
  buf[pe_off + 1u] = 'E';
  buf[pe_off + 2u] = 0u;
  buf[pe_off + 3u] = 0u;
  WriteLe16(buf, pe_off + 4u, pe64 ? 0x8664u : 0x014Cu);
  const uint16_t opt_size = pe64 ? 240u : 224u;
  WriteLe16(buf, pe_off + 20u, opt_size);
  const size_t opt_off = pe_off + 24u;
  WriteLe16(buf, opt_off, pe64 ? 0x020Bu : 0x010Bu);
  const size_t num_off = opt_off + (pe64 ? 108u : 92u);
  const size_t dir_off = opt_off + (pe64 ? 112u : 96u);
  WriteLe32(buf, num_off, 16u);
  if (with_authenticode) {
    const uint32_t cert_off = static_cast<uint32_t>(buf.size());
    const uint32_t cert_len = 32u;
    buf.resize(cert_off + cert_len, 0u);
    WriteLe32(buf, dir_off + 4u * 8u, cert_off);
    WriteLe32(buf, dir_off + 4u * 8u + 4u, cert_len);
    WriteLe32(buf, cert_off, cert_len);
    WriteLe16(buf, cert_off + 4u, 0x0200u);
    WriteLe16(buf, cert_off + 6u, 0x0002u);
  }
  return buf;
}

std::vector<uint8_t> BuildMinimalIsoSeed(std::string_view entry_name) {
  // 18 sectors: 0..15 empty, 16 PVD, 17 root directory.
  std::vector<uint8_t> iso(18u * 2048u, 0u);
  const size_t pvd = 16u * 2048u;
  iso[pvd] = 1u;
  iso[pvd + 1u] = 'C';
  iso[pvd + 2u] = 'D';
  iso[pvd + 3u] = '0';
  iso[pvd + 4u] = '0';
  iso[pvd + 5u] = '1';
  iso[pvd + 6u] = 1u;
  WriteLe16(iso, pvd + 128u, 2048u);
  iso[pvd + 156u] = 34u;
  WriteLe32(iso, pvd + 156u + 2u, 17u);
  WriteLe32(iso, pvd + 156u + 10u, 2048u);

  const size_t root = 17u * 2048u;
  const uint8_t name_len = static_cast<uint8_t>(entry_name.size());
  uint8_t rec_len = static_cast<uint8_t>(33u + name_len);
  if ((rec_len & 1u) != 0u) {
    ++rec_len;
  }
  iso[root] = rec_len;
  iso[root + 25u] = 0u;
  iso[root + 32u] = name_len;
  for (size_t i = 0; i < entry_name.size(); ++i) {
    iso[root + 33u + i] = static_cast<uint8_t>(entry_name[i]);
  }
  return iso;
}

#endif  // !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

void ValidateReportInvariants(
    const boring::downloads::BinaryInspectionReport& report) {
  if (report.findings.size() > boring::downloads::kMaxBinaryFindings) {
    std::abort();
  }
  if (boring::downloads::BinaryFileKindToString(report.kind).empty()) {
    std::abort();
  }
  if (boring::downloads::BinaryRiskLevelToString(report.risk_level).empty()) {
    std::abort();
  }
  if (report.extracted_target.size() >
      boring::downloads::kMaxDisplayFieldChars) {
    std::abort();
  }
  if (report.extracted_args.size() > boring::downloads::kMaxDisplayFieldChars) {
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> raw(data, size);

  // 1. Exercise ShellLink (.lnk) parser directly on raw bytes.
  ValidateReportInvariants(boring::downloads::InspectShellLinkBytes(raw));

  // 2. Exercise PE32 / PE32+ parser with both normal and disguised hints.
  ValidateReportInvariants(
      boring::downloads::InspectPeBytes(raw, "setup.exe", size));
  ValidateReportInvariants(
      boring::downloads::InspectPeBytes(raw, "invoice.pdf.exe", size));
  ValidateReportInvariants(
      boring::downloads::InspectPeBytes(raw, "photo.jpg", size));

  // 3. Exercise ISO-9660 parser directly on raw bytes.
  ValidateReportInvariants(boring::downloads::InspectIso9660Bytes(raw));

  // 4. Exercise auto-dispatch and SHA-256 on bounded slices.
  ValidateReportInvariants(
      boring::downloads::InspectBinaryBytes(raw, "download.bin"));
  const size_t hash_len = size < 4096u ? size : 4096u;
  const std::string hex =
      boring::downloads::ComputeSha256Hex(raw.subspan(0u, hash_len));
  if (hex.size() != 64u) {
    std::abort();
  }

  // 5. Synthesize a valid header prefix onto mutated payloads so mutations
  // reach deeper branches in .lnk StringData/LinkInfo and PE OptionalHeader.
  if (size >= 8u && size <= 16384u) {
    std::vector<uint8_t> lnk_mut(76u + size, 0u);
    lnk_mut[0] = 0x4Cu;
    static constexpr std::array<uint8_t, 16> kClsid = {
        0x01u, 0x14u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u,
    };
    for (size_t i = 0; i < kClsid.size(); ++i) {
      lnk_mut[4u + i] = kClsid[i];
    }
    lnk_mut[20] = data[0];
    lnk_mut[21] = data[1];
    lnk_mut[60] = data[2];
    std::memcpy(lnk_mut.data() + 76u, data, size);
    ValidateReportInvariants(boring::downloads::InspectShellLinkBytes(lnk_mut));
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;
  seeds.push_back(BuildLnkSeed("C:\\Windows\\System32\\powershell.exe",
                               "-w hidden -enc SQBFAFgA", true, 7u));
  seeds.push_back(
      BuildLnkSeed("C:\\Program Files\\MyApp\\app.exe", "", false, 1u));
  seeds.push_back(BuildPeSeed(/*pe64=*/false, /*with_authenticode=*/false));
  seeds.push_back(BuildPeSeed(/*pe64=*/true, /*with_authenticode=*/true));
  seeds.push_back(BuildMinimalIsoSeed("INVOICE.LNK;1"));
  seeds.push_back(BuildMinimalIsoSeed("README.TXT;1"));
  // Truncated/overflow edge seeds.
  seeds.push_back({'M', 'Z', 0xFF, 0xFF});
  seeds.push_back({0x4C, 0x00, 0x00, 0x00});

  return boring::fuzz::RunStandaloneFuzzer("fuzz_binary_inspector", seeds, argc,
                                           argv, 2500, 0x20d0b1a5ULL);
}
#endif
