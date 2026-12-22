// Copyright 2026 boring. BSD style license.

#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/downloads/archive_inspector.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

void AppendLe16(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
}

void AppendLe32(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
}

std::vector<uint8_t> BuildMinimalZip(std::string_view entry_name,
                                     uint16_t gp_flags,
                                     uint32_t comp_size,
                                     uint32_t uncomp_size) {
  std::vector<uint8_t> buf;
  // Local file header (30 bytes + name)
  AppendLe32(buf, 0x04034b50u);
  AppendLe16(buf, 20u);
  AppendLe16(buf, gp_flags);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe32(buf, 0u);
  AppendLe32(buf, comp_size);
  AppendLe32(buf, uncomp_size);
  AppendLe16(buf, static_cast<uint16_t>(entry_name.size()));
  AppendLe16(buf, 0u);
  buf.insert(buf.end(), entry_name.begin(), entry_name.end());

  const uint32_t cd_offset = static_cast<uint32_t>(buf.size());
  // Central directory file header (46 bytes + name)
  AppendLe32(buf, 0x02014b50u);
  AppendLe16(buf, 20u);
  AppendLe16(buf, 20u);
  AppendLe16(buf, gp_flags);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe32(buf, 0u);
  AppendLe32(buf, comp_size);
  AppendLe32(buf, uncomp_size);
  AppendLe16(buf, static_cast<uint16_t>(entry_name.size()));
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe32(buf, 0u);
  AppendLe32(buf, 0u);
  buf.insert(buf.end(), entry_name.begin(), entry_name.end());

  const uint32_t cd_size = static_cast<uint32_t>(buf.size()) - cd_offset;
  // EOCD (22 bytes)
  AppendLe32(buf, 0x06054b50u);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 0u);
  AppendLe16(buf, 1u);
  AppendLe16(buf, 1u);
  AppendLe32(buf, cd_size);
  AppendLe32(buf, cd_offset);
  AppendLe16(buf, 0u);
  return buf;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> bytes(data, size);

  boring::downloads::ArchiveInspectOptions opts;
  opts.max_entries = 128;
  opts.max_central_directory_bytes = 256 * 1024;
  const boring::downloads::ArchiveInspectionResult result =
      boring::downloads::InspectZipBytes(bytes, opts);

  if (result.findings.size() > boring::downloads::kMaxFindings) {
    std::abort();
  }
  if (boring::downloads::ArchiveVerdictToString(result.verdict).empty()) {
    std::abort();
  }

  // Also exercise display-name sanitizer directly on bounded input slices.
  const size_t name_len = size < 512 ? size : 512;
  const std::string sanitized = boring::downloads::SanitizeEntryDisplayName(
      std::string_view(reinterpret_cast<const char*>(data), name_len));
  if (sanitized.size() > boring::downloads::kMaxDisplayNameBytes + 64) {
    std::abort();
  }
  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;
  seeds.push_back(BuildMinimalZip("notes.txt", 0, 0, 0));
  seeds.push_back(BuildMinimalZip("invoice.pdf.exe", 0x0001u, 0, 0));
  seeds.push_back(BuildMinimalZip("../../evil.lnk", 0, 0, 0));
  seeds.push_back(BuildMinimalZip("doc\xE2\x80\xAE" "fdp.exe", 0, 0, 0));
  seeds.push_back(BuildMinimalZip("bomb.bin", 0, 0, 200u * 1024u * 1024u));
  // Minimal empty EOCD
  seeds.push_back({0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0,
                   0,    0,    0,    0,    0, 0, 0, 0, 0, 0, 0});
  // ZIP64 sentinel EOCD without locator
  seeds.push_back({0x50, 0x4b, 0x05, 0x06, 0xff, 0xff, 0xff, 0xff,
                   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                   0xff, 0xff, 0xff, 0xff, 0x00, 0x00});
  return boring::fuzz::RunStandaloneFuzzer("fuzz_archive_inspector", seeds,
                                           argc, argv, 2500, 0x13d0a2c1ULL);
}
#endif
