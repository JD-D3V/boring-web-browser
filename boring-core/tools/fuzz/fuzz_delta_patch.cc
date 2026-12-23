// Copyright 2026 boring. BSD style license.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <span>
#include <vector>

#include "components/boring/update/delta_patch.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

constexpr uint64_t kFuzzMaxBytes = 256ULL * 1024ULL;
constexpr uint64_t kFuzzMaxOps = 4096ULL;

void WriteLe64(std::vector<uint8_t>& buf, size_t offset, uint64_t v) {
  for (size_t i = 0; i < 8; ++i) {
    buf[offset + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xffu);
  }
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
void AppendLe32(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
}

void AppendLe64(std::vector<uint8_t>& out, uint64_t v) {
  for (int shift = 0; shift < 64; shift += 8) {
    out.push_back(static_cast<uint8_t>((v >> shift) & 0xffu));
  }
}

// Builds a valid single-frame RFC 8878 zstd raw-block frame (valid to libzstd).
std::vector<uint8_t> EncodeZstdRawFrame(std::span<const uint8_t> payload) {
  std::vector<uint8_t> frame;
  // ZSTD magic 0xFD2FB528
  frame.push_back(0x28u);
  frame.push_back(0xb5u);
  frame.push_back(0x2fu);
  frame.push_back(0xfdu);
  // FHD: FCS_Flag=2 (4-byte LE), Single_Segment=0, Checksum=0, Dict=0
  frame.push_back(0x80u);
  // Window_Descriptor: 128 KiB
  frame.push_back(0x38u);
  AppendLe32(frame, static_cast<uint32_t>(payload.size()));

  if (payload.empty()) {
    // 0-byte Raw_Block with Last_Block=1
    frame.push_back(0x01u);
    frame.push_back(0x00u);
    frame.push_back(0x00u);
    return frame;
  }

  size_t offset = 0;
  constexpr size_t kMaxBlock = 1u << 17;
  while (offset < payload.size()) {
    const size_t chunk = std::min(kMaxBlock, payload.size() - offset);
    const uint32_t is_last = (offset + chunk == payload.size()) ? 1u : 0u;
    const uint32_t bhdr =
        (static_cast<uint32_t>(chunk) << 3) | (0u << 1) | is_last;
    frame.push_back(static_cast<uint8_t>(bhdr & 0xffu));
    frame.push_back(static_cast<uint8_t>((bhdr >> 8) & 0xffu));
    frame.push_back(static_cast<uint8_t>((bhdr >> 16) & 0xffu));
    frame.insert(frame.end(),
                 payload.begin() + static_cast<ptrdiff_t>(offset),
                 payload.begin() + static_cast<ptrdiff_t>(offset + chunk));
    offset += chunk;
  }
  return frame;
}

std::vector<uint8_t> BuildDeltaContainer(
    std::span<const uint8_t> base,
    std::span<const uint8_t> target,
    std::span<const uint8_t> op_stream) {
  const std::vector<uint8_t> compressed = EncodeZstdRawFrame(op_stream);
  const auto from_sha = boring::update::ComputeBufferSha256(base);
  const auto target_sha = boring::update::ComputeBufferSha256(target);

  std::vector<uint8_t> delta;
  delta.reserve(boring::update::kDeltaHeaderSize + compressed.size());
  delta.insert(delta.end(), boring::update::kDeltaMagic.begin(),
               boring::update::kDeltaMagic.end());
  AppendLe32(delta, boring::update::kDeltaFormatVersion);
  AppendLe32(delta, 0u);
  AppendLe64(delta, static_cast<uint64_t>(base.size()));
  AppendLe64(delta, static_cast<uint64_t>(target.size()));
  delta.insert(delta.end(), from_sha.begin(), from_sha.end());
  delta.insert(delta.end(), target_sha.begin(), target_sha.end());
  AppendLe64(delta, static_cast<uint64_t>(compressed.size()));
  AppendLe64(delta, static_cast<uint64_t>(op_stream.size()));
  delta.insert(delta.end(), compressed.begin(), compressed.end());
  return delta;
}
#endif  // !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

std::vector<uint8_t> MakeFixedBase() {
  std::vector<uint8_t> base(256);
  for (size_t i = 0; i < base.size(); ++i) {
    base[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xffu);
  }
  return base;
}

boring::update::DeltaApplyOptions FuzzOptions() {
  boring::update::DeltaApplyOptions opts;
  opts.max_from_bytes = kFuzzMaxBytes;
  opts.max_target_bytes = kFuzzMaxBytes;
  opts.max_compressed_bytes = kFuzzMaxBytes;
  opts.max_decompressed_bytes = kFuzzMaxBytes * 2;
  opts.max_op_count = kFuzzMaxOps;
  return opts;
}

void CheckApplyInvariants(std::span<const uint8_t> base,
                          std::span<const uint8_t> delta) {
  const auto opts = FuzzOptions();
  boring::update::DeltaHeader hdr;
  const auto hdr_status =
      boring::update::ParseDeltaHeader(delta, &hdr, opts);
  if (boring::update::DeltaApplyStatusToString(hdr_status).empty()) {
    std::abort();
  }

  std::vector<uint8_t> output;
  const auto apply_status =
      boring::update::ApplyDeltaBuffer(base, delta, &output, opts);
  if (boring::update::DeltaApplyStatusToString(apply_status).empty()) {
    std::abort();
  }

  if (apply_status != boring::update::DeltaApplyStatus::kOk) {
    if (!output.empty()) {
      std::abort();
    }
    return;
  }

  if (hdr_status != boring::update::DeltaApplyStatus::kOk ||
      output.size() != hdr.target_size || output.size() > opts.max_target_bytes) {
    std::abort();
  }
  const auto actual_sha = boring::update::ComputeBufferSha256(output);
  if (actual_sha != hdr.target_sha256) {
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> raw(data, size);
  const std::vector<uint8_t> fixed_base = MakeFixedBase();

  // 1. Direct untrusted bytes against the fixed base buffer.
  CheckApplyInvariants(fixed_base, raw);

  // 2. Patch from_size + from_sha256 on a bounded copy so mutations deeply
  // exercise zstd decompression and the op stream decoder / overflow guards.
  if (size >= boring::update::kDeltaHeaderSize && size <= 64 * 1024) {
    std::vector<uint8_t> deep_copy(raw.begin(), raw.end());
    std::copy(boring::update::kDeltaMagic.begin(),
              boring::update::kDeltaMagic.end(), deep_copy.begin());
    deep_copy[8] = 1u;
    deep_copy[9] = 0u;
    deep_copy[10] = 0u;
    deep_copy[11] = 0u;
    deep_copy[12] = 0u;
    deep_copy[13] = 0u;
    deep_copy[14] = 0u;
    deep_copy[15] = 0u;
    WriteLe64(deep_copy, 16, static_cast<uint64_t>(fixed_base.size()));
    const auto base_sha = boring::update::ComputeBufferSha256(fixed_base);
    std::copy(base_sha.begin(), base_sha.end(), deep_copy.begin() + 32);
    WriteLe64(deep_copy, 96,
              static_cast<uint64_t>(size - boring::update::kDeltaHeaderSize));
    CheckApplyInvariants(fixed_base, deep_copy);
  }

  // 3. Also split fuzzer input into (base, delta) when long enough.
  if (size > boring::update::kDeltaHeaderSize + 16) {
    const size_t split = static_cast<size_t>(data[0] & 0x3fu);
    if (split < size) {
      CheckApplyInvariants(raw.subspan(0, split), raw.subspan(split));
    }
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  const std::vector<uint8_t> base = MakeFixedBase();
  std::vector<std::vector<uint8_t>> seeds;

  // Seed 1: valid BDELTA1 combining kCopyFromBase, kDiffAddFromBase, kExtraBytes.
  std::vector<uint8_t> target;
  target.insert(target.end(), base.begin() + 16, base.begin() + 80);
  for (size_t i = 0; i < 16; ++i) {
    target.push_back(static_cast<uint8_t>(base[80 + i] + 3u));
  }
  const std::array<uint8_t, 8> extra = {'B', 'O', 'R', 'I', 'N', 'G', '1', '7'};
  target.insert(target.end(), extra.begin(), extra.end());

  std::vector<uint8_t> ops;
  ops.push_back(static_cast<uint8_t>(boring::update::DeltaOpCode::kCopyFromBase));
  AppendLe64(ops, 16u);
  AppendLe64(ops, 64u);
  ops.push_back(
      static_cast<uint8_t>(boring::update::DeltaOpCode::kDiffAddFromBase));
  AppendLe64(ops, 80u);
  AppendLe64(ops, 16u);
  ops.insert(ops.end(), 16u, 3u);
  ops.push_back(static_cast<uint8_t>(boring::update::DeltaOpCode::kExtraBytes));
  AppendLe64(ops, extra.size());
  ops.insert(ops.end(), extra.begin(), extra.end());

  const std::vector<uint8_t> valid_delta = BuildDeltaContainer(base, target, ops);
  std::vector<uint8_t> check_out;
  if (boring::update::ApplyDeltaBuffer(base, valid_delta, &check_out) !=
          boring::update::DeltaApplyStatus::kOk ||
      check_out != target) {
    return 1;
  }
  seeds.push_back(valid_delta);

  // Seed 2: empty target (0-byte op stream).
  const std::vector<uint8_t> empty_target;
  const std::vector<uint8_t> empty_ops;
  const std::vector<uint8_t> empty_delta =
      BuildDeltaContainer(base, empty_target, empty_ops);
  if (boring::update::ApplyDeltaBuffer(base, empty_delta, &check_out) !=
          boring::update::DeltaApplyStatus::kOk ||
      !check_out.empty()) {
    return 1;
  }
  seeds.push_back(empty_delta);

  // Seed 3: integer overflow base_offset + length.
  std::vector<uint8_t> overflow_ops;
  overflow_ops.push_back(
      static_cast<uint8_t>(boring::update::DeltaOpCode::kCopyFromBase));
  AppendLe64(overflow_ops, std::numeric_limits<uint64_t>::max() - 4u);
  AppendLe64(overflow_ops, 16u);
  seeds.push_back(BuildDeltaContainer(base, target, overflow_ops));

  // Seed 4: unknown opcode 0xFE.
  std::vector<uint8_t> bad_op = {0xfeu, 0x00u, 0x01u};
  seeds.push_back(BuildDeltaContainer(base, target, bad_op));

  // Seed 5: oversized target_size > 512 MiB.
  std::vector<uint8_t> huge_hdr = valid_delta;
  WriteLe64(huge_hdr, 24, boring::update::kMaxDeltaTargetBytes + 1u);
  seeds.push_back(std::move(huge_hdr));

  // Seed 6: trailing byte after compressed payload.
  std::vector<uint8_t> trailing = valid_delta;
  trailing.push_back(0xAAu);
  seeds.push_back(std::move(trailing));

  // Seed 7: truncated header.
  seeds.push_back(std::vector<uint8_t>(
      valid_delta.begin(),
      valid_delta.begin() + 64));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_delta_patch", seeds, argc,
                                           argv, 2500, 0x17a0de17ULL);
}
#endif
