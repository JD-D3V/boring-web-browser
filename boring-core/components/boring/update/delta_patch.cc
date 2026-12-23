// Copyright 2026 boring. BSD style license.

#include "components/boring/update/delta_patch.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#if defined(BORING_FUZZ_STANDALONE) || \
    defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
#define BORING_DELTA_PATCH_FUZZ_BUILD 1
#else
#define BORING_DELTA_PATCH_FUZZ_BUILD 0
#endif

#if BORING_DELTA_PATCH_FUZZ_BUILD && !defined(BORING_DELTA_PATCH_USE_BORINGSSL)
#define BORING_DELTA_PATCH_INTERNAL_CRYPTO 1
#else
#include "third_party/boringssl/src/include/openssl/curve25519.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/sha2.h"
#define BORING_DELTA_PATCH_INTERNAL_CRYPTO 0
#endif

#if BORING_DELTA_PATCH_FUZZ_BUILD && !defined(BORING_DELTA_PATCH_USE_ZSTD)
#if defined(__has_include)
#if __has_include("third_party/zstd/src/lib/zstd.h")
#define BORING_DELTA_PATCH_USE_ZSTD 1
#endif
#endif
#endif

#if !BORING_DELTA_PATCH_FUZZ_BUILD || defined(BORING_DELTA_PATCH_USE_ZSTD)
#include "third_party/zstd/src/lib/zstd.h"
#define BORING_DELTA_PATCH_HAVE_LIBZSTD 1
#else
#define BORING_DELTA_PATCH_HAVE_LIBZSTD 0
#endif

namespace boring::update {

namespace {

constexpr size_t kFileReadChunkBytes = 64 * 1024;
constexpr size_t kMaxSingleOpHeaderBytes = 17;  // opcode(1) + u64(8) + u64(8)

struct EffectiveLimits {
  uint64_t max_from_bytes = kMaxDeltaFromBytes;
  uint64_t max_target_bytes = kMaxDeltaTargetBytes;
  uint64_t max_compressed_bytes = kMaxDeltaCompressedBytes;
  uint64_t max_decompressed_bytes = kMaxDeltaDecompressedBytes;
  uint64_t max_op_count = kMaxDeltaOpCount;
};

EffectiveLimits ClampLimits(const DeltaApplyOptions& options) {
  EffectiveLimits limits;
  limits.max_from_bytes = std::min(options.max_from_bytes, kMaxDeltaFromBytes);
  limits.max_target_bytes =
      std::min(options.max_target_bytes, kMaxDeltaTargetBytes);
  limits.max_compressed_bytes =
      std::min(options.max_compressed_bytes, kMaxDeltaCompressedBytes);
  limits.max_decompressed_bytes =
      std::min(options.max_decompressed_bytes, kMaxDeltaDecompressedBytes);
  limits.max_op_count = std::min(options.max_op_count, kMaxDeltaOpCount);
  return limits;
}

bool CheckedAdd(uint64_t a, uint64_t b, uint64_t* out) {
  if (a > std::numeric_limits<uint64_t>::max() - b) {
    return false;
  }
  *out = a + b;
  return true;
}

bool CheckedMul(uint64_t a, uint64_t b, uint64_t* out) {
  if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a) {
    return false;
  }
  *out = a * b;
  return true;
}

uint32_t ReadLe32(std::span<const uint8_t> buf, size_t offset) {
  return static_cast<uint32_t>(buf[offset]) |
         (static_cast<uint32_t>(buf[offset + 1]) << 8) |
         (static_cast<uint32_t>(buf[offset + 2]) << 16) |
         (static_cast<uint32_t>(buf[offset + 3]) << 24);
}

uint64_t ReadLe64(std::span<const uint8_t> buf, size_t offset) {
  return static_cast<uint64_t>(buf[offset]) |
         (static_cast<uint64_t>(buf[offset + 1]) << 8) |
         (static_cast<uint64_t>(buf[offset + 2]) << 16) |
         (static_cast<uint64_t>(buf[offset + 3]) << 24) |
         (static_cast<uint64_t>(buf[offset + 4]) << 32) |
         (static_cast<uint64_t>(buf[offset + 5]) << 40) |
         (static_cast<uint64_t>(buf[offset + 6]) << 48) |
         (static_cast<uint64_t>(buf[offset + 7]) << 56);
}

bool ConstantTimeSha256Equals(
    const std::array<uint8_t, kDeltaSha256Bytes>& a,
    const std::array<uint8_t, kDeltaSha256Bytes>& b) {
  uint8_t diff = 0;
  for (size_t i = 0; i < kDeltaSha256Bytes; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

#if !BORING_DELTA_PATCH_INTERNAL_CRYPTO
const uint8_t* NonNullBytes(std::span<const uint8_t> data) {
  static constexpr uint8_t kZero = 0;
  return data.empty() ? &kZero : data.data();
}
#endif

uint64_t MaxOpStreamBytesForTarget(uint64_t target_size,
                                   const EffectiveLimits& limits) {
  if (target_size == 0) {
    return 0;
  }
  const uint64_t max_effective_ops = std::min(target_size, limits.max_op_count);
  uint64_t header_overhead = 0;
  if (!CheckedMul(max_effective_ops, kMaxSingleOpHeaderBytes,
                  &header_overhead)) {
    return limits.max_decompressed_bytes;
  }
  uint64_t total = 0;
  if (!CheckedAdd(target_size, header_overhead, &total)) {
    return limits.max_decompressed_bytes;
  }
  return std::min(total, limits.max_decompressed_bytes);
}

#if BORING_DELTA_PATCH_INTERNAL_CRYPTO
// Standalone FIPS 180-4 SHA-256 used only when compiled under
// BORING_FUZZ_STANDALONE without BoringSSL headers.
class StandaloneSha256 {
 public:
  StandaloneSha256() { Reset(); }

  void Update(const uint8_t* data, size_t len) {
    size_t i = 0;
    if (buf_len_ > 0) {
      while (i < len && buf_len_ < 64) {
        buf_[buf_len_++] = data[i++];
      }
      if (buf_len_ == 64) {
        Compress(buf_.data());
        total_bits_ += 512;
        buf_len_ = 0;
      }
    }
    while (i + 64 <= len) {
      Compress(data + i);
      total_bits_ += 512;
      i += 64;
    }
    while (i < len) {
      buf_[buf_len_++] = data[i++];
    }
  }

  std::array<uint8_t, kDeltaSha256Bytes> Final() {
    total_bits_ += static_cast<uint64_t>(buf_len_) * 8ULL;
    buf_[buf_len_++] = 0x80u;
    if (buf_len_ > 56) {
      while (buf_len_ < 64) {
        buf_[buf_len_++] = 0;
      }
      Compress(buf_.data());
      buf_len_ = 0;
    }
    while (buf_len_ < 56) {
      buf_[buf_len_++] = 0;
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
      buf_[buf_len_++] = static_cast<uint8_t>((total_bits_ >> shift) & 0xffu);
    }
    Compress(buf_.data());
    std::array<uint8_t, kDeltaSha256Bytes> out{};
    for (size_t i = 0; i < 8; ++i) {
      out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24) & 0xffu);
      out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xffu);
      out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xffu);
      out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xffu);
    }
    return out;
  }

 private:
  static uint32_t Rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
  }

  void Reset() {
    state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    buf_len_ = 0;
    total_bits_ = 0;
  }

  void Compress(const uint8_t block[64]) {
    static constexpr std::array<uint32_t, 64> kRound = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
        0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
        0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
        0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
        0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
        0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
        0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
        0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
        0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
             (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
      const uint32_t s0 =
          Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 =
          Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];
    for (size_t i = 0; i < 64; ++i) {
      const uint32_t s1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t t1 = h + s1 + ch + kRound[i] + w[i];
      const uint32_t s0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
  }

  std::array<uint32_t, 8> state_{};
  std::array<uint8_t, 64> buf_{};
  size_t buf_len_ = 0;
  uint64_t total_bits_ = 0;
};
#endif  // BORING_DELTA_PATCH_INTERNAL_CRYPTO

#if !BORING_DELTA_PATCH_HAVE_LIBZSTD
// Minimal RFC 8878 single-frame raw/RLE-block decoder used only when building
// fuzz_delta_patch.cc without Chromium's //third_party/zstd headers.
DeltaApplyStatus DecompressZstdPayload(std::span<const uint8_t> compressed,
                                       uint64_t expected_uncompressed,
                                       uint64_t max_decompressed,
                                       std::vector<uint8_t>* out) {
  out->clear();
  if (expected_uncompressed > max_decompressed) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }
  if (compressed.size() < 6) {
    return DeltaApplyStatus::kDecompressFailed;
  }
  if (ReadLe32(compressed, 0) != 0xFD2FB528u) {
    return DeltaApplyStatus::kDecompressFailed;
  }
  const uint8_t fhd = compressed[4];
  if ((fhd & 0x08u) != 0) {
    return DeltaApplyStatus::kDecompressFailed;
  }
  const uint8_t dict_flag = fhd & 0x03u;
  const bool has_checksum = ((fhd >> 2) & 0x01u) != 0;
  const bool single_segment = ((fhd >> 5) & 0x01u) != 0;
  const uint8_t fcs_flag = (fhd >> 6) & 0x03u;
  if (dict_flag != 0 || has_checksum) {
    return DeltaApplyStatus::kDecompressFailed;
  }

  size_t pos = 5;
  if (!single_segment) {
    if (pos >= compressed.size()) {
      return DeltaApplyStatus::kDecompressFailed;
    }
    ++pos;  // Window_Descriptor
  }

  uint64_t frame_content_size = 0;
  if (fcs_flag == 0) {
    if (!single_segment || pos >= compressed.size()) {
      return DeltaApplyStatus::kDecompressFailed;
    }
    frame_content_size = compressed[pos++];
  } else if (fcs_flag == 1) {
    if (pos + 2 > compressed.size()) {
      return DeltaApplyStatus::kDecompressFailed;
    }
    frame_content_size =
        static_cast<uint64_t>(compressed[pos]) |
        (static_cast<uint64_t>(compressed[pos + 1]) << 8);
    frame_content_size += 256ULL;
    pos += 2;
  } else if (fcs_flag == 2) {
    if (pos + 4 > compressed.size()) {
      return DeltaApplyStatus::kDecompressFailed;
    }
    frame_content_size = ReadLe32(compressed, pos);
    pos += 4;
  } else {
    if (pos + 8 > compressed.size()) {
      return DeltaApplyStatus::kDecompressFailed;
    }
    frame_content_size = ReadLe64(compressed, pos);
    pos += 8;
  }

  if (frame_content_size > max_decompressed) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }
  if (frame_content_size != expected_uncompressed) {
    return DeltaApplyStatus::kDecompressFailed;
  }

  if (frame_content_size > std::numeric_limits<size_t>::max()) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }
  out->reserve(static_cast<size_t>(frame_content_size));

  bool saw_last_block = false;
  while (!saw_last_block) {
    if (pos + 3 > compressed.size()) {
      out->clear();
      return DeltaApplyStatus::kDecompressFailed;
    }
    const uint32_t bhdr = static_cast<uint32_t>(compressed[pos]) |
                          (static_cast<uint32_t>(compressed[pos + 1]) << 8) |
                          (static_cast<uint32_t>(compressed[pos + 2]) << 16);
    pos += 3;
    saw_last_block = (bhdr & 1u) != 0;
    const uint32_t block_type = (bhdr >> 1) & 3u;
    const uint32_t block_size = bhdr >> 3;
    if (block_size > (1u << 17)) {
      out->clear();
      return DeltaApplyStatus::kDecompressFailed;
    }
    uint64_t next_out = 0;
    if (!CheckedAdd(out->size(), block_size, &next_out) ||
        next_out > frame_content_size) {
      out->clear();
      return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
    }
    if (block_type == 0) {
      // Raw block
      if (pos + block_size > compressed.size()) {
        out->clear();
        return DeltaApplyStatus::kDecompressFailed;
      }
      out->insert(out->end(), compressed.begin() + static_cast<ptrdiff_t>(pos),
                  compressed.begin() + static_cast<ptrdiff_t>(pos + block_size));
      pos += block_size;
    } else if (block_type == 1) {
      // RLE block
      if (pos + 1 > compressed.size()) {
        out->clear();
        return DeltaApplyStatus::kDecompressFailed;
      }
      const uint8_t byte_val = compressed[pos++];
      out->insert(out->end(), block_size, byte_val);
    } else {
      out->clear();
      return DeltaApplyStatus::kDecompressFailed;
    }
  }

  if (pos != compressed.size() || out->size() != frame_content_size) {
    out->clear();
    return DeltaApplyStatus::kDecompressFailed;
  }
  return DeltaApplyStatus::kOk;
}
#else
DeltaApplyStatus DecompressZstdPayload(std::span<const uint8_t> compressed,
                                       uint64_t expected_uncompressed,
                                       uint64_t max_decompressed,
                                       std::vector<uint8_t>* out) {
  out->clear();
  if (expected_uncompressed > max_decompressed) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }
  if (compressed.empty()) {
    return DeltaApplyStatus::kDecompressFailed;
  }

  // Reject multi-frame or skippable-frame trailing smuggling inside the
  // compressed payload: the payload must consist of exactly one zstd frame.
  const size_t exact_frame_bytes =
      ZSTD_findFrameCompressedSize(compressed.data(), compressed.size());
  if (ZSTD_isError(exact_frame_bytes) ||
      exact_frame_bytes != compressed.size()) {
    return DeltaApplyStatus::kDecompressFailed;
  }

  // Require an explicit Frame_Content_Size in the zstd frame header and enforce
  // both the bounded output cap and exact match with the BDELTA1 header.
  const unsigned long long frame_size =
      ZSTD_getFrameContentSize(compressed.data(), compressed.size());
  if (frame_size == ZSTD_CONTENTSIZE_ERROR ||
      frame_size == ZSTD_CONTENTSIZE_UNKNOWN) {
    return DeltaApplyStatus::kDecompressFailed;
  }
  if (frame_size > max_decompressed) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }
  if (frame_size != expected_uncompressed) {
    return DeltaApplyStatus::kDecompressFailed;
  }
  if (frame_size > std::numeric_limits<size_t>::max()) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }

  out->resize(static_cast<size_t>(frame_size));
  uint8_t dummy = 0;
  void* dst = out->empty() ? static_cast<void*>(&dummy)
                           : static_cast<void*>(out->data());
  const size_t decoded =
      ZSTD_decompress(dst, out->size(), compressed.data(), compressed.size());
  if (ZSTD_isError(decoded) || decoded != out->size()) {
    out->clear();
    return DeltaApplyStatus::kDecompressFailed;
  }
  return DeltaApplyStatus::kOk;
}
#endif  // BORING_DELTA_PATCH_HAVE_LIBZSTD

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
}

uint64_t NextTempCounter() {
  static std::atomic<uint64_t> counter{0};
  return counter.fetch_add(1, std::memory_order_relaxed);
}

std::filesystem::path MakeSiblingPartPath(const std::filesystem::path& target) {
#if defined(_WIN32)
  const unsigned long pid = ::GetCurrentProcessId();
  return target.parent_path() /
         (target.filename().native() + L".part." + std::to_wstring(pid) +
          L"." + std::to_wstring(NextTempCounter()));
#else
  const unsigned long pid = static_cast<unsigned long>(::getpid());
  return target.parent_path() /
         (target.filename().native() + ".part." + std::to_string(pid) + "." +
          std::to_string(NextTempCounter()));
#endif
}

class ScopedTempFileRemover {
 public:
  explicit ScopedTempFileRemover(std::filesystem::path path)
      : path_(std::move(path)), armed_(true) {}

  ~ScopedTempFileRemover() { CleanupNow(); }

  ScopedTempFileRemover(const ScopedTempFileRemover&) = delete;
  ScopedTempFileRemover& operator=(const ScopedTempFileRemover&) = delete;

  void Disarm() { armed_ = false; }

  void CleanupNow() {
    if (!armed_ || path_.empty()) {
      return;
    }
    std::error_code ec;
    std::filesystem::remove(path_, ec);
    armed_ = false;
  }

  const std::filesystem::path& path() const { return path_; }

 private:
  std::filesystem::path path_;
  bool armed_ = false;
};

enum class BoundedReadOutcome {
  kOk,
  kIoError,
  kTooLarge,
};

BoundedReadOutcome ReadBoundedFile(const std::filesystem::path& path,
                                   uint64_t max_bytes,
                                   std::vector<uint8_t>* out) {
  out->clear();
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || ec ||
      std::filesystem::is_directory(path, ec) || ec) {
    return BoundedReadOutcome::kIoError;
  }
  const uintmax_t size = std::filesystem::file_size(path, ec);
  if (ec) {
    return BoundedReadOutcome::kIoError;
  }
  if (size > max_bytes) {
    return BoundedReadOutcome::kTooLarge;
  }
  if (size > std::numeric_limits<size_t>::max()) {
    return BoundedReadOutcome::kTooLarge;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return BoundedReadOutcome::kIoError;
  }

  std::vector<uint8_t> data;
  data.reserve(static_cast<size_t>(size));
  std::array<uint8_t, kFileReadChunkBytes> chunk{};
  uint64_t total_read = 0;

  while (true) {
    in.read(reinterpret_cast<char*>(chunk.data()),
            static_cast<std::streamsize>(chunk.size()));
    const std::streamsize got = in.gcount();
    if (got > 0) {
      const uint64_t ugot = static_cast<uint64_t>(got);
      uint64_t next_total = 0;
      if (!CheckedAdd(total_read, ugot, &next_total) ||
          next_total > max_bytes) {
        return BoundedReadOutcome::kTooLarge;
      }
      data.insert(data.end(), chunk.begin(),
                  chunk.begin() + static_cast<ptrdiff_t>(got));
      total_read = next_total;
    }
    if (in.eof()) {
      break;
    }
    if (in.fail() || in.bad()) {
      return BoundedReadOutcome::kIoError;
    }
  }

  *out = std::move(data);
  return BoundedReadOutcome::kOk;
}

bool WriteAllBytes(const std::filesystem::path& path,
                   std::span<const uint8_t> data) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out.is_open()) {
    return false;
  }
  if (!data.empty()) {
    size_t offset = 0;
    constexpr size_t kWriteChunk = 1024 * 1024;
    while (offset < data.size()) {
      const size_t step = std::min(kWriteChunk, data.size() - offset);
      out.write(reinterpret_cast<const char*>(data.data() + offset),
                static_cast<std::streamsize>(step));
      if (!out.good()) {
        return false;
      }
      offset += step;
    }
  }
  out.flush();
  return out.good();
}

bool AtomicRenameFile(const std::filesystem::path& src,
                      const std::filesystem::path& dst) {
#if defined(_WIN32)
  return ::MoveFileExW(src.c_str(), dst.c_str(),
                       MOVEFILE_REPLACE_EXISTING |
                           MOVEFILE_WRITE_THROUGH) != 0;
#else
  std::error_code ec;
  std::filesystem::rename(src, dst, ec);
  return !ec;
#endif
}

std::string DescribeStatus(DeltaApplyStatus status) {
  switch (status) {
    case DeltaApplyStatus::kOk:
      return "Delta update verified and applied cleanly.";
    case DeltaApplyStatus::kInvalidArguments:
      return "Delta update request contained invalid arguments; falling back "
             "to full installer.";
    case DeltaApplyStatus::kDeltaReadFailed:
      return "Could not read delta patch file; falling back to full installer.";
    case DeltaApplyStatus::kDeltaTooLarge:
      return "Delta patch file exceeded the maximum allowed size; falling back "
             "to full installer.";
    case DeltaApplyStatus::kDeltaSha256Mismatch:
      return "Delta patch file SHA-256 did not match expected digest; falling "
             "back to full installer.";
    case DeltaApplyStatus::kDeltaSignatureInvalid:
      return "Delta patch Ed25519 signature verification failed; falling back "
             "to full installer.";
    case DeltaApplyStatus::kInvalidHeaderMagic:
      return "Delta patch header magic was invalid; falling back to full "
             "installer.";
    case DeltaApplyStatus::kUnsupportedVersion:
      return "Delta patch format version is unsupported; falling back to full "
             "installer.";
    case DeltaApplyStatus::kInvalidHeaderFlags:
      return "Delta patch header contained unsupported flags; falling back to "
             "full installer.";
    case DeltaApplyStatus::kHeaderSizeLimitExceeded:
      return "Delta patch header declared sizes beyond hard safety limits; "
             "falling back to full installer.";
    case DeltaApplyStatus::kHeaderPayloadLengthMismatch:
      return "Delta patch payload size did not match file size; falling back "
             "to full installer.";
    case DeltaApplyStatus::kBaseReadFailed:
      return "Cached base installer could not be read; falling back to full "
             "installer.";
    case DeltaApplyStatus::kBaseSizeMismatch:
      return "Cached base installer size did not match delta header; falling "
             "back to full installer.";
    case DeltaApplyStatus::kBaseSha256Mismatch:
      return "Cached base installer SHA-256 did not match delta header; "
             "falling back to full installer.";
    case DeltaApplyStatus::kDecompressFailed:
      return "Delta zstd payload decompression failed; falling back to full "
             "installer.";
    case DeltaApplyStatus::kDecompressedSizeLimitExceeded:
      return "Delta decompressed op stream exceeded hard safety cap; falling "
             "back to full installer.";
    case DeltaApplyStatus::kInvalidOpCode:
      return "Delta op stream contained an unknown opcode; falling back to "
             "full installer.";
    case DeltaApplyStatus::kOpStreamTruncated:
      return "Delta op stream ended unexpectedly; falling back to full "
             "installer.";
    case DeltaApplyStatus::kOpOutOfBounds:
      return "Delta op referenced out-of-bounds base or target offset; falling "
             "back to full installer.";
    case DeltaApplyStatus::kOpIntegerOverflow:
      return "Delta op offset or length overflowed 64-bit bounds; falling back "
             "to full installer.";
    case DeltaApplyStatus::kTooManyOps:
      return "Delta op stream exceeded maximum op count; falling back to full "
             "installer.";
    case DeltaApplyStatus::kTargetSizeMismatch:
      return "Reconstructed installer size did not match delta header; falling "
             "back to full installer.";
    case DeltaApplyStatus::kTargetSha256Mismatch:
      return "Reconstructed installer SHA-256 did not match delta header; "
             "falling back to full installer.";
    case DeltaApplyStatus::kTargetSignatureInvalid:
      return "Reconstructed installer Ed25519 signature verification failed; "
             "falling back to full installer.";
    case DeltaApplyStatus::kTempWriteFailed:
      return "Could not write temporary staged installer; falling back to full "
             "installer.";
    case DeltaApplyStatus::kAtomicRenameFailed:
      return "Could not atomically promote staged installer; falling back to "
             "full installer.";
  }
  return "Delta update failed; falling back to full installer.";
}

DeltaApplyResult MakeFailure(DeltaApplyStatus status) {
  DeltaApplyResult res;
  res.status = status;
  res.should_fallback_to_full = true;
  res.output_size = 0;
  res.detail = DescribeStatus(status);
  return res;
}

}  // namespace

DeltaApplyStatus ParseDeltaHeader(std::span<const uint8_t> delta_bytes,
                                  DeltaHeader* out_header,
                                  const DeltaApplyOptions& options) {
  if (!out_header) {
    return DeltaApplyStatus::kInvalidArguments;
  }
  *out_header = DeltaHeader{};

  if (delta_bytes.size() < kDeltaHeaderSize) {
    return DeltaApplyStatus::kInvalidHeaderMagic;
  }
  if (!std::equal(kDeltaMagic.begin(), kDeltaMagic.end(),
                  delta_bytes.begin())) {
    return DeltaApplyStatus::kInvalidHeaderMagic;
  }

  const EffectiveLimits limits = ClampLimits(options);

  DeltaHeader hdr;
  hdr.version = ReadLe32(delta_bytes, 8);
  if (hdr.version != kDeltaFormatVersion) {
    return DeltaApplyStatus::kUnsupportedVersion;
  }
  hdr.flags = ReadLe32(delta_bytes, 12);
  if (hdr.flags != 0) {
    return DeltaApplyStatus::kInvalidHeaderFlags;
  }

  hdr.from_size = ReadLe64(delta_bytes, 16);
  hdr.target_size = ReadLe64(delta_bytes, 24);
  if (hdr.from_size > limits.max_from_bytes ||
      hdr.target_size > limits.max_target_bytes) {
    return DeltaApplyStatus::kHeaderSizeLimitExceeded;
  }

  std::copy_n(delta_bytes.begin() + 32, kDeltaSha256Bytes,
              hdr.from_sha256.begin());
  std::copy_n(delta_bytes.begin() + 64, kDeltaSha256Bytes,
              hdr.target_sha256.begin());

  hdr.compressed_payload_size = ReadLe64(delta_bytes, 96);
  hdr.uncompressed_payload_size = ReadLe64(delta_bytes, 104);

  if (hdr.compressed_payload_size == 0 ||
      hdr.compressed_payload_size > limits.max_compressed_bytes) {
    return DeltaApplyStatus::kHeaderSizeLimitExceeded;
  }

  const uint64_t max_decompressed =
      MaxOpStreamBytesForTarget(hdr.target_size, limits);
  if (hdr.uncompressed_payload_size > max_decompressed) {
    return DeltaApplyStatus::kDecompressedSizeLimitExceeded;
  }

  uint64_t expected_total = 0;
  if (!CheckedAdd(kDeltaHeaderSize, hdr.compressed_payload_size,
                  &expected_total)) {
    return DeltaApplyStatus::kOpIntegerOverflow;
  }
  if (expected_total != static_cast<uint64_t>(delta_bytes.size())) {
    return DeltaApplyStatus::kHeaderPayloadLengthMismatch;
  }

  *out_header = hdr;
  return DeltaApplyStatus::kOk;
}

bool VerifyDeltaSignature(
    std::span<const uint8_t> message,
    std::span<const uint8_t, kDeltaEd25519SignatureBytes> signature,
    std::span<const uint8_t, kDeltaEd25519PublicKeyBytes> public_key) {
#if BORING_DELTA_PATCH_INTERNAL_CRYPTO
  // Standalone fuzz-only build without BoringSSL: signature verification
  // always fails closed unless real BoringSSL is linked.
  (void)message;
  (void)signature;
  (void)public_key;
  return false;
#else
  return ED25519_verify(NonNullBytes(message), message.size(), signature.data(),
                        public_key.data()) == 1;
#endif
}

std::array<uint8_t, kDeltaSha256Bytes> ComputeBufferSha256(
    std::span<const uint8_t> data) {
  std::array<uint8_t, kDeltaSha256Bytes> digest{};
#if BORING_DELTA_PATCH_INTERNAL_CRYPTO
  StandaloneSha256 ctx;
  if (!data.empty()) {
    ctx.Update(data.data(), data.size());
  }
  digest = ctx.Final();
#else
  SHA256(NonNullBytes(data), data.size(), digest.data());
#endif
  return digest;
}

bool ComputeFileSha256(std::string_view path_utf8,
                       std::array<uint8_t, kDeltaSha256Bytes>* out_digest,
                       uint64_t* out_size,
                       uint64_t max_bytes) {
  if (path_utf8.empty() || !out_digest) {
    return false;
  }
  const uint64_t effective_cap = std::min(max_bytes, kMaxDeltaFromBytes);
  const std::filesystem::path path = Utf8ToPath(path_utf8);

  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || ec ||
      std::filesystem::is_directory(path, ec) || ec) {
    return false;
  }
  const uintmax_t declared_size = std::filesystem::file_size(path, ec);
  if (ec || declared_size > effective_cap) {
    return false;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return false;
  }

#if BORING_DELTA_PATCH_INTERNAL_CRYPTO
  StandaloneSha256 ctx;
#else
  SHA256_CTX ctx;
  if (SHA256_Init(&ctx) != 1) {
    return false;
  }
#endif

  std::array<uint8_t, kFileReadChunkBytes> chunk{};
  uint64_t total_read = 0;

  while (true) {
    in.read(reinterpret_cast<char*>(chunk.data()),
            static_cast<std::streamsize>(chunk.size()));
    const std::streamsize got = in.gcount();
    if (got > 0) {
      const uint64_t ugot = static_cast<uint64_t>(got);
      uint64_t next_total = 0;
      if (!CheckedAdd(total_read, ugot, &next_total) ||
          next_total > effective_cap) {
#if !BORING_DELTA_PATCH_INTERNAL_CRYPTO
        OPENSSL_cleanse(&ctx, sizeof(ctx));
#endif
        return false;
      }
#if BORING_DELTA_PATCH_INTERNAL_CRYPTO
      ctx.Update(chunk.data(), static_cast<size_t>(got));
#else
      if (SHA256_Update(&ctx, chunk.data(), static_cast<size_t>(got)) != 1) {
        OPENSSL_cleanse(&ctx, sizeof(ctx));
        return false;
      }
#endif
      total_read = next_total;
    }
    if (in.eof()) {
      break;
    }
    if (in.fail() || in.bad()) {
#if !BORING_DELTA_PATCH_INTERNAL_CRYPTO
      OPENSSL_cleanse(&ctx, sizeof(ctx));
#endif
      return false;
    }
  }

#if BORING_DELTA_PATCH_INTERNAL_CRYPTO
  *out_digest = ctx.Final();
#else
  const int final_ok = SHA256_Final(out_digest->data(), &ctx);
  OPENSSL_cleanse(&ctx, sizeof(ctx));
  if (final_ok != 1) {
    return false;
  }
#endif

  if (out_size) {
    *out_size = total_read;
  }
  return true;
}

DeltaApplyStatus ApplyDeltaBuffer(std::span<const uint8_t> base_bytes,
                                  std::span<const uint8_t> delta_bytes,
                                  std::vector<uint8_t>* out_target,
                                  const DeltaApplyOptions& options) {
  if (!out_target) {
    return DeltaApplyStatus::kInvalidArguments;
  }
  out_target->clear();

  DeltaHeader header;
  const DeltaApplyStatus hdr_status =
      ParseDeltaHeader(delta_bytes, &header, options);
  if (hdr_status != DeltaApplyStatus::kOk) {
    return hdr_status;
  }

  // Verify base size and SHA-256 BEFORE decompressing the zstd payload.
  if (static_cast<uint64_t>(base_bytes.size()) != header.from_size) {
    return DeltaApplyStatus::kBaseSizeMismatch;
  }
  const std::array<uint8_t, kDeltaSha256Bytes> base_sha =
      ComputeBufferSha256(base_bytes);
  if (!ConstantTimeSha256Equals(base_sha, header.from_sha256)) {
    return DeltaApplyStatus::kBaseSha256Mismatch;
  }

  const EffectiveLimits limits = ClampLimits(options);
  const uint64_t max_decompressed =
      MaxOpStreamBytesForTarget(header.target_size, limits);
  const std::span<const uint8_t> compressed_payload =
      delta_bytes.subspan(kDeltaHeaderSize);

  std::vector<uint8_t> op_stream;
  const DeltaApplyStatus zstd_status = DecompressZstdPayload(
      compressed_payload, header.uncompressed_payload_size, max_decompressed,
      &op_stream);
  if (zstd_status != DeltaApplyStatus::kOk) {
    return zstd_status;
  }

  if (header.target_size > std::numeric_limits<size_t>::max()) {
    return DeltaApplyStatus::kHeaderSizeLimitExceeded;
  }
  std::vector<uint8_t> output;
  output.reserve(static_cast<size_t>(header.target_size));

  uint64_t cursor = 0;
  uint64_t op_count = 0;
  const uint64_t stream_size = static_cast<uint64_t>(op_stream.size());
  const std::span<const uint8_t> op_span(op_stream);

  while (cursor < stream_size) {
    if (op_count >= limits.max_op_count) {
      return DeltaApplyStatus::kTooManyOps;
    }
    ++op_count;

    const uint8_t raw_op = op_span[static_cast<size_t>(cursor)];
    ++cursor;

    if (raw_op == static_cast<uint8_t>(DeltaOpCode::kCopyFromBase)) {
      uint64_t after_hdr = 0;
      if (!CheckedAdd(cursor, 16ULL, &after_hdr) || after_hdr > stream_size) {
        return DeltaApplyStatus::kOpStreamTruncated;
      }
      const uint64_t base_offset =
          ReadLe64(op_span, static_cast<size_t>(cursor));
      const uint64_t length =
          ReadLe64(op_span, static_cast<size_t>(cursor + 8));
      cursor = after_hdr;

      if (length == 0) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }
      uint64_t base_end = 0;
      if (!CheckedAdd(base_offset, length, &base_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (base_end > header.from_size) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }
      uint64_t out_end = 0;
      if (!CheckedAdd(static_cast<uint64_t>(output.size()), length, &out_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (out_end > header.target_size) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }

      output.insert(output.end(),
                    base_bytes.begin() + static_cast<ptrdiff_t>(base_offset),
                    base_bytes.begin() + static_cast<ptrdiff_t>(base_end));
    } else if (raw_op == static_cast<uint8_t>(DeltaOpCode::kDiffAddFromBase)) {
      uint64_t after_hdr = 0;
      if (!CheckedAdd(cursor, 16ULL, &after_hdr) || after_hdr > stream_size) {
        return DeltaApplyStatus::kOpStreamTruncated;
      }
      const uint64_t base_offset =
          ReadLe64(op_span, static_cast<size_t>(cursor));
      const uint64_t length =
          ReadLe64(op_span, static_cast<size_t>(cursor + 8));
      cursor = after_hdr;

      if (length == 0) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }
      uint64_t base_end = 0;
      if (!CheckedAdd(base_offset, length, &base_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (base_end > header.from_size) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }
      uint64_t diff_end = 0;
      if (!CheckedAdd(cursor, length, &diff_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (diff_end > stream_size) {
        return DeltaApplyStatus::kOpStreamTruncated;
      }
      uint64_t out_end = 0;
      if (!CheckedAdd(static_cast<uint64_t>(output.size()), length, &out_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (out_end > header.target_size) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }

      const size_t base_pos = static_cast<size_t>(base_offset);
      const size_t diff_pos = static_cast<size_t>(cursor);
      const size_t len_sz = static_cast<size_t>(length);
      const size_t old_size = output.size();
      output.resize(old_size + len_sz);
      for (size_t i = 0; i < len_sz; ++i) {
        output[old_size + i] = static_cast<uint8_t>(
            base_bytes[base_pos + i] + op_span[diff_pos + i]);
      }
      cursor = diff_end;
    } else if (raw_op == static_cast<uint8_t>(DeltaOpCode::kExtraBytes)) {
      uint64_t after_hdr = 0;
      if (!CheckedAdd(cursor, 8ULL, &after_hdr) || after_hdr > stream_size) {
        return DeltaApplyStatus::kOpStreamTruncated;
      }
      const uint64_t length = ReadLe64(op_span, static_cast<size_t>(cursor));
      cursor = after_hdr;

      if (length == 0) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }
      uint64_t lit_end = 0;
      if (!CheckedAdd(cursor, length, &lit_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (lit_end > stream_size) {
        return DeltaApplyStatus::kOpStreamTruncated;
      }
      uint64_t out_end = 0;
      if (!CheckedAdd(static_cast<uint64_t>(output.size()), length, &out_end)) {
        return DeltaApplyStatus::kOpIntegerOverflow;
      }
      if (out_end > header.target_size) {
        return DeltaApplyStatus::kOpOutOfBounds;
      }

      output.insert(output.end(),
                    op_span.begin() + static_cast<ptrdiff_t>(cursor),
                    op_span.begin() + static_cast<ptrdiff_t>(lit_end));
      cursor = lit_end;
    } else {
      return DeltaApplyStatus::kInvalidOpCode;
    }
  }

  if (static_cast<uint64_t>(output.size()) != header.target_size) {
    return DeltaApplyStatus::kTargetSizeMismatch;
  }

  const std::array<uint8_t, kDeltaSha256Bytes> target_sha =
      ComputeBufferSha256(output);
  if (!ConstantTimeSha256Equals(target_sha, header.target_sha256)) {
    return DeltaApplyStatus::kTargetSha256Mismatch;
  }

  *out_target = std::move(output);
  return DeltaApplyStatus::kOk;
}

DeltaApplyResult ApplyVerifiedDelta(const VerifiedDeltaRequest& request) {
  if (request.base_installer_path_utf8.empty() ||
      request.delta_file_path_utf8.empty() ||
      request.output_installer_path_utf8.empty()) {
    return MakeFailure(DeltaApplyStatus::kInvalidArguments);
  }

  const std::filesystem::path base_path =
      Utf8ToPath(request.base_installer_path_utf8);
  const std::filesystem::path delta_path =
      Utf8ToPath(request.delta_file_path_utf8);
  const std::filesystem::path output_path =
      Utf8ToPath(request.output_installer_path_utf8);

  if (output_path.filename().empty() || output_path == base_path ||
      output_path == delta_path) {
    return MakeFailure(DeltaApplyStatus::kInvalidArguments);
  }

  const EffectiveLimits limits = ClampLimits(request.options);
  uint64_t max_delta_file_bytes = 0;
  if (!CheckedAdd(kDeltaHeaderSize, limits.max_compressed_bytes,
                  &max_delta_file_bytes)) {
    return MakeFailure(DeltaApplyStatus::kOpIntegerOverflow);
  }

  // Stage 1: Read bounded .bdelta, verify optional SHA-256 and mandatory
  // Ed25519 signature against compiled kUpdateKey, then parse BDELTA1 header.
  std::vector<uint8_t> delta_bytes;
  const BoundedReadOutcome delta_read =
      ReadBoundedFile(delta_path, max_delta_file_bytes, &delta_bytes);
  if (delta_read == BoundedReadOutcome::kTooLarge) {
    return MakeFailure(DeltaApplyStatus::kDeltaTooLarge);
  }
  if (delta_read != BoundedReadOutcome::kOk) {
    return MakeFailure(DeltaApplyStatus::kDeltaReadFailed);
  }

  if (request.expected_delta_sha256.has_value()) {
    const std::array<uint8_t, kDeltaSha256Bytes> actual_delta_sha =
        ComputeBufferSha256(delta_bytes);
    if (!ConstantTimeSha256Equals(actual_delta_sha,
                                  *request.expected_delta_sha256)) {
      return MakeFailure(DeltaApplyStatus::kDeltaSha256Mismatch);
    }
  }

  if (!VerifyDeltaSignature(delta_bytes, request.delta_signature,
                            request.public_key)) {
    return MakeFailure(DeltaApplyStatus::kDeltaSignatureInvalid);
  }

  DeltaHeader header;
  const DeltaApplyStatus header_status =
      ParseDeltaHeader(delta_bytes, &header, request.options);
  if (header_status != DeltaApplyStatus::kOk) {
    return MakeFailure(header_status);
  }

  if (request.expected_target_sha256.has_value() &&
      !ConstantTimeSha256Equals(header.target_sha256,
                                *request.expected_target_sha256)) {
    return MakeFailure(DeltaApplyStatus::kTargetSha256Mismatch);
  }

  // Stage 2: Verify cached base installer SHA-256 matches delta header BEFORE
  // decoding the zstd stream.
  std::array<uint8_t, kDeltaSha256Bytes> base_file_sha{};
  uint64_t base_file_size = 0;
  if (!ComputeFileSha256(request.base_installer_path_utf8, &base_file_sha,
                         &base_file_size, limits.max_from_bytes)) {
    return MakeFailure(DeltaApplyStatus::kBaseReadFailed);
  }
  if (base_file_size != header.from_size) {
    return MakeFailure(DeltaApplyStatus::kBaseSizeMismatch);
  }
  if (!ConstantTimeSha256Equals(base_file_sha, header.from_sha256)) {
    return MakeFailure(DeltaApplyStatus::kBaseSha256Mismatch);
  }

  std::vector<uint8_t> base_bytes;
  const BoundedReadOutcome base_read =
      ReadBoundedFile(base_path, limits.max_from_bytes, &base_bytes);
  if (base_read != BoundedReadOutcome::kOk) {
    return MakeFailure(DeltaApplyStatus::kBaseReadFailed);
  }
  if (static_cast<uint64_t>(base_bytes.size()) != header.from_size) {
    return MakeFailure(DeltaApplyStatus::kBaseSizeMismatch);
  }

  // Stage 3: Decode into memory, write sibling temp .part file, re-read and
  // verify BOTH target_sha256 AND full-installer Ed25519 signature on the
  // staged .part bytes, then atomically rename into output_path.
  std::vector<uint8_t> reconstructed;
  const DeltaApplyStatus apply_status =
      ApplyDeltaBuffer(base_bytes, delta_bytes, &reconstructed, request.options);
  if (apply_status != DeltaApplyStatus::kOk) {
    return MakeFailure(apply_status);
  }

  std::error_code ec;
  const std::filesystem::path parent_dir = output_path.parent_path();
  if (!parent_dir.empty()) {
    std::filesystem::create_directories(parent_dir, ec);
    if (ec) {
      return MakeFailure(DeltaApplyStatus::kTempWriteFailed);
    }
  }

  ScopedTempFileRemover temp_guard(MakeSiblingPartPath(output_path));
  if (!WriteAllBytes(temp_guard.path(), reconstructed)) {
    return MakeFailure(DeltaApplyStatus::kTempWriteFailed);
  }

  // Release memory copy and verify exact bytes committed to the .part file.
  reconstructed.clear();
  reconstructed.shrink_to_fit();

  std::vector<uint8_t> staged_bytes;
  const BoundedReadOutcome stage_read = ReadBoundedFile(
      temp_guard.path(), limits.max_target_bytes, &staged_bytes);
  if (stage_read != BoundedReadOutcome::kOk) {
    return MakeFailure(DeltaApplyStatus::kTempWriteFailed);
  }
  if (static_cast<uint64_t>(staged_bytes.size()) != header.target_size) {
    return MakeFailure(DeltaApplyStatus::kTargetSizeMismatch);
  }

  const std::array<uint8_t, kDeltaSha256Bytes> staged_sha =
      ComputeBufferSha256(staged_bytes);
  if (!ConstantTimeSha256Equals(staged_sha, header.target_sha256)) {
    return MakeFailure(DeltaApplyStatus::kTargetSha256Mismatch);
  }
  if (request.expected_target_sha256.has_value() &&
      !ConstantTimeSha256Equals(staged_sha, *request.expected_target_sha256)) {
    return MakeFailure(DeltaApplyStatus::kTargetSha256Mismatch);
  }

  if (!VerifyDeltaSignature(staged_bytes, request.target_installer_signature,
                            request.public_key)) {
    return MakeFailure(DeltaApplyStatus::kTargetSignatureInvalid);
  }

  if (!AtomicRenameFile(temp_guard.path(), output_path)) {
    return MakeFailure(DeltaApplyStatus::kAtomicRenameFailed);
  }
  temp_guard.Disarm();

  DeltaApplyResult ok_result;
  ok_result.status = DeltaApplyStatus::kOk;
  ok_result.should_fallback_to_full = false;
  ok_result.output_size = header.target_size;
  ok_result.output_sha256 = staged_sha;
  ok_result.detail = DescribeStatus(DeltaApplyStatus::kOk);
  return ok_result;
}

std::string_view DeltaApplyStatusToString(DeltaApplyStatus status) {
  switch (status) {
    case DeltaApplyStatus::kOk:
      return "ok";
    case DeltaApplyStatus::kInvalidArguments:
      return "invalid_arguments";
    case DeltaApplyStatus::kDeltaReadFailed:
      return "delta_read_failed";
    case DeltaApplyStatus::kDeltaTooLarge:
      return "delta_too_large";
    case DeltaApplyStatus::kDeltaSha256Mismatch:
      return "delta_sha256_mismatch";
    case DeltaApplyStatus::kDeltaSignatureInvalid:
      return "delta_signature_invalid";
    case DeltaApplyStatus::kInvalidHeaderMagic:
      return "invalid_header_magic";
    case DeltaApplyStatus::kUnsupportedVersion:
      return "unsupported_version";
    case DeltaApplyStatus::kInvalidHeaderFlags:
      return "invalid_header_flags";
    case DeltaApplyStatus::kHeaderSizeLimitExceeded:
      return "header_size_limit_exceeded";
    case DeltaApplyStatus::kHeaderPayloadLengthMismatch:
      return "header_payload_length_mismatch";
    case DeltaApplyStatus::kBaseReadFailed:
      return "base_read_failed";
    case DeltaApplyStatus::kBaseSizeMismatch:
      return "base_size_mismatch";
    case DeltaApplyStatus::kBaseSha256Mismatch:
      return "base_sha256_mismatch";
    case DeltaApplyStatus::kDecompressFailed:
      return "decompress_failed";
    case DeltaApplyStatus::kDecompressedSizeLimitExceeded:
      return "decompressed_size_limit_exceeded";
    case DeltaApplyStatus::kInvalidOpCode:
      return "invalid_op_code";
    case DeltaApplyStatus::kOpStreamTruncated:
      return "op_stream_truncated";
    case DeltaApplyStatus::kOpOutOfBounds:
      return "op_out_of_bounds";
    case DeltaApplyStatus::kOpIntegerOverflow:
      return "op_integer_overflow";
    case DeltaApplyStatus::kTooManyOps:
      return "too_many_ops";
    case DeltaApplyStatus::kTargetSizeMismatch:
      return "target_size_mismatch";
    case DeltaApplyStatus::kTargetSha256Mismatch:
      return "target_sha256_mismatch";
    case DeltaApplyStatus::kTargetSignatureInvalid:
      return "target_signature_invalid";
    case DeltaApplyStatus::kTempWriteFailed:
      return "temp_write_failed";
    case DeltaApplyStatus::kAtomicRenameFailed:
      return "atomic_rename_failed";
  }
  return "unknown";
}

}  // namespace boring::update
