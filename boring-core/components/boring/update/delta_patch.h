// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_UPDATE_DELTA_PATCH_H_
#define COMPONENTS_BORING_UPDATE_DELTA_PATCH_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::update {

// Pure C++20 cryptographically verified BDELTA1 binary delta applier.
// Uses //third_party/zstd (bounded ZSTD_decompress) and //third_party/boringssl
// (ED25519_verify + SHA256). Kept free of //base, //content, //chrome, //net,
// and //url dependencies.

inline constexpr std::array<uint8_t, 8> kDeltaMagic = {
    'B', 'D', 'E', 'L', 'T', 'A', '1', '\0'};
inline constexpr uint32_t kDeltaFormatVersion = 1;
inline constexpr size_t kDeltaHeaderSize = 112;
inline constexpr size_t kDeltaSha256Bytes = 32;
inline constexpr size_t kDeltaEd25519PublicKeyBytes = 32;
inline constexpr size_t kDeltaEd25519SignatureBytes = 64;

// Hard security caps enforced unconditionally even if caller options ask for
// higher limits.
inline constexpr uint64_t kMaxDeltaFromBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kMaxDeltaTargetBytes = 512ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kMaxDeltaCompressedBytes = 256ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kMaxDeltaDecompressedBytes =
    528ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kMaxDeltaOpCount = 4ULL * 1024ULL * 1024ULL;

enum class DeltaOpCode : uint8_t {
  kCopyFromBase = 0x01,
  kDiffAddFromBase = 0x02,
  kExtraBytes = 0x03,
};

enum class DeltaApplyStatus {
  kOk = 0,
  kInvalidArguments,
  kDeltaReadFailed,
  kDeltaTooLarge,
  kDeltaSha256Mismatch,
  kDeltaSignatureInvalid,
  kInvalidHeaderMagic,
  kUnsupportedVersion,
  kInvalidHeaderFlags,
  kHeaderSizeLimitExceeded,
  kHeaderPayloadLengthMismatch,
  kBaseReadFailed,
  kBaseSizeMismatch,
  kBaseSha256Mismatch,
  kDecompressFailed,
  kDecompressedSizeLimitExceeded,
  kInvalidOpCode,
  kOpStreamTruncated,
  kOpOutOfBounds,
  kOpIntegerOverflow,
  kTooManyOps,
  kTargetSizeMismatch,
  kTargetSha256Mismatch,
  kTargetSignatureInvalid,
  kTempWriteFailed,
  kAtomicRenameFailed,
};

// Parsed fixed 112-byte little-endian BDELTA1 header:
//   [0..7]     magic "BDELTA1\0"
//   [8..11]    uint32_t version (= 1)
//   [12..15]   uint32_t flags (= 0)
//   [16..23]   uint64_t from_size
//   [24..31]   uint64_t target_size
//   [32..63]   uint8_t  from_sha256[32]
//   [64..95]   uint8_t  target_sha256[32]
//   [96..103]  uint64_t compressed_payload_size
//   [104..111] uint64_t uncompressed_payload_size
struct DeltaHeader {
  uint32_t version = 0;
  uint32_t flags = 0;
  uint64_t from_size = 0;
  uint64_t target_size = 0;
  std::array<uint8_t, kDeltaSha256Bytes> from_sha256{};
  std::array<uint8_t, kDeltaSha256Bytes> target_sha256{};
  uint64_t compressed_payload_size = 0;
  uint64_t uncompressed_payload_size = 0;

  bool operator==(const DeltaHeader&) const = default;
};

// Caller-configurable safety limits, always clamped to hard compile-time
// ceilings (kMaxDeltaFromBytes / kMaxDeltaTargetBytes / etc.).
struct DeltaApplyOptions {
  uint64_t max_from_bytes = kMaxDeltaFromBytes;
  uint64_t max_target_bytes = kMaxDeltaTargetBytes;
  uint64_t max_compressed_bytes = kMaxDeltaCompressedBytes;
  uint64_t max_decompressed_bytes = kMaxDeltaDecompressedBytes;
  uint64_t max_op_count = kMaxDeltaOpCount;
};

struct DeltaApplyResult {
  DeltaApplyStatus status = DeltaApplyStatus::kInvalidArguments;
  bool should_fallback_to_full = true;
  uint64_t output_size = 0;
  std::array<uint8_t, kDeltaSha256Bytes> output_sha256{};
  std::string detail;

  bool ok() const { return status == DeltaApplyStatus::kOk; }
};

struct VerifiedDeltaRequest {
  std::string_view base_installer_path_utf8;
  std::string_view delta_file_path_utf8;
  std::string_view output_installer_path_utf8;
  std::span<const uint8_t, kDeltaEd25519PublicKeyBytes> public_key;
  std::span<const uint8_t, kDeltaEd25519SignatureBytes> delta_signature;
  std::span<const uint8_t, kDeltaEd25519SignatureBytes>
      target_installer_signature;
  std::optional<std::array<uint8_t, kDeltaSha256Bytes>> expected_delta_sha256;
  std::optional<std::array<uint8_t, kDeltaSha256Bytes>> expected_target_sha256;
  DeltaApplyOptions options{};
};

// Parses and validates the fixed BDELTA1 header and exact payload framing.
// Does not decompress or allocate payload buffers.
DeltaApplyStatus ParseDeltaHeader(std::span<const uint8_t> delta_bytes,
                                  DeltaHeader* out_header,
                                  const DeltaApplyOptions& options = {});

// Verifies an Ed25519 signature over |message| against raw 32-byte
// |public_key|.
bool VerifyDeltaSignature(
    std::span<const uint8_t> message,
    std::span<const uint8_t, kDeltaEd25519SignatureBytes> signature,
    std::span<const uint8_t, kDeltaEd25519PublicKeyBytes> public_key);

// Computes SHA-256 over an in-memory byte span.
std::array<uint8_t, kDeltaSha256Bytes> ComputeBufferSha256(
    std::span<const uint8_t> data);

// Streams a file from disk (rejecting directories and files larger than
// |max_bytes|) and writes its SHA-256 digest (and optional byte size).
bool ComputeFileSha256(std::string_view path_utf8,
                       std::array<uint8_t, kDeltaSha256Bytes>* out_digest,
                       uint64_t* out_size = nullptr,
                       uint64_t max_bytes = kMaxDeltaFromBytes);

// Applies an in-memory BDELTA1 buffer to |base_bytes| after validating the
// header, base SHA-256, bounded zstd decompression, op bounds/overflow checks,
// and target SHA-256. On any error, |out_target| is cleared.
DeltaApplyStatus ApplyDeltaBuffer(std::span<const uint8_t> base_bytes,
                                  std::span<const uint8_t> delta_bytes,
                                  std::vector<uint8_t>* out_target,
                                  const DeltaApplyOptions& options = {});

// Executes the mandatory 3-stage cryptographically verified delta update:
//   Stage 1: Verify Ed25519 signature (and optional SHA-256) of the .bdelta
//            file against |public_key| and validate the BDELTA1 header.
//   Stage 2: Verify from_sha256 of the cached base installer matches the
//            delta header BEFORE decoding.
//   Stage 3: Decode into a sibling temp .part file, verify target_sha256 AND
//            full-installer Ed25519 signature on the staged .part bytes, then
//            atomically rename into |output_installer_path_utf8|.
// On any error, deletes any temp .part file and signals automatic fallback to
// the full installer enclosure.
DeltaApplyResult ApplyVerifiedDelta(const VerifiedDeltaRequest& request);

std::string_view DeltaApplyStatusToString(DeltaApplyStatus status);

}  // namespace boring::update

#endif  // COMPONENTS_BORING_UPDATE_DELTA_PATCH_H_
