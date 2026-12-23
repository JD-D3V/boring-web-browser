// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SYNC_PAIRING_QR_H_
#define COMPONENTS_BORING_SYNC_PAIRING_QR_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::sync {

// Zero-network offline device-pairing bundle (BORING-PAIR-V1) and pure C++20
// ISO/IEC 18004 QR Code Version 1-10 matrix + deterministic numeric SVG
// generator.
//
// Security and privacy invariants:
//   - Zero network calls, zero external libraries, zero //chrome/ or //content/
//     dependencies.
//   - Pairing bundles carry server URL, vault ID, and key fingerprint ONLY by
//     default; raw server auth tokens are NEVER embedded unless the caller
//     explicitly sets both include_ephemeral_token=true AND
//     acknowledged_short_lived_warning=true with a positive expiry timestamp.
//   - SVG output consists strictly of numeric <rect> elements inside a static
//     <svg> root: zero <script> tags, zero event handlers, zero interpolated
//     user strings, and zero external URLs.

inline constexpr char kPairingBundlePrefix[] = "BORING-PAIR-V1:";
inline constexpr uint32_t kPairingBundleVersion = 1;
inline constexpr size_t kMaxPairingBundleLength = 2048;
inline constexpr size_t kMaxPairingVaultIdLength = 128;
inline constexpr size_t kMinKeyFingerprintHexLength = 16;
inline constexpr size_t kMaxKeyFingerprintHexLength = 64;

inline constexpr int kMinQrVersion = 1;
inline constexpr int kMaxQrVersion = 10;

enum class PairingError {
  kOk = 0,
  kInvalidServerUrl,
  kInvalidVaultId,
  kInvalidKeyFingerprint,
  kTokenWarningNotAcknowledged,
  kInvalidEphemeralToken,
  kInvalidTokenExpiry,
  kBundleTooLong,
  kInvalidPrefix,
  kInvalidBase32,
  kMalformedJson,
  kUnsupportedVersion,
  kUnknownOrForbiddenField,
  kQrPayloadEmpty,
  kQrPayloadTooLarge,
};

const char* PairingErrorToString(PairingError err);

struct PairingBundleInput {
  std::string server_url;
  std::string vault_id;
  std::string key_fingerprint;
  // Security gate: raw auth tokens are never embedded unless BOTH flags are
  // explicitly set to true and token_expires_at_ms > 0.
  bool include_ephemeral_token = false;
  bool acknowledged_short_lived_warning = false;
  std::string ephemeral_token;
  int64_t token_expires_at_ms = 0;
};

struct PairingEncodeResult {
  PairingError error = PairingError::kOk;
  std::string bundle_text;
  std::string normalized_server_url;
  bool includes_ephemeral_token = false;
  std::string warning_message;
  std::string error_message;

  bool ok() const { return error == PairingError::kOk; }
};

struct PairingDecodeResult {
  PairingError error = PairingError::kOk;
  uint32_t version = 0;
  std::string server_url;
  std::string vault_id;
  std::string key_fingerprint;
  bool includes_ephemeral_token = false;
  bool short_lived_warning = false;
  std::string ephemeral_token;
  int64_t token_expires_at_ms = 0;
  std::string error_message;

  bool ok() const { return error == PairingError::kOk; }
};

enum class QrEccLevel : uint8_t {
  kLow = 0,       // ~7% recovery
  kMedium = 1,    // ~15% recovery
  kQuartile = 2,  // ~25% recovery
  kHigh = 3,      // ~30% recovery
};

struct QrMatrix {
  int version = 0;
  int size = 0;
  QrEccLevel ecc = QrEccLevel::kMedium;
  int mask = 0;
  bool used_alphanumeric_mode = false;
  // Row-major size*size array (1 = dark module, 0 = light module).
  std::vector<uint8_t> modules;

  bool empty() const { return size <= 0 || modules.size() != static_cast<size_t>(size) * static_cast<size_t>(size); }

  bool at(int row, int col) const {
    if (row < 0 || row >= size || col < 0 || col >= size) {
      return false;
    }
    return modules[static_cast<size_t>(row) * static_cast<size_t>(size) +
                   static_cast<size_t>(col)] != 0;
  }

  bool operator==(const QrMatrix& other) const = default;
};

struct QrGenerateResult {
  PairingError error = PairingError::kOk;
  QrMatrix matrix;
  std::string error_message;

  bool ok() const { return error == PairingError::kOk; }
};

struct PairingQrSvgResult {
  PairingError error = PairingError::kOk;
  std::string bundle_text;
  QrMatrix matrix;
  std::string svg;
  bool includes_ephemeral_token = false;
  std::string warning_message;
  std::string error_message;

  bool ok() const { return error == PairingError::kOk; }
};

// Pure C++20 SHA-256 helper returning a 64-character lowercase hex digest for
// deriving deterministic vault key fingerprints offline.
std::string ComputeKeyFingerprintHex(std::span<const uint8_t> material);

// Validates and encodes a BORING-PAIR-V1 offline device-pairing bundle.
PairingEncodeResult EncodePairingBundle(const PairingBundleInput& input);

// Strictly decodes and validates a BORING-PAIR-V1 bundle string.
PairingDecodeResult DecodePairingBundle(std::string_view bundle_text);

// Generates a deterministic ISO/IEC 18004 QR Code (Version 1-10) matrix with
// valid finder, timing, alignment, format, version (V7-V10), and Reed-Solomon
// error correction codewords.
QrGenerateResult GenerateQrMatrix(std::string_view payload,
                                  QrEccLevel ecc = QrEccLevel::kMedium,
                                  bool allow_ecc_downgrade_to_low = false);

// Renders |matrix| into a strictly numeric, deterministic SVG string containing
// only static <svg> and numeric <rect> elements (zero <script>, zero user text).
std::string RenderQrSvg(const QrMatrix& matrix,
                        int module_px = 4,
                        int quiet_zone_modules = 4);

// End-to-end offline helper: validates & encodes |input| into BORING-PAIR-V1,
// generates a QR Version 1-10 matrix, and renders a deterministic numeric SVG.
PairingQrSvgResult BuildPairingQrSvg(const PairingBundleInput& input,
                                     int module_px = 4,
                                     int quiet_zone_modules = 4);

}  // namespace boring::sync

#endif  // COMPONENTS_BORING_SYNC_PAIRING_QR_H_
