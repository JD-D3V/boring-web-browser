// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_CRYPTO_H_
#define COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_CRYPTO_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#if !defined(BORING_FOLDER_SYNC_STANDALONE)
#include "base/files/file_path.h"
#endif

namespace boring::folder_copy {

// Versioned binary authenticated-encryption envelope for BYO-folder sync.
//
// Wire layout (52-byte header authenticated in full as AEAD AAD):
//   [0..7]   Magic bytes: "BSYNC01\0"
//   [8..9]   Format version (uint16 big-endian, currently 1)
//   [10]     KDF id (1 = PBKDF2-HMAC-SHA256, 2 = scrypt)
//   [11]     Cipher id (1 = AES-256-GCM, 2 = ChaCha20-Poly1305)
//   [12..15] KDF param 1 (uint32 BE: PBKDF2 iterations, or scrypt log2(N))
//   [16..19] KDF param 2 (uint32 BE: 0 for PBKDF2, or (r << 16) | p for scrypt)
//   [20..23] Reserved flags (uint32 BE, must be 0 in v1)
//   [24..39] Random 16-byte KDF salt
//   [40..51] Random 12-byte AEAD nonce
//   [52..]   Ciphertext (N bytes) || 16-byte authentication tag

inline constexpr std::array<uint8_t, 8> kEnvelopeMagic = {
    'B', 'S', 'Y', 'N', 'C', '0', '1', '\0'};
inline constexpr uint16_t kEnvelopeFormatVersion = 1;
inline constexpr size_t kEnvelopeSaltSize = 16;
inline constexpr size_t kEnvelopeNonceSize = 12;
inline constexpr size_t kEnvelopeKeySize = 32;
inline constexpr size_t kEnvelopeTagSize = 16;
inline constexpr size_t kEnvelopeHeaderSize = 52;
inline constexpr size_t kMinEnvelopeSize =
    kEnvelopeHeaderSize + kEnvelopeTagSize;

// Upper bounds prevent untrusted cloud-folder files from exhausting memory or
// CPU during decryption.
inline constexpr size_t kMaxSnapshotPlaintextBytes = 16 * 1024 * 1024;
inline constexpr size_t kMaxEnvelopeBytes =
    kEnvelopeHeaderSize + kMaxSnapshotPlaintextBytes + kEnvelopeTagSize;
inline constexpr size_t kMaxPassphraseBytes = 4096;

inline constexpr uint32_t kDefaultPbkdf2Iterations = 600000;
inline constexpr uint32_t kMinPbkdf2Iterations = 1000;
inline constexpr uint32_t kMaxPbkdf2Iterations = 2000000;

inline constexpr uint32_t kDefaultScryptLog2N = 15;  // N = 32768
inline constexpr uint32_t kMinScryptLog2N = 10;
inline constexpr uint32_t kMaxScryptLog2N = 18;
inline constexpr uint16_t kDefaultScryptR = 8;
inline constexpr uint16_t kMaxScryptR = 16;
inline constexpr uint16_t kDefaultScryptP = 1;
inline constexpr uint16_t kMaxScryptP = 4;
inline constexpr size_t kMaxScryptMemoryBytes = 64 * 1024 * 1024;

enum class KdfAlgorithm : uint8_t {
  kPbkdf2HmacSha256 = 1,
  kScrypt = 2,
};

enum class AeadAlgorithm : uint8_t {
  kAes256Gcm = 1,
  kChaCha20Poly1305 = 2,
};

enum class CryptoError {
  kOk = 0,
  kEmptyPassphrase,
  kPassphraseTooLong,
  kPlaintextTooLarge,
  kInvalidParameters,
  kTruncated,
  kTooLarge,
  kInvalidMagic,
  kUnsupportedVersion,
  kUnsupportedAlgorithm,
  kInvalidHeader,
  kAuthFailed,
  kRandomFailed,
  kKdfFailed,
  kCipherFailed,
  kIoFailed,
};

struct EnvelopeHeader {
  uint16_t version = kEnvelopeFormatVersion;
  KdfAlgorithm kdf = KdfAlgorithm::kPbkdf2HmacSha256;
  AeadAlgorithm cipher = AeadAlgorithm::kAes256Gcm;
  uint32_t kdf_param1 = kDefaultPbkdf2Iterations;
  uint32_t kdf_param2 = 0;
  uint32_t flags = 0;
  std::array<uint8_t, kEnvelopeSaltSize> salt{};
  std::array<uint8_t, kEnvelopeNonceSize> nonce{};
};

struct EncryptOptions {
  KdfAlgorithm kdf = KdfAlgorithm::kPbkdf2HmacSha256;
  AeadAlgorithm cipher = AeadAlgorithm::kAes256Gcm;
  uint32_t pbkdf2_iterations = kDefaultPbkdf2Iterations;
  uint32_t scrypt_log2_n = kDefaultScryptLog2N;
  uint16_t scrypt_r = kDefaultScryptR;
  uint16_t scrypt_p = kDefaultScryptP;
};

struct EncryptResult {
  CryptoError error = CryptoError::kOk;
  std::vector<uint8_t> envelope;

  bool ok() const { return error == CryptoError::kOk; }
};

struct DecryptResult {
  CryptoError error = CryptoError::kOk;
  std::string plaintext;
  EnvelopeHeader header;

  bool ok() const { return error == CryptoError::kOk; }
};

// Parses and validates the 52-byte envelope header without running the KDF.
std::optional<EnvelopeHeader> ParseEnvelopeHeader(
    std::span<const uint8_t> envelope,
    CryptoError* error_out = nullptr);

// Encrypts |plaintext| with a fresh random salt and nonce under |passphrase|.
// The full serialized header (and optional |context_aad|) is authenticated as
// AEAD additional data.
EncryptResult EncryptSnapshot(std::string_view plaintext,
                              std::string_view passphrase,
                              const EncryptOptions& options = {},
                              std::string_view context_aad = {});

// Validates the header, derives the key, authenticates header + |context_aad|,
// and decrypts |envelope|. Never returns partial plaintext on failure.
DecryptResult DecryptSnapshot(std::span<const uint8_t> envelope,
                              std::string_view passphrase,
                              std::string_view context_aad = {});

// Atomically writes |data| to |path_utf8| via a sibling temporary file and
// atomic replace, so cloud sync clients never observe a partial write.
bool WriteFileAtomicallyUtf8(std::string_view path_utf8,
                             std::span<const uint8_t> data);

// Reads at most |max_bytes| from |path_utf8|. Fails cleanly if the file does
// not exist or exceeds |max_bytes|.
bool ReadFileBoundedUtf8(std::string_view path_utf8,
                         size_t max_bytes,
                         std::vector<uint8_t>* out);

// Encrypts |plaintext| and writes the resulting envelope atomically to disk.
CryptoError WriteEncryptedSnapshotFile(std::string_view path_utf8,
                                       std::string_view plaintext,
                                       std::string_view passphrase,
                                       const EncryptOptions& options = {},
                                       std::string_view context_aad = {});

// Reads a bounded encrypted envelope from disk and decrypts it.
DecryptResult ReadEncryptedSnapshotFile(std::string_view path_utf8,
                                        std::string_view passphrase,
                                        std::string_view context_aad = {});

#if !defined(BORING_FOLDER_SYNC_STANDALONE)
bool WriteEncryptedFileAtomically(const base::FilePath& path,
                                  std::span<const uint8_t> data);
#endif

}  // namespace boring::folder_copy

#endif  // COMPONENTS_BORING_FOLDER_COPY_FOLDER_SYNC_CRYPTO_H_
