// Copyright 2026 boring. BSD style license.

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

constexpr uint32_t kFuzzMaxFastPbkdf2Iters = 4096;
constexpr uint32_t kFuzzMaxFastScryptLog2N = 11;

void WriteU32BE(std::vector<uint8_t>& buf, size_t offset, uint32_t value) {
  buf[offset] = static_cast<uint8_t>((value >> 24) & 0xffu);
  buf[offset + 1] = static_cast<uint8_t>((value >> 16) & 0xffu);
  buf[offset + 2] = static_cast<uint8_t>((value >> 8) & 0xffu);
  buf[offset + 3] = static_cast<uint8_t>(value & 0xffu);
}

bool IsFastEnoughForFuzz(const boring::folder_copy::EnvelopeHeader& hdr) {
  if (hdr.kdf == boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256) {
    return hdr.kdf_param1 <= kFuzzMaxFastPbkdf2Iters;
  }
  if (hdr.kdf == boring::folder_copy::KdfAlgorithm::kScrypt) {
    const uint32_t r = (hdr.kdf_param2 >> 16) & 0xffffu;
    const uint32_t p = hdr.kdf_param2 & 0xffffu;
    return hdr.kdf_param1 <= kFuzzMaxFastScryptLog2N && r <= 2 && p <= 1;
  }
  return false;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> raw(data, size);

  boring::folder_copy::CryptoError header_err =
      boring::folder_copy::CryptoError::kOk;
  const std::optional<boring::folder_copy::EnvelopeHeader> parsed =
      boring::folder_copy::ParseEnvelopeHeader(raw, &header_err);

  constexpr std::string_view kFuzzPassphrase = "fuzz-passphrase-13d";
  constexpr std::string_view kFuzzAad = "boring-folder-sync-fuzz";

  if (!parsed) {
    // Header rejected -> DecryptSnapshot must fail fast before KDF and leave
    // plaintext completely empty.
    const boring::folder_copy::DecryptResult dec =
        boring::folder_copy::DecryptSnapshot(raw, kFuzzPassphrase, kFuzzAad);
    if (dec.ok() || !dec.plaintext.empty()) {
      std::abort();
    }
    return 0;
  }

  // Keep per-input KDF work bounded so fuzzers maintain high exec/s while
  // still exercising full AEAD authentication & decryption paths.
  if (IsFastEnoughForFuzz(*parsed)) {
    const boring::folder_copy::DecryptResult dec =
        boring::folder_copy::DecryptSnapshot(raw, kFuzzPassphrase, kFuzzAad);
    if (!dec.ok() && !dec.plaintext.empty()) {
      std::abort();
    }
  } else if (size >= boring::folder_copy::kEnvelopeHeaderSize &&
             size <= 64 * 1024) {
    std::vector<uint8_t> fast_copy(raw.begin(), raw.end());
    fast_copy[10] =
        static_cast<uint8_t>(boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256);
    WriteU32BE(fast_copy, 12, boring::folder_copy::kMinPbkdf2Iterations);
    WriteU32BE(fast_copy, 16, 0);
    const boring::folder_copy::DecryptResult dec =
        boring::folder_copy::DecryptSnapshot(fast_copy, kFuzzPassphrase,
                                             kFuzzAad);
    if (!dec.ok() && !dec.plaintext.empty()) {
      std::abort();
    }
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Real encrypted snapshot with minimum valid PBKDF2 iterations so the
  // mutation loop explores authenticated-envelope tampering thoroughly.
  boring::folder_copy::EncryptOptions opts;
  opts.kdf = boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256;
  opts.cipher = boring::folder_copy::AeadAlgorithm::kAes256Gcm;
  opts.pbkdf2_iterations = boring::folder_copy::kMinPbkdf2Iterations;
  const boring::folder_copy::EncryptResult enc =
      boring::folder_copy::EncryptSnapshot(
          "{\"bookmarks\":[{\"url\":\"https://example.invalid/\"}]}",
          "fuzz-passphrase-13d", opts, "boring-folder-sync-fuzz");
  if (!enc.ok()) {
    return 1;
  }
  // Sanity-check round-trip decrypt succeeds on the untampered seed.
  const boring::folder_copy::DecryptResult check =
      boring::folder_copy::DecryptSnapshot(enc.envelope, "fuzz-passphrase-13d",
                                           "boring-folder-sync-fuzz");
  if (!check.ok()) {
    return 1;
  }
  seeds.push_back(enc.envelope);

  // Truncated valid header
  seeds.push_back(std::vector<uint8_t>(
      enc.envelope.begin(),
      enc.envelope.begin() + boring::folder_copy::kEnvelopeHeaderSize));

  // Header with unsupported version
  std::vector<uint8_t> bad_ver = enc.envelope;
  bad_ver[8] = 0;
  bad_ver[9] = 99;
  seeds.push_back(std::move(bad_ver));

  // Header with non-zero reserved flags
  std::vector<uint8_t> bad_flags = enc.envelope;
  bad_flags[23] = 1;
  seeds.push_back(std::move(bad_flags));

  // Header with scrypt parameters (small N=1024, r=1, p=1)
  std::vector<uint8_t> scrypt_hdr = enc.envelope;
  scrypt_hdr[10] =
      static_cast<uint8_t>(boring::folder_copy::KdfAlgorithm::kScrypt);
  scrypt_hdr[11] =
      static_cast<uint8_t>(boring::folder_copy::AeadAlgorithm::kChaCha20Poly1305);
  WriteU32BE(scrypt_hdr, 12, boring::folder_copy::kMinScryptLog2N);
  WriteU32BE(scrypt_hdr, 16, (1u << 16) | 1u);
  seeds.push_back(std::move(scrypt_hdr));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_folder_sync_crypto", seeds,
                                           argc, argv, 1000, 0x13d0f5c2ULL);
}
#endif
