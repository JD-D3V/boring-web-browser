// Copyright 2026 boring. BSD style license.

#include "components/boring/folder_copy/folder_sync_crypto.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(BORING_FOLDER_SYNC_STANDALONE)
#include <atomic>
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "third_party/boringssl/src/include/openssl/aead.h"
#include "third_party/boringssl/src/include/openssl/digest.h"
#include "third_party/boringssl/src/include/openssl/evp.h"
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/rand.h"
#endif

namespace boring::folder_copy {

namespace {

void CleanseMemory(uint8_t* ptr, size_t len) {
  if (!ptr || len == 0) {
    return;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  ::SecureZeroMemory(ptr, len);
#else
  OPENSSL_cleanse(ptr, len);
#endif
}

// Automatically scrubs derived key bytes when leaving scope.
struct ScopedKey {
  std::array<uint8_t, kEnvelopeKeySize> bytes{};
  ~ScopedKey() { CleanseMemory(bytes.data(), bytes.size()); }
};

const uint8_t* NonNullBytes(std::span<const uint8_t> data) {
  static constexpr uint8_t kZero = 0;
  return data.empty() ? &kZero : data.data();
}

void WriteU16BE(std::array<uint8_t, kEnvelopeHeaderSize>& buf,
                size_t offset,
                uint16_t value) {
  buf[offset] = static_cast<uint8_t>((value >> 8) & 0xffu);
  buf[offset + 1] = static_cast<uint8_t>(value & 0xffu);
}

void WriteU32BE(std::array<uint8_t, kEnvelopeHeaderSize>& buf,
                size_t offset,
                uint32_t value) {
  buf[offset] = static_cast<uint8_t>((value >> 24) & 0xffu);
  buf[offset + 1] = static_cast<uint8_t>((value >> 16) & 0xffu);
  buf[offset + 2] = static_cast<uint8_t>((value >> 8) & 0xffu);
  buf[offset + 3] = static_cast<uint8_t>(value & 0xffu);
}

uint16_t ReadU16BE(std::span<const uint8_t> buf, size_t offset) {
  return static_cast<uint16_t>((static_cast<uint16_t>(buf[offset]) << 8) |
                               static_cast<uint16_t>(buf[offset + 1]));
}

uint32_t ReadU32BE(std::span<const uint8_t> buf, size_t offset) {
  return (static_cast<uint32_t>(buf[offset]) << 24) |
         (static_cast<uint32_t>(buf[offset + 1]) << 16) |
         (static_cast<uint32_t>(buf[offset + 2]) << 8) |
         static_cast<uint32_t>(buf[offset + 3]);
}

bool ValidateKdfHeader(const EnvelopeHeader& header) {
  if (header.flags != 0) {
    return false;
  }
  if (header.kdf == KdfAlgorithm::kPbkdf2HmacSha256) {
    return header.kdf_param1 >= kMinPbkdf2Iterations &&
           header.kdf_param1 <= kMaxPbkdf2Iterations && header.kdf_param2 == 0;
  }
  if (header.kdf == KdfAlgorithm::kScrypt) {
    const uint32_t log2_n = header.kdf_param1;
    const uint32_t r = (header.kdf_param2 >> 16) & 0xffffu;
    const uint32_t p = header.kdf_param2 & 0xffffu;
    return log2_n >= kMinScryptLog2N && log2_n <= kMaxScryptLog2N && r >= 1 &&
           r <= kMaxScryptR && p >= 1 && p <= kMaxScryptP;
  }
  return false;
}

std::array<uint8_t, kEnvelopeHeaderSize> SerializeHeader(
    const EnvelopeHeader& header) {
  std::array<uint8_t, kEnvelopeHeaderSize> raw{};
  std::copy(kEnvelopeMagic.begin(), kEnvelopeMagic.end(), raw.begin());
  WriteU16BE(raw, 8, header.version);
  raw[10] = static_cast<uint8_t>(header.kdf);
  raw[11] = static_cast<uint8_t>(header.cipher);
  WriteU32BE(raw, 12, header.kdf_param1);
  WriteU32BE(raw, 16, header.kdf_param2);
  WriteU32BE(raw, 20, header.flags);
  std::copy(header.salt.begin(), header.salt.end(), raw.begin() + 24);
  std::copy(header.nonce.begin(), header.nonce.end(), raw.begin() + 40);
  return raw;
}

std::vector<uint8_t> BuildAad(
    std::span<const uint8_t, kEnvelopeHeaderSize> raw_header,
    std::string_view context_aad) {
  std::vector<uint8_t> aad;
  aad.reserve(raw_header.size() + context_aad.size());
  aad.insert(aad.end(), raw_header.begin(), raw_header.end());
  for (char c : context_aad) {
    aad.push_back(static_cast<uint8_t>(c));
  }
  return aad;
}

bool FillRandomBytes(std::span<uint8_t> out) {
  if (out.empty()) {
    return true;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  return BCRYPT_SUCCESS(::BCryptGenRandom(
      nullptr, out.data(), static_cast<ULONG>(out.size()),
      BCRYPT_USE_SYSTEM_PREFERRED_RNG));
#else
  return RAND_bytes(out.data(), out.size()) == 1;
#endif
}

CryptoError DeriveKey(const EnvelopeHeader& header,
                      std::string_view passphrase,
                      ScopedKey* out_key) {
  if (!out_key) {
    return CryptoError::kInvalidParameters;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  if (header.kdf != KdfAlgorithm::kPbkdf2HmacSha256) {
    return CryptoError::kUnsupportedAlgorithm;
  }
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (!BCRYPT_SUCCESS(::BCryptOpenAlgorithmProvider(
          &alg, BCRYPT_SHA256_ALGORITHM, nullptr,
          BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
    return CryptoError::kKdfFailed;
  }
  std::vector<uint8_t> pass_copy(passphrase.begin(), passphrase.end());
  std::array<uint8_t, kEnvelopeSaltSize> salt_copy = header.salt;
  const NTSTATUS status = ::BCryptDeriveKeyPBKDF2(
      alg, pass_copy.empty() ? nullptr : pass_copy.data(),
      static_cast<ULONG>(pass_copy.size()), salt_copy.data(),
      static_cast<ULONG>(salt_copy.size()), header.kdf_param1,
      out_key->bytes.data(), static_cast<ULONG>(out_key->bytes.size()), 0);
  CleanseMemory(pass_copy.data(), pass_copy.size());
  ::BCryptCloseAlgorithmProvider(alg, 0);
  return BCRYPT_SUCCESS(status) ? CryptoError::kOk : CryptoError::kKdfFailed;
#else
  if (header.kdf == KdfAlgorithm::kPbkdf2HmacSha256) {
    const int ok = PKCS5_PBKDF2_HMAC(
        passphrase.data(), passphrase.size(), header.salt.data(),
        header.salt.size(), header.kdf_param1, EVP_sha256(),
        out_key->bytes.size(), out_key->bytes.data());
    return ok == 1 ? CryptoError::kOk : CryptoError::kKdfFailed;
  }
  if (header.kdf == KdfAlgorithm::kScrypt) {
    const uint64_t n = uint64_t{1} << header.kdf_param1;
    const uint64_t r = (header.kdf_param2 >> 16) & 0xffffu;
    const uint64_t p = header.kdf_param2 & 0xffffu;
    const int ok = EVP_PBE_scrypt(
        passphrase.data(), passphrase.size(), header.salt.data(),
        header.salt.size(), n, r, p, kMaxScryptMemoryBytes,
        out_key->bytes.data(), out_key->bytes.size());
    return ok == 1 ? CryptoError::kOk : CryptoError::kKdfFailed;
  }
  return CryptoError::kUnsupportedAlgorithm;
#endif
}

CryptoError AeadSeal(AeadAlgorithm cipher,
                     std::span<const uint8_t, kEnvelopeKeySize> key,
                     std::span<const uint8_t, kEnvelopeNonceSize> nonce,
                     std::span<const uint8_t> aad,
                     std::span<const uint8_t> plaintext,
                     std::vector<uint8_t>* out_ciphertext_and_tag) {
  if (!out_ciphertext_and_tag) {
    return CryptoError::kInvalidParameters;
  }
  out_ciphertext_and_tag->clear();

#if defined(BORING_FOLDER_SYNC_STANDALONE)
  if (cipher != AeadAlgorithm::kAes256Gcm) {
    return CryptoError::kUnsupportedAlgorithm;
  }
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (!BCRYPT_SUCCESS(::BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM,
                                                    nullptr, 0))) {
    return CryptoError::kCipherFailed;
  }
  wchar_t mode[] = BCRYPT_CHAIN_MODE_GCM;
  NTSTATUS status = ::BCryptSetProperty(
      alg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(mode), sizeof(mode),
      0);
  BCRYPT_KEY_HANDLE key_handle = nullptr;
  if (BCRYPT_SUCCESS(status)) {
    std::array<uint8_t, kEnvelopeKeySize> key_copy{};
    std::copy(key.begin(), key.end(), key_copy.begin());
    status = ::BCryptGenerateSymmetricKey(
        alg, &key_handle, nullptr, 0, key_copy.data(),
        static_cast<ULONG>(key_copy.size()), 0);
    CleanseMemory(key_copy.data(), key_copy.size());
  }
  if (!BCRYPT_SUCCESS(status)) {
    if (key_handle) {
      ::BCryptDestroyKey(key_handle);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return CryptoError::kCipherFailed;
  }

  std::array<uint8_t, kEnvelopeNonceSize> nonce_copy{};
  std::copy(nonce.begin(), nonce.end(), nonce_copy.begin());
  std::vector<uint8_t> aad_copy(aad.begin(), aad.end());
  std::vector<uint8_t> plain_copy(plaintext.begin(), plaintext.end());
  std::array<uint8_t, kEnvelopeTagSize> tag{};

  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
  BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
  auth_info.pbNonce = nonce_copy.data();
  auth_info.cbNonce = static_cast<ULONG>(nonce_copy.size());
  auth_info.pbAuthData = aad_copy.empty() ? nullptr : aad_copy.data();
  auth_info.cbAuthData = static_cast<ULONG>(aad_copy.size());
  auth_info.pbTag = tag.data();
  auth_info.cbTag = static_cast<ULONG>(tag.size());

  std::vector<uint8_t> ct(plain_copy.size());
  uint8_t dummy = 0;
  ULONG written = 0;
  status = ::BCryptEncrypt(
      key_handle, plain_copy.empty() ? &dummy : plain_copy.data(),
      static_cast<ULONG>(plain_copy.size()), &auth_info, nullptr, 0,
      ct.empty() ? &dummy : ct.data(), static_cast<ULONG>(ct.size()), &written,
      0);
  CleanseMemory(plain_copy.data(), plain_copy.size());
  ::BCryptDestroyKey(key_handle);
  ::BCryptCloseAlgorithmProvider(alg, 0);

  if (!BCRYPT_SUCCESS(status) || written != ct.size()) {
    return CryptoError::kCipherFailed;
  }
  out_ciphertext_and_tag->reserve(ct.size() + tag.size());
  out_ciphertext_and_tag->insert(out_ciphertext_and_tag->end(), ct.begin(),
                                 ct.end());
  out_ciphertext_and_tag->insert(out_ciphertext_and_tag->end(), tag.begin(),
                                 tag.end());
  return CryptoError::kOk;
#else
  const EVP_AEAD* aead = nullptr;
  if (cipher == AeadAlgorithm::kAes256Gcm) {
    aead = EVP_aead_aes_256_gcm();
  } else if (cipher == AeadAlgorithm::kChaCha20Poly1305) {
    aead = EVP_aead_chacha20_poly1305();
  } else {
    return CryptoError::kUnsupportedAlgorithm;
  }
  bssl::ScopedEVP_AEAD_CTX ctx;
  if (!EVP_AEAD_CTX_init(ctx.get(), aead, key.data(), key.size(),
                         kEnvelopeTagSize, nullptr)) {
    return CryptoError::kCipherFailed;
  }
  out_ciphertext_and_tag->resize(plaintext.size() + kEnvelopeTagSize);
  size_t out_len = 0;
  if (!EVP_AEAD_CTX_seal(ctx.get(), out_ciphertext_and_tag->data(), &out_len,
                         out_ciphertext_and_tag->size(), nonce.data(),
                         nonce.size(), NonNullBytes(plaintext),
                         plaintext.size(), NonNullBytes(aad), aad.size())) {
    out_ciphertext_and_tag->clear();
    return CryptoError::kCipherFailed;
  }
  out_ciphertext_and_tag->resize(out_len);
  return CryptoError::kOk;
#endif
}

CryptoError AeadOpen(AeadAlgorithm cipher,
                     std::span<const uint8_t, kEnvelopeKeySize> key,
                     std::span<const uint8_t, kEnvelopeNonceSize> nonce,
                     std::span<const uint8_t> aad,
                     std::span<const uint8_t> ciphertext_and_tag,
                     std::string* out_plaintext) {
  if (!out_plaintext) {
    return CryptoError::kInvalidParameters;
  }
  out_plaintext->clear();
  if (ciphertext_and_tag.size() < kEnvelopeTagSize) {
    return CryptoError::kTruncated;
  }

#if defined(BORING_FOLDER_SYNC_STANDALONE)
  if (cipher != AeadAlgorithm::kAes256Gcm) {
    return CryptoError::kUnsupportedAlgorithm;
  }
  BCRYPT_ALG_HANDLE alg = nullptr;
  if (!BCRYPT_SUCCESS(::BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM,
                                                    nullptr, 0))) {
    return CryptoError::kCipherFailed;
  }
  wchar_t mode[] = BCRYPT_CHAIN_MODE_GCM;
  NTSTATUS status = ::BCryptSetProperty(
      alg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(mode), sizeof(mode),
      0);
  BCRYPT_KEY_HANDLE key_handle = nullptr;
  if (BCRYPT_SUCCESS(status)) {
    std::array<uint8_t, kEnvelopeKeySize> key_copy{};
    std::copy(key.begin(), key.end(), key_copy.begin());
    status = ::BCryptGenerateSymmetricKey(
        alg, &key_handle, nullptr, 0, key_copy.data(),
        static_cast<ULONG>(key_copy.size()), 0);
    CleanseMemory(key_copy.data(), key_copy.size());
  }
  if (!BCRYPT_SUCCESS(status)) {
    if (key_handle) {
      ::BCryptDestroyKey(key_handle);
    }
    ::BCryptCloseAlgorithmProvider(alg, 0);
    return CryptoError::kCipherFailed;
  }

  const size_t ct_len = ciphertext_and_tag.size() - kEnvelopeTagSize;
  std::array<uint8_t, kEnvelopeNonceSize> nonce_copy{};
  std::copy(nonce.begin(), nonce.end(), nonce_copy.begin());
  std::vector<uint8_t> aad_copy(aad.begin(), aad.end());
  std::vector<uint8_t> ct_copy(ciphertext_and_tag.begin(),
                               ciphertext_and_tag.begin() + ct_len);
  std::array<uint8_t, kEnvelopeTagSize> tag{};
  std::copy(ciphertext_and_tag.begin() + ct_len, ciphertext_and_tag.end(),
            tag.begin());

  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
  BCRYPT_INIT_AUTH_MODE_INFO(auth_info);
  auth_info.pbNonce = nonce_copy.data();
  auth_info.cbNonce = static_cast<ULONG>(nonce_copy.size());
  auth_info.pbAuthData = aad_copy.empty() ? nullptr : aad_copy.data();
  auth_info.cbAuthData = static_cast<ULONG>(aad_copy.size());
  auth_info.pbTag = tag.data();
  auth_info.cbTag = static_cast<ULONG>(tag.size());

  std::vector<uint8_t> plain(ct_len);
  uint8_t dummy = 0;
  ULONG written = 0;
  status = ::BCryptDecrypt(
      key_handle, ct_copy.empty() ? &dummy : ct_copy.data(),
      static_cast<ULONG>(ct_copy.size()), &auth_info, nullptr, 0,
      plain.empty() ? &dummy : plain.data(), static_cast<ULONG>(plain.size()),
      &written, 0);
  ::BCryptDestroyKey(key_handle);
  ::BCryptCloseAlgorithmProvider(alg, 0);

  if (!BCRYPT_SUCCESS(status) || written != ct_len) {
    CleanseMemory(plain.data(), plain.size());
    return CryptoError::kAuthFailed;
  }
  out_plaintext->assign(reinterpret_cast<const char*>(plain.data()),
                        plain.size());
  CleanseMemory(plain.data(), plain.size());
  return CryptoError::kOk;
#else
  const EVP_AEAD* aead = nullptr;
  if (cipher == AeadAlgorithm::kAes256Gcm) {
    aead = EVP_aead_aes_256_gcm();
  } else if (cipher == AeadAlgorithm::kChaCha20Poly1305) {
    aead = EVP_aead_chacha20_poly1305();
  } else {
    return CryptoError::kUnsupportedAlgorithm;
  }
  bssl::ScopedEVP_AEAD_CTX ctx;
  if (!EVP_AEAD_CTX_init(ctx.get(), aead, key.data(), key.size(),
                         kEnvelopeTagSize, nullptr)) {
    return CryptoError::kCipherFailed;
  }
  // BoringSSL's EVP_AEAD_CTX_open contract specifies max_out_len >= in_len.
  std::vector<uint8_t> plain(ciphertext_and_tag.size());
  size_t out_len = 0;
  if (!EVP_AEAD_CTX_open(ctx.get(), plain.data(), &out_len, plain.size(),
                         nonce.data(), nonce.size(),
                         NonNullBytes(ciphertext_and_tag),
                         ciphertext_and_tag.size(), NonNullBytes(aad),
                         aad.size())) {
    CleanseMemory(plain.data(), plain.size());
    return CryptoError::kAuthFailed;
  }
  out_plaintext->assign(reinterpret_cast<const char*>(plain.data()), out_len);
  CleanseMemory(plain.data(), plain.size());
  return CryptoError::kOk;
#endif
}

#if defined(BORING_FOLDER_SYNC_STANDALONE)
std::optional<std::wstring> Utf8ToWide(std::string_view utf8) {
  if (utf8.empty()) {
    return std::nullopt;
  }
  const int needed = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
      nullptr, 0);
  if (needed <= 0) {
    return std::nullopt;
  }
  std::wstring out(static_cast<size_t>(needed), L'\0');
  const int written = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
      out.data(), needed);
  if (written != needed) {
    return std::nullopt;
  }
  return out;
}

bool WriteAllHandle(HANDLE handle, std::span<const uint8_t> data) {
  size_t offset = 0;
  while (offset < data.size()) {
    const size_t remaining = data.size() - offset;
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(remaining, 1024u * 1024u));
    DWORD written = 0;
    if (!::WriteFile(handle, data.subspan(offset, chunk).data(), chunk,
                     &written, nullptr) ||
        written == 0) {
      return false;
    }
    offset += written;
  }
  return true;
}
#endif

}  // namespace

std::optional<EnvelopeHeader> ParseEnvelopeHeader(
    std::span<const uint8_t> envelope,
    CryptoError* error_out) {
  auto fail = [&](CryptoError err) -> std::optional<EnvelopeHeader> {
    if (error_out) {
      *error_out = err;
    }
    return std::nullopt;
  };
  if (envelope.size() > kMaxEnvelopeBytes) {
    return fail(CryptoError::kTooLarge);
  }
  if (envelope.size() < kEnvelopeHeaderSize) {
    return fail(CryptoError::kTruncated);
  }
  if (!std::equal(kEnvelopeMagic.begin(), kEnvelopeMagic.end(),
                  envelope.begin())) {
    return fail(CryptoError::kInvalidMagic);
  }
  EnvelopeHeader header;
  header.version = ReadU16BE(envelope, 8);
  if (header.version != kEnvelopeFormatVersion) {
    return fail(CryptoError::kUnsupportedVersion);
  }
  const uint8_t kdf_raw = envelope[10];
  if (kdf_raw != static_cast<uint8_t>(KdfAlgorithm::kPbkdf2HmacSha256) &&
      kdf_raw != static_cast<uint8_t>(KdfAlgorithm::kScrypt)) {
    return fail(CryptoError::kUnsupportedAlgorithm);
  }
  header.kdf = static_cast<KdfAlgorithm>(kdf_raw);

  const uint8_t cipher_raw = envelope[11];
  if (cipher_raw != static_cast<uint8_t>(AeadAlgorithm::kAes256Gcm) &&
      cipher_raw != static_cast<uint8_t>(AeadAlgorithm::kChaCha20Poly1305)) {
    return fail(CryptoError::kUnsupportedAlgorithm);
  }
  header.cipher = static_cast<AeadAlgorithm>(cipher_raw);

  header.kdf_param1 = ReadU32BE(envelope, 12);
  header.kdf_param2 = ReadU32BE(envelope, 16);
  header.flags = ReadU32BE(envelope, 20);
  if (!ValidateKdfHeader(header)) {
    return fail(CryptoError::kInvalidHeader);
  }
  std::copy(envelope.begin() + 24, envelope.begin() + 40, header.salt.begin());
  std::copy(envelope.begin() + 40, envelope.begin() + 52, header.nonce.begin());
  if (error_out) {
    *error_out = CryptoError::kOk;
  }
  return header;
}

EncryptResult EncryptSnapshot(std::string_view plaintext,
                              std::string_view passphrase,
                              const EncryptOptions& options,
                              std::string_view context_aad) {
  EncryptResult result;
  if (passphrase.empty()) {
    result.error = CryptoError::kEmptyPassphrase;
    return result;
  }
  if (passphrase.size() > kMaxPassphraseBytes) {
    result.error = CryptoError::kPassphraseTooLong;
    return result;
  }
  if (plaintext.size() > kMaxSnapshotPlaintextBytes) {
    result.error = CryptoError::kPlaintextTooLarge;
    return result;
  }

  EnvelopeHeader header;
  header.version = kEnvelopeFormatVersion;
  header.kdf = options.kdf;
  header.cipher = options.cipher;
  header.flags = 0;
  if (options.kdf == KdfAlgorithm::kPbkdf2HmacSha256) {
    header.kdf_param1 = options.pbkdf2_iterations;
    header.kdf_param2 = 0;
  } else if (options.kdf == KdfAlgorithm::kScrypt) {
    header.kdf_param1 = options.scrypt_log2_n;
    header.kdf_param2 =
        (static_cast<uint32_t>(options.scrypt_r) << 16) | options.scrypt_p;
  } else {
    result.error = CryptoError::kUnsupportedAlgorithm;
    return result;
  }
  if (!ValidateKdfHeader(header)) {
    result.error = CryptoError::kInvalidParameters;
    return result;
  }
  if (!FillRandomBytes(header.salt) || !FillRandomBytes(header.nonce)) {
    result.error = CryptoError::kRandomFailed;
    return result;
  }

  ScopedKey key;
  const CryptoError kdf_err = DeriveKey(header, passphrase, &key);
  if (kdf_err != CryptoError::kOk) {
    result.error = kdf_err;
    return result;
  }

  const std::array<uint8_t, kEnvelopeHeaderSize> raw_header =
      SerializeHeader(header);
  const std::vector<uint8_t> aad = BuildAad(raw_header, context_aad);
  const std::span<const uint8_t> plain_bytes(
      reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size());

  std::vector<uint8_t> ciphertext;
  const CryptoError seal_err = AeadSeal(header.cipher, key.bytes, header.nonce,
                                        aad, plain_bytes, &ciphertext);
  if (seal_err != CryptoError::kOk) {
    result.error = seal_err;
    return result;
  }

  result.envelope.reserve(raw_header.size() + ciphertext.size());
  result.envelope.insert(result.envelope.end(), raw_header.begin(),
                         raw_header.end());
  result.envelope.insert(result.envelope.end(), ciphertext.begin(),
                         ciphertext.end());
  result.error = CryptoError::kOk;
  return result;
}

DecryptResult DecryptSnapshot(std::span<const uint8_t> envelope,
                              std::string_view passphrase,
                              std::string_view context_aad) {
  DecryptResult result;
  if (passphrase.empty()) {
    result.error = CryptoError::kEmptyPassphrase;
    return result;
  }
  if (passphrase.size() > kMaxPassphraseBytes) {
    result.error = CryptoError::kPassphraseTooLong;
    return result;
  }
  CryptoError header_err = CryptoError::kOk;
  std::optional<EnvelopeHeader> header =
      ParseEnvelopeHeader(envelope, &header_err);
  if (!header) {
    result.error = header_err;
    return result;
  }
  if (envelope.size() < kMinEnvelopeSize) {
    result.error = CryptoError::kTruncated;
    return result;
  }

  ScopedKey key;
  const CryptoError kdf_err = DeriveKey(*header, passphrase, &key);
  if (kdf_err != CryptoError::kOk) {
    result.error = kdf_err;
    return result;
  }

  const std::span<const uint8_t, kEnvelopeHeaderSize> raw_header =
      envelope.first<kEnvelopeHeaderSize>();
  const std::vector<uint8_t> aad = BuildAad(raw_header, context_aad);
  const std::span<const uint8_t> ciphertext =
      envelope.subspan(kEnvelopeHeaderSize);

  const CryptoError open_err = AeadOpen(
      header->cipher, key.bytes, header->nonce, aad, ciphertext,
      &result.plaintext);
  if (open_err != CryptoError::kOk) {
    result.plaintext.clear();
    result.error = open_err;
    return result;
  }

  result.header = *header;
  result.error = CryptoError::kOk;
  return result;
}

bool WriteFileAtomicallyUtf8(std::string_view path_utf8,
                             std::span<const uint8_t> data) {
  if (path_utf8.empty()) {
    return false;
  }
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  std::optional<std::wstring> wide = Utf8ToWide(path_utf8);
  if (!wide) {
    return false;
  }
  // Parent directory must already exist.
  const size_t sep = wide->find_last_of(L"\\/");
  if (sep != std::wstring::npos && sep > 0) {
    const std::wstring parent = wide->substr(0, sep);
    const DWORD attrs = ::GetFileAttributesW(parent.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
      return false;
    }
  }

  static std::atomic<uint64_t> g_tmp_seq{0};
  const DWORD pid = ::GetCurrentProcessId();
  std::wstring tmp_path;
  HANDLE handle = INVALID_HANDLE_VALUE;
  for (int attempt = 0; attempt < 16; ++attempt) {
    const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    tmp_path = *wide + L".tmp." + std::to_wstring(pid) + L"." +
               std::to_wstring(seq);
    handle = ::CreateFileW(tmp_path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (handle != INVALID_HANDLE_VALUE) {
      break;
    }
    if (::GetLastError() != ERROR_FILE_EXISTS) {
      return false;
    }
  }
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }

  const bool wrote =
      WriteAllHandle(handle, data) && (::FlushFileBuffers(handle) != 0);
  ::CloseHandle(handle);
  if (!wrote) {
    ::DeleteFileW(tmp_path.c_str());
    return false;
  }
  if (!::MoveFileExW(tmp_path.c_str(), wide->c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    ::DeleteFileW(tmp_path.c_str());
    return false;
  }
  return true;
#else
  return WriteEncryptedFileAtomically(base::FilePath::FromUTF8Unsafe(path_utf8),
                                      data);
#endif
}

bool ReadFileBoundedUtf8(std::string_view path_utf8,
                         size_t max_bytes,
                         std::vector<uint8_t>* out) {
  if (path_utf8.empty() || !out) {
    return false;
  }
  out->clear();
#if defined(BORING_FOLDER_SYNC_STANDALONE)
  std::optional<std::wstring> wide = Utf8ToWide(path_utf8);
  if (!wide) {
    return false;
  }
  HANDLE handle = ::CreateFileW(
      wide->c_str(), GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    return false;
  }
  LARGE_INTEGER size{};
  if (!::GetFileSizeEx(handle, &size) || size.QuadPart < 0 ||
      static_cast<uint64_t>(size.QuadPart) > max_bytes) {
    ::CloseHandle(handle);
    return false;
  }
  const size_t total = static_cast<size_t>(size.QuadPart);
  out->resize(total);
  size_t offset = 0;
  while (offset < total) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<size_t>(total - offset, 1024u * 1024u));
    DWORD read_now = 0;
    if (!::ReadFile(handle, out->data() + offset, chunk, &read_now, nullptr) ||
        read_now == 0) {
      ::CloseHandle(handle);
      out->clear();
      return false;
    }
    offset += read_now;
  }
  ::CloseHandle(handle);
  return true;
#else
  std::string raw;
  if (!base::ReadFileToStringWithMaxSize(
          base::FilePath::FromUTF8Unsafe(path_utf8), &raw, max_bytes)) {
    return false;
  }
  out->assign(raw.begin(), raw.end());
  return true;
#endif
}

CryptoError WriteEncryptedSnapshotFile(std::string_view path_utf8,
                                       std::string_view plaintext,
                                       std::string_view passphrase,
                                       const EncryptOptions& options,
                                       std::string_view context_aad) {
  EncryptResult encrypted =
      EncryptSnapshot(plaintext, passphrase, options, context_aad);
  if (!encrypted.ok()) {
    return encrypted.error;
  }
  if (!WriteFileAtomicallyUtf8(path_utf8, encrypted.envelope)) {
    return CryptoError::kIoFailed;
  }
  return CryptoError::kOk;
}

DecryptResult ReadEncryptedSnapshotFile(std::string_view path_utf8,
                                        std::string_view passphrase,
                                        std::string_view context_aad) {
  DecryptResult result;
  std::vector<uint8_t> bytes;
  if (!ReadFileBoundedUtf8(path_utf8, kMaxEnvelopeBytes, &bytes)) {
    result.error = CryptoError::kIoFailed;
    return result;
  }
  return DecryptSnapshot(bytes, passphrase, context_aad);
}

#if !defined(BORING_FOLDER_SYNC_STANDALONE)
bool WriteEncryptedFileAtomically(const base::FilePath& path,
                                  std::span<const uint8_t> data) {
  if (path.empty() || !base::DirectoryExists(path.DirName())) {
    return false;
  }
  const std::string_view view(reinterpret_cast<const char*>(NonNullBytes(data)),
                              data.size());
  return base::ImportantFileWriter::WriteFileAtomically(path, view);
}
#endif

}  // namespace boring::folder_copy
