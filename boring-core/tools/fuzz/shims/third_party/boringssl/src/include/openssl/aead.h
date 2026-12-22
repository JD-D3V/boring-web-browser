// Copyright 2026 boring. BSD style license.

#ifndef TOOLS_FUZZ_SHIMS_OPENSSL_AEAD_H_
#define TOOLS_FUZZ_SHIMS_OPENSSL_AEAD_H_

#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <openssl/crypto.h>
#include <openssl/evp.h>

// Minimal BoringSSL EVP_AEAD compatibility shim backed by OpenSSL 3 libcrypto
// for standalone Linux libFuzzer builds of folder_sync_crypto.cc.

struct EVP_AEAD {
  const EVP_CIPHER* (*cipher_fn)();
};

inline const EVP_AEAD* EVP_aead_aes_256_gcm() {
  static const EVP_AEAD kAlg = {&EVP_aes_256_gcm};
  return &kAlg;
}

inline const EVP_AEAD* EVP_aead_chacha20_poly1305() {
  static const EVP_AEAD kAlg = {&EVP_chacha20_poly1305};
  return &kAlg;
}

struct EVP_AEAD_CTX {
  const EVP_CIPHER* cipher = nullptr;
  uint8_t key[32] = {};
  size_t key_len = 0;
  size_t tag_len = 16;
};

namespace bssl {

class ScopedEVP_AEAD_CTX {
 public:
  ScopedEVP_AEAD_CTX() = default;
  ~ScopedEVP_AEAD_CTX() { OPENSSL_cleanse(&ctx_, sizeof(ctx_)); }
  ScopedEVP_AEAD_CTX(const ScopedEVP_AEAD_CTX&) = delete;
  ScopedEVP_AEAD_CTX& operator=(const ScopedEVP_AEAD_CTX&) = delete;

  EVP_AEAD_CTX* get() { return &ctx_; }

 private:
  EVP_AEAD_CTX ctx_{};
};

}  // namespace bssl

inline int EVP_AEAD_CTX_init(EVP_AEAD_CTX* ctx,
                             const EVP_AEAD* aead,
                             const uint8_t* key,
                             size_t key_len,
                             size_t tag_len,
                             void* /*engine*/) {
  if (!ctx || !aead || !aead->cipher_fn || !key || key_len != 32 ||
      tag_len != 16) {
    return 0;
  }
  ctx->cipher = aead->cipher_fn();
  if (!ctx->cipher) {
    return 0;
  }
  std::memcpy(ctx->key, key, key_len);
  ctx->key_len = key_len;
  ctx->tag_len = tag_len;
  return 1;
}

inline int EVP_AEAD_CTX_seal(const EVP_AEAD_CTX* ctx,
                             uint8_t* out,
                             size_t* out_len,
                             size_t max_out_len,
                             const uint8_t* nonce,
                             size_t nonce_len,
                             const uint8_t* in,
                             size_t in_len,
                             const uint8_t* ad,
                             size_t ad_len) {
  if (!ctx || !ctx->cipher || !out || !out_len || !nonce) {
    return 0;
  }
  if (in_len > static_cast<size_t>(INT_MAX) - ctx->tag_len ||
      ad_len > static_cast<size_t>(INT_MAX) ||
      nonce_len > static_cast<size_t>(INT_MAX)) {
    return 0;
  }
  if (max_out_len < in_len + ctx->tag_len) {
    return 0;
  }
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  if (!c) {
    return 0;
  }
  int ok = 0;
  int len = 0;
  int fin = 0;
  if (EVP_EncryptInit_ex(c, ctx->cipher, nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN,
                          static_cast<int>(nonce_len), nullptr) == 1 &&
      EVP_EncryptInit_ex(c, nullptr, nullptr, ctx->key, nonce) == 1) {
    ok = 1;
    if (ad_len > 0 &&
        EVP_EncryptUpdate(c, nullptr, &len, ad, static_cast<int>(ad_len)) !=
            1) {
      ok = 0;
    }
    size_t written = 0;
    if (ok && in_len > 0) {
      if (EVP_EncryptUpdate(c, out, &len, in, static_cast<int>(in_len)) != 1) {
        ok = 0;
      } else {
        written = static_cast<size_t>(len);
      }
    }
    if (ok && EVP_EncryptFinal_ex(c, out + written, &fin) != 1) {
      ok = 0;
    } else if (ok) {
      written += static_cast<size_t>(fin);
    }
    if (ok &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG,
                            static_cast<int>(ctx->tag_len),
                            out + written) == 1) {
      *out_len = written + ctx->tag_len;
    } else {
      ok = 0;
    }
  }
  EVP_CIPHER_CTX_free(c);
  return ok;
}

inline int EVP_AEAD_CTX_open(const EVP_AEAD_CTX* ctx,
                             uint8_t* out,
                             size_t* out_len,
                             size_t max_out_len,
                             const uint8_t* nonce,
                             size_t nonce_len,
                             const uint8_t* in,
                             size_t in_len,
                             const uint8_t* ad,
                             size_t ad_len) {
  if (!ctx || !ctx->cipher || !out || !out_len || !nonce || !in) {
    return 0;
  }
  if (in_len < ctx->tag_len) {
    return 0;
  }
  const size_t ct_len = in_len - ctx->tag_len;
  if (ct_len > static_cast<size_t>(INT_MAX) ||
      ad_len > static_cast<size_t>(INT_MAX) ||
      nonce_len > static_cast<size_t>(INT_MAX) || max_out_len < ct_len) {
    return 0;
  }
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  if (!c) {
    return 0;
  }
  int ok = 0;
  int len = 0;
  int fin = 0;
  if (EVP_DecryptInit_ex(c, ctx->cipher, nullptr, nullptr, nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN,
                          static_cast<int>(nonce_len), nullptr) == 1 &&
      EVP_DecryptInit_ex(c, nullptr, nullptr, ctx->key, nonce) == 1) {
    ok = 1;
    if (ad_len > 0 &&
        EVP_DecryptUpdate(c, nullptr, &len, ad, static_cast<int>(ad_len)) !=
            1) {
      ok = 0;
    }
    size_t written = 0;
    if (ok && ct_len > 0) {
      if (EVP_DecryptUpdate(c, out, &len, in, static_cast<int>(ct_len)) != 1) {
        ok = 0;
      } else {
        written = static_cast<size_t>(len);
      }
    }
    if (ok &&
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG,
                            static_cast<int>(ctx->tag_len),
                            const_cast<uint8_t*>(in + ct_len)) != 1) {
      ok = 0;
    }
    if (ok && EVP_DecryptFinal_ex(c, out + written, &fin) == 1) {
      *out_len = written + static_cast<size_t>(fin);
    } else {
      ok = 0;
    }
  }
  EVP_CIPHER_CTX_free(c);
  return ok;
}

#endif  // TOOLS_FUZZ_SHIMS_OPENSSL_AEAD_H_
