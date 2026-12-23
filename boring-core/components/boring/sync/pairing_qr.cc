// Copyright 2026 boring. BSD style license.

#include "components/boring/sync/pairing_qr.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/sync/self_host_sync_config.h"

namespace boring::sync {

namespace {

// Zeroes sensitive local string memory without relying on platform headers so
// pairing_qr remains 100% portable pure C++20 with zero external dependencies.
void ScrubString(std::string* s) {
  if (!s || s->empty()) {
    return;
  }
  volatile char* p = s->data();
  for (size_t i = 0; i < s->size(); ++i) {
    p[i] = 0;
  }
  s->clear();
  s->shrink_to_fit();
}

// ---------------------------------------------------------------------------
// Self-contained pure C++20 SHA-256 (FIPS 180-4) for key fingerprints
// ---------------------------------------------------------------------------

inline uint32_t Rotr32(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32u - n));
}

std::array<uint8_t, 32> Sha256Raw(std::span<const uint8_t> data) {
  static constexpr std::array<uint32_t, 64> kK = {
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

  std::array<uint32_t, 8> h = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };

  auto compress = [&](const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16u; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4u]) << 24) |
             (static_cast<uint32_t>(block[i * 4u + 1u]) << 16) |
             (static_cast<uint32_t>(block[i * 4u + 2u]) << 8) |
             static_cast<uint32_t>(block[i * 4u + 3u]);
    }
    for (size_t i = 16u; i < 64u; ++i) {
      const uint32_t s0 =
          Rotr32(w[i - 15u], 7) ^ Rotr32(w[i - 15u], 18) ^ (w[i - 15u] >> 3);
      const uint32_t s1 =
          Rotr32(w[i - 2u], 17) ^ Rotr32(w[i - 2u], 19) ^ (w[i - 2u] >> 10);
      w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    uint32_t a = h[0];
    uint32_t b = h[1];
    uint32_t c = h[2];
    uint32_t d = h[3];
    uint32_t e = h[4];
    uint32_t f = h[5];
    uint32_t g = h[6];
    uint32_t k = h[7];
    for (size_t i = 0; i < 64u; ++i) {
      const uint32_t s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t t1 = k + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      k = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += k;
  };

  size_t off = 0;
  while (off + 64u <= data.size()) {
    compress(data.data() + off);
    off += 64u;
  }

  uint8_t tail[128] = {};
  const size_t rem = data.size() - off;
  for (size_t i = 0; i < rem; ++i) {
    tail[i] = data[off + i];
  }
  tail[rem] = 0x80u;
  const size_t final_len = (rem < 56u) ? 64u : 128u;
  const uint64_t total_bits = static_cast<uint64_t>(data.size()) * 8u;
  for (size_t i = 0; i < 8u; ++i) {
    tail[final_len - 1u - i] =
        static_cast<uint8_t>((total_bits >> (i * 8u)) & 0xffu);
  }
  compress(tail);
  if (final_len == 128u) {
    compress(tail + 64u);
  }

  std::array<uint8_t, 32> out{};
  for (size_t i = 0; i < 8u; ++i) {
    out[i * 4u] = static_cast<uint8_t>((h[i] >> 24) & 0xffu);
    out[i * 4u + 1u] = static_cast<uint8_t>((h[i] >> 16) & 0xffu);
    out[i * 4u + 2u] = static_cast<uint8_t>((h[i] >> 8) & 0xffu);
    out[i * 4u + 3u] = static_cast<uint8_t>(h[i] & 0xffu);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Pairing Bundle Validation, RFC 4648 Base32, and Minimal Strict JSON
// ---------------------------------------------------------------------------

bool IsValidVaultId(std::string_view vid) {
  if (vid.empty() || vid.size() > kMaxPairingVaultIdLength) {
    return false;
  }
  for (unsigned char c : vid) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool NormalizeKeyFingerprint(std::string_view fp, std::string* out) {
  if (fp.size() < kMinKeyFingerprintHexLength ||
      fp.size() > kMaxKeyFingerprintHexLength || (fp.size() % 2u) != 0u) {
    return false;
  }
  std::string lower;
  lower.reserve(fp.size());
  for (char c : fp) {
    if (c >= '0' && c <= '9') {
      lower.push_back(c);
    } else if (c >= 'a' && c <= 'f') {
      lower.push_back(c);
    } else if (c >= 'A' && c <= 'F') {
      lower.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      return false;
    }
  }
  *out = std::move(lower);
  return true;
}

std::string EncodeBase32Rfc4648NoPad(std::string_view bytes) {
  static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out;
  out.reserve((bytes.size() * 8u + 4u) / 5u);
  uint32_t buffer = 0;
  int bits_left = 0;
  for (unsigned char b : bytes) {
    buffer = (buffer << 8) | b;
    bits_left += 8;
    while (bits_left >= 5) {
      bits_left -= 5;
      out.push_back(kAlphabet[(buffer >> bits_left) & 0x1Fu]);
    }
  }
  if (bits_left > 0) {
    out.push_back(kAlphabet[(buffer << (5 - bits_left)) & 0x1Fu]);
  }
  return out;
}

bool DecodeBase32Rfc4648(std::string_view encoded, std::string* out) {
  out->clear();
  if (encoded.empty()) {
    return false;
  }
  // Optional trailing '=' padding permitted; reject interior '='.
  size_t effective_len = encoded.size();
  while (effective_len > 0 && encoded[effective_len - 1] == '=') {
    --effective_len;
  }
  if (effective_len == 0) {
    return false;
  }
  const size_t rem_chars = effective_len % 8u;
  if (rem_chars == 1u || rem_chars == 3u || rem_chars == 6u) {
    return false;
  }

  out->reserve((effective_len * 5u) / 8u);
  uint32_t buffer = 0;
  int bits_left = 0;
  for (size_t i = 0; i < effective_len; ++i) {
    const char c = encoded[i];
    uint32_t val = 0;
    if (c >= 'A' && c <= 'Z') {
      val = static_cast<uint32_t>(c - 'A');
    } else if (c >= 'a' && c <= 'z') {
      val = static_cast<uint32_t>(c - 'a');
    } else if (c >= '2' && c <= '7') {
      val = static_cast<uint32_t>(26 + (c - '2'));
    } else {
      out->clear();
      return false;
    }
    buffer = (buffer << 5) | val;
    bits_left += 5;
    if (bits_left >= 8) {
      bits_left -= 8;
      out->push_back(static_cast<char>((buffer >> bits_left) & 0xFFu));
    }
  }
  // Non-zero leftover padding bits indicate malformed Base32.
  if (bits_left > 0 && ((buffer & ((1u << bits_left) - 1u)) != 0u)) {
    out->clear();
    return false;
  }
  return true;
}

void AppendJsonEscaped(std::string_view s, std::string* out) {
  out->push_back('"');
  for (unsigned char c : s) {
    if (c == '"') {
      out->append("\\\"");
    } else if (c == '\\') {
      out->append("\\\\");
    } else if (c < 0x20u) {
      char buf[7];
      std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
      out->append(buf);
    } else {
      out->push_back(static_cast<char>(c));
    }
  }
  out->push_back('"');
}

void SkipWs(std::string_view s, size_t* pos) {
  while (*pos < s.size() &&
         (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' ||
          s[*pos] == '\n')) {
    ++(*pos);
  }
}

bool ParseJsonString(std::string_view s, size_t* pos, std::string* out) {
  out->clear();
  if (*pos >= s.size() || s[*pos] != '"') {
    return false;
  }
  ++(*pos);
  while (*pos < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[(*pos)++]);
    if (c == '"') {
      return true;
    }
    if (c < 0x20u) {
      return false;
    }
    if (c == '\\') {
      if (*pos >= s.size()) {
        return false;
      }
      const char esc = s[(*pos)++];
      if (esc == '"' || esc == '\\' || esc == '/') {
        out->push_back(esc);
      } else {
        return false;
      }
    } else {
      out->push_back(static_cast<char>(c));
    }
    if (out->size() > kMaxPairingBundleLength) {
      return false;
    }
  }
  return false;
}

bool ParseJsonInt64(std::string_view s, size_t* pos, int64_t* out) {
  const size_t start = *pos;
  if (*pos < s.size() && s[*pos] == '-') {
    ++(*pos);
  }
  while (*pos < s.size() && s[*pos] >= '0' && s[*pos] <= '9') {
    ++(*pos);
  }
  if (*pos == start) {
    return false;
  }
  const std::string_view tok = s.substr(start, *pos - start);
  int64_t v = 0;
  auto res = std::from_chars(tok.data(), tok.data() + tok.size(), v);
  if (res.ec != std::errc{} || res.ptr != tok.data() + tok.size()) {
    return false;
  }
  *out = v;
  return true;
}

// ---------------------------------------------------------------------------
// ISO/IEC 18004 QR Code Version 1-10 Generator (Pure C++20, Zero External Deps)
// ---------------------------------------------------------------------------

struct QrVersionEccSpec {
  int total_codewords;
  int ec_codewords_per_block;
  int num_blocks;
};

// Exact ISO/IEC 18004 Table 9 parameters for Versions 1..10, ECC L/M/Q/H.
constexpr QrVersionEccSpec kQrSpecs[10][4] = {
    // Version 1 (21x21, 26 cw)
    {{26, 7, 1}, {26, 10, 1}, {26, 13, 1}, {26, 17, 1}},
    // Version 2 (25x25, 44 cw)
    {{44, 10, 1}, {44, 16, 1}, {44, 22, 1}, {44, 28, 1}},
    // Version 3 (29x29, 70 cw)
    {{70, 15, 1}, {70, 26, 1}, {70, 18, 2}, {70, 22, 2}},
    // Version 4 (33x33, 100 cw)
    {{100, 20, 1}, {100, 18, 2}, {100, 26, 2}, {100, 16, 4}},
    // Version 5 (37x37, 134 cw)
    {{134, 26, 1}, {134, 24, 2}, {134, 18, 4}, {134, 22, 4}},
    // Version 6 (41x41, 172 cw)
    {{172, 18, 2}, {172, 16, 4}, {172, 24, 4}, {172, 28, 4}},
    // Version 7 (45x45, 196 cw)
    {{196, 20, 2}, {196, 18, 4}, {196, 18, 6}, {196, 26, 5}},
    // Version 8 (49x49, 242 cw)
    {{242, 24, 2}, {242, 22, 4}, {242, 22, 6}, {242, 26, 6}},
    // Version 9 (53x53, 292 cw)
    {{292, 30, 2}, {292, 22, 5}, {292, 20, 8}, {292, 24, 8}},
    // Version 10 (57x57, 346 cw)
    {{346, 18, 4}, {346, 26, 5}, {346, 24, 8}, {346, 28, 8}},
};

constexpr int kAlignmentCoords[10][3] = {
    {0, 0, 0},    // V1: none
    {6, 18, 0},   // V2
    {6, 22, 0},   // V3
    {6, 26, 0},   // V4
    {6, 30, 0},   // V5
    {6, 34, 0},   // V6
    {6, 22, 38},  // V7
    {6, 24, 42},  // V8
    {6, 26, 46},  // V9
    {6, 28, 50},  // V10
};

int AlignmentCoordCount(int version) {
  if (version <= 1) {
    return 0;
  }
  return version <= 6 ? 2 : 3;
}

int AlphanumericValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'A' && c <= 'Z') {
    return 10 + (c - 'A');
  }
  switch (c) {
    case ' ':
      return 36;
    case '$':
      return 37;
    case '%':
      return 38;
    case '*':
      return 39;
    case '+':
      return 40;
    case '-':
      return 41;
    case '.':
      return 42;
    case '/':
      return 43;
    case ':':
      return 44;
    default:
      return -1;
  }
}

bool IsAllAlphanumeric(std::string_view s) {
  for (char c : s) {
    if (AlphanumericValue(c) < 0) {
      return false;
    }
  }
  return true;
}

int DataCodewordsFor(int version, QrEccLevel ecc) {
  const QrVersionEccSpec& spec =
      kQrSpecs[version - 1][static_cast<size_t>(ecc)];
  return spec.total_codewords - spec.ec_codewords_per_block * spec.num_blocks;
}

size_t EncodedBitLength(std::string_view payload,
                        int version,
                        bool alphanumeric) {
  if (alphanumeric) {
    const size_t count_bits = (version <= 9) ? 9u : 11u;
    const size_t pairs = payload.size() / 2u;
    const size_t rem = payload.size() % 2u;
    return 4u + count_bits + pairs * 11u + rem * 6u;
  }
  const size_t count_bits = (version <= 9) ? 8u : 16u;
  return 4u + count_bits + payload.size() * 8u;
}

void AppendBits(std::vector<uint8_t>* bits, uint32_t value, size_t count) {
  for (size_t i = count; i > 0; --i) {
    bits->push_back(static_cast<uint8_t>((value >> (i - 1u)) & 1u));
  }
}

std::vector<uint8_t> BuildDataCodewords(std::string_view payload,
                                        int version,
                                        QrEccLevel ecc,
                                        bool alphanumeric) {
  const size_t data_bytes =
      static_cast<size_t>(DataCodewordsFor(version, ecc));
  const size_t capacity_bits = data_bytes * 8u;
  std::vector<uint8_t> bits;
  bits.reserve(capacity_bits);

  if (alphanumeric) {
    AppendBits(&bits, 0x2u, 4u);  // Mode 0010 = Alphanumeric
    AppendBits(&bits, static_cast<uint32_t>(payload.size()),
               version <= 9 ? 9u : 11u);
    size_t i = 0;
    while (i + 1u < payload.size()) {
      const uint32_t v =
          static_cast<uint32_t>(AlphanumericValue(payload[i]) * 45 +
                                AlphanumericValue(payload[i + 1u]));
      AppendBits(&bits, v, 11u);
      i += 2u;
    }
    if (i < payload.size()) {
      AppendBits(&bits, static_cast<uint32_t>(AlphanumericValue(payload[i])),
                 6u);
    }
  } else {
    AppendBits(&bits, 0x4u, 4u);  // Mode 0100 = Byte
    AppendBits(&bits, static_cast<uint32_t>(payload.size()),
               version <= 9 ? 8u : 16u);
    for (unsigned char b : payload) {
      AppendBits(&bits, b, 8u);
    }
  }

  // Up to 4-bit terminator + zero-pad to byte boundary.
  const size_t term_bits = std::min<size_t>(4u, capacity_bits - bits.size());
  AppendBits(&bits, 0u, term_bits);
  while ((bits.size() % 8u) != 0u) {
    bits.push_back(0u);
  }

  std::vector<uint8_t> codewords;
  codewords.reserve(data_bytes);
  for (size_t i = 0; i < bits.size(); i += 8u) {
    uint8_t byte = 0;
    for (size_t b = 0; b < 8u; ++b) {
      byte = static_cast<uint8_t>((byte << 1) | bits[i + b]);
    }
    codewords.push_back(byte);
  }

  // Pad codewords alternating 0xEC and 0x11 per ISO/IEC 18004 Section 7.4.9.
  bool toggle = false;
  while (codewords.size() < data_bytes) {
    codewords.push_back(toggle ? 0x11u : 0xECu);
    toggle = !toggle;
  }
  return codewords;
}

uint8_t Gf256Mul(uint8_t a, uint8_t b) {
  uint8_t res = 0;
  for (int i = 0; i < 8; ++i) {
    if ((b & 1u) != 0u) {
      res ^= a;
    }
    const bool carry = (a & 0x80u) != 0u;
    a = static_cast<uint8_t>(a << 1);
    if (carry) {
      a ^= 0x1Du;  // Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
    }
    b >>= 1;
  }
  return res;
}

// Computes Reed-Solomon divisor polynomial coefficients (excluding leading 1)
// of degree |ec_len| over GF(256).
std::vector<uint8_t> RsDivisorPolynomial(int ec_len) {
  std::vector<uint8_t> poly(static_cast<size_t>(ec_len), 0u);
  poly.back() = 1u;
  uint8_t root = 1u;
  for (int i = 0; i < ec_len; ++i) {
    for (size_t j = 0; j < poly.size(); ++j) {
      poly[j] = Gf256Mul(poly[j], root);
      if (j + 1u < poly.size()) {
        poly[j] ^= poly[j + 1u];
      }
    }
    root = Gf256Mul(root, 0x02u);
  }
  return poly;
}

std::vector<uint8_t> RsComputeRemainder(std::span<const uint8_t> data,
                                        const std::vector<uint8_t>& divisor) {
  std::vector<uint8_t> rem(divisor.size(), 0u);
  for (uint8_t b : data) {
    const uint8_t factor = b ^ rem[0];
    for (size_t i = 0; i + 1u < rem.size(); ++i) {
      rem[i] = rem[i + 1u];
    }
    rem.back() = 0u;
    for (size_t i = 0; i < divisor.size(); ++i) {
      rem[i] ^= Gf256Mul(divisor[i], factor);
    }
  }
  return rem;
}

std::vector<uint8_t> InterleaveWithEcc(const std::vector<uint8_t>& data_cw,
                                       int version,
                                       QrEccLevel ecc) {
  const QrVersionEccSpec& spec =
      kQrSpecs[version - 1][static_cast<size_t>(ecc)];
  const int num_blocks = spec.num_blocks;
  const int ec_len = spec.ec_codewords_per_block;
  const int num_long_blocks = spec.total_codewords % num_blocks;
  const int num_short_blocks = num_blocks - num_long_blocks;
  const int short_block_total = spec.total_codewords / num_blocks;
  const int short_data_len = short_block_total - ec_len;
  const int long_data_len = short_data_len + (num_long_blocks > 0 ? 1 : 0);

  const std::vector<uint8_t> divisor = RsDivisorPolynomial(ec_len);
  std::vector<std::vector<uint8_t>> data_blocks;
  std::vector<std::vector<uint8_t>> ecc_blocks;
  data_blocks.reserve(static_cast<size_t>(num_blocks));
  ecc_blocks.reserve(static_cast<size_t>(num_blocks));

  size_t offset = 0;
  for (int i = 0; i < num_blocks; ++i) {
    const int dlen =
        (i < num_short_blocks) ? short_data_len : (short_data_len + 1);
    std::vector<uint8_t> blk(data_cw.begin() + static_cast<std::ptrdiff_t>(offset),
                             data_cw.begin() + static_cast<std::ptrdiff_t>(offset + dlen));
    offset += static_cast<size_t>(dlen);
    ecc_blocks.push_back(RsComputeRemainder(blk, divisor));
    data_blocks.push_back(std::move(blk));
  }

  std::vector<uint8_t> interleaved;
  interleaved.reserve(static_cast<size_t>(spec.total_codewords));
  for (int col = 0; col < long_data_len; ++col) {
    for (int blk = 0; blk < num_blocks; ++blk) {
      if (static_cast<size_t>(col) < data_blocks[static_cast<size_t>(blk)].size()) {
        interleaved.push_back(
            data_blocks[static_cast<size_t>(blk)][static_cast<size_t>(col)]);
      }
    }
  }
  for (int col = 0; col < ec_len; ++col) {
    for (int blk = 0; blk < num_blocks; ++blk) {
      interleaved.push_back(
          ecc_blocks[static_cast<size_t>(blk)][static_cast<size_t>(col)]);
    }
  }
  return interleaved;
}

uint32_t ComputeFormatBits(QrEccLevel ecc, int mask) {
  static constexpr uint32_t kEccFormatCode[4] = {
      0x1u,  // kLow (01)
      0x0u,  // kMedium (00)
      0x3u,  // kQuartile (11)
      0x2u,  // kHigh (10)
  };
  const uint32_t data =
      (kEccFormatCode[static_cast<size_t>(ecc)] << 3) |
      static_cast<uint32_t>(mask & 7);
  uint32_t rem = data << 10;
  for (int i = 4; i >= 0; --i) {
    if ((rem & (1u << (i + 10))) != 0u) {
      rem ^= (0x537u << i);
    }
  }
  return ((data << 10) | rem) ^ 0x5412u;
}

uint32_t ComputeVersionBits(int version) {
  uint32_t rem = static_cast<uint32_t>(version) << 12;
  for (int i = 5; i >= 0; --i) {
    if ((rem & (1u << (i + 12))) != 0u) {
      rem ^= (0x1F25u << i);
    }
  }
  return (static_cast<uint32_t>(version) << 12) | rem;
}

bool MaskPredicate(int mask, int row, int col) {
  switch (mask) {
    case 0:
      return ((row + col) % 2) == 0;
    case 1:
      return (row % 2) == 0;
    case 2:
      return (col % 3) == 0;
    case 3:
      return ((row + col) % 3) == 0;
    case 4:
      return (((row / 2) + (col / 3)) % 2) == 0;
    case 5:
      return (((row * col) % 2) + ((row * col) % 3)) == 0;
    case 6:
      return ((((row * col) % 2) + ((row * col) % 3)) % 2) == 0;
    case 7:
      return ((((row + col) % 2) + ((row * col) % 3)) % 2) == 0;
    default:
      return false;
  }
}

void DrawFormatBits(std::vector<uint8_t>* modules,
                    int size,
                    QrEccLevel ecc,
                    int mask) {
  const uint32_t bits = ComputeFormatBits(ecc, mask);
  auto set_bit = [&](int r, int c, int bit_index) {
    (*modules)[static_cast<size_t>(r) * static_cast<size_t>(size) +
               static_cast<size_t>(c)] =
        static_cast<uint8_t>((bits >> bit_index) & 1u);
  };

  // Copy 1 around top-left finder (MSB=14 at (8,0), LSB=0 at (0,8)).
  set_bit(8, 0, 14);
  set_bit(8, 1, 13);
  set_bit(8, 2, 12);
  set_bit(8, 3, 11);
  set_bit(8, 4, 10);
  set_bit(8, 5, 9);
  set_bit(8, 7, 8);
  set_bit(8, 8, 7);
  set_bit(7, 8, 6);
  set_bit(5, 8, 5);
  set_bit(4, 8, 4);
  set_bit(3, 8, 3);
  set_bit(2, 8, 2);
  set_bit(1, 8, 1);
  set_bit(0, 8, 0);

  // Copy 2 split along bottom-left (bits 14..8) and top-right (bits 7..0).
  for (int i = 0; i < 7; ++i) {
    set_bit(size - 1 - i, 8, 14 - i);
  }
  for (int i = 0; i < 8; ++i) {
    set_bit(8, size - 8 + i, 7 - i);
  }
}

int EvaluatePenaltyScore(const std::vector<uint8_t>& modules, int size) {
  auto at = [&](int r, int c) -> uint8_t {
    return modules[static_cast<size_t>(r) * static_cast<size_t>(size) +
                   static_cast<size_t>(c)];
  };
  int penalty = 0;

  // N1: 5 or more consecutive same-colored modules in rows and columns.
  for (int r = 0; r < size; ++r) {
    uint8_t prev = at(r, 0);
    int run = 1;
    for (int c = 1; c < size; ++c) {
      const uint8_t cur = at(r, c);
      if (cur == prev) {
        ++run;
      } else {
        if (run >= 5) {
          penalty += 3 + (run - 5);
        }
        prev = cur;
        run = 1;
      }
    }
    if (run >= 5) {
      penalty += 3 + (run - 5);
    }
  }
  for (int c = 0; c < size; ++c) {
    uint8_t prev = at(0, c);
    int run = 1;
    for (int r = 1; r < size; ++r) {
      const uint8_t cur = at(r, c);
      if (cur == prev) {
        ++run;
      } else {
        if (run >= 5) {
          penalty += 3 + (run - 5);
        }
        prev = cur;
        run = 1;
      }
    }
    if (run >= 5) {
      penalty += 3 + (run - 5);
    }
  }

  // N2: 2x2 same-colored blocks.
  for (int r = 0; r + 1 < size; ++r) {
    for (int c = 0; c + 1 < size; ++c) {
      const uint8_t v = at(r, c);
      if (v == at(r, c + 1) && v == at(r + 1, c) && v == at(r + 1, c + 1)) {
        penalty += 3;
      }
    }
  }

  // N3: 1:1:3:1:1 finder-like patterns with 4 light modules on either side.
  static constexpr uint8_t kPatA[11] = {1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0};
  static constexpr uint8_t kPatB[11] = {0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1};
  for (int r = 0; r < size; ++r) {
    for (int c = 0; c + 10 < size; ++c) {
      bool match_a = true;
      bool match_b = true;
      for (int k = 0; k < 11; ++k) {
        const uint8_t v = at(r, c + k);
        if (v != kPatA[k]) {
          match_a = false;
        }
        if (v != kPatB[k]) {
          match_b = false;
        }
      }
      if (match_a || match_b) {
        penalty += 40;
      }
    }
  }
  for (int c = 0; c < size; ++c) {
    for (int r = 0; r + 10 < size; ++r) {
      bool match_a = true;
      bool match_b = true;
      for (int k = 0; k < 11; ++k) {
        const uint8_t v = at(r + k, c);
        if (v != kPatA[k]) {
          match_a = false;
        }
        if (v != kPatB[k]) {
          match_b = false;
        }
      }
      if (match_a || match_b) {
        penalty += 40;
      }
    }
  }

  // N4: balance of dark vs total modules.
  int dark = 0;
  for (uint8_t m : modules) {
    dark += m != 0 ? 1 : 0;
  }
  const int total = size * size;
  const int pct = (dark * 100) / total;
  const int diff = std::abs(pct - 50);
  penalty += (diff / 5) * 10;
  return penalty;
}

}  // namespace

const char* PairingErrorToString(PairingError err) {
  switch (err) {
    case PairingError::kOk:
      return "ok";
    case PairingError::kInvalidServerUrl:
      return "invalid_server_url";
    case PairingError::kInvalidVaultId:
      return "invalid_vault_id";
    case PairingError::kInvalidKeyFingerprint:
      return "invalid_key_fingerprint";
    case PairingError::kTokenWarningNotAcknowledged:
      return "token_warning_not_acknowledged";
    case PairingError::kInvalidEphemeralToken:
      return "invalid_ephemeral_token";
    case PairingError::kInvalidTokenExpiry:
      return "invalid_token_expiry";
    case PairingError::kBundleTooLong:
      return "bundle_too_long";
    case PairingError::kInvalidPrefix:
      return "invalid_prefix";
    case PairingError::kInvalidBase32:
      return "invalid_base32";
    case PairingError::kMalformedJson:
      return "malformed_json";
    case PairingError::kUnsupportedVersion:
      return "unsupported_version";
    case PairingError::kUnknownOrForbiddenField:
      return "unknown_or_forbidden_field";
    case PairingError::kQrPayloadEmpty:
      return "qr_payload_empty";
    case PairingError::kQrPayloadTooLarge:
      return "qr_payload_too_large";
  }
  return "malformed_json";
}

std::string ComputeKeyFingerprintHex(std::span<const uint8_t> material) {
  static constexpr char kHex[] = "0123456789abcdef";
  const std::array<uint8_t, 32> digest = Sha256Raw(material);
  std::string hex;
  hex.reserve(64);
  for (uint8_t b : digest) {
    hex.push_back(kHex[(b >> 4) & 0x0Fu]);
    hex.push_back(kHex[b & 0x0Fu]);
  }
  return hex;
}

PairingEncodeResult EncodePairingBundle(const PairingBundleInput& input) {
  PairingEncodeResult result;

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(input.server_url);
  if (!url_check.valid) {
    result.error = PairingError::kInvalidServerUrl;
    result.error_message = url_check.error;
    return result;
  }

  if (!IsValidVaultId(input.vault_id)) {
    result.error = PairingError::kInvalidVaultId;
    result.error_message =
        "Vault ID must be 1 to 128 characters using letters, digits, '.', "
        "'-', or '_'.";
    return result;
  }

  std::string norm_fp;
  if (!NormalizeKeyFingerprint(input.key_fingerprint, &norm_fp)) {
    result.error = PairingError::kInvalidKeyFingerprint;
    result.error_message =
        "Key fingerprint must be 16 to 64 hexadecimal characters.";
    return result;
  }

  if (input.include_ephemeral_token) {
    if (!input.acknowledged_short_lived_warning) {
      result.error = PairingError::kTokenWarningNotAcknowledged;
      result.error_message =
          "Short-lived pairing token warning must be explicitly acknowledged "
          "before embedding an auth token.";
      return result;
    }
    const TokenValidationResult tok_check =
        ValidateBearerToken(input.ephemeral_token);
    if (!tok_check.valid) {
      result.error = PairingError::kInvalidEphemeralToken;
      result.error_message = tok_check.error;
      return result;
    }
    if (input.token_expires_at_ms <= 0) {
      result.error = PairingError::kInvalidTokenExpiry;
      result.error_message =
          "Embedded pairing tokens must declare a positive expiration time.";
      return result;
    }
  }

  std::string json;
  json.reserve(256);
  json.append("{\"v\":");
  json.append(std::to_string(kPairingBundleVersion));
  json.append(",\"u\":");
  AppendJsonEscaped(url_check.normalized_base_url, &json);
  json.append(",\"vid\":");
  AppendJsonEscaped(input.vault_id, &json);
  json.append(",\"fp\":");
  AppendJsonEscaped(norm_fp, &json);

  if (input.include_ephemeral_token) {
    json.append(",\"tok\":");
    AppendJsonEscaped(input.ephemeral_token, &json);
    json.append(",\"exp\":");
    json.append(std::to_string(input.token_expires_at_ms));
    json.append(",\"warn\":true");
    result.includes_ephemeral_token = true;
    result.warning_message =
        "This pairing code includes a short-lived server auth token. Keep the "
        "QR code private and revoke or rotate the token after pairing.";
  }
  json.push_back('}');

  std::string encoded =
      std::string(kPairingBundlePrefix) + EncodeBase32Rfc4648NoPad(json);
  ScrubString(&json);

  if (encoded.size() > kMaxPairingBundleLength) {
    ScrubString(&encoded);
    result.error = PairingError::kBundleTooLong;
    result.error_message = "Encoded pairing bundle exceeds the size limit.";
    return result;
  }

  result.error = PairingError::kOk;
  result.normalized_server_url = url_check.normalized_base_url;
  result.bundle_text = std::move(encoded);
  return result;
}

PairingDecodeResult DecodePairingBundle(std::string_view raw_bundle) {
  PairingDecodeResult result;
  auto fail = [&](PairingError err, std::string msg) -> PairingDecodeResult {
    ScrubString(&result.ephemeral_token);
    result = {};
    result.error = err;
    result.error_message = std::move(msg);
    return result;
  };

  size_t start = 0;
  while (start < raw_bundle.size() &&
         (raw_bundle[start] == ' ' || raw_bundle[start] == '\t' ||
          raw_bundle[start] == '\r' || raw_bundle[start] == '\n')) {
    ++start;
  }
  size_t end = raw_bundle.size();
  while (end > start &&
         (raw_bundle[end - 1] == ' ' || raw_bundle[end - 1] == '\t' ||
          raw_bundle[end - 1] == '\r' || raw_bundle[end - 1] == '\n')) {
    --end;
  }
  const std::string_view trimmed = raw_bundle.substr(start, end - start);
  if (trimmed.size() > kMaxPairingBundleLength) {
    return fail(PairingError::kBundleTooLong,
                "Pairing bundle exceeds the maximum allowed length.");
  }

  const std::string_view prefix(kPairingBundlePrefix);
  if (trimmed.size() <= prefix.size() ||
      trimmed.substr(0, prefix.size()) != prefix) {
    return fail(PairingError::kInvalidPrefix,
                "Pairing bundle must start with BORING-PAIR-V1:.");
  }

  std::string json;
  if (!DecodeBase32Rfc4648(trimmed.substr(prefix.size()), &json)) {
    ScrubString(&json);
    return fail(PairingError::kInvalidBase32,
                "Pairing bundle contains invalid Base32 data.");
  }

  size_t pos = 0;
  SkipWs(json, &pos);
  if (pos >= json.size() || json[pos] != '{') {
    ScrubString(&json);
    return fail(PairingError::kMalformedJson,
                "Pairing bundle payload is not a JSON object.");
  }
  ++pos;

  bool has_v = false;
  bool has_u = false;
  bool has_vid = false;
  bool has_fp = false;
  bool has_tok = false;
  bool has_exp = false;
  bool has_warn = false;
  std::set<std::string> seen_keys;

  SkipWs(json, &pos);
  if (pos < json.size() && json[pos] == '}') {
    ScrubString(&json);
    return fail(PairingError::kMalformedJson,
                "Pairing bundle payload is empty.");
  }

  while (pos < json.size()) {
    SkipWs(json, &pos);
    std::string key;
    if (!ParseJsonString(json, &pos, &key) || !seen_keys.insert(key).second) {
      ScrubString(&json);
      return fail(PairingError::kMalformedJson,
                  "Pairing bundle contains malformed or duplicate keys.");
    }
    SkipWs(json, &pos);
    if (pos >= json.size() || json[pos] != ':') {
      ScrubString(&json);
      return fail(PairingError::kMalformedJson, "Invalid JSON syntax.");
    }
    ++pos;
    SkipWs(json, &pos);

    if (key == "v") {
      int64_t ver = 0;
      if (!ParseJsonInt64(json, &pos, &ver)) {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson, "Invalid bundle version.");
      }
      if (ver != static_cast<int64_t>(kPairingBundleVersion)) {
        ScrubString(&json);
        return fail(PairingError::kUnsupportedVersion,
                    "Unsupported pairing bundle version.");
      }
      has_v = true;
      result.version = static_cast<uint32_t>(ver);
    } else if (key == "u") {
      if (!ParseJsonString(json, &pos, &result.server_url)) {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson, "Invalid server URL field.");
      }
      has_u = true;
    } else if (key == "vid") {
      if (!ParseJsonString(json, &pos, &result.vault_id)) {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson, "Invalid vault ID field.");
      }
      has_vid = true;
    } else if (key == "fp") {
      if (!ParseJsonString(json, &pos, &result.key_fingerprint)) {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson,
                    "Invalid key fingerprint field.");
      }
      has_fp = true;
    } else if (key == "tok") {
      if (!ParseJsonString(json, &pos, &result.ephemeral_token)) {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson, "Invalid token field.");
      }
      has_tok = true;
      result.includes_ephemeral_token = true;
    } else if (key == "exp") {
      if (!ParseJsonInt64(json, &pos, &result.token_expires_at_ms)) {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson, "Invalid expiry field.");
      }
      has_exp = true;
    } else if (key == "warn") {
      if (json.substr(pos, 4) == "true") {
        pos += 4;
        result.short_lived_warning = true;
      } else if (json.substr(pos, 5) == "false") {
        pos += 5;
        result.short_lived_warning = false;
      } else {
        ScrubString(&json);
        return fail(PairingError::kMalformedJson, "Invalid warning flag.");
      }
      has_warn = true;
    } else {
      ScrubString(&json);
      return fail(PairingError::kUnknownOrForbiddenField,
                  "Pairing bundle contains an unknown field.");
    }

    SkipWs(json, &pos);
    if (pos >= json.size()) {
      ScrubString(&json);
      return fail(PairingError::kMalformedJson, "Truncated pairing bundle.");
    }
    if (json[pos] == ',') {
      ++pos;
      continue;
    }
    if (json[pos] == '}') {
      ++pos;
      break;
    }
    ScrubString(&json);
    return fail(PairingError::kMalformedJson, "Malformed JSON delimiter.");
  }

  SkipWs(json, &pos);
  const bool trailing_ok = (pos == json.size());
  ScrubString(&json);
  if (!trailing_ok) {
    return fail(PairingError::kMalformedJson,
                "Trailing bytes in pairing bundle payload.");
  }

  if (!has_v || !has_u || !has_vid || !has_fp) {
    return fail(PairingError::kMalformedJson,
                "Pairing bundle is missing required fields.");
  }

  const EndpointValidationResult url_check =
      ValidateSelfHostSyncUrl(result.server_url);
  if (!url_check.valid) {
    return fail(PairingError::kInvalidServerUrl, url_check.error);
  }
  result.server_url = url_check.normalized_base_url;

  if (!IsValidVaultId(result.vault_id)) {
    return fail(PairingError::kInvalidVaultId,
                "Pairing bundle contains an invalid vault ID.");
  }

  std::string norm_fp;
  if (!NormalizeKeyFingerprint(result.key_fingerprint, &norm_fp)) {
    return fail(PairingError::kInvalidKeyFingerprint,
                "Pairing bundle contains an invalid key fingerprint.");
  }
  result.key_fingerprint = std::move(norm_fp);

  if (has_tok) {
    if (!has_warn || !result.short_lived_warning) {
      return fail(PairingError::kTokenWarningNotAcknowledged,
                  "Pairing token missing short-lived warning flag.");
    }
    if (!has_exp || result.token_expires_at_ms <= 0) {
      return fail(PairingError::kInvalidTokenExpiry,
                  "Pairing token missing valid expiration timestamp.");
    }
    const TokenValidationResult tok_check =
        ValidateBearerToken(result.ephemeral_token);
    if (!tok_check.valid) {
      return fail(PairingError::kInvalidEphemeralToken, tok_check.error);
    }
  } else if (has_exp || has_warn) {
    return fail(PairingError::kUnknownOrForbiddenField,
                "Token metadata present without an ephemeral token.");
  }

  result.error = PairingError::kOk;
  return result;
}

QrGenerateResult GenerateQrMatrix(std::string_view payload,
                                  QrEccLevel ecc,
                                  bool allow_ecc_downgrade_to_low) {
  QrGenerateResult result;
  if (payload.empty()) {
    result.error = PairingError::kQrPayloadEmpty;
    result.error_message = "QR payload must not be empty.";
    return result;
  }

  const bool use_alnum = IsAllAlphanumeric(payload);
  QrEccLevel chosen_ecc = ecc;
  int chosen_version = 0;

  auto find_version = [&](QrEccLevel level) -> int {
    for (int v = kMinQrVersion; v <= kMaxQrVersion; ++v) {
      const size_t cap_bits =
          static_cast<size_t>(DataCodewordsFor(v, level)) * 8u;
      if (EncodedBitLength(payload, v, use_alnum) <= cap_bits) {
        return v;
      }
    }
    return 0;
  };

  chosen_version = find_version(chosen_ecc);
  if (chosen_version == 0 && allow_ecc_downgrade_to_low &&
      chosen_ecc != QrEccLevel::kLow) {
    chosen_ecc = QrEccLevel::kLow;
    chosen_version = find_version(chosen_ecc);
  }
  if (chosen_version == 0) {
    result.error = PairingError::kQrPayloadTooLarge;
    result.error_message =
        "Payload exceeds QR Code Version 10 capacity.";
    return result;
  }

  const int size = 17 + 4 * chosen_version;
  const size_t total_cells =
      static_cast<size_t>(size) * static_cast<size_t>(size);
  std::vector<uint8_t> base_modules(total_cells, 0u);
  std::vector<uint8_t> is_function(total_cells, 0u);

  auto set_fn = [&](int r, int c, bool dark) {
    if (r < 0 || r >= size || c < 0 || c >= size) {
      return;
    }
    const size_t idx =
        static_cast<size_t>(r) * static_cast<size_t>(size) +
        static_cast<size_t>(c);
    base_modules[idx] = dark ? 1u : 0u;
    is_function[idx] = 1u;
  };

  // 1. Finder patterns (7x7) + 1-module white separators.
  auto draw_finder = [&](int top_r, int top_c) {
    for (int dr = -1; dr <= 7; ++dr) {
      for (int dc = -1; dc <= 7; ++dc) {
        const int r = top_r + dr;
        const int c = top_c + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) {
          continue;
        }
        const int dist =
            std::max(std::abs(dr - 3), std::abs(dc - 3));
        const bool dark = (dist != 2 && dist != 4);
        set_fn(r, c, dark);
      }
    }
  };
  draw_finder(0, 0);
  draw_finder(0, size - 7);
  draw_finder(size - 7, 0);

  // 2. Timing patterns (row 6 and col 6).
  for (int i = 8; i < size - 8; ++i) {
    set_fn(6, i, (i % 2) == 0);
    set_fn(i, 6, (i % 2) == 0);
  }

  // 3. Alignment patterns (5x5 for Versions 2..10).
  const int align_count = AlignmentCoordCount(chosen_version);
  for (int yi = 0; yi < align_count; ++yi) {
    for (int xi = 0; xi < align_count; ++xi) {
      if ((yi == 0 && xi == 0) ||
          (yi == 0 && xi == align_count - 1) ||
          (yi == align_count - 1 && xi == 0)) {
        continue;
      }
      const int cy = kAlignmentCoords[chosen_version - 1][yi];
      const int cx = kAlignmentCoords[chosen_version - 1][xi];
      for (int dr = -2; dr <= 2; ++dr) {
        for (int dc = -2; dc <= 2; ++dc) {
          const int dist = std::max(std::abs(dr), std::abs(dc));
          set_fn(cy + dr, cx + dc, dist != 1);
        }
      }
    }
  }

  // 4. Reserve format information modules + set fixed dark module.
  for (int i = 0; i <= 8; ++i) {
    if (i != 6) {
      set_fn(8, i, false);
      set_fn(i, 8, false);
    }
  }
  for (int i = 0; i < 8; ++i) {
    set_fn(8, size - 8 + i, false);
    set_fn(size - 8 + i, 8, false);
  }
  set_fn(size - 8, 8, true);  // Always-dark module (4 * version + 9, 8).

  // 5. Version information blocks for Versions 7..10.
  if (chosen_version >= 7) {
    const uint32_t ver_bits = ComputeVersionBits(chosen_version);
    for (int i = 0; i < 18; ++i) {
      const bool dark = ((ver_bits >> i) & 1u) != 0u;
      const int a = i / 3;
      const int b = size - 11 + (i % 3);
      set_fn(a, b, dark);
      set_fn(b, a, dark);
    }
  }

  // 6. Encode data + Reed-Solomon ECC + interleave codewords.
  const std::vector<uint8_t> data_cw =
      BuildDataCodewords(payload, chosen_version, chosen_ecc, use_alnum);
  const std::vector<uint8_t> final_cw =
      InterleaveWithEcc(data_cw, chosen_version, chosen_ecc);

  // 7. Place codeword bits in standard 2-column zigzag from bottom-right.
  size_t bit_cursor = 0;
  const size_t total_data_bits = final_cw.size() * 8u;
  bool going_up = true;
  for (int right = size - 1; right >= 1; right -= 2) {
    if (right == 6) {
      right = 5;  // Skip vertical timing column 6.
    }
    for (int step = 0; step < size; ++step) {
      const int r = going_up ? (size - 1 - step) : step;
      for (int dx = 0; dx < 2; ++dx) {
        const int c = right - dx;
        const size_t idx =
            static_cast<size_t>(r) * static_cast<size_t>(size) +
            static_cast<size_t>(c);
        if (is_function[idx] != 0u) {
          continue;
        }
        uint8_t bit = 0u;
        if (bit_cursor < total_data_bits) {
          const uint8_t cw = final_cw[bit_cursor >> 3];
          bit = static_cast<uint8_t>((cw >> (7u - (bit_cursor & 7u))) & 1u);
          ++bit_cursor;
        }
        base_modules[idx] = bit;
      }
    }
    going_up = !going_up;
  }

  // 8. Evaluate all 8 ISO/IEC 18004 mask patterns and pick the lowest penalty.
  int best_mask = 0;
  int best_penalty = std::numeric_limits<int>::max();
  std::vector<uint8_t> best_modules;

  for (int mask = 0; mask < 8; ++mask) {
    std::vector<uint8_t> candidate = base_modules;
    for (int r = 0; r < size; ++r) {
      for (int c = 0; c < size; ++c) {
        const size_t idx =
            static_cast<size_t>(r) * static_cast<size_t>(size) +
            static_cast<size_t>(c);
        if (is_function[idx] == 0u && MaskPredicate(mask, r, c)) {
          candidate[idx] ^= 1u;
        }
      }
    }
    DrawFormatBits(&candidate, size, chosen_ecc, mask);
    const int penalty = EvaluatePenaltyScore(candidate, size);
    if (penalty < best_penalty) {
      best_penalty = penalty;
      best_mask = mask;
      best_modules = std::move(candidate);
    }
  }

  result.error = PairingError::kOk;
  result.matrix.version = chosen_version;
  result.matrix.size = size;
  result.matrix.ecc = chosen_ecc;
  result.matrix.mask = best_mask;
  result.matrix.used_alphanumeric_mode = use_alnum;
  result.matrix.modules = std::move(best_modules);
  return result;
}

std::string RenderQrSvg(const QrMatrix& matrix,
                        int module_px,
                        int quiet_zone_modules) {
  if (matrix.empty()) {
    return std::string();
  }
  const int px = std::clamp(module_px, 1, 16);
  const int qz = std::clamp(quiet_zone_modules, 1, 8);
  const int total_px = (matrix.size + 2 * qz) * px;

  std::string svg;
  svg.reserve(static_cast<size_t>(matrix.size) *
              static_cast<size_t>(matrix.size) * 16u);
  svg.append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ");
  svg.append(std::to_string(total_px));
  svg.push_back(' ');
  svg.append(std::to_string(total_px));
  svg.append("\" width=\"");
  svg.append(std::to_string(total_px));
  svg.append("\" height=\"");
  svg.append(std::to_string(total_px));
  svg.append(
      "\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"Device "
      "pairing QR code\">");
  svg.append("<rect x=\"0\" y=\"0\" width=\"");
  svg.append(std::to_string(total_px));
  svg.append("\" height=\"");
  svg.append(std::to_string(total_px));
  svg.append("\" fill=\"#ffffff\"/>");

  // Emit strictly numeric <rect> runs for consecutive dark modules per row.
  for (int r = 0; r < matrix.size; ++r) {
    int c = 0;
    while (c < matrix.size) {
      if (!matrix.at(r, c)) {
        ++c;
        continue;
      }
      const int run_start = c;
      while (c < matrix.size && matrix.at(r, c)) {
        ++c;
      }
      const int run_len = c - run_start;
      svg.append("<rect x=\"");
      svg.append(std::to_string((run_start + qz) * px));
      svg.append("\" y=\"");
      svg.append(std::to_string((r + qz) * px));
      svg.append("\" width=\"");
      svg.append(std::to_string(run_len * px));
      svg.append("\" height=\"");
      svg.append(std::to_string(px));
      svg.append("\" fill=\"#000000\"/>");
    }
  }
  svg.append("</svg>");
  return svg;
}

PairingQrSvgResult BuildPairingQrSvg(const PairingBundleInput& input,
                                     int module_px,
                                     int quiet_zone_modules) {
  PairingQrSvgResult out;
  PairingEncodeResult encoded = EncodePairingBundle(input);
  if (!encoded.ok()) {
    out.error = encoded.error;
    out.error_message = std::move(encoded.error_message);
    return out;
  }

  QrGenerateResult qr = GenerateQrMatrix(
      encoded.bundle_text, QrEccLevel::kMedium,
      /*allow_ecc_downgrade_to_low=*/true);
  if (!qr.ok()) {
    out.error = qr.error;
    out.error_message = std::move(qr.error_message);
    return out;
  }

  out.error = PairingError::kOk;
  out.bundle_text = std::move(encoded.bundle_text);
  out.includes_ephemeral_token = encoded.includes_ephemeral_token;
  out.warning_message = std::move(encoded.warning_message);
  out.svg = RenderQrSvg(qr.matrix, module_px, quiet_zone_modules);
  out.matrix = std::move(qr.matrix);
  return out;
}

}  // namespace boring::sync
