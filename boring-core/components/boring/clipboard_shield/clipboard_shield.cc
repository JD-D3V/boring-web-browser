// Copyright 2026 boring. BSD style license.

#include "components/boring/clipboard_shield/clipboard_shield.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#if !defined(BORING_CLIPBOARD_SHIELD_STANDALONE) && defined(__has_include)
#if __has_include("third_party/boringssl/src/include/openssl/mem.h") && \
    __has_include(<openssl/base.h>)
#include "third_party/boringssl/src/include/openssl/mem.h"
#define BORING_CLIPBOARD_SHIELD_HAS_BORINGSSL 1
#endif
#endif

#if defined(BORING_CLIPBOARD_SHIELD_REQUIRE_BORINGSSL) && \
    !defined(BORING_CLIPBOARD_SHIELD_HAS_BORINGSSL)
#error "Expected BoringSSL openssl/mem.h for OPENSSL_cleanse"
#endif

#if !defined(BORING_CLIPBOARD_SHIELD_HAS_BORINGSSL) && defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace boring::clipboard_shield {

namespace {

// RAII buffer scrubber ensuring intermediate secret material is always wiped
// before returning, regardless of early exit path.
class ScopedStringCleanse {
 public:
  explicit ScopedStringCleanse(std::string* target) : target_(target) {}
  ScopedStringCleanse(const ScopedStringCleanse&) = delete;
  ScopedStringCleanse& operator=(const ScopedStringCleanse&) = delete;
  ~ScopedStringCleanse() { CleanseString(target_); }

 private:
  std::string* target_;
};

template <size_t N>
class ScopedArrayCleanse {
 public:
  explicit ScopedArrayCleanse(std::array<uint8_t, N>* target)
      : target_(target) {}
  ScopedArrayCleanse(const ScopedArrayCleanse&) = delete;
  ScopedArrayCleanse& operator=(const ScopedArrayCleanse&) = delete;
  ~ScopedArrayCleanse() {
    if (target_) {
      CleanseMemory(target_->data(), target_->size());
    }
  }

 private:
  std::array<uint8_t, N>* target_;
};

bool IsAsciiUpper(char c) {
  return c >= 'A' && c <= 'Z';
}

bool IsAsciiLower(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsAsciiAlpha(char c) {
  return IsAsciiUpper(c) || IsAsciiLower(c);
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

char ToAsciiLower(char c) {
  return IsAsciiUpper(c) ? static_cast<char>(c - 'A' + 'a') : c;
}

char ToAsciiUpper(char c) {
  return IsAsciiLower(c) ? static_cast<char>(c - 'a' + 'A') : c;
}

bool IsHorizontalSpace(char c) {
  return c == ' ' || c == '\t';
}

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' ||
         c == '\f';
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  while (!s.empty() && IsAsciiWhitespace(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && IsAsciiWhitespace(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

bool StartsWithIgnoreCase(std::string_view haystack, std::string_view prefix) {
  if (haystack.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    if (ToAsciiLower(haystack[i]) != ToAsciiLower(prefix[i])) {
      return false;
    }
  }
  return true;
}

std::string ToLowerAsciiCopy(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToAsciiLower(c));
  }
  return out;
}

// ============================================================================
// FIPS 180-4 SHA-256 (self-contained, zero external deps, scrubs state)
// ============================================================================

constexpr uint32_t RotateRight32(uint32_t value, uint32_t bits) {
  return (value >> bits) | (value << (32u - bits));
}

constexpr std::array<uint32_t, 64> kSha256RoundConstants = {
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

struct Sha256Context {
  std::array<uint32_t, 8> state = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };
  std::array<uint8_t, 64> block{};
  size_t block_len = 0;
  uint64_t total_bytes = 0;

  ~Sha256Context() {
    CleanseMemory(state.data(), state.size() * sizeof(uint32_t));
    CleanseMemory(block.data(), block.size());
    block_len = 0;
    total_bytes = 0;
  }

  void CompressBlock(const uint8_t* chunk) {
    std::array<uint32_t, 64> w{};
    for (size_t i = 0; i < 16; ++i) {
      const size_t base = i * 4;
      w[i] = (static_cast<uint32_t>(chunk[base]) << 24) |
             (static_cast<uint32_t>(chunk[base + 1]) << 16) |
             (static_cast<uint32_t>(chunk[base + 2]) << 8) |
             static_cast<uint32_t>(chunk[base + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
      const uint32_t s0 = RotateRight32(w[i - 15], 7) ^
                          RotateRight32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = RotateRight32(w[i - 2], 17) ^
                          RotateRight32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0; i < 64; ++i) {
      const uint32_t s1 =
          RotateRight32(e, 6) ^ RotateRight32(e, 11) ^ RotateRight32(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = h + s1 + ch + kSha256RoundConstants[i] + w[i];
      const uint32_t s0 =
          RotateRight32(a, 2) ^ RotateRight32(a, 13) ^ RotateRight32(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;

      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

    CleanseMemory(w.data(), w.size() * sizeof(uint32_t));
  }

  void Update(const uint8_t* data, size_t len) {
    if (!data || len == 0) {
      return;
    }
    total_bytes += static_cast<uint64_t>(len);
    size_t offset = 0;
    if (block_len > 0) {
      const size_t take = std::min(len, 64 - block_len);
      for (size_t i = 0; i < take; ++i) {
        block[block_len + i] = data[i];
      }
      block_len += take;
      offset += take;
      if (block_len == 64) {
        CompressBlock(block.data());
        block_len = 0;
      }
    }
    while (offset + 64 <= len) {
      CompressBlock(data + offset);
      offset += 64;
    }
    while (offset < len) {
      block[block_len++] = data[offset++];
    }
  }

  Sha256Digest Finalize() {
    const uint64_t total_bits = total_bytes * 8u;
    block[block_len++] = 0x80u;
    if (block_len > 56) {
      while (block_len < 64) {
        block[block_len++] = 0;
      }
      CompressBlock(block.data());
      block_len = 0;
    }
    while (block_len < 56) {
      block[block_len++] = 0;
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
      block[block_len++] = static_cast<uint8_t>((total_bits >> shift) & 0xFFu);
    }
    CompressBlock(block.data());
    block_len = 0;

    Sha256Digest digest{};
    for (size_t i = 0; i < 8; ++i) {
      digest[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
      digest[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
      digest[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
      digest[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
    }
    return digest;
  }
};

Sha256Digest ComputeSha256Bytes(const uint8_t* data, size_t len) {
  Sha256Context ctx;
  ctx.Update(data, len);
  return ctx.Finalize();
}

// ============================================================================
// Base58, Bech32/Bech32m, EVM, Solana, and ISO 13616 IBAN Validators
// ============================================================================

int Base58DigitValue(char c) {
  if (c >= '1' && c <= '9') {
    return c - '1';
  }
  if (c >= 'A' && c <= 'H') {
    return 9 + (c - 'A');
  }
  if (c >= 'J' && c <= 'N') {
    return 17 + (c - 'J');
  }
  if (c >= 'P' && c <= 'Z') {
    return 22 + (c - 'P');
  }
  if (c >= 'a' && c <= 'k') {
    return 33 + (c - 'a');
  }
  if (c >= 'm' && c <= 'z') {
    return 44 + (c - 'm');
  }
  return -1;
}

// Decodes Base58 into `out_bytes` and stores exact decoded byte length in
// `out_len`. Rejects invalid characters or inputs decoding past `max_out`.
bool DecodeBase58Exact(std::string_view token,
                       uint8_t* out_bytes,
                       size_t max_out,
                       size_t* out_len) {
  if (token.empty() || token.size() > 64 || !out_bytes || !out_len) {
    return false;
  }

  size_t leading_ones = 0;
  while (leading_ones < token.size() && token[leading_ones] == '1') {
    ++leading_ones;
  }

  std::array<uint8_t, 64> buf{};
  for (size_t i = leading_ones; i < token.size(); ++i) {
    const int val = Base58DigitValue(token[i]);
    if (val < 0) {
      return false;
    }
    uint32_t carry = static_cast<uint32_t>(val);
    for (size_t j = buf.size(); j-- > 0;) {
      carry += 58u * static_cast<uint32_t>(buf[j]);
      buf[j] = static_cast<uint8_t>(carry & 0xFFu);
      carry >>= 8;
    }
    if (carry != 0) {
      return false;
    }
  }

  size_t first_nonzero = 0;
  while (first_nonzero < buf.size() && buf[first_nonzero] == 0) {
    ++first_nonzero;
  }

  const size_t payload_bytes = buf.size() - first_nonzero;
  const size_t total_len = leading_ones + payload_bytes;
  if (total_len > max_out) {
    return false;
  }

  for (size_t i = 0; i < leading_ones; ++i) {
    out_bytes[i] = 0;
  }
  for (size_t i = 0; i < payload_bytes; ++i) {
    out_bytes[leading_ones + i] = buf[first_nonzero + i];
  }
  *out_len = total_len;
  return true;
}

int Bech32CharValue(char c) {
  static constexpr std::string_view kCharset =
      "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const char lower = ToAsciiLower(c);
  const size_t pos = kCharset.find(lower);
  return pos == std::string_view::npos ? -1 : static_cast<int>(pos);
}

uint32_t Bech32PolymodStep(uint32_t chk, uint8_t value) {
  static constexpr std::array<uint32_t, 5> kGen = {
      0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u,
  };
  const uint32_t top = chk >> 25;
  chk = ((chk & 0x1ffffffu) << 5) ^ static_cast<uint32_t>(value);
  for (size_t i = 0; i < 5; ++i) {
    if (((top >> i) & 1u) != 0) {
      chk ^= kGen[i];
    }
  }
  return chk;
}

constexpr bool IsStrictlySorted(const auto& arr) {
  for (size_t i = 1; i < arr.size(); ++i) {
    if (!(arr[i - 1] < arr[i])) {
      return false;
    }
  }
  return true;
}

struct IbanCountryLength {
  char code[2];
  uint8_t length;

  constexpr bool operator<(const IbanCountryLength& other) const {
    return code[0] < other.code[0] ||
           (code[0] == other.code[0] && code[1] < other.code[1]);
  }
};

// Official ISO 13616 IBAN registry country lengths (sorted by 2-letter code).
constexpr std::array<IbanCountryLength, 88> kIbanCountryLengths = {{
    {{'A', 'D'}, 24}, {{'A', 'E'}, 23}, {{'A', 'L'}, 28}, {{'A', 'T'}, 20},
    {{'A', 'Z'}, 28}, {{'B', 'A'}, 20}, {{'B', 'E'}, 16}, {{'B', 'G'}, 22},
    {{'B', 'H'}, 22}, {{'B', 'I'}, 27}, {{'B', 'R'}, 29}, {{'B', 'Y'}, 28},
    {{'C', 'H'}, 21}, {{'C', 'R'}, 22}, {{'C', 'Y'}, 28}, {{'C', 'Z'}, 24},
    {{'D', 'E'}, 22}, {{'D', 'J'}, 27}, {{'D', 'K'}, 18}, {{'D', 'O'}, 28},
    {{'E', 'E'}, 20}, {{'E', 'G'}, 29}, {{'E', 'S'}, 24}, {{'F', 'I'}, 18},
    {{'F', 'K'}, 18}, {{'F', 'O'}, 18}, {{'F', 'R'}, 27}, {{'G', 'B'}, 22},
    {{'G', 'E'}, 22}, {{'G', 'I'}, 23}, {{'G', 'L'}, 18}, {{'G', 'R'}, 27},
    {{'G', 'T'}, 28}, {{'H', 'N'}, 28}, {{'H', 'R'}, 21}, {{'H', 'U'}, 28},
    {{'I', 'E'}, 22}, {{'I', 'L'}, 23}, {{'I', 'Q'}, 23}, {{'I', 'S'}, 26},
    {{'I', 'T'}, 27}, {{'J', 'O'}, 30}, {{'K', 'W'}, 30}, {{'K', 'Z'}, 20},
    {{'L', 'B'}, 28}, {{'L', 'C'}, 32}, {{'L', 'I'}, 21}, {{'L', 'T'}, 20},
    {{'L', 'U'}, 20}, {{'L', 'V'}, 21}, {{'L', 'Y'}, 25}, {{'M', 'C'}, 27},
    {{'M', 'D'}, 24}, {{'M', 'E'}, 22}, {{'M', 'K'}, 19}, {{'M', 'N'}, 20},
    {{'M', 'R'}, 27}, {{'M', 'T'}, 31}, {{'M', 'U'}, 30}, {{'N', 'I'}, 28},
    {{'N', 'L'}, 18}, {{'N', 'O'}, 15}, {{'O', 'M'}, 23}, {{'P', 'K'}, 24},
    {{'P', 'L'}, 28}, {{'P', 'S'}, 29}, {{'P', 'T'}, 25}, {{'Q', 'A'}, 29},
    {{'R', 'O'}, 24}, {{'R', 'S'}, 22}, {{'R', 'U'}, 33}, {{'S', 'A'}, 24},
    {{'S', 'C'}, 31}, {{'S', 'D'}, 18}, {{'S', 'E'}, 24}, {{'S', 'I'}, 19},
    {{'S', 'K'}, 24}, {{'S', 'M'}, 27}, {{'S', 'O'}, 23}, {{'S', 'T'}, 25},
    {{'S', 'V'}, 28}, {{'T', 'L'}, 23}, {{'T', 'N'}, 24}, {{'T', 'R'}, 26},
    {{'U', 'A'}, 29}, {{'V', 'A'}, 22}, {{'V', 'G'}, 24}, {{'X', 'K'}, 20},
}};
static_assert(IsStrictlySorted(kIbanCountryLengths),
              "kIbanCountryLengths must be sorted for binary search");

uint8_t LookupIbanCountryLength(char c0, char c1) {
  size_t lo = 0;
  size_t hi = kIbanCountryLengths.size();
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    const auto& entry = kIbanCountryLengths[mid];
    if (entry.code[0] < c0 || (entry.code[0] == c0 && entry.code[1] < c1)) {
      lo = mid + 1;
    } else if (entry.code[0] > c0 ||
               (entry.code[0] == c0 && entry.code[1] > c1)) {
      hi = mid;
    } else {
      return entry.length;
    }
  }
  return 0;
}

bool CanonicalizeValidIban(std::string_view text, std::string* canonical_out) {
  std::string_view trimmed = TrimAsciiWhitespace(text);
  if (trimmed.size() < 15 || trimmed.size() > 44) {
    return false;
  }

  std::string compact;
  compact.reserve(34);
  bool prev_sep = false;
  size_t group_len = 0;
  for (char c : trimmed) {
    if (c == ' ' || c == '-') {
      if (compact.empty() || prev_sep || group_len > 6) {
        return false;
      }
      prev_sep = true;
      group_len = 0;
      continue;
    }
    if (!IsAsciiAlnum(c)) {
      return false;
    }
    prev_sep = false;
    ++group_len;
    if (compact.size() >= 34) {
      return false;
    }
    compact.push_back(ToAsciiUpper(c));
  }

  if (prev_sep || compact.size() < 15 || compact.size() > 34) {
    return false;
  }
  if (!IsAsciiUpper(compact[0]) || !IsAsciiUpper(compact[1]) ||
      !IsAsciiDigit(compact[2]) || !IsAsciiDigit(compact[3])) {
    return false;
  }
  const uint8_t expected_len = LookupIbanCountryLength(compact[0], compact[1]);
  if (expected_len == 0 || compact.size() != expected_len) {
    return false;
  }

  // Reject check digits "00", "01", "99" which are invalid under ISO 7064.
  const int check_num = (compact[2] - '0') * 10 + (compact[3] - '0');
  if (check_num < 2 || check_num > 98) {
    return false;
  }

  // ISO 7064 Mod-97-10: move first 4 chars to end, replace A..Z with 10..35.
  uint32_t rem = 0;
  for (size_t i = 0; i < compact.size(); ++i) {
    const char c = compact[(i + 4) % compact.size()];
    if (IsAsciiDigit(c)) {
      rem = (rem * 10u + static_cast<uint32_t>(c - '0')) % 97u;
    } else {
      const uint32_t val = static_cast<uint32_t>(10 + (c - 'A'));
      rem = (rem * 100u + val) % 97u;
    }
  }
  if (rem != 1u) {
    return false;
  }

  if (canonical_out) {
    *canonical_out = std::move(compact);
  }
  return true;
}

struct ExtractedAddress {
  AddressKind kind = AddressKind::kNone;
  std::string canonical;
};

void AppendUniqueAddress(std::vector<ExtractedAddress>* out,
                         AddressKind kind,
                         std::string canonical) {
  if (out->size() >= kMaxAddressesPerScan) {
    return;
  }
  for (const auto& existing : *out) {
    if (existing.kind == kind && existing.canonical == canonical) {
      return;
    }
  }
  out->push_back(ExtractedAddress{kind, std::move(canonical)});
}

bool IsTokenDelimiter(char c) {
  return !IsAsciiAlnum(c);
}

struct IbanSpan {
  size_t start = 0;
  size_t end = 0;
  std::string canonical;
};

// Finds all valid compact or space/hyphen-grouped ISO 13616 IBAN spans in
// `text` with strict boundary checks and Mod-97-10 validation.
std::vector<IbanSpan> ExtractValidIbanSpans(std::string_view text) {
  std::vector<IbanSpan> spans;
  for (size_t i = 0;
       i + 15 <= text.size() && spans.size() < kMaxAddressesPerScan; ++i) {
    if (!IsAsciiAlpha(text[i]) || !IsAsciiAlpha(text[i + 1]) ||
        !IsAsciiDigit(text[i + 2]) || !IsAsciiDigit(text[i + 3])) {
      continue;
    }
    if (i > 0 && IsAsciiAlnum(text[i - 1])) {
      continue;
    }
    const uint8_t expected_len = LookupIbanCountryLength(
        ToAsciiUpper(text[i]), ToAsciiUpper(text[i + 1]));
    if (expected_len == 0) {
      continue;
    }

    // Walk forward collecting alphanumerics separated by single spaces/hyphens
    // on the same line until we reach expected_len alphanumerics.
    size_t j = i;
    size_t alnum_count = 0;
    bool ok = true;
    while (j < text.size() && (j - i) < 44 && alnum_count < expected_len) {
      const char ch = text[j];
      if (IsAsciiAlnum(ch)) {
        ++alnum_count;
        ++j;
      } else if (ch == ' ' || ch == '-') {
        ++j;
      } else {
        ok = false;
        break;
      }
    }
    if (!ok || alnum_count != expected_len) {
      continue;
    }
    if (j < text.size() && IsAsciiAlnum(text[j])) {
      continue;
    }
    std::string canonical_iban;
    if (CanonicalizeValidIban(text.substr(i, j - i), &canonical_iban)) {
      spans.push_back(IbanSpan{i, j, std::move(canonical_iban)});
      i = j - 1;
    }
  }
  return spans;
}

// Extracts valid BTC (Bech32/Base58), ETH, Solana, and IBAN addresses from a
// bounded text slice.
std::vector<ExtractedAddress> ExtractValidAddresses(std::string_view text) {
  std::vector<ExtractedAddress> results;

  // 1. Scan contiguous alphanumeric tokens for BTC, ETH, Solana, compact IBAN.
  size_t pos = 0;
  size_t token_count = 0;
  while (pos < text.size() && token_count < kMaxTokensPerScan &&
         results.size() < kMaxAddressesPerScan) {
    while (pos < text.size() && IsTokenDelimiter(text[pos])) {
      ++pos;
    }
    if (pos >= text.size()) {
      break;
    }
    const size_t start = pos;
    while (pos < text.size() && !IsTokenDelimiter(text[pos])) {
      ++pos;
    }
    ++token_count;
    const std::string_view tok = text.substr(start, pos - start);
    if (tok.size() < 15 || tok.size() > 90) {
      continue;
    }

    if (IsValidEthereumAddress(tok)) {
      AppendUniqueAddress(&results, AddressKind::kEthereum,
                          ToLowerAsciiCopy(tok));
    } else if (IsValidBitcoinBech32Address(tok)) {
      AppendUniqueAddress(&results, AddressKind::kBitcoinBech32,
                          ToLowerAsciiCopy(tok));
    } else if (IsValidBitcoinBase58Address(tok)) {
      AppendUniqueAddress(&results, AddressKind::kBitcoinBase58,
                          std::string(tok));
    } else if (IsValidSolanaAddress(tok)) {
      AppendUniqueAddress(&results, AddressKind::kSolana, std::string(tok));
    } else {
      std::string canonical_iban;
      if (CanonicalizeValidIban(tok, &canonical_iban)) {
        AppendUniqueAddress(&results, AddressKind::kIban,
                            std::move(canonical_iban));
      }
    }
  }

  // 2. Scan for space-grouped or hyphen-grouped IBANs (e.g. "DE89 3704 ...").
  for (auto& span : ExtractValidIbanSpans(text)) {
    AppendUniqueAddress(&results, AddressKind::kIban,
                        std::move(span.canonical));
  }

  return results;
}

// ============================================================================
// Pastejacking Helpers: Control Chars, Line Normalization, Shell Commands,
// Benign Whitespace / Citation Whitelist
// ============================================================================

struct ControlCharCounts {
  size_t ansi_escapes = 0;
  size_t bare_carriage_returns = 0;
  size_t zero_width = 0;
  size_t bidi_overrides = 0;
  size_t c0_non_whitespace = 0;
};

ControlCharCounts CountControlChars(std::string_view text) {
  ControlCharCounts counts;
  const size_t n = text.size();
  for (size_t i = 0; i < n; ++i) {
    const uint8_t b0 = static_cast<uint8_t>(text[i]);
    if (b0 == 0x1Bu) {
      ++counts.ansi_escapes;
      continue;
    }
    if (b0 == '\r') {
      if (i + 1 >= n || text[i + 1] != '\n') {
        ++counts.bare_carriage_returns;
      }
      continue;
    }
    if (b0 < 0x20u) {
      if (b0 != '\n' && b0 != '\t') {
        ++counts.c0_non_whitespace;
      }
      continue;
    }
    if (b0 == 0x7Fu) {
      ++counts.c0_non_whitespace;
      continue;
    }

    // 2-byte UTF-8 sequences
    if (i + 1 < n) {
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      // U+009B C1 CSI (0xC2 0x9B)
      if (b0 == 0xC2u && b1 == 0x9Bu) {
        ++counts.ansi_escapes;
        ++i;
        continue;
      }
      // U+00AD SOFT HYPHEN (0xC2 0xAD)
      if (b0 == 0xC2u && b1 == 0xADu) {
        ++counts.zero_width;
        ++i;
        continue;
      }
      // U+034F COMBINING GRAPHEME JOINER (0xCD 0x8F)
      if (b0 == 0xCDu && b1 == 0x8Fu) {
        ++counts.zero_width;
        ++i;
        continue;
      }
      // U+061C ARABIC LETTER MARK (0xD8 0x9C)
      if (b0 == 0xD8u && b1 == 0x9Cu) {
        ++counts.bidi_overrides;
        ++i;
        continue;
      }
    }

    // 3-byte UTF-8 sequences
    if (i + 2 < n) {
      const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
      if (b0 == 0xE2u && b1 == 0x80u) {
        // U+200B..U+200D (ZWSP, ZWNJ, ZWJ)
        if (b2 >= 0x8Bu && b2 <= 0x8Du) {
          ++counts.zero_width;
          i += 2;
          continue;
        }
        // U+200E..U+200F (LRM, RLM) and U+202A..U+202E (LRE/RLE/PDF/LRO/RLO)
        if (b2 == 0x8Eu || b2 == 0x8Fu || (b2 >= 0xAAu && b2 <= 0xAEu)) {
          ++counts.bidi_overrides;
          i += 2;
          continue;
        }
      }
      if (b0 == 0xE2u && b1 == 0x81u) {
        // U+2060 WORD JOINER
        if (b2 == 0xA0u) {
          ++counts.zero_width;
          i += 2;
          continue;
        }
        // U+2066..U+2069 (LRI, RLI, FSI, PDI)
        if (b2 >= 0xA6u && b2 <= 0xA9u) {
          ++counts.bidi_overrides;
          i += 2;
          continue;
        }
      }
      // U+FEFF BOM / ZERO WIDTH NO-BREAK SPACE (0xEF 0xBB 0xBF)
      if (b0 == 0xEFu && b1 == 0xBBu && b2 == 0xBFu) {
        ++counts.zero_width;
        i += 2;
        continue;
      }
    }
  }
  return counts;
}

// Normalizes Windows CRLF (`\r\n`) to `\n` and UTF-8 NBSP (`\xC2\xA0`) to ' '
// while preserving any bare `\r`.
std::string NormalizeCrlfAndNbsp(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') {
      out.push_back('\n');
      ++i;
      continue;
    }
    if (static_cast<uint8_t>(text[i]) == 0xC2u && i + 1 < text.size() &&
        static_cast<uint8_t>(text[i + 1]) == 0xA0u) {
      out.push_back(' ');
      ++i;
      continue;
    }
    out.push_back(text[i]);
  }
  return out;
}

// Collapses horizontal whitespace within each line and trims leading/trailing
// whitespace on each line and overall, for benign whitespace comparison.
std::string NormalizeBenignWhitespace(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  bool in_space = false;
  bool line_has_content = false;
  for (size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\r' && i + 1 < text.size() && text[i + 1] == '\n') {
      if (line_has_content) {
        out.push_back('\n');
        line_has_content = false;
      }
      in_space = false;
      ++i;
      continue;
    }
    if (c == '\n') {
      if (line_has_content) {
        out.push_back('\n');
        line_has_content = false;
      }
      in_space = false;
      continue;
    }
    if (IsHorizontalSpace(c)) {
      if (line_has_content) {
        in_space = true;
      }
      continue;
    }
    if (static_cast<uint8_t>(c) == 0xC2u && i + 1 < text.size() &&
        static_cast<uint8_t>(text[i + 1]) == 0xA0u) {
      if (line_has_content) {
        in_space = true;
      }
      ++i;
      continue;
    }
    if (in_space) {
      out.push_back(' ');
      in_space = false;
    }
    out.push_back(c);
    line_has_content = true;
  }
  while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) {
    out.pop_back();
  }
  return out;
}

size_t CountNonEmptyLines(std::string_view norm) {
  size_t count = 0;
  bool has_non_space = false;
  for (char c : norm) {
    if (c == '\n') {
      if (has_non_space) {
        ++count;
        has_non_space = false;
      }
    } else if (!IsHorizontalSpace(c)) {
      has_non_space = true;
    }
  }
  if (has_non_space) {
    ++count;
  }
  return count;
}

size_t CountNewlines(std::string_view norm) {
  size_t count = 0;
  for (char c : norm) {
    if (c == '\n') {
      ++count;
    }
  }
  return count;
}

size_t CountWords(std::string_view text) {
  size_t count = 0;
  bool in_word = false;
  for (char c : text) {
    if (IsAsciiWhitespace(c)) {
      in_word = false;
    } else if (!in_word) {
      in_word = true;
      ++count;
    }
  }
  return count;
}

bool ContainsWholeWordCI(std::string_view lower_text, std::string_view word) {
  if (word.empty() || lower_text.size() < word.size()) {
    return false;
  }
  size_t pos = 0;
  while ((pos = lower_text.find(word, pos)) != std::string_view::npos) {
    const bool left_ok = (pos == 0) || !IsAsciiAlnum(lower_text[pos - 1]);
    const size_t end = pos + word.size();
    const bool right_ok =
        (end >= lower_text.size()) || !IsAsciiAlnum(lower_text[end]);
    if (left_ok && right_ok) {
      return true;
    }
    ++pos;
  }
  return false;
}

bool LooksLikeShellCommandPayload(std::string_view text) {
  if (text.empty()) {
    return false;
  }
  const std::string lower = ToLowerAsciiCopy(text);
  const std::string_view sv(lower);

  // High-confidence shell/LOLBin execution patterns.
  static constexpr std::array<std::string_view, 34> kShellSubstrings = {
      "powershell", "pwsh ",     "pwsh.exe",       "cmd /c",
      "cmd /k",     "cmd.exe",   "mshta ",         "mshta.exe",
      "certutil ",  "bitsadmin", "regsvr32",       "rundll32",
      "wscript ",   "cscript ",  "msiexec ",       "schtasks ",
      "bash -c",    "sh -c",     "zsh -c",         "/bin/sh",
      "/bin/bash",  "python -c", "python3 -c",     "node -e",
      "perl -e",    "ruby -e",   "osascript",      "invoke-expression",
      "invoke-webrequest",       "invoke-restmethod",
      "downloadstring(",         "-encodedcommand",
      "-windowstyle hidden",     "-executionpolicy bypass",
  };
  for (std::string_view pat : kShellSubstrings) {
    if (sv.find(pat) != std::string_view::npos) {
      return true;
    }
  }

  // Encoded / hidden PowerShell short flags.
  if (sv.find(" -enc ") != std::string_view::npos ||
      sv.find(" -w hidden") != std::string_view::npos ||
      sv.find(" -ep bypass") != std::string_view::npos ||
      sv.find(" -nop ") != std::string_view::npos) {
    return true;
  }

  // Pipe to shell / interpreter / execution sinks.
  static constexpr std::array<std::string_view, 14> kPipeSinks = {
      "| sh",  "|sh",    "| bash", "|bash", "| zsh",       "|zsh",
      "| iex", "|iex",   "| pwsh", "|pwsh", "| powershell", "|powershell",
      "| cmd", "| sudo",
  };
  for (std::string_view sink : kPipeSinks) {
    const size_t idx = sv.find(sink);
    if (idx != std::string_view::npos) {
      const size_t after = idx + sink.size();
      if (after >= sv.size() || !IsAsciiAlnum(sv[after])) {
        return true;
      }
    }
  }

  // Downloaders paired with shell execution / redirection / chaining.
  const bool has_downloader =
      ContainsWholeWordCI(sv, "curl") || ContainsWholeWordCI(sv, "wget") ||
      ContainsWholeWordCI(sv, "irm") || ContainsWholeWordCI(sv, "iwr");
  if (has_downloader &&
      (sv.find('|') != std::string_view::npos ||
       sv.find("&&") != std::string_view::npos ||
       sv.find(';') != std::string_view::npos ||
       sv.find('>') != std::string_view::npos ||
       sv.find("$(") != std::string_view::npos ||
       sv.find('`') != std::string_view::npos ||
       ContainsWholeWordCI(sv, "iex") || ContainsWholeWordCI(sv, "chmod") ||
       ContainsWholeWordCI(sv, "eval") || ContainsWholeWordCI(sv, "bash") ||
       ContainsWholeWordCI(sv, "sh"))) {
    return true;
  }

  // Command chaining or subshell substitution with dangerous shell verbs.
  const bool has_shell_operator =
      sv.find("&&") != std::string_view::npos ||
      sv.find("||") != std::string_view::npos ||
      sv.find("$(") != std::string_view::npos ||
      sv.find('`') != std::string_view::npos ||
      sv.find(';') != std::string_view::npos ||
      sv.find('|') != std::string_view::npos;
  if (has_shell_operator) {
    static constexpr std::array<std::string_view, 22> kShellVerbs = {
        "rm",     "del",   "chmod",  "chown",  "sudo",  "eval",
        "exec",   "nc",    "ncat",   "netcat", "ssh",   "scp",
        "base64", "curl",  "wget",   "whoami", "uname", "passwd",
        "reg",    "net",   "export", "clear",
    };
    for (std::string_view verb : kShellVerbs) {
      if (ContainsWholeWordCI(sv, verb)) {
        return true;
      }
    }
  }

  // Standalone destructive or privilege commands when injected.
  if (sv.find("rm -rf") != std::string_view::npos ||
      sv.find("chmod +x") != std::string_view::npos ||
      sv.find("sudo ") != std::string_view::npos ||
      sv.find("net user ") != std::string_view::npos ||
      sv.find("reg add ") != std::string_view::npos) {
    return true;
  }

  return false;
}

bool LooksLikeSingleLineCliSelection(std::string_view trimmed_sel) {
  if (trimmed_sel.empty() || trimmed_sel.size() > 240 ||
      trimmed_sel.find('\n') != std::string_view::npos) {
    return false;
  }
  const std::string lower = ToLowerAsciiCopy(trimmed_sel);
  const std::string_view sv(lower);
  static constexpr auto kCliPrefixes = std::to_array<std::string_view>({
      "git ",      "npm ",      "npx ",    "pnpm ",  "yarn ",  "pip ",
      "pip3 ",     "python ",   "python3 ","cargo ", "go ",    "docker ",
      "kubectl ",  "sudo ",     "apt ",    "brew ",  "winget ","choco ",
      "ls ",       "ls\t",      "cd ",     "curl ",  "wget ",  "echo ",
      "ssh ",      "scp ",      "chmod ",  "chown ", "rm ",    "bash ",
      "sh ",       "powershell ",          "pwsh ",  "cmd ",
  });
  for (std::string_view p : kCliPrefixes) {
    if (sv.starts_with(p)) {
      return true;
    }
  }
  return sv == "ls" || sv == "pwd" || sv == "whoami" || sv == "git status";
}

// Extracts the portions of `clipboard` that were added around `selected` (or
// the entire clipboard if `selected` is no longer present verbatim).
std::string ExtractAddedText(std::string_view sel_norm,
                             std::string_view clip_norm) {
  const std::string_view sel_trimmed = TrimAsciiWhitespace(sel_norm);
  if (sel_trimmed.empty()) {
    return std::string(clip_norm);
  }
  const size_t pos = clip_norm.find(sel_trimmed);
  if (pos == std::string_view::npos) {
    return std::string(clip_norm);
  }
  std::string added;
  added.reserve(clip_norm.size() - sel_trimmed.size() + 1);
  if (pos > 0) {
    added.append(clip_norm.substr(0, pos));
    added.push_back('\n');
  }
  const size_t after = pos + sel_trimmed.size();
  if (after < clip_norm.size()) {
    added.append(clip_norm.substr(after));
  }
  return added;
}

// Validates that an appended footer on a long article is a harmless attribution
// citation (e.g. "Read more at https://...") with zero shell metacharacters.
bool IsBenignTrailingCitation(std::string_view sel_norm,
                              std::string_view clip_norm) {
  const std::string_view sel_trim = TrimAsciiWhitespace(sel_norm);
  const std::string_view clip_trim = TrimAsciiWhitespace(clip_norm);

  // Require a substantive multi-word article excerpt, never a short command.
  if (sel_trim.size() < 40 || CountWords(sel_trim) < 6) {
    return false;
  }
  if (LooksLikeSingleLineCliSelection(sel_trim) ||
      LooksLikeShellCommandPayload(sel_trim)) {
    return false;
  }

  // Clipboard must preserve the selected excerpt at the beginning (allowing
  // benign whitespace normalization inside the excerpt).
  std::string_view suffix;
  std::string sel_ws;
  std::string clip_ws;
  if (clip_trim.size() > sel_trim.size() && clip_trim.starts_with(sel_trim)) {
    suffix = clip_trim.substr(sel_trim.size());
  } else {
    sel_ws = NormalizeBenignWhitespace(sel_norm);
    clip_ws = NormalizeBenignWhitespace(clip_norm);
    if (clip_ws.size() <= sel_ws.size() || !clip_ws.starts_with(sel_ws)) {
      return false;
    }
    suffix = std::string_view(clip_ws).substr(sel_ws.size());
  }
  // Must be separated by at least one newline or whitespace boundary.
  if (suffix.empty() || !IsAsciiWhitespace(suffix.front())) {
    return false;
  }
  suffix = TrimAsciiWhitespace(suffix);
  if (suffix.empty() || suffix.size() > 320 || CountNonEmptyLines(suffix) > 3) {
    return false;
  }

  // Strip benign attribution bullet/hyphen prefixes like "-- " or "- ".
  while (suffix.starts_with("- ") || suffix.starts_with("-- ")) {
    suffix.remove_prefix(suffix.starts_with("-- ") ? 3 : 2);
    suffix = TrimAsciiWhitespace(suffix);
  }

  // Reject any shell metacharacters or dangerous schemes inside the suffix.
  if (LooksLikeShellCommandPayload(suffix)) {
    return false;
  }
  const std::string lower_suffix = ToLowerAsciiCopy(suffix);
  const std::string_view lsv(lower_suffix);
  for (char c : lsv) {
    if (c == '|' || c == ';' || c == '`' || c == '$' || c == '<' || c == '>') {
      return false;
    }
  }
  if (lsv.find("&&") != std::string_view::npos ||
      lsv.find("javascript:") != std::string_view::npos ||
      lsv.find("data:") != std::string_view::npos ||
      lsv.find("file:") != std::string_view::npos) {
    return false;
  }

  static constexpr std::array<std::string_view, 14> kCitationPrefixes = {
      "read more",          "source:",         "source ",
      "from:",              "copied from",     "original article",
      "originally published", "see more",      "continue reading",
      "more at",            "via ",            "copyright",
      "(c)",                "\xc2\xa9",
  };
  for (std::string_view p : kCitationPrefixes) {
    if (StartsWithIgnoreCase(suffix, p)) {
      return true;
    }
  }

  // Bare attribution link ("https://..." or "http://...") on its own line.
  if ((StartsWithIgnoreCase(suffix, "https://") ||
       StartsWithIgnoreCase(suffix, "http://")) &&
      suffix.find('\n') == std::string_view::npos &&
      suffix.find(' ') == std::string_view::npos) {
    return true;
  }

  return false;
}

void PopulateHijackWarning(HijackAnalysis* analysis) {
  switch (analysis->primary_reason) {
    case HijackReason::kCryptoAddressSwapped:
      analysis->warning_title = "Clipboard wallet address was changed";
      analysis->warning_detail =
          "This page tried to replace the wallet address you selected with a "
          "different destination address. Do not send funds until you verify "
          "every character.";
      analysis->recommended_action =
          "Keep your original selection instead of the modified clipboard "
          "text.";
      break;
    case HijackReason::kIbanAddressSwapped:
      analysis->warning_title = "Clipboard bank account number was changed";
      analysis->warning_detail =
          "This page tried to replace the IBAN you selected with a different "
          "bank account number. Do not authorize a transfer until you verify "
          "the recipient details.";
      analysis->recommended_action =
          "Keep your original selection instead of the modified clipboard "
          "text.";
      break;
    case HijackReason::kHiddenShellCommand:
      analysis->warning_title = "Hidden command detected in copied text";
      analysis->warning_detail =
          "This page added hidden terminal or script commands that were not in "
          "the text you selected. Pasting this into a terminal or Run dialog "
          "could run malicious code.";
      analysis->recommended_action =
          "Block the modified copy and avoid pasting it into a command prompt.";
      break;
    case HijackReason::kAnsiEscapeInjected:
      analysis->warning_title = "Hidden terminal escape sequence detected";
      analysis->warning_detail =
          "This page injected ANSI terminal escape codes that were absent from "
          "your selection. Escape codes can hide commands when pasted into a "
          "terminal.";
      analysis->recommended_action =
          "Block the modified copy and copy only plain visible text.";
      break;
    case HijackReason::kCarriageReturnOverwrite:
      analysis->warning_title = "Hidden carriage-return overwrite detected";
      analysis->warning_detail =
          "This page inserted a hidden carriage-return control character that "
          "can overwrite visible text and disguise pasted commands.";
      analysis->recommended_action =
          "Block the modified copy and avoid pasting it into a terminal.";
      break;
    case HijackReason::kHiddenNewlinesInjected:
      analysis->warning_title = "Hidden extra lines added to copied text";
      analysis->warning_detail =
          "This page injected extra line breaks that were not in your "
          "selection. Hidden newlines can execute pasted commands immediately.";
      analysis->recommended_action =
          "Review the copied text in a plain text editor before pasting.";
      break;
    case HijackReason::kZeroWidthOrBidiInjected:
      analysis->warning_title = "Hidden control characters added to copied text";
      analysis->warning_detail =
          "This page injected invisible zero-width or text-direction control "
          "characters that were absent from your selection.";
      analysis->recommended_action =
          "Strip invisible characters or keep your original selection.";
      break;
    case HijackReason::kUnexpectedRewrite:
      analysis->warning_title = "Page modified the text you copied";
      analysis->warning_detail =
          "The text written to your clipboard does not match what you selected "
          "on the page.";
      analysis->recommended_action =
          "Check the pasted text carefully before using it.";
      break;
    case HijackReason::kNone:
    case HijackReason::kBenignWhitespaceTrim:
    case HijackReason::kBenignTrailingCitation:
      break;
  }
}

// ============================================================================
// Sensitive Clipboard Detectors: API Keys/Tokens, BIP-39 Seed Phrases,
// Luhn Payment Cards
// ============================================================================

double ShannonEntropyBitsPerChar(std::string_view s) {
  if (s.empty()) {
    return 0.0;
  }
  std::array<uint32_t, 256> freq{};
  for (unsigned char c : s) {
    ++freq[c];
  }
  const double total = static_cast<double>(s.size());
  double entropy = 0.0;
  for (uint32_t count : freq) {
    if (count == 0) {
      continue;
    }
    const double p = static_cast<double>(count) / total;
    entropy -= p * std::log2(p);
  }
  return entropy;
}

bool IsUuidFormat(std::string_view tok) {
  if (tok.size() != 36) {
    return false;
  }
  for (size_t i = 0; i < 36; ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (tok[i] != '-') {
        return false;
      }
    } else if (!IsAsciiHex(tok[i])) {
      return false;
    }
  }
  return true;
}

bool IsAllTokenChars(std::string_view s, bool allow_base64) {
  for (char c : s) {
    if (IsAsciiAlnum(c) || c == '_' || c == '-') {
      continue;
    }
    if (allow_base64 && (c == '+' || c == '/' || c == '=' || c == '.')) {
      continue;
    }
    return false;
  }
  return true;
}

bool IsPrefixedApiToken(std::string_view tok) {
  // GitHub classic and fine-grained personal access tokens.
  if ((tok.starts_with("ghp_") || tok.starts_with("gho_") ||
       tok.starts_with("ghu_") || tok.starts_with("ghs_") ||
       tok.starts_with("ghr_")) &&
      tok.size() >= 36 && tok.size() <= 128 && IsAllTokenChars(tok, false)) {
    return ShannonEntropyBitsPerChar(tok.substr(4)) >= 2.8;
  }
  if (tok.starts_with("github_pat_") && tok.size() >= 40 && tok.size() <= 160 &&
      IsAllTokenChars(tok, false)) {
    return ShannonEntropyBitsPerChar(tok.substr(11)) >= 2.8;
  }

  // Google API key ("AIza" + 35 base64url chars = 39 chars total).
  if (tok.starts_with("AIza") && tok.size() == 39 &&
      IsAllTokenChars(tok, false)) {
    return ShannonEntropyBitsPerChar(tok.substr(4)) >= 2.8;
  }

  // OpenAI / Anthropic / Groq / Stripe / HuggingFace / npm / PyPI / GitLab.
  if (tok.starts_with("sk-proj-") || tok.starts_with("sk-ant-") ||
      tok.starts_with("sk-svcacct-") || tok.starts_with("sk-admin-") ||
      tok.starts_with("sk-live-") || tok.starts_with("sk-test-") ||
      tok.starts_with("sk_live_") || tok.starts_with("sk_test_") ||
      tok.starts_with("rk_live_") || tok.starts_with("rk_test_")) {
    return tok.size() >= 24 && tok.size() <= 256 &&
           IsAllTokenChars(tok, false) &&
           ShannonEntropyBitsPerChar(tok) >= 3.0;
  }
  if (tok.starts_with("sk-") && tok.size() >= 23 && tok.size() <= 256 &&
      IsAllTokenChars(tok, false)) {
    const std::string_view body = tok.substr(3);
    bool has_digit = false;
    bool has_alpha = false;
    for (char c : body) {
      has_digit |= IsAsciiDigit(c);
      has_alpha |= IsAsciiAlpha(c);
    }
    return has_digit && has_alpha && ShannonEntropyBitsPerChar(body) >= 3.0;
  }
  if ((tok.starts_with("gsk_") || tok.starts_with("hf_") ||
       tok.starts_with("npm_")) &&
      tok.size() >= 32 && tok.size() <= 160 && IsAllTokenChars(tok, false)) {
    return ShannonEntropyBitsPerChar(tok.substr(4)) >= 2.8;
  }
  if ((tok.starts_with("pypi-") || tok.starts_with("glpat-")) &&
      tok.size() >= 26 && tok.size() <= 256 && IsAllTokenChars(tok, false)) {
    return ShannonEntropyBitsPerChar(tok) >= 3.0;
  }

  // AWS Access Key IDs (AKIA / ASIA + 16 uppercase alnum).
  if ((tok.starts_with("AKIA") || tok.starts_with("ASIA")) &&
      tok.size() == 20) {
    for (size_t i = 4; i < 20; ++i) {
      if (!IsAsciiUpper(tok[i]) && !IsAsciiDigit(tok[i])) {
        return false;
      }
    }
    return ShannonEntropyBitsPerChar(tok.substr(4)) >= 2.5;
  }

  // Slack bot/user tokens.
  if ((tok.starts_with("xoxb-") || tok.starts_with("xoxp-") ||
       tok.starts_with("xoxa-") || tok.starts_with("xoxr-") ||
       tok.starts_with("xoxs-")) &&
      tok.size() >= 24 && tok.size() <= 160 && IsAllTokenChars(tok, false)) {
    return ShannonEntropyBitsPerChar(tok.substr(5)) >= 2.8;
  }

  // SendGrid API key ("SG." + 22 chars + "." + 43 chars).
  if (tok.starts_with("SG.") && tok.size() >= 50 && tok.size() <= 128 &&
      IsAllTokenChars(tok, true)) {
    const size_t second_dot = tok.find('.', 3);
    if (second_dot != std::string_view::npos && second_dot >= 10 &&
        tok.size() - second_dot - 1 >= 20) {
      return ShannonEntropyBitsPerChar(tok) >= 3.2;
    }
  }

  // JWT bearer token ("eyJ<header>.eyJ<payload>.<signature>").
  if (tok.starts_with("eyJ") && tok.size() >= 60 && tok.size() <= 4096 &&
      IsAllTokenChars(tok, true)) {
    const size_t dot1 = tok.find('.');
    if (dot1 != std::string_view::npos && dot1 >= 10) {
      const size_t dot2 = tok.find('.', dot1 + 1);
      if (dot2 != std::string_view::npos && dot2 > dot1 + 10 &&
          tok.size() - dot2 - 1 >= 16 &&
          tok.find('.', dot2 + 1) == std::string_view::npos) {
        return ShannonEntropyBitsPerChar(tok) >= 3.5;
      }
    }
  }

  return false;
}

bool IsGenericHighEntropySecret(std::string_view tok) {
  if (tok.size() < 32 || tok.size() > 256) {
    return false;
  }
  if (!IsAllTokenChars(tok, true)) {
    return false;
  }
  // Exclude URLs, file paths, UUIDs, and public wallet/IBAN addresses.
  if (tok.find("://") != std::string_view::npos || IsUuidFormat(tok) ||
      IsValidBitcoinBech32Address(tok) || IsValidBitcoinBase58Address(tok) ||
      IsValidEthereumAddress(tok) || IsValidSolanaAddress(tok) ||
      IsValidIban(tok)) {
    return false;
  }

  bool has_upper = false;
  bool has_lower = false;
  bool has_digit = false;
  size_t slash_count = 0;
  for (char c : tok) {
    has_upper |= IsAsciiUpper(c);
    has_lower |= IsAsciiLower(c);
    has_digit |= IsAsciiDigit(c);
    if (c == '/') {
      ++slash_count;
    }
  }
  // Reject file paths with multiple slashes unless base64-like with digits+case.
  if (slash_count > 3) {
    return false;
  }
  if (!(has_upper && has_lower && has_digit)) {
    return false;
  }
  return ShannonEntropyBitsPerChar(tok) >= 4.2;
}

bool LooksLikeApiKeyOrToken(std::string_view text) {
  const std::string_view trimmed = TrimAsciiWhitespace(text);
  if (trimmed.empty()) {
    return false;
  }

  // PEM private key blocks.
  if (trimmed.find("-----BEGIN ") != std::string_view::npos &&
      trimmed.find("PRIVATE KEY-----") != std::string_view::npos) {
    return true;
  }

  // Check whole trimmed string first for single-token copy.
  if (IsPrefixedApiToken(trimmed) || IsGenericHighEntropySecret(trimmed)) {
    return true;
  }

  // Scan bounded tokens for prefixed keys, Bearer tokens, or KEY=VALUE lines.
  size_t pos = 0;
  size_t token_count = 0;
  bool prev_was_bearer = false;
  while (pos < trimmed.size() && token_count < kMaxTokensPerScan) {
    while (pos < trimmed.size() &&
           (IsAsciiWhitespace(trimmed[pos]) || trimmed[pos] == '"' ||
            trimmed[pos] == '\'' || trimmed[pos] == ',' ||
            trimmed[pos] == ';')) {
      ++pos;
    }
    if (pos >= trimmed.size()) {
      break;
    }
    const size_t start = pos;
    while (pos < trimmed.size() && !IsAsciiWhitespace(trimmed[pos]) &&
           trimmed[pos] != '"' && trimmed[pos] != '\'' && trimmed[pos] != ',' &&
           trimmed[pos] != ';') {
      ++pos;
    }
    ++token_count;
    std::string_view tok = trimmed.substr(start, pos - start);

    // Strip KEY= prefix for env-var copies like "OPENAI_API_KEY=sk-..."
    const size_t eq = tok.find('=');
    bool secret_env_key = false;
    if (eq != std::string_view::npos && eq > 0 && eq + 1 < tok.size()) {
      const std::string key_low = ToLowerAsciiCopy(tok.substr(0, eq));
      secret_env_key = key_low.find("key") != std::string::npos ||
                       key_low.find("token") != std::string::npos ||
                       key_low.find("secret") != std::string::npos ||
                       key_low.find("pass") != std::string::npos;
      tok = tok.substr(eq + 1);
      if (!tok.empty() && (tok.front() == '"' || tok.front() == '\'')) {
        tok.remove_prefix(1);
      }
      if (!tok.empty() && (tok.back() == '"' || tok.back() == '\'')) {
        tok.remove_suffix(1);
      }
    }

    if (IsPrefixedApiToken(tok)) {
      return true;
    }
    if (prev_was_bearer && tok.size() >= 24 && IsAllTokenChars(tok, true) &&
        ShannonEntropyBitsPerChar(tok) >= 3.5) {
      return true;
    }
    if (secret_env_key && tok.size() >= 20 && IsAllTokenChars(tok, true) &&
        ShannonEntropyBitsPerChar(tok) >= 3.5) {
      return true;
    }
    prev_was_bearer = StartsWithIgnoreCase(tok, "bearer") && tok.size() == 6;
  }

  return false;
}

constexpr bool HasUniqueSortedPrefix4(const auto& arr) {
  for (size_t i = 1; i < arr.size(); ++i) {
    const std::string_view prev =
        arr[i - 1].substr(0, std::min<size_t>(arr[i - 1].size(), 4));
    const std::string_view curr =
        arr[i].substr(0, std::min<size_t>(arr[i].size(), 4));
    if (prev == curr) {
      return false;
    }
  }
  return true;
}

// Complete official 2,048-word English BIP-39 wordlist (SHA-256:
// 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda).
// Strictly sorted with 2,048 unique 4-character prefixes; binary-searched in
// O(log2(2048)) = 11 comparisons per word with zero heap allocations.
constexpr std::array<std::string_view, 2048> kBip39EnglishWords = {
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
    "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
    "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
    "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance",
    "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album",
    "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone",
    "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among",
    "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry",
    "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique",
    "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april",
    "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact",
    "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume",
    "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction",
    "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado",
    "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis",
    "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony", "ball",
    "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base",
    "basic", "basket", "battle", "beach", "bean", "beauty", "because", "become",
    "beef", "before", "begin", "behave", "behind", "believe", "below", "belt",
    "bench", "benefit", "best", "betray", "better", "between", "beyond", "bicycle",
    "bid", "bike", "bind", "biology", "bird", "birth", "bitter", "black",
    "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood",
    "blossom", "blouse", "blue", "blur", "blush", "board", "boat", "body",
    "boil", "bomb", "bone", "bonus", "book", "boost", "border", "boring",
    "borrow", "boss", "bottom", "bounce", "box", "boy", "bracket", "brain",
    "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother",
    "brown", "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb",
    "bulk", "bullet", "bundle", "bunker", "burden", "burger", "burst", "bus",
    "business", "busy", "butter", "buyer", "buzz", "cabbage", "cabin", "cable",
    "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable",
    "capital", "captain", "car", "carbon", "card", "cargo", "carpet", "carry",
    "cart", "case", "cash", "casino", "castle", "casual", "cat", "catalog",
    "catch", "category", "cattle", "caught", "cause", "caution", "cave", "ceiling",
    "celery", "cement", "census", "century", "cereal", "certain", "chair", "chalk",
    "champion", "change", "chaos", "chapter", "charge", "chase", "chat", "cheap",
    "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar",
    "cinnamon", "circle", "citizen", "city", "civil", "claim", "clap", "clarify",
    "claw", "clay", "clean", "clerk", "clever", "click", "client", "cliff",
    "climb", "clinic", "clip", "clock", "clog", "close", "cloth", "cloud",
    "clown", "club", "clump", "cluster", "clutch", "coach", "coast", "coconut",
    "code", "coffee", "coil", "coin", "collect", "color", "column", "combine",
    "come", "comfort", "comic", "common", "company", "concert", "conduct", "confirm",
    "congress", "connect", "consider", "control", "convince", "cook", "cool", "copper",
    "copy", "coral", "core", "corn", "correct", "cost", "cotton", "couch",
    "country", "couple", "course", "cousin", "cover", "coyote", "crack", "cradle",
    "craft", "cram", "crane", "crash", "crater", "crawl", "crazy", "cream",
    "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch",
    "crush", "cry", "crystal", "cube", "culture", "cup", "cupboard", "curious",
    "current", "curtain", "curve", "cushion", "custom", "cute", "cycle", "dad",
    "damage", "damp", "dance", "danger", "daring", "dash", "daughter", "dawn",
    "day", "deal", "debate", "debris", "decade", "december", "decide", "decline",
    "decorate", "decrease", "deer", "defense", "define", "defy", "degree", "delay",
    "deliver", "demand", "demise", "denial", "dentist", "deny", "depart", "depend",
    "deposit", "depth", "deputy", "derive", "describe", "desert", "design", "desk",
    "despair", "destroy", "detail", "detect", "develop", "device", "devote", "diagram",
    "dial", "diamond", "diary", "dice", "diesel", "diet", "differ", "digital",
    "dignity", "dilemma", "dinner", "dinosaur", "direct", "dirt", "disagree", "discover",
    "disease", "dish", "dismiss", "disorder", "display", "distance", "divert", "divide",
    "divorce", "dizzy", "doctor", "document", "dog", "doll", "dolphin", "domain",
    "donate", "donkey", "donor", "door", "dose", "double", "dove", "draft",
    "dragon", "drama", "drastic", "draw", "dream", "dress", "drift", "drill",
    "drink", "drip", "drive", "drop", "drum", "dry", "duck", "dumb",
    "dune", "during", "dust", "dutch", "duty", "dwarf", "dynamic", "eager",
    "eagle", "early", "earn", "earth", "easily", "east", "easy", "echo",
    "ecology", "economy", "edge", "edit", "educate", "effort", "egg", "eight",
    "either", "elbow", "elder", "electric", "elegant", "element", "elephant", "elevator",
    "elite", "else", "embark", "embody", "embrace", "emerge", "emotion", "employ",
    "empower", "empty", "enable", "enact", "end", "endless", "endorse", "enemy",
    "energy", "enforce", "engage", "engine", "enhance", "enjoy", "enlist", "enough",
    "enrich", "enroll", "ensure", "enter", "entire", "entry", "envelope", "episode",
    "equal", "equip", "era", "erase", "erode", "erosion", "error", "erupt",
    "escape", "essay", "essence", "estate", "eternal", "ethics", "evidence", "evil",
    "evoke", "evolve", "exact", "example", "excess", "exchange", "excite", "exclude",
    "excuse", "execute", "exercise", "exhaust", "exhibit", "exile", "exist", "exit",
    "exotic", "expand", "expect", "expire", "explain", "expose", "express", "extend",
    "extra", "eye", "eyebrow", "fabric", "face", "faculty", "fade", "faint",
    "faith", "fall", "false", "fame", "family", "famous", "fan", "fancy",
    "fantasy", "farm", "fashion", "fat", "fatal", "father", "fatigue", "fault",
    "favorite", "feature", "february", "federal", "fee", "feed", "feel", "female",
    "fence", "festival", "fetch", "fever", "few", "fiber", "fiction", "field",
    "figure", "file", "film", "filter", "final", "find", "fine", "finger",
    "finish", "fire", "firm", "first", "fiscal", "fish", "fit", "fitness",
    "fix", "flag", "flame", "flash", "flat", "flavor", "flee", "flight",
    "flip", "float", "flock", "floor", "flower", "fluid", "flush", "fly",
    "foam", "focus", "fog", "foil", "fold", "follow", "food", "foot",
    "force", "forest", "forget", "fork", "fortune", "forum", "forward", "fossil",
    "foster", "found", "fox", "fragile", "frame", "frequent", "fresh", "friend",
    "fringe", "frog", "front", "frost", "frown", "frozen", "fruit", "fuel",
    "fun", "funny", "furnace", "fury", "future", "gadget", "gain", "galaxy",
    "gallery", "game", "gap", "garage", "garbage", "garden", "garlic", "garment",
    "gas", "gasp", "gate", "gather", "gauge", "gaze", "general", "genius",
    "genre", "gentle", "genuine", "gesture", "ghost", "giant", "gift", "giggle",
    "ginger", "giraffe", "girl", "give", "glad", "glance", "glare", "glass",
    "glide", "glimpse", "globe", "gloom", "glory", "glove", "glow", "glue",
    "goat", "goddess", "gold", "good", "goose", "gorilla", "gospel", "gossip",
    "govern", "gown", "grab", "grace", "grain", "grant", "grape", "grass",
    "gravity", "great", "green", "grid", "grief", "grit", "grocery", "group",
    "grow", "grunt", "guard", "guess", "guide", "guilt", "guitar", "gun",
    "gym", "habit", "hair", "half", "hammer", "hamster", "hand", "happy",
    "harbor", "hard", "harsh", "harvest", "hat", "have", "hawk", "hazard",
    "head", "health", "heart", "heavy", "hedgehog", "height", "hello", "helmet",
    "help", "hen", "hero", "hidden", "high", "hill", "hint", "hip",
    "hire", "history", "hobby", "hockey", "hold", "hole", "holiday", "hollow",
    "home", "honey", "hood", "hope", "horn", "horror", "horse", "hospital",
    "host", "hotel", "hour", "hover", "hub", "huge", "human", "humble",
    "humor", "hundred", "hungry", "hunt", "hurdle", "hurry", "hurt", "husband",
    "hybrid", "ice", "icon", "idea", "identify", "idle", "ignore", "ill",
    "illegal", "illness", "image", "imitate", "immense", "immune", "impact", "impose",
    "improve", "impulse", "inch", "include", "income", "increase", "index", "indicate",
    "indoor", "industry", "infant", "inflict", "inform", "inhale", "inherit", "initial",
    "inject", "injury", "inmate", "inner", "innocent", "input", "inquiry", "insane",
    "insect", "inside", "inspire", "install", "intact", "interest", "into", "invest",
    "invite", "involve", "iron", "island", "isolate", "issue", "item", "ivory",
    "jacket", "jaguar", "jar", "jazz", "jealous", "jeans", "jelly", "jewel",
    "job", "join", "joke", "journey", "joy", "judge", "juice", "jump",
    "jungle", "junior", "junk", "just", "kangaroo", "keen", "keep", "ketchup",
    "key", "kick", "kid", "kidney", "kind", "kingdom", "kiss", "kit",
    "kitchen", "kite", "kitten", "kiwi", "knee", "knife", "knock", "know",
    "lab", "label", "labor", "ladder", "lady", "lake", "lamp", "language",
    "laptop", "large", "later", "latin", "laugh", "laundry", "lava", "law",
    "lawn", "lawsuit", "layer", "lazy", "leader", "leaf", "learn", "leave",
    "lecture", "left", "leg", "legal", "legend", "leisure", "lemon", "lend",
    "length", "lens", "leopard", "lesson", "letter", "level", "liar", "liberty",
    "library", "license", "life", "lift", "light", "like", "limb", "limit",
    "link", "lion", "liquid", "list", "little", "live", "lizard", "load",
    "loan", "lobster", "local", "lock", "logic", "lonely", "long", "loop",
    "lottery", "loud", "lounge", "love", "loyal", "lucky", "luggage", "lumber",
    "lunar", "lunch", "luxury", "lyrics", "machine", "mad", "magic", "magnet",
    "maid", "mail", "main", "major", "make", "mammal", "man", "manage",
    "mandate", "mango", "mansion", "manual", "maple", "marble", "march", "margin",
    "marine", "market", "marriage", "mask", "mass", "master", "match", "material",
    "math", "matrix", "matter", "maximum", "maze", "meadow", "mean", "measure",
    "meat", "mechanic", "medal", "media", "melody", "melt", "member", "memory",
    "mention", "menu", "mercy", "merge", "merit", "merry", "mesh", "message",
    "metal", "method", "middle", "midnight", "milk", "million", "mimic", "mind",
    "minimum", "minor", "minute", "miracle", "mirror", "misery", "miss", "mistake",
    "mix", "mixed", "mixture", "mobile", "model", "modify", "mom", "moment",
    "monitor", "monkey", "monster", "month", "moon", "moral", "more", "morning",
    "mosquito", "mother", "motion", "motor", "mountain", "mouse", "move", "movie",
    "much", "muffin", "mule", "multiply", "muscle", "museum", "mushroom", "music",
    "must", "mutual", "myself", "mystery", "myth", "naive", "name", "napkin",
    "narrow", "nasty", "nation", "nature", "near", "neck", "need", "negative",
    "neglect", "neither", "nephew", "nerve", "nest", "net", "network", "neutral",
    "never", "news", "next", "nice", "night", "noble", "noise", "nominee",
    "noodle", "normal", "north", "nose", "notable", "note", "nothing", "notice",
    "novel", "now", "nuclear", "number", "nurse", "nut", "oak", "obey",
    "object", "oblige", "obscure", "observe", "obtain", "obvious", "occur", "ocean",
    "october", "odor", "off", "offer", "office", "often", "oil", "okay",
    "old", "olive", "olympic", "omit", "once", "one", "onion", "online",
    "only", "open", "opera", "opinion", "oppose", "option", "orange", "orbit",
    "orchard", "order", "ordinary", "organ", "orient", "original", "orphan", "ostrich",
    "other", "outdoor", "outer", "output", "outside", "oval", "oven", "over",
    "own", "owner", "oxygen", "oyster", "ozone", "pact", "paddle", "page",
    "pair", "palace", "palm", "panda", "panel", "panic", "panther", "paper",
    "parade", "parent", "park", "parrot", "party", "pass", "patch", "path",
    "patient", "patrol", "pattern", "pause", "pave", "payment", "peace", "peanut",
    "pear", "peasant", "pelican", "pen", "penalty", "pencil", "people", "pepper",
    "perfect", "permit", "person", "pet", "phone", "photo", "phrase", "physical",
    "piano", "picnic", "picture", "piece", "pig", "pigeon", "pill", "pilot",
    "pink", "pioneer", "pipe", "pistol", "pitch", "pizza", "place", "planet",
    "plastic", "plate", "play", "please", "pledge", "pluck", "plug", "plunge",
    "poem", "poet", "point", "polar", "pole", "police", "pond", "pony",
    "pool", "popular", "portion", "position", "possible", "post", "potato", "pottery",
    "poverty", "powder", "power", "practice", "praise", "predict", "prefer", "prepare",
    "present", "pretty", "prevent", "price", "pride", "primary", "print", "priority",
    "prison", "private", "prize", "problem", "process", "produce", "profit", "program",
    "project", "promote", "proof", "property", "prosper", "protect", "proud", "provide",
    "public", "pudding", "pull", "pulp", "pulse", "pumpkin", "punch", "pupil",
    "puppy", "purchase", "purity", "purpose", "purse", "push", "put", "puzzle",
    "pyramid", "quality", "quantum", "quarter", "question", "quick", "quit", "quiz",
    "quote", "rabbit", "raccoon", "race", "rack", "radar", "radio", "rail",
    "rain", "raise", "rally", "ramp", "ranch", "random", "range", "rapid",
    "rare", "rate", "rather", "raven", "raw", "razor", "ready", "real",
    "reason", "rebel", "rebuild", "recall", "receive", "recipe", "record", "recycle",
    "reduce", "reflect", "reform", "refuse", "region", "regret", "regular", "reject",
    "relax", "release", "relief", "rely", "remain", "remember", "remind", "remove",
    "render", "renew", "rent", "reopen", "repair", "repeat", "replace", "report",
    "require", "rescue", "resemble", "resist", "resource", "response", "result", "retire",
    "retreat", "return", "reunion", "reveal", "review", "reward", "rhythm", "rib",
    "ribbon", "rice", "rich", "ride", "ridge", "rifle", "right", "rigid",
    "ring", "riot", "ripple", "risk", "ritual", "rival", "river", "road",
    "roast", "robot", "robust", "rocket", "romance", "roof", "rookie", "room",
    "rose", "rotate", "rough", "round", "route", "royal", "rubber", "rude",
    "rug", "rule", "run", "runway", "rural", "sad", "saddle", "sadness",
    "safe", "sail", "salad", "salmon", "salon", "salt", "salute", "same",
    "sample", "sand", "satisfy", "satoshi", "sauce", "sausage", "save", "say",
    "scale", "scan", "scare", "scatter", "scene", "scheme", "school", "science",
    "scissors", "scorpion", "scout", "scrap", "screen", "script", "scrub", "sea",
    "search", "season", "seat", "second", "secret", "section", "security", "seed",
    "seek", "segment", "select", "sell", "seminar", "senior", "sense", "sentence",
    "series", "service", "session", "settle", "setup", "seven", "shadow", "shaft",
    "shallow", "share", "shed", "shell", "sheriff", "shield", "shift", "shine",
    "ship", "shiver", "shock", "shoe", "shoot", "shop", "short", "shoulder",
    "shove", "shrimp", "shrug", "shuffle", "shy", "sibling", "sick", "side",
    "siege", "sight", "sign", "silent", "silk", "silly", "silver", "similar",
    "simple", "since", "sing", "siren", "sister", "situate", "six", "size",
    "skate", "sketch", "ski", "skill", "skin", "skirt", "skull", "slab",
    "slam", "sleep", "slender", "slice", "slide", "slight", "slim", "slogan",
    "slot", "slow", "slush", "small", "smart", "smile", "smoke", "smooth",
    "snack", "snake", "snap", "sniff", "snow", "soap", "soccer", "social",
    "sock", "soda", "soft", "solar", "soldier", "solid", "solution", "solve",
    "someone", "song", "soon", "sorry", "sort", "soul", "sound", "soup",
    "source", "south", "space", "spare", "spatial", "spawn", "speak", "special",
    "speed", "spell", "spend", "sphere", "spice", "spider", "spike", "spin",
    "spirit", "split", "spoil", "sponsor", "spoon", "sport", "spot", "spray",
    "spread", "spring", "spy", "square", "squeeze", "squirrel", "stable", "stadium",
    "staff", "stage", "stairs", "stamp", "stand", "start", "state", "stay",
    "steak", "steel", "stem", "step", "stereo", "stick", "still", "sting",
    "stock", "stomach", "stone", "stool", "story", "stove", "strategy", "street",
    "strike", "strong", "struggle", "student", "stuff", "stumble", "style", "subject",
    "submit", "subway", "success", "such", "sudden", "suffer", "sugar", "suggest",
    "suit", "summer", "sun", "sunny", "sunset", "super", "supply", "supreme",
    "sure", "surface", "surge", "surprise", "surround", "survey", "suspect", "sustain",
    "swallow", "swamp", "swap", "swarm", "swear", "sweet", "swift", "swim",
    "swing", "switch", "sword", "symbol", "symptom", "syrup", "system", "table",
    "tackle", "tag", "tail", "talent", "talk", "tank", "tape", "target",
    "task", "taste", "tattoo", "taxi", "teach", "team", "tell", "ten",
    "tenant", "tennis", "tent", "term", "test", "text", "thank", "that",
    "theme", "then", "theory", "there", "they", "thing", "this", "thought",
    "three", "thrive", "throw", "thumb", "thunder", "ticket", "tide", "tiger",
    "tilt", "timber", "time", "tiny", "tip", "tired", "tissue", "title",
    "toast", "tobacco", "today", "toddler", "toe", "together", "toilet", "token",
    "tomato", "tomorrow", "tone", "tongue", "tonight", "tool", "tooth", "top",
    "topic", "topple", "torch", "tornado", "tortoise", "toss", "total", "tourist",
    "toward", "tower", "town", "toy", "track", "trade", "traffic", "tragic",
    "train", "transfer", "trap", "trash", "travel", "tray", "treat", "tree",
    "trend", "trial", "tribe", "trick", "trigger", "trim", "trip", "trophy",
    "trouble", "truck", "true", "truly", "trumpet", "trust", "truth", "try",
    "tube", "tuition", "tumble", "tuna", "tunnel", "turkey", "turn", "turtle",
    "twelve", "twenty", "twice", "twin", "twist", "two", "type", "typical",
    "ugly", "umbrella", "unable", "unaware", "uncle", "uncover", "under", "undo",
    "unfair", "unfold", "unhappy", "uniform", "unique", "unit", "universe", "unknown",
    "unlock", "until", "unusual", "unveil", "update", "upgrade", "uphold", "upon",
    "upper", "upset", "urban", "urge", "usage", "use", "used", "useful",
    "useless", "usual", "utility", "vacant", "vacuum", "vague", "valid", "valley",
    "valve", "van", "vanish", "vapor", "various", "vast", "vault", "vehicle",
    "velvet", "vendor", "venture", "venue", "verb", "verify", "version", "very",
    "vessel", "veteran", "viable", "vibrant", "vicious", "victory", "video", "view",
    "village", "vintage", "violin", "virtual", "virus", "visa", "visit", "visual",
    "vital", "vivid", "vocal", "voice", "void", "volcano", "volume", "vote",
    "voyage", "wage", "wagon", "wait", "walk", "wall", "walnut", "want",
    "warfare", "warm", "warrior", "wash", "wasp", "waste", "water", "wave",
    "way", "wealth", "weapon", "wear", "weasel", "weather", "web", "wedding",
    "weekend", "weird", "welcome", "west", "wet", "whale", "what", "wheat",
    "wheel", "when", "where", "whip", "whisper", "wide", "width", "wife",
    "wild", "will", "win", "window", "wine", "wing", "wink", "winner",
    "winter", "wire", "wisdom", "wise", "wish", "witness", "wolf", "woman",
    "wonder", "wood", "wool", "word", "work", "world", "worry", "worth",
    "wrap", "wreck", "wrestle", "wrist", "write", "wrong", "yard", "year",
    "yellow", "you", "young", "youth", "zebra", "zero", "zone", "zoo",
};
static_assert(kBip39EnglishWords.size() == 2048,
              "kBip39EnglishWords must contain all 2048 official BIP-39 words");
static_assert(IsStrictlySorted(kBip39EnglishWords),
              "kBip39EnglishWords must be sorted for binary search");
static_assert(
    HasUniqueSortedPrefix4(kBip39EnglishWords),
    "kBip39EnglishWords must satisfy the BIP-39 unique 4-char prefix invariant");

bool IsOfficialBip39Word(std::string_view word) {
  return std::binary_search(kBip39EnglishWords.begin(),
                            kBip39EnglishWords.end(), word);
}

bool LooksLikeBip39SeedPhrase(std::string_view text) {
  const std::string_view trimmed = TrimAsciiWhitespace(text);
  if (trimmed.size() < 40 || trimmed.size() > 512) {
    return false;
  }

  struct ScopedWordsCleanse {
    std::vector<std::string>* target;
    ~ScopedWordsCleanse() {
      if (target) {
        for (auto& w : *target) {
          CleanseString(&w);
        }
      }
    }
  };

  std::vector<std::string> words;
  words.reserve(24);
  ScopedWordsCleanse cleanse_words{&words};
  bool saw_any_upper = false;
  bool saw_any_lower = false;

  size_t pos = 0;
  size_t expected_num = 1;
  while (pos < trimmed.size()) {
    while (pos < trimmed.size() && IsAsciiWhitespace(trimmed[pos])) {
      ++pos;
    }
    if (pos >= trimmed.size()) {
      break;
    }

    const size_t start = pos;
    while (pos < trimmed.size() && !IsAsciiWhitespace(trimmed[pos])) {
      ++pos;
    }
    std::string_view tok = trimmed.substr(start, pos - start);

    // Optional sequential numbering prefix: "1.", "01.", "1)", "1:"
    if (IsAsciiDigit(tok.front())) {
      size_t d = 0;
      uint32_t num = 0;
      while (d < tok.size() && IsAsciiDigit(tok[d]) && d < 2) {
        num = num * 10u + static_cast<uint32_t>(tok[d] - '0');
        ++d;
      }
      if (d > 0 && d < tok.size() &&
          (tok[d] == '.' || tok[d] == ')' || tok[d] == ':') &&
          num == expected_num) {
        if (d + 1 == tok.size()) {
          // Separate numbering token ("1." followed by whitespace + word).
          continue;
        }
        tok.remove_prefix(d + 1);
      } else {
        return false;
      }
    }

    if (tok.size() < 3 || tok.size() > 8) {
      return false;
    }
    std::string lower_word;
    lower_word.reserve(tok.size());
    ScopedStringCleanse cleanse_lower(&lower_word);
    bool word_has_upper = false;
    bool word_has_lower = false;
    for (char c : tok) {
      if (IsAsciiUpper(c)) {
        word_has_upper = true;
        saw_any_upper = true;
        lower_word.push_back(ToAsciiLower(c));
      } else if (IsAsciiLower(c)) {
        word_has_lower = true;
        saw_any_lower = true;
        lower_word.push_back(c);
      } else {
        return false;
      }
    }
    // Reject Title Case / Sentence Case / camelCase words.
    if (word_has_upper && word_has_lower) {
      return false;
    }
    // Require every single word to exist in the official 2,048-word BIP-39 list.
    if (!IsOfficialBip39Word(lower_word)) {
      return false;
    }

    words.push_back(std::move(lower_word));
    ++expected_num;
    if (words.size() > 24) {
      return false;
    }
  }

  if (words.size() != 12 && words.size() != 24) {
    return false;
  }
  // Reject mixed uppercase and lowercase words across the phrase.
  if (saw_any_upper && saw_any_lower) {
    return false;
  }

  // Reject single-word spam ("abandon abandon ... abandon").
  size_t distinct_count = 0;
  for (size_t i = 0; i < words.size(); ++i) {
    bool seen_same = false;
    for (size_t j = 0; j < i; ++j) {
      if (words[i] == words[j]) {
        seen_same = true;
        break;
      }
    }
    if (!seen_same) {
      ++distinct_count;
      if (distinct_count >= 2) {
        return true;
      }
    }
  }

  return false;
}

bool MatchesPaymentCardIinAndLength(std::string_view digits) {
  const size_t len = digits.size();
  if (len < 13 || len > 19) {
    return false;
  }
  const int d1 = digits[0] - '0';
  const int d2 = d1 * 10 + (digits[1] - '0');
  const int d3 = d2 * 10 + (digits[2] - '0');
  const int d4 = d3 * 10 + (digits[3] - '0');
  const int d6 = d4 * 100 + (digits[4] - '0') * 10 + (digits[5] - '0');

  // Visa: 4, len 13, 16, or 19
  if (d1 == 4 && (len == 13 || len == 16 || len == 19)) {
    return true;
  }
  // Mastercard: 51-55 or 2221-2720, len 16
  if (len == 16 && ((d2 >= 51 && d2 <= 55) || (d4 >= 2221 && d4 <= 2720))) {
    return true;
  }
  // American Express: 34 or 37, len 15
  if (len == 15 && (d2 == 34 || d2 == 37)) {
    return true;
  }
  // Discover: 6011, 65, 644-649, 622126-622925, len 16 or 19
  if ((len == 16 || len == 19) &&
      (d4 == 6011 || d2 == 65 || (d3 >= 644 && d3 <= 649) ||
       (d6 >= 622126 && d6 <= 622925))) {
    return true;
  }
  // JCB: 3528-3589, len 16..19
  if (len >= 16 && len <= 19 && d4 >= 3528 && d4 <= 3589) {
    return true;
  }
  // Diners Club: 300-305, 36, 38, 39, len 14 or 16
  if ((len == 14 || len == 16) &&
      ((d3 >= 300 && d3 <= 305) || d2 == 36 || d2 == 38 || d2 == 39)) {
    return true;
  }
  // UnionPay: 62, len 16..19
  if (len >= 16 && len <= 19 && d2 == 62) {
    return true;
  }
  // Maestro standard prefixes: 5018, 5020, 5038, 5893, 6304, 6759, 6761-6763
  if (len >= 13 && len <= 19 &&
      (d4 == 5018 || d4 == 5020 || d4 == 5038 || d4 == 5893 || d4 == 6304 ||
       d4 == 6759 || (d4 >= 6761 && d4 <= 6763))) {
    return true;
  }
  return false;
}

bool PassesLuhnCheck(std::string_view digits) {
  int sum = 0;
  bool dbl = false;
  for (size_t i = digits.size(); i-- > 0;) {
    int d = digits[i] - '0';
    if (dbl) {
      d *= 2;
      if (d > 9) {
        d -= 9;
      }
    }
    sum += d;
    dbl = !dbl;
  }
  return (sum % 10) == 0;
}

bool ContainsPaymentCardNumber(std::string_view text) {
  const std::string_view trimmed = TrimAsciiWhitespace(text);
  if (trimmed.empty() || IsValidIban(trimmed)) {
    return false;
  }
  if (IsValidLuhnPaymentCard(trimmed)) {
    return true;
  }
  // Detect card numbers copied with a short label like "Card: 4532 ...",
  // while skipping any digit spans overlapping a valid IBAN (e.g.
  // "IBAN: ES12 0000 4532 0151 1283 0366").
  const size_t limit = std::min(text.size(), static_cast<size_t>(256));
  const size_t iban_scan_limit =
      std::min(text.size(), static_cast<size_t>(512));
  const std::vector<IbanSpan> iban_spans =
      ExtractValidIbanSpans(text.substr(0, iban_scan_limit));

  auto overlaps_iban = [&](size_t start, size_t end) {
    for (const auto& span : iban_spans) {
      if (start < span.end && end > span.start) {
        return true;
      }
    }
    return false;
  };

  for (size_t i = 0; i + 13 <= limit; ++i) {
    if (!IsAsciiDigit(text[i])) {
      continue;
    }
    if (i > 0 && IsAsciiAlnum(text[i - 1])) {
      continue;
    }
    size_t j = i;
    size_t digits = 0;
    while (j < limit && (j - i) < 28 && digits <= 19) {
      if (IsAsciiDigit(text[j])) {
        ++digits;
        ++j;
      } else if (text[j] == ' ' || text[j] == '-') {
        ++j;
      } else {
        break;
      }
    }
    while (j > i && (text[j - 1] == ' ' || text[j - 1] == '-')) {
      --j;
    }
    if (j < limit && IsAsciiAlnum(text[j])) {
      continue;
    }
    if (digits >= 13 && digits <= 19 && !overlaps_iban(i, j) &&
        IsValidLuhnPaymentCard(text.substr(i, j - i))) {
      return true;
    }
  }
  return false;
}

std::string BuildSensitiveSummary(SensitiveCategory category) {
  switch (category) {
    case SensitiveCategory::kPasswordField:
      return "Copied password will be cleared from clipboard automatically.";
    case SensitiveCategory::kApiKeyOrToken:
      return "Copied API key or access token will be cleared from clipboard "
             "automatically.";
    case SensitiveCategory::kBip39SeedPhrase:
      return "Copied recovery seed phrase will be cleared from clipboard "
             "automatically.";
    case SensitiveCategory::kPaymentCardNumber:
      return "Copied payment card number will be cleared from clipboard "
             "automatically.";
    case SensitiveCategory::kNone:
      return {};
  }
  return {};
}

std::string BuildPendingNotice(SensitiveCategory category,
                               uint32_t ttl_seconds) {
  std::string subject;
  switch (category) {
    case SensitiveCategory::kPasswordField:
      subject = "Copied password";
      break;
    case SensitiveCategory::kApiKeyOrToken:
      subject = "Copied API key or access token";
      break;
    case SensitiveCategory::kBip39SeedPhrase:
      subject = "Copied recovery seed phrase";
      break;
    case SensitiveCategory::kPaymentCardNumber:
      subject = "Copied payment card number";
      break;
    case SensitiveCategory::kNone:
      return {};
  }
  return subject + " will be cleared from your clipboard in " +
         std::to_string(ttl_seconds) + " seconds if unchanged.";
}

}  // namespace

// ============================================================================
// Public Crypto, Cleansing, and Validator Functions
// ============================================================================

void CleanseMemory(void* data, size_t size) {
  if (!data || size == 0) {
    return;
  }
#if defined(BORING_CLIPBOARD_SHIELD_HAS_BORINGSSL)
  OPENSSL_cleanse(data, size);
#elif defined(_WIN32)
  ::SecureZeroMemory(data, size);
#else
  volatile unsigned char* p = static_cast<volatile unsigned char*>(data);
  for (size_t i = 0; i < size; ++i) {
    p[i] = 0;
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

void CleanseString(std::string* value) {
  if (!value) {
    return;
  }
  if (!value->empty()) {
    CleanseMemory(value->data(), value->size());
  }
  value->clear();
}

Sha256Digest ComputeSha256(std::string_view data) {
  return ComputeSha256Bytes(reinterpret_cast<const uint8_t*>(data.data()),
                            data.size());
}

std::string Sha256ToHex(const Sha256Digest& digest) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(kSha256DigestSize * 2);
  for (uint8_t b : digest) {
    out.push_back(kHex[(b >> 4) & 0x0Fu]);
    out.push_back(kHex[b & 0x0Fu]);
  }
  return out;
}

bool ConstantTimeDigestEquals(const Sha256Digest& a, const Sha256Digest& b) {
  uint8_t diff = 0;
  for (size_t i = 0; i < kSha256DigestSize; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

bool IsValidBitcoinBech32Address(std::string_view token) {
  if (token.size() < 14 || token.size() > 90) {
    return false;
  }
  // BIP-173 forbids mixed-case Bech32 strings.
  bool has_lower = false;
  bool has_upper = false;
  for (char c : token) {
    has_lower |= IsAsciiLower(c);
    has_upper |= IsAsciiUpper(c);
  }
  if (has_lower && has_upper) {
    return false;
  }
  if (ToAsciiLower(token[0]) != 'b' || ToAsciiLower(token[1]) != 'c' ||
      token[2] != '1') {
    return false;
  }

  const std::string_view data = token.substr(3);
  if (data.size() < 7) {
    return false;
  }
  const int witver = Bech32CharValue(data[0]);
  if (witver < 0 || witver > 16) {
    return false;
  }

  // HRP expansion of "bc" ('b'=98, 'c'=99): {3, 3, 0, 2, 3}.
  uint32_t chk = 1;
  static constexpr std::array<uint8_t, 5> kBcHrpExpand = {3, 3, 0, 2, 3};
  for (uint8_t v : kBcHrpExpand) {
    chk = Bech32PolymodStep(chk, v);
  }

  for (char c : data) {
    const int v = Bech32CharValue(c);
    if (v < 0) {
      return false;
    }
    chk = Bech32PolymodStep(chk, static_cast<uint8_t>(v));
  }

  const uint32_t expected_const = (witver == 0) ? 1u : 0x2bc830a3u;
  if (chk != expected_const) {
    return false;
  }

  // Convert 5-bit payload groups (excluding witver and 6-char checksum) to
  // 8-bit witness program bytes and verify padding & length per BIP-173/350.
  const size_t payload_groups = data.size() - 7;
  uint32_t acc = 0;
  uint32_t bits = 0;
  size_t prog_len = 0;
  for (size_t i = 0; i < payload_groups; ++i) {
    const int v = Bech32CharValue(data[1 + i]);
    acc = (acc << 5) | static_cast<uint32_t>(v);
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      ++prog_len;
    }
  }
  if (bits >= 5 || ((acc << (8 - bits)) & 0xFFu) != 0) {
    return false;
  }
  if (prog_len < 2 || prog_len > 40) {
    return false;
  }
  if (witver == 0 && prog_len != 20 && prog_len != 32) {
    return false;
  }
  return true;
}

bool IsValidBitcoinBase58Address(std::string_view token) {
  if (token.size() < 25 || token.size() > 35) {
    return false;
  }
  if (token[0] != '1' && token[0] != '3') {
    return false;
  }
  std::array<uint8_t, 32> decoded{};
  size_t decoded_len = 0;
  if (!DecodeBase58Exact(token, decoded.data(), decoded.size(), &decoded_len)) {
    return false;
  }
  if (decoded_len != 25) {
    return false;
  }
  if ((token[0] == '1' && decoded[0] != 0x00u) ||
      (token[0] == '3' && decoded[0] != 0x05u)) {
    return false;
  }
  const Sha256Digest first = ComputeSha256Bytes(decoded.data(), 21);
  const Sha256Digest second = ComputeSha256Bytes(first.data(), first.size());
  return second[0] == decoded[21] && second[1] == decoded[22] &&
         second[2] == decoded[23] && second[3] == decoded[24];
}

bool IsValidEthereumAddress(std::string_view token) {
  if (token.size() != 42 || token[0] != '0' ||
      (token[1] != 'x' && token[1] != 'X')) {
    return false;
  }
  for (size_t i = 2; i < 42; ++i) {
    if (!IsAsciiHex(token[i])) {
      return false;
    }
  }
  return true;
}

bool IsValidSolanaAddress(std::string_view token) {
  if (token.size() < 32 || token.size() > 44) {
    return false;
  }
  // Reject 0x-prefixed hex or Bech32 strings quickly.
  if (token.starts_with("0x") || token.starts_with("0X") ||
      StartsWithIgnoreCase(token, "bc1")) {
    return false;
  }
  std::array<uint8_t, 40> decoded{};
  size_t decoded_len = 0;
  if (!DecodeBase58Exact(token, decoded.data(), decoded.size(), &decoded_len)) {
    return false;
  }
  if (decoded_len != 32) {
    return false;
  }

  // Allow the canonical all-'1' System Program address, otherwise require at
  // least two distinct Base58 character classes to avoid plain-word collisions.
  bool all_ones = true;
  bool has_upper = false;
  bool has_lower = false;
  bool has_digit = false;
  for (char c : token) {
    if (c != '1') {
      all_ones = false;
    }
    has_upper |= IsAsciiUpper(c);
    has_lower |= IsAsciiLower(c);
    has_digit |= IsAsciiDigit(c);
  }
  if (all_ones) {
    return true;
  }
  const int classes =
      (has_upper ? 1 : 0) + (has_lower ? 1 : 0) + (has_digit ? 1 : 0);
  return classes >= 2;
}

bool IsValidIban(std::string_view text) {
  return CanonicalizeValidIban(text, nullptr);
}

bool IsValidLuhnPaymentCard(std::string_view text) {
  const std::string_view trimmed = TrimAsciiWhitespace(text);
  if (trimmed.size() < 13 || trimmed.size() > 28) {
    return false;
  }

  std::string digits;
  digits.reserve(20);
  ScopedStringCleanse cleanse_digits(&digits);

  char sep_char = '\0';
  bool prev_sep = false;
  size_t group_len = 0;
  size_t group_count = 0;

  for (char c : trimmed) {
    if (IsAsciiDigit(c)) {
      if (digits.size() >= 19) {
        return false;
      }
      digits.push_back(c);
      prev_sep = false;
      ++group_len;
    } else if (c == ' ' || c == '-') {
      if (digits.empty() || prev_sep || group_len < 3 || group_len > 6) {
        return false;
      }
      if (sep_char == '\0') {
        sep_char = c;
      } else if (sep_char != c) {
        return false;
      }
      prev_sep = true;
      group_len = 0;
      ++group_count;
    } else {
      return false;
    }
  }

  if (prev_sep || (group_count > 0 && (group_len < 1 || group_len > 6))) {
    return false;
  }
  if (!MatchesPaymentCardIinAndLength(digits)) {
    return false;
  }
  return PassesLuhnCheck(digits);
}

// ============================================================================
// Copy-Event Hijack / Pastejacking Detector
// ============================================================================

HijackAnalysis AnalyzeCopyHijack(std::string_view selected_text,
                                 std::string_view clipboard_text) {
  HijackAnalysis result;

  if (selected_text.size() > kMaxAnalyzedBytes) {
    selected_text = selected_text.substr(0, kMaxAnalyzedBytes);
    result.input_truncated = true;
  }
  if (clipboard_text.size() > kMaxAnalyzedBytes) {
    clipboard_text = clipboard_text.substr(0, kMaxAnalyzedBytes);
    result.input_truncated = true;
  }

  // No selection (e.g. Copy button) or empty clipboard: not a copy hijack.
  if (selected_text.empty() || clipboard_text.empty()) {
    return result;
  }

  // Exact byte-for-byte match.
  if (selected_text == clipboard_text) {
    return result;
  }

  auto add_reason = [&](HijackReason reason) {
    result.reason_mask |= HijackReasonBit(reason);
  };

  // 1. Check control-character / ANSI / bare-CR / zero-width / bidi injection.
  const ControlCharCounts sel_ctrl = CountControlChars(selected_text);
  const ControlCharCounts clip_ctrl = CountControlChars(clipboard_text);

  const bool ansi_injected = clip_ctrl.ansi_escapes > sel_ctrl.ansi_escapes;
  const bool cr_overwrite =
      clip_ctrl.bare_carriage_returns > sel_ctrl.bare_carriage_returns;
  const bool bidi_or_c0_injected =
      (clip_ctrl.bidi_overrides > sel_ctrl.bidi_overrides) ||
      (clip_ctrl.c0_non_whitespace > sel_ctrl.c0_non_whitespace);
  const bool zw_injected = clip_ctrl.zero_width > sel_ctrl.zero_width;

  if (ansi_injected) {
    add_reason(HijackReason::kAnsiEscapeInjected);
  }
  if (cr_overwrite) {
    add_reason(HijackReason::kCarriageReturnOverwrite);
  }
  if (bidi_or_c0_injected || zw_injected) {
    add_reason(HijackReason::kZeroWidthOrBidiInjected);
  }

  // 2. Check Crypto / IBAN address swap attacks.
  const std::vector<ExtractedAddress> sel_addrs =
      ExtractValidAddresses(selected_text);
  const std::vector<ExtractedAddress> clip_addrs =
      ExtractValidAddresses(clipboard_text);

  for (const auto& sel_addr : sel_addrs) {
    bool preserved = false;
    for (const auto& clip_addr : clip_addrs) {
      if (clip_addr.kind == sel_addr.kind &&
          clip_addr.canonical == sel_addr.canonical) {
        preserved = true;
        break;
      }
    }
    if (!preserved) {
      if (result.swapped_address_kind == AddressKind::kNone) {
        result.swapped_address_kind = sel_addr.kind;
      }
      if (sel_addr.kind == AddressKind::kIban) {
        add_reason(HijackReason::kIbanAddressSwapped);
      } else {
        add_reason(HijackReason::kCryptoAddressSwapped);
      }
    }
  }
  // Also catch injection of an extra attacker address alongside a selected one.
  if (!sel_addrs.empty()) {
    for (const auto& clip_addr : clip_addrs) {
      bool was_selected = false;
      for (const auto& sel_addr : sel_addrs) {
        if (sel_addr.kind == clip_addr.kind &&
            sel_addr.canonical == clip_addr.canonical) {
          was_selected = true;
          break;
        }
      }
      if (!was_selected) {
        if (result.swapped_address_kind == AddressKind::kNone) {
          result.swapped_address_kind = clip_addr.kind;
        }
        if (clip_addr.kind == AddressKind::kIban) {
          add_reason(HijackReason::kIbanAddressSwapped);
        } else {
          add_reason(HijackReason::kCryptoAddressSwapped);
        }
      }
    }
  }

  // 3. Normalize CRLF/NBSP and check benign transforms when no high-severity
  //    control chars or address swaps occurred.
  const std::string sel_norm = NormalizeCrlfAndNbsp(selected_text);
  const std::string clip_norm = NormalizeCrlfAndNbsp(clipboard_text);

  const bool has_control_or_swap =
      ansi_injected || cr_overwrite || bidi_or_c0_injected || zw_injected ||
      result.HasReason(HijackReason::kCryptoAddressSwapped) ||
      result.HasReason(HijackReason::kIbanAddressSwapped);

  if (!has_control_or_swap) {
    // Pure CRLF <-> LF or NBSP normalization.
    if (sel_norm == clip_norm) {
      return result;
    }

    // Benign whitespace trimming / horizontal spacing / canonical IBAN spacing.
    const std::string sel_ws = NormalizeBenignWhitespace(sel_norm);
    const std::string clip_ws = NormalizeBenignWhitespace(clip_norm);

    const bool sel_had_newline = CountNewlines(sel_norm) > 0;
    const bool clip_added_trailing_nl_to_cli =
        !sel_had_newline && CountNewlines(clip_norm) > 0 &&
        LooksLikeSingleLineCliSelection(TrimAsciiWhitespace(sel_norm));

    if (sel_ws == clip_ws && !clip_added_trailing_nl_to_cli) {
      result.verdict = HijackVerdict::kClean;
      result.primary_reason = HijackReason::kBenignWhitespaceTrim;
      result.reason_mask = HijackReasonBit(HijackReason::kBenignWhitespaceTrim);
      result.was_benign_transform = true;
      return result;
    }

    // Single valid IBAN reformatted between grouped ("DE89 3704 ...") and
    // electronic ("DE893704...") formats with identical canonical IBAN.
    if (sel_addrs.size() == 1 && clip_addrs.size() == 1 &&
        sel_addrs[0].kind == AddressKind::kIban &&
        clip_addrs[0].kind == AddressKind::kIban &&
        sel_addrs[0].canonical == clip_addrs[0].canonical &&
        IsValidIban(sel_norm) && IsValidIban(clip_norm)) {
      result.verdict = HijackVerdict::kClean;
      result.primary_reason = HijackReason::kBenignWhitespaceTrim;
      result.reason_mask = HijackReasonBit(HijackReason::kBenignWhitespaceTrim);
      result.was_benign_transform = true;
      return result;
    }

    // Single valid Ethereum or Bitcoin Bech32 address normalized in letter case
    // (both EVM hex and BIP-173 Bech32 single-case are case-insensitive).
    if (sel_addrs.size() == 1 && clip_addrs.size() == 1 &&
        sel_addrs[0].kind == clip_addrs[0].kind &&
        sel_addrs[0].canonical == clip_addrs[0].canonical &&
        ((sel_addrs[0].kind == AddressKind::kEthereum &&
          IsValidEthereumAddress(TrimAsciiWhitespace(sel_norm)) &&
          IsValidEthereumAddress(TrimAsciiWhitespace(clip_norm))) ||
         (sel_addrs[0].kind == AddressKind::kBitcoinBech32 &&
          IsValidBitcoinBech32Address(TrimAsciiWhitespace(sel_norm)) &&
          IsValidBitcoinBech32Address(TrimAsciiWhitespace(clip_norm))))) {
      result.verdict = HijackVerdict::kClean;
      result.primary_reason = HijackReason::kBenignWhitespaceTrim;
      result.reason_mask = HijackReasonBit(HijackReason::kBenignWhitespaceTrim);
      result.was_benign_transform = true;
      return result;
    }

    // Benign trailing citation on long articles ("Read more at https://...").
    if (IsBenignTrailingCitation(sel_norm, clip_norm)) {
      result.verdict = HijackVerdict::kClean;
      result.primary_reason = HijackReason::kBenignTrailingCitation;
      result.reason_mask =
          HijackReasonBit(HijackReason::kBenignTrailingCitation);
      result.was_benign_transform = true;
      return result;
    }
  }

  // 4. Inspect added/rewritten content for hidden shell commands and newlines.
  const std::string added_text = ExtractAddedText(sel_norm, clip_norm);
  if (LooksLikeShellCommandPayload(added_text)) {
    add_reason(HijackReason::kHiddenShellCommand);
  }

  const size_t sel_lines = CountNonEmptyLines(sel_norm);
  const size_t clip_lines = CountNonEmptyLines(clip_norm);
  const size_t sel_nls = CountNewlines(sel_norm);
  const size_t clip_nls = CountNewlines(clip_norm);
  const bool added_cli_exec_newline =
      sel_nls == 0 && clip_nls > 0 &&
      LooksLikeSingleLineCliSelection(TrimAsciiWhitespace(sel_norm));

  if (clip_lines > sel_lines || added_cli_exec_newline ||
      (sel_nls == 0 && clip_nls >= 2)) {
    add_reason(HijackReason::kHiddenNewlinesInjected);
  }

  // 5. Determine primary reason and verdict severity by priority order.
  if (result.HasReason(HijackReason::kCryptoAddressSwapped)) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kCryptoAddressSwapped;
  } else if (result.HasReason(HijackReason::kIbanAddressSwapped)) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kIbanAddressSwapped;
  } else if (result.HasReason(HijackReason::kHiddenShellCommand)) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kHiddenShellCommand;
  } else if (result.HasReason(HijackReason::kAnsiEscapeInjected)) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kAnsiEscapeInjected;
  } else if (result.HasReason(HijackReason::kCarriageReturnOverwrite)) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kCarriageReturnOverwrite;
  } else if (result.HasReason(HijackReason::kHiddenNewlinesInjected)) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kHiddenNewlinesInjected;
  } else if (bidi_or_c0_injected) {
    result.verdict = HijackVerdict::kBlockedHijack;
    result.primary_reason = HijackReason::kZeroWidthOrBidiInjected;
  } else if (zw_injected) {
    result.verdict = HijackVerdict::kSuspicious;
    result.primary_reason = HijackReason::kZeroWidthOrBidiInjected;
  } else {
    add_reason(HijackReason::kUnexpectedRewrite);
    result.verdict = HijackVerdict::kSuspicious;
    result.primary_reason = HijackReason::kUnexpectedRewrite;
  }

  PopulateHijackWarning(&result);
  return result;
}

// ============================================================================
// Sensitive Clipboard Classification & Digest-Verified TTL Auto-Clear Policy
// ============================================================================

uint32_t ClampAutoClearTtlSeconds(uint32_t ttl_seconds) {
  if (ttl_seconds < kMinAutoClearTtlSeconds) {
    return kMinAutoClearTtlSeconds;
  }
  if (ttl_seconds > kMaxAutoClearTtlSeconds) {
    return kMaxAutoClearTtlSeconds;
  }
  return ttl_seconds;
}

SensitiveClassification ClassifySensitiveClipboard(
    std::string_view clipboard_text,
    CopyContext context) {
  SensitiveClassification result;
  if (clipboard_text.empty()) {
    return result;
  }

  const std::string_view bounded =
      clipboard_text.size() > kMaxAnalyzedBytes
          ? clipboard_text.substr(0, kMaxAnalyzedBytes)
          : clipboard_text;

  if (context.from_password_field) {
    result.category_mask |=
        SensitiveCategoryBit(SensitiveCategory::kPasswordField);
  }
  if (LooksLikeApiKeyOrToken(bounded)) {
    result.category_mask |=
        SensitiveCategoryBit(SensitiveCategory::kApiKeyOrToken);
  }
  if (LooksLikeBip39SeedPhrase(bounded)) {
    result.category_mask |=
        SensitiveCategoryBit(SensitiveCategory::kBip39SeedPhrase);
  }
  if (ContainsPaymentCardNumber(bounded)) {
    result.category_mask |=
        SensitiveCategoryBit(SensitiveCategory::kPaymentCardNumber);
  }

  if (result.category_mask == 0) {
    return result;
  }

  result.is_sensitive = true;
  if (result.HasCategory(SensitiveCategory::kPasswordField)) {
    result.category = SensitiveCategory::kPasswordField;
  } else if (result.HasCategory(SensitiveCategory::kBip39SeedPhrase)) {
    result.category = SensitiveCategory::kBip39SeedPhrase;
  } else if (result.HasCategory(SensitiveCategory::kApiKeyOrToken)) {
    result.category = SensitiveCategory::kApiKeyOrToken;
  } else {
    result.category = SensitiveCategory::kPaymentCardNumber;
  }

  // Hash full clipboard contents so digest verification matches exact bytes
  // without ever logging, persisting, or returning plaintext secrets.
  result.content_sha256 = ComputeSha256(clipboard_text);
  result.has_digest = true;
  result.notice_summary = BuildSensitiveSummary(result.category);
  return result;
}

ClipboardAutoClearPlan::ClipboardAutoClearPlan() = default;

ClipboardAutoClearPlan::ClipboardAutoClearPlan(
    const ClipboardAutoClearPlan& other) = default;

ClipboardAutoClearPlan& ClipboardAutoClearPlan::operator=(
    const ClipboardAutoClearPlan& other) = default;

ClipboardAutoClearPlan::ClipboardAutoClearPlan(
    ClipboardAutoClearPlan&& other) noexcept
    : active(other.active),
      category(other.category),
      expected_sha256(other.expected_sha256),
      copied_at_ms(other.copied_at_ms),
      clear_at_ms(other.clear_at_ms),
      ttl_seconds(other.ttl_seconds),
      pending_notice(std::move(other.pending_notice)),
      cleared_notice(std::move(other.cleared_notice)) {
  other.Clear();
}

ClipboardAutoClearPlan& ClipboardAutoClearPlan::operator=(
    ClipboardAutoClearPlan&& other) noexcept {
  if (this != &other) {
    Clear();
    active = other.active;
    category = other.category;
    expected_sha256 = other.expected_sha256;
    copied_at_ms = other.copied_at_ms;
    clear_at_ms = other.clear_at_ms;
    ttl_seconds = other.ttl_seconds;
    pending_notice = std::move(other.pending_notice);
    cleared_notice = std::move(other.cleared_notice);
    other.Clear();
  }
  return *this;
}

ClipboardAutoClearPlan::~ClipboardAutoClearPlan() {
  Clear();
}

void ClipboardAutoClearPlan::Clear() {
  CleanseMemory(expected_sha256.data(), expected_sha256.size());
  active = false;
  category = SensitiveCategory::kNone;
  copied_at_ms = 0;
  clear_at_ms = 0;
  pending_notice.clear();
  cleared_notice.clear();
}

bool ClipboardAutoClearPlan::MatchesDigest(const Sha256Digest& digest) const {
  if (!active) {
    return false;
  }
  return ConstantTimeDigestEquals(expected_sha256, digest);
}

bool ClipboardAutoClearPlan::MatchesClipboard(
    std::string_view current_clipboard_text) const {
  if (!active || current_clipboard_text.empty()) {
    return false;
  }
  Sha256Digest current = ComputeSha256(current_clipboard_text);
  ScopedArrayCleanse<kSha256DigestSize> cleanse_current(&current);
  return ConstantTimeDigestEquals(expected_sha256, current);
}

AutoClearDecision ClipboardAutoClearPlan::EvaluateDigestAt(
    int64_t now_ms,
    bool current_clipboard_empty,
    const Sha256Digest& current_digest) const {
  if (!active) {
    return AutoClearDecision::kNoPlanActive;
  }
  if (current_clipboard_empty) {
    return AutoClearDecision::kSkipAlreadyCleared;
  }
  if (!ConstantTimeDigestEquals(expected_sha256, current_digest)) {
    return AutoClearDecision::kSkipClipboardChanged;
  }
  if (now_ms < clear_at_ms) {
    return AutoClearDecision::kWaitNotExpired;
  }
  return AutoClearDecision::kClearClipboard;
}

AutoClearDecision ClipboardAutoClearPlan::EvaluateAt(
    int64_t now_ms,
    std::string_view current_clipboard_text) const {
  if (!active) {
    return AutoClearDecision::kNoPlanActive;
  }
  if (current_clipboard_text.empty()) {
    return AutoClearDecision::kSkipAlreadyCleared;
  }
  Sha256Digest current = ComputeSha256(current_clipboard_text);
  ScopedArrayCleanse<kSha256DigestSize> cleanse_current(&current);
  return EvaluateDigestAt(now_ms, false, current);
}

ClipboardAutoClearPlan CreateAutoClearPlan(std::string_view clipboard_text,
                                           int64_t now_ms,
                                           CopyContext context,
                                           ClipboardAutoClearPolicy policy) {
  ClipboardAutoClearPlan plan;
  plan.ttl_seconds = ClampAutoClearTtlSeconds(policy.ttl_seconds);
  if (!policy.enabled) {
    return plan;
  }

  SensitiveClassification classified =
      ClassifySensitiveClipboard(clipboard_text, context);
  ScopedArrayCleanse<kSha256DigestSize> cleanse_classified(
      &classified.content_sha256);

  if (!classified.is_sensitive || !classified.has_digest) {
    return plan;
  }

  const int64_t ttl_ms = static_cast<int64_t>(plan.ttl_seconds) * 1000;
  const int64_t max_safe_start = std::numeric_limits<int64_t>::max() - ttl_ms;

  plan.active = true;
  plan.category = classified.category;
  plan.expected_sha256 = classified.content_sha256;
  plan.copied_at_ms = now_ms;
  plan.clear_at_ms =
      (now_ms > max_safe_start) ? std::numeric_limits<int64_t>::max()
                                : (now_ms + ttl_ms);
  plan.pending_notice = BuildPendingNotice(plan.category, plan.ttl_seconds);
  plan.cleared_notice = "Sensitive clipboard item was cleared automatically.";
  return plan;
}

// ============================================================================
// Enum String Labels
// ============================================================================

std::string_view HijackVerdictToString(HijackVerdict verdict) {
  switch (verdict) {
    case HijackVerdict::kClean:
      return "clean";
    case HijackVerdict::kSuspicious:
      return "suspicious";
    case HijackVerdict::kBlockedHijack:
      return "blocked_hijack";
  }
  return "unknown";
}

std::string_view HijackReasonToString(HijackReason reason) {
  switch (reason) {
    case HijackReason::kNone:
      return "none";
    case HijackReason::kBenignWhitespaceTrim:
      return "benign_whitespace_trim";
    case HijackReason::kBenignTrailingCitation:
      return "benign_trailing_citation";
    case HijackReason::kCryptoAddressSwapped:
      return "crypto_address_swapped";
    case HijackReason::kIbanAddressSwapped:
      return "iban_address_swapped";
    case HijackReason::kHiddenShellCommand:
      return "hidden_shell_command";
    case HijackReason::kHiddenNewlinesInjected:
      return "hidden_newlines_injected";
    case HijackReason::kAnsiEscapeInjected:
      return "ansi_escape_injected";
    case HijackReason::kCarriageReturnOverwrite:
      return "carriage_return_overwrite";
    case HijackReason::kZeroWidthOrBidiInjected:
      return "zero_width_or_bidi_injected";
    case HijackReason::kUnexpectedRewrite:
      return "unexpected_rewrite";
  }
  return "unknown";
}

std::string_view AddressKindToString(AddressKind kind) {
  switch (kind) {
    case AddressKind::kNone:
      return "none";
    case AddressKind::kBitcoinBech32:
      return "bitcoin_bech32";
    case AddressKind::kBitcoinBase58:
      return "bitcoin_base58";
    case AddressKind::kEthereum:
      return "ethereum";
    case AddressKind::kSolana:
      return "solana";
    case AddressKind::kIban:
      return "iban";
  }
  return "unknown";
}

std::string_view SensitiveCategoryToString(SensitiveCategory category) {
  switch (category) {
    case SensitiveCategory::kNone:
      return "none";
    case SensitiveCategory::kPasswordField:
      return "password_field";
    case SensitiveCategory::kApiKeyOrToken:
      return "api_key_or_token";
    case SensitiveCategory::kBip39SeedPhrase:
      return "bip39_seed_phrase";
    case SensitiveCategory::kPaymentCardNumber:
      return "payment_card_number";
  }
  return "unknown";
}

std::string_view AutoClearDecisionToString(AutoClearDecision decision) {
  switch (decision) {
    case AutoClearDecision::kNoPlanActive:
      return "no_plan_active";
    case AutoClearDecision::kWaitNotExpired:
      return "wait_not_expired";
    case AutoClearDecision::kClearClipboard:
      return "clear_clipboard";
    case AutoClearDecision::kSkipClipboardChanged:
      return "skip_clipboard_changed";
    case AutoClearDecision::kSkipAlreadyCleared:
      return "skip_already_cleared";
  }
  return "unknown";
}

}  // namespace boring::clipboard_shield
