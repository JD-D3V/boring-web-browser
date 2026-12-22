// Copyright 2026 boring. BSD style license.

#include "components/boring/webstore/webstore_integrity.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(BORING_WEBSTORE_INTEGRITY_STANDALONE) && defined(__has_include)
#if __has_include("third_party/boringssl/src/include/openssl/mem.h") &&  \
    __has_include("third_party/boringssl/src/include/openssl/sha2.h") && \
    __has_include(<openssl/base.h>)
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/sha2.h"
#define BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL 1
#endif
#endif

#if defined(BORING_WEBSTORE_INTEGRITY_REQUIRE_BORINGSSL) && \
    !defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL)
#error "Expected BoringSSL headers (mem.h, sha2.h)"
#endif

#if !defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL) && defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace boring::webstore {

namespace {

constexpr size_t kFileHashChunkBytes = 16 * 1024;
constexpr size_t kMaxJsonDepth = 32;
constexpr char kHexDigits[] = "0123456789abcdef";

// ============================================================================
// Memory Cleansing, Constant-Time Comparison & SHA-256
// ============================================================================

void CleanseMemory(void* ptr, size_t len) {
  if (!ptr || len == 0) {
    return;
  }
#if defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL)
  OPENSSL_cleanse(ptr, len);
#elif defined(_WIN32)
  SecureZeroMemory(ptr, len);
#else
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) {
    p[i] = 0;
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

bool ConstantTimeBytesEqual(const uint8_t* a, const uint8_t* b, size_t len) {
  if (len == 0) {
    return true;
  }
#if defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL)
  return CRYPTO_memcmp(a, b, len) == 0;
#else
  volatile uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
  return diff == 0;
#endif
}

#if !defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL)

constexpr size_t kSha256BlockBytes = 64;

constexpr uint32_t RotateRight32(uint32_t value, uint32_t bits) {
  return (value >> bits) | (value << (32u - bits));
}

constexpr std::array<uint32_t, 64> kSha256K = {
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

struct StandaloneSha256 {
  std::array<uint32_t, 8> state = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };
  std::array<uint8_t, kSha256BlockBytes> block{};
  size_t block_len = 0;
  uint64_t total_bytes = 0;

  ~StandaloneSha256() {
    CleanseMemory(state.data(), state.size() * sizeof(uint32_t));
    CleanseMemory(block.data(), block.size());
    block_len = 0;
    total_bytes = 0;
  }

  void Compress(const uint8_t* chunk) {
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
      const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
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
      const size_t take = std::min(len, kSha256BlockBytes - block_len);
      std::copy_n(data, take, block.data() + block_len);
      block_len += take;
      offset += take;
      if (block_len == kSha256BlockBytes) {
        Compress(block.data());
        block_len = 0;
      }
    }
    while (offset + kSha256BlockBytes <= len) {
      Compress(data + offset);
      offset += kSha256BlockBytes;
    }
    if (offset < len) {
      const size_t rem = len - offset;
      std::copy_n(data + offset, rem, block.data());
      block_len = rem;
    }
  }

  std::array<uint8_t, kSha256DigestBytes> Final() {
    const uint64_t total_bits = total_bytes * 8ULL;
    block[block_len++] = 0x80u;
    if (block_len > 56) {
      std::fill(block.begin() + static_cast<std::ptrdiff_t>(block_len),
                block.end(), static_cast<uint8_t>(0));
      Compress(block.data());
      block_len = 0;
    }
    std::fill(block.begin() + static_cast<std::ptrdiff_t>(block_len),
              block.begin() + 56, static_cast<uint8_t>(0));
    for (size_t i = 0; i < 8; ++i) {
      block[56 + i] =
          static_cast<uint8_t>((total_bits >> (56u - i * 8u)) & 0xFFu);
    }
    Compress(block.data());
    block_len = 0;

    std::array<uint8_t, kSha256DigestBytes> digest{};
    for (size_t i = 0; i < 8; ++i) {
      digest[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xFFu);
      digest[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFFu);
      digest[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFFu);
      digest[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFu);
    }
    return digest;
  }
};

#endif  // !BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL

struct Sha256Stream {
#if defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL)
  SHA256_CTX ctx{};
  Sha256Stream() { SHA256_Init(&ctx); }
  ~Sha256Stream() { CleanseMemory(&ctx, sizeof(ctx)); }
  void Update(const uint8_t* data, size_t len) {
    if (data && len > 0) {
      SHA256_Update(&ctx, data, len);
    }
  }
  std::array<uint8_t, kSha256DigestBytes> Final() {
    std::array<uint8_t, kSha256DigestBytes> out{};
    SHA256_Final(out.data(), &ctx);
    return out;
  }
#else
  StandaloneSha256 ctx;
  void Update(const uint8_t* data, size_t len) { ctx.Update(data, len); }
  std::array<uint8_t, kSha256DigestBytes> Final() { return ctx.Final(); }
#endif
};

// ============================================================================
// ASCII, Hex, Base64 & Path Helpers
// ============================================================================

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiUpper(char c) {
  return c >= 'A' && c <= 'Z';
}

bool IsAsciiLower(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsAsciiAlpha(char c) {
  return IsAsciiUpper(c) || IsAsciiLower(c);
}

bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

char ToAsciiLower(char c) {
  return IsAsciiUpper(c) ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (char c : input) {
    out.push_back(ToAsciiLower(c));
  }
  return out;
}

std::string_view TrimAsciiWhitespace(std::string_view input) {
  while (!input.empty() && IsAsciiWhitespace(input.front())) {
    input.remove_prefix(1);
  }
  while (!input.empty() && IsAsciiWhitespace(input.back())) {
    input.remove_suffix(1);
  }
  return input;
}

int HexNibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

std::string DigestToHex(const std::array<uint8_t, kSha256DigestBytes>& digest) {
  std::string out;
  out.reserve(kSha256HexLength);
  for (uint8_t b : digest) {
    out.push_back(kHexDigits[(b >> 4) & 0x0Fu]);
    out.push_back(kHexDigits[b & 0x0Fu]);
  }
  return out;
}

bool HexToDigest(std::string_view hex,
                 std::array<uint8_t, kSha256DigestBytes>* out) {
  if (!out || hex.size() != kSha256HexLength) {
    return false;
  }
  for (size_t i = 0; i < kSha256DigestBytes; ++i) {
    const int hi = HexNibble(hex[i * 2]);
    const int lo = HexNibble(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    (*out)[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

std::filesystem::path Utf8ToPath(std::string_view utf8) {
  return std::filesystem::path(
      std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()),
                         utf8.size()));
}

int Base64Value(char c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return 26 + (c - 'a');
  }
  if (c >= '0' && c <= '9') {
    return 52 + (c - '0');
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

bool StrictBase64Decode(std::string_view input, std::vector<uint8_t>* out) {
  if (!out || input.empty() || (input.size() % 4u) != 0) {
    return false;
  }
  out->clear();
  out->reserve((input.size() / 4u) * 3u);
  const size_t n = input.size();
  for (size_t i = 0; i < n; i += 4) {
    const char c0 = input[i];
    const char c1 = input[i + 1];
    const char c2 = input[i + 2];
    const char c3 = input[i + 3];
    const int v0 = Base64Value(c0);
    const int v1 = Base64Value(c1);
    if (v0 < 0 || v1 < 0) {
      return false;
    }
    if (c2 == '=' && c3 == '=') {
      if (i + 4 != n || (v1 & 0x0F) != 0) {
        return false;
      }
      out->push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
      return true;
    }
    const int v2 = Base64Value(c2);
    if (v2 < 0) {
      return false;
    }
    if (c3 == '=') {
      if (i + 4 != n || (v2 & 0x03) != 0) {
        return false;
      }
      out->push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
      out->push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
      return true;
    }
    const int v3 = Base64Value(c3);
    if (v3 < 0) {
      return false;
    }
    out->push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
    out->push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
    out->push_back(static_cast<uint8_t>(((v2 & 0x03) << 6) | v3));
  }
  return !out->empty();
}

bool IsSafeRelativeHelperPath(std::string_view rel) {
  if (rel.empty() || rel.size() > 512) {
    return false;
  }
  if (rel.front() == '/' || rel.front() == '\\') {
    return false;
  }
  for (char c : rel) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x1Fu || uc == 0x7Fu || c == '\\' || c == ':') {
      return false;
    }
  }
  size_t pos = 0;
  while (pos <= rel.size()) {
    const size_t slash = rel.find('/', pos);
    const std::string_view seg = (slash == std::string_view::npos)
                                     ? rel.substr(pos)
                                     : rel.substr(pos, slash - pos);
    if (seg.empty() || seg == "." || seg == "..") {
      return false;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    pos = slash + 1;
  }
  return true;
}

// ============================================================================
// Strict Bounded RFC 8259 JSON Parser (Rejects Duplicate Keys)
// ============================================================================

struct JsonValue {
  enum class Type { kNull, kBool, kInt, kDouble, kString, kArray, kObject };
  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  double double_val = 0.0;
  std::string str_val;
  std::vector<JsonValue> array_val;
  std::map<std::string, JsonValue> obj_val;

  const JsonValue* Find(std::string_view key) const {
    if (type != Type::kObject) {
      return nullptr;
    }
    const auto it = obj_val.find(std::string(key));
    return it == obj_val.end() ? nullptr : &it->second;
  }
};

enum class JsonParseStatus {
  kOk = 0,
  kSyntaxError,
  kDuplicateKey,
};

void AppendUtf8Codepoint(uint32_t cp, std::string* out) {
  if (cp <= 0x7Fu) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFu) {
    out->push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0xFFFFu) {
    out->push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0x10FFFFu) {
    out->push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

class StrictJsonParser {
 public:
  explicit StrictJsonParser(std::string_view input) : input_(input) {}

  JsonParseStatus Parse(JsonValue* out) {
    // Standard RFC 8259 JSON forbids BOM; skip pure JSON whitespace only.
    SkipWs();
    const JsonParseStatus st = ParseValue(out, 0);
    if (st != JsonParseStatus::kOk) {
      return st;
    }
    SkipWs();
    if (pos_ != input_.size()) {
      return JsonParseStatus::kSyntaxError;
    }
    return JsonParseStatus::kOk;
  }

  const std::string& duplicate_key() const { return duplicate_key_; }

 private:
  void SkipWs() {
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool ParseHex4(uint16_t* out) {
    if (pos_ + 4 > input_.size()) {
      return false;
    }
    uint16_t val = 0;
    for (size_t i = 0; i < 4; ++i) {
      const int nib = HexNibble(input_[pos_ + i]);
      if (nib < 0) {
        return false;
      }
      val = static_cast<uint16_t>((val << 4) | static_cast<uint16_t>(nib));
    }
    pos_ += 4;
    *out = val;
    return true;
  }

  bool ParseString(std::string* out) {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return false;
    }
    ++pos_;
    out->clear();
    while (pos_ < input_.size()) {
      const char c = input_[pos_++];
      if (c == '"') {
        return true;
      }
      if (static_cast<unsigned char>(c) < 0x20u) {
        return false;
      }
      if (c != '\\') {
        out->push_back(c);
        continue;
      }
      if (pos_ >= input_.size()) {
        return false;
      }
      const char esc = input_[pos_++];
      switch (esc) {
        case '"':
          out->push_back('"');
          break;
        case '\\':
          out->push_back('\\');
          break;
        case '/':
          out->push_back('/');
          break;
        case 'b':
          out->push_back('\b');
          break;
        case 'f':
          out->push_back('\f');
          break;
        case 'n':
          out->push_back('\n');
          break;
        case 'r':
          out->push_back('\r');
          break;
        case 't':
          out->push_back('\t');
          break;
        case 'u': {
          uint16_t code = 0;
          if (!ParseHex4(&code)) {
            return false;
          }
          if (code >= 0xD800u && code <= 0xDBFFu) {
            if (pos_ + 2 > input_.size() || input_[pos_] != '\\' ||
                input_[pos_ + 1] != 'u') {
              return false;
            }
            pos_ += 2;
            uint16_t low = 0;
            if (!ParseHex4(&low) || low < 0xDC00u || low > 0xDFFFu) {
              return false;
            }
            const uint32_t cp =
                0x10000u + ((static_cast<uint32_t>(code - 0xD800u) << 10) |
                            static_cast<uint32_t>(low - 0xDC00u));
            AppendUtf8Codepoint(cp, out);
          } else if (code >= 0xDC00u && code <= 0xDFFFu) {
            return false;
          } else {
            AppendUtf8Codepoint(code, out);
          }
          break;
        }
        default:
          return false;
      }
    }
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    const size_t start = pos_;
    bool negative = false;
    if (pos_ < input_.size() && input_[pos_] == '-') {
      negative = true;
      ++pos_;
    }
    if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
      return false;
    }
    uint64_t int_acc = 0;
    bool int_overflow = false;
    if (input_[pos_] == '0') {
      ++pos_;
      if (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        return false;
      }
    } else {
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        const uint64_t digit = static_cast<uint64_t>(input_[pos_] - '0');
        if (int_acc > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
          int_overflow = true;
        } else {
          int_acc = int_acc * 10ULL + digit;
        }
        ++pos_;
      }
    }

    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
        return false;
      }
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        ++pos_;
      }
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < input_.size() &&
          (input_[pos_] == '+' || input_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= input_.size() || !IsAsciiDigit(input_[pos_])) {
        return false;
      }
      while (pos_ < input_.size() && IsAsciiDigit(input_[pos_])) {
        ++pos_;
      }
    }
    if (pos_ == start) {
      return false;
    }
    if (is_float || int_overflow) {
      out->type = JsonValue::Type::kDouble;
      out->double_val = 0.0;
      return true;
    }
    constexpr uint64_t kMaxI64 =
        static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (!negative) {
      if (int_acc > kMaxI64) {
        out->type = JsonValue::Type::kDouble;
        out->double_val = static_cast<double>(int_acc);
        return true;
      }
      out->type = JsonValue::Type::kInt;
      out->int_val = static_cast<int64_t>(int_acc);
      return true;
    }
    if (int_acc > kMaxI64 + 1ULL) {
      out->type = JsonValue::Type::kDouble;
      out->double_val = -static_cast<double>(int_acc);
      return true;
    }
    out->type = JsonValue::Type::kInt;
    if (int_acc == kMaxI64 + 1ULL) {
      out->int_val = std::numeric_limits<int64_t>::min();
    } else {
      out->int_val = -static_cast<int64_t>(int_acc);
    }
    return true;
  }

  JsonParseStatus ParseArray(JsonValue* out, size_t depth) {
    if (depth >= kMaxJsonDepth) {
      return JsonParseStatus::kSyntaxError;
    }
    ++pos_;  // consume '['
    out->type = JsonValue::Type::kArray;
    out->array_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == ']') {
      ++pos_;
      return JsonParseStatus::kOk;
    }
    while (pos_ < input_.size()) {
      JsonValue elem;
      const JsonParseStatus st = ParseValue(&elem, depth + 1);
      if (st != JsonParseStatus::kOk) {
        return st;
      }
      out->array_val.push_back(std::move(elem));
      SkipWs();
      if (pos_ >= input_.size()) {
        return JsonParseStatus::kSyntaxError;
      }
      if (input_[pos_] == ']') {
        ++pos_;
        return JsonParseStatus::kOk;
      }
      if (input_[pos_] != ',') {
        return JsonParseStatus::kSyntaxError;
      }
      ++pos_;
      SkipWs();
    }
    return JsonParseStatus::kSyntaxError;
  }

  JsonParseStatus ParseObject(JsonValue* out, size_t depth) {
    if (depth >= kMaxJsonDepth) {
      return JsonParseStatus::kSyntaxError;
    }
    ++pos_;  // consume '{'
    out->type = JsonValue::Type::kObject;
    out->obj_val.clear();
    SkipWs();
    if (pos_ < input_.size() && input_[pos_] == '}') {
      ++pos_;
      return JsonParseStatus::kOk;
    }
    while (pos_ < input_.size()) {
      std::string key;
      if (!ParseString(&key) || key.find('\0') != std::string::npos) {
        return JsonParseStatus::kSyntaxError;
      }
      SkipWs();
      if (pos_ >= input_.size() || input_[pos_] != ':') {
        return JsonParseStatus::kSyntaxError;
      }
      ++pos_;
      SkipWs();
      JsonValue val;
      const JsonParseStatus st = ParseValue(&val, depth + 1);
      if (st != JsonParseStatus::kOk) {
        return st;
      }
      auto [it, inserted] = out->obj_val.emplace(key, std::move(val));
      if (!inserted) {
        duplicate_key_ = key;
        return JsonParseStatus::kDuplicateKey;
      }
      SkipWs();
      if (pos_ >= input_.size()) {
        return JsonParseStatus::kSyntaxError;
      }
      if (input_[pos_] == '}') {
        ++pos_;
        return JsonParseStatus::kOk;
      }
      if (input_[pos_] != ',') {
        return JsonParseStatus::kSyntaxError;
      }
      ++pos_;
      SkipWs();
    }
    return JsonParseStatus::kSyntaxError;
  }

  JsonParseStatus ParseValue(JsonValue* out, size_t depth) {
    if (pos_ >= input_.size()) {
      return JsonParseStatus::kSyntaxError;
    }
    const char c = input_[pos_];
    if (c == '{') {
      return ParseObject(out, depth);
    }
    if (c == '[') {
      return ParseArray(out, depth);
    }
    if (c == '"') {
      out->type = JsonValue::Type::kString;
      return ParseString(&out->str_val) ? JsonParseStatus::kOk
                                        : JsonParseStatus::kSyntaxError;
    }
    if (c == 't' && input_.substr(pos_, 4) == "true") {
      pos_ += 4;
      out->type = JsonValue::Type::kBool;
      out->bool_val = true;
      return JsonParseStatus::kOk;
    }
    if (c == 'f' && input_.substr(pos_, 5) == "false") {
      pos_ += 5;
      out->type = JsonValue::Type::kBool;
      out->bool_val = false;
      return JsonParseStatus::kOk;
    }
    if (c == 'n' && input_.substr(pos_, 4) == "null") {
      pos_ += 4;
      out->type = JsonValue::Type::kNull;
      return JsonParseStatus::kOk;
    }
    if (c == '-' || IsAsciiDigit(c)) {
      return ParseNumber(out) ? JsonParseStatus::kOk
                              : JsonParseStatus::kSyntaxError;
    }
    return JsonParseStatus::kSyntaxError;
  }

  std::string_view input_;
  size_t pos_ = 0;
  std::string duplicate_key_;
};

// ============================================================================
// Host Pattern & Permission Classification Helpers
// ============================================================================

bool IsHostPatternString(std::string_view token) {
  const std::string low = ToLowerAscii(token);
  if (low == "<all_urls>") {
    return true;
  }
  return token.find("://") != std::string_view::npos;
}

std::string NormalizeHostPattern(std::string_view raw) {
  const std::string_view trimmed = TrimAsciiWhitespace(raw);
  const std::string low = ToLowerAscii(trimmed);
  if (low == "<all_urls>") {
    return "<all_urls>";
  }
  const size_t sep = trimmed.find("://");
  if (sep == std::string_view::npos) {
    return std::string(trimmed);
  }
  const std::string scheme = ToLowerAscii(trimmed.substr(0, sep));
  const std::string_view rest = trimmed.substr(sep + 3);
  const size_t slash = rest.find('/');
  if (slash == std::string_view::npos) {
    return scheme + "://" + ToLowerAscii(rest);
  }
  const std::string host = ToLowerAscii(rest.substr(0, slash));
  const std::string_view path = rest.substr(slash);
  return scheme + "://" + host + std::string(path);
}

bool IsPublicBroadTldWildcardHost(std::string_view host_lower) {
  // Flags patterns like "*.com", "*.org", "*.net", "*.co.uk", "*.io", "*.gov"
  // that match entire top-level domains across unrelated websites.
  if (!host_lower.starts_with("*.")) {
    return false;
  }
  const std::string_view suffix = host_lower.substr(2);
  if (suffix.empty()) {
    return true;
  }
  // Single-label TLD wildcard (*.com, *.net, *.org, *.io, *.gov, *.edu, etc.)
  if (suffix.find('.') == std::string_view::npos) {
    return true;
  }
  // Common two-label public suffix wildcards (*.co.uk, *.com.au, *.co.jp, etc.)
  static constexpr std::array<std::string_view, 10> kTwoLabelPublicSuffixes = {
      "ac.uk",  "co.jp",  "co.nz",  "co.uk",  "com.au",
      "com.br", "com.cn", "com.mx", "gov.uk", "org.uk",
  };
  for (std::string_view pub : kTwoLabelPublicSuffixes) {
    if (suffix == pub) {
      return true;
    }
  }
  return false;
}

bool IsBroadHostPattern(std::string_view normalized_pattern) {
  if (normalized_pattern == "<all_urls>") {
    return true;
  }
  const size_t sep = normalized_pattern.find("://");
  if (sep == std::string_view::npos) {
    return false;
  }
  const std::string_view scheme = normalized_pattern.substr(0, sep);
  const std::string_view rest = normalized_pattern.substr(sep + 3);
  const size_t slash = rest.find('/');
  const std::string_view authority =
      (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
  // Strip optional port from authority.
  const size_t colon = authority.find(':');
  const std::string_view host =
      (colon == std::string_view::npos) ? authority : authority.substr(0, colon);

  if (scheme == "file" || scheme == "ftp") {
    return true;
  }
  if (host.empty() || host == "*" || host == "*.*") {
    return true;
  }
  if (IsPublicBroadTldWildcardHost(host)) {
    return true;
  }
  return false;
}

bool ContainsEncodedTraversalOrControl(std::string_view path);

bool IsPinnedBundledHostPermission(std::string_view normalized_pattern) {
  // Bundled helper host_permissions must be strictly HTTPS and scoped to
  // clients2.google.com/service/* or clients2.googleusercontent.com/*.
  const size_t sep = normalized_pattern.find("://");
  if (sep == std::string_view::npos) {
    return false;
  }
  const std::string_view scheme = normalized_pattern.substr(0, sep);
  if (scheme != "https") {
    return false;
  }
  const std::string_view rest = normalized_pattern.substr(sep + 3);
  const size_t slash = rest.find('/');
  if (slash == std::string_view::npos) {
    return false;
  }
  const std::string_view authority = rest.substr(0, slash);
  const std::string_view path = rest.substr(slash);
  if (authority.find('@') != std::string_view::npos ||
      authority.find('\\') != std::string_view::npos ||
      path.find('\\') != std::string_view::npos ||
      path.find("..") != std::string_view::npos) {
    return false;
  }
  if (authority == kCwsUpdateHost) {
    return path == "/service/*" || path == "/service/update2/crx" ||
           path == "/service/update2/*";
  }
  if (authority == kCwsDownloadHost) {
    return path.size() >= 2 && path.front() == '/' &&
           !ContainsEncodedTraversalOrControl(path);
  }
  return false;
}

bool IsAllowedBundledHelperPermission(std::string_view perm) {
  static constexpr std::array<std::string_view, 5> kAllowed = {
      "alarms", "contextMenus", "downloads", "management", "storage",
  };
  for (std::string_view allowed : kAllowed) {
    if (perm == allowed) {
      return true;
    }
  }
  return false;
}

bool IsSensitiveApiPermissionForBundledOptional(std::string_view perm) {
  static constexpr std::array<std::string_view, 17> kBlocked = {
      "browsingData",  "clipboardRead",      "clipboardWrite",
      "cookies",       "debugger",           "desktopCapture",
      "history",       "management",         "nativeMessaging",
      "privacy",       "proxy",              "scripting",
      "tabCapture",    "tabs",               "userScripts",
      "webRequest",    "webRequestBlocking",
  };
  for (std::string_view item : kBlocked) {
    if (perm == item) {
      return true;
    }
  }
  return false;
}

bool IsHttpsNonBroadStoreMatch(std::string_view raw_pattern) {
  const std::string norm = NormalizeHostPattern(raw_pattern);
  const std::string_view norm_view(norm);
  if (IsBroadHostPattern(norm_view)) {
    return false;
  }
  const size_t sep = norm_view.find("://");
  if (sep == std::string_view::npos) {
    return false;
  }
  const std::string_view scheme = norm_view.substr(0, sep);
  if (scheme != "https") {
    return false;
  }
  const std::string_view rest = norm_view.substr(sep + 3);
  const size_t slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0) {
    return false;
  }
  const std::string_view host = rest.substr(0, slash);
  if (host.find('@') != std::string_view::npos ||
      host.find('*') != std::string_view::npos ||
      host.find(':') != std::string_view::npos ||
      host.find('\\') != std::string_view::npos) {
    return false;
  }
  return true;
}

// ============================================================================
// URL Validation Helpers
// ============================================================================

bool ContainsEncodedTraversalOrControl(std::string_view path) {
  // Check raw segments and percent-encoded variants (single and double encoded)
  // for path traversal, backslashes, or control characters.
  for (size_t i = 0; i < path.size(); ++i) {
    if (path[i] == '%') {
      if (i + 2 >= path.size()) {
        return true;
      }
      const int hi = HexNibble(path[i + 1]);
      const int lo = HexNibble(path[i + 2]);
      if (hi < 0 || lo < 0) {
        return true;
      }
      const uint8_t decoded = static_cast<uint8_t>((hi << 4) | lo);
      if (decoded <= 0x1Fu || decoded == 0x7Fu || decoded == '.' ||
          decoded == '/' || decoded == '\\') {
        return true;
      }
      // Reject double-encoded traversal (%252e, %252f, %255c, %2500).
      if (decoded == '%' && i + 4 < path.size()) {
        const int hi2 = HexNibble(path[i + 3]);
        const int lo2 = HexNibble(path[i + 4]);
        if (hi2 >= 0 && lo2 >= 0) {
          const uint8_t decoded2 = static_cast<uint8_t>((hi2 << 4) | lo2);
          if (decoded2 <= 0x1Fu || decoded2 == 0x7Fu || decoded2 == '.' ||
              decoded2 == '/' || decoded2 == '\\') {
            return true;
          }
        }
      }
      i += 2;
    }
  }

  // Reject consecutive slashes `//` and `.` or `..` segments.
  if (path.find("//") != std::string_view::npos) {
    return true;
  }
  size_t pos = 1;  // path[0] is '/'
  while (pos <= path.size()) {
    const size_t slash = path.find('/', pos);
    const std::string_view seg = (slash == std::string_view::npos)
                                     ? path.substr(pos)
                                     : path.substr(pos, slash - pos);
    if (seg == "." || seg == "..") {
      return true;
    }
    if (slash == std::string_view::npos) {
      break;
    }
    pos = slash + 1;
  }
  return false;
}

bool PercentDecodeOnce(std::string_view input, std::string* out) {
  out->clear();
  out->reserve(input.size());
  for (size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '%') {
      if (i + 2 >= input.size()) {
        return false;
      }
      const int hi = HexNibble(input[i + 1]);
      const int lo = HexNibble(input[i + 2]);
      if (hi < 0 || lo < 0) {
        return false;
      }
      const uint8_t b = static_cast<uint8_t>((hi << 4) | lo);
      if (b == 0x00u || b == '\r' || b == '\n') {
        return false;
      }
      out->push_back(static_cast<char>(b));
      i += 2;
    } else {
      out->push_back(input[i]);
    }
  }
  return true;
}

bool QueryValueHasDisallowedRemoteUrl(std::string_view decoded_val) {
  const std::string low = ToLowerAscii(TrimAsciiWhitespace(decoded_val));
  if (low.starts_with("//") || low.starts_with("http://") ||
      low.starts_with("ftp://") || low.starts_with("file://") ||
      low.starts_with("javascript:") || low.starts_with("data:")) {
    return true;
  }
  if (!low.starts_with("https://")) {
    return false;
  }
  // Check authority of embedded https:// URL without recursion.
  const std::string_view after = std::string_view(low).substr(8);
  const size_t slash = after.find('/');
  const size_t q = after.find('?');
  const size_t end = std::min(slash, q);
  const std::string_view auth =
      (end == std::string_view::npos) ? after : after.substr(0, end);
  if (auth.empty() || auth.find('@') != std::string_view::npos ||
      auth.find('\\') != std::string_view::npos) {
    return true;
  }
  std::string_view host = auth;
  const size_t colon = auth.find(':');
  if (colon != std::string_view::npos) {
    host = auth.substr(0, colon);
    if (auth.substr(colon + 1) != "443") {
      return true;
    }
  }
  return host != kCwsUpdateHost && host != kCwsDownloadHost;
}

bool ExtractIdsFromUpdateQuery(std::string_view query,
                               std::vector<std::string>* out_ids,
                               bool* out_has_disallowed_redirect_param,
                               bool* out_malformed_escape) {
  out_ids->clear();
  *out_has_disallowed_redirect_param = false;
  *out_malformed_escape = false;

  size_t pos = 0;
  while (pos < query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view pair = (amp == std::string_view::npos)
                                      ? query.substr(pos)
                                      : query.substr(pos, amp - pos);
    const size_t eq = pair.find('=');
    const std::string_view raw_key =
        (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
    const std::string_view raw_val =
        (eq == std::string_view::npos) ? std::string_view() : pair.substr(eq + 1);

    std::string decoded_val;
    if (!PercentDecodeOnce(raw_val, &decoded_val)) {
      *out_malformed_escape = true;
      return false;
    }
    std::string double_decoded_val;
    const bool double_ok = PercentDecodeOnce(decoded_val, &double_decoded_val);

    const std::string key_low = ToLowerAscii(raw_key);
    if (QueryValueHasDisallowedRemoteUrl(decoded_val) ||
        (double_ok && QueryValueHasDisallowedRemoteUrl(double_decoded_val))) {
      *out_has_disallowed_redirect_param = true;
      return false;
    }

    if (key_low == "id" && !decoded_val.empty()) {
      out_ids->push_back(decoded_val);
    } else if (key_low == "x") {
      // CWS x= parameter carries sub-pairs like "id=<32chars>&installsource=..."
      size_t sub_pos = 0;
      while (sub_pos < decoded_val.size()) {
        const size_t sub_amp = decoded_val.find('&', sub_pos);
        const std::string_view sub_pair =
            (sub_amp == std::string_view::npos)
                ? std::string_view(decoded_val).substr(sub_pos)
                : std::string_view(decoded_val).substr(sub_pos, sub_amp - sub_pos);
        const size_t sub_eq = sub_pair.find('=');
        if (sub_eq != std::string_view::npos) {
          const std::string sub_key = ToLowerAscii(sub_pair.substr(0, sub_eq));
          const std::string_view sub_val = sub_pair.substr(sub_eq + 1);
          if (sub_key == "id") {
            out_ids->emplace_back(sub_val);
          } else {
            std::string sub_decoded;
            if (!PercentDecodeOnce(sub_val, &sub_decoded)) {
              *out_malformed_escape = true;
              return false;
            }
            if (QueryValueHasDisallowedRemoteUrl(sub_val) ||
                QueryValueHasDisallowedRemoteUrl(sub_decoded)) {
              *out_has_disallowed_redirect_param = true;
              return false;
            }
          }
        }
        if (sub_amp == std::string_view::npos) {
          break;
        }
        sub_pos = sub_amp + 1;
      }
    }

    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }
  return true;
}

UpdateValidationReason MapPrimaryUrlReason(UpdateUrlReason r) {
  switch (r) {
    case UpdateUrlReason::kOk:
      return UpdateValidationReason::kAllowed;
    case UpdateUrlReason::kInsecureScheme:
    case UpdateUrlReason::kUnsupportedScheme:
      return UpdateValidationReason::kInsecureUpdateScheme;
    case UpdateUrlReason::kEmbeddedCredentials:
      return UpdateValidationReason::kEmbeddedCredentials;
    case UpdateUrlReason::kPathTraversal:
      return UpdateValidationReason::kPathTraversal;
    case UpdateUrlReason::kDisallowedHost:
    case UpdateUrlReason::kDisallowedQueryRedirect:
      return UpdateValidationReason::kDisallowedUpdateHost;
    case UpdateUrlReason::kDisallowedPort:
      return UpdateValidationReason::kDisallowedUpdatePort;
    case UpdateUrlReason::kDisallowedPath:
      return UpdateValidationReason::kDisallowedUpdatePath;
    case UpdateUrlReason::kExtensionIdMismatchInUrl:
      return UpdateValidationReason::kExtensionIdMismatchInUrl;
    case UpdateUrlReason::kEmptyOrTooLong:
    case UpdateUrlReason::kControlOrWhitespaceChar:
    case UpdateUrlReason::kMalformedUrl:
    case UpdateUrlReason::kBackslashNotAllowed:
    case UpdateUrlReason::kFragmentNotAllowed:
      return UpdateValidationReason::kMalformedUpdateUrl;
  }
  return UpdateValidationReason::kMalformedUpdateUrl;
}

// ============================================================================
// High-Risk Permission Metadata Table (Zero Em Dashes)
// ============================================================================

struct HighRiskApiSpec {
  std::string_view name;
  PermissionRiskLevel risk;
  std::string_view warning;
};

constexpr std::array<HighRiskApiSpec, 18> kHighRiskApiPermissions = {{
    {"debugger", PermissionRiskLevel::kCritical,
     "Can inspect, pause, and modify every open page and its network traffic "
     "using browser developer tools."},
    {"nativeMessaging", PermissionRiskLevel::kCritical,
     "Can launch and exchange data with native programs installed outside the "
     "browser."},
    {"proxy", PermissionRiskLevel::kCritical,
     "Can reroute all of your browser network traffic through a server "
     "controlled by the extension."},
    {"management", PermissionRiskLevel::kCritical,
     "Can view, turn off, or uninstall your other browser extensions."},
    {"privacy", PermissionRiskLevel::kCritical,
     "Can change browser privacy and security settings such as tracking "
     "protection and safe browsing."},
    {"webRequestBlocking", PermissionRiskLevel::kCritical,
     "Can intercept, block, and alter all network requests before pages finish "
     "loading."},
    {"userScripts", PermissionRiskLevel::kCritical,
     "Can inject arbitrary custom scripts into websites you visit."},
    {"cookies", PermissionRiskLevel::kHigh,
     "Can read and change website cookies, including active sign-in sessions."},
    {"webRequest", PermissionRiskLevel::kHigh,
     "Can observe every network request your browser sends, including "
     "addresses and headers."},
    {"clipboardRead", PermissionRiskLevel::kHigh,
     "Can read text and data you copy to your clipboard, such as passwords or "
     "verification codes."},
    {"clipboardWrite", PermissionRiskLevel::kHigh,
     "Can overwrite what you copy to your clipboard, such as payment addresses "
     "or links."},
    {"downloads", PermissionRiskLevel::kHigh,
     "Can start, read, and manage files downloaded by your browser."},
    {"history", PermissionRiskLevel::kHigh,
     "Can read and modify your browsing history across visited websites."},
    {"tabs", PermissionRiskLevel::kHigh,
     "Can see the web addresses and titles of all your open browser tabs."},
    {"desktopCapture", PermissionRiskLevel::kHigh,
     "Can capture images or video of your screen, windows, or browser tabs."},
    {"tabCapture", PermissionRiskLevel::kHigh,
     "Can record audio and video from your open browser tabs."},
    {"browsingData", PermissionRiskLevel::kHigh,
     "Can erase browser cookies, cache, history, and saved site storage."},
    {"contentSettings", PermissionRiskLevel::kHigh,
     "Can change per-site permissions such as JavaScript, camera, microphone, "
     "and pop-ups."},
}};

const HighRiskApiSpec* FindHighRiskApiSpec(std::string_view perm) {
  for (const HighRiskApiSpec& spec : kHighRiskApiPermissions) {
    if (spec.name == perm) {
      return &spec;
    }
  }
  return nullptr;
}

std::string DescribeBroadHostWarning(std::string_view normalized_pattern) {
  if (normalized_pattern == "<all_urls>") {
    return "Can read and change your data on every website and local file the "
           "browser opens.";
  }
  if (normalized_pattern.starts_with("file://")) {
    return "Can read files stored locally on your computer.";
  }
  if (normalized_pattern.starts_with("http://*")) {
    return "Can read and change your data on every unencrypted HTTP website "
           "you visit.";
  }
  if (normalized_pattern.starts_with("https://*")) {
    return "Can read and change your data on every HTTPS website you visit.";
  }
  return "Can read and change your data across all matching websites you "
         "visit.";
}

bool OldHostsAlreadyCoverPattern(const std::set<std::string>& old_hosts,
                                 std::string_view new_norm_pattern) {
  if (old_hosts.contains(std::string(new_norm_pattern))) {
    return true;
  }
  // `<all_urls>` already grants all HTTP, HTTPS, FTP, and file schemes.
  if (old_hosts.contains("<all_urls>")) {
    return true;
  }
  // `*://*/*` already covers HTTP and HTTPS wildcards, but NOT `<all_urls>` or
  // `file:///*`.
  if (old_hosts.contains("*://*/*") &&
      (new_norm_pattern == "http://*/*" || new_norm_pattern == "https://*/*")) {
    return true;
  }
  return false;
}

std::string SanitizeDisplayLabel(std::string_view raw) {
  std::string out;
  out.reserve(std::min<size_t>(raw.size(), 128));
  size_t i = 0;
  while (i < raw.size() && out.size() < 128) {
    // Replace UTF-8 em dash (E2 80 94) with an ASCII hyphen separator.
    if (i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i]) == 0xE2u &&
        static_cast<unsigned char>(raw[i + 1]) == 0x80u &&
        static_cast<unsigned char>(raw[i + 2]) == 0x94u) {
      out.append(" - ");
      i += 3;
      continue;
    }
    const unsigned char uc = static_cast<unsigned char>(raw[i]);
    if (uc < 0x20u || uc == 0x7Fu) {
      out.push_back(' ');
    } else {
      out.push_back(raw[i]);
    }
    ++i;
  }
  return std::string(TrimAsciiWhitespace(out));
}

// Deterministic FNV-1a 64-bit hash for reproducible optional backoff jitter.
uint64_t Fnv1a64(std::string_view seed, uint32_t failures, int64_t ts) {
  uint64_t h = 14695981039346656037ULL;
  auto mix_byte = [&h](uint8_t b) {
    h ^= static_cast<uint64_t>(b);
    h *= 1099511628211ULL;
  };
  for (char c : seed) {
    mix_byte(static_cast<uint8_t>(c));
  }
  for (int i = 0; i < 4; ++i) {
    mix_byte(static_cast<uint8_t>((failures >> (i * 8)) & 0xFFu));
  }
  const uint64_t uts = static_cast<uint64_t>(ts);
  for (int i = 0; i < 8; ++i) {
    mix_byte(static_cast<uint8_t>((uts >> (i * 8)) & 0xFFu));
  }
  return h;
}

}  // namespace

// ============================================================================
// Public Crypto & File Integrity Functions
// ============================================================================

bool IsValidSha256Hex(std::string_view hex) {
  if (hex.size() != kSha256HexLength) {
    return false;
  }
  for (char c : hex) {
    if (HexNibble(c) < 0) {
      return false;
    }
  }
  return true;
}

bool ConstantTimeEquals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  return ConstantTimeBytesEqual(reinterpret_cast<const uint8_t*>(a.data()),
                                reinterpret_cast<const uint8_t*>(b.data()),
                                a.size());
}

std::array<uint8_t, kSha256DigestBytes> ComputeSha256(
    std::span<const uint8_t> data) {
  std::array<uint8_t, kSha256DigestBytes> digest{};
#if defined(BORING_WEBSTORE_INTEGRITY_HAS_BORINGSSL)
  const uint8_t empty = 0;
  SHA256(data.empty() ? &empty : data.data(), data.size(), digest.data());
#else
  StandaloneSha256 hasher;
  if (!data.empty()) {
    hasher.Update(data.data(), data.size());
  }
  digest = hasher.Final();
#endif
  return digest;
}

std::string ComputeSha256Hex(std::string_view data) {
  const std::span<const uint8_t> bytes(
      reinterpret_cast<const uint8_t*>(data.data()), data.size());
  return DigestToHex(ComputeSha256(bytes));
}

FileIntegrityResult VerifyBytesSha256(std::string_view content,
                                      std::string_view expected_sha256_hex) {
  FileIntegrityResult result;
  std::array<uint8_t, kSha256DigestBytes> expected_digest{};
  if (!HexToDigest(expected_sha256_hex, &expected_digest)) {
    result.status = FileVerifyStatus::kInvalidExpectedHash;
    result.detail = "Expected SHA-256 hash must be 64 hexadecimal characters.";
    return result;
  }

  const std::span<const uint8_t> bytes(
      reinterpret_cast<const uint8_t*>(content.data()), content.size());
  const std::array<uint8_t, kSha256DigestBytes> actual_digest =
      ComputeSha256(bytes);
  result.actual_sha256_hex = DigestToHex(actual_digest);
  result.bytes_read = static_cast<uint64_t>(content.size());

  if (ConstantTimeBytesEqual(actual_digest.data(), expected_digest.data(),
                             kSha256DigestBytes)) {
    result.status = FileVerifyStatus::kOk;
    result.ok = true;
    result.detail = "SHA-256 digest matches expected value.";
  } else {
    result.status = FileVerifyStatus::kHashMismatch;
    result.ok = false;
    result.detail = "SHA-256 digest does not match expected value.";
  }
  return result;
}

FileIntegrityResult VerifyFileSha256(const std::string& file_path,
                                     std::string_view expected_sha256_hex,
                                     uint64_t max_bytes) {
  FileIntegrityResult result;
  std::array<uint8_t, kSha256DigestBytes> expected_digest{};
  if (!HexToDigest(expected_sha256_hex, &expected_digest)) {
    result.status = FileVerifyStatus::kInvalidExpectedHash;
    result.detail = "Expected SHA-256 hash must be 64 hexadecimal characters.";
    return result;
  }
  if (file_path.empty() || file_path.find('\0') != std::string::npos) {
    result.status = FileVerifyStatus::kInvalidPath;
    result.detail = "File path is empty or contains a NUL byte.";
    return result;
  }

  const std::filesystem::path fs_path = Utf8ToPath(file_path);
  std::error_code ec;
  const std::filesystem::file_status st =
      std::filesystem::symlink_status(fs_path, ec);
  if (ec || st.type() == std::filesystem::file_type::not_found) {
    result.status = FileVerifyStatus::kOpenFailed;
    result.detail = "Helper file could not be found.";
    return result;
  }
  if (std::filesystem::is_symlink(st) || !std::filesystem::is_regular_file(st)) {
    result.status = FileVerifyStatus::kInvalidPath;
    result.detail = "Helper file must be a regular file, not a symlink or directory.";
    return result;
  }

  const uintmax_t reported_size = std::filesystem::file_size(fs_path, ec);
  if (ec) {
    result.status = FileVerifyStatus::kOpenFailed;
    result.detail = "Helper file size could not be queried.";
    return result;
  }
  if (reported_size > max_bytes) {
    result.status = FileVerifyStatus::kFileTooLarge;
    result.detail = "Helper file exceeds maximum allowed size.";
    return result;
  }

  std::ifstream stream(fs_path, std::ios::binary);
  if (!stream.is_open()) {
    result.status = FileVerifyStatus::kOpenFailed;
    result.detail = "Helper file could not be opened for reading.";
    return result;
  }

  Sha256Stream hasher;
  std::array<char, kFileHashChunkBytes> buf{};
  uint64_t total_read = 0;

  while (true) {
    stream.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    const std::streamsize got = stream.gcount();
    if (got > 0) {
      const uint64_t ugot = static_cast<uint64_t>(got);
      if (ugot > max_bytes || total_read > max_bytes - ugot) {
        result.status = FileVerifyStatus::kFileTooLarge;
        result.bytes_read = total_read;
        result.detail = "Helper file grew past maximum allowed size while reading.";
        return result;
      }
      hasher.Update(reinterpret_cast<const uint8_t*>(buf.data()),
                    static_cast<size_t>(got));
      total_read += ugot;
    }
    if (stream.eof()) {
      break;
    }
    if (stream.bad() || (stream.fail() && !stream.eof())) {
      result.status = FileVerifyStatus::kReadFailed;
      result.bytes_read = total_read;
      result.detail = "Read error while hashing helper file.";
      return result;
    }
  }

  const std::array<uint8_t, kSha256DigestBytes> actual_digest = hasher.Final();
  result.actual_sha256_hex = DigestToHex(actual_digest);
  result.bytes_read = total_read;

  if (ConstantTimeBytesEqual(actual_digest.data(), expected_digest.data(),
                             kSha256DigestBytes)) {
    result.status = FileVerifyStatus::kOk;
    result.ok = true;
    result.detail = "Helper file SHA-256 digest matches expected value.";
  } else {
    result.status = FileVerifyStatus::kHashMismatch;
    result.ok = false;
    result.detail = "Helper file SHA-256 digest does not match expected value.";
  }
  return result;
}

// ============================================================================
// Bundled Helper Integrity & Manifest Audit
// ============================================================================

std::optional<int> ExtractBundledUpdateIntervalMinutes(
    std::string_view util_js_source) {
  if (util_js_source.empty() ||
      util_js_source.size() > static_cast<size_t>(kMaxBundledHelperFileBytes)) {
    return std::nullopt;
  }

  constexpr std::string_view kKey = "update_period_in_minutes";
  std::optional<int> min_found;
  size_t i = 0;
  const size_t n = util_js_source.size();

  while (i < n) {
    const char c = util_js_source[i];
    // Skip single-line comments.
    if (c == '/' && i + 1 < n && util_js_source[i + 1] == '/') {
      i += 2;
      while (i < n && util_js_source[i] != '\n') {
        ++i;
      }
      continue;
    }
    // Skip block comments.
    if (c == '/' && i + 1 < n && util_js_source[i + 1] == '*') {
      i += 2;
      while (i + 1 < n &&
             !(util_js_source[i] == '*' && util_js_source[i + 1] == '/')) {
        ++i;
      }
      i = (i + 1 < n) ? (i + 2) : n;
      continue;
    }
    // Skip quoted string literals. Single and double-quoted JS strings cannot
    // cross an unescaped newline, so stopping at '\n' prevents a quote inside
    // a regex literal from swallowing subsequent lines.
    if (c == '"' || c == '\'' || c == '`') {
      const char quote = c;
      ++i;
      while (i < n) {
        if (util_js_source[i] == '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (util_js_source[i] == quote) {
          ++i;
          break;
        }
        if (quote != '`' && util_js_source[i] == '\n') {
          ++i;
          break;
        }
        ++i;
      }
      continue;
    }

    // Match identifier token `update_period_in_minutes` followed by `: <int>`.
    const bool at_ident_boundary =
        (i == 0) || !(IsAsciiAlnum(util_js_source[i - 1]) ||
                      util_js_source[i - 1] == '_' ||
                      util_js_source[i - 1] == '$');
    if (at_ident_boundary && i + kKey.size() <= n &&
        util_js_source.substr(i, kKey.size()) == kKey) {
      size_t j = i + kKey.size();
      const bool end_boundary =
          (j == n) || !(IsAsciiAlnum(util_js_source[j]) ||
                        util_js_source[j] == '_' || util_js_source[j] == '$');
      if (end_boundary) {
        while (j < n && IsAsciiWhitespace(util_js_source[j])) {
          ++j;
        }
        if (j < n && util_js_source[j] == ':') {
          ++j;
          while (j < n && IsAsciiWhitespace(util_js_source[j])) {
            ++j;
          }
          bool negative = false;
          if (j < n && util_js_source[j] == '-') {
            negative = true;
            ++j;
          }
          if (j >= n || !IsAsciiDigit(util_js_source[j])) {
            return std::nullopt;
          }
          int64_t val = 0;
          while (j < n && IsAsciiDigit(util_js_source[j])) {
            const int64_t d = static_cast<int64_t>(util_js_source[j] - '0');
            if (val > (std::numeric_limits<int>::max() - d) / 10) {
              return std::nullopt;
            }
            val = val * 10 + d;
            ++j;
          }
          if (j < n && (IsAsciiAlpha(util_js_source[j]) ||
                        util_js_source[j] == '.' || util_js_source[j] == '_')) {
            return std::nullopt;
          }
          const int signed_val = negative ? -static_cast<int>(val)
                                          : static_cast<int>(val);
          if (!min_found.has_value() || signed_val < *min_found) {
            min_found = signed_val;
          }
          i = j;
          continue;
        }
      }
    }
    ++i;
  }

  return min_found;
}

BundledHelperAuditResult AuditBundledHelperManifest(
    const BundledHelperAuditInput& input,
    const BundledHelperAuditOptions& options) {
  BundledHelperAuditResult result;

  auto add_finding = [&result](BundledAuditFindingCode code,
                               std::string field,
                               std::string detail) {
    result.findings.push_back(
        BundledAuditFinding{code, std::move(field), std::move(detail)});
  };

  if (input.manifest_json.empty()) {
    add_finding(BundledAuditFindingCode::kManifestParseError, "manifest.json",
                "Bundled helper manifest is empty.");
    result.summary = "Bundled helper manifest audit failed: manifest is empty.";
    return result;
  }
  if (input.manifest_json.size() > kMaxBundledManifestBytes) {
    add_finding(BundledAuditFindingCode::kManifestTooLarge, "manifest.json",
                "Bundled helper manifest exceeds 256 KiB limit.");
    result.summary =
        "Bundled helper manifest audit failed: manifest exceeds size limit.";
    return result;
  }

  StrictJsonParser parser(input.manifest_json);
  JsonValue root;
  const JsonParseStatus parse_status = parser.Parse(&root);
  if (parse_status == JsonParseStatus::kDuplicateKey) {
    add_finding(BundledAuditFindingCode::kDuplicateJsonKey,
                parser.duplicate_key(),
                "Manifest contains a duplicate JSON key, which is rejected.");
    result.summary =
        "Bundled helper manifest audit failed: duplicate JSON key detected.";
    return result;
  }
  if (parse_status != JsonParseStatus::kOk) {
    add_finding(BundledAuditFindingCode::kManifestParseError, "manifest.json",
                "Bundled helper manifest is not valid JSON.");
    result.summary = "Bundled helper manifest audit failed: invalid JSON.";
    return result;
  }
  if (root.type != JsonValue::Type::kObject) {
    add_finding(BundledAuditFindingCode::kManifestNotObject, "manifest.json",
                "Bundled helper manifest root must be a JSON object.");
    result.summary =
        "Bundled helper manifest audit failed: root is not an object.";
    return result;
  }

  // 1. manifest_version must be 3.
  const JsonValue* mv = root.Find("manifest_version");
  if (!mv || mv->type != JsonValue::Type::kInt || mv->int_val != 3) {
    add_finding(BundledAuditFindingCode::kInvalidManifestVersion,
                "manifest_version",
                "Bundled helper must use manifest_version 3.");
  }

  // 2. Strictly NO update_url (case-insensitive check across decoded keys).
  for (const auto& [key, val] : root.obj_val) {
    const std::string low_key = ToLowerAscii(key);
    if (low_key == "update_url" || low_key == "updateurl") {
      add_finding(BundledAuditFindingCode::kUpdateUrlPresent, key,
                  "Bundled helper manifest must not declare update_url because "
                  "only browser releases may update it.");
    }
  }

  // 3. Expected version must match pinned version from
  // chromium_web_store_version.h.
  const JsonValue* ver = root.Find("version");
  if (!ver || ver->type != JsonValue::Type::kString || ver->str_val.empty()) {
    add_finding(BundledAuditFindingCode::kVersionMissingOrMismatch, "version",
                "Bundled helper manifest is missing a string version field.");
  } else {
    result.observed_version = ver->str_val;
    if (ver->str_val != options.expected_version) {
      add_finding(BundledAuditFindingCode::kVersionMissingOrMismatch, "version",
                  "Bundled helper version '" + ver->str_val +
                      "' does not match expected '" + options.expected_version +
                      "'.");
    }
  }

  // 4. Manifest "key" and cryptographically derived extension ID binding.
  if (options.verify_key_and_id) {
    const JsonValue* key_val = root.Find("key");
    if (!key_val || key_val->type != JsonValue::Type::kString ||
        key_val->str_val.empty()) {
      add_finding(BundledAuditFindingCode::kPublicKeyMissingOrMismatch, "key",
                  "Bundled helper manifest is missing its pinned public key.");
    } else {
      if (!ConstantTimeEquals(key_val->str_val, options.expected_public_key)) {
        add_finding(BundledAuditFindingCode::kPublicKeyMissingOrMismatch, "key",
                    "Bundled helper public key does not match the pinned key.");
      }
      result.derived_extension_id =
          DeriveExtensionIdFromPublicKey(key_val->str_val);
      if (result.derived_extension_id.empty() ||
          result.derived_extension_id != options.expected_extension_id) {
        add_finding(BundledAuditFindingCode::kDerivedExtensionIdMismatch, "key",
                    "Extension ID derived from manifest key does not match "
                    "pinned bundled helper ID.");
      }
    }
  }

  // 5. Pinned minimum update check interval (>= 5 hours = 300 minutes).
  const int min_interval = std::max(1, options.min_check_interval_minutes);
  bool interval_observed = false;

  const JsonValue* manifest_interval = root.Find("update_period_in_minutes");
  if (manifest_interval) {
    if (manifest_interval->type != JsonValue::Type::kInt ||
        manifest_interval->int_val < static_cast<int64_t>(min_interval)) {
      add_finding(BundledAuditFindingCode::kCheckIntervalTooFrequent,
                  "update_period_in_minutes",
                  "Manifest update_period_in_minutes is below the 5-hour "
                  "(300-minute) minimum.");
    } else {
      interval_observed = true;
      result.observed_check_interval_minutes =
          static_cast<int>(manifest_interval->int_val);
    }
  }

  if (input.check_interval_minutes.has_value()) {
    interval_observed = true;
    const int observed = *input.check_interval_minutes;
    if (!result.observed_check_interval_minutes.has_value() ||
        observed < *result.observed_check_interval_minutes) {
      result.observed_check_interval_minutes = observed;
    }
    if (observed < min_interval) {
      add_finding(BundledAuditFindingCode::kCheckIntervalTooFrequent,
                  "check_interval_minutes",
                  "Bundled helper update check interval (" +
                      std::to_string(observed) +
                      " minutes) is below the pinned minimum of " +
                      std::to_string(min_interval) + " minutes.");
    }
  }

  if (!input.util_js_source.empty()) {
    const std::optional<int> js_interval =
        ExtractBundledUpdateIntervalMinutes(input.util_js_source);
    if (!js_interval.has_value()) {
      add_finding(BundledAuditFindingCode::kCheckIntervalMissing,
                  "scripts/util.js",
                  "Could not parse update_period_in_minutes from bundled "
                  "helper scripts/util.js.");
    } else {
      interval_observed = true;
      if (!result.observed_check_interval_minutes.has_value() ||
          *js_interval < *result.observed_check_interval_minutes) {
        result.observed_check_interval_minutes = *js_interval;
      }
      if (*js_interval < min_interval) {
        add_finding(BundledAuditFindingCode::kCheckIntervalTooFrequent,
                    "scripts/util.js",
                    "Bundled helper scripts/util.js check interval (" +
                        std::to_string(*js_interval) +
                        " minutes) is below the pinned minimum of " +
                        std::to_string(min_interval) + " minutes.");
      }
    }
  }

  if (options.require_check_interval && !interval_observed) {
    add_finding(BundledAuditFindingCode::kCheckIntervalMissing,
                "update_period_in_minutes",
                "No update check interval was supplied to verify the 5-hour "
                "(300-minute) minimum.");
  }

  // 6. Required permissions allowlist (no nativeMessaging, debugger, cookies,
  // webRequest, broad host patterns, etc.).
  const JsonValue* perms = root.Find("permissions");
  if (perms) {
    if (perms->type != JsonValue::Type::kArray) {
      add_finding(BundledAuditFindingCode::kUnexpectedPermission, "permissions",
                  "Manifest permissions field must be a JSON array.");
    } else {
      for (const JsonValue& item : perms->array_val) {
        if (item.type != JsonValue::Type::kString) {
          add_finding(BundledAuditFindingCode::kUnexpectedPermission,
                      "permissions",
                      "Manifest permissions entries must be strings.");
          continue;
        }
        const std::string_view token = TrimAsciiWhitespace(item.str_val);
        if (IsHostPatternString(token)) {
          const std::string norm = NormalizeHostPattern(token);
          if (IsBroadHostPattern(norm)) {
            add_finding(BundledAuditFindingCode::kBroadHostPermission,
                        "permissions",
                        "Bundled helper must not request broad host permission "
                        "'" +
                            norm + "'.");
          } else {
            add_finding(BundledAuditFindingCode::kUnexpectedHostPermission,
                        "permissions",
                        "Unexpected host pattern '" + norm +
                            "' inside permissions array.");
          }
          continue;
        }
        if (!IsAllowedBundledHelperPermission(token)) {
          add_finding(BundledAuditFindingCode::kUnexpectedPermission,
                      "permissions",
                      "Bundled helper requests unexpected permission '" +
                          std::string(token) + "'.");
        }
      }
    }
  }

  // 7. Optional API permissions must never smuggle native/debugger/privileged
  // capabilities.
  const JsonValue* opt_perms = root.Find("optional_permissions");
  if (opt_perms) {
    if (opt_perms->type != JsonValue::Type::kArray) {
      add_finding(BundledAuditFindingCode::kUnexpectedPermission,
                  "optional_permissions",
                  "Manifest optional_permissions field must be a JSON array.");
    } else {
      for (const JsonValue& item : opt_perms->array_val) {
        if (item.type != JsonValue::Type::kString) {
          add_finding(BundledAuditFindingCode::kUnexpectedPermission,
                      "optional_permissions",
                      "Manifest optional_permissions entries must be strings.");
          continue;
        }
        const std::string_view token = TrimAsciiWhitespace(item.str_val);
        if (IsHostPatternString(token)) {
          const std::string norm = NormalizeHostPattern(token);
          if (IsBroadHostPattern(norm)) {
            add_finding(BundledAuditFindingCode::kBroadHostPermission,
                        "optional_permissions",
                        "Broad host pattern '" + norm +
                            "' must not appear in optional_permissions.");
          }
          continue;
        }
        if (IsSensitiveApiPermissionForBundledOptional(token)) {
          add_finding(BundledAuditFindingCode::kUnexpectedPermission,
                      "optional_permissions",
                      "Bundled helper must not request privileged optional "
                      "permission '" +
                          std::string(token) + "'.");
        }
      }
    }
  }

  // 8. Required host_permissions must never be broad and must pin to CWS hosts.
  const JsonValue* host_perms = root.Find("host_permissions");
  if (host_perms) {
    if (host_perms->type != JsonValue::Type::kArray) {
      add_finding(BundledAuditFindingCode::kUnexpectedHostPermission,
                  "host_permissions",
                  "Manifest host_permissions field must be a JSON array.");
    } else {
      for (const JsonValue& item : host_perms->array_val) {
        if (item.type != JsonValue::Type::kString) {
          add_finding(BundledAuditFindingCode::kUnexpectedHostPermission,
                      "host_permissions",
                      "Manifest host_permissions entries must be strings.");
          continue;
        }
        const std::string norm = NormalizeHostPattern(item.str_val);
        if (IsBroadHostPattern(norm)) {
          add_finding(BundledAuditFindingCode::kBroadHostPermission,
                      "host_permissions",
                      "Bundled helper must not declare broad host permission '" +
                          norm + "'.");
        } else if (!IsPinnedBundledHostPermission(norm)) {
          add_finding(BundledAuditFindingCode::kUnexpectedHostPermission,
                      "host_permissions",
                      "Bundled helper host_permissions entry '" + norm +
                          "' is outside pinned Chrome Web Store hosts.");
        }
      }
    }
  }

  // 9. content_scripts matches must not inject into broad or insecure origins.
  const JsonValue* content_scripts = root.Find("content_scripts");
  if (content_scripts) {
    if (content_scripts->type != JsonValue::Type::kArray) {
      add_finding(BundledAuditFindingCode::kBroadContentScriptMatch,
                  "content_scripts",
                  "Manifest content_scripts must be a JSON array.");
    } else {
      for (const JsonValue& cs : content_scripts->array_val) {
        if (cs.type != JsonValue::Type::kObject) {
          add_finding(BundledAuditFindingCode::kBroadContentScriptMatch,
                      "content_scripts",
                      "Manifest content_scripts entry must be an object.");
          continue;
        }
        const JsonValue* matches = cs.Find("matches");
        if (!matches || matches->type != JsonValue::Type::kArray) {
          add_finding(BundledAuditFindingCode::kBroadContentScriptMatch,
                      "content_scripts.matches",
                      "Manifest content_scripts entry must declare matches.");
          continue;
        }
        for (const JsonValue& m : matches->array_val) {
          if (m.type != JsonValue::Type::kString ||
              !IsHttpsNonBroadStoreMatch(m.str_val)) {
            add_finding(BundledAuditFindingCode::kBroadContentScriptMatch,
                        "content_scripts.matches",
                        "Bundled helper content_scripts match must be a "
                        "specific HTTPS store host pattern.");
          }
        }
      }
    }
  }

  // 10. externally_connectable matches must be scoped to HTTPS store origins.
  const JsonValue* ext_conn = root.Find("externally_connectable");
  if (ext_conn && ext_conn->type == JsonValue::Type::kObject) {
    const JsonValue* matches = ext_conn->Find("matches");
    if (matches) {
      if (matches->type != JsonValue::Type::kArray) {
        add_finding(BundledAuditFindingCode::kBroadExternallyConnectable,
                    "externally_connectable.matches",
                    "externally_connectable.matches must be an array.");
      } else {
        for (const JsonValue& m : matches->array_val) {
          if (m.type != JsonValue::Type::kString ||
              !IsHttpsNonBroadStoreMatch(m.str_val)) {
            add_finding(BundledAuditFindingCode::kBroadExternallyConnectable,
                        "externally_connectable.matches",
                        "externally_connectable match must be a specific HTTPS "
                        "origin.");
          }
        }
      }
    }
  }

  // 11. Constant-time SHA-256 verification of critical helper files.
  for (const ExpectedFileHash& expected : input.expected_file_hashes) {
    if (!IsSafeRelativeHelperPath(expected.relative_path)) {
      add_finding(BundledAuditFindingCode::kInvalidCriticalFilePath,
                  expected.relative_path,
                  "Critical helper file path is invalid or attempts path "
                  "traversal.");
      continue;
    }

    const InMemoryHelperFile* mem_match = nullptr;
    for (const InMemoryHelperFile& mem : input.in_memory_files) {
      if (mem.relative_path == expected.relative_path) {
        mem_match = &mem;
        break;
      }
    }

    FileIntegrityResult file_res;
    if (mem_match != nullptr) {
      file_res =
          VerifyBytesSha256(mem_match->content, expected.expected_sha256_hex);
    } else if (!input.helper_root_dir.empty()) {
      const std::filesystem::path joined =
          Utf8ToPath(input.helper_root_dir) / Utf8ToPath(expected.relative_path);
      const std::u8string u8 = joined.u8string();
      const std::string joined_utf8(reinterpret_cast<const char*>(u8.data()),
                                    u8.size());
      file_res = VerifyFileSha256(joined_utf8, expected.expected_sha256_hex);
    } else {
      add_finding(BundledAuditFindingCode::kCriticalFileUnreadable,
                  expected.relative_path,
                  "No helper_root_dir or in-memory content provided for "
                  "critical helper file.");
      continue;
    }

    if (file_res.ok) {
      ++result.verified_file_count;
    } else if (file_res.status == FileVerifyStatus::kHashMismatch ||
               file_res.status == FileVerifyStatus::kInvalidExpectedHash) {
      add_finding(BundledAuditFindingCode::kCriticalFileHashMismatch,
                  expected.relative_path, file_res.detail);
    } else {
      add_finding(BundledAuditFindingCode::kCriticalFileUnreadable,
                  expected.relative_path, file_res.detail);
    }
  }

  result.ok = result.findings.empty();
  if (result.ok) {
    result.summary =
        "Bundled helper manifest passed all integrity and permission checks.";
  } else {
    result.summary = "Bundled helper manifest audit failed with " +
                     std::to_string(result.findings.size()) + " finding(s): " +
                     result.findings.front().detail;
  }
  return result;
}

// ============================================================================
// CRX3 Extension ID, Version & Update URL Validation
// ============================================================================

bool IsValidCrxExtensionId(std::string_view id) {
  if (id.size() != kCrxExtensionIdLength) {
    return false;
  }
  for (char c : id) {
    if (c < 'a' || c > 'p') {
      return false;
    }
  }
  return true;
}

std::string DeriveExtensionIdFromPublicKey(std::string_view base64_der_key) {
  std::vector<uint8_t> der;
  if (!StrictBase64Decode(base64_der_key, &der)) {
    return {};
  }
  const std::array<uint8_t, kSha256DigestBytes> digest = ComputeSha256(der);
  std::string id;
  id.reserve(kCrxExtensionIdLength);
  for (size_t i = 0; i < 16; ++i) {
    const uint8_t b = digest[i];
    id.push_back(static_cast<char>('a' + ((b >> 4) & 0x0Fu)));
    id.push_back(static_cast<char>('a' + (b & 0x0Fu)));
  }
  return id;
}

bool ParseExtensionVersion(std::string_view version_str,
                           ExtensionVersion* out) {
  if (out) {
    *out = ExtensionVersion{};
  }
  if (version_str.empty() || version_str.size() > 32) {
    return false;
  }

  ExtensionVersion parsed;
  size_t pos = 0;
  size_t comp_idx = 0;

  while (true) {
    if (comp_idx >= 4) {
      return false;
    }
    const size_t dot = version_str.find('.', pos);
    const std::string_view part = (dot == std::string_view::npos)
                                      ? version_str.substr(pos)
                                      : version_str.substr(pos, dot - pos);
    if (part.empty() || part.size() > 5) {
      return false;
    }
    if (part.size() > 1 && part[0] == '0') {
      return false;
    }
    uint32_t value = 0;
    for (char c : part) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
      value = value * 10u + static_cast<uint32_t>(c - '0');
    }
    if (value > 65535u) {
      return false;
    }
    parsed.parts[comp_idx] = static_cast<uint16_t>(value);
    ++comp_idx;

    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
    if (pos == version_str.size()) {
      // Reject trailing dot such as "1.2.".
      return false;
    }
  }

  parsed.component_count = comp_idx;
  parsed.valid = true;
  if (out) {
    *out = parsed;
  }
  return true;
}

int CompareExtensionVersions(const ExtensionVersion& a,
                             const ExtensionVersion& b) {
  for (size_t i = 0; i < 4; ++i) {
    if (a.parts[i] < b.parts[i]) {
      return -1;
    }
    if (a.parts[i] > b.parts[i]) {
      return 1;
    }
  }
  return 0;
}

bool IsStrictVersionUpgrade(std::string_view current_version,
                            std::string_view candidate_version) {
  ExtensionVersion cur;
  ExtensionVersion cand;
  if (!ParseExtensionVersion(current_version, &cur) ||
      !ParseExtensionVersion(candidate_version, &cand)) {
    return false;
  }
  return CompareExtensionVersions(cur, cand) < 0;
}

UpdateUrlValidationResult ValidateCwsUpdateUrl(
    std::string_view url,
    std::string_view expected_extension_id) {
  UpdateUrlValidationResult result;

  if (url.empty() || url.size() > kMaxUpdateUrlBytes) {
    result.reason = UpdateUrlReason::kEmptyOrTooLong;
    result.detail = "Update URL is empty or exceeds maximum allowed length.";
    return result;
  }

  for (char c : url) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x20u || uc == 0x7Fu) {
      result.reason = UpdateUrlReason::kControlOrWhitespaceChar;
      result.detail = "Update URL contains whitespace or control characters.";
      return result;
    }
    if (c == '\\') {
      result.reason = UpdateUrlReason::kBackslashNotAllowed;
      result.detail = "Update URL must not contain backslashes.";
      return result;
    }
    if (c == '#') {
      result.reason = UpdateUrlReason::kFragmentNotAllowed;
      result.detail = "Update URL must not contain a fragment identifier.";
      return result;
    }
  }

  const size_t scheme_sep = url.find("://");
  if (scheme_sep == std::string_view::npos || scheme_sep == 0) {
    result.reason = UpdateUrlReason::kMalformedUrl;
    result.detail = "Update URL is missing an explicit scheme.";
    return result;
  }
  const std::string scheme = ToLowerAscii(url.substr(0, scheme_sep));
  if (scheme == "http") {
    result.reason = UpdateUrlReason::kInsecureScheme;
    result.detail = "Update URL must use HTTPS, not plaintext HTTP.";
    return result;
  }
  if (scheme != "https") {
    result.reason = UpdateUrlReason::kUnsupportedScheme;
    result.detail = "Update URL scheme is not HTTPS.";
    return result;
  }

  const std::string_view after_scheme = url.substr(scheme_sep + 3);
  const size_t path_pos = after_scheme.find('/');
  const size_t query_pos = after_scheme.find('?');
  const size_t auth_end = std::min(path_pos, query_pos);
  const std::string_view authority = (auth_end == std::string_view::npos)
                                         ? after_scheme
                                         : after_scheme.substr(0, auth_end);
  if (authority.empty()) {
    result.reason = UpdateUrlReason::kMalformedUrl;
    result.detail = "Update URL is missing a host authority.";
    return result;
  }
  if (authority.find('@') != std::string_view::npos) {
    result.reason = UpdateUrlReason::kEmbeddedCredentials;
    result.detail =
        "Update URL must not embed credentials or userinfo in the authority.";
    return result;
  }
  if (authority.find('[') != std::string_view::npos ||
      authority.find(']') != std::string_view::npos) {
    result.reason = UpdateUrlReason::kDisallowedHost;
    result.detail = "Update URL must not target a literal IPv6 address.";
    return result;
  }

  std::string_view host_part = authority;
  const size_t colon = authority.find(':');
  if (colon != std::string_view::npos) {
    host_part = authority.substr(0, colon);
    const std::string_view port_part = authority.substr(colon + 1);
    if (port_part != "443") {
      result.reason = UpdateUrlReason::kDisallowedPort;
      result.detail = "Update URL specifies a non-standard port.";
      return result;
    }
  }

  const std::string host_lower = ToLowerAscii(host_part);
  const bool is_update_host = (host_lower == kCwsUpdateHost);
  const bool is_download_host = (host_lower == kCwsDownloadHost);
  if (!is_update_host && !is_download_host) {
    result.reason = UpdateUrlReason::kDisallowedHost;
    result.detail =
        "Update URL host is not pinned to Chrome Web Store update servers.";
    return result;
  }

  if (path_pos == std::string_view::npos ||
      (query_pos != std::string_view::npos && query_pos < path_pos)) {
    result.reason = UpdateUrlReason::kDisallowedPath;
    result.detail = "Update URL is missing a valid path.";
    return result;
  }

  const std::string_view path =
      (query_pos == std::string_view::npos)
          ? after_scheme.substr(path_pos)
          : after_scheme.substr(path_pos, query_pos - path_pos);
  const std::string_view query =
      (query_pos == std::string_view::npos)
          ? std::string_view()
          : after_scheme.substr(query_pos + 1);

  if (ContainsEncodedTraversalOrControl(path)) {
    result.reason = UpdateUrlReason::kPathTraversal;
    result.detail =
        "Update URL path contains traversal tokens or disallowed escapes.";
    return result;
  }

  if (is_update_host) {
    if (path != kCwsUpdatePath) {
      result.reason = UpdateUrlReason::kDisallowedPath;
      result.detail =
          "Google update host must target /service/update2/crx exactly.";
      return result;
    }
  } else {
    // clients2.googleusercontent.com must specify a non-root CRX path.
    if (path.size() < 2 || path[0] != '/') {
      result.reason = UpdateUrlReason::kDisallowedPath;
      result.detail = "CRX download URL must specify a non-empty file path.";
      return result;
    }
  }

  if (!query.empty()) {
    std::vector<std::string> query_ids;
    bool has_disallowed_redirect = false;
    bool malformed_escape = false;
    if (!ExtractIdsFromUpdateQuery(query, &query_ids, &has_disallowed_redirect,
                                   &malformed_escape)) {
      if (has_disallowed_redirect) {
        result.reason = UpdateUrlReason::kDisallowedQueryRedirect;
        result.detail =
            "Update URL query contains a disallowed external redirect URL.";
      } else {
        result.reason = UpdateUrlReason::kMalformedUrl;
        result.detail =
            "Update URL query contains invalid percent-encoding or control "
            "bytes.";
      }
      return result;
    }

    if (!query_ids.empty()) {
      for (const std::string& qid : query_ids) {
        if (!IsValidCrxExtensionId(qid)) {
          result.reason = UpdateUrlReason::kExtensionIdMismatchInUrl;
          result.detail =
              "Update URL query contains an invalid Chrome extension ID.";
          return result;
        }
      }
      if (!expected_extension_id.empty()) {
        const bool found =
            std::find(query_ids.begin(), query_ids.end(),
                      expected_extension_id) != query_ids.end();
        if (!found) {
          result.reason = UpdateUrlReason::kExtensionIdMismatchInUrl;
          result.detail =
              "Update URL query extension ID does not match the requested "
              "extension.";
          return result;
        }
      }
    }
  }

  result.valid = true;
  result.reason = UpdateUrlReason::kOk;
  result.normalized_host = host_lower;
  result.normalized_path = std::string(path);
  result.detail = "Update URL matches pinned HTTPS Chrome Web Store endpoint.";
  return result;
}

UpdateBackoffDiagnostic ComputeUpdateBackoff(
    uint32_t consecutive_failures,
    int64_t last_failure_unix_seconds,
    int64_t now_unix_seconds,
    const UpdateBackoffPolicy& policy,
    std::string_view jitter_seed) {
  UpdateBackoffDiagnostic diag;
  diag.consecutive_failures = consecutive_failures;

  const int64_t base =
      policy.base_delay_seconds > 0 ? policy.base_delay_seconds
                                    : kDefaultBackoffBaseSeconds;
  const int64_t max_delay = std::max(
      base, policy.max_delay_seconds > 0 ? policy.max_delay_seconds
                                         : kDefaultBackoffMaxSeconds);
  const uint32_t max_exp = std::min<uint32_t>(policy.max_exponent, 30u);
  const uint32_t threshold = policy.degraded_threshold > 0
                                 ? policy.degraded_threshold
                                 : kDefaultBackoffDegradedThreshold;

  if (consecutive_failures == 0) {
    diag.state = UpdateBackoffState::kReady;
    diag.next_retry_delay_seconds = 0;
    diag.next_allowed_at_unix_seconds = now_unix_seconds;
    diag.remaining_wait_seconds = 0;
    diag.retry_allowed_now = true;
    diag.capped_at_max = false;
    diag.diagnostic_summary = "Extension update channel is healthy and ready.";
    return diag;
  }

  const uint32_t exp = std::min(consecutive_failures - 1u, max_exp);
  const uint64_t multiplier = 1ULL << exp;
  const uint64_t ubase = static_cast<uint64_t>(base);
  const uint64_t umax = static_cast<uint64_t>(max_delay);

  uint64_t raw_delay = 0;
  if (ubase > umax / multiplier) {
    raw_delay = umax;
    diag.capped_at_max = true;
  } else {
    raw_delay = ubase * multiplier;
    if (raw_delay >= umax) {
      raw_delay = umax;
      diag.capped_at_max = true;
    }
  }

  int64_t delay = static_cast<int64_t>(raw_delay);
  const uint32_t jitter_pct = std::min<uint32_t>(policy.jitter_percent, 25u);
  if (jitter_pct > 0) {
    const int64_t jpct = static_cast<int64_t>(jitter_pct);
    const int64_t span = (delay / 100) * jpct + ((delay % 100) * jpct) / 100;
    if (span > 0) {
      const uint64_t h =
          Fnv1a64(jitter_seed, consecutive_failures, last_failure_unix_seconds);
      const uint64_t uspan = static_cast<uint64_t>(span);
      const uint64_t range = uspan * 2ULL + 1ULL;
      const uint64_t rem = h % range;
      if (rem >= uspan) {
        const int64_t pos_offset = static_cast<int64_t>(rem - uspan);
        delay = (delay > max_delay - pos_offset) ? max_delay
                                                 : (delay + pos_offset);
      } else {
        const int64_t neg_mag = static_cast<int64_t>(uspan - rem);
        delay = (delay - base < neg_mag) ? base : (delay - neg_mag);
      }
    }
  }

  diag.next_retry_delay_seconds = delay;
  diag.state = (consecutive_failures >= threshold)
                   ? UpdateBackoffState::kDegradedPaused
                   : UpdateBackoffState::kRetryScheduled;

  if (last_failure_unix_seconds >
      std::numeric_limits<int64_t>::max() - delay) {
    diag.next_allowed_at_unix_seconds = std::numeric_limits<int64_t>::max();
  } else {
    diag.next_allowed_at_unix_seconds = last_failure_unix_seconds + delay;
  }

  if (now_unix_seconds < last_failure_unix_seconds) {
    // System clock rolled backwards: wait the computed backoff duration safely
    // rather than letting the remaining timer grow unboundedly.
    diag.retry_allowed_now = false;
    diag.remaining_wait_seconds = delay;
  } else if (now_unix_seconds >= diag.next_allowed_at_unix_seconds) {
    diag.retry_allowed_now = true;
    diag.remaining_wait_seconds = 0;
  } else {
    diag.retry_allowed_now = false;
    diag.remaining_wait_seconds =
        diag.next_allowed_at_unix_seconds - now_unix_seconds;
  }

  if (diag.state == UpdateBackoffState::kDegradedPaused) {
    diag.diagnostic_summary =
        "Extension updates failed " + std::to_string(consecutive_failures) +
        " times in a row; backoff paused retries for " +
        std::to_string(delay) + " seconds.";
  } else if (diag.retry_allowed_now) {
    diag.diagnostic_summary =
        "Backoff window elapsed after " + std::to_string(consecutive_failures) +
        " consecutive failure(s); next retry is allowed now.";
  } else {
    diag.diagnostic_summary =
        "Waiting " + std::to_string(diag.remaining_wait_seconds) +
        " seconds before retrying after " +
        std::to_string(consecutive_failures) + " consecutive failure(s).";
  }
  return diag;
}

ExtensionUpdateValidationResult ValidateExtensionUpdateRequest(
    const ExtensionUpdateRequest& request) {
  ExtensionUpdateValidationResult result;
  result.backoff = ComputeUpdateBackoff(
      request.consecutive_failures, request.last_failure_unix_seconds,
      request.now_unix_seconds, request.backoff_policy, request.extension_id);

  if (!IsValidCrxExtensionId(request.extension_id)) {
    result.reason = UpdateValidationReason::kInvalidExtensionId;
    result.detail =
        "Extension ID must be exactly 32 lowercase letters between a and p.";
    return result;
  }

  result.primary_url =
      ValidateCwsUpdateUrl(request.update_url, request.extension_id);
  if (!result.primary_url.valid) {
    result.reason = MapPrimaryUrlReason(result.primary_url.reason);
    result.detail = result.primary_url.detail;
    return result;
  }

  if (request.redirect_urls.size() > kMaxUpdateRedirects) {
    result.reason = UpdateValidationReason::kTooManyRedirects;
    result.detail = "Extension update exceeded the maximum redirect hop limit.";
    return result;
  }
  for (size_t idx = 0; idx < request.redirect_urls.size(); ++idx) {
    const UpdateUrlValidationResult hop =
        ValidateCwsUpdateUrl(request.redirect_urls[idx], request.extension_id);
    if (!hop.valid) {
      result.reason = UpdateValidationReason::kDisallowedRedirectUrl;
      result.rejected_redirect_index = idx;
      result.detail = "Rejected update redirect hop " + std::to_string(idx) +
                      ": " + hop.detail;
      return result;
    }
  }

  ExtensionVersion candidate;
  if (!ParseExtensionVersion(request.candidate_version, &candidate)) {
    result.reason = UpdateValidationReason::kInvalidCandidateVersion;
    result.detail = "Candidate extension version is malformed.";
    return result;
  }
  const ExtensionVersion zero_version{{0, 0, 0, 0}, 1, true};
  if (CompareExtensionVersions(candidate, zero_version) <= 0) {
    result.reason = UpdateValidationReason::kInvalidCandidateVersion;
    result.detail = "Candidate extension version must be greater than 0.";
    return result;
  }

  if (!(request.current_version.empty() && request.allow_initial_install)) {
    ExtensionVersion current;
    if (!ParseExtensionVersion(request.current_version, &current)) {
      result.reason = UpdateValidationReason::kInvalidCurrentVersion;
      result.detail = "Current extension version is malformed.";
      return result;
    }
    const int cmp = CompareExtensionVersions(current, candidate);
    if (cmp == 0) {
      result.reason = UpdateValidationReason::kVersionReplayOrSame;
      result.detail =
          "Candidate version matches the installed version (replay rejected).";
      return result;
    }
    if (cmp > 0) {
      result.reason = UpdateValidationReason::kVersionDowngrade;
      result.detail =
          "Candidate version is older than the installed version (downgrade "
          "rejected).";
      return result;
    }
  }

  if (request.consecutive_failures > 0 && !result.backoff.retry_allowed_now) {
    result.reason = UpdateValidationReason::kBackoffActive;
    result.detail = result.backoff.diagnostic_summary;
    return result;
  }

  result.allowed = true;
  result.reason = UpdateValidationReason::kAllowed;
  result.detail = "Extension update request passed ID, URL, version, and "
                  "backoff checks.";
  return result;
}

// ============================================================================
// Extension Update Permission-Escalation Detector
// ============================================================================

PermissionEscalationReport AnalyzePermissionEscalation(
    const PermissionEscalationRequest& request) {
  PermissionEscalationReport report;

  auto classify_set = [](const PermissionSet& src,
                         std::set<std::string>* out_api,
                         std::set<std::string>* out_hosts) {
    for (const std::string& raw : src.permissions) {
      const std::string_view token = TrimAsciiWhitespace(raw);
      if (token.empty()) {
        continue;
      }
      if (IsHostPatternString(token)) {
        out_hosts->insert(NormalizeHostPattern(token));
      } else {
        out_api->emplace(token);
      }
    }
    for (const std::string& raw : src.host_permissions) {
      const std::string_view token = TrimAsciiWhitespace(raw);
      if (token.empty()) {
        continue;
      }
      out_hosts->insert(NormalizeHostPattern(token));
    }
  };

  std::set<std::string> old_api;
  std::set<std::string> old_hosts;
  std::set<std::string> new_api;
  std::set<std::string> new_hosts;
  classify_set(request.old_manifest, &old_api, &old_hosts);
  classify_set(request.new_manifest, &new_api, &new_hosts);

  for (const std::string& perm : new_api) {
    if (!old_api.contains(perm)) {
      report.newly_added_permissions.push_back(perm);
    }
  }
  for (const std::string& perm : old_api) {
    if (!new_api.contains(perm)) {
      report.removed_permissions.push_back(perm);
    }
  }
  for (const std::string& host : new_hosts) {
    if (!old_hosts.contains(host)) {
      report.newly_added_host_permissions.push_back(host);
    }
  }
  for (const std::string& host : old_hosts) {
    if (!new_hosts.contains(host)) {
      report.removed_host_permissions.push_back(host);
    }
  }

  for (const std::string& perm : report.newly_added_permissions) {
    const HighRiskApiSpec* spec = FindHighRiskApiSpec(perm);
    if (spec != nullptr) {
      report.findings.push_back(PermissionEscalationFinding{
          perm, "api_permission", spec->risk, std::string(spec->warning)});
    }
  }

  for (const std::string& host : report.newly_added_host_permissions) {
    if (IsBroadHostPattern(host) && !OldHostsAlreadyCoverPattern(old_hosts, host)) {
      report.findings.push_back(PermissionEscalationFinding{
          host, "host_permission", PermissionRiskLevel::kCritical,
          DescribeBroadHostWarning(host)});
    }
  }

  std::sort(report.findings.begin(), report.findings.end(),
            [](const PermissionEscalationFinding& a,
               const PermissionEscalationFinding& b) {
              if (a.risk != b.risk) {
                return static_cast<int>(a.risk) > static_cast<int>(b.risk);
              }
              return a.capability < b.capability;
            });

  for (const PermissionEscalationFinding& finding : report.findings) {
    if (static_cast<int>(finding.risk) > static_cast<int>(report.max_risk)) {
      report.max_risk = finding.risk;
    }
  }

  if (report.max_risk == PermissionRiskLevel::kHigh ||
      report.max_risk == PermissionRiskLevel::kCritical) {
    report.has_high_risk_escalation = true;
    report.block_silent_update = true;
  } else if (!report.newly_added_host_permissions.empty()) {
    report.max_risk = PermissionRiskLevel::kModerate;
  }

  const std::string clean_name = SanitizeDisplayLabel(request.extension_name);
  const std::string label =
      clean_name.empty()
          ? (request.extension_id.empty() ? "This extension"
                                          : ("Extension " + request.extension_id))
          : clean_name;

  if (report.has_high_risk_escalation) {
    report.user_summary =
        label + " is asking for " + std::to_string(report.findings.size()) +
        " new high-risk permission(s) in this update. Silent update is paused "
        "until you review and approve the new access.";
  } else if (!report.newly_added_host_permissions.empty() ||
             !report.newly_added_permissions.empty()) {
    report.user_summary =
        label + " requests only low-risk permission changes in this update.";
  } else {
    report.user_summary =
        label + " did not add any new permissions in this update.";
  }

  return report;
}

// ============================================================================
// Enum String Helpers
// ============================================================================

const char* FileVerifyStatusToString(FileVerifyStatus status) {
  switch (status) {
    case FileVerifyStatus::kOk:
      return "ok";
    case FileVerifyStatus::kInvalidExpectedHash:
      return "invalid_expected_hash";
    case FileVerifyStatus::kInvalidPath:
      return "invalid_path";
    case FileVerifyStatus::kOpenFailed:
      return "open_failed";
    case FileVerifyStatus::kReadFailed:
      return "read_failed";
    case FileVerifyStatus::kFileTooLarge:
      return "file_too_large";
    case FileVerifyStatus::kHashMismatch:
      return "hash_mismatch";
  }
  return "unknown";
}

const char* BundledAuditFindingCodeToString(BundledAuditFindingCode code) {
  switch (code) {
    case BundledAuditFindingCode::kManifestTooLarge:
      return "manifest_too_large";
    case BundledAuditFindingCode::kManifestParseError:
      return "manifest_parse_error";
    case BundledAuditFindingCode::kDuplicateJsonKey:
      return "duplicate_json_key";
    case BundledAuditFindingCode::kManifestNotObject:
      return "manifest_not_object";
    case BundledAuditFindingCode::kInvalidManifestVersion:
      return "invalid_manifest_version";
    case BundledAuditFindingCode::kUpdateUrlPresent:
      return "update_url_present";
    case BundledAuditFindingCode::kVersionMissingOrMismatch:
      return "version_missing_or_mismatch";
    case BundledAuditFindingCode::kPublicKeyMissingOrMismatch:
      return "public_key_missing_or_mismatch";
    case BundledAuditFindingCode::kDerivedExtensionIdMismatch:
      return "derived_extension_id_mismatch";
    case BundledAuditFindingCode::kCheckIntervalMissing:
      return "check_interval_missing";
    case BundledAuditFindingCode::kCheckIntervalTooFrequent:
      return "check_interval_too_frequent";
    case BundledAuditFindingCode::kUnexpectedPermission:
      return "unexpected_permission";
    case BundledAuditFindingCode::kBroadHostPermission:
      return "broad_host_permission";
    case BundledAuditFindingCode::kUnexpectedHostPermission:
      return "unexpected_host_permission";
    case BundledAuditFindingCode::kBroadContentScriptMatch:
      return "broad_content_script_match";
    case BundledAuditFindingCode::kBroadExternallyConnectable:
      return "broad_externally_connectable";
    case BundledAuditFindingCode::kInvalidCriticalFilePath:
      return "invalid_critical_file_path";
    case BundledAuditFindingCode::kCriticalFileHashMismatch:
      return "critical_file_hash_mismatch";
    case BundledAuditFindingCode::kCriticalFileUnreadable:
      return "critical_file_unreadable";
  }
  return "unknown";
}

const char* UpdateUrlReasonToString(UpdateUrlReason reason) {
  switch (reason) {
    case UpdateUrlReason::kOk:
      return "ok";
    case UpdateUrlReason::kEmptyOrTooLong:
      return "empty_or_too_long";
    case UpdateUrlReason::kControlOrWhitespaceChar:
      return "control_or_whitespace_char";
    case UpdateUrlReason::kInsecureScheme:
      return "insecure_scheme";
    case UpdateUrlReason::kUnsupportedScheme:
      return "unsupported_scheme";
    case UpdateUrlReason::kMalformedUrl:
      return "malformed_url";
    case UpdateUrlReason::kEmbeddedCredentials:
      return "embedded_credentials";
    case UpdateUrlReason::kBackslashNotAllowed:
      return "backslash_not_allowed";
    case UpdateUrlReason::kFragmentNotAllowed:
      return "fragment_not_allowed";
    case UpdateUrlReason::kDisallowedHost:
      return "disallowed_host";
    case UpdateUrlReason::kDisallowedPort:
      return "disallowed_port";
    case UpdateUrlReason::kPathTraversal:
      return "path_traversal";
    case UpdateUrlReason::kDisallowedPath:
      return "disallowed_path";
    case UpdateUrlReason::kDisallowedQueryRedirect:
      return "disallowed_query_redirect";
    case UpdateUrlReason::kExtensionIdMismatchInUrl:
      return "extension_id_mismatch_in_url";
  }
  return "unknown";
}

const char* UpdateBackoffStateToString(UpdateBackoffState state) {
  switch (state) {
    case UpdateBackoffState::kReady:
      return "ready";
    case UpdateBackoffState::kRetryScheduled:
      return "retry_scheduled";
    case UpdateBackoffState::kDegradedPaused:
      return "degraded_paused";
  }
  return "unknown";
}

const char* UpdateValidationReasonToString(UpdateValidationReason reason) {
  switch (reason) {
    case UpdateValidationReason::kAllowed:
      return "allowed";
    case UpdateValidationReason::kInvalidExtensionId:
      return "invalid_extension_id";
    case UpdateValidationReason::kInsecureUpdateScheme:
      return "insecure_update_scheme";
    case UpdateValidationReason::kEmbeddedCredentials:
      return "embedded_credentials";
    case UpdateValidationReason::kPathTraversal:
      return "path_traversal";
    case UpdateValidationReason::kDisallowedUpdateHost:
      return "disallowed_update_host";
    case UpdateValidationReason::kDisallowedUpdatePort:
      return "disallowed_update_port";
    case UpdateValidationReason::kDisallowedUpdatePath:
      return "disallowed_update_path";
    case UpdateValidationReason::kMalformedUpdateUrl:
      return "malformed_update_url";
    case UpdateValidationReason::kExtensionIdMismatchInUrl:
      return "extension_id_mismatch_in_url";
    case UpdateValidationReason::kTooManyRedirects:
      return "too_many_redirects";
    case UpdateValidationReason::kDisallowedRedirectUrl:
      return "disallowed_redirect_url";
    case UpdateValidationReason::kInvalidCurrentVersion:
      return "invalid_current_version";
    case UpdateValidationReason::kInvalidCandidateVersion:
      return "invalid_candidate_version";
    case UpdateValidationReason::kVersionReplayOrSame:
      return "version_replay_or_same";
    case UpdateValidationReason::kVersionDowngrade:
      return "version_downgrade";
    case UpdateValidationReason::kBackoffActive:
      return "backoff_active";
  }
  return "unknown";
}

const char* PermissionRiskLevelToString(PermissionRiskLevel level) {
  switch (level) {
    case PermissionRiskLevel::kNone:
      return "none";
    case PermissionRiskLevel::kModerate:
      return "moderate";
    case PermissionRiskLevel::kHigh:
      return "high";
    case PermissionRiskLevel::kCritical:
      return "critical";
  }
  return "unknown";
}

}  // namespace boring::webstore
