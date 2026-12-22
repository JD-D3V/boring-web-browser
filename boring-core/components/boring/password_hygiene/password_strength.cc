// Copyright 2026 boring. BSD style license.

#include "components/boring/password_hygiene/password_strength.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#if !defined(BORING_PASSWORD_HYGIENE_STANDALONE) && defined(__has_include)
#if __has_include("third_party/boringssl/src/include/openssl/mem.h") &&  \
    __has_include("third_party/boringssl/src/include/openssl/sha2.h") && \
    __has_include("third_party/boringssl/src/include/openssl/rand.h") && \
    __has_include(<openssl/base.h>)
#include "third_party/boringssl/src/include/openssl/mem.h"
#include "third_party/boringssl/src/include/openssl/rand.h"
#include "third_party/boringssl/src/include/openssl/sha2.h"
#define BORING_PASSWORD_HYGIENE_HAS_BORINGSSL 1
#endif
#endif

#if defined(BORING_PASSWORD_HYGIENE_REQUIRE_BORINGSSL) && \
    !defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL)
#error "Expected BoringSSL headers (mem.h, sha2.h, rand.h)"
#endif

#if !defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL) && defined(_WIN32)
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace boring::password_hygiene {

namespace {

// Domain separation tag for cross-site reuse HMAC-SHA256 grouping.
constexpr std::string_view kReuseDomainTag = "boring-hygiene-reuse-v1:";

// ============================================================================
// RAII memory scrubbers
// ============================================================================

class ScopedStringCleanse {
 public:
  explicit ScopedStringCleanse(std::string* target) : target_(target) {}
  ScopedStringCleanse(const ScopedStringCleanse&) = delete;
  ScopedStringCleanse& operator=(const ScopedStringCleanse&) = delete;
  ~ScopedStringCleanse() { CleanseString(target_); }

 private:
  std::string* target_;
};

template <typename T, size_t N>
class ScopedArrayCleanse {
 public:
  explicit ScopedArrayCleanse(std::array<T, N>* target) : target_(target) {}
  ScopedArrayCleanse(const ScopedArrayCleanse&) = delete;
  ScopedArrayCleanse& operator=(const ScopedArrayCleanse&) = delete;
  ~ScopedArrayCleanse() {
    if (target_) {
      CleanseMemory(target_->data(), target_->size() * sizeof(T));
    }
  }

 private:
  std::array<T, N>* target_;
};

template <typename T>
class ScopedVectorCleanse {
 public:
  explicit ScopedVectorCleanse(std::vector<T>* target) : target_(target) {}
  ScopedVectorCleanse(const ScopedVectorCleanse&) = delete;
  ScopedVectorCleanse& operator=(const ScopedVectorCleanse&) = delete;
  ~ScopedVectorCleanse() {
    if (target_ && !target_->empty()) {
      CleanseMemory(target_->data(), target_->size() * sizeof(T));
    }
  }

 private:
  std::vector<T>* target_;
};

class ScopedStringVectorCleanse {
 public:
  explicit ScopedStringVectorCleanse(std::vector<std::string>* target)
      : target_(target) {}
  ScopedStringVectorCleanse(const ScopedStringVectorCleanse&) = delete;
  ScopedStringVectorCleanse& operator=(const ScopedStringVectorCleanse&) =
      delete;
  ~ScopedStringVectorCleanse() {
    if (!target_) {
      return;
    }
    for (std::string& item : *target_) {
      CleanseString(&item);
    }
  }

 private:
  std::vector<std::string>* target_;
};

// ============================================================================
// ASCII and UTF-8 helpers
// ============================================================================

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

char ToAsciiLower(char c) {
  return IsAsciiUpper(c) ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiSymbolOrSpace(char c) {
  const unsigned char uc = static_cast<unsigned char>(c);
  return uc >= 0x20u && uc <= 0x7Eu && !IsAsciiAlnum(c);
}

// Decodes UTF-8 bytes into Unicode scalar codepoints without OOB reads.
// Invalid byte sequences are recorded as individual replacement markers.
void DecodeUtf8Codepoints(std::string_view input,
                          std::vector<uint32_t>* out_cp) {
  out_cp->clear();
  out_cp->reserve(input.size());
  size_t i = 0;
  const size_t n = input.size();
  while (i < n) {
    const unsigned char b0 = static_cast<unsigned char>(input[i]);
    if (b0 < 0x80u) {
      out_cp->push_back(static_cast<uint32_t>(b0));
      ++i;
    } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < n) {
      const unsigned char b1 = static_cast<unsigned char>(input[i + 1]);
      if ((b1 & 0xC0u) == 0x80u) {
        const uint32_t cp =
            (static_cast<uint32_t>(b0 & 0x1Fu) << 6) | (b1 & 0x3Fu);
        if (cp >= 0x80u) {
          out_cp->push_back(cp);
          i += 2;
          continue;
        }
      }
      out_cp->push_back(0xFFFDu);
      ++i;
    } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < n) {
      const unsigned char b1 = static_cast<unsigned char>(input[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(input[i + 2]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
        const uint32_t cp = (static_cast<uint32_t>(b0 & 0x0Fu) << 12) |
                            (static_cast<uint32_t>(b1 & 0x3Fu) << 6) |
                            (b2 & 0x3Fu);
        if (cp >= 0x800u && (cp < 0xD800u || cp > 0xDFFFu)) {
          out_cp->push_back(cp);
          i += 3;
          continue;
        }
      }
      out_cp->push_back(0xFFFDu);
      ++i;
    } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < n) {
      const unsigned char b1 = static_cast<unsigned char>(input[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(input[i + 2]);
      const unsigned char b3 = static_cast<unsigned char>(input[i + 3]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u &&
          (b3 & 0xC0u) == 0x80u) {
        const uint32_t cp = (static_cast<uint32_t>(b0 & 0x07u) << 18) |
                            (static_cast<uint32_t>(b1 & 0x3Fu) << 12) |
                            (static_cast<uint32_t>(b2 & 0x3Fu) << 6) |
                            (b3 & 0x3Fu);
        if (cp >= 0x10000u && cp <= 0x10FFFFu) {
          out_cp->push_back(cp);
          i += 4;
          continue;
        }
      }
      out_cp->push_back(0xFFFDu);
      ++i;
    } else {
      out_cp->push_back(0xFFFDu);
      ++i;
    }
  }
}

// ============================================================================
// SHA-256 + RFC 2104 HMAC-SHA256 (BoringSSL in Chromium, FIPS 180-4 standalone)
// ============================================================================

constexpr size_t kSha256BlockBytes = 64;
constexpr size_t kSha256DigestBytes = 32;

#if !defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL)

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
    ScopedArrayCleanse<uint32_t, 64> w_guard(&w);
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
      block[56 + i] = static_cast<uint8_t>((total_bits >> (56 - i * 8)) & 0xFF);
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

#endif  // !BORING_PASSWORD_HYGIENE_HAS_BORINGSSL

struct Sha256Hasher {
#if defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL)
  SHA256_CTX ctx{};
  Sha256Hasher() { SHA256_Init(&ctx); }
  ~Sha256Hasher() { CleanseMemory(&ctx, sizeof(ctx)); }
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
// Curated compact sorted table of top common breached passwords (lowercase).
// Verified strictly ascending and duplicate-free at compile time.
// ============================================================================

template <size_t N>
consteval bool IsStrictlySorted(const std::array<std::string_view, N>& table) {
  for (size_t i = 1; i < N; ++i) {
    if (!(table[i - 1] < table[i])) {
      return false;
    }
  }
  return true;
}

constexpr auto kCommonBreachedPasswords = std::to_array<std::string_view>({
    "!@#$%^",        "!@#$%^&*",      "000000",        "00000000",
    "0123456789",    "102030",        "111111",        "11111111",
    "112233",        "121212",        "123123",        "123321",
    "1234",          "12345",         "123456",        "1234567",
    "12345678",      "123456789",     "1234567890",    "1234qwer",
    "123abc",        "123qwe",        "131313",        "147258",
    "147258369",     "159753",        "1q2w3e",        "1q2w3e4r",
    "1q2w3e4r5t",    "1qaz2wsx",      "222222",        "232323",
    "333333",        "444444",        "555555",        "654321",
    "666666",        "696969",        "777777",        "7777777",
    "789456",        "789456123",     "888888",        "88888888",
    "987654",        "987654321",     "999999",        "aaaaaa",
    "aaron",         "abc123",        "abcdef",        "access",
    "admin",         "admin1",        "admin123",      "admin1234",
    "administrator", "alex",          "alexander",     "amanda",
    "amber",         "america",       "andrea",        "andrew",
    "angel",         "angels",        "anthony",       "apple",
    "april",         "arsenal",       "asdf",          "asdf1234",
    "asdfgh",        "asdfghjkl",     "ashley",        "august",
    "austin",        "autumn",        "baby",          "babygirl",
    "bailey",        "banana",        "baseball",      "basketball",
    "batman",        "beach",         "bear",          "beautiful",
    "biteme",        "blink182",      "blondie",       "blue",
    "bobby",         "brandon",       "brian",         "buddy",
    "buster",        "butter",        "butterfly",     "california",
    "camera",        "canada",        "captain",       "carlos",
    "carter",        "cat",           "celtic",        "change",
    "changeme",      "charlie",       "cheese",        "chelsea",
    "chicken",       "chris",         "christian",     "christmas",
    "cindy",         "cloud",         "coffee",        "cookie",
    "cool",          "corvette",      "cowboy",        "crystal",
    "dakota",        "dallas",        "daniel",        "david",
    "december",      "default",       "dennis",        "destiny",
    "diamond",       "digital",       "doctor",        "dog",
    "dolphin",       "donald",        "dragon",        "dream",
    "eagle",         "edward",        "einstein",      "elizabeth",
    "emily",         "eminem",        "energy",        "eric",
    "family",        "february",      "ferrari",       "fire",
    "fishing",       "florida",       "flower",        "football",
    "forever",       "frank",         "freedom",       "friend",
    "friends",       "galaxy",        "gaming",        "garden",
    "garfield",      "george",        "ginger",        "girl",
    "golden",        "golf",          "google",        "grace",
    "green",         "guest",         "guitar",        "hannah",
    "happy",         "harley",        "harry",         "heather",
    "hello",         "hello123",      "henry",         "hockey",
    "home",          "honey",         "house",         "hunter",
    "hunter2",       "iloveyou",      "internet",      "jackson",
    "jacob",         "james",         "january",       "jasmine",
    "jason",         "jennifer",      "jessica",       "jesus",
    "john",          "johnny",        "johnson",       "jordan",
    "joseph",        "joshua",        "july",          "june",
    "justin",        "kelly",         "kevin",         "killer",
    "king",          "kitten",        "kitty",         "knight",
    "lauren",        "letmein",       "letmein1",      "liverpool",
    "login",         "london",        "love",          "love123",
    "lovely",        "lover",         "loveyou",       "lucky",
    "maggie",        "magic",         "march",         "maria",
    "martin",        "master",        "matrix",        "matthew",
    "maverick",      "maxwell",       "megan",         "melissa",
    "mercedes",      "merlin",        "michael",       "michelle",
    "mickey",        "midnight",      "mike",          "miller",
    "monkey",        "monster",       "morgan",        "mother",
    "mountain",      "muffin",        "murphy",        "music",
    "mustang",       "naruto",        "nathan",        "nature",
    "newyork",       "nicholas",      "nicole",        "ninja",
    "november",      "number1",       "october",       "oliver",
    "orange",        "p@ssw0rd",      "p@ssword",      "panther",
    "paris",         "parker",        "pass",          "pass123",
    "pass1234",      "passw0rd",      "password",      "password1",
    "password12",    "password123",   "password1234",  "patrick",
    "paul",          "peaches",       "peanut",        "pepper",
    "peter",         "phantom",       "phoenix",       "piano",
    "pink",          "pizza",         "planet",        "player",
    "pokemon",       "police",        "popcorn",       "porsche",
    "power",         "pretty",        "prince",        "princess",
    "private",       "pumpkin",       "purple",        "q1w2e3r4",
    "qazwsx",        "qazwsxedc",     "qwerty",        "qwerty1",
    "qwerty12",      "qwerty123",     "qwerty1234",    "qwertyuiop",
    "rabbit",        "rachel",        "raiders",       "rainbow",
    "ranger",        "rebecca",       "red",           "redsox",
    "redwings",      "richard",       "river",         "robert",
    "robin",         "rock",          "rocket",        "rocky",
    "ronaldo",       "root",          "rose",          "runner",
    "ryan",          "samantha",      "sammy",         "samuel",
    "sandra",        "sarah",         "scooter",       "scorpio",
    "scott",         "secret",        "security",      "september",
    "server",        "shadow",        "shannon",       "shelby",
    "silver",        "simple",        "simpson",       "singer",
    "sky",           "slayer",        "smile",         "smokey",
    "snoopy",        "snow",          "soccer",        "sophie",
    "sparky",        "special",       "spider",        "spiderman",
    "spirit",        "spring",        "star",          "stargate",
    "starwars",      "steelers",      "stephanie",     "steve",
    "steven",        "storm",         "success",       "sugar",
    "summer",        "sun",           "sunday",        "sunny",
    "sunshine",      "super",         "superman",      "sweet",
    "sweetie",       "system",        "taylor",        "teacher",
    "teddy",         "tennis",        "test",          "test123",
    "testing",       "texas",         "thomas",        "thunder",
    "tiger",         "tigers",        "tigger",        "tinkerbell",
    "tomcat",        "travis",        "trevor",        "trinity",
    "trustno1",      "tucker",        "turtle",        "twilight",
    "tyler",         "unicorn",       "united",        "user",
    "username",      "vampire",       "victoria",      "viking",
    "violet",        "viper",         "walter",        "warrior",
    "water",         "welcome",       "welcome1",      "welcome123",
    "whatever",      "william",       "willie",        "wilson",
    "winner",        "winston",       "winter",        "wizard",
    "wolf",          "woman",         "wonder",        "world",
    "yankees",       "yellow",        "zaq12wsx",      "zombie",
    "zxcvbn",        "zxcvbnm",
});

static_assert(IsStrictlySorted(kCommonBreachedPasswords),
              "kCommonBreachedPasswords must remain strictly sorted.");

bool BinarySearchCommon(std::string_view lower_candidate) {
  if (lower_candidate.empty()) {
    return false;
  }
  return std::binary_search(kCommonBreachedPasswords.begin(),
                            kCommonBreachedPasswords.end(), lower_candidate);
}

// Normalizes common ASCII leetspeak substitutions into lowercase letters.
char NormalizeLeetChar(char c, bool one_as_l) {
  const char low = ToAsciiLower(c);
  switch (low) {
    case '@':
    case '4':
      return 'a';
    case '3':
      return 'e';
    case '1':
      return one_as_l ? 'l' : 'i';
    case '!':
      return 'i';
    case '0':
      return 'o';
    case '$':
    case '5':
      return 's';
    case '7':
    case '+':
      return 't';
    case '8':
      return 'b';
    default:
      return low;
  }
}

void BuildLeetNormalized(std::string_view input,
                         bool one_as_l,
                         std::string* out) {
  out->clear();
  out->reserve(input.size());
  for (char c : input) {
    out->push_back(NormalizeLeetChar(c, one_as_l));
  }
}

enum class CommonMatchKind {
  kNone = 0,
  kExact,
  kTrivialMutation,
};

CommonMatchKind CheckCommonPasswordMatch(std::string_view lower_pw,
                                         std::string_view leet_i,
                                         std::string_view leet_l) {
  if (BinarySearchCommon(lower_pw)) {
    return CommonMatchKind::kExact;
  }
  if (BinarySearchCommon(leet_i) || BinarySearchCommon(leet_l)) {
    return CommonMatchKind::kTrivialMutation;
  }

  // Strip up to 4 leading/trailing non-letter affix chars (digits or symbols)
  // to catch trivial mutations like "password2024!", "P@ssw0rd!", "!admin123".
  auto check_stripped = [](std::string_view s) -> bool {
    size_t start = 0;
    size_t end = s.size();
    while (start < end && !IsAsciiAlpha(s[start])) {
      ++start;
    }
    while (end > start && !IsAsciiAlpha(s[end - 1])) {
      --end;
    }
    const size_t stripped_count = start + (s.size() - end);
    if (stripped_count == 0 || stripped_count > 4) {
      return false;
    }
    const std::string_view core = s.substr(start, end - start);
    if (core.size() < 4) {
      return false;
    }
    return BinarySearchCommon(core);
  };

  if (check_stripped(lower_pw)) {
    return CommonMatchKind::kTrivialMutation;
  }

  // Also detect repeated base units (e.g., "passwordpasswordpasswordpassword",
  // "P@ssw0rdP@ssw0rd", "qwertyqwertyqwerty", "1234123412341234") where a
  // unit of length 3..32 repeats >= 2 times covering >= 75% of the password.
  const size_t n = lower_pw.size();
  const size_t max_unit = std::min<size_t>(n / 2, 32);
  for (size_t unit = 3; unit <= max_unit; ++unit) {
    const std::string_view base = lower_pw.substr(0, unit);
    size_t reps = 1;
    while ((reps + 1) * unit <= n &&
           lower_pw.substr(reps * unit, unit) == base) {
      ++reps;
    }
    if (reps >= 2 && reps * unit * 4 >= n * 3) {
      const std::string_view base_i = leet_i.substr(0, unit);
      const std::string_view base_l = leet_l.substr(0, unit);
      if (BinarySearchCommon(base) || BinarySearchCommon(base_i) ||
          BinarySearchCommon(base_l) || check_stripped(base)) {
        return CommonMatchKind::kTrivialMutation;
      }
      break;
    }
  }

  // Also check leetspeak-normalized core after stripping non-alpha affixes from
  // the raw lower password (so "P@ssw0rd2024!" -> strip "2024!" -> "p@ssw0rd"
  // -> leet -> "password").
  size_t raw_start = 0;
  size_t raw_end = lower_pw.size();
  while (raw_start < raw_end &&
         (IsAsciiDigit(lower_pw[raw_start]) ||
          IsAsciiSymbolOrSpace(lower_pw[raw_start]))) {
    // Stop if this char is a leetspeak char immediately adjacent to a letter
    // inside the core (e.g. leading '!' only if followed by another symbol).
    if ((lower_pw[raw_start] == '@' || lower_pw[raw_start] == '$') &&
        raw_start + 1 < raw_end && IsAsciiAlpha(lower_pw[raw_start + 1])) {
      break;
    }
    ++raw_start;
  }
  while (raw_end > raw_start &&
         (IsAsciiDigit(lower_pw[raw_end - 1]) ||
          IsAsciiSymbolOrSpace(lower_pw[raw_end - 1]))) {
    --raw_end;
  }
  const size_t outer_affixes = raw_start + (lower_pw.size() - raw_end);
  if (outer_affixes > 0 && outer_affixes <= 5 && raw_end > raw_start &&
      (raw_end - raw_start) >= 4) {
    const std::string_view sub_i = leet_i.substr(raw_start, raw_end - raw_start);
    const std::string_view sub_l = leet_l.substr(raw_start, raw_end - raw_start);
    if (BinarySearchCommon(sub_i) || BinarySearchCommon(sub_l)) {
      return CommonMatchKind::kTrivialMutation;
    }
  }

  return CommonMatchKind::kNone;
}

// ============================================================================
// Pattern detectors (keyboard walks, sequences, repeats, dates, context)
// ============================================================================

char UnshiftUsQwerty(char c) {
  switch (c) {
    case '~':
      return '`';
    case '!':
      return '1';
    case '@':
      return '2';
    case '#':
      return '3';
    case '$':
      return '4';
    case '%':
      return '5';
    case '^':
      return '6';
    case '&':
      return '7';
    case '*':
      return '8';
    case '(':
      return '9';
    case ')':
      return '0';
    case '_':
      return '-';
    case '+':
      return '=';
    case '{':
      return '[';
    case '}':
      return ']';
    case '|':
      return '\\';
    case ':':
      return ';';
    case '"':
      return '\'';
    case '<':
      return ',';
    case '>':
      return '.';
    case '?':
      return '/';
    default:
      return ToAsciiLower(c);
  }
}

void MarkRange(std::vector<uint8_t>* mask, size_t start, size_t len) {
  if (!mask || start >= mask->size()) {
    return;
  }
  const size_t end = std::min(mask->size(), start + len);
  for (size_t i = start; i < end; ++i) {
    (*mask)[i] = 1;
  }
}

bool RangeAllMasked(const std::vector<uint8_t>& mask,
                    size_t start,
                    size_t len) {
  if (start >= mask.size() || len == 0) {
    return true;
  }
  const size_t end = std::min(mask.size(), start + len);
  for (size_t i = start; i < end; ++i) {
    if (mask[i] == 0) {
      return false;
    }
  }
  return true;
}

constexpr std::array<std::string_view, 4> kQwertyRows = {
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
};

constexpr std::array<std::string_view, 28> kQwertyMultiRowPatterns = {
    "1qaz",     "2wsx",     "3edc",     "4rfv",     "5tgb",     "6yhn",
    "7ujm",     "8ik,",     "9ol.",     "0p;/",     "zaq1",     "xsw2",
    "cde3",     "vfr4",     "bgt5",     "nhy6",     "mju7",     "qazwsx",
    "wsxedc",   "edcrfv",   "rfvtgb",   "tgbyhn",   "yhnujm",   "1q2w3e",
    "qweasd",   "asdzxc",   "147258",   "741852",
};

bool LookupQwertyRowCol(char c, int* out_row, int* out_col) {
  for (size_t r = 0; r < kQwertyRows.size(); ++r) {
    const size_t pos = kQwertyRows[r].find(c);
    if (pos != std::string_view::npos) {
      *out_row = static_cast<int>(r);
      *out_col = static_cast<int>(pos);
      return true;
    }
  }
  return false;
}

size_t DetectKeyboardWalks(std::string_view unshifted,
                           std::vector<uint8_t>* weak_mask) {
  size_t hits = 0;
  const size_t n = unshifted.size();
  if (n < 4) {
    return 0;
  }

  // 1. Monotonic single-row runs of length >= 4 (step +1 or -1).
  size_t i = 0;
  while (i + 3 < n) {
    int r0 = -1;
    int c0 = -1;
    int r1 = -1;
    int c1 = -1;
    if (!LookupQwertyRowCol(unshifted[i], &r0, &c0) ||
        !LookupQwertyRowCol(unshifted[i + 1], &r1, &c1) || r0 != r1) {
      ++i;
      continue;
    }
    const int step = c1 - c0;
    if (step != 1 && step != -1) {
      ++i;
      continue;
    }
    size_t run_end = i + 2;
    int prev_c = c1;
    while (run_end < n) {
      int rn = -1;
      int cn = -1;
      if (!LookupQwertyRowCol(unshifted[run_end], &rn, &cn) || rn != r0 ||
          cn - prev_c != step) {
        break;
      }
      prev_c = cn;
      ++run_end;
    }
    const size_t run_len = run_end - i;
    if (run_len >= 4) {
      MarkRange(weak_mask, i, run_len);
      ++hits;
      i = run_end;
    } else {
      ++i;
    }
  }

  // 2. Vertical/diagonal column and alternating multi-row walks.
  for (std::string_view pat : kQwertyMultiRowPatterns) {
    size_t pos = unshifted.find(pat);
    while (pos != std::string_view::npos) {
      MarkRange(weak_mask, pos, pat.size());
      ++hits;
      pos = unshifted.find(pat, pos + pat.size());
    }
  }

  return hits;
}

size_t DetectSequentialPatterns(std::string_view lower_pw,
                                std::vector<uint8_t>* weak_mask) {
  size_t hits = 0;
  const size_t n = lower_pw.size();
  if (n < 4) {
    return 0;
  }

  size_t i = 0;
  while (i + 3 < n) {
    const char c0 = lower_pw[i];
    const char c1 = lower_pw[i + 1];
    const bool both_alpha = IsAsciiLower(c0) && IsAsciiLower(c1);
    const bool both_digit = IsAsciiDigit(c0) && IsAsciiDigit(c1);
    if (!both_alpha && !both_digit) {
      ++i;
      continue;
    }
    const int step = static_cast<int>(c1) - static_cast<int>(c0);
    if (step != 1 && step != -1) {
      ++i;
      continue;
    }
    size_t run_end = i + 2;
    while (run_end < n) {
      const char prev = lower_pw[run_end - 1];
      const char cur = lower_pw[run_end];
      const bool same_kind = (both_alpha && IsAsciiLower(cur)) ||
                             (both_digit && IsAsciiDigit(cur));
      if (!same_kind || static_cast<int>(cur) - static_cast<int>(prev) != step) {
        break;
      }
      ++run_end;
    }
    const size_t run_len = run_end - i;
    if (run_len >= 4) {
      MarkRange(weak_mask, i, run_len);
      ++hits;
      i = run_end;
    } else {
      ++i;
    }
  }

  return hits;
}

size_t DetectRepeatedSubstrings(const std::vector<uint32_t>& codepoints,
                                std::vector<uint8_t>* weak_mask) {
  size_t hits = 0;
  const size_t n = codepoints.size();
  if (n < 3) {
    return 0;
  }

  // 1. Single-character runs of length >= 3 (e.g. "aaa", "1111").
  size_t i = 0;
  while (i < n) {
    size_t j = i + 1;
    while (j < n && codepoints[j] == codepoints[i]) {
      ++j;
    }
    if (j - i >= 3) {
      // Leave the first character unmasked; mark all repeated copies weak.
      if (!RangeAllMasked(*weak_mask, i + 1, j - i - 1)) {
        MarkRange(weak_mask, i + 1, j - i - 1);
      }
      ++hits;
    }
    i = j;
  }

  // 2. Consecutive repeated blocks:
  //    - unit len 2 repeated >= 3 times (e.g. "121212", "ababab"), or
  //      repeated >= 2 times when it covers >= 50% of the password (e.g. "1212")
  //    - unit len >= 3 repeated >= 2 times consecutively (e.g. "abcabc")
  // Track repeated spans in a local mask so larger multiples of an already-
  // detected base unit (e.g. unit=8 after unit=4 on "1234"*8) are not
  // double-counted.
  std::vector<uint8_t> repeat_covered(n, 0);
  ScopedVectorCleanse<uint8_t> rep_cov_guard(&repeat_covered);

  const size_t max_unit = std::min<size_t>(n / 2, 32);
  for (size_t unit = 2; unit <= max_unit; ++unit) {
    size_t pos = 0;
    while (pos + unit * 2 <= n) {
      size_t reps = 1;
      while (pos + (reps + 1) * unit <= n) {
        bool eq = true;
        for (size_t k = 0; k < unit; ++k) {
          if (codepoints[pos + k] != codepoints[pos + reps * unit + k]) {
            eq = false;
            break;
          }
        }
        if (!eq) {
          break;
        }
        ++reps;
      }
      const bool significant =
          (unit >= 3 && reps >= 2) ||
          (unit == 2 && (reps >= 3 || reps * unit * 2 >= n));
      if (significant) {
        const size_t tail_start = pos + unit;
        const size_t tail_len = (reps - 1) * unit;
        if (!RangeAllMasked(repeat_covered, tail_start, tail_len)) {
          MarkRange(weak_mask, tail_start, tail_len);
          MarkRange(&repeat_covered, tail_start, tail_len);
          ++hits;
        }
        pos += reps * unit;
      } else {
        ++pos;
      }
    }
  }

  // 3. Non-adjacent repeated substrings of length >= 4 (case-insensitive for
  //    ASCII, e.g. "dragon-dragon" or "blue123blue"). Skip already-covered
  //    repeat positions to avoid quadratic overlap inflation.
  if (n >= 8) {
    std::vector<uint32_t> folded(n);
    ScopedVectorCleanse<uint32_t> folded_guard(&folded);
    for (size_t idx = 0; idx < n; ++idx) {
      const uint32_t cp = codepoints[idx];
      folded[idx] =
          (cp >= 'A' && cp <= 'Z') ? (cp - 'A' + 'a') : cp;
    }
    const size_t scan_limit = std::min<size_t>(n, 128);
    constexpr size_t kMinNonAdjacentRepeat = 4;
    for (size_t start = 0; start + kMinNonAdjacentRepeat <= scan_limit;
         ++start) {
      if (repeat_covered[start] != 0) {
        continue;
      }
      for (size_t other = start + kMinNonAdjacentRepeat;
           other + kMinNonAdjacentRepeat <= scan_limit; ++other) {
        if (repeat_covered[other] != 0) {
          continue;
        }
        size_t match_len = 0;
        while (other + match_len < scan_limit &&
               start + match_len < other &&
               folded[start + match_len] == folded[other + match_len]) {
          ++match_len;
        }
        if (match_len >= kMinNonAdjacentRepeat &&
            !RangeAllMasked(repeat_covered, other, match_len)) {
          MarkRange(weak_mask, other, match_len);
          MarkRange(&repeat_covered, other, match_len);
          ++hits;
          other += match_len - 1;
        }
      }
    }
  }

  return hits;
}

bool ParseTwoDigits(std::string_view s, size_t pos, int* out_val) {
  if (pos + 2 > s.size() || !IsAsciiDigit(s[pos]) ||
      !IsAsciiDigit(s[pos + 1])) {
    return false;
  }
  *out_val = (s[pos] - '0') * 10 + (s[pos + 1] - '0');
  return true;
}

bool ParseFourDigitYear(std::string_view s, size_t pos, int* out_year) {
  if (pos + 4 > s.size()) {
    return false;
  }
  int y = 0;
  for (size_t k = 0; k < 4; ++k) {
    if (!IsAsciiDigit(s[pos + k])) {
      return false;
    }
    y = y * 10 + (s[pos + k] - '0');
  }
  if (y < 1900 || y > 2099) {
    return false;
  }
  *out_year = y;
  return true;
}

bool IsValidMonthDay(int month, int day) {
  return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

constexpr std::array<std::string_view, 24> kMonthTokens = {
    "january", "february", "march",     "april",   "may",  "june",
    "july",    "august",   "september", "october", "november", "december",
    "jan",     "feb",      "mar",       "apr",     "jun",  "jul",
    "aug",     "sep",      "sept",      "oct",     "nov",  "dec",
};

size_t DetectCalendarDatesAndYears(std::string_view lower_pw,
                                   std::vector<uint8_t>* weak_mask) {
  size_t hits = 0;
  const size_t n = lower_pw.size();
  if (n < 4) {
    return 0;
  }

  std::vector<uint8_t> date_covered(n, 0);
  ScopedVectorCleanse<uint8_t> date_cov_guard(&date_covered);

  // 1. Delimited dates: YYYY[-/.]MM[-/.]DD or MM[-/.]DD[-/.](YYYY|YY).
  for (size_t i = 0; i < n; ++i) {
    if (!IsAsciiDigit(lower_pw[i])) {
      continue;
    }
    // Check YYYY sep MM sep DD
    int year = 0;
    if (ParseFourDigitYear(lower_pw, i, &year) && i + 4 < n) {
      const char sep = lower_pw[i + 4];
      if (sep == '-' || sep == '/' || sep == '.') {
        int mm = 0;
        int dd = 0;
        if (ParseTwoDigits(lower_pw, i + 5, &mm) && i + 7 < n &&
            lower_pw[i + 7] == sep && ParseTwoDigits(lower_pw, i + 8, &dd) &&
            IsValidMonthDay(mm, dd)) {
          MarkRange(weak_mask, i, 10);
          MarkRange(&date_covered, i, 10);
          ++hits;
          i += 9;
          continue;
        }
      }
    }
    // Check MM sep DD sep YYYY or YY
    int a = 0;
    int b = 0;
    if (ParseTwoDigits(lower_pw, i, &a) && i + 2 < n) {
      const char sep = lower_pw[i + 2];
      if ((sep == '-' || sep == '/' || sep == '.') &&
          ParseTwoDigits(lower_pw, i + 3, &b) && i + 5 < n &&
          lower_pw[i + 5] == sep &&
          (IsValidMonthDay(a, b) || IsValidMonthDay(b, a))) {
        int y4 = 0;
        int y2 = 0;
        if (ParseFourDigitYear(lower_pw, i + 6, &y4)) {
          MarkRange(weak_mask, i, 10);
          MarkRange(&date_covered, i, 10);
          ++hits;
          i += 9;
          continue;
        }
        if (ParseTwoDigits(lower_pw, i + 6, &y2) &&
            (i + 8 == n || !IsAsciiDigit(lower_pw[i + 8]))) {
          MarkRange(weak_mask, i, 8);
          MarkRange(&date_covered, i, 8);
          ++hits;
          i += 7;
          continue;
        }
      }
    }
  }

  // 2. Digit runs: compact 8-digit dates (YYYYMMDD / MMDDYYYY / DDMMYYYY),
  //    6-digit dates (YYMMDD / MMDDYY), or standalone 4-digit years (1900..2099).
  size_t pos = 0;
  while (pos < n) {
    if (!IsAsciiDigit(lower_pw[pos])) {
      ++pos;
      continue;
    }
    size_t end = pos;
    while (end < n && IsAsciiDigit(lower_pw[end])) {
      ++end;
    }
    bool already_covered = true;
    for (size_t k = pos; k < end; ++k) {
      if (date_covered[k] == 0) {
        already_covered = false;
        break;
      }
    }
    if (already_covered) {
      pos = end;
      continue;
    }
    const size_t dlen = end - pos;
    if (dlen == 4) {
      int year = 0;
      if (ParseFourDigitYear(lower_pw, pos, &year)) {
        MarkRange(weak_mask, pos, 4);
        MarkRange(&date_covered, pos, 4);
        ++hits;
      }
    } else if (dlen == 8) {
      int y = 0;
      int m = 0;
      int d = 0;
      const bool ymd = ParseFourDigitYear(lower_pw, pos, &y) &&
                       ParseTwoDigits(lower_pw, pos + 4, &m) &&
                       ParseTwoDigits(lower_pw, pos + 6, &d) &&
                       IsValidMonthDay(m, d);
      const bool mdy_or_dmy =
          ParseTwoDigits(lower_pw, pos, &m) &&
          ParseTwoDigits(lower_pw, pos + 2, &d) &&
          ParseFourDigitYear(lower_pw, pos + 4, &y) &&
          (IsValidMonthDay(m, d) || IsValidMonthDay(d, m));
      if (ymd || mdy_or_dmy) {
        MarkRange(weak_mask, pos, 8);
        MarkRange(&date_covered, pos, 8);
        ++hits;
      }
    } else if (dlen == 6) {
      // Compact YYMMDD or MMDDYY where month+day are valid.
      int a = 0;
      int b = 0;
      int c = 0;
      if (ParseTwoDigits(lower_pw, pos, &a) &&
          ParseTwoDigits(lower_pw, pos + 2, &b) &&
          ParseTwoDigits(lower_pw, pos + 4, &c)) {
        const bool ymd6 = IsValidMonthDay(b, c);
        const bool mdy6 = IsValidMonthDay(a, b) || IsValidMonthDay(b, a);
        if (ymd6 || mdy6) {
          MarkRange(weak_mask, pos, 6);
          MarkRange(&date_covered, pos, 6);
          ++hits;
        }
      }
    }
    pos = end;
  }

  // 3. Month name + 2- or 4-digit year/day (e.g. "jan2025", "dec99", "march24").
  for (std::string_view month : kMonthTokens) {
    size_t mpos = lower_pw.find(month);
    while (mpos != std::string_view::npos) {
      const size_t after = mpos + month.size();
      const bool left_boundary = (mpos == 0 || !IsAsciiAlpha(lower_pw[mpos - 1]));
      if (left_boundary && after < n) {
        size_t num_start = after;
        if (lower_pw[num_start] == '-' || lower_pw[num_start] == '_' ||
            lower_pw[num_start] == ' ' || lower_pw[num_start] == '.') {
          ++num_start;
        }
        int y4 = 0;
        int d2 = 0;
        if (ParseFourDigitYear(lower_pw, num_start, &y4)) {
          MarkRange(weak_mask, mpos, (num_start + 4) - mpos);
          ++hits;
        } else if (ParseTwoDigits(lower_pw, num_start, &d2) &&
                   (num_start + 2 == n || !IsAsciiDigit(lower_pw[num_start + 2]))) {
          MarkRange(weak_mask, mpos, (num_start + 2) - mpos);
          ++hits;
        }
      }
      mpos = lower_pw.find(month, after);
    }
  }

  return hits;
}

bool IsGenericDomainLabel(std::string_view label) {
  constexpr std::array<std::string_view, 22> kGeneric = {
      "app", "auth", "co",  "com", "dev", "edu", "gov", "http",
      "https", "info", "invalid", "io", "login", "mail", "net", "org",
      "signin", "sso", "uk", "us", "web", "www",
  };
  return std::find(kGeneric.begin(), kGeneric.end(), label) != kGeneric.end();
}

void AppendUniqueToken(std::vector<std::string>* out, std::string_view raw) {
  if (raw.size() < 3 || out->size() >= 32) {
    return;
  }
  std::string lowered;
  lowered.reserve(raw.size());
  for (char c : raw) {
    lowered.push_back(ToAsciiLower(c));
  }
  if (std::find(out->begin(), out->end(), lowered) == out->end()) {
    out->push_back(std::move(lowered));
  } else {
    CleanseString(&lowered);
  }
}

void ExtractSplitTokens(std::string_view raw,
                        bool skip_generic_labels,
                        std::vector<std::string>* out) {
  if (raw.empty()) {
    return;
  }
  // Strip scheme and path if caller passed a full URL as site_host.
  std::string_view s = raw;
  const size_t scheme = s.find("://");
  if (scheme != std::string_view::npos) {
    s.remove_prefix(scheme + 3);
  }
  const size_t slash = s.find_first_of("/?#");
  if (slash != std::string_view::npos) {
    s = s.substr(0, slash);
  }
  const size_t colon = s.find(':');
  if (colon != std::string_view::npos && !s.empty() && s.front() != '[') {
    s = s.substr(0, colon);
  }

  // Split on common separators and collect meaningful parts (len >= 3).
  size_t i = 0;
  while (i < s.size()) {
    while (i < s.size() && !IsAsciiAlnum(s[i])) {
      ++i;
    }
    const size_t start = i;
    while (i < s.size() && IsAsciiAlnum(s[i])) {
      ++i;
    }
    if (i > start) {
      std::string_view part = s.substr(start, i - start);
      if (part.size() >= 3) {
        std::string lower_part;
        ScopedStringCleanse part_guard(&lower_part);
        lower_part.reserve(part.size());
        for (char c : part) {
          lower_part.push_back(ToAsciiLower(c));
        }
        if (!skip_generic_labels || !IsGenericDomainLabel(lower_part)) {
          AppendUniqueToken(out, lower_part);
        }
      }
    }
  }
}

void CollectContextTokens(const PasswordAuditContext& context,
                          std::vector<std::string>* user_tokens,
                          std::vector<std::string>* site_tokens) {
  if (!context.username.empty()) {
    AppendUniqueToken(user_tokens, context.username);
    ExtractSplitTokens(context.username, false, user_tokens);
  }
  if (!context.email.empty()) {
    const size_t at = context.email.find('@');
    if (at != std::string_view::npos) {
      const std::string_view local = context.email.substr(0, at);
      const std::string_view domain = context.email.substr(at + 1);
      AppendUniqueToken(user_tokens, local);
      ExtractSplitTokens(local, false, user_tokens);
      ExtractSplitTokens(domain, true, user_tokens);
    } else {
      AppendUniqueToken(user_tokens, context.email);
      ExtractSplitTokens(context.email, false, user_tokens);
    }
  }
  for (std::string_view extra : context.extra_context_tokens) {
    AppendUniqueToken(user_tokens, extra);
    ExtractSplitTokens(extra, false, user_tokens);
  }
  if (!context.site_host.empty()) {
    ExtractSplitTokens(context.site_host, true, site_tokens);
  }
}

size_t MatchContextTokens(std::string_view lower_pw,
                          std::string_view leet_i,
                          std::string_view leet_l,
                          const std::vector<std::string>& tokens,
                          std::vector<uint8_t>* weak_mask) {
  size_t hits = 0;
  auto match_one = [&](std::string_view needle) {
    if (needle.size() < 3) {
      return;
    }
    const std::array<std::string_view, 3> haystacks = {lower_pw, leet_i, leet_l};
    for (std::string_view hay : haystacks) {
      size_t pos = hay.find(needle);
      if (pos != std::string_view::npos) {
        MarkRange(weak_mask, pos, needle.size());
        ++hits;
        return;
      }
    }
  };

  for (const std::string& tok : tokens) {
    match_one(tok);
    if (tok.size() >= 4) {
      std::string rev(tok.rbegin(), tok.rend());
      ScopedStringCleanse rev_guard(&rev);
      match_one(rev);
    }
  }
  return hits;
}

PasswordStrength CapStrength(PasswordStrength current, PasswordStrength cap) {
  return (static_cast<int>(current) > static_cast<int>(cap)) ? cap : current;
}

std::string BuildAuditSummary(PasswordStrength strength,
                              bool matched_common,
                              bool contains_personal) {
  if (matched_common) {
    return "Very weak password: matches a widely leaked common password.";
  }
  if (contains_personal && strength <= PasswordStrength::kWeak) {
    return "Weak password: includes your account or site details.";
  }
  switch (strength) {
    case PasswordStrength::kVeryWeak:
      return "Very weak password: can be guessed almost immediately.";
    case PasswordStrength::kWeak:
      return "Weak password: vulnerable to offline guessing attacks.";
    case PasswordStrength::kFair:
      return "Fair password: usable temporarily, but stronger options exist.";
    case PasswordStrength::kStrong:
      return "Strong password: resists common guessing and brute-force attacks.";
    case PasswordStrength::kVeryStrong:
      return "Very strong password: high entropy with no weak patterns found.";
  }
  return "Password audit complete.";
}

}  // namespace

void CleanseMemory(void* data, size_t size) {
  if (!data || size == 0) {
    return;
  }
#if defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL)
  OPENSSL_cleanse(data, size);
#elif defined(_WIN32)
  ::SecureZeroMemory(data, size);
#else
  volatile uint8_t* ptr = static_cast<volatile uint8_t*>(data);
  for (size_t i = 0; i < size; ++i) {
    ptr[i] = 0;
  }
#endif
  std::atomic_signal_fence(std::memory_order_seq_cst);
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

bool ConstantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len) {
  if (len == 0) {
    return true;
  }
  if (!a || !b) {
    return false;
  }
#if defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL)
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

bool IsCommonBreachedPassword(std::string_view candidate) {
  if (candidate.empty() || candidate.size() > 64) {
    return false;
  }
  std::string lowered;
  ScopedStringCleanse guard(&lowered);
  lowered.reserve(candidate.size());
  for (char c : candidate) {
    lowered.push_back(ToAsciiLower(c));
  }
  return BinarySearchCommon(lowered);
}

PasswordAuditResult AuditPasswordStrength(std::string_view password,
                                          const PasswordAuditContext& context) {
  PasswordAuditResult result;
  result.classes.byte_length = password.size();

  if (password.empty()) {
    result.strength = PasswordStrength::kVeryWeak;
    result.finding_mask |= PasswordFindingBit(PasswordFinding::kEmpty);
    result.summary = "No password entered yet.";
    result.tips.push_back(
        "Enter a unique password of at least 12 characters, or a 4-word "
        "passphrase.");
    return result;
  }

  std::string_view analyzed = password;
  if (analyzed.size() > kMaxAnalyzedPasswordBytes) {
    analyzed = analyzed.substr(0, kMaxAnalyzedPasswordBytes);
    result.input_truncated = true;
  }

  // Decode UTF-8 codepoints (scrubbed on scope exit).
  std::vector<uint32_t> codepoints;
  ScopedVectorCleanse<uint32_t> cp_guard(&codepoints);
  DecodeUtf8Codepoints(analyzed, &codepoints);

  const size_t cp_len = codepoints.size();
  result.classes.length = cp_len;

  // Classify character classes and build normalized ASCII view (1:1 aligned
  // with codepoints so weak_mask indices match across all detectors).
  std::string lower_aligned;
  ScopedStringCleanse lower_guard(&lower_aligned);
  lower_aligned.reserve(cp_len);

  std::string unshifted_aligned;
  ScopedStringCleanse unshift_guard(&unshifted_aligned);
  unshifted_aligned.reserve(cp_len);

  for (uint32_t cp : codepoints) {
    if (cp < 0x80u) {
      const char ch = static_cast<char>(cp);
      if (IsAsciiLower(ch)) {
        ++result.classes.lowercase;
      } else if (IsAsciiUpper(ch)) {
        ++result.classes.uppercase;
      } else if (IsAsciiDigit(ch)) {
        ++result.classes.digits;
      } else {
        ++result.classes.symbols;
      }
      lower_aligned.push_back(ToAsciiLower(ch));
      unshifted_aligned.push_back(UnshiftUsQwerty(ch));
    } else {
      ++result.classes.non_ascii;
      lower_aligned.push_back('\x1f');
      unshifted_aligned.push_back('\x1f');
    }
  }

  uint32_t pool_size = 0;
  uint32_t class_count = 0;
  if (result.classes.lowercase > 0) {
    pool_size += 26;
    ++class_count;
  }
  if (result.classes.uppercase > 0) {
    pool_size += 26;
    ++class_count;
  }
  if (result.classes.digits > 0) {
    pool_size += 10;
    ++class_count;
  }
  if (result.classes.symbols > 0) {
    pool_size += 33;
    ++class_count;
  }
  if (result.classes.non_ascii > 0) {
    pool_size += 64;
    ++class_count;
  }
  result.classes.class_count = class_count;

  // Compute exact Shannon entropy over codepoints (H * N) and unique count.
  std::vector<uint32_t> sorted_cp = codepoints;
  ScopedVectorCleanse<uint32_t> sorted_guard(&sorted_cp);
  std::sort(sorted_cp.begin(), sorted_cp.end());

  size_t unique_chars = 0;
  double shannon_per_char = 0.0;
  const double inv_n = 1.0 / static_cast<double>(cp_len);
  size_t idx = 0;
  while (idx < sorted_cp.size()) {
    size_t run = idx + 1;
    while (run < sorted_cp.size() && sorted_cp[run] == sorted_cp[idx]) {
      ++run;
    }
    const double p = static_cast<double>(run - idx) * inv_n;
    if (p > 0.0) {
      shannon_per_char -= p * std::log2(p);
    }
    ++unique_chars;
    idx = run;
  }
  result.classes.unique_chars = unique_chars;
  result.shannon_bits = shannon_per_char * static_cast<double>(cp_len);

  // Build leetspeak-normalized forms (both scrubbed via RAII).
  std::string leet_i;
  ScopedStringCleanse leet_i_guard(&leet_i);
  BuildLeetNormalized(lower_aligned, /*one_as_l=*/false, &leet_i);

  std::string leet_l;
  ScopedStringCleanse leet_l_guard(&leet_l);
  BuildLeetNormalized(lower_aligned, /*one_as_l=*/true, &leet_l);

  // Track characters explained by weak/predictable patterns.
  std::vector<uint8_t> weak_mask(cp_len, 0);
  ScopedVectorCleanse<uint8_t> mask_guard(&weak_mask);

  // 1. Common breached passwords table (exact + trivial leetspeak/affix +
  //    repeated common base unit).
  const CommonMatchKind common_match =
      CheckCommonPasswordMatch(lower_aligned, leet_i, leet_l);
  if (common_match != CommonMatchKind::kNone) {
    result.matched_common_password = true;
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kCommonBreachedPassword);
  }

  // 2. Keyboard walks (QWERTY rows, shifted rows, vertical/diagonal columns).
  const size_t walk_hits = DetectKeyboardWalks(unshifted_aligned, &weak_mask);
  if (walk_hits > 0) {
    result.has_keyboard_walk = true;
    result.finding_mask |= PasswordFindingBit(PasswordFinding::kKeyboardWalk);
  }

  // 3. Sequential runs (abcd, 1234, 9876, zyxw).
  const size_t seq_hits = DetectSequentialPatterns(lower_aligned, &weak_mask);
  if (seq_hits > 0) {
    result.has_sequential_pattern = true;
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kSequentialPattern);
  }

  // 4. Repeated characters and repeated substrings.
  const size_t repeat_hits = DetectRepeatedSubstrings(codepoints, &weak_mask);
  if (repeat_hits > 0) {
    result.has_repeated_substring = true;
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kRepeatedCharactersOrSubstring);
  }

  // 5. Calendar years and dates.
  const size_t date_hits =
      DetectCalendarDatesAndYears(lower_aligned, &weak_mask);
  if (date_hits > 0) {
    result.has_calendar_date = true;
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kCalendarDateOrYear);
  }

  // 6. Embedded username / email / site-host context tokens.
  std::vector<std::string> user_tokens;
  ScopedStringVectorCleanse user_tok_guard(&user_tokens);
  std::vector<std::string> site_tokens;
  ScopedStringVectorCleanse site_tok_guard(&site_tokens);
  CollectContextTokens(context, &user_tokens, &site_tokens);

  const size_t user_hits = MatchContextTokens(
      lower_aligned, leet_i, leet_l, user_tokens, &weak_mask);
  const size_t site_hits = MatchContextTokens(
      lower_aligned, leet_i, leet_l, site_tokens, &weak_mask);
  if (user_hits > 0) {
    result.contains_personal_or_site_info = true;
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kContainsUsernameOrEmail);
  }
  if (site_hits > 0) {
    result.contains_personal_or_site_info = true;
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kContainsSiteHost);
  }

  // 7. Length & character class findings.
  if (cp_len < kRecommendedMinLength) {
    result.finding_mask |= PasswordFindingBit(PasswordFinding::kTooShort);
  }
  if (class_count <= 1) {
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kSingleCharacterClass);
  } else if (class_count == 2 && cp_len < kStrongMinLength) {
    result.finding_mask |=
        PasswordFindingBit(PasswordFinding::kLimitedCharacterClasses);
  }

  // 8. Effective entropy computation.
  // Count distinct contiguous masked spans rather than raw overlapping detector
  // hits, and cap pattern_credit tightly so repeated weak patterns can never
  // inflate effective entropy.
  size_t unmasked_chars = 0;
  size_t masked_chars = 0;
  size_t contiguous_masked_spans = 0;
  for (size_t i = 0; i < weak_mask.size(); ++i) {
    if (weak_mask[i] == 0) {
      ++unmasked_chars;
    } else {
      ++masked_chars;
      if (i == 0 || weak_mask[i - 1] == 0) {
        ++contiguous_masked_spans;
      }
    }
  }

  const double bits_per_char =
      (pool_size > 1) ? std::log2(static_cast<double>(pool_size)) : 0.0;
  double effective_bits = 0.0;

  if (unique_chars <= 1) {
    // All characters identical (e.g. "aaaaaaaaaaaa").
    effective_bits = std::min(bits_per_char, 6.0);
  } else {
    const double max_empirical_h = std::log2(
        static_cast<double>(std::min<size_t>(cp_len, pool_size)));
    const double diversity =
        (max_empirical_h > 0.0)
            ? std::clamp(shannon_per_char / max_empirical_h, 0.0, 1.0)
            : 0.0;

    const double unmasked_bits = static_cast<double>(unmasked_chars) *
                                 bits_per_char * (0.25 + 0.75 * diversity);
    const double pattern_credit =
        std::min<double>(static_cast<double>(contiguous_masked_spans) * 2.0,
                         8.0);
    effective_bits = unmasked_bits + pattern_credit;

    if (class_count <= 1 && cp_len < kStrongMinLength) {
      effective_bits *= 0.85;
    }
  }

  // Apply strict caps for known breached passwords.
  if (common_match == CommonMatchKind::kExact) {
    effective_bits = std::min(effective_bits, 8.0);
  } else if (common_match == CommonMatchKind::kTrivialMutation) {
    effective_bits = std::min(effective_bits, 20.0);
  }

  if (effective_bits < 0.0) {
    effective_bits = 0.0;
  }
  // Round to 1 decimal place for stable, clean reporting.
  result.effective_bits = std::round(effective_bits * 10.0) / 10.0;
  result.shannon_bits = std::round(result.shannon_bits * 10.0) / 10.0;

  if (result.effective_bits < 45.0) {
    result.finding_mask |= PasswordFindingBit(PasswordFinding::kLowEntropy);
  }

  // 9. Map effective bits + hard safety caps to PasswordStrength tier.
  PasswordStrength tier = PasswordStrength::kVeryWeak;
  if (result.effective_bits >= 80.0) {
    tier = PasswordStrength::kVeryStrong;
  } else if (result.effective_bits >= 62.0) {
    tier = PasswordStrength::kStrong;
  } else if (result.effective_bits >= 45.0) {
    tier = PasswordStrength::kFair;
  } else if (result.effective_bits >= 28.0) {
    tier = PasswordStrength::kWeak;
  } else {
    tier = PasswordStrength::kVeryWeak;
  }

  if (cp_len < 6) {
    tier = CapStrength(tier, PasswordStrength::kVeryWeak);
  } else if (cp_len < 8) {
    tier = CapStrength(tier, PasswordStrength::kWeak);
  } else if (cp_len < 10) {
    tier = CapStrength(tier, PasswordStrength::kFair);
  } else if (cp_len < kRecommendedMinLength) {
    tier = CapStrength(tier, PasswordStrength::kStrong);
  }

  if (masked_chars * 4 >= cp_len * 3) {
    tier = CapStrength(tier, PasswordStrength::kWeak);
  } else if (masked_chars * 2 >= cp_len) {
    tier = CapStrength(tier, PasswordStrength::kFair);
  }

  if (common_match != CommonMatchKind::kNone) {
    tier = PasswordStrength::kVeryWeak;
  }
  if (result.contains_personal_or_site_info) {
    tier = CapStrength(tier, PasswordStrength::kFair);
  }

  result.strength = tier;
  result.summary = BuildAuditSummary(tier, result.matched_common_password,
                                     result.contains_personal_or_site_info);

  // 10. Plain-language actionable improvement tips (zero em dashes, zero
  //     echoing of the password or personal details).
  if (result.HasFinding(PasswordFinding::kCommonBreachedPassword)) {
    result.tips.push_back(
        "Replace this password immediately; it matches a widely leaked common "
        "password.");
  }
  if (result.HasFinding(PasswordFinding::kContainsUsernameOrEmail) ||
      result.HasFinding(PasswordFinding::kContainsSiteHost)) {
    result.tips.push_back(
        "Remove your username, email address, and website name from the "
        "password.");
  }
  if (result.HasFinding(PasswordFinding::kTooShort)) {
    result.tips.push_back(
        "Use at least 12 characters, or pick a 4-word random passphrase.");
  }
  if (result.HasFinding(PasswordFinding::kKeyboardWalk)) {
    result.tips.push_back(
        "Avoid adjacent keyboard runs such as letter rows or number rows.");
  }
  if (result.HasFinding(PasswordFinding::kSequentialPattern)) {
    result.tips.push_back(
        "Avoid alphabetical or numerical sequences that step in order.");
  }
  if (result.HasFinding(PasswordFinding::kRepeatedCharactersOrSubstring)) {
    result.tips.push_back(
        "Avoid repeating the same characters or words inside your password.");
  }
  if (result.HasFinding(PasswordFinding::kCalendarDateOrYear)) {
    result.tips.push_back(
        "Avoid calendar years or dates, which attackers try early.");
  }
  if ((result.HasFinding(PasswordFinding::kSingleCharacterClass) ||
       result.HasFinding(PasswordFinding::kLimitedCharacterClasses)) &&
      cp_len < kStrongMinLength) {
    result.tips.push_back(
        "Mix uppercase letters, lowercase letters, numbers, and symbols, or "
        "make the password longer.");
  }

  return result;
}

// ============================================================================
// Keyed HMAC-SHA256 Cross-Site Password Reuse Detector
// ============================================================================

ReuseTag ComputeKeyedPasswordTag(std::string_view password,
                                 const ReuseKey& key) {
  std::array<uint8_t, kSha256BlockBytes> ipad{};
  std::array<uint8_t, kSha256BlockBytes> opad{};
  ScopedArrayCleanse<uint8_t, kSha256BlockBytes> ipad_guard(&ipad);
  ScopedArrayCleanse<uint8_t, kSha256BlockBytes> opad_guard(&opad);

  // key.size() == 32 <= kSha256BlockBytes (64), so zero-pad directly per RFC 2104.
  for (size_t i = 0; i < kSha256BlockBytes; ++i) {
    const uint8_t kb = (i < key.size()) ? key[i] : 0u;
    ipad[i] = static_cast<uint8_t>(kb ^ 0x36u);
    opad[i] = static_cast<uint8_t>(kb ^ 0x5Cu);
  }

  std::string_view bounded_pw = password;
  if (bounded_pw.size() > kMaxReuseHashInputBytes) {
    bounded_pw = bounded_pw.substr(0, kMaxReuseHashInputBytes);
  }

  Sha256Hasher inner;
  inner.Update(ipad.data(), ipad.size());
  inner.Update(reinterpret_cast<const uint8_t*>(kReuseDomainTag.data()),
               kReuseDomainTag.size());
  if (!bounded_pw.empty()) {
    inner.Update(reinterpret_cast<const uint8_t*>(bounded_pw.data()),
                 bounded_pw.size());
  }
  std::array<uint8_t, kSha256DigestBytes> inner_digest = inner.Final();
  ScopedArrayCleanse<uint8_t, kSha256DigestBytes> inner_guard(&inner_digest);

  Sha256Hasher outer;
  outer.Update(opad.data(), opad.size());
  outer.Update(inner_digest.data(), inner_digest.size());
  return outer.Final();
}

std::string ReuseTagToHex(const ReuseTag& tag) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(tag.size() * 2);
  for (uint8_t b : tag) {
    out.push_back(kHex[(b >> 4) & 0x0Fu]);
    out.push_back(kHex[b & 0x0Fu]);
  }
  return out;
}

ReuseKey GenerateEphemeralReuseKey() {
  ReuseKey key{};
#if defined(BORING_PASSWORD_HYGIENE_HAS_BORINGSSL)
  RAND_bytes(key.data(), key.size());
#else
  std::random_device rd;
  for (size_t i = 0; i < key.size(); i += 4) {
    const uint32_t word = rd();
    key[i] = static_cast<uint8_t>(word & 0xFFu);
    key[i + 1] = static_cast<uint8_t>((word >> 8) & 0xFFu);
    key[i + 2] = static_cast<uint8_t>((word >> 16) & 0xFFu);
    key[i + 3] = static_cast<uint8_t>((word >> 24) & 0xFFu);
  }
#endif
  return key;
}

PasswordReuseAuditor::PasswordReuseAuditor()
    : key_(GenerateEphemeralReuseKey()), key_valid_(true) {}

PasswordReuseAuditor::PasswordReuseAuditor(const ReuseKey& session_key)
    : key_(session_key), key_valid_(true) {}

PasswordReuseAuditor::~PasswordReuseAuditor() {
  Reset();
}

bool PasswordReuseAuditor::AddCredential(std::string_view site_id,
                                         std::string_view password) {
  if (!key_valid_ || site_id.empty() || password.empty() ||
      total_entries_ >= kMaxReuseEntries) {
    return false;
  }

  ReuseTag tag = ComputeKeyedPasswordTag(password, key_);
  ScopedArrayCleanse<uint8_t, kReuseTagSize> tag_guard(&tag);

  // Normalize site label to trimmed ASCII (preserving caller label).
  std::string site(site_id);

  // Constant-time scan over existing keyed buckets (never short-circuit on
  // match so timing does not leak which bucket matched).
  size_t matched_index = buckets_.size();
  for (size_t i = 0; i < buckets_.size(); ++i) {
    if (ConstantTimeEquals(buckets_[i].tag.data(), tag.data(), kReuseTagSize)) {
      matched_index = i;
    }
  }

  if (matched_index < buckets_.size()) {
    auto& sites = buckets_[matched_index].sites;
    if (std::find(sites.begin(), sites.end(), site) == sites.end()) {
      sites.push_back(std::move(site));
    }
  } else {
    Bucket bucket;
    bucket.tag = tag;
    bucket.sites.push_back(std::move(site));
    buckets_.push_back(std::move(bucket));
  }

  ++total_entries_;
  return true;
}

PasswordReuseReport PasswordReuseAuditor::BuildReport() const {
  PasswordReuseReport report;
  report.total_entries = total_entries_;
  report.unique_passwords = buckets_.size();

  for (const Bucket& bucket : buckets_) {
    if (bucket.sites.size() < 2) {
      continue;
    }
    ReuseGroup group;
    group.group_id = ReuseTagToHex(bucket.tag);
    group.sites = bucket.sites;
    std::sort(group.sites.begin(), group.sites.end());
    report.affected_site_count += group.sites.size();
    report.reused_groups.push_back(std::move(group));
  }

  // Deterministic ordering by first site name, then opaque group_id.
  std::sort(report.reused_groups.begin(), report.reused_groups.end(),
            [](const ReuseGroup& a, const ReuseGroup& b) {
              if (a.sites != b.sites) {
                return a.sites < b.sites;
              }
              return a.group_id < b.group_id;
            });

  report.reused_group_count = report.reused_groups.size();
  if (report.reused_group_count == 0) {
    report.summary = "No reused passwords detected across audited sites.";
  } else if (report.reused_group_count == 1) {
    report.summary =
        "1 reused password group found across " +
        std::to_string(report.affected_site_count) +
        " sites. Give each site its own unique password.";
  } else {
    report.summary =
        std::to_string(report.reused_group_count) +
        " reused password groups found across " +
        std::to_string(report.affected_site_count) +
        " sites. Give each site its own unique password.";
  }

  return report;
}

void PasswordReuseAuditor::Reset() {
  CleanseMemory(key_.data(), key_.size());
  key_valid_ = false;
  for (Bucket& bucket : buckets_) {
    CleanseMemory(bucket.tag.data(), bucket.tag.size());
  }
  buckets_.clear();
  total_entries_ = 0;
}

std::string_view PasswordStrengthToString(PasswordStrength strength) {
  switch (strength) {
    case PasswordStrength::kVeryWeak:
      return "very_weak";
    case PasswordStrength::kWeak:
      return "weak";
    case PasswordStrength::kFair:
      return "fair";
    case PasswordStrength::kStrong:
      return "strong";
    case PasswordStrength::kVeryStrong:
      return "very_strong";
  }
  return "very_weak";
}

std::string_view PasswordFindingToString(PasswordFinding finding) {
  switch (finding) {
    case PasswordFinding::kEmpty:
      return "empty";
    case PasswordFinding::kTooShort:
      return "too_short";
    case PasswordFinding::kSingleCharacterClass:
      return "single_character_class";
    case PasswordFinding::kLimitedCharacterClasses:
      return "limited_character_classes";
    case PasswordFinding::kCommonBreachedPassword:
      return "common_breached_password";
    case PasswordFinding::kKeyboardWalk:
      return "keyboard_walk";
    case PasswordFinding::kSequentialPattern:
      return "sequential_pattern";
    case PasswordFinding::kRepeatedCharactersOrSubstring:
      return "repeated_characters_or_substring";
    case PasswordFinding::kCalendarDateOrYear:
      return "calendar_date_or_year";
    case PasswordFinding::kContainsUsernameOrEmail:
      return "contains_username_or_email";
    case PasswordFinding::kContainsSiteHost:
      return "contains_site_host";
    case PasswordFinding::kLowEntropy:
      return "low_entropy";
  }
  return "empty";
}

}  // namespace boring::password_hygiene
