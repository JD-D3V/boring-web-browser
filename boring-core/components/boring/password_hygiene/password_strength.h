// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSWORD_HYGIENE_PASSWORD_STRENGTH_H_
#define COMPONENTS_BORING_PASSWORD_HYGIENE_PASSWORD_STRENGTH_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::password_hygiene {

// Pure C++20 100% offline password strength auditor and keyed cross-site
// password reuse detector. Strictly bounded, zero network calls, zero logging
// or plaintext persistence, zero em dashes, and RAII OPENSSL_cleanse /
// SecureZeroMemory scrubbing of all internal password-derived buffers.

inline constexpr size_t kMaxAnalyzedPasswordBytes = 1024;
inline constexpr size_t kMaxReuseHashInputBytes = 64 * 1024;
inline constexpr size_t kReuseKeySize = 32;
inline constexpr size_t kReuseTagSize = 32;
inline constexpr size_t kMaxReuseEntries = 4096;
inline constexpr size_t kRecommendedMinLength = 12;
inline constexpr size_t kStrongMinLength = 16;

using ReuseKey = std::array<uint8_t, kReuseKeySize>;
using ReuseTag = std::array<uint8_t, kReuseTagSize>;

enum class PasswordStrength {
  kVeryWeak = 0,
  kWeak,
  kFair,
  kStrong,
  kVeryStrong,
};

enum class PasswordFinding {
  kEmpty = 0,
  kTooShort,
  kSingleCharacterClass,
  kLimitedCharacterClasses,
  kCommonBreachedPassword,
  kKeyboardWalk,
  kSequentialPattern,
  kRepeatedCharactersOrSubstring,
  kCalendarDateOrYear,
  kContainsUsernameOrEmail,
  kContainsSiteHost,
  kLowEntropy,
};

constexpr uint32_t PasswordFindingBit(PasswordFinding finding) {
  return 1u << static_cast<uint32_t>(finding);
}

// Optional non-secret account metadata checked against the password offline so
// passwords containing the user's username, email, or site name are flagged.
struct PasswordAuditContext {
  std::string_view username;
  std::string_view email;
  std::string_view site_host;
  std::vector<std::string_view> extra_context_tokens;
};

struct CharacterClassCounts {
  size_t length = 0;       // UTF-8 code point count (within analyzed window)
  size_t byte_length = 0;  // Original UTF-8 byte length
  size_t lowercase = 0;
  size_t uppercase = 0;
  size_t digits = 0;
  size_t symbols = 0;
  size_t non_ascii = 0;
  size_t unique_chars = 0;
  uint32_t class_count = 0;  // Number of distinct character classes (0..5)
};

// Offline audit verdict. NEVER stores or echoes any part of the plaintext
// password or context tokens inside summary or tips.
struct PasswordAuditResult {
  PasswordStrength strength = PasswordStrength::kVeryWeak;
  double shannon_bits = 0.0;
  double effective_bits = 0.0;
  uint32_t finding_mask = 0;
  CharacterClassCounts classes;
  bool input_truncated = false;
  bool matched_common_password = false;
  bool has_keyboard_walk = false;
  bool has_sequential_pattern = false;
  bool has_repeated_substring = false;
  bool has_calendar_date = false;
  bool contains_personal_or_site_info = false;
  std::string summary;
  std::vector<std::string> tips;

  bool HasFinding(PasswordFinding finding) const {
    return (finding_mask & PasswordFindingBit(finding)) != 0;
  }
};

struct ReuseGroup {
  // Opaque lowercase hex HMAC-SHA256 tag scoped to a single ReuseKey session.
  // Never contains plaintext password material.
  std::string group_id;
  // Sorted, deduplicated site labels sharing this password.
  std::vector<std::string> sites;
};

struct PasswordReuseReport {
  size_t total_entries = 0;
  size_t unique_passwords = 0;
  size_t reused_group_count = 0;
  size_t affected_site_count = 0;
  std::vector<ReuseGroup> reused_groups;
  std::string summary;
};

// Evaluates password strength 100% offline. Scrubs all internal working buffers
// before returning.
PasswordAuditResult AuditPasswordStrength(
    std::string_view password,
    const PasswordAuditContext& context = {});

// Returns true if |candidate| (lowercased) appears in the compact curated
// common breached passwords table.
bool IsCommonBreachedPassword(std::string_view candidate);

// Securely scrubs sensitive memory buffers (OPENSSL_cleanse in Chromium builds,
// SecureZeroMemory on standalone Windows, volatile + compiler fence fallback).
void CleanseMemory(void* data, size_t size);
void CleanseString(std::string* value);

// Constant-time byte comparison (CRYPTO_memcmp in Chromium builds, volatile
// XOR accumulator in standalone builds).
bool ConstantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len);

// Computes a domain-separated 32-byte keyed HMAC-SHA256 tag for cross-site
// reuse grouping. Scrubs all intermediate hash state and key pads via RAII.
ReuseTag ComputeKeyedPasswordTag(std::string_view password,
                                 const ReuseKey& key);

// Formats a ReuseTag as 64 lowercase ASCII hex characters.
std::string ReuseTagToHex(const ReuseTag& tag);

// Generates a fresh 256-bit ephemeral session key (BoringSSL RAND_bytes in
// Chromium builds, OS CSPRNG via std::random_device in standalone builds).
ReuseKey GenerateEphemeralReuseKey();

// Bounded cross-site password reuse auditor.
// NEVER stores or logs plaintext passwords: each credential is immediately
// converted to a keyed HMAC-SHA256 tag and compared in constant time. All keys
// and tags are scrubbed on Reset() and destruction.
class PasswordReuseAuditor {
 public:
  PasswordReuseAuditor();
  explicit PasswordReuseAuditor(const ReuseKey& session_key);
  PasswordReuseAuditor(const PasswordReuseAuditor&) = delete;
  PasswordReuseAuditor& operator=(const PasswordReuseAuditor&) = delete;
  ~PasswordReuseAuditor();

  // Records a (site_id, password) pair by hashing |password| with the session
  // key and discarding plaintext immediately. Returns false if either argument
  // is empty, the auditor was Reset(), or kMaxReuseEntries has been reached.
  bool AddCredential(std::string_view site_id, std::string_view password);

  // Builds a deterministic report listing groups where >= 2 distinct sites
  // share the same password.
  PasswordReuseReport BuildReport() const;

  // Scrubs the session key and all stored keyed tags from memory.
  void Reset();

  size_t entry_count() const { return total_entries_; }

 private:
  struct Bucket {
    ReuseTag tag{};
    std::vector<std::string> sites;
  };

  ReuseKey key_{};
  bool key_valid_ = false;
  size_t total_entries_ = 0;
  std::vector<Bucket> buckets_;
};

// Stable ASCII label helpers (zero em dashes).
std::string_view PasswordStrengthToString(PasswordStrength strength);
std::string_view PasswordFindingToString(PasswordFinding finding);

}  // namespace boring::password_hygiene

#endif  // COMPONENTS_BORING_PASSWORD_HYGIENE_PASSWORD_STRENGTH_H_
