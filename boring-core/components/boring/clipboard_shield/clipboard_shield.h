// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CLIPBOARD_SHIELD_CLIPBOARD_SHIELD_H_
#define COMPONENTS_BORING_CLIPBOARD_SHIELD_CLIPBOARD_SHIELD_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace boring::clipboard_shield {

// Pure C++20 Anti-Pastejacking detector and Sensitive Clipboard Auto-Clear
// policy engine. Strictly bounded parsing, zero external dependencies in
// standalone mode (uses BoringSSL OPENSSL_cleanse when compiled in Chromium),
// zero secret logging or persistence, zero network calls, and zero em dashes.

inline constexpr size_t kMaxAnalyzedBytes = 128 * 1024;
inline constexpr size_t kMaxTokensPerScan = 2048;
inline constexpr size_t kMaxAddressesPerScan = 64;
inline constexpr size_t kSha256DigestSize = 32;

inline constexpr uint32_t kMinAutoClearTtlSeconds = 30;
inline constexpr uint32_t kMaxAutoClearTtlSeconds = 300;
inline constexpr uint32_t kDefaultAutoClearTtlSeconds = 60;

using Sha256Digest = std::array<uint8_t, kSha256DigestSize>;

enum class HijackVerdict {
  kClean = 0,
  kSuspicious,
  kBlockedHijack,
};

enum class HijackReason {
  kNone = 0,
  kBenignWhitespaceTrim,
  kBenignTrailingCitation,
  kCryptoAddressSwapped,
  kIbanAddressSwapped,
  kHiddenShellCommand,
  kHiddenNewlinesInjected,
  kAnsiEscapeInjected,
  kCarriageReturnOverwrite,
  kZeroWidthOrBidiInjected,
  kUnexpectedRewrite,
};

constexpr uint32_t HijackReasonBit(HijackReason reason) {
  return 1u << static_cast<uint32_t>(reason);
}

enum class AddressKind {
  kNone = 0,
  kBitcoinBech32,
  kBitcoinBase58,
  kEthereum,
  kSolana,
  kIban,
};

struct HijackAnalysis {
  HijackVerdict verdict = HijackVerdict::kClean;
  HijackReason primary_reason = HijackReason::kNone;
  uint32_t reason_mask = 0;
  AddressKind swapped_address_kind = AddressKind::kNone;
  bool was_benign_transform = false;
  bool input_truncated = false;
  std::string warning_title;
  std::string warning_detail;
  std::string recommended_action;

  bool HasReason(HijackReason reason) const {
    return (reason_mask & HijackReasonBit(reason)) != 0;
  }

  bool IsHijackDetected() const { return verdict != HijackVerdict::kClean; }
};

enum class SensitiveCategory {
  kNone = 0,
  kPasswordField,
  kApiKeyOrToken,
  kBip39SeedPhrase,
  kPaymentCardNumber,
};

constexpr uint32_t SensitiveCategoryBit(SensitiveCategory category) {
  return 1u << static_cast<uint32_t>(category);
}

struct CopyContext {
  bool from_password_field = false;
};

// Classification result for copied text. Never stores or echoes plaintext
// clipboard contents; exposes only boolean category flags, SHA-256 digest
// for change detection, and generic plain-language notices.
struct SensitiveClassification {
  bool is_sensitive = false;
  SensitiveCategory category = SensitiveCategory::kNone;
  uint32_t category_mask = 0;
  Sha256Digest content_sha256{};
  bool has_digest = false;
  std::string notice_summary;

  bool HasCategory(SensitiveCategory cat) const {
    return (category_mask & SensitiveCategoryBit(cat)) != 0;
  }
};

enum class AutoClearDecision {
  kNoPlanActive = 0,
  kWaitNotExpired,
  kClearClipboard,
  kSkipClipboardChanged,
  kSkipAlreadyCleared,
};

struct ClipboardAutoClearPolicy {
  bool enabled = true;
  uint32_t ttl_seconds = kDefaultAutoClearTtlSeconds;
};

// Digest-verified auto-clear schedule. Stores only the SHA-256 digest of the
// sensitive copy (never plaintext) and scrubs the digest on Clear() or
// destruction.
struct ClipboardAutoClearPlan {
  bool active = false;
  SensitiveCategory category = SensitiveCategory::kNone;
  Sha256Digest expected_sha256{};
  int64_t copied_at_ms = 0;
  int64_t clear_at_ms = 0;
  uint32_t ttl_seconds = kDefaultAutoClearTtlSeconds;
  std::string pending_notice;
  std::string cleared_notice;

  ClipboardAutoClearPlan();
  ClipboardAutoClearPlan(const ClipboardAutoClearPlan& other);
  ClipboardAutoClearPlan& operator=(const ClipboardAutoClearPlan& other);
  ClipboardAutoClearPlan(ClipboardAutoClearPlan&& other) noexcept;
  ClipboardAutoClearPlan& operator=(ClipboardAutoClearPlan&& other) noexcept;
  ~ClipboardAutoClearPlan();

  AutoClearDecision EvaluateAt(int64_t now_ms,
                               std::string_view current_clipboard_text) const;
  AutoClearDecision EvaluateDigestAt(int64_t now_ms,
                                     bool current_clipboard_empty,
                                     const Sha256Digest& current_digest) const;
  bool MatchesClipboard(std::string_view current_clipboard_text) const;
  bool MatchesDigest(const Sha256Digest& digest) const;
  void Clear();
};

// Analyzes whether a page copy handler silently hijacked or altered the user's
// selected text before placing it on the clipboard.
HijackAnalysis AnalyzeCopyHijack(std::string_view selected_text,
                                 std::string_view clipboard_text);

// Classifies whether copied clipboard text contains sensitive secrets without
// logging, persisting, or returning any plaintext secret material.
SensitiveClassification ClassifySensitiveClipboard(
    std::string_view clipboard_text,
    CopyContext context = {});

// Builds an auto-clear plan for sensitive clipboard items. Returns an inactive
// plan when the policy is disabled or the text is not classified as sensitive.
ClipboardAutoClearPlan CreateAutoClearPlan(
    std::string_view clipboard_text,
    int64_t now_ms,
    CopyContext context = {},
    ClipboardAutoClearPolicy policy = {});

// Clamps auto-clear TTL into [kMinAutoClearTtlSeconds, kMaxAutoClearTtlSeconds].
uint32_t ClampAutoClearTtlSeconds(uint32_t ttl_seconds);

// Self-contained FIPS 180-4 SHA-256 hashing and constant-time comparison.
Sha256Digest ComputeSha256(std::string_view data);
std::string Sha256ToHex(const Sha256Digest& digest);
bool ConstantTimeDigestEquals(const Sha256Digest& a, const Sha256Digest& b);

// Securely scrubs sensitive memory buffers (OPENSSL_cleanse in Chromium builds,
// SecureZeroMemory on standalone Windows, volatile + compiler fence fallback).
void CleanseMemory(void* data, size_t size);
void CleanseString(std::string* value);

// Cryptographic and financial identifier validators.
bool IsValidBitcoinBech32Address(std::string_view token);
bool IsValidBitcoinBase58Address(std::string_view token);
bool IsValidEthereumAddress(std::string_view token);
bool IsValidSolanaAddress(std::string_view token);
bool IsValidIban(std::string_view text);
bool IsValidLuhnPaymentCard(std::string_view text);

// Stable enum label helpers (ASCII, zero em dashes).
std::string_view HijackVerdictToString(HijackVerdict verdict);
std::string_view HijackReasonToString(HijackReason reason);
std::string_view AddressKindToString(AddressKind kind);
std::string_view SensitiveCategoryToString(SensitiveCategory category);
std::string_view AutoClearDecisionToString(AutoClearDecision decision);

}  // namespace boring::clipboard_shield

#endif  // COMPONENTS_BORING_CLIPBOARD_SHIELD_CLIPBOARD_SHIELD_H_
