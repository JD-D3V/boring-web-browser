// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_WALLET_SEED_GUARD_H_
#define COMPONENTS_BORING_SCAM_WALLET_SEED_GUARD_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace boring {

// Pure C++20 classifier for Scam Shield v5A: Crypto-Wallet Seed-Phrase
// Phishing and Web3 Drainer Guard.
//
// Zero network calls, zero //chrome/, //content/, or //base/ dependencies,
// zero regex engine usage, and strictly linear non-backtracking parsers. Compiled
// standalone in pytest, GTest, and libFuzzer, and linked into
// //components/boring/scam.
//
// Privacy contract: callers MUST ONLY pass structural DOM metadata (input
// slot counts, attribute/label hints, visible headings, CTA text, and page
// hostname). Never pass user-typed form input contents, and never persist
// URL paths, query strings, credentials, or wallet data to disk or SafetyLog.

inline constexpr size_t kMaxWalletFieldBytes = 512;
inline constexpr int kMaxWalletWordGridCount = 64;

enum class WalletThreatKind {
  kNone = 0,
  kSeedPhraseGrid,
  kSeedTextareaImport,
  kWeb3DrainerLure,
};

enum class WalletRiskFlag : uint32_t {
  kNone = 0,
  kSeedWordInputGrid = 1u << 0,
  kSeedTextareaForm = 1u << 1,
  kPrivateKeyInputForm = 1u << 2,
  kWalletBrandClaim = 1u << 3,
  kDrainerActionLure = 1u << 4,
  kUrgencyOrSuspensionLure = 1u << 5,
  kFloatingModalOrOverlay = 1u << 6,
  kLookalikeWalletHost = 1u << 7,
};

struct WalletSeedSignal {
  // Raw or normalized hostname and registrable site of the hosting page.
  std::string page_host;
  std::string page_registrable_domain;

  // Browser-supplied exemptions (top domains, engaged sites, localhost/LAN/
  // safe TLDs).
  bool is_top_domain = false;
  bool is_engaged_site = false;
  bool is_safe_or_local = false;

  // Structural DOM counts and booleans extracted without ever reading form
  // input contents.
  int seed_word_input_count = 0;
  int total_grid_text_inputs = 0;
  bool has_seed_textarea = false;
  bool has_private_key_input = false;
  bool has_word_count_selector = false;
  bool has_wallet_connect_cta = false;
  bool has_floating_overlay = false;
  bool is_code_or_article_context = false;

  // Bounded structural labels and visible prompt text (never typed values).
  std::string title;
  std::string primary_heading;
  std::string form_context_text;
  std::string cta_text;
  std::string brand_hint;
};

struct WalletSeedVerdict {
  bool is_phishing = false;
  WalletThreatKind kind = WalletThreatKind::kNone;
  uint32_t flags = 0;

  // Sanitized bare hostname only (zero paths, query strings, credentials, or
  // user input).
  std::string display_page_site;
  // Matched wallet brand display name if impersonated (e.g. "MetaMask",
  // "Phantom", "Ledger", "WalletConnect"), or empty for generic seed lures.
  std::string impersonated_wallet;
  // Calm plain-language warning text (zero em dashes, zero PII).
  std::string warning_message;
  std::string reason;
};

inline bool HasWalletRiskFlag(const WalletSeedVerdict& verdict,
                              WalletRiskFlag flag) {
  return (verdict.flags & static_cast<uint32_t>(flag)) != 0;
}

// Sanitizes |raw_host_or_url| into a lowercase bare hostname only (stripping
// scheme, userinfo/credentials, port, path, query, fragment, whitespace, and
// control/HTML characters). Returns empty string on malformed or non-host input.
std::string SanitizeWalletHost(std::string_view raw_host_or_url);

// Returns true if |raw_host_or_url| belongs to a curated official crypto
// wallet homepage/docs domain, major developer/docs host (e.g. GitHub,
// StackOverflow, MDN, Wikipedia), localhost/LAN/private IP, or safe TLD
// (.gov/.edu/.mil).
bool IsOfficialOrExemptWalletHost(std::string_view raw_host_or_url);

// Classifies structural DOM/URL signals for crypto-wallet seed-phrase phishing
// (12/15/18/24-word grids, textarea seed/private-key import forms) and fake
// wallet Web3 drainer lures ("Validate / Synchronize / Rectify / Reconnect
// Wallet", "Claim Airdrop", "Fix Pending Gas/Transaction Error").
WalletSeedVerdict AnalyzeWalletSeedSignal(const WalletSeedSignal& signal);

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_WALLET_SEED_GUARD_H_
