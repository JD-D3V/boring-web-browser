// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/wallet_seed_guard.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace boring {

namespace {

using View = std::string_view;

constexpr size_t kMaxHostBytes = 255;

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

bool EndsWithIgnoreCase(View text, View suffix) {
  if (text.size() < suffix.size()) {
    return false;
  }
  const size_t offset = text.size() - suffix.size();
  for (size_t i = 0; i < suffix.size(); ++i) {
    if (AsciiLower(text[offset + i]) != AsciiLower(suffix[i])) {
      return false;
    }
  }
  return true;
}

bool HostMatchesDomain(View host, View domain) {
  if (host.empty() || domain.empty()) {
    return false;
  }
  if (host == domain) {
    return true;
  }
  if (host.size() <= domain.size()) {
    return false;
  }
  const size_t dot_pos = host.size() - domain.size() - 1;
  return host[dot_pos] == '.' && host.substr(dot_pos + 1) == domain;
}

View TrimAscii(View s) {
  while (!s.empty() && IsAsciiSpace(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && IsAsciiSpace(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

// Normalizes free text into bounded lowercase ASCII where punctuation/symbols
// become single spaces so word-boundary phrase searches run in linear time.
std::string NormalizeTextLinear(View raw, size_t max_bytes) {
  const size_t limit = std::min(raw.size(), max_bytes);
  std::string out;
  out.reserve(limit);
  bool prev_space = true;
  for (size_t i = 0; i < limit; ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    if (c == 0) {
      continue;
    }
    const char ch = static_cast<char>(c);
    if (IsAsciiAlnum(ch)) {
      out.push_back(AsciiLower(ch));
      prev_space = false;
    } else if (ch == '-' || ch == '/' || ch == '\'' || ch == '_' ||
               ch == '.' || ch == ':' || IsAsciiSpace(ch) || c >= 0x80 ||
               (c >= 0x21 && c <= 0x7e)) {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
    }
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

// Linear word-bounded phrase search on normalized space-separated text.
// |phrase| must already be lowercase space-separated alphanumeric tokens.
bool ContainsPhrase(View normalized_text, View phrase) {
  if (normalized_text.empty() || phrase.empty() ||
      phrase.size() > normalized_text.size()) {
    return false;
  }
  size_t pos = 0;
  while (pos + phrase.size() <= normalized_text.size()) {
    const size_t found = normalized_text.find(phrase, pos);
    if (found == View::npos) {
      return false;
    }
    const bool left_ok = (found == 0 || normalized_text[found - 1] == ' ');
    const size_t end = found + phrase.size();
    const bool right_ok =
        (end == normalized_text.size() || normalized_text[end] == ' ');
    if (left_ok && right_ok) {
      return true;
    }
    pos = found + 1;
  }
  return false;
}

bool ContainsAnyPhrase(View normalized_text,
                       const View* phrases,
                       size_t count) {
  for (size_t i = 0; i < count; ++i) {
    if (ContainsPhrase(normalized_text, phrases[i])) {
      return true;
    }
  }
  return false;
}

size_t CountDistinctPhrases(View normalized_text,
                            const View* phrases,
                            size_t count,
                            size_t cap) {
  size_t hits = 0;
  for (size_t i = 0; i < count; ++i) {
    if (ContainsPhrase(normalized_text, phrases[i])) {
      ++hits;
      if (hits >= cap) {
        return hits;
      }
    }
  }
  return hits;
}

// Parses dotted IPv4 address strictly for private/loopback exemption checks.
bool ParseDottedIpv4(View host, std::array<uint8_t, 4>* octets) {
  size_t start = 0;
  for (size_t part = 0; part < 4; ++part) {
    const size_t dot = host.find('.', start);
    if (part < 3 && dot == View::npos) {
      return false;
    }
    if (part == 3 && dot != View::npos) {
      return false;
    }
    const View seg = (dot == View::npos) ? host.substr(start)
                                         : host.substr(start, dot - start);
    if (seg.empty() || seg.size() > 3) {
      return false;
    }
    unsigned int val = 0;
    for (char c : seg) {
      if (!IsAsciiDigit(c)) {
        return false;
      }
      val = val * 10u + static_cast<unsigned int>(c - '0');
    }
    if (val > 255u) {
      return false;
    }
    (*octets)[part] = static_cast<uint8_t>(val);
    start = dot + 1;
  }
  return true;
}

bool IsPrivateOrLoopbackIp(View host) {
  if (host == "::1" || host == "0:0:0:0:0:0:0:1") {
    return true;
  }
  if (host.find(':') != View::npos) {
    // Link-local fe80::/10 and ULA fc00::/7.
    if (host.size() >= 4 && host[0] == 'f' && host[1] == 'e' &&
        (host[2] == '8' || host[2] == '9' || host[2] == 'a' ||
         host[2] == 'b')) {
      return true;
    }
    if (host.size() >= 2 && host[0] == 'f' &&
        (host[1] == 'c' || host[1] == 'd')) {
      return true;
    }
    return false;
  }
  std::array<uint8_t, 4> ip = {0, 0, 0, 0};
  if (!ParseDottedIpv4(host, &ip)) {
    return false;
  }
  if (ip[0] == 127 || ip[0] == 10 || ip[0] == 0) {
    return true;
  }
  if (ip[0] == 192 && ip[1] == 168) {
    return true;
  }
  if (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) {
    return true;
  }
  if (ip[0] == 169 && ip[1] == 254) {
    return true;
  }
  return false;
}

// Curated official crypto-wallet domains, major developer/documentation hosts,
// and official ecosystem domains (bare domains only, zero URL schemes).
constexpr View kOfficialWalletAndDocsDomains[] = {
    // Curated 12 primary wallet brands & parent vendors
    "metamask.io",
    "consensys.io",
    "consensys.net",
    "phantom.app",
    "phantom.com",
    "ledger.com",
    "ledger.fr",
    "trezor.io",
    "satoshilabs.com",
    "trustwallet.com",
    "exodus.com",
    "exodus.io",
    "coinbase.com",
    "rabby.io",
    "debank.com",
    "solflare.com",
    "safepal.com",
    "safepal.io",
    "okx.com",
    "okex.com",
    "walletconnect.com",
    "walletconnect.org",
    "walletconnect.network",
    "reown.com",

    // Additional official hardware/software wallets & major exchanges
    "binance.com",
    "binance.us",
    "kraken.com",
    "gemini.com",
    "crypto.com",
    "uniswap.org",
    "aave.com",
    "opensea.io",
    "etherscan.io",
    "solscan.io",
    "coingecko.com",
    "coinmarketcap.com",
    "rainbow.me",
    "keplr.app",
    "electrum.org",
    "myetherwallet.com",
    "safe.global",
    "bitbox.swiss",
    "keystone.pro",
    "tangem.com",
    "zerion.io",
    "lido.fi",
    "1inch.io",
    "unisat.io",
    "xverse.app",
    "leather.io",

    // Official protocol documentation & standards
    "ethereum.org",
    "bitcoin.org",
    "bips.dev",
    "solana.com",
    "polygon.technology",
    "arbitrum.io",
    "optimism.io",
    "base.org",
    "avax.network",

    // Developer repositories, Q&A, and reference documentation
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "stackoverflow.com",
    "stackexchange.com",
    "serverfault.com",
    "superuser.com",
    "askubuntu.com",
    "developer.mozilla.org",
    "web.dev",
    "w3schools.com",
    "learn.microsoft.com",
    "nodejs.org",
    "docs.python.org",
    "docs.rs",
    "npmjs.com",
    "pypi.org",
    "crates.io",
    "wikipedia.org",
    "wikimedia.org",
};

constexpr View kSafeLocalOrGovSuffixes[] = {
    ".local",   ".localhost", ".internal", ".lan",     ".home",
    ".corp",    ".intranet",  ".gov",      ".edu",     ".mil",
    ".gov.uk",  ".ac.uk",     ".gov.au",   ".edu.au",  ".gc.ca",
};

// Wallet brand catalog for impersonation & lookalike-host classification.
struct WalletBrandEntry {
  View display_name;
  // Unambiguous phrase tokens (match anywhere in normalized text).
  View primary_token_a;
  View primary_token_b;
  // Ambiguous single-word token (requires crypto/wallet/seed/drainer context
  // so ordinary pages about "Phantom of the Opera", "general ledger", or
  // "Book of Exodus" never false positive).
  View contextual_token;
  // Lowercase bare slug used for lookalike-host skeleton checks.
  View host_slug;
  // True if |host_slug| alone in a non-official host is ambiguous without a
  // crypto/lure host token (e.g. "ledger", "phantom", "exodus").
  bool host_slug_needs_context;
};

constexpr WalletBrandEntry kWalletBrands[] = {
    {"MetaMask", "metamask", "meta mask", "", "metamask", false},
    {"Phantom", "phantom wallet", "phantom app", "phantom", "phantom", true},
    {"Ledger", "ledger live", "ledger nano", "ledger", "ledger", true},
    {"Trezor", "trezor suite", "trezor", "", "trezor", false},
    {"Trust Wallet", "trust wallet", "trustwallet", "", "trustwallet", false},
    {"Exodus", "exodus wallet", "exodus web3", "exodus", "exodus", true},
    {"Coinbase Wallet", "coinbase wallet", "coinbase web3", "coinbase",
     "coinbase", false},
    {"Rabby", "rabby wallet", "rabby", "", "rabby", true},
    {"Solflare", "solflare", "solflare wallet", "", "solflare", false},
    {"SafePal", "safepal", "safe pal", "", "safepal", false},
    {"OKX Wallet", "okx wallet", "okx web3", "okx", "okx", true},
    {"WalletConnect", "walletconnect", "wallet connect", "", "walletconnect",
     false},
};

constexpr View kCryptoContextPhrases[] = {
    "wallet",      "crypto",       "web3",        "seed",
    "mnemonic",    "recovery phrase", "secret phrase", "private key",
    "blockchain",  "ethereum",     "solana",      "bitcoin",
    "airdrop",     "token",        "tokens",      "nft",
    "defi",        "dapp",         "dapps",       "mainnet",
    "gas fee",     "gas",          "metamask",    "walletconnect",
    "hardware wallet", "cold wallet", "extension", "bip39",
    "bip 39",      "passphrase",   "staking",     "swap",
};

constexpr View kSeedContextPhrases[] = {
    "seed phrase",
    "recovery phrase",
    "secret recovery phrase",
    "secret phrase",
    "mnemonic",
    "mnemonic phrase",
    "backup phrase",
    "wallet phrase",
    "12 word",
    "12 words",
    "15 word",
    "15 words",
    "18 word",
    "18 words",
    "24 word",
    "24 words",
    "12 or 24",
    "12 24",
    "bip39",
    "bip 39",
    "enter your phrase",
    "paste your phrase",
    "import phrase",
    "restore phrase",
    "recovery words",
    "seed words",
    "secret words",
    "wallet private key",
    "crypto private key",
    "ethereum private key",
    "solana private key",
    "bitcoin private key",
    "wif key",
    "keystore json",
    "import wallet",
    "restore wallet",
    "recover wallet",
};

constexpr View kNonCryptoKeyPhrases[] = {
    "ssh",          "openssh",       "pgp",           "gpg",
    "tls",          "ssl",           "x509",          "rsa",
    "ecdsa",        "ed25519",       "pem",           "certificate",
    "api key",      "access key",    "client secret", "webhook",
    "license key",  "product key",   "passkey",
};

// Tier 1: Unmistakable Web3 drainer action phrases (including UK/US spellings).
constexpr View kDirectDrainerActionPhrases[] = {
    "validate wallet",
    "validate your wallet",
    "wallet validation",
    "synchronize wallet",
    "synchronize your wallet",
    "synchronise wallet",
    "synchronise your wallet",
    "sync wallet",
    "sync your wallet",
    "wallet sync",
    "wallet synchronization",
    "wallet synchronisation",
    "mainnet sync",
    "node synchronization",
    "node synchronisation",
    "node sync",
    "chain sync",
    "rectify wallet",
    "rectify your wallet",
    "wallet rectification",
    "dapp rectification",
    "rectification protocol",
    "rectify error",
    "rectify transaction",
    "reconnect wallet",
    "re connect wallet",
    "reconnect your wallet",
    "claim airdrop",
    "claim your airdrop",
    "airdrop claim",
    "eligible for airdrop",
    "airdrop eligibility",
    "fix pending gas",
    "pending gas",
    "gas fee error",
    "gas error",
    "fix gas error",
    "fix transaction error",
    "pending transaction error",
    "fix pending transaction",
    "stuck transaction",
    "clear pending transaction",
    "resolve transaction error",
    "resolve wallet error",
    "connect manually",
    "manual connection",
    "connect wallet manually",
    "manual sync",
    "manual validation",
    "manual rectification",
    "migrate wallet",
    "wallet migration",
    "emergency revoke",
    "revoke drainer",
};

// Tier 2: Generic DeFi/SIWE reward or verification actions that legitimately
// appear on staking/dApp sites (e.g. "Claim Rewards", "Verify Wallet"). Require
// corroborating phishing cues (lookalike host, urgency/suspension, or seed
// prompt) before flagging.
constexpr View kCorroboratedDrainerPhrases[] = {
    "claim reward",
    "claim rewards",
    "claim your reward",
    "claim your rewards",
    "claim token",
    "claim tokens",
    "claim your token",
    "claim your tokens",
    "claim allocation",
    "claim nft",
    "verify wallet",
    "verify your wallet",
    "wallet verification",
    "authenticate wallet",
    "re authenticate wallet",
};

// High-confidence drainer phrases that remain phishing-specific even without a
// named wallet brand when paired with an interactive wallet CTA.
constexpr View kHighConfidenceGenericDrainerPhrases[] = {
    "validate wallet",
    "validate your wallet",
    "wallet validation",
    "synchronize wallet",
    "synchronize your wallet",
    "synchronise wallet",
    "synchronise your wallet",
    "wallet synchronization",
    "wallet synchronisation",
    "rectify wallet",
    "rectify your wallet",
    "wallet rectification",
    "dapp rectification",
    "rectification protocol",
    "reconnect wallet",
    "reconnect your wallet",
    "fix pending gas",
    "pending gas error",
    "fix transaction error",
    "pending transaction error",
    "connect manually",
    "manual connection",
    "connect wallet manually",
    "manual rectification",
};

constexpr View kUrgencyPhrases[] = {
    "wallet suspended",
    "wallet locked",
    "wallet compromised",
    "wallet restricted",
    "account suspended",
    "unauthorized access",
    "suspicious activity",
    "action required",
    "urgent action",
    "mandatory kyc",
    "kyc required",
    "kyc verification required",
    "firmware update required",
    "critical security update",
    "assets at risk",
    "funds at risk",
    "prevent loss",
    "within 24 hours",
    "will be frozen",
    "temporarily restricted",
    "error connecting",
    "connection failed",
    "failed to connect",
    "sync error",
};

constexpr View kHostLureTokens[] = {
    "wallet",   "seed",      "phrase",   "mnemonic", "sync",
    "rectify",  "validate",  "verify",   "airdrop",  "claim",
    "dapp",     "web3",      "crypto",   "restore",  "recover",
    "import",   "connect",   "live",     "suite",    "node",
    "chain",    "gas",       "rpc",      "defi",     "token",
    "vault",    "support",   "help",     "update",   "fix",
    "bridge",   "revoke",    "portal",   "app",
};

// Linear host skeleton normalizer for leet/homoglyph wallet brand detection
// (e.g. "m3tamask", "metarnask", "wa11etconnect", "ledg3r").
std::string BuildHostSkeleton(View host) {
  std::string out;
  out.reserve(host.size());
  for (size_t i = 0; i < host.size(); ++i) {
    char c = AsciiLower(host[i]);
    if (c == '0') {
      c = 'o';
    } else if (c == '1' || c == '!') {
      c = 'l';
    } else if (c == '3') {
      c = 'e';
    } else if (c == '4') {
      c = 'a';
    } else if (c == '5') {
      c = 's';
    } else if (c == '7') {
      c = 't';
    }
    if (c == 'r' && i + 1 < host.size() && AsciiLower(host[i + 1]) == 'n') {
      out.push_back('m');
      ++i;
      continue;
    }
    if (c == 'v' && i + 1 < host.size() && AsciiLower(host[i + 1]) == 'v') {
      out.push_back('w');
      ++i;
      continue;
    }
    if (IsAsciiAlpha(c)) {
      out.push_back(c);
    }
  }
  return out;
}

bool HostContainsAnyToken(View host_skeleton,
                          const View* tokens,
                          size_t count) {
  for (size_t i = 0; i < count; ++i) {
    if (host_skeleton.find(tokens[i]) != View::npos) {
      return true;
    }
  }
  return false;
}

// Checks whether a host token matches |slug|. For short/contextual slugs
// (e.g. "rabby", "okx", "exodus", "ledger", "phantom"), requires a token-start
// boundary on '.'/'-'/'_' segments so unrelated English words like
// "crabby-seafood.example" never match "rabby".
bool HostMatchesBrandSlug(View host,
                          View host_skel,
                          View slug,
                          bool require_token_prefix) {
  if (!require_token_prefix) {
    return host_skel.find(slug) != View::npos;
  }
  size_t pos = 0;
  while (pos < host.size()) {
    while (pos < host.size() &&
           (host[pos] == '.' || host[pos] == '-' || host[pos] == '_')) {
      ++pos;
    }
    if (pos >= host.size()) {
      break;
    }
    size_t end = pos;
    while (end < host.size() && host[end] != '.' && host[end] != '-' &&
           host[end] != '_') {
      ++end;
    }
    const std::string token_skel =
        BuildHostSkeleton(host.substr(pos, end - pos));
    if (token_skel.size() >= slug.size() &&
        View(token_skel).substr(0, slug.size()) == slug) {
      return true;
    }
    pos = end;
  }
  return false;
}

struct MatchedBrand {
  bool matched = false;
  bool from_lookalike_host = false;
  View display_name;
};

MatchedBrand DetectWalletBrand(View host,
                               View brand_hint_norm,
                               View combined_norm,
                               bool has_crypto_context) {
  MatchedBrand out;
  const std::string host_skel = BuildHostSkeleton(host);
  const bool host_has_lure_token = HostContainsAnyToken(
      host_skel, kHostLureTokens, std::size(kHostLureTokens));

  // Pass 1: Explicit brand hint or page text match (unambiguous tokens first).
  for (const WalletBrandEntry& b : kWalletBrands) {
    if ((!b.primary_token_a.empty() &&
         (ContainsPhrase(brand_hint_norm, b.primary_token_a) ||
          ContainsPhrase(combined_norm, b.primary_token_a))) ||
        (!b.primary_token_b.empty() &&
         (ContainsPhrase(brand_hint_norm, b.primary_token_b) ||
          ContainsPhrase(combined_norm, b.primary_token_b)))) {
      out.matched = true;
      out.display_name = b.display_name;
      break;
    }
  }

  // Pass 2: Contextual brand tokens (e.g. "phantom", "ledger", "exodus",
  // "coinbase", "okx") only when crypto/wallet/seed/drainer context exists.
  if (!out.matched && has_crypto_context) {
    for (const WalletBrandEntry& b : kWalletBrands) {
      if (!b.contextual_token.empty() &&
          (ContainsPhrase(brand_hint_norm, b.contextual_token) ||
           ContainsPhrase(combined_norm, b.contextual_token))) {
        out.matched = true;
        out.display_name = b.display_name;
        break;
      }
    }
  }

  // Pass 3: Check lookalike host against all curated wallet brand slugs.
  for (const WalletBrandEntry& b : kWalletBrands) {
    if (!HostMatchesBrandSlug(host, host_skel, b.host_slug,
                              b.host_slug_needs_context)) {
      continue;
    }
    if (b.host_slug_needs_context && !host_has_lure_token &&
        !has_crypto_context) {
      continue;
    }
    out.from_lookalike_host = true;
    if (!out.matched) {
      out.matched = true;
      out.display_name = b.display_name;
    }
    break;
  }

  return out;
}

bool IsStandardSeedGridSize(int n) {
  return n == 12 || n == 15 || n == 18 || n == 24;
}

}  // namespace

std::string SanitizeWalletHost(std::string_view raw_host_or_url) {
  View s = TrimAscii(
      raw_host_or_url.substr(0, std::min(raw_host_or_url.size(), size_t{1024})));
  if (s.empty()) {
    return {};
  }

  // Reject non-network dangerous schemes explicitly.
  const size_t scheme_sep = s.find("://");
  if (scheme_sep != View::npos) {
    View scheme = s.substr(0, scheme_sep);
    bool http_or_https =
        (scheme.size() == 4 && AsciiLower(scheme[0]) == 'h' &&
         AsciiLower(scheme[1]) == 't' && AsciiLower(scheme[2]) == 't' &&
         AsciiLower(scheme[3]) == 'p') ||
        (scheme.size() == 5 && AsciiLower(scheme[0]) == 'h' &&
         AsciiLower(scheme[1]) == 't' && AsciiLower(scheme[2]) == 't' &&
         AsciiLower(scheme[3]) == 'p' && AsciiLower(scheme[4]) == 's');
    if (!http_or_https) {
      return {};
    }
    s = s.substr(scheme_sep + 3);
  } else {
    // Reject scheme:payload forms such as javascript:, data:, file:, mailto:.
    const size_t colon = s.find(':');
    if (colon != View::npos && s.front() != '[') {
      bool port_after = (colon + 1 < s.size());
      for (size_t i = colon + 1; i < s.size(); ++i) {
        if (s[i] == '/' || s[i] == '?' || s[i] == '#' || s[i] == '\\') {
          break;
        }
        if (!IsAsciiDigit(s[i])) {
          port_after = false;
          break;
        }
      }
      if (!port_after) {
        return {};
      }
    }
  }

  // Strip path, query, and fragment so zero PII can survive.
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '/' || s[i] == '?' || s[i] == '#' || s[i] == '\\') {
      s = s.substr(0, i);
      break;
    }
  }

  // Strip userinfo (credentials before '@').
  if (const size_t at = s.rfind('@'); at != View::npos) {
    s = s.substr(at + 1);
  }
  s = TrimAscii(s);
  if (s.empty()) {
    return {};
  }

  // Strip IPv6 brackets or :port suffix.
  bool is_ipv6 = false;
  if (s.front() == '[') {
    const size_t close = s.find(']');
    if (close == View::npos || close <= 1) {
      return {};
    }
    s = s.substr(1, close - 1);
    is_ipv6 = true;
  } else if (const size_t colon = s.rfind(':'); colon != View::npos) {
    // Distinguish IPv6 bare literal (multiple colons) from host:port.
    if (s.find(':') == colon) {
      View port = s.substr(colon + 1);
      bool all_digits = !port.empty();
      for (char c : port) {
        if (!IsAsciiDigit(c)) {
          all_digits = false;
          break;
        }
      }
      if (!all_digits) {
        return {};
      }
      s = s.substr(0, colon);
    } else {
      is_ipv6 = true;
    }
  }

  if (s.empty() || s.size() > kMaxHostBytes) {
    return {};
  }

  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc <= 0x20 || uc >= 0x7f) {
      return {};
    }
    if (is_ipv6) {
      const char lc = AsciiLower(c);
      if (!IsAsciiDigit(lc) && !(lc >= 'a' && lc <= 'f') && lc != ':' &&
          lc != '.') {
        return {};
      }
      out.push_back(lc);
    } else {
      const char lc = AsciiLower(c);
      if (!IsAsciiAlnum(lc) && lc != '.' && lc != '-' && lc != '_') {
        return {};
      }
      out.push_back(lc);
    }
  }

  while (!out.empty() && out.back() == '.') {
    out.pop_back();
  }
  if (out.empty() || out.front() == '.') {
    return {};
  }
  return out;
}

bool IsOfficialOrExemptWalletHost(std::string_view raw_host_or_url) {
  const std::string host = SanitizeWalletHost(raw_host_or_url);
  if (host.empty()) {
    return true;
  }
  if (host == "localhost" || HostMatchesDomain(host, "localhost")) {
    return true;
  }
  if (IsPrivateOrLoopbackIp(host)) {
    return true;
  }
  if (host.find('.') == std::string::npos &&
      host.find(':') == std::string::npos) {
    return true;  // Single-label intranet host.
  }

  for (View suf : kSafeLocalOrGovSuffixes) {
    if (EndsWithIgnoreCase(host, suf)) {
      return true;
    }
  }

  // Boring Browser official domains.
  if (const size_t dot = host.rfind('.'); dot != std::string::npos) {
    View without_tld = View(host).substr(0, dot);
    if (without_tld == "boringbrowser" ||
        EndsWithIgnoreCase(without_tld, ".boringbrowser")) {
      return true;
    }
  }

  for (View domain : kOfficialWalletAndDocsDomains) {
    if (HostMatchesDomain(host, domain)) {
      return true;
    }
  }
  return false;
}

WalletSeedVerdict AnalyzeWalletSeedSignal(const WalletSeedSignal& signal) {
  WalletSeedVerdict verdict;

  if (signal.is_top_domain || signal.is_engaged_site ||
      signal.is_safe_or_local) {
    verdict.reason = "exempt_browser_site";
    return verdict;
  }

  std::string host = SanitizeWalletHost(signal.page_host);
  if (host.empty()) {
    host = SanitizeWalletHost(signal.page_registrable_domain);
  }
  if (host.empty() || IsOfficialOrExemptWalletHost(host)) {
    verdict.reason = "exempt_official_or_local_host";
    return verdict;
  }

  std::string display_site = SanitizeWalletHost(signal.page_registrable_domain);
  if (display_site.empty()) {
    display_site = host;
  }
  verdict.display_page_site = display_site;

  const int word_inputs =
      std::clamp(signal.seed_word_input_count, 0, kMaxWalletWordGridCount);
  const int grid_inputs =
      std::clamp(signal.total_grid_text_inputs, 0, kMaxWalletWordGridCount);

  const std::string title_norm =
      NormalizeTextLinear(signal.title, kMaxWalletFieldBytes);
  const std::string heading_norm =
      NormalizeTextLinear(signal.primary_heading, kMaxWalletFieldBytes);
  const std::string form_norm =
      NormalizeTextLinear(signal.form_context_text, kMaxWalletFieldBytes);
  const std::string cta_norm =
      NormalizeTextLinear(signal.cta_text, kMaxWalletFieldBytes);
  const std::string brand_norm =
      NormalizeTextLinear(signal.brand_hint, kMaxWalletFieldBytes);

  std::string combined;
  combined.reserve(title_norm.size() + heading_norm.size() + form_norm.size() +
                   cta_norm.size() + brand_norm.size() + 8);
  auto append_norm = [&](const std::string& part) {
    if (!part.empty()) {
      if (!combined.empty()) {
        combined.push_back(' ');
      }
      combined.append(part);
    }
  };
  append_norm(title_norm);
  append_norm(heading_norm);
  append_norm(form_norm);
  append_norm(cta_norm);
  append_norm(brand_norm);

  const bool has_seed_context = ContainsAnyPhrase(
      combined, kSeedContextPhrases, std::size(kSeedContextPhrases));
  const size_t direct_drainer_hits = CountDistinctPhrases(
      combined, kDirectDrainerActionPhrases,
      std::size(kDirectDrainerActionPhrases), 3);
  const bool has_direct_drainer_lure = direct_drainer_hits > 0;
  const bool has_corroborated_drainer_lure =
      ContainsAnyPhrase(combined, kCorroboratedDrainerPhrases,
                        std::size(kCorroboratedDrainerPhrases));
  const bool has_generic_drainer_lure =
      ContainsAnyPhrase(combined, kHighConfidenceGenericDrainerPhrases,
                        std::size(kHighConfidenceGenericDrainerPhrases));
  const bool has_urgency_lure =
      ContainsAnyPhrase(combined, kUrgencyPhrases, std::size(kUrgencyPhrases));
  const bool has_crypto_context =
      has_seed_context || has_direct_drainer_lure || signal.has_seed_textarea ||
      signal.has_private_key_input || signal.has_word_count_selector ||
      word_inputs >= 6 ||
      ContainsAnyPhrase(combined, kCryptoContextPhrases,
                        std::size(kCryptoContextPhrases));

  const MatchedBrand brand =
      DetectWalletBrand(host, brand_norm, combined, has_crypto_context);
  if (brand.matched) {
    verdict.impersonated_wallet = std::string(brand.display_name);
    verdict.flags |= static_cast<uint32_t>(WalletRiskFlag::kWalletBrandClaim);
  }
  if (brand.from_lookalike_host) {
    verdict.flags |=
        static_cast<uint32_t>(WalletRiskFlag::kLookalikeWalletHost);
  }
  const bool has_effective_corroborated_lure =
      has_corroborated_drainer_lure &&
      (brand.from_lookalike_host || has_urgency_lure || has_seed_context ||
       signal.has_word_count_selector);
  const bool has_drainer_lure =
      has_direct_drainer_lure || has_effective_corroborated_lure;
  if (has_drainer_lure) {
    verdict.flags |= static_cast<uint32_t>(WalletRiskFlag::kDrainerActionLure);
  }
  if (has_urgency_lure) {
    verdict.flags |=
        static_cast<uint32_t>(WalletRiskFlag::kUrgencyOrSuspensionLure);
  }
  if (signal.has_floating_overlay) {
    verdict.flags |=
        static_cast<uint32_t>(WalletRiskFlag::kFloatingModalOrOverlay);
  }

  // Classify seed-phrase grid (12 / 15 / 18 / 24-word inputs).
  // Contextual grids strictly require seed/recovery/word-count context so
  // unrelated 12-field DeFi filter panels or checkout forms never false-alert.
  const bool explicit_seed_grid =
      word_inputs >= 12 ||
      (word_inputs >= 6 &&
       (signal.has_word_count_selector || has_seed_context) &&
       (brand.matched || signal.has_floating_overlay ||
        signal.has_wallet_connect_cta));
  const bool contextual_seed_grid =
      IsStandardSeedGridSize(grid_inputs) &&
      (signal.has_word_count_selector || has_seed_context);
  const bool is_seed_grid = explicit_seed_grid || contextual_seed_grid;
  if (is_seed_grid) {
    verdict.flags |= static_cast<uint32_t>(WalletRiskFlag::kSeedWordInputGrid);
  }

  if (signal.has_seed_textarea) {
    verdict.flags |= static_cast<uint32_t>(WalletRiskFlag::kSeedTextareaForm);
  }
  if (signal.has_private_key_input) {
    verdict.flags |=
        static_cast<uint32_t>(WalletRiskFlag::kPrivateKeyInputForm);
  }

  // Suppress static code/documentation snippets unless rendered as a floating
  // viewport overlay/modal.
  if (signal.is_code_or_article_context && !signal.has_floating_overlay) {
    verdict.reason = "exempt_code_or_article_context";
    return verdict;
  }

  // Decision 1: 12 / 15 / 18 / 24-word recovery-phrase input grid.
  if (is_seed_grid) {
    verdict.is_phishing = true;
    verdict.kind = WalletThreatKind::kSeedPhraseGrid;
    verdict.reason = "seed_phrase_input_grid";
    if (!verdict.impersonated_wallet.empty()) {
      verdict.warning_message =
          "This site (" + display_site +
          ") is asking for a crypto wallet recovery phrase while claiming to "
          "be " +
          verdict.impersonated_wallet +
          ". Real wallets never ask for your 12 or 24-word seed phrase on a "
          "web page.";
    } else {
      verdict.warning_message =
          "This site (" + display_site +
          ") is asking for a crypto wallet recovery phrase. Never enter your "
          "12 or 24-word seed phrase on a web page.";
    }
    return verdict;
  }

  // Decision 2: Seed-phrase <textarea> import form.
  if (signal.has_seed_textarea) {
    verdict.is_phishing = true;
    verdict.kind = WalletThreatKind::kSeedTextareaImport;
    verdict.reason = "seed_phrase_textarea_import";
    if (!verdict.impersonated_wallet.empty()) {
      verdict.warning_message =
          "This site (" + display_site +
          ") is asking for a recovery phrase while claiming to be " +
          verdict.impersonated_wallet +
          ". Real wallets never ask you to paste your secret phrase into a "
          "web page.";
    } else {
      verdict.warning_message =
          "This site (" + display_site +
          ") is asking for a crypto wallet recovery phrase. Never paste your "
          "secret recovery phrase into a web page.";
    }
    return verdict;
  }

  // Decision 3: Crypto-wallet private-key import form (requires crypto/wallet
  // context and rejects SSH/TLS/PGP/API key admin forms so they stay 0% FP).
  const bool has_non_crypto_key_context = ContainsAnyPhrase(
      combined, kNonCryptoKeyPhrases, std::size(kNonCryptoKeyPhrases));
  if (signal.has_private_key_input &&
      !(has_non_crypto_key_context && !brand.matched && !has_seed_context) &&
      (brand.matched || brand.from_lookalike_host || has_seed_context ||
       has_drainer_lure || signal.has_wallet_connect_cta)) {
    verdict.is_phishing = true;
    verdict.kind = WalletThreatKind::kSeedTextareaImport;
    verdict.reason = "wallet_private_key_import";
    if (!verdict.impersonated_wallet.empty()) {
      verdict.warning_message =
          "This site (" + display_site +
          ") is asking for a private key while claiming to be " +
          verdict.impersonated_wallet +
          ". Real wallets never ask you to paste your private key on a web "
          "page.";
    } else {
      verdict.warning_message =
          "This site (" + display_site +
          ") is asking for a crypto wallet private key. Never paste your "
          "private key into a web page.";
    }
    return verdict;
  }

  // Decision 4: Fake wallet Web3 drainer lure (requires an interactive wallet
  // CTA or floating modal so static blogs/tutorials stay 0% FP).
  const bool has_interactive_surface =
      signal.has_wallet_connect_cta || signal.has_floating_overlay;
  const bool branded_drainer =
      (brand.matched || brand.from_lookalike_host) && has_interactive_surface &&
      (has_drainer_lure ||
       (has_urgency_lure && signal.has_floating_overlay &&
        signal.has_wallet_connect_cta));
  const bool generic_drainer =
      has_generic_drainer_lure && signal.has_wallet_connect_cta &&
      (signal.has_floating_overlay || has_urgency_lure ||
       direct_drainer_hits >= 2 || has_seed_context);

  if (branded_drainer || generic_drainer) {
    verdict.is_phishing = true;
    verdict.kind = WalletThreatKind::kWeb3DrainerLure;
    verdict.reason =
        branded_drainer ? "fake_wallet_drainer_lure" : "web3_drainer_lure";
    if (!verdict.impersonated_wallet.empty()) {
      verdict.warning_message =
          "This site (" + display_site + ") looks like a fake " +
          verdict.impersonated_wallet +
          " wallet prompt. Legitimate wallets do not ask you to validate, "
          "synchronize, rectify, or claim airdrops on unofficial sites.";
    } else {
      verdict.warning_message =
          "This site (" + display_site +
          ") looks like a fake crypto wallet prompt. Do not connect your "
          "wallet or approve transactions on an untrusted site.";
    }
    return verdict;
  }

  verdict.reason = "benign";
  return verdict;
}

}  // namespace boring
