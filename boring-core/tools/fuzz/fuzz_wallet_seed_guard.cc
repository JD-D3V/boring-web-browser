// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/scam/wallet_seed_guard.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool ContainsNullByte(std::string_view s) {
  return s.find('\0') != std::string_view::npos;
}

bool ContainsEmDash(std::string_view s) {
  static constexpr char kEmDashUtf8[] = "\xE2\x80\x94";
  return s.find(kEmDashUtf8) != std::string_view::npos;
}

void ValidateSanitizedHost(std::string_view host) {
  if (ContainsNullByte(host)) {
    std::abort();
  }
  if (host.find_first_of("?#/@ \t\r\n<>\"'\\") != std::string_view::npos) {
    std::abort();
  }
}

void ValidateVerdict(const boring::WalletSeedVerdict& verdict) {
  if (ContainsNullByte(verdict.display_page_site) ||
      ContainsNullByte(verdict.impersonated_wallet) ||
      ContainsNullByte(verdict.warning_message) ||
      ContainsNullByte(verdict.reason)) {
    std::abort();
  }
  if (ContainsEmDash(verdict.warning_message) ||
      ContainsEmDash(verdict.reason) ||
      ContainsEmDash(verdict.impersonated_wallet)) {
    std::abort();
  }
  ValidateSanitizedHost(verdict.display_page_site);
  if (verdict.is_phishing) {
    if (verdict.kind == boring::WalletThreatKind::kNone ||
        verdict.warning_message.empty() || verdict.reason.empty() ||
        verdict.display_page_site.empty()) {
      std::abort();
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  // 1. Direct host sanitization and official-host allowlist fuzzing.
  const std::string sanitized = boring::SanitizeWalletHost(input);
  ValidateSanitizedHost(sanitized);
  (void)boring::IsOfficialOrExemptWalletHost(input);

  // 2. Structured WalletSeedSignal fuzzing across arbitrary flags, counts,
  //    hosts, and structural text fields.
  const size_t slice_len = size < 2048u ? size : 2048u;
  const std::string_view slice = input.substr(0u, slice_len);

  const uint8_t b0 = size > 0u ? data[0] : 0u;
  const uint8_t b1 = size > 1u ? data[1] : 0u;
  const uint8_t b2 = size > 2u ? data[2] : 0u;

  boring::WalletSeedSignal sig;
  sig.is_top_domain = (b0 & 0x01u) != 0u;
  sig.is_engaged_site = (b0 & 0x02u) != 0u;
  sig.is_safe_or_local = (b0 & 0x04u) != 0u;
  sig.has_seed_textarea = (b0 & 0x08u) != 0u;
  sig.has_private_key_input = (b0 & 0x10u) != 0u;
  sig.has_word_count_selector = (b0 & 0x20u) != 0u;
  sig.has_wallet_connect_cta = (b0 & 0x40u) != 0u;
  sig.has_floating_overlay = (b0 & 0x80u) != 0u;
  sig.is_code_or_article_context = (b1 & 0x01u) != 0u;
  sig.seed_word_input_count = static_cast<int>(b1 >> 1) - 10;
  sig.total_grid_text_inputs = static_cast<int>(b2) - 20;

  if (slice_len > 3u) {
    const std::string_view rest = slice.substr(3u);
    const size_t q = rest.size() / 6u;
    sig.page_host.assign(rest.substr(0u, q));
    sig.page_registrable_domain.assign(rest.substr(q, q));
    sig.title.assign(rest.substr(q * 2u, q));
    sig.primary_heading.assign(rest.substr(q * 3u, q));
    sig.form_context_text.assign(rest.substr(q * 4u, q));
    sig.cta_text.assign(rest.substr(q * 5u));
    sig.brand_hint = sig.primary_heading;
  }
  ValidateVerdict(boring::AnalyzeWalletSeedSignal(sig));

  // 3. Exercise active untrusted-host path (non-exempt) with fuzzed text.
  sig.is_top_domain = false;
  sig.is_engaged_site = false;
  sig.is_safe_or_local = false;
  sig.is_code_or_article_context = false;
  if (sig.page_host.empty()) {
    sig.page_host = "untrusted-wallet.example.invalid";
  }
  ValidateVerdict(boring::AnalyzeWalletSeedSignal(sig));

  // 4. Official wallet hosts must NEVER be flagged as phishing regardless of
  //    fuzzed text or input counts.
  sig.page_host = "docs.metamask.io";
  sig.page_registrable_domain = "metamask.io";
  sig.seed_word_input_count = 24;
  sig.has_seed_textarea = true;
  sig.has_private_key_input = true;
  sig.has_wallet_connect_cta = true;
  sig.has_floating_overlay = true;
  const boring::WalletSeedVerdict official_verdict =
      boring::AnalyzeWalletSeedSignal(sig);
  ValidateVerdict(official_verdict);
  if (official_verdict.is_phishing) {
    std::abort();
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  seeds.push_back(boring::fuzz::BytesFromString(
      "\xE0\x18\x18metamask-verify.example.invalid"
      "metamask-verify.example.invalid"
      "MetaMask Restore Wallet"
      "Enter 12-word Secret Recovery Phrase"
      "Validate Wallet Synchronize Wallet"
      "Confirm Secret Recovery Phrase"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "\xC8\x00\x00phantom-airdrop.example.invalid"
      "phantom-airdrop.example.invalid"
      "Phantom Wallet Airdrop"
      "Claim Airdrop Now"
      "Paste your 24-word mnemonic phrase"
      "Claim Airdrop"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "\xD0\x00\x00ledger-rectify.example.invalid"
      "ledger-rectify.example.invalid"
      "Ledger Live Support"
      "Fix Pending Gas Error"
      "Rectify Wallet and enter private key"
      "Rectify Wallet"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "\xC0\x00\x00walletconnect-sync.example.invalid"
      "walletconnect-sync.example.invalid"
      "WalletConnect"
      "Reconnect Wallet"
      "Wallet Suspended Action Required"
      "Validate Wallet"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "\x00\x01\x0Cgithub.com"
      "github.com"
      "BIP39 Seed Phrase Reference"
      "12-word mnemonic specification"
      "Documentation for MetaMask and Ledger"
      "Read Docs"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://user:pass@evil-wallet.example.invalid:8443/path?seed=secret#frag"));
  seeds.push_back(boring::fuzz::BytesFromString("javascript:alert(1)"));
  seeds.push_back(boring::fuzz::BytesFromString("[2001:db8::1]:443/import"));

  // Oversized input stress check (> 64 KiB) to verify linear bounded parsing.
  {
    boring::WalletSeedSignal huge;
    huge.page_host = "metamask-sync.example.invalid";
    huge.title.assign(70000u, 'A');
    huge.form_context_text.assign(70000u, 'B');
    huge.form_context_text += " Validate Wallet ";
    huge.cta_text = "Connect Wallet";
    huge.has_wallet_connect_cta = true;
    ValidateVerdict(boring::AnalyzeWalletSeedSignal(huge));
  }

  return boring::fuzz::RunStandaloneFuzzer("fuzz_wallet_seed_guard", seeds,
                                           argc, argv, 2000, 0x24a5eed0ULL);
}
#endif
