#!/usr/bin/env python3
"""Offline tests for Wave 24A: Scam Shield v5A - Crypto-Wallet Seed-Phrase
Phishing & Web3 Drainer Guard (+ Fuzzer).

100% offline: never launches visible browser windows, never makes network
calls, and accesses E:\\ung-159-112 strictly READ-ONLY.

Covers:
  1. Compiled C++20 runtime probe for `wallet_seed_guard.cc` (+ `safety_log.cc`):
     - 12 / 15 / 18 / 24-word recovery-phrase input grids (branded and generic,
       explicit word slots and contextual grids)
     - Textarea seed-phrase import forms & crypto private-key import lures
     - Fake MetaMask, Phantom, Ledger, Trezor, Trust Wallet, Exodus, Coinbase
       Wallet, Rabby, Solflare, SafePal, OKX Wallet, WalletConnect drainer lures
       ("Validate / Synchronize / Rectify / Reconnect Wallet", "Claim Airdrop",
       "Fix Pending Gas/Transaction Error") + lookalike/leet wallet hosts
     - 0.00% FP across all curated official wallet homepages/docs, GitHub,
       StackOverflow, MDN, Wikipedia, protocol docs, security blogs/tutorials,
       benign Web3 dApp "Connect Wallet" modals, ordinary 12/24-field contact /
       checkout forms, 6-digit OTP inputs, SSH/TLS private-key forms,
       localhost/LAN/private IPv4/IPv6/.gov/.edu, and top/engaged sites
     - Strict host-only sanitization (zero query/path/credential PII, zero em
       dashes)
  2. Standalone `fuzz_wallet_seed_guard.cc` (`BORING_FUZZ_STANDALONE`,
     `/W3 /WX`, >= 600 iters) build & run + libFuzzer mode (`/Zs /W4 /WX` with
     `-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  3. `node --test boring-core/components/boring/scam/test_wallet_seed_detect.js`
     plus live Node `vm` check that `globalThis.__boringScamBundle` caches all
     5 detectors (`phone`, `fakeUpdate`, `login`, `bitb`, `walletSeed`) across
     first look and t+3s second look with zero V8 recompilation and trapped
     `.value` getters untouched.
  4. `phone_scam_tab_helper.{h,cc}` & `scam/{,phone/}BUILD.gn` wiring, single
     IPC in `Scan()`, `ForSecurityDropFullscreen`, `GuardInfoBarDelegate`,
     non-OTR `SafetyEventCategory::kLoginImpersonation`
     (`"wallet_seed_banner_shown"`), `gn format --dry-run`, hygiene/privacy
     invariants, `check_connections.py`, and `patch_budget.py`.
  5. Read-only Chromium 159 `clang-cl /Zs /WX` on `wallet_seed_guard.cc` and
     `phone_scam_tab_helper.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave24_wallet_seed_guard.py -v
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"

SCAM_DIR = BORING / "scam"
PHONE_DIR = SCAM_DIR / "phone"
FUZZ_DIR = TOOLS / "fuzz"
EMBED_SCRIPTS = BORING / "assistance" / "embed_scripts.py"

WALLET_GUARD_H = SCAM_DIR / "wallet_seed_guard.h"
WALLET_GUARD_CC = SCAM_DIR / "wallet_seed_guard.cc"
WALLET_DETECT_JS = SCAM_DIR / "wallet_seed_detect.js"
WALLET_TEST_JS = SCAM_DIR / "test_wallet_seed_detect.js"
SAFETY_LOG_CC = SCAM_DIR / "safety_log.cc"
SCAM_GN = SCAM_DIR / "BUILD.gn"

PHONE_HELPER_H = PHONE_DIR / "phone_scam_tab_helper.h"
PHONE_HELPER_CC = PHONE_DIR / "phone_scam_tab_helper.cc"
PHONE_GN = PHONE_DIR / "BUILD.gn"

FUZZ_WALLET_CC = FUZZ_DIR / "fuzz_wallet_seed_guard.cc"

OWNED_FILES = (
    WALLET_GUARD_H,
    WALLET_GUARD_CC,
    WALLET_DETECT_JS,
    WALLET_TEST_JS,
    SCAM_GN,
    PHONE_GN,
    PHONE_HELPER_H,
    PHONE_HELPER_CC,
    FUZZ_WALLET_CC,
)

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"
CLANG_CL_CANDIDATES = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe",
    Path(
        r"E:\ung-159-58\build\src\third_party\llvm-build\Release+Asserts\bin\clang-cl.exe"
    ),
)

EM_DASH_RE = re.compile(
    "(?:"
    + chr(0x2014)
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;"
    + "|"
    + "\\\\"
    + "u"
    + "2014)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)

for _p in (str(TESTS), str(TOOLS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def find_clang_cl() -> str | None:
    for cand in CLANG_CL_CANDIDATES:
        if cand.is_file():
            return str(cand)
    return shutil.which("clang-cl")


PROBE_SOURCE = r"""
#include <iostream>
#include <string>
#include <string_view>

#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/wallet_seed_guard.h"

namespace {

int g_failures = 0;

void Check(bool cond, const char* expr, int line) {
  if (!cond) {
    std::cerr << "FAIL line " << line << ": " << expr << "\n";
    ++g_failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

bool HasEmDash(std::string_view s) {
  return s.find("\xE2\x80\x94") != std::string_view::npos;
}

void TestSeedPhraseGrids() {
  // 1. 12 / 15 / 18 / 24-word explicit seed grids (branded and generic).
  const int sizes[] = {12, 15, 18, 24};
  for (int n : sizes) {
    boring::WalletSeedSignal sig;
    sig.page_host = "restore-vault.example.invalid";
    sig.seed_word_input_count = n;
    sig.total_grid_text_inputs = n;
    sig.title = "Import Secret Recovery Phrase";
    sig.brand_hint = (n == 12) ? "MetaMask" : "";
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kSeedPhraseGrid);
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kSeedWordInputGrid));
    CHECK(!v.warning_message.empty());
    CHECK(!HasEmDash(v.warning_message));
    if (n == 12) {
      CHECK(v.impersonated_wallet == "MetaMask");
      CHECK(v.warning_message.find("MetaMask") != std::string::npos);
    }
  }

  // 2. Unlabeled 24-input grid paired with word-count selector + seed context.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "ledger-backup-portal.example.invalid";
    sig.total_grid_text_inputs = 24;
    sig.has_word_count_selector = true;
    sig.primary_heading = "Enter your 24-word recovery phrase";
    sig.brand_hint = "Ledger";
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kSeedPhraseGrid);
    CHECK(v.impersonated_wallet == "Ledger");
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kLookalikeWalletHost));
    CHECK(!HasEmDash(v.warning_message));
  }
}

void TestTextareaAndPrivateKeyLures() {
  // 1. Textarea seed-phrase import lure (Phantom).
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "phantom-sync-node.example.invalid";
    sig.has_seed_textarea = true;
    sig.title = "Phantom Wallet Recovery";
    sig.cta_text = "Import Wallet";
    sig.has_wallet_connect_cta = true;
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kSeedTextareaImport);
    CHECK(v.impersonated_wallet == "Phantom");
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kSeedTextareaForm));
    CHECK(!HasEmDash(v.warning_message));
  }

  // 2. Generic textarea seed-phrase lure without wallet brand.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "web3-backup-import.example.invalid";
    sig.has_seed_textarea = true;
    sig.primary_heading = "Restore 12-word mnemonic";
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kSeedTextareaImport);
    CHECK(!v.warning_message.empty());
    CHECK(!HasEmDash(v.warning_message));
  }

  // 3. Crypto-wallet private key import lure (Coinbase Wallet).
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "cb-wallet-recover.example.invalid";
    sig.has_private_key_input = true;
    sig.title = "Coinbase Wallet Import";
    sig.form_context_text = "Paste your private key to restore wallet";
    sig.has_wallet_connect_cta = true;
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kSeedTextareaImport);
    CHECK(v.impersonated_wallet == "Coinbase Wallet");
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kPrivateKeyInputForm));
    CHECK(!HasEmDash(v.warning_message));
  }
}

void TestAll12BrandsAndWeb3DrainerLures() {
  struct DrainerCase {
    const char* host;
    const char* brand_text;
    const char* lure_text;
    const char* cta;
    const char* want_brand;
    bool overlay;
  };

  const DrainerCase cases[] = {
      {"mm-validate.example.invalid", "MetaMask",
       "Validate Wallet and Synchronize Wallet immediately", "Validate Wallet",
       "MetaMask", true},
      {"sol-drop.example.invalid", "Phantom Wallet",
       "Eligible for Airdrop - Claim Airdrop now", "Claim Airdrop", "Phantom",
       true},
      {"hw-check.example.invalid", "Ledger Live",
       "Fix Pending Gas Error via Wallet Rectification", "Rectify Wallet",
       "Ledger", true},
      {"suite-fix.example.invalid", "Trezor Suite",
       "Synchronize Wallet to resolve Pending Transaction Error",
       "Synchronize Wallet", "Trezor", false},
      {"tw-support.example.invalid", "Trust Wallet",
       "Reconnect Wallet manually to clear Stuck Transaction",
       "Reconnect Wallet", "Trust Wallet", true},
      {"exodus-claim.example.invalid", "Exodus Wallet",
       "Claim Token allocation - Action Required within 24 hours",
       "Claim Rewards", "Exodus", false},
      {"cbw-sync.example.invalid", "Coinbase Wallet",
       "DApp Rectification Protocol - Fix Transaction Error",
       "Rectify Wallet", "Coinbase Wallet", true},
      {"rabby-node.example.invalid", "Rabby Wallet",
       "Node Synchronization required - Validate your Wallet",
       "Validate Wallet", "Rabby", false},
      {"solflare-drop.example.invalid", "Solflare",
       "Claim Airdrop rewards by connecting manually", "Claim Airdrop",
       "Solflare", true},
      {"safepal-fix.example.invalid", "SafePal",
       "Fix Pending Gas fee error and Reconnect Wallet", "Reconnect Wallet",
       "SafePal", false},
      {"okx-airdrop.example.invalid", "OKX Wallet",
       "OKX Wallet Airdrop Claim - Claim your Token", "Claim Airdrop",
       "OKX Wallet", true},
      {"wc-bridge.example.invalid", "WalletConnect",
       "WalletConnect Manual Connection to Rectify Wallet", "Connect Manually",
       "WalletConnect", true},
  };

  for (const DrainerCase& tc : cases) {
    boring::WalletSeedSignal sig;
    sig.page_host = tc.host;
    sig.title = tc.brand_text;
    sig.form_context_text = tc.lure_text;
    sig.cta_text = tc.cta;
    sig.has_wallet_connect_cta = true;
    sig.has_floating_overlay = tc.overlay;
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kWeb3DrainerLure);
    CHECK(v.impersonated_wallet == tc.want_brand);
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kWalletBrandClaim));
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kDrainerActionLure));
    CHECK(!v.warning_message.empty());
    CHECK(!HasEmDash(v.warning_message));
  }

  // Leet/homoglyph lookalike host (m3tamask-sync) + drainer lure.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "m3tamask-sync.example.invalid";
    sig.form_context_text = "Fix Pending Gas Error";
    sig.cta_text = "Connect Wallet";
    sig.has_wallet_connect_cta = true;
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.impersonated_wallet == "MetaMask");
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kLookalikeWalletHost));
  }

  // UK spelling parity ("Synchronise Wallet" / "Wallet Synchronisation").
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "wallet-uk-sync.example.invalid";
    sig.title = "MetaMask Support";
    sig.form_context_text = "Wallet Synchronisation required - Synchronise your Wallet";
    sig.cta_text = "Synchronise Wallet";
    sig.has_wallet_connect_cta = true;
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(v.is_phishing);
    CHECK(v.kind == boring::WalletThreatKind::kWeb3DrainerLure);
    CHECK(v.impersonated_wallet == "MetaMask");
    CHECK(boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kDrainerActionLure));
  }
}

void TestZeroFalsePositives() {
  // 1. All curated official wallet domains, developer/docs sites, and local/gov.
  const char* official_hosts[] = {
      "metamask.io",          "support.metamask.io",
      "docs.metamask.io",     "consensys.io",
      "phantom.app",          "docs.phantom.app",
      "www.ledger.com",       "support.ledger.com",
      "trezor.io",            "learn.trezor.io",
      "trustwallet.com",      "community.trustwallet.com",
      "www.exodus.com",       "wallet.coinbase.com",
      "rabby.io",             "solflare.com",
      "www.safepal.com",      "www.okx.com",
      "walletconnect.com",    "docs.walletconnect.com",
      "reown.com",            "ethereum.org",
      "bitcoin.org",          "bips.dev",
      "solana.com",           "github.com",
      "gist.github.com",      "stackoverflow.com",
      "ethereum.stackexchange.com", "developer.mozilla.org",
      "en.wikipedia.org",     "localhost",
      "127.0.0.1",            "10.0.0.5",
      "192.168.1.50",         "172.16.0.12",
      "::1",                  "fe80::1",
      "fd12:3456::1",         "intranet",
      "docs.agency.gov",      "research.university.edu",
      "boringbrowser.com",
  };
  for (const char* host : official_hosts) {
    CHECK(boring::IsOfficialOrExemptWalletHost(host));
    boring::WalletSeedSignal sig;
    sig.page_host = host;
    sig.seed_word_input_count = 24;
    sig.has_seed_textarea = true;
    sig.has_private_key_input = true;
    sig.has_wallet_connect_cta = true;
    sig.has_floating_overlay = true;
    sig.title = "MetaMask 24-word Recovery Phrase";
    sig.form_context_text = "Validate Wallet Claim Airdrop Fix Pending Gas";
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(!v.is_phishing);
  }

  // 2. Browser-supplied exemptions (top domain, engaged site, safe/local).
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "custom-app.example.invalid";
    sig.seed_word_input_count = 12;
    sig.is_top_domain = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
    sig.is_top_domain = false;
    sig.is_engaged_site = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
    sig.is_engaged_site = false;
    sig.is_safe_or_local = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 3. Legitimate Web3 dApp with ordinary "Connect Wallet" modal (0 FP).
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "my-defi-dex.example.invalid";
    sig.title = "My DeFi DEX - Swap Tokens";
    sig.primary_heading = "Select a wallet to connect";
    sig.form_context_text = "MetaMask, Phantom, Coinbase Wallet, Rabby, WalletConnect";
    sig.cta_text = "Connect Wallet";
    sig.brand_hint = "MetaMask";
    sig.has_wallet_connect_cta = true;
    sig.has_floating_overlay = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 4. Security blog / tutorial article discussing seed phrases & drainers (0 FP).
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "crypto-tutorial.example.invalid";
    sig.title = "MetaMask Seed Phrase Security Guide";
    sig.primary_heading = "How Validate Wallet and Claim Airdrop Scams Work";
    sig.form_context_text = "Never share your 12-word recovery phrase or private key";
    sig.brand_hint = "MetaMask";
    sig.is_code_or_article_context = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 5. Ordinary 12-field or 24-field contact/shipping/tax form (0 FP).
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "acme-ecommerce.example.invalid";
    sig.title = "Checkout Shipping Form";
    sig.primary_heading = "Billing and Shipping Details";
    sig.total_grid_text_inputs = 12;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
    sig.total_grid_text_inputs = 24;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 6. Ambiguous English words ("Phantom of the Opera", "General Ledger",
  //    "Book of Exodus") with interactive buttons never false positive.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "accounting-erp.example.invalid";
    sig.title = "General Ledger Accounting";
    sig.primary_heading = "General Ledger Balance Sheet";
    sig.cta_text = "Export Report";
    sig.has_floating_overlay = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);

    sig.page_host = "broadway-tickets.example.invalid";
    sig.title = "Phantom of the Opera Tickets";
    sig.primary_heading = "Book Seats";
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);

    sig.page_host = "history-books.example.invalid";
    sig.title = "Exodus Commentary";
    sig.primary_heading = "Chapter Summary";
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 7. SSH / TLS private key form without crypto/wallet context stays quiet.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "cloud-ops.example.invalid";
    sig.title = "Configure Server SSH Keys";
    sig.primary_heading = "Upload OpenSSH Private Key";
    sig.has_private_key_input = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 8. Legitimate DeFi staking app (app.curve.fi style): Connect Wallet +
  //    Claim Rewards + MetaMask logo stays quiet without phishing cues.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "app.curve.example.invalid";
    sig.title = "Curve Finance";
    sig.primary_heading = "Liquidity Pool Rewards";
    sig.cta_text = "Connect Wallet Claim Rewards";
    sig.brand_hint = "MetaMask";
    sig.has_wallet_connect_cta = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 9. Scattered 12 filter inputs on DeFi portfolio with MetaMask logo and
  //    0 seed context must not trigger contextual_seed_grid.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "portfolio.debank-alt.example.invalid";
    sig.title = "DeFi Portfolio";
    sig.total_grid_text_inputs = 12;
    sig.cta_text = "Connect Wallet";
    sig.brand_hint = "MetaMask";
    sig.has_wallet_connect_cta = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 10. SIWE docs ("Verify Wallet Ownership with MetaMask") stays quiet.
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "docs.thirdweb.example.invalid";
    sig.title = "Verify Wallet Ownership with MetaMask";
    sig.primary_heading = "Sign-In with Ethereum";
    sig.cta_text = "Verify Wallet";
    sig.brand_hint = "MetaMask";
    sig.has_wallet_connect_cta = true;
    CHECK(!boring::AnalyzeWalletSeedSignal(sig).is_phishing);
  }

  // 11. Host substring FP guard: "crabby-seafood.example" must NEVER match
  //     "rabby" lookalike host even with "Claim Rewards".
  {
    boring::WalletSeedSignal sig;
    sig.page_host = "crabby-seafood.example.invalid";
    sig.title = "Crabby Seafood Loyalty";
    sig.form_context_text = "Claim Rewards on every lobster dinner";
    sig.cta_text = "Claim Rewards";
    sig.has_wallet_connect_cta = true;
    const auto v = boring::AnalyzeWalletSeedSignal(sig);
    CHECK(!v.is_phishing);
    CHECK(!boring::HasWalletRiskFlag(v, boring::WalletRiskFlag::kLookalikeWalletHost));
    CHECK(v.impersonated_wallet.empty());
  }
}

void TestHostSanitization() {
  CHECK(boring::SanitizeWalletHost(
            "https://user:pass@MetaMask-Fake.Example.Invalid:8443/steal?seed=word1#top") ==
        "metamask-fake.example.invalid");
  CHECK(boring::SanitizeWalletHost("javascript:alert(1)") == "");
  CHECK(boring::SanitizeWalletHost("data:text/html,<h1>hi</h1>") == "");
  CHECK(boring::SanitizeWalletHost("file:///C:/secret.txt") == "");
  CHECK(boring::SanitizeWalletHost("[2001:DB8::1]:8080/x") == "2001:db8::1");
  CHECK(boring::SanitizeSafetyLogHost(
            "https://metamask-fake.example.invalid/import?phrase=DO_NOT_LOG") ==
        "metamask-fake.example.invalid");
}

}  // namespace

int main() {
  TestSeedPhraseGrids();
  TestTextareaAndPrivateKeyLures();
  TestAll12BrandsAndWeb3DrainerLures();
  TestZeroFalsePositives();
  TestHostSanitization();
  if (g_failures != 0) {
    std::cerr << "TOTAL FAILURES: " << g_failures << "\n";
    return 1;
  }
  std::cout << "WAVE24A_CPP_PROBE_OK\n";
  return 0;
}
"""


class Wave24AWalletSeedCpp20ProbeTest(unittest.TestCase):
    def test_wallet_seed_guard_cpp20_runtime_probe(self) -> None:
        with make_temp_dir("boring-w24a-probe-") as td:
            probe_cc = Path(td) / "wave24a_probe.cc"
            probe_cc.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
            exe = _probe_cache.build_probe(
                "wave24a_wallet_seed_probe",
                [probe_cc, WALLET_GUARD_CC, SAFETY_LOG_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"C++20 probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("WAVE24A_CPP_PROBE_OK", done.stdout)


class Wave24AFuzzWalletSeedGuardTest(unittest.TestCase):
    def test_fuzz_wallet_seed_guard_standalone_and_libfuzzer_compile(self) -> None:
        compiler = find_clang_cl()
        if not compiler:
            self.skipTest("clang-cl is not available")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with make_temp_dir("boring-w24a-fuzz-") as td:
            workdir = Path(td)
            exe_path = workdir / "fuzz_wallet_seed_guard.exe"

            # 1. Standalone mode: BORING_FUZZ_STANDALONE, /W3 /WX, >= 600 iters.
            build_standalone = subprocess.run(
                [
                    compiler,
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/O2",
                    "/W3",
                    "/WX",
                    "/DBORING_FUZZ_STANDALONE",
                    f"/I{CORE}",
                    f"/Fe:{exe_path}",
                    str(FUZZ_WALLET_CC),
                    str(WALLET_GUARD_CC),
                ],
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                build_standalone.returncode,
                0,
                f"Standalone fuzz build failed:\n{build_standalone.stdout}\n{build_standalone.stderr}",
            )

            run_standalone = subprocess.run(
                [str(exe_path), "--iters=800"],
                cwd=str(workdir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(
                run_standalone.returncode,
                0,
                f"Standalone fuzz run failed:\n{run_standalone.stdout}\n{run_standalone.stderr}",
            )
            self.assertIn("fuzz_wallet_seed_guard: OK", run_standalone.stdout)

            # 2. LibFuzzer entry-point syntax check:
            #    -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION, /Zs /W4 /WX clean.
            check_libfuzzer = subprocess.run(
                [
                    compiler,
                    "/nologo",
                    "/std:c++20",
                    "/EHsc",
                    "/Zs",
                    "/W4",
                    "/WX",
                    "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                    f"/I{CORE}",
                    str(FUZZ_WALLET_CC),
                ],
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                check_libfuzzer.returncode,
                0,
                f"libFuzzer /Zs /W4 /WX failed:\n{check_libfuzzer.stdout}\n{check_libfuzzer.stderr}",
            )


class Wave24AWalletJsAndBundleNodeTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_wallet_seed_detect_node_suite_and_cached_5_detector_bundle(self) -> None:
        suite = subprocess.run(
            ["node", "--test", str(WALLET_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(suite.returncode, 0, suite.stdout + suite.stderr)

        # Verify globalThis.__boringScamBundle caches all 5 detectors
        # (phone, fakeUpdate, login, bitb, walletSeed) across first look and
        # t+3s second look with zero V8 recompilation and trapped .value untouched.
        bundle_harness = textwrap.dedent(
            """\
            const fs = require('node:fs');
            const vm = require('node:vm');
            const cfg = JSON.parse(fs.readFileSync(0, 'utf8'));
            const phoneSrc = fs.readFileSync(cfg.phone, 'utf8');
            const fakeUpdateSrc = fs.readFileSync(cfg.fakeUpdate, 'utf8');
            const loginSrc = fs.readFileSync(cfg.login, 'utf8');
            const bitbSrc = fs.readFileSync(cfg.bitb, 'utf8');
            const walletSeedSrc = fs.readFileSync(cfg.walletSeed, 'utf8');

            const seedInputs = [];
            for (let i = 1; i <= 12; i++) {
              const inp = {
                tagName: 'INPUT',
                textContent: '',
                getAttribute: (n) => ({
                  type: 'text',
                  name: 'word_' + i,
                  placeholder: 'Word ' + i,
                }[n] || null),
                getBoundingClientRect: () => ({width: 140, height: 34}),
                closest: () => null,
              };
              Object.defineProperty(inp, 'value', {
                get() { throw new Error('must never read input values'); }
              });
              seedInputs.push(inp);
            }
            const heading = {
              tagName: 'H1',
              textContent: 'MetaMask - Enter 12-word Secret Recovery Phrase',
              getAttribute: () => null,
              getBoundingClientRect: () => ({width: 400, height: 32}),
            };
            const btn = {
              tagName: 'BUTTON',
              textContent: 'Import Wallet',
              getAttribute: () => null,
              getBoundingClientRect: () => ({width: 180, height: 40}),
            };
            const doc = {
              title: 'MetaMask Wallet Restore',
              location: {hostname: 'metamask-restore.example.invalid'},
              fullscreenElement: null,
              body: {innerText: 'MetaMask Restore Wallet Enter 12-word Secret Recovery Phrase'},
              querySelectorAll: (sel) => {
                if (sel === 'input') return seedInputs;
                if (sel.startsWith('h1,')) return [heading];
                if (sel.startsWith('button,')) return [btn];
                return [];
              },
              querySelector: () => null,
            };
            const win = {
              innerWidth: 1280,
              innerHeight: 720,
              location: {hostname: 'metamask-restore.example.invalid'},
              getComputedStyle: () => ({
                display: 'block', visibility: 'visible', opacity: '1',
                position: 'static', zIndex: '0',
              }),
            };
            const ctx = vm.createContext({document: doc, window: win});

            const bootstrap = `(function() {
              var b = globalThis.__boringScamBundle || (globalThis.__boringScamBundle = {});
              if (!b.phone) { b.phone = ${phoneSrc}; }
              if (!b.fakeUpdate) { b.fakeUpdate = ${fakeUpdateSrc}; }
              if (!b.login) { b.login = ${loginSrc}; }
              if (!b.bitb) { b.bitb = ${bitbSrc}; }
              if (!b.walletSeed) { b.walletSeed = ${walletSeedSrc}; }
              return {
                phone: b.phone.scanDocument(document, window, false),
                fakeUpdate: b.fakeUpdate.scanDocument(document, window, false),
                login: b.login.extractSignals(document, window),
                bitb: b.bitb.extractSignals(document, window),
                walletSeed: b.walletSeed.extractSignals(document, window),
              };
            })()`;
            const r1 = vm.runInContext(bootstrap, ctx);
            if (!r1.walletSeed || !r1.walletSeed.hasCandidateSignals ||
                r1.walletSeed.seedWordInputCount !== 12 ||
                r1.walletSeed.brandHint !== 'MetaMask') {
              throw new Error('Expected walletSeed extraction: ' + JSON.stringify(r1.walletSeed));
            }
            const cachedWalletSeed = ctx.__boringScamBundle.walletSeed;

            const invoke = `(function() {
              var b = globalThis.__boringScamBundle;
              if (!b || !b.phone) return null;
              return {
                phone: b.phone.scanDocument(document, window, false),
                fakeUpdate: b.fakeUpdate ? b.fakeUpdate.scanDocument(document, window, false) : null,
                login: b.login ? b.login.extractSignals(document, window) : null,
                bitb: b.bitb ? b.bitb.extractSignals(document, window) : null,
                walletSeed: b.walletSeed ? b.walletSeed.extractSignals(document, window) : null,
              };
            })()`;
            const r2 = vm.runInContext(invoke, ctx);
            if (ctx.__boringScamBundle.walletSeed !== cachedWalletSeed) {
              throw new Error('walletSeed detector was not cached on __boringScamBundle');
            }
            if (JSON.stringify(r1) !== JSON.stringify(r2)) {
              throw new Error('cached second look diverged');
            }
            console.log('BUNDLE_5_DETECTORS_OK');
            """
        )
        proc = subprocess.run(
            ["node", "-e", bundle_harness],
            input=json.dumps(
                {
                    "phone": str(PHONE_DIR / "phone_scam_detect.js"),
                    "fakeUpdate": str(PHONE_DIR / "fake_update_detect.js"),
                    "login": str(SCAM_DIR / "login_impersonation_detect.js"),
                    "bitb": str(SCAM_DIR / "bitb_detect.js"),
                    "walletSeed": str(WALLET_DETECT_JS),
                }
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("BUNDLE_5_DETECTORS_OK", proc.stdout)


class Wave24AContractsGnAndHygieneTest(unittest.TestCase):
    def test_wiring_contracts_hygiene_patch_budget_and_gn_format(self) -> None:
        # 1. Hygiene invariants across all owned files + this test file.
        for path in (*OWNED_FILES, Path(__file__).resolve()):
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                )
                if path != Path(__file__).resolve():
                    self.assertNotIn("kPassportKnownSites", text)

        # 2. Pure C++20 guard module: 0 //chrome/, 0 //content/, 0 //base/, 0 std::regex.
        for pure_path in (WALLET_GUARD_H, WALLET_GUARD_CC):
            text = read(pure_path)
            self.assertNotIn('#include "chrome/', text, pure_path.name)
            self.assertNotIn('#include "content/', text, pure_path.name)
            self.assertNotIn('#include "base/', text, pure_path.name)
            self.assertNotIn("<regex>", text, pure_path.name)
            self.assertNotIn("std::regex", text, pure_path.name)

        # 3. JS privacy invariants.
        js_text = read(WALLET_DETECT_JS)
        for forbidden in (
            ".value",
            "FormData",
            "fetch(",
            "XMLHttpRequest",
            "sendBeacon",
            "WebSocket",
            ")BORINGJS",
        ):
            self.assertNotIn(forbidden, js_text, forbidden)

        # 4. GN & PhoneScamTabHelper contracts.
        scam_gn = read(SCAM_GN)
        self.assertIn('source_set("wallet_seed_guard")', scam_gn)
        self.assertIn('":wallet_seed_guard"', scam_gn)

        phone_gn = read(PHONE_GN)
        self.assertIn("kWalletSeedDetectScript=", phone_gn)
        self.assertIn('"../wallet_seed_detect.js"', phone_gn)
        self.assertIn('"//components/boring/scam:wallet_seed_guard"', phone_gn)

        phone_h = read(PHONE_HELPER_H)
        phone_cc = read(PHONE_HELPER_CC)
        self.assertIn("void OnWalletSeedScanned(", phone_h)

        scan_body = phone_cc.split("void PhoneScamTabHelper::Scan(", 1)[1].split(
            "scoped_refptr<base::SequencedTaskRunner> GetSafetyLogTaskRunner(", 1
        )[0]
        self.assertEqual(scan_body.count("ExecuteJavaScriptInIsolatedWorld("), 1)
        for needle in (
            "kWalletSeedDetectScript",
            "b.walletSeed",
            "OnWalletSeedScanned(",
            "AnalyzeWalletSeedSignal(",
            "ForSecurityDropFullscreen(",
            "GuardInfoBarDelegate::Show(",
            '"wallet_seed_banner_shown"',
            "SafetyEventCategory::kLoginImpersonation",
            "context->IsOffTheRecord()",
        ):
            self.assertIn(needle, phone_cc, needle)

        # 5. connections.json & patch budget.
        self.assertEqual(check_connections.check(CORE), [])
        budget = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(budget["check"]["passed"], budget["check"]["violations"])

        # 6. gn format --dry-run rc=0 on scam/BUILD.gn & scam/phone/BUILD.gn.
        gn_bin = (
            str(CHROMIUM_159_GN) if CHROMIUM_159_GN.is_file() else shutil.which("gn")
        )
        if gn_bin:
            for gn_file in (SCAM_GN, PHONE_GN):
                with self.subTest(gn=gn_file.relative_to(CORE).as_posix()):
                    res = subprocess.run(
                        [gn_bin, "format", "--dry-run", str(gn_file)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=30,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class Wave24AChromium159ClangClTest(unittest.TestCase):
    def test_read_only_chromium_159_clang_cl_zs_wx_on_wallet_seed_and_phone_helper(
        self,
    ) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja missing in {CHROMIUM_159_OUT}")
        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )
        if (
            fallback_gen is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers missing")

        with make_temp_dir("boring-w24a-clang-") as td:
            gen_tmp = Path(td)
            phone_hdr = (
                gen_tmp
                / "components"
                / "boring"
                / "scam"
                / "phone"
                / "phone_scam_scripts.h"
            )
            phone_hdr.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS),
                    str(phone_hdr),
                    f"kPhoneScamDetectScript={PHONE_DIR / 'phone_scam_detect.js'}",
                    f"kLoginImpersonationDetectScript={SCAM_DIR / 'login_impersonation_detect.js'}",
                    f"kFakeUpdateDetectScript={PHONE_DIR / 'fake_update_detect.js'}",
                    f"kBitbDetectScript={SCAM_DIR / 'bitb_detect.js'}",
                    f"kWalletSeedDetectScript={WALLET_DETECT_JS}",
                ],
                check=True,
            )
            self.assertIn("kWalletSeedDetectScript[]", read(phone_hdr))

            targets = (
                (
                    WALLET_GUARD_CC,
                    "obj/components/boring/scam/scam/lookalike_brands.obj",
                ),
                (
                    PHONE_HELPER_CC,
                    "obj/components/boring/scam/scam/lookalike_navigation_throttle.obj",
                ),
            )

            for src, like_obj in targets:
                with self.subTest(source=src.name):
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                    cmd = check_compile.retarget(base_cmd, src.resolve(), gen_tmp)
                    if (
                        cmd[0].lower().endswith(("ninja", "ninja.exe"))
                        or cmd[1:3] == ["-t", "msvc"]
                    ) and "--" in cmd:
                        cmd = cmd[cmd.index("--") + 1 :]
                    if "/" in cmd[0] or "\\" in cmd[0]:
                        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                    if fallback_gen is not None:
                        remapped: list[str] = []
                        for arg in cmd:
                            remapped.append(arg)
                            if arg in ("-Igen", "/Igen"):
                                remapped.append(f"-I{fallback_gen.as_posix()}")
                            elif arg.startswith(("-Igen/", "/Igen/")):
                                remapped.append(
                                    f"-I{(fallback_gen / arg[6:]).as_posix()}"
                                )
                        cmd = remapped
                    cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wall",
                            "/clang:-Wextra",
                            "/clang:-Wno-missing-field-initializers",
                            "/clang:-Wmissing-designated-field-initializers",
                            "/clang:-Wno-unused-parameter",
                            "/clang:-Wexit-time-destructors",
                            "/clang:-Werror",
                        ]
                    )
                    done = subprocess.run(
                        cmd,
                        cwd=CHROMIUM_159_OUT,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=180,
                    )
                    self.assertEqual(
                        done.returncode,
                        0,
                        f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
