// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/scam/bitb_oauth_guard.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool ContainsNullByte(std::string_view s) {
  return s.find('\0') != std::string_view::npos;
}

bool ContainsEmDash(std::string_view s) {
  static constexpr char kEmDashUtf8[] = "\xE2\x80\x94";
  return s.find(kEmDashUtf8) != std::string_view::npos;
}

void ValidateOAuthVerdict(const boring::OAuthAnalysisVerdict& verdict) {
  if (ContainsNullByte(verdict.idp_host) ||
      ContainsNullByte(verdict.idp_display) ||
      ContainsNullByte(verdict.redirect_uri_host) ||
      ContainsNullByte(verdict.warning_message) ||
      ContainsNullByte(verdict.reason)) {
    std::abort();
  }
  if (ContainsEmDash(verdict.warning_message) ||
      ContainsEmDash(verdict.reason)) {
    std::abort();
  }
  // Sanitized redirect_uri_host must never contain query/fragment/path/creds.
  if (verdict.redirect_uri_host.find_first_of("?#/@ \t\r\n") !=
      std::string::npos) {
    std::abort();
  }
  if (verdict.is_phishing) {
    if (verdict.risk_level != boring::OAuthRiskLevel::kHighRisk ||
        verdict.kind == boring::OAuthThreatKind::kNone ||
        verdict.warning_message.empty()) {
      std::abort();
    }
  }
  for (const std::string& scope : verdict.dangerous_scopes) {
    if (scope.empty() || ContainsNullByte(scope) || ContainsEmDash(scope)) {
      std::abort();
    }
  }
  for (const std::string& desc : verdict.requested_access_summary) {
    if (desc.empty() || ContainsNullByte(desc) || ContainsEmDash(desc)) {
      std::abort();
    }
  }
}

void ValidateBitbVerdict(const boring::BitbVerdict& verdict) {
  if (ContainsNullByte(verdict.spoofed_idp_host) ||
      ContainsNullByte(verdict.spoofed_idp_display) ||
      ContainsNullByte(verdict.display_page_site) ||
      ContainsNullByte(verdict.warning_message) ||
      ContainsNullByte(verdict.reason)) {
    std::abort();
  }
  if (ContainsEmDash(verdict.warning_message) ||
      ContainsEmDash(verdict.reason)) {
    std::abort();
  }
  if (verdict.is_bitb) {
    if (verdict.kind != boring::BitbThreatKind::kFakeLoginPopup ||
        verdict.spoofed_idp_host.empty() ||
        verdict.spoofed_idp_display.empty() ||
        verdict.warning_message.empty()) {
      std::abort();
    }
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  // 1. Direct OAuth URL fuzzing on raw bytes (including empty/malformed/huge).
  ValidateOAuthVerdict(boring::AnalyzeOAuthAuthorizationUrl(input));

  // 2. Structured OAuth consent & device-code fuzzing with fuzzed parameters
  //    and navigation provenance context.
  const size_t slice_len = size < 2048u ? size : 2048u;
  const std::string_view slice = input.substr(0u, slice_len);

  boring::OAuthNavigationContext ctx;
  const uint8_t flags_byte = size > 0u ? data[0] : 0u;
  ctx.was_server_redirect = (flags_byte & 0x01u) != 0u;
  ctx.is_renderer_initiated = (flags_byte & 0x02u) != 0u;

  if (slice_len >= 4u) {
    const size_t mid = slice_len / 2u;
    ctx.referrer_url.assign(slice.substr(0u, mid));
    ctx.previous_url.assign(slice.substr(mid));
    ctx.redirect_chain.push_back(ctx.referrer_url);
    ctx.redirect_chain.push_back(ctx.previous_url);
  }

  ValidateOAuthVerdict(boring::AnalyzeOAuthAuthorizationUrl(slice, ctx));

  // Exercise Microsoft Entra authorize & Google OAuth authorize templates with
  // fuzzed scopes and redirect_uri payloads.
  if (slice_len > 0u) {
    const size_t split = slice_len / 2u;
    const std::string_view p1 = slice.substr(0u, split);
    const std::string_view p2 = slice.substr(split);

    std::string ms_url =
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?scope=";
    ms_url.append(p1);
    ms_url += "&redirect_uri=";
    ms_url.append(p2);
    ValidateOAuthVerdict(boring::AnalyzeOAuthAuthorizationUrl(ms_url, ctx));

    std::string google_url =
        "https://accounts.google.com/o/oauth2/v2/auth?scope=";
    google_url.append(p2);
    google_url += "&redirect_uri=";
    google_url.append(p1);
    ValidateOAuthVerdict(boring::AnalyzeOAuthAuthorizationUrl(google_url, ctx));

    std::string dev_url =
        "https://login.microsoftonline.com/common/oauth2/deviceauth?otc=";
    dev_url.append(p1.substr(0u, p1.size() < 64u ? p1.size() : 64u));
    ValidateOAuthVerdict(boring::AnalyzeOAuthAuthorizationUrl(dev_url, ctx));
  }

  // 3. Fuzz AnalyzeBitbSignal across arbitrary page hosts, spoofed URL texts,
  //    fake titles, and structural boolean combinations.
  boring::BitbSignal sig;
  const uint8_t b0 = size > 0u ? data[0] : 0u;
  const uint8_t b1 = size > 1u ? data[1] : 0u;
  sig.is_top_domain = (b0 & 0x01u) != 0u;
  sig.is_engaged_site = (b0 & 0x02u) != 0u;
  sig.is_safe_or_local = (b0 & 0x04u) != 0u;
  sig.has_floating_overlay = (b0 & 0x08u) != 0u;
  sig.has_titlebar = (b0 & 0x10u) != 0u;
  sig.has_window_controls = (b0 & 0x20u) != 0u;
  sig.has_fake_address_bar = (b0 & 0x40u) != 0u;
  sig.has_fake_https_lock = (b0 & 0x80u) != 0u;
  sig.has_signin_surface = (b1 & 0x01u) != 0u;
  sig.has_signin_iframe = (b1 & 0x02u) != 0u;
  sig.is_code_or_article_context = (b1 & 0x04u) != 0u;
  sig.overlay_z_index = static_cast<int>(b1) * 100;

  if (slice_len > 2u) {
    const std::string_view rest = slice.substr(2u);
    const size_t q = rest.size() / 3u;
    sig.page_host.assign(rest.substr(0u, q));
    sig.spoofed_url_text.assign(rest.substr(q, q));
    sig.fake_title_text.assign(rest.substr(q * 2u));
  }
  ValidateBitbVerdict(boring::AnalyzeBitbSignal(sig));

  // Also test with all structural BitB flags enabled on fuzzed host/URL text.
  sig.is_top_domain = false;
  sig.is_engaged_site = false;
  sig.is_safe_or_local = false;
  sig.has_floating_overlay = true;
  sig.has_titlebar = true;
  sig.has_window_controls = true;
  sig.has_fake_address_bar = true;
  sig.has_fake_https_lock = true;
  sig.has_signin_surface = true;
  sig.is_code_or_article_context = false;
  if (sig.page_host.empty()) {
    sig.page_host = "untrusted.example.invalid";
  }
  ValidateBitbVerdict(boring::AnalyzeBitbSignal(sig));

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // High-risk Microsoft Entra OAuth consent phishing with IP + HTTP redirect.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
      "?client_id=11111111-2222-3333-4444-555555555555"
      "&response_type=code"
      "&scope=openid%20offline_access%20Mail.ReadWrite%20Mail.Send"
      "%20Files.ReadWrite.All%20Directory.ReadWrite.All"
      "&redirect_uri=http%3A%2F%2F198.51.100.42%2Fsteal"));

  // High-risk Google OAuth consent phishing with punycode redirect_uri.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://accounts.google.com/o/oauth2/v2/auth"
      "?client_id=test.apps.googleusercontent.com"
      "&scope=https%3A%2F%2Fmail.google.com%2F%20openid"
      "&access_type=offline"
      "&redirect_uri=https%3A%2F%2Fxn--gogle-auth-99a.example.invalid%2Fcb"));

  // High-risk GitHub repo + admin:org with lookalike redirect_uri.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://github.com/login/oauth/authorize"
      "?client_id=Iv1.abcdef"
      "&scope=repo%20admin%3Aorg"
      "&redirect_uri=https%3A%2F%2Fpaypa1.com%2Foauth%2Fcallback"));

  // Device-code phishing lure with pre-filled otc= and user_code=.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://login.microsoftonline.com/common/oauth2/deviceauth?otc=A1B2C3D4"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://github.com/login/device?user_code=1234-ABCD"));

  // Dangerous scheme & credential trick in redirect_uri.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://accounts.google.com/o/oauth2/v2/auth"
      "?scope=openid&redirect_uri=javascript%3Aalert(1)"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
      "?scope=Mail.ReadWrite"
      "&redirect_uri=https%3A%2F%2Fmicrosoft.com%40evil.example.invalid%2Fcb"));

  // Benign OAuth & device login URLs.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://accounts.google.com/o/oauth2/v2/auth"
      "?scope=openid%20email%20profile"
      "&redirect_uri=https%3A%2F%2Fapp.notion.so%2Fauth%2Fcallback"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
      "?scope=openid%20User.Read%20offline_access"
      "&redirect_uri=http%3A%2F%2F127.0.0.1%3A8400%2Fcallback"));

  // BitB structured byte seeds.
  seeds.push_back(boring::fuzz::BytesFromString(
      "\xF8\x01evil-shop.example.invalid"
      "https://accounts.google.com/v3/signin"
      "Sign in - Google Accounts"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "\xF8\x02sso-fake.example.invalid"
      "https://acme.okta.com/login/login.htm"
      "Okta Sign In"));

  // Oversized (> 64 KiB) malformed URL stress check before mutation loop.
  {
    std::string huge =
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?scope=";
    huge.append(70000u, 'A');
    huge += "&redirect_uri=http://198.51.100.7/";
    huge.append(4096u, '%');
    ValidateOAuthVerdict(boring::AnalyzeOAuthAuthorizationUrl(huge));
  }

  return boring::fuzz::RunStandaloneFuzzer("fuzz_bitb_oauth", seeds, argc, argv,
                                           2500, 0x22d0b17bULL);
}
#endif
