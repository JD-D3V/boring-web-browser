// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/privacy/link_unwrapper.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool StartsWithIgnoreCase(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    if (AsciiLower(text[i]) != AsciiLower(prefix[i])) {
      return false;
    }
  }
  return true;
}

bool IsForbiddenHost(std::string_view host) {
  if (host.empty() || host == "localhost" || host.ends_with(".localhost") ||
      host.ends_with(".local") || host.ends_with(".internal") ||
      host.ends_with(".localdomain") || host.ends_with(".lan") ||
      host.ends_with(".home.arpa") || host.ends_with(".corp") ||
      host.ends_with(".intranet")) {
    return true;
  }
  if (host == "127.0.0.1" || host == "0.0.0.0" || host.starts_with("10.") ||
      host.starts_with("127.") || host.starts_with("169.254.") ||
      host.starts_with("192.168.")) {
    return true;
  }
  if (host == "[::1]" || host == "[::]" || host.starts_with("[fe80:") ||
      host.starts_with("[fc") || host.starts_with("[fd") ||
      host.starts_with("[::ffff:") || host.starts_with("[2001:db8:")) {
    return true;
  }
  return false;
}

void VerifyUnwrapInvariants(std::string_view input,
                            const boring::privacy::UnwrapResult& res) {
  if (res.hop_count < 0 || res.hop_count > boring::privacy::kMaxUnwrapDepth) {
    std::abort();
  }
  if (!res.modified) {
    return;
  }
  if (res.unwrapped_url.empty() ||
      res.unwrapped_url.size() > boring::privacy::kMaxUnwrapOutputLength) {
    std::abort();
  }
  const bool input_was_https = StartsWithIgnoreCase(input, "https://");
  const bool output_is_https =
      res.unwrapped_url.starts_with("https://");
  const bool output_is_http = res.unwrapped_url.starts_with("http://");
  if (!output_is_https && !output_is_http) {
    std::abort();
  }
  // Never allow HTTPS-to-HTTP scheme downgrade.
  if (input_was_https && output_is_http) {
    std::abort();
  }
  for (unsigned char c : res.unwrapped_url) {
    if (c <= 0x20u || c >= 0x7Fu || c == '\\' || c == '<' || c == '>' ||
        c == '"' || c == '\'' || c == '`') {
      std::abort();
    }
  }

  const size_t scheme_len = output_is_https ? 8u : 7u;
  const std::string_view after_scheme =
      std::string_view(res.unwrapped_url).substr(scheme_len);
  const size_t auth_end = after_scheme.find_first_of("/?#");
  const std::string_view authority =
      (auth_end == std::string_view::npos) ? after_scheme
                                           : after_scheme.substr(0, auth_end);
  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    std::abort();
  }
  if (IsForbiddenHost(res.destination_host)) {
    std::abort();
  }
  if (!boring::privacy::ValidateUnwrappedTargetUrl(
          res.unwrapped_url, /*allow_http=*/!input_was_https)) {
    std::abort();
  }

  // Idempotency / fixed-point safety: unwrapping the output again must never
  // crash or violate invariants.
  const boring::privacy::UnwrapResult second =
      boring::privacy::UnwrapUrl(res.unwrapped_url);
  if (second.hop_count < 0 ||
      second.hop_count > boring::privacy::kMaxUnwrapDepth) {
    std::abort();
  }
  if (second.modified && input_was_https &&
      second.unwrapped_url.starts_with("http://")) {
    std::abort();
  }
}

void VerifyValidatorInvariants(std::string_view candidate, bool allow_http) {
  std::string normalized;
  boring::privacy::UnwrapRejectReason reason =
      boring::privacy::UnwrapRejectReason::kNone;
  const bool ok = boring::privacy::ValidateUnwrappedTargetUrl(
      candidate, allow_http, &normalized, &reason);
  if (!ok) {
    return;
  }
  if (normalized.empty() ||
      normalized.size() > boring::privacy::kMaxUnwrapOutputLength) {
    std::abort();
  }
  if (!allow_http && !normalized.starts_with("https://")) {
    std::abort();
  }
  if (!normalized.starts_with("https://") &&
      !normalized.starts_with("http://")) {
    std::abort();
  }
  // Validation must be idempotent on normalized output.
  std::string second_norm;
  if (!boring::privacy::ValidateUnwrappedTargetUrl(normalized, allow_http,
                                                   &second_norm) ||
      second_norm != normalized) {
    std::abort();
  }
}

std::string SanitizeAsciiSlice(std::string_view raw, size_t cap) {
  std::string out;
  const size_t limit = raw.size() < cap ? raw.size() : cap;
  out.reserve(limit);
  for (size_t i = 0; i < limit; ++i) {
    const unsigned char c = static_cast<unsigned char>(raw[i]);
    if (c >= 0x20u && c < 0x7Fu) {
      out.push_back(static_cast<char>(c));
    }
  }
  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const std::string_view bounded =
      input.substr(0u, size < 4096u ? size : 4096u);

  // 1. Direct fuzzing of UnwrapUrl and strict target validator.
  VerifyUnwrapInvariants(bounded, boring::privacy::UnwrapUrl(bounded));
  VerifyValidatorInvariants(bounded, /*allow_http=*/false);
  VerifyValidatorInvariants(bounded, /*allow_http=*/true);

  // 2. Wrap fuzzed payload inside each redirector / AMP / ClearURLs envelope
  // so parser edge cases (malformed percent escapes, Proofpoint v2/v3,
  // base64url JSON, AMP paths, ClearURLs queries) are deeply exercised.
  if (size > 0u && size <= 1024u) {
    const std::string slice = SanitizeAsciiSlice(bounded, 512u);

    const std::string safelinks =
        "https://nam11.safelinks.protection.outlook.com/?url=" + slice +
        "&data=05";
    VerifyUnwrapInvariants(safelinks, boring::privacy::UnwrapUrl(safelinks));

    const std::string pp_v2 =
        "https://urldefense.proofpoint.com/v2/url?u=" + slice + "&d=DwMF";
    VerifyUnwrapInvariants(pp_v2, boring::privacy::UnwrapUrl(pp_v2));

    const std::string pp_v3 =
        "https://urldefense.com/v3/__" + slice + "__;!!AbCdEf!123$";
    VerifyUnwrapInvariants(pp_v3, boring::privacy::UnwrapUrl(pp_v3));

    const std::string substack = "https://substack.com/redirect/2/" + slice;
    VerifyUnwrapInvariants(substack, boring::privacy::UnwrapUrl(substack));

    const std::string amp =
        "https://example-org.cdn.ampproject.org/c/s/" + slice;
    VerifyUnwrapInvariants(amp, boring::privacy::UnwrapUrl(amp));

    const std::string amazon =
        "https://www.amazon.com/dp/B08N5WRWNW?" + slice;
    VerifyUnwrapInvariants(amazon, boring::privacy::UnwrapUrl(amazon));
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Outlook / Microsoft SafeLinks
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2Fexample.org%2Farticle%3Fid%3D42&data=05%7C01"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://eur02.safelinks.protection.outlook.com/"
      "?url=http%3A%2F%2Fexample.org%2Fdowngrade"));

  // Proofpoint URL Defense v2 and v3
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://urldefense.proofpoint.com/v2/url"
      "?u=https-3A__example.org_docs_page-3Fa-3D1-26b-3D2&d=DwMFaQ"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://urldefense.com/v3/"
      "__https://example.org/report?id=7&mc_cid=abc__;!!AbCdEf!999$"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://urldefense.com/v3/__https://example.org/a*b__;!!enc!1$"));

  // Substack / Medium / Google /url / AMP
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://substack.com/redirect/2/"
      "eyJlIjoiaHR0cHM6Ly9leGFtcGxlLm9yZy9wb3N0In0.sig123"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://substack.com/redirect/2/"
      "eyJtZXRhIjp7ImsiOiJ2IiwiZSI6Imh0dHBzOi8vaWdub3JlZC5vcmcvIn0sImUiOiJodHRw"
      "czovL2V4YW1wbGUub3JnL25lc3RlZCJ9"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://google.xyz/url?q=https%3A%2F%2Fexample.org%2Fx"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://amazon.shop/Some-Product/dp/B08N5WRWNW?ref=1&qid=2"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://ebay.io/itm/Watch/123456789012?hash=abc&_trksid=1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://substack.com/redirect?url=https%3A%2F%2Fexample.org%2Fnews"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://medium.com/r/?url=https%3A%2F%2Fexample.org%2Fessay"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fhome&sa=U"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.google.com/amp/s/example.org/story/1?x=1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://example-org.cdn.ampproject.org/c/s/example.org/story/2"));

  // ClearURLs domain-scoped rules + protected routes
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.amazon.com/Wireless-Headphones/dp/B08N5WRWNW/ref=sr_1_3"
      "?pd_rd_r=abc&pf_rd_p=xyz&qid=12345&sr=8-1&th=1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.ebay.com/itm/Vintage-Watch/123456789012"
      "?hash=item1&_trksid=p123&var=77"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.aliexpress.com/item/1005001234567890.html"
      "?spm=a2g0o&pvid=1&sku_id=5"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT?si=abc123"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.tiktok.com/@creator/video/7123456789012345678"
      "?is_from_webapp=1&sender_device=pc&_r=1&t=10"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://mail.example.org/unsubscribe?mc_cid=c1&mc_eid=e1&_hsenc=h1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://auth.example.org/oauth/authorize?client_id=app&mc_cid=c1"));

  // Dangerous schemes, credentials, control chars, private/loopback IPs
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=javascript%3Aalert(1)"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=data%3Atext%2Fhtml%2C%3Cscript%3E"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=file%3A%2F%2F%2FC%3A%2FWindows%2Fwin.ini"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=blob%3Ahttps%3A%2F%2Fexample.org%2F1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=chrome%3A%2F%2Fsettings"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2Fuser%3Apass%40example.org%2F"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2F127.0.0.1%2Fadmin"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2F169.254.169.254%2Flatest"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2F%5B%3A%3A1%5D%2F"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2F0177.0.0.1%2F"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/"
      "?url=https%3A%2F%2Fexample.org%2F%0D%0AX-Inject%3A1"));

  // Malformed percent / base64 and deep (> 4) nested wrapper chain
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://nam11.safelinks.protection.outlook.com/?url=%ZZ%2"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://substack.com/redirect/2/!!!notbase64!!!"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://medium.com/r/?url=https%3A%2F%2Fmedium.com%2Fr%2F%3Furl%3D"
      "https%253A%252F%252Fmedium.com%252Fr%252F%253Furl%253D"
      "https%25253A%25252F%25252Fmedium.com%25252Fr%25252F%25253Furl%25253D"
      "https%2525253A%2525252F%2525252Fmedium.com%2525252Fr%2525252F%2525253F"
      "url%2525253Dhttps%252525253A%252525252F%252525252Fexample.org%252525252F"));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_link_unwrapper", seeds, argc,
                                           argv, 2000, 0x23b11409ULL);
}
#endif
