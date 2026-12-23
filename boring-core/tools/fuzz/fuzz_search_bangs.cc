// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/search/search_bangs.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool IsUpperHexChar(char c) {
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
}

bool IsRfc3986UnreservedChar(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
}

bool IsDottedDigitsOnly(std::string_view s) {
  if (s.empty()) {
    return false;
  }
  for (char c : s) {
    if (!((c >= '0' && c <= '9') || c == '.')) {
      return false;
    }
  }
  return true;
}

void VerifyValidatedTemplateInvariants(const boring::BangTemplateValidation& v) {
  if (!v.ok()) {
    return;
  }
  if (v.normalized_template.empty() ||
      v.normalized_template.size() > boring::kMaxBangTemplateLength) {
    std::abort();
  }
  if (!v.normalized_template.starts_with("https://")) {
    std::abort();
  }
  if (v.host.empty() || v.host == "localhost" ||
      v.host.ends_with(".localhost") || v.host.ends_with(".local") ||
      v.host.ends_with(".internal")) {
    std::abort();
  }
  if (IsDottedDigitsOnly(v.host) &&
      (v.host == "127.0.0.1" || v.host == "0.0.0.0" ||
       v.host.starts_with("10.") || v.host.starts_with("127.") ||
       v.host.starts_with("169.254.") || v.host.starts_with("192.168."))) {
    std::abort();
  }
  if (v.host == "[::1]" || v.host == "[::]" ||
      v.host.starts_with("[fe80:") || v.host.starts_with("[fc") ||
      v.host.starts_with("[fd") || v.host.starts_with("[::ffff:") ||
      v.host.starts_with("[2001::") || v.host.starts_with("[2001:2::") ||
      v.host.starts_with("[2001:10:") || v.host.starts_with("[2001:20:") ||
      v.host.starts_with("[2001:db8:")) {
    std::abort();
  }
  for (unsigned char c : v.normalized_template) {
    if (c <= 0x20u || c >= 0x7Fu || c == '\\' || c == '<' || c == '>' ||
        c == '"' || c == '\'' || c == '`') {
      std::abort();
    }
  }
  const std::string_view after_scheme =
      std::string_view(v.normalized_template).substr(8u);
  const size_t auth_end = after_scheme.find_first_of("/?#");
  if (auth_end == std::string_view::npos) {
    std::abort();
  }
  const std::string_view authority = after_scheme.substr(0u, auth_end);
  const std::string_view remainder = after_scheme.substr(auth_end);
  if (authority.find('@') != std::string_view::npos ||
      authority.find('{') != std::string_view::npos ||
      authority.find('}') != std::string_view::npos ||
      authority.find('%') != std::string_view::npos) {
    std::abort();
  }
  if (remainder.find("{searchTerms}") == std::string_view::npos &&
      remainder.find("%s") == std::string_view::npos) {
    std::abort();
  }
  // Validation must be idempotent on normalized output.
  const boring::BangTemplateValidation second =
      boring::ValidateBangTemplate(v.normalized_template);
  if (!second.ok() || second.normalized_template != v.normalized_template ||
      second.host != v.host) {
    std::abort();
  }
}

void VerifyPercentEncodedInvariants(std::string_view raw,
                                    const std::string& encoded) {
  if (encoded.size() > raw.size() * 3u) {
    std::abort();
  }
  for (size_t i = 0u; i < encoded.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(encoded[i]);
    if (c == '%') {
      if (i + 2u >= encoded.size() || !IsUpperHexChar(encoded[i + 1u]) ||
          !IsUpperHexChar(encoded[i + 2u])) {
        std::abort();
      }
      i += 2u;
    } else if (!IsRfc3986UnreservedChar(c)) {
      std::abort();
    }
  }
}

void VerifyExpandedResultInvariants(const boring::BangExpansionResult& exp) {
  if (!exp.ok) {
    return;
  }
  if (!exp.expanded_url.starts_with("https://") ||
      exp.expanded_url.size() > boring::kMaxExpandedUrlLength ||
      exp.query.empty() || exp.query.size() > boring::kMaxBangQueryLength) {
    std::abort();
  }
  for (unsigned char c : exp.expanded_url) {
    if (c <= 0x20u || c >= 0x7Fu) {
      std::abort();
    }
  }
}

void VerifyStoreInvariants(const boring::CustomBangStore& store) {
  if (store.size() > boring::kMaxCustomBangs) {
    std::abort();
  }
  std::set<std::string> seen;
  std::string prev_trigger;
  for (const boring::SearchBang& b : store.bangs()) {
    if (!b.is_custom || !boring::IsValidBangTrigger(b.trigger)) {
      std::abort();
    }
    if (b.trigger != boring::NormalizeBangTrigger(b.trigger)) {
      std::abort();
    }
    if (!seen.insert(b.trigger).second) {
      std::abort();
    }
    if (!prev_trigger.empty() && !(prev_trigger < b.trigger)) {
      std::abort();
    }
    prev_trigger = b.trigger;
    if (b.name.empty() || b.name.size() > boring::kMaxBangNameLength ||
        b.name.find('\0') != std::string::npos) {
      std::abort();
    }
    if (b.category.empty() ||
        b.category.size() > boring::kMaxBangCategoryLength ||
        b.category.find('\0') != std::string::npos) {
      std::abort();
    }
    const boring::BangTemplateValidation v =
        boring::ValidateBangTemplate(b.url_template);
    if (!v.ok() || v.host != b.host) {
      std::abort();
    }
    VerifyValidatedTemplateInvariants(v);
  }

  // Round-trip deterministic JSON serialization must produce identical store.
  const std::string serialized = boring::SerializeCustomBangs(store);
  const boring::BangStoreParseResult reparsed =
      boring::ParseCustomBangsJson(serialized);
  if (!reparsed.ok() || reparsed.store != store) {
    std::abort();
  }
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

std::vector<uint8_t> BuildOverCapacityJsonSeed(size_t count) {
  std::string json = "{\"schema_version\":1,\"bangs\":[";
  for (size_t i = 0u; i < count; ++i) {
    if (i > 0u) {
      json.push_back(',');
    }
    json += "{\"trigger\":\"b" + std::to_string(i) + "\",\"name\":\"Bang " +
            std::to_string(i) +
            "\",\"url_template\":\"https://search.example.invalid/q?s="
            "{searchTerms}&i=" +
            std::to_string(i) + "\"}";
  }
  json += "]}";
  return boring::fuzz::BytesFromString(json);
}

#endif  // !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const std::string_view bounded =
      input.substr(0u, size < 4096u ? size : 4096u);

  // 1. Trigger normalization & validation idempotency.
  const std::string norm = boring::NormalizeBangTrigger(bounded);
  if (boring::IsValidBangTrigger(norm)) {
    if (norm.empty() || norm.size() > boring::kMaxBangTriggerLength ||
        boring::NormalizeBangTrigger(norm) != norm) {
      std::abort();
    }
  }

  // 2. Strict URL template validator invariants.
  VerifyValidatedTemplateInvariants(boring::ValidateBangTemplate(bounded));

  // 3. RFC 3986 percent-encoder invariants.
  VerifyPercentEncodedInvariants(bounded,
                                 boring::PercentEncodeRfc3986(bounded));

  // 4. Omnibox bang input parsing invariants.
  const boring::ParsedBangInput parsed = boring::ParseBangInput(bounded);
  if (parsed.kind == boring::BangInputKind::kQuery) {
    if (!boring::IsValidBangTrigger(parsed.trigger) || parsed.query.empty() ||
        parsed.query.size() > boring::kMaxBangQueryLength ||
        parsed.query.find('\0') != std::string::npos) {
      std::abort();
    }
  } else if (parsed.kind == boring::BangInputKind::kPrefix) {
    if (parsed.trigger.size() > boring::kMaxBangTriggerLength ||
        !parsed.query.empty() ||
        parsed.trigger.find('\0') != std::string::npos) {
      std::abort();
    }
  }

  // 5. Custom JSON store parsing + round-trip serialization invariants.
  const boring::BangStoreParseResult json_res =
      boring::ParseCustomBangsJson(input);
  VerifyStoreInvariants(json_res.store);

  // 6. Query expansion & prefix matching with parsed custom store.
  VerifyExpandedResultInvariants(
      boring::ExpandBangInput(bounded, &json_res.store));
  VerifyExpandedResultInvariants(
      boring::ExpandBangQuery("w", bounded, &json_res.store));
  VerifyExpandedResultInvariants(
      boring::ExpandBangQuery(norm, bounded, &json_res.store));

  const std::vector<boring::SearchBang> suggestions =
      boring::MatchBangPrefix(bounded, &json_res.store, 8u);
  if (suggestions.size() > 8u) {
    std::abort();
  }
  std::set<std::string> seen_suggestions;
  for (const boring::SearchBang& s : suggestions) {
    if (!boring::IsValidBangTrigger(s.trigger) ||
        !seen_suggestions.insert(s.trigger).second) {
      std::abort();
    }
    VerifyValidatedTemplateInvariants(
        boring::ValidateBangTemplate(s.url_template));
  }

  // 7. Wrap mutated input inside a custom bang JSON envelope so mutations
  // stress-test template validation and JSON string decoding deeply.
  if (size > 0u && size <= 2048u) {
    std::string wrapped =
        "{\"schema_version\":1,\"bangs\":[{\"trigger\":\"fuzz\",\"name\":"
        "\"Fuzz\",\"url_template\":\"";
    for (unsigned char c : bounded.substr(0u, size < 512u ? size : 512u)) {
      if (c == '"' || c == '\\') {
        wrapped.push_back('\\');
        wrapped.push_back(static_cast<char>(c));
      } else if (c >= 0x20u && c < 0x7Fu) {
        wrapped.push_back(static_cast<char>(c));
      }
    }
    wrapped += "\"}]}";
    const boring::BangStoreParseResult wrapped_res =
        boring::ParseCustomBangsJson(wrapped);
    VerifyStoreInvariants(wrapped_res.store);
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Curated omnibox bang inputs, doubled-bang rejections, and prefix discovery.
  seeds.push_back(boring::fuzz::BytesFromString("!w quantum computing"));
  seeds.push_back(boring::fuzz::BytesFromString("!!w quantum computing"));
  seeds.push_back(boring::fuzz::BytesFromString("!!w"));
  seeds.push_back(boring::fuzz::BytesFromString("!!!w x"));
  seeds.push_back(boring::fuzz::BytesFromString("!gh C++20 & rust/serde?a=1"));
  seeds.push_back(boring::fuzz::BytesFromString("!MDN flex wrap"));
  seeds.push_back(boring::fuzz::BytesFromString("!"));
  seeds.push_back(boring::fuzz::BytesFromString("!g"));
  seeds.push_back(boring::fuzz::BytesFromString("!gh "));
  seeds.push_back(boring::fuzz::BytesFromString("!wb https://example.invalid/a#b"));

  // Valid and dangerous URL templates (all dangerous ones must be rejected).
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://search.example.invalid/query?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://search.example.invalid:8443/s?q=%s"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "http://search.example.invalid/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "javascript:alert('{searchTerms}')"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "data:text/html,{searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "file:///C:/Windows/win.ini?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://user:pass@search.example.invalid/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://127.0.0.1/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://0177.0.0.1/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://2130706433/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://169.254.169.254/latest?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[::ffff:127.0.0.1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[fe80::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[fc00::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[2001::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[2001:2::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[2001:10::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[2001:20::1]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://[2606:4700:4700::1111]/s?q={searchTerms}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://{searchTerms}.example.invalid/s"));

  // Valid, partial-corrupt, newer-schema, and over-capacity JSON stores.
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"bangs\":[{\"trigger\":\"docs\",\"name\":"
      "\"My Docs\",\"url_template\":\"https://docs.example.invalid/?q=%s\","
      "\"category\":\"Custom\"}]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"bangs\":[{\"trigger\":\"ok\",\"name\":\"OK\","
      "\"url_template\":\"https://ok.example.invalid/?q={searchTerms}\"},"
      "{\"trigger\":\"bad\",\"name\":\"Bad\",\"url_template\":"
      "\"http://insecure.example.invalid/?q=%s\"},42]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":99,\"bangs\":[]}"));
  seeds.push_back(BuildOverCapacityJsonSeed(125u));

  // Verify oversize (> 256 KiB) JSON guard directly before mutation loop.
  {
    std::string huge(boring::kMaxCustomBangsFileBytes + 64u, ' ');
    const boring::BangStoreParseResult huge_res =
        boring::ParseCustomBangsJson(huge);
    if (huge_res.status != boring::BangStoreParseStatus::kCorrupt ||
        !huge_res.store.empty()) {
      std::abort();
    }
  }

  return boring::fuzz::RunStandaloneFuzzer("fuzz_search_bangs", seeds, argc,
                                           argv, 2500, 0x22f5b4a9ULL);
}
#endif
