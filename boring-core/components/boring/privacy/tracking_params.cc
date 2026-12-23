// Copyright (c) 2023 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Adapted for Boring Browser, 2026, from brave-core
// components/query_filter/utils.cc (commit d4354a2e5e24), keeping its
// lists and its rules for when to strip. This file stays under the
// MPL-2.0; the rest of the browser's own code is MIT.

#include "components/boring/privacy/tracking_params.h"

#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <vector>

#include "base/containers/fixed_flat_map.h"
#include "base/containers/fixed_flat_set.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "net/base/registry_controlled_domains/registry_controlled_domain.h"

namespace boring {

namespace {

// Parameters that exist only to follow a person from one site to the
// next: click identifiers, email campaign identifiers and the like.
// Campaign labels such as utm_source are left alone, as Brave does:
// they name a campaign, not a person. Kept lowercase and strictly sorted
// for ASCII case-insensitive lookup.
constexpr auto kTrackers =
    base::MakeFixedFlatSet<std::string_view>(base::sorted_unique,
                                             {
                                                 "__hsfp",
                                                 "__hssc",
                                                 "__hstc",
                                                 "__s",
                                                 "_bhlid",
                                                 "_branch_match_id",
                                                 "_branch_referrer",
                                                 "_gl",
                                                 "_hsenc",
                                                 "_kx",
                                                 "_openstat",
                                                 "at_recipient_id",
                                                 "at_recipient_list",
                                                 "bbeml",
                                                 "bsft_clkid",
                                                 "bsft_uid",
                                                 "dclid",
                                                 "et_rid",
                                                 "fb_action_ids",
                                                 "fb_comment_id",
                                                 "fbclid",
                                                 "gclid",
                                                 "guce_referrer",
                                                 "guce_referrer_sig",
                                                 "hsctatracking",
                                                 "irclickid",
                                                 "mc_eid",
                                                 "ml_subscriber",
                                                 "ml_subscriber_hash",
                                                 "msclkid",
                                                 "mtm_cid",
                                                 "oft_c",
                                                 "oft_ck",
                                                 "oft_d",
                                                 "oft_id",
                                                 "oft_ids",
                                                 "oft_k",
                                                 "oft_lk",
                                                 "oft_sk",
                                                 "oly_anon_id",
                                                 "oly_enc_id",
                                                 "pk_cid",
                                                 "rb_clickid",
                                                 "s_cid",
                                                 "sc_customer",
                                                 "sc_eh",
                                                 "sc_uid",
                                                 "sfmc_activityid",
                                                 "sfmc_id",
                                                 "sms_click",
                                                 "sms_source",
                                                 "sms_uph",
                                                 "srsltid",
                                                 "ss_email_id",
                                                 "syclid",
                                                 "ttclid",
                                                 "twclid",
                                                 "unicorn_click_id",
                                                 "vero_conv",
                                                 "vero_id",
                                                 "vgo_ee",
                                                 "wbraid",
                                                 "wickedid",
                                                 "yclid",
                                                 "ymclid",
                                                 "ysclid",
                                             });

// Removed only when the address does not contain the text given (ASCII
// case-insensitive), so an unsubscribe link that needs its identifier keeps it.
constexpr auto kConditionalTrackers =
    base::MakeFixedFlatMap<std::string_view, std::string_view>({
        {"ck_subscriber_id", "/unsubscribe"},
        {"h_sid", "/email/"},
        {"h_slt", "/email/"},
        {"mkt_tok", "nsubscribe"},
    });

// mkt_tok also has to survive on email web views (matched case-insensitively).
constexpr std::string_view kMktTokAlsoKeptOn = "emailwebview";

struct Scoped {
  std::string_view param;
  std::string_view domains[3];
};

// Removed only on these sites and their subdomains (unified across navigation
// and explicit "Copy clean link").
constexpr Scoped kScopedTrackers[] = {
    {"igsh", {"instagram.com", "", ""}},
    {"igshid", {"instagram.com", "", ""}},
    {"ref_src", {"twitter.com", "x.com", ""}},
    {"ref_url", {"twitter.com", "x.com", ""}},
    {"si", {"youtube.com", "youtu.be", "spotify.com"}},
};

// Addresses never changed. Exact host match (lowercase).
constexpr auto kExemptHosts =
    base::MakeFixedFlatSet<std::string_view>(base::sorted_unique,
                                             {
                                                 "urldefense.com",
                                             });

char AsciiLowerChar(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

std::string ToLowerAsciiStr(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    out.push_back(AsciiLowerChar(c));
  }
  return out;
}

bool ContainsIgnoreCaseAscii(std::string_view haystack,
                             std::string_view needle_lower) {
  if (needle_lower.empty() || haystack.size() < needle_lower.size()) {
    return false;
  }
  const size_t limit = haystack.size() - needle_lower.size();
  for (size_t i = 0; i <= limit; ++i) {
    bool match = true;
    for (size_t j = 0; j < needle_lower.size(); ++j) {
      if (AsciiLowerChar(haystack[i + j]) != needle_lower[j]) {
        match = false;
        break;
      }
    }
    if (match) {
      return true;
    }
  }
  return false;
}

bool DomainMatchesHost(std::string_view host_lower, std::string_view domain) {
  if (domain.empty() || host_lower.size() < domain.size()) {
    return false;
  }
  if (host_lower == domain) {
    return true;
  }
  return host_lower[host_lower.size() - domain.size() - 1] == '.' &&
         host_lower.compare(host_lower.size() - domain.size(), domain.size(),
                            domain) == 0;
}

bool IsGoogleDomain(std::string_view host_lower) {
  // Match google.<tld>, *.google.<tld>, and google.<ccSLD>.<ccTLD> without
  // matching lookalikes like notgoogle.com or google.com.evil.org.
  constexpr std::string_view kGooglePrefix = "google.";
  size_t suffix_pos = std::string_view::npos;
  if (host_lower.starts_with(kGooglePrefix)) {
    suffix_pos = kGooglePrefix.size();
  } else {
    const size_t dot_google = host_lower.rfind(".google.");
    if (dot_google != std::string_view::npos) {
      suffix_pos = dot_google + 8;
    }
  }
  if (suffix_pos == std::string_view::npos || suffix_pos >= host_lower.size()) {
    return false;
  }
  const std::string_view suffix = host_lower.substr(suffix_pos);
  const size_t dot = suffix.find('.');
  if (dot == std::string_view::npos) {
    if (suffix.size() < 2 || suffix.size() > 12) {
      return false;
    }
    for (char c : suffix) {
      if (c < 'a' || c > 'z') {
        return false;
      }
    }
    return true;
  }
  // Allow standard two-label ccSLDs like co.uk, com.au, com.br, co.jp, co.in.
  if (suffix.find('.', dot + 1) != std::string_view::npos) {
    return false;
  }
  const std::string_view sld = suffix.substr(0, dot);
  const std::string_view tld = suffix.substr(dot + 1);
  if ((sld != "co" && sld != "com") || tld.size() != 2) {
    return false;
  }
  return (tld[0] >= 'a' && tld[0] <= 'z') && (tld[1] >= 'a' && tld[1] <= 'z');
}

bool IsScopedTracker(std::string_view lower_key, std::string_view host_lower) {
  if ((lower_key == "ei" || lower_key == "ved") &&
      IsGoogleDomain(host_lower)) {
    return true;
  }
  for (const Scoped& scoped : kScopedTrackers) {
    if (scoped.param != lower_key) {
      continue;
    }
    for (std::string_view domain : scoped.domains) {
      if (!domain.empty() && DomainMatchesHost(host_lower, domain)) {
        return true;
      }
    }
  }
  return false;
}

bool IsConditionalTracker(std::string_view lower_key,
                          std::string_view url_before_hash) {
  const auto conditional = kConditionalTrackers.find(lower_key);
  if (conditional == kConditionalTrackers.end()) {
    return false;
  }
  if (ContainsIgnoreCaseAscii(url_before_hash, conditional->second)) {
    return false;
  }
  return !(lower_key == "mkt_tok" &&
           ContainsIgnoreCaseAscii(url_before_hash, kMktTokAlsoKeptOn));
}

bool IsTracker(std::string_view raw_key,
               std::string_view host_lower,
               std::string_view url_before_hash) {
  if (raw_key.empty() || raw_key.size() > 64) {
    return false;
  }
  const std::string lower_key = ToLowerAsciiStr(raw_key);
  if (kTrackers.contains(lower_key) ||
      IsScopedTracker(lower_key, host_lower)) {
    return true;
  }
  return IsConditionalTracker(lower_key, url_before_hash);
}

// Lowercase exact-match unconditional tracking parameters stripped on explicit
// "Copy clean link" actions (includes click-IDs and campaign noise;
// domain-scoped params such as si/ei/ved/igsh/igshid/ref_src/ref_url and
// conditional email tokens such as ck_subscriber_id/mkt_tok are evaluated via
// the unified helpers above so non-matching domains and /unsubscribe paths are
// preserved). Kept strictly sorted and unique for constexpr verification and
// binary search without exit-time destructors.
constexpr auto kCopyTrackers = std::to_array<std::string_view>({
    "__hsfp",
    "__hssc",
    "__hstc",
    "__s",
    "_bhlid",
    "_branch_match_id",
    "_branch_referrer",
    "_ga",
    "_gl",
    "_hsenc",
    "_hsmi",
    "_kx",
    "_openstat",
    "at_recipient_id",
    "at_recipient_list",
    "bbeml",
    "bsft_clkid",
    "bsft_uid",
    "dclid",
    "ef_id",
    "epik",
    "et_rid",
    "fb_action_ids",
    "fb_action_types",
    "fb_comment_id",
    "fb_source",
    "fbclid",
    "gbraid",
    "gclid",
    "gclsrc",
    "guce_referrer",
    "guce_referrer_sig",
    "hsctatracking",
    "icid",
    "irclickid",
    "li_fat_id",
    "mc_cid",
    "mc_eid",
    "ml_subscriber",
    "ml_subscriber_hash",
    "msclkid",
    "ncid",
    "oft_c",
    "oft_ck",
    "oft_d",
    "oft_id",
    "oft_ids",
    "oft_k",
    "oft_lk",
    "oft_sk",
    "oly_anon_id",
    "oly_enc_id",
    "rb_clickid",
    "rdt_cid",
    "s_cid",
    "s_kwcid",
    "sc_customer",
    "sc_eh",
    "sc_uid",
    "sfmc_activityid",
    "sfmc_id",
    "sms_click",
    "sms_source",
    "sms_uph",
    "spm",
    "srsltid",
    "ss_email_id",
    "syclid",
    "ttclid",
    "twclid",
    "unicorn_click_id",
    "vero_conv",
    "vero_id",
    "vgo_ee",
    "wbraid",
    "wickedid",
    "yclid",
    "ymclid",
    "ysclid",
});

constexpr bool IsSortedUnique(const auto& arr) {
  for (size_t i = 1; i < arr.size(); ++i) {
    if (!(arr[i - 1] < arr[i])) {
      return false;
    }
  }
  return true;
}

static_assert(IsSortedUnique(kCopyTrackers),
              "kCopyTrackers must stay strictly sorted and unique");

constexpr std::array<std::string_view, 4> kCopyTrackerPrefixes = {
    "hsa_",
    "mtm_",
    "pk_",
    "utm_",
};

bool AsciiStartsWithIgnoreCase(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    if (AsciiLowerChar(text[i]) != AsciiLowerChar(prefix[i])) {
      return false;
    }
  }
  return true;
}

bool IsCopyCleanTrackerKey(std::string_view key,
                           std::string_view host_lower,
                           std::string_view url_before_hash) {
  if (key.empty() || key.size() > 64) {
    return false;
  }
  const std::string lower = ToLowerAsciiStr(key);
  for (std::string_view prefix : kCopyTrackerPrefixes) {
    if (lower.starts_with(prefix) && lower.size() > prefix.size()) {
      return true;
    }
  }
  if (std::ranges::binary_search(kCopyTrackers, std::string_view(lower))) {
    return true;
  }
  if (IsScopedTracker(lower, host_lower)) {
    return true;
  }
  return IsConditionalTracker(lower, url_before_hash);
}

std::string ExtractLowerHostForHttpUrl(std::string_view url) {
  size_t authority_start = 0;
  if (AsciiStartsWithIgnoreCase(url, "https://")) {
    authority_start = 8;
  } else if (AsciiStartsWithIgnoreCase(url, "http://")) {
    authority_start = 7;
  } else {
    return {};
  }
  const size_t authority_end = url.find_first_of("/?#", authority_start);
  std::string_view authority =
      (authority_end == std::string_view::npos)
          ? url.substr(authority_start)
          : url.substr(authority_start, authority_end - authority_start);
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty()) {
    return {};
  }
  std::string_view host = authority;
  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return {};
    }
    host = authority.substr(0, close + 1);
  } else {
    const size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
      host = authority.substr(0, colon);
    }
  }
  if (host.empty()) {
    return {};
  }
  std::string lower = ToLowerAsciiStr(host);
  if (!lower.empty() && lower.back() == '.') {
    lower.pop_back();
  }
  return lower;
}

}  // namespace

std::optional<GURL> StripTrackingParams(const GURL& url) {
  if (!url.SchemeIsHTTPOrHTTPS() || !url.has_query()) {
    return std::nullopt;
  }
  std::string host_lower = ToLowerAsciiStr(url.host());
  if (!host_lower.empty() && host_lower.back() == '.') {
    host_lower.pop_back();
  }
  if (host_lower.empty() || kExemptHosts.contains(host_lower)) {
    return std::nullopt;
  }
  const std::string& spec = url.spec();
  const size_t hash_pos = spec.find('#');
  const std::string_view url_before_hash =
      (hash_pos == std::string::npos)
          ? std::string_view(spec)
          : std::string_view(spec).substr(0, hash_pos);

  // Split on ampersands and rejoin what is left untouched, rather than
  // parsing and re-encoding, so nothing else about the address changes.
  std::vector<std::string_view> kept;
  bool removed = false;
  for (std::string_view pair : base::SplitStringPiece(
           url.query(), "&", base::KEEP_WHITESPACE, base::SPLIT_WANT_ALL)) {
    const size_t eq = pair.find('=');
    const std::string_view key =
        (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
    if (!key.empty() && IsTracker(key, host_lower, url_before_hash)) {
      removed = true;
    } else if (!pair.empty()) {
      kept.push_back(pair);
    }
  }
  if (!removed) {
    return std::nullopt;
  }
  GURL::Replacements replacements;
  const std::string query = base::JoinString(kept, "&");
  if (query.empty()) {
    replacements.ClearQuery();
  } else {
    replacements.SetQueryStr(query);
  }
  return url.ReplaceComponents(replacements);
}

std::string StripTrackingParamsForCopy(std::string_view url) {
  const std::string host = ExtractLowerHostForHttpUrl(url);
  if (host.empty() || kExemptHosts.contains(host)) {
    return std::string(url);
  }

  // Split #fragment first so '?' inside a fragment is never treated as query.
  const size_t hash_pos = url.find('#');
  const std::string_view before_hash =
      (hash_pos == std::string_view::npos) ? url : url.substr(0, hash_pos);
  const std::string_view fragment =
      (hash_pos == std::string_view::npos) ? std::string_view()
                                           : url.substr(hash_pos);

  const size_t query_pos = before_hash.find('?');
  if (query_pos == std::string_view::npos) {
    return std::string(url);
  }
  const std::string_view prefix = before_hash.substr(0, query_pos);
  const std::string_view query = before_hash.substr(query_pos + 1);
  if (query.empty()) {
    return std::string(url);
  }

  std::vector<std::string_view> kept;
  bool removed = false;
  size_t pos = 0;
  while (pos <= query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view pair = (amp == std::string_view::npos)
                                      ? query.substr(pos)
                                      : query.substr(pos, amp - pos);
    const size_t eq = pair.find('=');
    const std::string_view key =
        (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
    if (!key.empty() && IsCopyCleanTrackerKey(key, host, before_hash)) {
      removed = true;
    } else if (!pair.empty()) {
      kept.push_back(pair);
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }

  if (!removed) {
    return std::string(url);
  }

  std::string out;
  out.reserve(url.size());
  out.append(prefix);
  if (!kept.empty()) {
    out.push_back('?');
    for (size_t i = 0; i < kept.size(); ++i) {
      if (i > 0) {
        out.push_back('&');
      }
      out.append(kept[i]);
    }
  }
  out.append(fragment);
  return out;
}

bool IsSameSite(const GURL& a, const GURL& b) {
  return net::registry_controlled_domains::SameDomainOrHost(
      a, b, net::registry_controlled_domains::INCLUDE_PRIVATE_REGISTRIES);
}

}  // namespace boring
