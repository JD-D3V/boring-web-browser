// Copyright 2026 boring. BSD style license.

#include "components/boring/privacy/ephemeral_policy.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/privacy/privacy_shields_v2.h"

namespace boring::privacy {

namespace {

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool AsciiEqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiLower(a[i]) != AsciiLower(b[i])) {
      return false;
    }
  }
  return true;
}

std::string_view TrimAsciiWhitespace(std::string_view input) {
  while (!input.empty() && IsAsciiWhitespace(input.front())) {
    input.remove_prefix(1);
  }
  while (!input.empty() && IsAsciiWhitespace(input.back())) {
    input.remove_suffix(1);
  }
  return input;
}

bool HasForbiddenControlOrWhitespace(std::string_view input) {
  for (unsigned char c : input) {
    if (c <= 0x20u || c >= 0x7Fu) {
      return true;
    }
  }
  return false;
}

std::string NormalizeHostToPublicRegistrableDomain(std::string_view host_part) {
  if (host_part.empty() || host_part.size() > kMaxHostLength) {
    return {};
  }
  for (unsigned char c : host_part) {
    if (c <= 0x20u || c >= 0x7Fu || c == '*' || c == '?' || c == '#' ||
        c == '@' || c == '\\' || c == '/' || c == '[' || c == ']') {
      return {};
    }
  }

  const HostClassificationResult info = ClassifyHost(host_part);
  if (!info.valid || info.is_ip_literal ||
      info.space != NetworkAddressSpace::kPublic ||
      info.classification != HostClassification::kPublic ||
      info.canonical_host.empty()) {
    return {};
  }

  // Must be a real multi-label public domain, never a single-label intranet
  // host or bare public suffix.
  if (info.canonical_host.find('.') == std::string::npos) {
    return {};
  }

  const std::string registrable = ExtractRegistrableDomain(info.canonical_host);
  if (registrable.empty() || registrable.find('.') == std::string::npos) {
    return {};
  }

  // Re-verify the extracted registrable domain itself stays strictly public.
  const HostClassificationResult reg_info = ClassifyHost(registrable);
  if (!reg_info.valid || reg_info.is_ip_literal ||
      reg_info.space != NetworkAddressSpace::kPublic ||
      reg_info.classification != HostClassification::kPublic) {
    return {};
  }
  return registrable;
}

std::string NormalizeSiteOrUrlInternal(std::string_view input) {
  if (input.find("://") != std::string_view::npos) {
    return NormalizeEphemeralUrl(input);
  }
  return NormalizeEphemeralSite(input);
}

}  // namespace

std::string NormalizeEphemeralUrl(std::string_view url) {
  url = TrimAsciiWhitespace(url);
  if (url.empty() || url.size() > kMaxUrlLength ||
      HasForbiddenControlOrWhitespace(url)) {
    return {};
  }

  const size_t scheme_sep = url.find("://");
  if (scheme_sep == std::string_view::npos || scheme_sep == 0) {
    return {};
  }
  const std::string_view scheme = url.substr(0, scheme_sep);
  if (!AsciiEqualsIgnoreCase(scheme, "http") &&
      !AsciiEqualsIgnoreCase(scheme, "https")) {
    return {};
  }

  std::string_view rest = url.substr(scheme_sep + 3);
  const size_t authority_end = rest.find_first_of("/?#\\");
  std::string_view authority = (authority_end == std::string_view::npos)
                                   ? rest
                                   : rest.substr(0, authority_end);
  if (authority.empty()) {
    return {};
  }

  // Strip optional userinfo ("user:pass@host").
  const size_t at_pos = authority.rfind('@');
  if (at_pos != std::string_view::npos) {
    authority.remove_prefix(at_pos + 1);
  }
  if (authority.empty()) {
    return {};
  }

  // Reject bracketed IPv6 literals immediately.
  if (authority.front() == '[') {
    return {};
  }

  // Strip optional decimal port (":8080") while rejecting malformed ports.
  const size_t colon_pos = authority.find(':');
  std::string_view host = authority;
  if (colon_pos != std::string_view::npos) {
    const std::string_view port = authority.substr(colon_pos + 1);
    if (port.empty() || port.size() > 5) {
      return {};
    }
    for (char c : port) {
      if (c < '0' || c > '9') {
        return {};
      }
    }
    host = authority.substr(0, colon_pos);
  }

  return NormalizeHostToPublicRegistrableDomain(host);
}

std::string NormalizeEphemeralSite(std::string_view site_or_url) {
  site_or_url = TrimAsciiWhitespace(site_or_url);
  if (site_or_url.empty() || site_or_url.size() > kMaxUrlLength ||
      HasForbiddenControlOrWhitespace(site_or_url)) {
    return {};
  }

  if (site_or_url.find("://") != std::string_view::npos) {
    return NormalizeEphemeralUrl(site_or_url);
  }

  // Reject scheme-only inputs like "about:blank", "chrome:settings",
  // "javascript:alert(1)", "data:text/html,hi", and wildcard patterns.
  if (site_or_url.find('*') != std::string_view::npos ||
      site_or_url.find('@') != std::string_view::npos ||
      site_or_url.find('\\') != std::string_view::npos) {
    return {};
  }

  // Allow plain "host" or "host/path" or "host:port/path" by checking that any
  // colon before a slash is strictly a numeric port, not a non-HTTP scheme.
  const size_t slash_pos = site_or_url.find_first_of("/?#");
  std::string_view authority = (slash_pos == std::string_view::npos)
                                   ? site_or_url
                                   : site_or_url.substr(0, slash_pos);
  if (authority.empty()) {
    return {};
  }
  if (authority.front() == '[') {
    return {};
  }
  const size_t colon_pos = authority.find(':');
  if (colon_pos != std::string_view::npos) {
    const std::string_view port = authority.substr(colon_pos + 1);
    if (port.empty() || port.size() > 5) {
      return {};
    }
    for (char c : port) {
      if (c < '0' || c > '9') {
        return {};
      }
    }
    authority = authority.substr(0, colon_pos);
  }

  return NormalizeHostToPublicRegistrableDomain(authority);
}

EphemeralPolicyConfig BuildEphemeralPolicy(
    bool global_enabled,
    const std::vector<std::string>& raw_ephemeral_sites,
    const std::vector<std::string>& raw_keep_sites) {
  EphemeralPolicyConfig config;
  config.global_enabled = global_enabled;

  for (const std::string& raw : raw_ephemeral_sites) {
    if (config.ephemeral_sites.size() >= kMaxEphemeralSiteEntries) {
      break;
    }
    const std::string normalized = NormalizeEphemeralSite(raw);
    if (!normalized.empty()) {
      config.ephemeral_sites.insert(normalized);
    }
  }

  for (const std::string& raw : raw_keep_sites) {
    if (config.keep_sites.size() >= kMaxEphemeralSiteEntries) {
      break;
    }
    const std::string normalized = NormalizeEphemeralSite(raw);
    if (!normalized.empty()) {
      config.keep_sites.insert(normalized);
    }
  }

  return config;
}

bool ShouldForgetSite(std::string_view site_or_url,
                      const EphemeralPolicyConfig& policy) {
  const std::string site = NormalizeSiteOrUrlInternal(site_or_url);
  if (site.empty()) {
    return false;
  }
  // Explicit keep list always wins to prevent accidental sign-out.
  if (policy.keep_sites.contains(site)) {
    return false;
  }
  if (policy.global_enabled) {
    return true;
  }
  return policy.ephemeral_sites.contains(site);
}

EphemeralSiteTracker::EphemeralSiteTracker() = default;
EphemeralSiteTracker::~EphemeralSiteTracker() = default;

void EphemeralSiteTracker::SetPolicy(EphemeralPolicyConfig policy) {
  policy_ = std::move(policy);
}

EphemeralSiteTransition EphemeralSiteTracker::OnTabSiteOpened(
    std::string_view site_or_url) {
  EphemeralSiteTransition transition;
  const std::string site = NormalizeSiteOrUrlInternal(site_or_url);
  if (site.empty()) {
    return transition;
  }

  auto it = site_ref_counts_.find(site);
  if (it == site_ref_counts_.end()) {
    if (site_ref_counts_.size() >= kMaxTrackedEphemeralDomains) {
      return transition;
    }
    site_ref_counts_.emplace(site, 1u);
    transition.cancel_pending_purge = site;
  } else {
    ++(it->second);
  }
  return transition;
}

EphemeralSiteTransition EphemeralSiteTracker::OnTabSiteLeft(
    std::string_view site_or_url) {
  EphemeralSiteTransition transition;
  const std::string site = NormalizeSiteOrUrlInternal(site_or_url);
  if (site.empty()) {
    return transition;
  }

  auto it = site_ref_counts_.find(site);
  if (it == site_ref_counts_.end()) {
    return transition;
  }
  if (it->second > 1u) {
    --(it->second);
    return transition;
  }

  // Exact 1 -> 0 transition.
  site_ref_counts_.erase(it);
  if (ShouldForgetSite(site, policy_)) {
    transition.purge_candidate = site;
  }
  return transition;
}

EphemeralSiteTransition EphemeralSiteTracker::OnTabNavigated(
    uint64_t tab_id,
    std::string_view url) {
  EphemeralSiteTransition combined;
  const std::string next_site = NormalizeEphemeralUrl(url);

  auto existing = tab_sites_.find(tab_id);
  const std::string prev_site =
      (existing != tab_sites_.end()) ? existing->second : std::string();

  if (prev_site == next_site) {
    return combined;
  }

  // Open the new site first (cancelling its grace timer on 0 -> 1), then
  // leave the previous site (emitting a purge candidate only on 1 -> 0).
  if (!next_site.empty()) {
    if (existing != tab_sites_.end()) {
      existing->second = next_site;
    } else if (tab_sites_.size() < kMaxTrackedEphemeralTabs) {
      tab_sites_.emplace(tab_id, next_site);
    } else {
      return combined;
    }
    EphemeralSiteTransition opened = OnTabSiteOpened(next_site);
    combined.cancel_pending_purge = std::move(opened.cancel_pending_purge);
  } else if (existing != tab_sites_.end()) {
    tab_sites_.erase(existing);
  }

  if (!prev_site.empty()) {
    EphemeralSiteTransition left = OnTabSiteLeft(prev_site);
    combined.purge_candidate = std::move(left.purge_candidate);
  }
  return combined;
}

EphemeralSiteTransition EphemeralSiteTracker::OnTabClosed(uint64_t tab_id) {
  auto existing = tab_sites_.find(tab_id);
  if (existing == tab_sites_.end()) {
    return {};
  }
  const std::string prev_site = std::move(existing->second);
  tab_sites_.erase(existing);
  return OnTabSiteLeft(prev_site);
}

size_t EphemeralSiteTracker::OpenTabCountForSite(
    std::string_view site_or_url) const {
  const std::string site = NormalizeSiteOrUrlInternal(site_or_url);
  if (site.empty()) {
    return 0;
  }
  const auto it = site_ref_counts_.find(site);
  return (it != site_ref_counts_.end()) ? it->second : 0;
}

void EphemeralSiteTracker::Reset() {
  site_ref_counts_.clear();
  tab_sites_.clear();
}

}  // namespace boring::privacy
