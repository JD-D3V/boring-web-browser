// Copyright 2026 boring. BSD style license.

#include "components/boring/containers/container_partition_router.h"

#include <algorithm>
#include <string>
#include <string_view>
#include <utility>

#if !defined(BORING_CONTAINERS_STANDALONE)
#include "base/check.h"
#include "base/functional/callback.h"
#include "base/functional/callback_helpers.h"
#include "base/time/time.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "third_party/blink/public/common/storage_key/storage_key.h"
#endif  // !defined(BORING_CONTAINERS_STANDALONE)

namespace boring::containers {

namespace {

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool IsLowerAlphaNum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAsciiChar(a[i]) != ToLowerAsciiChar(b[i])) {
      return false;
    }
  }
  return true;
}

bool IsChromeExtensionId(std::string_view domain) {
  if (domain.size() != 32) {
    return false;
  }
  for (char c : domain) {
    if (c < 'a' || c > 'p') {
      return false;
    }
  }
  return true;
}

// Extracts the ASCII host from an http:// or https:// URL string without
// touching Chromium's GURL (used by pure C++20 callers and offline probes).
std::string ExtractHttpHostFromUrlString(std::string_view url) {
  while (!url.empty() && (url.front() == ' ' || url.front() == '\t')) {
    url.remove_prefix(1);
  }
  const size_t scheme_pos = url.find("://");
  if (scheme_pos == std::string_view::npos) {
    return {};
  }
  const std::string_view scheme = url.substr(0, scheme_pos);
  if (!EqualsIgnoreCaseAscii(scheme, "http") &&
      !EqualsIgnoreCaseAscii(scheme, "https")) {
    return {};
  }

  const size_t auth_start = scheme_pos + 3;
  if (auth_start >= url.size()) {
    return {};
  }
  const size_t auth_end = url.find_first_of("/?#\\", auth_start);
  std::string_view authority =
      (auth_end == std::string_view::npos)
          ? url.substr(auth_start)
          : url.substr(auth_start, auth_end - auth_start);

  // Strip optional userinfo ("user:pass@host").
  const size_t at = authority.rfind('@');
  if (at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty() || authority.front() == '[') {
    // Reject empty authority and bracketed IPv6 literals.
    return {};
  }

  // Strip optional ":port" suffix (empty port after ':' uses scheme default).
  const size_t colon = authority.find(':');
  if (colon != std::string_view::npos) {
    const std::string_view port = authority.substr(colon + 1);
    for (char c : port) {
      if (c < '0' || c > '9') {
        return {};
      }
    }
    authority = authority.substr(0, colon);
  }
  return std::string(authority);
}

PartitionDescriptor MakeDefaultDescriptor(bool matched_rule = false,
                                          std::string matched_rule_host = {}) {
  PartitionDescriptor desc;
  desc.is_default = true;
  desc.partition_domain.clear();
  desc.partition_name.clear();
  desc.container_id = std::string(kDefaultContainerId);
  desc.matched_rule = matched_rule;
  desc.matched_rule_host = std::move(matched_rule_host);
  return desc;
}

}  // namespace

std::string SanitizePartitionId(std::string_view raw_id) {
  // Preserve already-valid partition IDs verbatim so distinct ContainerModel
  // IDs (for example "team_a" vs "team__a") map injectively with zero
  // StoragePartition collision.
  if (IsValidPartitionId(raw_id)) {
    return std::string(raw_id);
  }

  std::string out;
  out.reserve(std::min(raw_id.size(), kMaxPartitionIdLength));

  bool prev_sep = true;
  for (unsigned char uc : raw_id) {
    if (uc >= 0x80) {
      if (!prev_sep && !out.empty()) {
        out.push_back('-');
        prev_sep = true;
      }
      continue;
    }
    const char c = ToLowerAsciiChar(static_cast<char>(uc));
    if (IsLowerAlphaNum(c)) {
      out.push_back(c);
      prev_sep = false;
    } else if (c == '_' || c == '-') {
      if (!prev_sep && !out.empty()) {
        out.push_back(c);
        prev_sep = true;
      }
    } else {
      if (!prev_sep && !out.empty()) {
        out.push_back('-');
        prev_sep = true;
      }
    }
    if (out.size() >= kMaxPartitionIdLength) {
      break;
    }
  }

  while (!out.empty() && (out.back() == '-' || out.back() == '_')) {
    out.pop_back();
  }
  if (!IsValidPartitionId(out)) {
    return {};
  }
  return out;
}

bool IsValidPartitionId(std::string_view partition_id) {
  if (partition_id.empty() || partition_id.size() > kMaxPartitionIdLength) {
    return false;
  }
  if (partition_id == kDefaultContainerId) {
    return false;
  }
  if (!IsLowerAlphaNum(partition_id.front())) {
    return false;
  }
  for (char c : partition_id) {
    if (!IsLowerAlphaNum(c) && c != '-' && c != '_') {
      return false;
    }
  }
  return true;
}

bool IsReservedChromiumPartitionDomain(std::string_view domain) {
  if (domain.empty()) {
    return true;
  }
  if (IsChromeExtensionId(domain)) {
    return true;
  }
  if (domain == "def" || domain == "default" || domain == "chrome" ||
      domain == "devtools" || domain == "guest" || domain == "app") {
    return true;
  }
  if (domain.starts_with("iwa-") || domain.starts_with("isolated-app") ||
      domain.starts_with("chrome-")) {
    return true;
  }
  return false;
}

PartitionDescriptor BuildPartitionDescriptor(std::string_view container_id) {
  if (container_id.empty() ||
      EqualsIgnoreCaseAscii(container_id, kDefaultContainerId)) {
    return MakeDefaultDescriptor();
  }
  const std::string sanitized = SanitizePartitionId(container_id);
  if (sanitized.empty()) {
    return MakeDefaultDescriptor();
  }

  PartitionDescriptor desc;
  desc.is_default = false;
  desc.partition_domain = std::string(kContainerPartitionDomain);
  desc.partition_name = sanitized;
  desc.container_id = sanitized;
  return desc;
}

PartitionDescriptor BuildPartitionDescriptorForContainer(
    const ContainerModel& model,
    std::string_view container_id) {
  const Container* container = model.FindContainer(container_id);
  if (!container || container->is_default) {
    return MakeDefaultDescriptor();
  }
  return BuildPartitionDescriptor(container->id);
}

PartitionDescriptor ResolvePartitionDescriptorForHost(
    const ContainerModel& model,
    std::string_view host,
    std::string_view current_container_id) {
  if (host.empty() || host.find(':') != std::string_view::npos) {
    return MakeDefaultDescriptor();
  }
  const SiteMatchResult match = model.MatchSiteRule(host);
  if (match.matched_rule) {
    if (match.container_id == kDefaultContainerId) {
      return MakeDefaultDescriptor(/*matched_rule=*/true,
                                   match.matched_rule_host);
    }
    PartitionDescriptor desc =
        BuildPartitionDescriptorForContainer(model, match.container_id);
    desc.matched_rule = true;
    desc.matched_rule_host = match.matched_rule_host;
    return desc;
  }

  if (!current_container_id.empty()) {
    return BuildPartitionDescriptorForContainer(model, current_container_id);
  }
  return MakeDefaultDescriptor();
}

PartitionDescriptor ResolvePartitionDescriptorForUrlString(
    const ContainerModel& model,
    std::string_view url_utf8,
    std::string_view current_container_id) {
  const std::string host = ExtractHttpHostFromUrlString(url_utf8);
  if (host.empty()) {
    return MakeDefaultDescriptor();
  }
  return ResolvePartitionDescriptorForHost(model, host, current_container_id);
}

#if !defined(BORING_CONTAINERS_STANDALONE)

content::StoragePartitionConfig CreateContainerPartitionConfig(
    content::BrowserContext* browser_context,
    std::string_view container_id,
    bool in_memory) {
  CHECK(browser_context);
  const PartitionDescriptor desc = BuildPartitionDescriptor(container_id);
  if (desc.is_default) {
    return content::StoragePartitionConfig::CreateDefault(browser_context);
  }
  return content::StoragePartitionConfig::Create(
      browser_context, desc.partition_domain, desc.partition_name,
      in_memory || browser_context->IsOffTheRecord());
}

content::StoragePartitionConfig ResolveStoragePartitionConfigForUrl(
    content::BrowserContext* browser_context,
    const ContainerModel& model,
    const GURL& url,
    std::string_view current_container_id,
    bool in_memory) {
  CHECK(browser_context);
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS() || !url.has_host()) {
    return content::StoragePartitionConfig::CreateDefault(browser_context);
  }

  const PartitionDescriptor desc = ResolvePartitionDescriptorForHost(
      model, url.HostNoBracketsPiece(), current_container_id);
  if (desc.is_default) {
    return content::StoragePartitionConfig::CreateDefault(browser_context);
  }
  return content::StoragePartitionConfig::Create(
      browser_context, desc.partition_domain, desc.partition_name,
      in_memory || browser_context->IsOffTheRecord());
}

bool ClearContainerStorageData(content::BrowserContext* browser_context,
                               std::string_view container_id,
                               base::OnceClosure callback,
                               uint32_t remove_mask,
                               bool in_memory,
                               bool create_if_unloaded) {
  if (!browser_context) {
    if (callback) {
      std::move(callback).Run();
    }
    return false;
  }

  const PartitionDescriptor desc = BuildPartitionDescriptor(container_id);
  // Never clear Chromium's standard default StoragePartition through the
  // container storage wipe helper.
  if (desc.is_default) {
    if (callback) {
      std::move(callback).Run();
    }
    return false;
  }

  const content::StoragePartitionConfig config =
      content::StoragePartitionConfig::Create(
          browser_context, desc.partition_domain, desc.partition_name,
          in_memory || browser_context->IsOffTheRecord());
  content::StoragePartition* partition =
      browser_context->GetStoragePartition(config, create_if_unloaded);
  if (!partition) {
    if (callback) {
      std::move(callback).Run();
    }
    return false;
  }

  const uint32_t effective_mask =
      remove_mask != 0
          ? remove_mask
          : ~content::StoragePartition::REMOVE_DATA_MASK_SHADER_CACHE;
  partition->ClearData(effective_mask, blink::StorageKey(), base::Time(),
                       base::Time::Max(),
                       callback ? std::move(callback) : base::DoNothing());
  return true;
}

#endif  // !defined(BORING_CONTAINERS_STANDALONE)

}  // namespace boring::containers
