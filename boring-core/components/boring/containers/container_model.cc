// Copyright 2026 boring. BSD style license.

#include "components/boring/containers/container_model.h"

#include <algorithm>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::containers {

namespace {

constexpr std::string_view kKnownIcons[] = {
    "home",     "briefcase", "bank",  "shopping", "shield", "globe", "code",
    "book",     "lock",      "card",  "flask",    "star",   "chat",  "folder",
};

constexpr AccentSpec kKnownAccents[] = {
    {"indigo", "Indigo", "#4f46e5"},
    {"blue", "Blue", "#2563eb"},
    {"teal", "Teal", "#0f6f66"},
    {"green", "Green", "#15803d"},
    {"amber", "Amber", "#b45309"},
    {"coral", "Coral", "#c2410c"},
    {"rose", "Rose", "#be123c"},
    {"violet", "Violet", "#6d28d9"},
    {"slate", "Slate", "#475569"},
};

constexpr ContainerPreset kDefaultPresets[] = {
    {"default", "Personal", "home", "indigo", true},
    {"work", "Work", "briefcase", "teal", false},
    {"banking", "Banking", "bank", "green", false},
    {"shopping", "Shopping", "shopping", "amber", false},
};

char ToLowerAsciiChar(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

std::string ToLowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerAsciiChar(c));
  }
  return out;
}

bool IsLowerAlphaNum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool HasControlChars(std::string_view s) {
  for (unsigned char c : s) {
    if (c < 0x20 || c == 0x7F) {
      return true;
    }
  }
  return false;
}

bool IsValidDnsLabel(std::string_view label) {
  if (label.empty() || label.size() > 63) {
    return false;
  }
  if (label.front() == '-' || label.back() == '-') {
    return false;
  }
  if (label.starts_with("xn--") && label.size() < 5) {
    return false;
  }
  for (char c : label) {
    if (!IsLowerAlphaNum(c) && c != '-') {
      return false;
    }
  }
  return true;
}

bool IsValidTldLabel(std::string_view tld) {
  if (tld.size() < 2 || tld.size() > 63) {
    return false;
  }
  if (tld.starts_with("xn--")) {
    return tld.size() >= 6 && IsValidDnsLabel(tld);
  }
  for (char c : tld) {
    if (c < 'a' || c > 'z') {
      return false;
    }
  }
  return true;
}

Container MakeDefaultContainer(int64_t now_ms) {
  Container c;
  c.id = std::string(kDefaultContainerId);
  c.name = std::string(kDefaultContainerName);
  c.icon_id = std::string(kDefaultIconId);
  c.accent_id = std::string(kDefaultAccentId);
  c.is_default = true;
  c.created_at_ms = now_ms;
  c.updated_at_ms = now_ms;
  return c;
}

}  // namespace

std::span<const std::string_view> KnownIconIds() {
  return kKnownIcons;
}

bool IsValidIconId(std::string_view icon_id) {
  for (std::string_view known : kKnownIcons) {
    if (icon_id == known) {
      return true;
    }
  }
  return false;
}

std::string SanitizeIconId(std::string_view icon_id, bool is_default) {
  const std::string lower = ToLowerAscii(icon_id);
  if (IsValidIconId(lower)) {
    return lower;
  }
  return std::string(is_default ? kDefaultIconId : kDefaultCustomIconId);
}

std::span<const AccentSpec> KnownAccents() {
  return kKnownAccents;
}

bool IsValidAccentId(std::string_view accent_id) {
  for (const AccentSpec& spec : kKnownAccents) {
    if (accent_id == spec.id) {
      return true;
    }
  }
  return false;
}

std::string SanitizeAccentId(std::string_view accent_id) {
  const std::string lower = ToLowerAscii(accent_id);
  if (IsValidAccentId(lower)) {
    return lower;
  }
  return std::string(kDefaultAccentId);
}

std::string_view AccentHexColor(std::string_view accent_id) {
  const std::string lower = ToLowerAscii(accent_id);
  for (const AccentSpec& spec : kKnownAccents) {
    if (lower == spec.id) {
      return spec.hex;
    }
  }
  return kKnownAccents[0].hex;
}

std::span<const ContainerPreset> DefaultContainerPresets() {
  return kDefaultPresets;
}

bool IsValidContainerId(std::string_view id) {
  if (id.empty() || id.size() > kMaxIdLength) {
    return false;
  }
  if (!IsLowerAlphaNum(id.front())) {
    return false;
  }
  for (char c : id) {
    const bool ok = IsLowerAlphaNum(c) || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

std::string CleanContainerName(std::string_view raw, size_t max_len) {
  std::string out;
  out.reserve(std::min(raw.size(), max_len));
  bool prev_space = true;
  for (unsigned char c : raw) {
    if (c <= 0x20 || c == 0x7F) {
      if (!prev_space && out.size() < max_len) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (out.size() >= max_len) {
      break;
    }
    out.push_back(static_cast<char>(c));
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

std::optional<std::string> NormalizeAndValidateRuleHost(
    std::string_view raw_host) {
  while (!raw_host.empty() &&
         (raw_host.front() == ' ' || raw_host.front() == '\t')) {
    raw_host.remove_prefix(1);
  }
  while (!raw_host.empty() &&
         (raw_host.back() == ' ' || raw_host.back() == '\t')) {
    raw_host.remove_suffix(1);
  }
  if (raw_host.empty()) {
    return std::nullopt;
  }

  // Strip at most one trailing DNS root dot ("bank.example." -> "bank.example").
  if (raw_host.back() == '.') {
    raw_host.remove_suffix(1);
    if (raw_host.empty() || raw_host.back() == '.') {
      return std::nullopt;
    }
  }

  if (raw_host.size() > kMaxHostLength) {
    return std::nullopt;
  }
  if (raw_host.front() == '.' || raw_host.back() == '.') {
    return std::nullopt;
  }

  std::string normalized;
  normalized.reserve(raw_host.size());
  for (unsigned char uc : raw_host) {
    if (uc >= 0x80) {
      // Raw non-ASCII UTF-8 must be punycode-encoded ("xn--...") first.
      return std::nullopt;
    }
    const char c = ToLowerAsciiChar(static_cast<char>(uc));
    if (!IsLowerAlphaNum(c) && c != '.' && c != '-') {
      return std::nullopt;
    }
    normalized.push_back(c);
  }

  size_t label_count = 0;
  size_t start = 0;
  std::string_view last_label;
  while (start <= normalized.size()) {
    const size_t dot = normalized.find('.', start);
    const size_t end =
        (dot == std::string::npos) ? normalized.size() : dot;
    const std::string_view label(normalized.data() + start, end - start);
    if (!IsValidDnsLabel(label)) {
      return std::nullopt;
    }
    last_label = label;
    ++label_count;
    if (dot == std::string::npos) {
      break;
    }
    start = dot + 1;
  }

  // Require at least two labels (e.g. "bank.example") and a valid non-numeric
  // TLD so bare TLDs and IPv4 literals cannot be registered as domain rules.
  if (label_count < 2 || !IsValidTldLabel(last_label)) {
    return std::nullopt;
  }

  return normalized;
}

bool HostMatchesRuleDomain(std::string_view normalized_host,
                           std::string_view normalized_rule_host,
                           bool include_subdomains) {
  if (normalized_host.empty() || normalized_rule_host.empty()) {
    return false;
  }
  if (normalized_host == normalized_rule_host) {
    return true;
  }
  if (!include_subdomains) {
    return false;
  }
  if (normalized_host.size() <= normalized_rule_host.size() + 1) {
    return false;
  }
  const size_t prefix_len =
      normalized_host.size() - normalized_rule_host.size();
  return normalized_host[prefix_len - 1] == '.' &&
         normalized_host.substr(prefix_len) == normalized_rule_host;
}

ContainerModel::ContainerModel()
    : default_container_id_(kDefaultContainerId) {
  containers_.push_back(MakeDefaultContainer(0));
}

ContainerModel::~ContainerModel() = default;

ContainerModel ContainerModel::CreateWithDefaultPresets(int64_t now_ms) {
  ContainerModel model;
  model.containers_[0].created_at_ms = now_ms;
  model.containers_[0].updated_at_ms = now_ms;
  for (const ContainerPreset& preset : kDefaultPresets) {
    if (preset.is_default) {
      continue;
    }
    model.CreateContainer(preset.name, preset.icon_id, preset.accent_id,
                          now_ms, preset.id);
  }
  return model;
}

const Container* ContainerModel::default_container() const {
  return FindContainer(default_container_id_);
}

const Container* ContainerModel::FindContainer(
    std::string_view container_id) const {
  for (const Container& c : containers_) {
    if (c.id == container_id) {
      return &c;
    }
  }
  return nullptr;
}

Container* ContainerModel::FindContainerMutable(std::string_view container_id) {
  for (Container& c : containers_) {
    if (c.id == container_id) {
      return &c;
    }
  }
  return nullptr;
}

size_t ContainerModel::FindContainerIndex(std::string_view container_id) const {
  for (size_t i = 0; i < containers_.size(); ++i) {
    if (containers_[i].id == container_id) {
      return i;
    }
  }
  return containers_.size();
}

std::string ContainerModel::GenerateContainerId(
    std::string_view clean_name) const {
  std::string base;
  base.reserve(std::min(clean_name.size(), kMaxIdLength));
  bool prev_dash = true;
  for (unsigned char uc : clean_name) {
    const char c = ToLowerAsciiChar(static_cast<char>(uc));
    if (IsLowerAlphaNum(c)) {
      base.push_back(c);
      prev_dash = false;
    } else if (!prev_dash && !base.empty()) {
      base.push_back('-');
      prev_dash = true;
    }
    if (base.size() >= kMaxIdLength) {
      break;
    }
  }
  while (!base.empty() && (base.back() == '-' || base.back() == '_')) {
    base.pop_back();
  }
  if (base.empty() || base == kDefaultContainerId ||
      !IsValidContainerId(base)) {
    base = "container";
  }
  if (!FindContainer(base)) {
    return base;
  }
  for (size_t suffix = 2; suffix < 10000; ++suffix) {
    const std::string tag = "-" + std::to_string(suffix);
    const size_t max_prefix =
        kMaxIdLength > tag.size() ? (kMaxIdLength - tag.size()) : 1;
    std::string candidate = base.substr(0, std::min(base.size(), max_prefix));
    while (!candidate.empty() &&
           (candidate.back() == '-' || candidate.back() == '_')) {
      candidate.pop_back();
    }
    if (candidate.empty()) {
      candidate = "container";
    }
    candidate.append(tag);
    if (IsValidContainerId(candidate) && !FindContainer(candidate)) {
      return candidate;
    }
  }
  return {};
}

const SiteRule* ContainerModel::FindSiteRule(std::string_view raw_host) const {
  const auto normalized = NormalizeAndValidateRuleHost(raw_host);
  if (!normalized.has_value()) {
    return nullptr;
  }
  const auto it = site_rules_.find(*normalized);
  return it == site_rules_.end() ? nullptr : &it->second;
}

std::vector<SiteRule> ContainerModel::RulesForContainer(
    std::string_view container_id) const {
  std::vector<SiteRule> out;
  for (const auto& [host, rule] : site_rules_) {
    if (rule.container_id == container_id) {
      out.push_back(rule);
    }
  }
  return out;
}

SiteMatchResult ContainerModel::MatchSiteRule(std::string_view raw_host) const {
  SiteMatchResult result;
  result.container_id = default_container_id_;

  const auto normalized = NormalizeAndValidateRuleHost(raw_host);
  if (!normalized.has_value()) {
    return result;
  }

  // 1. Exact host match is strictly the longest/most-specific possible match.
  const auto exact_it = site_rules_.find(*normalized);
  if (exact_it != site_rules_.end()) {
    result.container_id = exact_it->second.container_id;
    result.matched_rule = true;
    result.matched_rule_host = exact_it->second.host;
    result.exact_match = true;
    return result;
  }

  // 2. Walk dot-boundary parent suffixes from longest (most specific) to
  //    shortest. The first hit with include_subdomains == true is guaranteed
  //    to be the longest matching rule.
  size_t pos = 0;
  while (true) {
    const size_t dot = normalized->find('.', pos);
    if (dot == std::string::npos || dot + 1 >= normalized->size()) {
      break;
    }
    const std::string suffix = normalized->substr(dot + 1);
    const auto it = site_rules_.find(suffix);
    if (it != site_rules_.end() && it->second.include_subdomains) {
      result.container_id = it->second.container_id;
      result.matched_rule = true;
      result.matched_rule_host = it->second.host;
      result.exact_match = false;
      return result;
    }
    pos = dot + 1;
  }

  return result;
}

std::string ContainerModel::ResolveContainerIdForHost(
    std::string_view raw_host) const {
  return MatchSiteRule(raw_host).container_id;
}

CreateContainerResult ContainerModel::CreateContainer(
    std::string_view name,
    std::string_view icon_id,
    std::string_view accent_id,
    int64_t now_ms,
    std::string_view requested_id) {
  CreateContainerResult res;
  if (containers_.size() >= kMaxContainers) {
    res.status = ContainerStatus::kLimitReached;
    return res;
  }

  const std::string clean_name = CleanContainerName(name, kMaxNameLength);
  if (clean_name.empty()) {
    res.status = ContainerStatus::kInvalidName;
    return res;
  }

  std::string resolved_icon;
  if (icon_id.empty()) {
    resolved_icon = std::string(kDefaultCustomIconId);
  } else {
    const std::string lower_icon = ToLowerAscii(icon_id);
    if (!IsValidIconId(lower_icon)) {
      res.status = ContainerStatus::kInvalidIcon;
      return res;
    }
    resolved_icon = lower_icon;
  }

  std::string resolved_accent;
  if (accent_id.empty()) {
    resolved_accent = std::string(kDefaultAccentId);
  } else {
    const std::string lower_accent = ToLowerAscii(accent_id);
    if (!IsValidAccentId(lower_accent)) {
      res.status = ContainerStatus::kInvalidAccent;
      return res;
    }
    resolved_accent = lower_accent;
  }

  std::string id;
  if (!requested_id.empty()) {
    if (!IsValidContainerId(requested_id)) {
      res.status = ContainerStatus::kInvalidId;
      return res;
    }
    if (requested_id == default_container_id_ || FindContainer(requested_id)) {
      res.status = ContainerStatus::kAlreadyExists;
      return res;
    }
    id = std::string(requested_id);
  } else {
    id = GenerateContainerId(clean_name);
    if (id.empty()) {
      res.status = ContainerStatus::kLimitReached;
      return res;
    }
  }

  Container c;
  c.id = id;
  c.name = clean_name;
  c.icon_id = std::move(resolved_icon);
  c.accent_id = std::move(resolved_accent);
  c.is_default = false;
  c.created_at_ms = now_ms;
  c.updated_at_ms = now_ms;
  containers_.push_back(std::move(c));

  res.status = ContainerStatus::kOk;
  res.container_id = std::move(id);
  return res;
}

ContainerStatus ContainerModel::RenameContainer(std::string_view container_id,
                                                std::string_view new_name,
                                                int64_t now_ms) {
  Container* c = FindContainerMutable(container_id);
  if (!c) {
    return ContainerStatus::kNotFound;
  }
  const std::string clean = CleanContainerName(new_name, kMaxNameLength);
  if (clean.empty()) {
    return ContainerStatus::kInvalidName;
  }
  c->name = clean;
  if (now_ms != 0) {
    c->updated_at_ms = now_ms;
  }
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::UpdateContainerAppearance(
    std::string_view container_id,
    std::string_view icon_id,
    std::string_view accent_id,
    int64_t now_ms) {
  Container* c = FindContainerMutable(container_id);
  if (!c) {
    return ContainerStatus::kNotFound;
  }
  const std::string lower_icon = ToLowerAscii(icon_id);
  if (!IsValidIconId(lower_icon)) {
    return ContainerStatus::kInvalidIcon;
  }
  const std::string lower_accent = ToLowerAscii(accent_id);
  if (!IsValidAccentId(lower_accent)) {
    return ContainerStatus::kInvalidAccent;
  }
  c->icon_id = lower_icon;
  c->accent_id = lower_accent;
  if (now_ms != 0) {
    c->updated_at_ms = now_ms;
  }
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::UpdateContainer(std::string_view container_id,
                                                std::string_view new_name,
                                                std::string_view icon_id,
                                                std::string_view accent_id,
                                                int64_t now_ms) {
  Container* c = FindContainerMutable(container_id);
  if (!c) {
    return ContainerStatus::kNotFound;
  }
  const std::string clean = CleanContainerName(new_name, kMaxNameLength);
  if (clean.empty()) {
    return ContainerStatus::kInvalidName;
  }
  const std::string lower_icon = ToLowerAscii(icon_id);
  if (!IsValidIconId(lower_icon)) {
    return ContainerStatus::kInvalidIcon;
  }
  const std::string lower_accent = ToLowerAscii(accent_id);
  if (!IsValidAccentId(lower_accent)) {
    return ContainerStatus::kInvalidAccent;
  }
  c->name = clean;
  c->icon_id = lower_icon;
  c->accent_id = lower_accent;
  if (now_ms != 0) {
    c->updated_at_ms = now_ms;
  }
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::ReorderContainer(std::string_view container_id,
                                                 size_t new_index) {
  const size_t cur_index = FindContainerIndex(container_id);
  if (cur_index >= containers_.size()) {
    return ContainerStatus::kNotFound;
  }
  const size_t clamped = std::min(new_index, containers_.size() - 1);
  if (cur_index == clamped) {
    return ContainerStatus::kOk;
  }
  Container item = std::move(containers_[cur_index]);
  containers_.erase(containers_.begin() +
                    static_cast<std::ptrdiff_t>(cur_index));
  containers_.insert(containers_.begin() +
                         static_cast<std::ptrdiff_t>(clamped),
                     std::move(item));
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::SetContainerProxy(
    std::string_view container_id,
    const ContainerProxyConfig& proxy,
    int64_t now_ms) {
  Container* c = FindContainerMutable(container_id);
  if (!c) {
    return ContainerStatus::kNotFound;
  }
  if (c->is_default || c->id == default_container_id_) {
    if (proxy.mode != ContainerProxyMode::kInherit) {
      return ContainerStatus::kInvalidProxy;
    }
    c->proxy = MakeInheritProxyConfig();
    if (now_ms != 0) {
      c->updated_at_ms = now_ms;
    }
    return ContainerStatus::kOk;
  }
  const ProxyParseResult normalized =
      NormalizeAndValidateContainerProxyConfig(proxy);
  if (!normalized.ok()) {
    return ContainerStatus::kInvalidProxy;
  }
  c->proxy = normalized.config;
  if (now_ms != 0) {
    c->updated_at_ms = now_ms;
  }
  return ContainerStatus::kOk;
}

DeleteContainerResult ContainerModel::DeleteContainer(
    std::string_view container_id) {
  DeleteContainerResult res;
  const size_t idx = FindContainerIndex(container_id);
  if (idx >= containers_.size()) {
    res.status = ContainerStatus::kNotFound;
    return res;
  }
  const Container& target = containers_[idx];
  if (target.is_default || target.id == default_container_id_) {
    res.status = ContainerStatus::kCannotDeleteDefault;
    return res;
  }

  const std::string deleted_id = target.id;
  res.deleted_container_id = deleted_id;
  res.partition_id_to_clear = deleted_id;
  res.requires_partition_clear = true;
  res.fallback_container_id = default_container_id_;

  // Clean up all site auto-open rules targeting the deleted container.
  for (auto it = site_rules_.begin(); it != site_rules_.end();) {
    if (it->second.container_id == deleted_id) {
      res.removed_rule_hosts.push_back(it->first);
      it = site_rules_.erase(it);
    } else {
      ++it;
    }
  }
  res.rules_removed = res.removed_rule_hosts.size();

  // Reassign any tracked live tabs from the deleted container back to default
  // and report them to the caller for partition cleanup / reload / close.
  for (auto& [tab_id, owner_id] : tab_containers_) {
    if (owner_id == deleted_id) {
      res.affected_tab_ids.push_back(tab_id);
      owner_id = default_container_id_;
    }
  }

  containers_.erase(containers_.begin() + static_cast<std::ptrdiff_t>(idx));
  res.status = ContainerStatus::kOk;
  return res;
}

ContainerStatus ContainerModel::SetSiteRule(std::string_view raw_host,
                                            std::string_view container_id,
                                            bool include_subdomains,
                                            int64_t now_ms) {
  const auto normalized = NormalizeAndValidateRuleHost(raw_host);
  if (!normalized.has_value()) {
    return ContainerStatus::kInvalidHost;
  }
  if (!FindContainer(container_id)) {
    return ContainerStatus::kNotFound;
  }
  const bool exists = site_rules_.contains(*normalized);
  if (!exists && site_rules_.size() >= kMaxSiteRules) {
    return ContainerStatus::kLimitReached;
  }

  SiteRule rule;
  rule.host = *normalized;
  rule.container_id = std::string(container_id);
  rule.include_subdomains = include_subdomains;
  rule.created_at_ms = now_ms;
  site_rules_[*normalized] = std::move(rule);
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::RemoveSiteRule(std::string_view raw_host) {
  const auto normalized = NormalizeAndValidateRuleHost(raw_host);
  if (!normalized.has_value()) {
    return ContainerStatus::kInvalidHost;
  }
  const auto it = site_rules_.find(*normalized);
  if (it == site_rules_.end()) {
    return ContainerStatus::kNotFound;
  }
  site_rules_.erase(it);
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::AssignTabToContainer(
    TabId tab_id,
    std::string_view container_id) {
  if (tab_id == kInvalidTabId) {
    return ContainerStatus::kInvalidTabId;
  }
  if (!FindContainer(container_id)) {
    return ContainerStatus::kNotFound;
  }
  tab_containers_[tab_id] = std::string(container_id);
  return ContainerStatus::kOk;
}

ContainerStatus ContainerModel::RemoveTab(TabId tab_id) {
  if (tab_id == kInvalidTabId) {
    return ContainerStatus::kInvalidTabId;
  }
  const auto it = tab_containers_.find(tab_id);
  if (it == tab_containers_.end()) {
    return ContainerStatus::kNotFound;
  }
  tab_containers_.erase(it);
  return ContainerStatus::kOk;
}

std::string ContainerModel::ContainerIdForTab(TabId tab_id) const {
  const auto it = tab_containers_.find(tab_id);
  if (it == tab_containers_.end()) {
    return default_container_id_;
  }
  return it->second;
}

std::vector<TabId> ContainerModel::TabsInContainer(
    std::string_view container_id) const {
  std::vector<TabId> out;
  for (const auto& [tab_id, owner] : tab_containers_) {
    if (owner == container_id) {
      out.push_back(tab_id);
    }
  }
  return out;
}

bool ContainerModel::CheckInvariants(std::string* error_out) const {
  auto fail = [&](std::string msg) -> bool {
    if (error_out) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (default_container_id_ != kDefaultContainerId) {
    return fail("default_container_id_ mismatch");
  }
  if (containers_.empty() || containers_.size() > kMaxContainers) {
    return fail("container count out of bounds");
  }

  std::set<std::string_view> seen_ids;
  size_t default_count = 0;
  for (const Container& c : containers_) {
    if (!IsValidContainerId(c.id)) {
      return fail("invalid container id: " + c.id);
    }
    if (!seen_ids.insert(c.id).second) {
      return fail("duplicate container id: " + c.id);
    }
    if (c.name.empty() || c.name.size() > kMaxNameLength ||
        HasControlChars(c.name)) {
      return fail("invalid container name for id: " + c.id);
    }
    if (!IsValidIconId(c.icon_id)) {
      return fail("invalid icon_id for container: " + c.id);
    }
    if (!IsValidAccentId(c.accent_id)) {
      return fail("invalid accent_id for container: " + c.id);
    }
    if (!ValidateContainerProxyConfig(c.proxy).ok()) {
      return fail("invalid proxy config for container: " + c.id);
    }
    if (c.is_default) {
      ++default_count;
      if (c.id != default_container_id_) {
        return fail("non-default id marked is_default: " + c.id);
      }
      if (c.proxy.mode != ContainerProxyMode::kInherit) {
        return fail("default container must inherit proxy settings");
      }
    } else if (c.id == default_container_id_) {
      return fail("default container missing is_default flag");
    }
  }

  if (default_count != 1) {
    return fail("expected exactly one default container");
  }

  if (site_rules_.size() > kMaxSiteRules) {
    return fail("site_rules count exceeds kMaxSiteRules");
  }
  for (const auto& [host_key, rule] : site_rules_) {
    if (host_key != rule.host) {
      return fail("site_rule key/host mismatch: " + host_key);
    }
    const auto normalized = NormalizeAndValidateRuleHost(rule.host);
    if (!normalized.has_value() || *normalized != rule.host) {
      return fail("invalid or unnormalized site_rule host: " + rule.host);
    }
    if (!seen_ids.contains(rule.container_id)) {
      return fail("dangling site_rule container_id: " + rule.container_id);
    }
  }

  for (const auto& [tab_id, owner_id] : tab_containers_) {
    if (tab_id == kInvalidTabId) {
      return fail("invalid tab_id in tab_containers_");
    }
    if (!seen_ids.contains(owner_id)) {
      return fail("dangling tab container_id: " + owner_id);
    }
  }

  return true;
}

ContainerModel ContainerModel::RebuildAndRepair(RawState raw,
                                                size_t* repaired_count,
                                                size_t* dropped_count) {
  size_t repaired = 0;
  size_t dropped = 0;

  ContainerModel model;
  model.containers_.clear();
  model.site_rules_.clear();
  model.tab_containers_.clear();

  std::set<std::string> seen_ids;
  bool has_default = false;

  for (Container& c : raw.containers) {
    if (model.containers_.size() >= kMaxContainers) {
      ++dropped;
      continue;
    }
    if (!IsValidContainerId(c.id)) {
      ++dropped;
      continue;
    }
    if (!seen_ids.insert(c.id).second) {
      ++dropped;
      continue;
    }

    const bool should_be_default = (c.id == kDefaultContainerId);
    if (c.is_default != should_be_default) {
      c.is_default = should_be_default;
      ++repaired;
    }
    if (should_be_default) {
      has_default = true;
    }

    const std::string cleaned_name = CleanContainerName(c.name, kMaxNameLength);
    if (cleaned_name.empty()) {
      c.name = should_be_default ? std::string(kDefaultContainerName) : c.id;
      ++repaired;
    } else if (cleaned_name != c.name) {
      c.name = cleaned_name;
      ++repaired;
    }

    const std::string sanitized_icon =
        SanitizeIconId(c.icon_id, should_be_default);
    if (sanitized_icon != c.icon_id) {
      c.icon_id = sanitized_icon;
      ++repaired;
    }

    const std::string sanitized_accent = SanitizeAccentId(c.accent_id);
    if (sanitized_accent != c.accent_id) {
      c.accent_id = sanitized_accent;
      ++repaired;
    }

    if (should_be_default) {
      if (c.proxy != MakeInheritProxyConfig()) {
        c.proxy = MakeInheritProxyConfig();
        ++repaired;
      }
    } else {
      const ProxyParseResult normalized_proxy =
          NormalizeAndValidateContainerProxyConfig(c.proxy);
      if (!normalized_proxy.ok()) {
        c.proxy = MakeInheritProxyConfig();
        ++repaired;
      } else if (!(normalized_proxy.config == c.proxy)) {
        c.proxy = normalized_proxy.config;
        ++repaired;
      }
    }

    model.containers_.push_back(std::move(c));
  }

  if (!has_default) {
    if (model.containers_.size() >= kMaxContainers) {
      seen_ids.erase(model.containers_.back().id);
      model.containers_.pop_back();
      ++dropped;
    }
    model.containers_.insert(model.containers_.begin(),
                             MakeDefaultContainer(0));
    seen_ids.insert(std::string(kDefaultContainerId));
    ++repaired;
  }

  for (SiteRule& rule : raw.site_rules) {
    if (model.site_rules_.size() >= kMaxSiteRules) {
      ++dropped;
      continue;
    }
    const auto normalized = NormalizeAndValidateRuleHost(rule.host);
    if (!normalized.has_value()) {
      ++dropped;
      continue;
    }
    if (!seen_ids.contains(rule.container_id)) {
      ++dropped;
      continue;
    }
    if (model.site_rules_.contains(*normalized)) {
      ++dropped;
      continue;
    }
    if (*normalized != rule.host) {
      rule.host = *normalized;
      ++repaired;
    }
    model.site_rules_[*normalized] = std::move(rule);
  }

  if (repaired_count) {
    *repaired_count = repaired;
  }
  if (dropped_count) {
    *dropped_count = dropped;
  }
  return model;
}

}  // namespace boring::containers
