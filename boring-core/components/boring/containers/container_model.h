// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CONTAINERS_CONTAINER_MODEL_H_
#define COMPONENTS_BORING_CONTAINERS_CONTAINER_MODEL_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/containers/container_proxy.h"

namespace boring::containers {

// Pure C++20 state model for Cookie Containers / Isolated Browsing Contexts.
//
// Core invariants (verified by CheckInvariants()):
//   1. Exactly one default container ("default", Personal) exists at all times,
//      has is_default == true, and can never be deleted.
//   2. Every container has a unique, validated lowercase [a-z0-9_-] ID starting
//      with [a-z0-9], a non-empty cleaned display name, and validated icon_id
//      and accent_id values.
//   3. Every site auto-open rule is keyed by a normalized lowercase
//      ASCII/punycode host (no wildcards, schemes, ports, paths, or invalid
//      labels) and references an existing container ID.
//   4. Every tracked live tab assignment references a non-zero TabId and an
//      existing container ID.
//
// Kept free of Chromium headers so offline unit tests can compile and execute
// the real production code directly.

inline constexpr uint32_t kContainerSchemaVersion = 2;
inline constexpr std::string_view kDefaultContainerId = "default";
inline constexpr std::string_view kDefaultContainerName = "Personal";
inline constexpr std::string_view kDefaultIconId = "home";
inline constexpr std::string_view kDefaultCustomIconId = "folder";
inline constexpr std::string_view kDefaultAccentId = "indigo";
inline constexpr std::string_view kStoreFileName = "boring_containers.json";

inline constexpr size_t kMaxContainers = 64;
inline constexpr size_t kMaxSiteRules = 2048;
inline constexpr size_t kMaxIdLength = 48;
inline constexpr size_t kMaxNameLength = 64;
inline constexpr size_t kMaxHostLength = 253;

using TabId = uint64_t;
inline constexpr TabId kInvalidTabId = 0;

struct AccentSpec {
  const char* id;
  const char* label;
  const char* hex;
};

struct ContainerPreset {
  const char* id;
  const char* name;
  const char* icon_id;
  const char* accent_id;
  bool is_default;
};

struct Container {
  std::string id;
  std::string name;
  std::string icon_id = std::string(kDefaultIconId);
  std::string accent_id = std::string(kDefaultAccentId);
  ContainerProxyConfig proxy;
  bool is_default = false;
  int64_t created_at_ms = 0;
  int64_t updated_at_ms = 0;

  bool operator==(const Container& other) const = default;
};

struct SiteRule {
  // Normalized lowercase ASCII/punycode hostname (for example "bank.example"
  // or "login.bank.example").
  std::string host;
  // Target container ID (always refers to an existing container).
  std::string container_id;
  // When true (default), matches exact host and dot-boundary subdomains.
  // When false, matches exact host only.
  bool include_subdomains = true;
  int64_t created_at_ms = 0;

  bool operator==(const SiteRule& other) const = default;
};

struct SiteMatchResult {
  // Resolved container ID (falls back to kDefaultContainerId when unmatched).
  std::string container_id = std::string(kDefaultContainerId);
  // True when an explicit site auto-open rule matched.
  bool matched_rule = false;
  // Normalized host of the winning rule (empty when matched_rule is false).
  std::string matched_rule_host;
  // True when the winning rule matched the exact host rather than a parent
  // dot-boundary suffix.
  bool exact_match = false;

  bool operator==(const SiteMatchResult& other) const = default;
};

enum class ContainerStatus {
  kOk = 0,
  kNotFound,
  kAlreadyExists,
  kInvalidName,
  kInvalidId,
  kInvalidIcon,
  kInvalidAccent,
  kInvalidHost,
  kInvalidTabId,
  kCannotDeleteDefault,
  kLimitReached,
  kInvalidProxy,
};

struct CreateContainerResult {
  ContainerStatus status = ContainerStatus::kOk;
  std::string container_id;

  bool ok() const { return status == ContainerStatus::kOk; }
};

struct DeleteContainerResult {
  ContainerStatus status = ContainerStatus::kOk;
  std::string deleted_container_id;
  // Partition ID whose isolated storage partition should be cleared by the
  // browser layer (empty when deletion failed or container is default).
  std::string partition_id_to_clear;
  bool requires_partition_clear = false;
  // Site auto-open rule hosts removed along with this container (sorted).
  std::vector<std::string> removed_rule_hosts;
  size_t rules_removed = 0;
  // Tracked live tabs that belonged to the deleted container and were
  // reassigned to fallback_container_id so the caller can close or reopen
  // them in the standard partition without leaking session state (sorted).
  std::vector<TabId> affected_tab_ids;
  std::string fallback_container_id;

  bool ok() const { return status == ContainerStatus::kOk; }
};

// Icon, accent, and default preset registries.
std::span<const std::string_view> KnownIconIds();
bool IsValidIconId(std::string_view icon_id);
std::string SanitizeIconId(std::string_view icon_id, bool is_default = false);

std::span<const AccentSpec> KnownAccents();
bool IsValidAccentId(std::string_view accent_id);
std::string SanitizeAccentId(std::string_view accent_id);
std::string_view AccentHexColor(std::string_view accent_id);

std::span<const ContainerPreset> DefaultContainerPresets();

// Validation and normalization helpers.
bool IsValidContainerId(std::string_view id);
std::string CleanContainerName(std::string_view raw,
                               size_t max_len = kMaxNameLength);

// Normalizes and strictly validates a site-rule hostname.
// Accepts lowercase/uppercase ASCII DNS hostnames and punycode labels
// ("xn--..."), strips a single trailing FQDN dot, and rejects wildcards,
// leading/consecutive dots, schemes, ports, paths, spaces, non-ASCII UTF-8,
// single-label bare TLDs, IP literals, and labels exceeding RFC 1035 limits.
std::optional<std::string> NormalizeAndValidateRuleHost(
    std::string_view raw_host);

// Returns true when |normalized_host| equals |normalized_rule_host| or is a
// strict dot-boundary subdomain of it ("a.bank.example" matches "bank.example",
// while "notbank.example" does NOT).
bool HostMatchesRuleDomain(std::string_view normalized_host,
                           std::string_view normalized_rule_host,
                           bool include_subdomains = true);

class ContainerModel {
 public:
  ContainerModel();
  ~ContainerModel();

  ContainerModel(const ContainerModel&) = default;
  ContainerModel& operator=(const ContainerModel&) = default;
  ContainerModel(ContainerModel&&) noexcept = default;
  ContainerModel& operator=(ContainerModel&&) noexcept = default;

  bool operator==(const ContainerModel& other) const = default;

  // Creates a model pre-populated with the four default presets:
  // Personal (default/undeletable), Work, Banking, and Shopping.
  static ContainerModel CreateWithDefaultPresets(int64_t now_ms = 0);

  // Container queries.
  const std::vector<Container>& containers() const { return containers_; }
  const std::string& default_container_id() const {
    return default_container_id_;
  }
  const Container* default_container() const;
  const Container* FindContainer(std::string_view container_id) const;

  // Site auto-open rule queries (deterministically sorted by normalized host).
  const std::map<std::string, SiteRule>& site_rules() const {
    return site_rules_;
  }
  const SiteRule* FindSiteRule(std::string_view raw_host) const;
  std::vector<SiteRule> RulesForContainer(std::string_view container_id) const;

  // Resolves the most-specific matching site auto-open rule for |raw_host|.
  // Exact host matches beat subdomains; among subdomains, the longest
  // dot-boundary host wins. Unmatched or invalid hosts resolve to "default".
  SiteMatchResult MatchSiteRule(std::string_view raw_host) const;
  std::string ResolveContainerIdForHost(std::string_view raw_host) const;

  // Custom container CRUD.
  // Empty icon_id / accent_id in CreateContainer fall back to defaults;
  // non-empty unrecognized icon_id / accent_id are rejected with kInvalidIcon
  // / kInvalidAccent.
  CreateContainerResult CreateContainer(std::string_view name,
                                        std::string_view icon_id,
                                        std::string_view accent_id,
                                        int64_t now_ms = 0,
                                        std::string_view requested_id = "");
  ContainerStatus RenameContainer(std::string_view container_id,
                                  std::string_view new_name,
                                  int64_t now_ms = 0);
  ContainerStatus UpdateContainerAppearance(std::string_view container_id,
                                            std::string_view icon_id,
                                            std::string_view accent_id,
                                            int64_t now_ms = 0);
  ContainerStatus UpdateContainer(std::string_view container_id,
                                  std::string_view new_name,
                                  std::string_view icon_id,
                                  std::string_view accent_id,
                                  int64_t now_ms = 0);
  ContainerStatus ReorderContainer(std::string_view container_id,
                                   size_t new_index);
  ContainerStatus SetContainerProxy(std::string_view container_id,
                                    const ContainerProxyConfig& proxy,
                                    int64_t now_ms = 0);

  // Safe deletion: refuses default container, removes all site rules targeting
  // |container_id|, reassigns any tracked live tabs to "default", and returns
  // affected tab + partition cleanup information.
  DeleteContainerResult DeleteContainer(std::string_view container_id);

  // Site-to-container auto-open rule CRUD.
  ContainerStatus SetSiteRule(std::string_view raw_host,
                              std::string_view container_id,
                              bool include_subdomains = true,
                              int64_t now_ms = 0);
  ContainerStatus RemoveSiteRule(std::string_view raw_host);

  // Optional live tab-to-container tracking so DeleteContainer can report
  // exact affected open tabs cleanly.
  ContainerStatus AssignTabToContainer(TabId tab_id,
                                       std::string_view container_id);
  ContainerStatus RemoveTab(TabId tab_id);
  std::string ContainerIdForTab(TabId tab_id) const;
  std::vector<TabId> TabsInContainer(std::string_view container_id) const;
  const std::map<TabId, std::string>& tab_containers() const {
    return tab_containers_;
  }

  // Verifies all model invariants. Populates |error_out| on failure when set.
  bool CheckInvariants(std::string* error_out = nullptr) const;

  // Low-level state reconstruction used by container_store recovery.
  // Repairs partial corruption, deduplicates IDs/rules, drops dangling rules,
  // and ensures the default container always exists.
  struct RawState {
    std::vector<Container> containers;
    std::vector<SiteRule> site_rules;
  };
  static ContainerModel RebuildAndRepair(RawState raw,
                                         size_t* repaired_count = nullptr,
                                         size_t* dropped_count = nullptr);

 private:
  Container* FindContainerMutable(std::string_view container_id);
  size_t FindContainerIndex(std::string_view container_id) const;
  std::string GenerateContainerId(std::string_view clean_name) const;

  std::vector<Container> containers_;
  std::string default_container_id_;
  std::map<std::string, SiteRule> site_rules_;
  std::map<TabId, std::string> tab_containers_;
};

}  // namespace boring::containers

#endif  // COMPONENTS_BORING_CONTAINERS_CONTAINER_MODEL_H_
