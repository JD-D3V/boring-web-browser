// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_COMMAND_PALETTE_TAB_CLEANUP_PLANNER_H_
#define COMPONENTS_BORING_COMMAND_PALETTE_TAB_CLEANUP_PLANNER_H_

#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::command_palette {

// Pure C++20 deterministic tab hygiene planner for Quick-Command Palette
// power actions (close duplicate tabs, sleep background tabs, mute other
// tabs). Kept strictly free of Chromium headers so offline probes and
// Chromium 159 builds share the exact same implementation.

struct TabCleanupEntry {
  int index = -1;
  std::string url;
  std::string origin_host;
  bool is_active = false;
  bool is_pinned = false;
  bool is_audible = false;
  bool is_muted = false;
  bool has_active_media_capture = false;
  bool has_unsaved_form_or_beforeunload = false;
  bool is_discarded = false;
  bool is_internal_url = false;

  bool operator==(const TabCleanupEntry& other) const = default;
};

// Returns true when |raw_url| is empty or uses a non-HTTP(S) scheme (for
// example chrome://, boring://, chrome-extension://, devtools://, about:,
// file://, data:, javascript:).
bool IsInternalOrNonWebUrl(std::string_view raw_url);

// Canonicalizes an HTTP(S) URL for duplicate detection:
//   - Lowercases scheme and host (including IPv6 hex digits).
//   - Strips default port (:80 for http, :443 for https) and normalizes
//     explicit non-default ports.
//   - Strips #fragment while preserving path case and ?query parameters.
//   - Normalizes trailing '/' consistently (root -> "/", non-root -> without
//     trailing '/').
// Returns an empty string for non-HTTP(S), malformed, or control-char URLs.
std::string CanonicalizeTabUrlForDedup(std::string_view raw_url);

// Returns true when |host_or_url| matches any site entry in
// |never_sleep_sites| via exact host match or dot-delimited subdomain match.
// Entries may be plain hosts ("example.com"), leading-dot/wildcard hosts
// (".example.com", "*.example.com"), or serialized origins/URLs
// ("https://mail.example.com:8443"). Malformed or bare wildcard entries are
// ignored.
bool HostMatchesNeverSleepSites(
    std::string_view host_or_url,
    const std::vector<std::string>& never_sleep_sites);

// Selects duplicate HTTP(S) tabs to close while retaining the single highest-
// priority copy per canonical URL (active > pinned > unsaved-form > earliest
// index). Never closes active, pinned, unsaved-form/beforeunload, or
// internal/non-HTTP(S) tabs. Returns tab indices sorted in strictly
// descending order so callers may invoke CloseWebContentsAt() safely in loop
// order.
std::vector<int> PlanCloseDuplicateTabs(
    std::span<const TabCleanupEntry> entries);

// Selects background tabs eligible for discarding (sleep), strictly excluding
// active, pinned, audible, active media/WebRTC capture, unsaved-form /
// beforeunload, already-discarded, internal/non-HTTP(S) tabs, and any host
// matching |never_sleep_sites| (exact or subdomain match). Returns tab
// indices sorted in strictly ascending order.
std::vector<int> PlanSleepBackgroundTabs(
    std::span<const TabCleanupEntry> entries,
    const std::vector<std::string>& never_sleep_sites);

// Selects all non-active audible tabs that are not already muted. Returns tab
// indices sorted in strictly ascending order.
std::vector<int> PlanMuteOtherTabs(std::span<const TabCleanupEntry> entries);

}  // namespace boring::command_palette

#endif  // COMPONENTS_BORING_COMMAND_PALETTE_TAB_CLEANUP_PLANNER_H_
