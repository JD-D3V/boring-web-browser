// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_COMMAND_PALETTE_TAB_GROUP_PLANNER_H_
#define COMPONENTS_BORING_COMMAND_PALETTE_TAB_GROUP_PLANNER_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::command_palette {

// Pure C++20 deterministic auto-grouping planner and split-view ratio cycler.
// Kept strictly free of Chromium headers so offline unit probes and Chromium
// 159 builds compile and exercise the exact same production sources directly.

inline constexpr size_t kMinTabsToAutoGroup = 2;
inline constexpr size_t kMaxAutoGroupTabs = 1024;
// Matches tab_groups::TabGroupColorId::kNumEntries in Chromium 159
// (kGrey = 0 through kOrange = 8).
inline constexpr uint32_t kTabGroupColorCount = 9;

inline constexpr double kSplitRatioEqual = 0.50;
inline constexpr double kSplitRatioWideLeft = 0.65;
inline constexpr double kSplitRatioWideRight = 0.35;
inline constexpr double kSplitRatioEpsilon = 0.03;

struct TabGroupEntry {
  int index = -1;
  std::string url;
  std::string origin_host;
  bool is_pinned = false;
  bool is_grouped = false;
  bool is_split = false;
  bool is_internal_url = false;

  bool operator==(const TabGroupEntry& other) const = default;
};

struct PlannedTabGroup {
  // Lowercase canonical registrable domain or host (e.g. "github.com",
  // "bbc.co.uk", "localhost").
  std::string site_key;
  // Clean human-readable group title derived from |site_key| (never contains
  // credentials, query strings, paths, or control characters).
  std::string title;
  // Deterministic TabGroupColorId index in [1, kTabGroupColorCount) so groups
  // receive consistent non-grey colors per domain.
  uint32_t color_index = 1;
  // Strictly ascending unique tab indices (>= kMinTabsToAutoGroup).
  std::vector<int> tab_indices;

  bool operator==(const PlannedTabGroup& other) const = default;
};

// Extracts a safe, lowercase registrable site key (eTLD+1 or host for IP /
// single-label intranet hosts) from an HTTP(S) URL or plain hostname.
// Strips scheme, userinfo@, port, path, query, fragment, and trailing dot.
// Returns an empty string for non-HTTP(S) schemes (chrome://, boring://,
// file://, about:, data:, javascript:, etc.), control characters, or malformed
// hosts.
std::string ExtractRegistrableSiteForGrouping(std::string_view url_or_host);

// Maps |site_key| deterministically to a Chromium TabGroupColorId index in
// [1, kTabGroupColorCount - 1] (kBlue..kOrange) via FNV-1a 64-bit hashing.
uint32_t DeterministicTabGroupColorIndex(std::string_view site_key);

// Plans tab groups for ungrouped, non-pinned, non-split HTTP(S) tabs sharing
// the same registrable site/host (at least kMinTabsToAutoGroup = 2 tabs per
// group). Preserves already-grouped, pinned, split, and internal/non-HTTP(S)
// tabs untouched. Returns groups ordered deterministically by earliest tab
// index ascending, with each group's tab_indices sorted strictly ascending.
std::vector<PlannedTabGroup> PlanAutoGroupTabsBySite(
    std::span<const TabGroupEntry> entries);

// Cycles split-view primary pane ratio through 0.50 -> 0.65 -> 0.35 -> 0.50
// using kSplitRatioEpsilon tolerance. Non-finite, out-of-range, or custom
// ratios outside the preset tolerances snap cleanly back to 0.50.
double PlanNextSplitRatio(double current_ratio);

}  // namespace boring::command_palette

#endif  // COMPONENTS_BORING_COMMAND_PALETTE_TAB_GROUP_PLANNER_H_
