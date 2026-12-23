// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PERFORMANCE_MEMORY_SUMMARY_H_
#define COMPONENTS_BORING_PERFORMANCE_MEMORY_SUMMARY_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace boring::performance {

// Pure C++20 tab and workspace RAM footprint formatter and aggregator.
// Kept strictly free of Chromium headers so offline probes and Chromium 159
// builds compile and verify the exact same implementation directly.

inline constexpr uint64_t kKiB = 1024ULL;
inline constexpr uint64_t kMiB = 1024ULL * 1024ULL;
inline constexpr uint64_t kGiB = 1024ULL * 1024ULL * 1024ULL;

// Tabs at or above 400 MiB are counted as heavy tabs for both per-workspace
// summaries and the "Sleep heavy tabs (>400 MB)" cleanup action.
inline constexpr uint64_t kDefaultHeavyTabThresholdBytes = 400ULL * kMiB;

// Formats a byte count into a concise human-readable ASCII memory string:
//   - 0 bytes -> "" (empty string, omitted from badges/tooltips)
//   - < 1 MiB -> "<N> KB" (rounding up to at least "1 KB", promoting 1024 KB
//                 to "1 MB")
//   - < 1 GiB -> "<N> MB" (nearest whole MiB, e.g. "42 MB", "420 MB";
//                 promoting 1024 MB to "1.0 GB")
//   - >= 1 GiB -> "<X.Y> GB" (rounded to nearest tenth of a GiB with ASCII '.',
//                 e.g. "1.1 GB")
std::string FormatMemoryBytes(uint64_t bytes);

// Aggregated live RAM footprint for all tabs belonging to one workspace.
struct WorkspaceMemorySummary {
  uint64_t total_bytes = 0;
  size_t tab_count = 0;
  size_t measured_tab_count = 0;
  size_t heavy_tab_count = 0;
  uint64_t peak_tab_bytes = 0;

  bool operator==(const WorkspaceMemorySummary& other) const = default;

  // Adds one tab's measured memory usage (0 when unmeasured/discarded) to this
  // workspace summary, saturating total_bytes safely against uint64_t overflow.
  void AddTabMemory(
      uint64_t bytes,
      uint64_t heavy_threshold_bytes = kDefaultHeavyTabThresholdBytes);
};

// Aggregates a span of per-tab memory readings into a WorkspaceMemorySummary.
WorkspaceMemorySummary SummarizeWorkspaceMemory(
    std::span<const uint64_t> tab_memory_bytes,
    uint64_t heavy_threshold_bytes = kDefaultHeavyTabThresholdBytes);

// Formats a compact memory badge for a single tab or workspace (e.g. "42 MB",
// "420 MB", "1.1 GB", or "" when 0 bytes).
std::string FormatCompactBadge(uint64_t bytes);
std::string FormatCompactBadge(const WorkspaceMemorySummary& summary);

// Formats a workspace pill tooltip combining workspace name, tab count, live
// RAM total, optional heavy-tab count, and optional Alt+Shift+1..9 shortcut
// hint using plain ASCII separators (e.g. "Work - 12 tabs - 1.1 GB").
std::string FormatWorkspaceMemoryTooltip(
    std::string_view workspace_name,
    const WorkspaceMemorySummary& summary,
    size_t shortcut_one_based = 0);

}  // namespace boring::performance

#endif  // COMPONENTS_BORING_PERFORMANCE_MEMORY_SUMMARY_H_
