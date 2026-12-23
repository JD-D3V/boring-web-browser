// Copyright 2026 boring. BSD style license.

#include "components/boring/performance/memory_summary.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

namespace boring::performance {

namespace {

constexpr size_t kMinShortcutNum = 1;
constexpr size_t kMaxShortcutNum = 9;
constexpr size_t kMaxWorkspaceNameLength = 64;

bool IsAsciiWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

std::string CleanWorkspaceLabel(std::string_view raw) {
  std::string out;
  out.reserve(std::min(raw.size(), kMaxWorkspaceNameLength));
  bool prev_space = true;
  for (unsigned char uc : raw) {
    if (uc < 0x20u || uc == 0x7Fu) {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    const char c = static_cast<char>(uc);
    if (IsAsciiWhitespace(c)) {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (out.size() >= kMaxWorkspaceNameLength) {
      break;
    }
    out.push_back(c);
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out.empty() ? std::string("Workspace") : out;
}

}  // namespace

std::string FormatMemoryBytes(uint64_t bytes) {
  if (bytes == 0) {
    return {};
  }

  if (bytes < kMiB) {
    // Round up to whole KiB (minimum 1 KB) and promote 1024 KB cleanly to 1 MB.
    const uint64_t kib = (bytes + kKiB - 1) / kKiB;
    if (kib >= 1024ULL) {
      return "1 MB";
    }
    return std::to_string(kib) + " KB";
  }

  if (bytes < kGiB) {
    const uint64_t mib = (bytes + (kMiB / 2)) / kMiB;
    if (mib >= 1024ULL) {
      return "1.0 GB";
    }
    return std::to_string(mib) + " MB";
  }

  // Deterministic integer tenths-of-GiB formatting (locale-independent ASCII
  // decimal point, zero floating-point drift or overflow).
  uint64_t whole_gib = bytes / kGiB;
  const uint64_t rem_bytes = bytes % kGiB;
  uint64_t tenths = (rem_bytes * 10ULL + (kGiB / 2)) / kGiB;
  if (tenths >= 10ULL) {
    ++whole_gib;
    tenths = 0;
  }
  return std::to_string(whole_gib) + "." + std::to_string(tenths) + " GB";
}

void WorkspaceMemorySummary::AddTabMemory(uint64_t bytes,
                                          uint64_t heavy_threshold_bytes) {
  ++tab_count;
  if (bytes == 0) {
    return;
  }
  ++measured_tab_count;
  if (bytes > std::numeric_limits<uint64_t>::max() - total_bytes) {
    total_bytes = std::numeric_limits<uint64_t>::max();
  } else {
    total_bytes += bytes;
  }
  if (bytes > peak_tab_bytes) {
    peak_tab_bytes = bytes;
  }
  if (heavy_threshold_bytes > 0 && bytes >= heavy_threshold_bytes) {
    ++heavy_tab_count;
  }
}

WorkspaceMemorySummary SummarizeWorkspaceMemory(
    std::span<const uint64_t> tab_memory_bytes,
    uint64_t heavy_threshold_bytes) {
  WorkspaceMemorySummary summary;
  for (uint64_t bytes : tab_memory_bytes) {
    summary.AddTabMemory(bytes, heavy_threshold_bytes);
  }
  return summary;
}

std::string FormatCompactBadge(uint64_t bytes) {
  return FormatMemoryBytes(bytes);
}

std::string FormatCompactBadge(const WorkspaceMemorySummary& summary) {
  return FormatMemoryBytes(summary.total_bytes);
}

std::string FormatWorkspaceMemoryTooltip(
    std::string_view workspace_name,
    const WorkspaceMemorySummary& summary,
    size_t shortcut_one_based) {
  std::string out = CleanWorkspaceLabel(workspace_name);
  out += " - ";
  out += std::to_string(summary.tab_count);
  out += (summary.tab_count == 1 ? " tab" : " tabs");

  const std::string ram_badge = FormatMemoryBytes(summary.total_bytes);
  if (!ram_badge.empty()) {
    out += " - ";
    out += ram_badge;
  }

  if (summary.heavy_tab_count > 0) {
    out += " (";
    out += std::to_string(summary.heavy_tab_count);
    out += " heavy)";
  }

  if (shortcut_one_based >= kMinShortcutNum &&
      shortcut_one_based <= kMaxShortcutNum) {
    out += " (Alt+Shift+";
    out += std::to_string(shortcut_one_based);
    out += ")";
  }

  return out;
}

}  // namespace boring::performance
