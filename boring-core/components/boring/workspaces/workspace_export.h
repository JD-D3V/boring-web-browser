// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_WORKSPACES_WORKSPACE_EXPORT_H_
#define COMPONENTS_BORING_WORKSPACES_WORKSPACE_EXPORT_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::workspaces {

// Pure C++20 Workspace Export/Import module (Markdown, Netscape Bookmark HTML,
// and versioned deterministic JSON).
//
// Security and reliability invariants:
//   - Zero //chrome/, //content/, or //base dependencies so Chromium builds,
//     standalone probes, and libFuzzer harnesses run the exact same code.
//   - Zero std::regex usage: all parsers are single-pass linear scanners immune
//     to catastrophic backtracking.
//   - Strict bounds: <= 32 workspaces, <= 256 tabs per workspace, <= 2 MiB
//     input payload.
//   - Strict HTTP(S)-only URL validation rejecting javascript:, data:, file:,
//     chrome:, blob:, vbscript:, control chars, and stripping any embedded
//     userinfo (user:pass@).
//   - Complete HTML escaping on Netscape Bookmark HTML export (zero XSS).
//   - Atomic file export (FlushFileBuffers + MoveFileExW on Windows, fsync +
//     rename on POSIX) with sanitized filenames and symlink refusal.

inline constexpr uint32_t kWorkspaceExportSchemaVersion = 1u;
inline constexpr size_t kMaxWorkspaceExportInputBytes = 2u * 1024u * 1024u;
inline constexpr size_t kMaxImportedWorkspaces = 32u;
inline constexpr size_t kMaxImportedTabsPerWorkspace = 256u;
inline constexpr size_t kMaxExportedNameBytes = 64u;
inline constexpr size_t kMaxExportedTitleBytes = 200u;
inline constexpr size_t kMaxExportedUrlBytes = 4096u;
inline constexpr size_t kMaxExportedMetaBytes = 32u;
inline constexpr size_t kMaxWorkspaceExportJsonDepth = 16u;

enum class WorkspaceExportFormat {
  kMarkdown = 0,
  kHtml,
  kJson,
};

struct ExportedTab {
  ExportedTab();
  ExportedTab(const ExportedTab&);
  ExportedTab& operator=(const ExportedTab&);
  ExportedTab(ExportedTab&&) noexcept;
  ExportedTab& operator=(ExportedTab&&) noexcept;
  ~ExportedTab();

  bool operator==(const ExportedTab& other) const = default;

  std::string url;
  std::string title;
  bool pinned = false;
  std::string group_title;
};

struct ExportedWorkspace {
  ExportedWorkspace();
  ExportedWorkspace(const ExportedWorkspace&);
  ExportedWorkspace& operator=(const ExportedWorkspace&);
  ExportedWorkspace(ExportedWorkspace&&) noexcept;
  ExportedWorkspace& operator=(ExportedWorkspace&&) noexcept;
  ~ExportedWorkspace();

  bool operator==(const ExportedWorkspace& other) const = default;

  std::string id;
  std::string name;
  std::string icon_id = "home";
  std::string accent_id = "indigo";
  bool is_default = false;
  std::vector<ExportedTab> tabs;
};

struct WorkspaceExportBundle {
  WorkspaceExportBundle();
  WorkspaceExportBundle(const WorkspaceExportBundle&);
  WorkspaceExportBundle& operator=(const WorkspaceExportBundle&);
  WorkspaceExportBundle(WorkspaceExportBundle&&) noexcept;
  WorkspaceExportBundle& operator=(WorkspaceExportBundle&&) noexcept;
  ~WorkspaceExportBundle();

  bool operator==(const WorkspaceExportBundle& other) const = default;

  uint32_t schema_version = kWorkspaceExportSchemaVersion;
  int64_t exported_at_ms = 0;
  std::vector<ExportedWorkspace> workspaces;
};

enum class WorkspaceImportStatus {
  kOk = 0,
  kPartial,
  kInputTooLarge,
  kUnsupportedSchemaVersion,
  kMalformedInput,
  kEmpty,
};

struct WorkspaceImportResult {
  WorkspaceImportResult();
  WorkspaceImportResult(const WorkspaceImportResult&);
  WorkspaceImportResult& operator=(const WorkspaceImportResult&);
  WorkspaceImportResult(WorkspaceImportResult&&) noexcept;
  WorkspaceImportResult& operator=(WorkspaceImportResult&&) noexcept;
  ~WorkspaceImportResult();

  WorkspaceImportStatus status = WorkspaceImportStatus::kOk;
  WorkspaceExportBundle bundle;
  uint64_t parsed_schema_version = kWorkspaceExportSchemaVersion;
  size_t skipped_invalid_urls = 0u;
  size_t skipped_duplicates = 0u;
  size_t skipped_over_limit = 0u;
  size_t skipped_malformed = 0u;

  bool ok() const {
    return status == WorkspaceImportStatus::kOk ||
           status == WorkspaceImportStatus::kPartial;
  }
};

// Strictly validates an HTTP(S) URL for export/import, stripping any embedded
// userinfo (user:pass@), lowercasing scheme and host, and rejecting control
// characters, whitespace, backslashes in authority, and non-HTTP(S) schemes.
// Returns empty string when rejected.
std::string SanitizeExportUrl(std::string_view raw_url);

// Escapes &, <, >, ", ' for safe Netscape Bookmark HTML output (zero XSS).
std::string EscapeHtmlAttributeAndText(std::string_view text);

// Produces a safe, traversal-free filename for exporting a workspace bundle
// (e.g., "boring-workspace-research.md", "boring-workspaces.html",
// "boring-workspaces.json"). Rejects path separators, reserved device names,
// and control characters.
std::string SanitizeWorkspaceExportFilename(std::string_view label,
                                            WorkspaceExportFormat format);

// Exports `bundle` to clean, deterministic Markdown (HTTP(S)-only URLs,
// escaped link labels, zero em dashes).
std::string ExportWorkspacesToMarkdown(const WorkspaceExportBundle& bundle);

// Exports `bundle` to standards-compliant Netscape Bookmark HTML with strict
// HTML escaping (zero XSS) and HTTP(S)-only hrefs.
std::string ExportWorkspacesToHtml(const WorkspaceExportBundle& bundle);

// Exports `bundle` to versioned deterministic JSON (`schema_version: 1`).
std::string ExportWorkspacesToJson(const WorkspaceExportBundle& bundle);

// Dispatches to Markdown, HTML, or JSON exporter based on `format`.
std::string ExportWorkspaces(const WorkspaceExportBundle& bundle,
                             WorkspaceExportFormat format);

// Bounded, regex-free safe importers enforcing <= 32 workspaces, <= 256 tabs
// per workspace, <= 2 MiB input, HTTP(S)-only URL validation, userinfo
// stripping, and per-workspace URL deduplication.
WorkspaceImportResult ImportWorkspaceJson(std::string_view json);
WorkspaceImportResult ImportWorkspaceMarkdown(std::string_view markdown);
WorkspaceImportResult ImportWorkspaceHtml(std::string_view html);

// Auto-detects JSON, Netscape HTML, or Markdown and runs the matching importer.
WorkspaceImportResult ImportWorkspaceAuto(std::string_view content);

// Atomically writes exported workspace content to `file_path_utf8` using
// FlushFileBuffers + MoveFileExW (Windows) or fsync + rename (POSIX).
// Refuses symlinks and empty paths.
bool WriteWorkspaceExportFileAtomically(std::string_view file_path_utf8,
                                        std::string_view content);

// Reads up to `kMaxWorkspaceExportInputBytes` (2 MiB) from a regular
// non-symlink file into `content_out`. Returns false on error, symlink,
// directory, or oversize file (setting `*too_large_out = true` when > 2 MiB).
bool ReadWorkspaceImportFileBounded(std::string_view file_path_utf8,
                                    std::string* content_out,
                                    bool* too_large_out = nullptr);

}  // namespace boring::workspaces

#endif  // COMPONENTS_BORING_WORKSPACES_WORKSPACE_EXPORT_H_
