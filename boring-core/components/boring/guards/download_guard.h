// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_DOWNLOAD_GUARD_H_
#define COMPONENTS_BORING_GUARDS_DOWNLOAD_GUARD_H_

#include <filesystem>
#include <string>
#include <string_view>

#include "components/boring/downloads/archive_inspector.h"
#include "components/boring/downloads/download_hygiene.h"

#if !defined(BORING_DOWNLOAD_GUARD_STANDALONE)
#include "base/functional/callback.h"

namespace download {
class DownloadItem;
}
#endif  // !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

namespace boring {
namespace guards {

// Outcome of post-download Windows MotW :Zone.Identifier hygiene and bounded
// ZIP Central Directory archive inspection. Computed strictly off the UI thread
// so giant archives never stall browser interaction.
struct CompletedDownloadSafetyReport {
  bool sanitized_motw = false;
  downloads::MotwSanitizeResult motw_result;

  bool inspected_archive = false;
  downloads::ArchiveInspectionResult archive_result;

  bool should_warn = false;
  bool is_dangerous = false;
  // Plain-language warning text (ASCII/UTF-8, zero em dashes). Empty unless
  // `should_warn` is true.
  std::string warning_message;
};

// Returns true when `path_or_name` has a supported ZIP-family archive extension
// (`.zip`, `.zipx`, or `.jar`, ASCII case-insensitive).
bool IsInspectableZipArchivePath(std::string_view path_or_name);

// Builds a calm, plain-language warning string (zero em dashes) for a flagged
// archive inspection result, or an empty string when no warning is needed.
std::string FormatArchiveWarningMessage(
    const downloads::ArchiveInspectionResult& result,
    bool looks_like_scam);

// Runs bounded Windows MotW :Zone.Identifier hygiene (preserving ZoneId >= 3)
// and header-only ZIP Central Directory inspection for a completed download on
// disk. Never reads or decompresses archive member payloads. Must be called off
// the UI thread when invoked from the browser process.
CompletedDownloadSafetyReport InspectAndSanitizeCompletedDownload(
    const std::filesystem::path& file_path,
    bool is_network_download,
    bool apply_motw_hygiene,
    bool inspect_archive,
    bool looks_like_scam);

#if !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

// The remote access and download safety guard. Called from
// ChromeDownloadManagerDelegate::DetermineDownloadTarget() for a download
// that is about to choose where to be saved, with what to run to carry on
// (`proceed`, which this takes only when it keeps the download).
//
// In addition to holding remote-access tools, double-extension disguises, and
// high-risk lure files before saving, this attaches a completion observer to
// every regular download so that once it finishes:
//   1. Windows Mark-of-the-Web (:Zone.Identifier) metadata is sanitized off
//      the UI thread (stripping spoofed/leaking fields while always preserving
//      or enforcing ZoneId >= 3).
//   2. `.zip`, `.zipx`, and `.jar` archives undergo strictly bounded,
//      zero-decompression Central Directory inspection off the UI thread,
//      surfacing calm plain-language warnings (with a one-click Delete action
//      for high-risk threats) on the originating tab.
//
// Returns true when it holds the download, false for every other
// download: then `proceed` is untouched and the caller runs it.
bool HoldRemoteAccessDownload(download::DownloadItem* item,
                              base::OnceClosure* proceed);

#endif  // !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_DOWNLOAD_GUARD_H_
