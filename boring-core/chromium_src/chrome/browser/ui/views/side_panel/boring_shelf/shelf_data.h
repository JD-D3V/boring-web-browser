// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_SIDE_PANEL_BORING_SHELF_SHELF_DATA_H_
#define CHROME_BROWSER_UI_VIEWS_SIDE_PANEL_BORING_SHELF_SHELF_DATA_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "base/files/file_path.h"
#include "base/time/time.h"
#include "components/boring/downloads/binary_inspector.h"
#include "components/boring/notes/notes_store.h"
#include "components/boring/workspaces/workspace_export.h"
#include "components/boring/workspaces/workspace_model.h"
#include "url/gurl.h"

namespace gfx {
struct VectorIcon;
}

class Profile;

// The Shelf's own data: plain structs and helpers with no views in them, so
// the Shelf and the side tabs list (item 14) can share them.
namespace boring::shelf {

// What a row or a tile does when it is pressed.
enum class ShelfKind {
  kPinned,        // A site on the new tab page's Pinned list.
  kOpenGroup,     // A tab group open in this window; id is the group token.
  kSavedGroup,    // A closed, saved tab group; id is its guid.
  kEarlier,       // A tab closed a while ago (item 16).
  kShowAllEarlier,
  kReadingList,
  kBookmark,
  kDownload,      // id is the download's guid.
};

struct ShelfItem {
  std::u16string title;
  std::u16string meta;
  const gfx::VectorIcon* icon = nullptr;
  // A pinned site's tile shows this letter, as on the new tab page.
  std::u16string mark;
  GURL url;
  ShelfKind kind = ShelfKind::kPinned;
  std::string id;
};

// The Earlier section's data (item 16): what the profile's Earlier list holds.
// Off and empty for a private or guest window.
struct EarlierState {
  bool enabled = false;
  size_t total = 0;
  // Newest first. The Shelf shows the first two.
  std::vector<ShelfItem> newest;
};

// Mark-of-the-Web (Windows :Zone.Identifier) status for a downloaded file.
enum class DownloadMotwState {
  kUnknown = 0,
  kProtectedInternetZone,    // ZoneId == 3 (Internet security zone)
  kProtectedRestrictedZone,  // ZoneId == 4 (Restricted Sites zone)
  kWeakOrMissing,            // Stream absent or ZoneId < 3 / malformed
  kNotApplicable,            // Non-Windows or local file:// download
};

// Offline safety inspection snapshot for a recent download shown in the Shelf.
// Always computed off the UI thread on a MayBlock ThreadPool sequence.
struct DownloadSafetySnapshot {
  DownloadSafetySnapshot();
  DownloadSafetySnapshot(const DownloadSafetySnapshot&);
  DownloadSafetySnapshot(DownloadSafetySnapshot&&);
  DownloadSafetySnapshot& operator=(const DownloadSafetySnapshot&);
  DownloadSafetySnapshot& operator=(DownloadSafetySnapshot&&);
  ~DownloadSafetySnapshot();

  std::string guid;
  base::FilePath file_path;
  std::u16string file_name;
  int64_t total_bytes = 0;
  bool file_exists = false;
  std::string sha256_hex;
  bool sha256_skipped_too_large = false;
  DownloadMotwState motw_state = DownloadMotwState::kUnknown;
  int motw_zone_id = -1;
  std::string motw_host_origin;
  boring::downloads::BinaryRiskLevel risk_level =
      boring::downloads::BinaryRiskLevel::kSafe;
  std::string summary;
  std::vector<std::string> findings;
  bool has_authenticode_table = false;
};

// Result of an off-UI-thread atomic workspace export write.
struct WorkspaceExportWriteResult {
  WorkspaceExportWriteResult();
  WorkspaceExportWriteResult(const WorkspaceExportWriteResult&);
  WorkspaceExportWriteResult(WorkspaceExportWriteResult&&);
  WorkspaceExportWriteResult& operator=(const WorkspaceExportWriteResult&);
  WorkspaceExportWriteResult& operator=(WorkspaceExportWriteResult&&);
  ~WorkspaceExportWriteResult();

  bool ok = false;
  base::FilePath output_path;
  std::string error;
};

// Result of an off-UI-thread bounded workspace import file read & parse.
struct WorkspaceImportFileResult {
  WorkspaceImportFileResult();
  WorkspaceImportFileResult(const WorkspaceImportFileResult&);
  WorkspaceImportFileResult(WorkspaceImportFileResult&&);
  WorkspaceImportFileResult& operator=(const WorkspaceImportFileResult&);
  WorkspaceImportFileResult& operator=(WorkspaceImportFileResult&&);
  ~WorkspaceImportFileResult();

  bool ok = false;
  boring::workspaces::WorkspaceImportResult import_result;
  std::string error;
};

// Converts raw 32-byte SHA-256 bytes (e.g. DownloadItem::GetHash()) into
// lowercase 64-char hex, or empty string if input is not 32 bytes.
std::string EncodeRawSha256Hex(std::string_view raw_hash);

// Short display preview for a 64-char SHA-256 hex digest ("a1b2c3d4...90ef1234").
std::u16string FormatShortSha256(std::string_view sha256_hex);

// Plain-language MotW status label (zero em dashes).
std::u16string FormatMotwStatusLabel(DownloadMotwState state, int zone_id);

// Plain-language risk badge text ("Clean", "Caution", "High risk").
std::u16string FormatDownloadRiskLabel(
    boring::downloads::BinaryRiskLevel level);

// Runs bounded offline download safety inspection strictly OFF the UI thread
// (MayBlock ThreadPool): checks file presence, reads Windows :Zone.Identifier
// MotW status (read-only), reuses DownloadItem::GetHash() when file size and
// modification time match or computes streaming SHA-256 (<= 256 MiB) via
// BoringSSL SHA-NI, and runs static ZIP/LNK/ISO/PE/MSI inspection.
DownloadSafetySnapshot InspectDownloadFileOffThread(
    std::string guid,
    base::FilePath file_path,
    std::string chromium_raw_hash,
    int64_t total_bytes,
    bool is_network_download,
    base::Time download_end_time = base::Time());

// Deletes a downloaded regular file strictly OFF the UI thread (MayBlock
// ThreadPool). Returns true if deleted or already absent; never deletes
// directories.
bool DeleteDownloadFileOffThread(const base::FilePath& file_path);

// Loads `<Profile>/Boring Notes` strictly OFF the UI thread on a MayBlock
// sequence. Refuses all disk I/O in Off-The-Record mode.
boring::notes::NotesLoadResult LoadNotesOffThread(base::FilePath profile_dir,
                                                  bool is_off_the_record);

// Atomically persists `<Profile>/Boring Notes` strictly OFF the UI thread on a
// MayBlock sequence. Refuses all writes in OTR mode or when
// `can_safely_overwrite` is false (`kNewerSchemaVersion`).
boring::notes::NotesIoStatus SaveNotesOffThread(base::FilePath profile_dir,
                                                boring::notes::NotesStore store,
                                                bool is_off_the_record,
                                                bool can_safely_overwrite);

// Snapshots a WorkspaceModel into a portable sanitized WorkspaceExportBundle
// (all workspaces when `only_workspace_id` is empty, or one workspace).
boring::workspaces::WorkspaceExportBundle BuildWorkspaceExportBundle(
    const boring::workspaces::WorkspaceModel& model,
    std::string_view only_workspace_id = {});

// Resolves the profile's default Downloads directory for workspace exports, or
// empty path for Off-The-Record / Guest profiles.
base::FilePath ResolveWorkspaceExportDirectory(Profile* profile);

// Atomically exports `bundle` strictly OFF the UI thread to `target_dir` using
// a strictly sanitized filename. Refuses all writes when `is_off_the_record`.
WorkspaceExportWriteResult ExportWorkspacesOffThread(
    boring::workspaces::WorkspaceExportBundle bundle,
    boring::workspaces::WorkspaceExportFormat format,
    base::FilePath target_dir,
    std::string label,
    bool is_off_the_record);

// Reads (bounded <= 2 MiB, non-symlink regular file) and parses a workspace
// export file (JSON / Netscape HTML / Markdown) strictly OFF the UI thread.
// Refuses all I/O when `is_off_the_record`.
WorkspaceImportFileResult ReadAndImportWorkspaceFileOffThread(
    base::FilePath file_path,
    bool is_off_the_record);

// Row text for a title from a page or a file: one line, no control
// characters, at most 200 characters, and the host when there is no title.
// The label that draws it elides the rest.
std::u16string ShelfTitle(std::u16string_view title, const GURL& url);

// "1 tab", "3 tabs".
std::u16string TabCountText(size_t count);

// "Show all 23".
std::u16string ShowAllText(size_t count);

// "Today", a weekday for the last six days, else a short date.
std::u16string AgeText(base::Time now, base::Time then);

// The profile's Earlier tabs (item 16).
EarlierState GetEarlierState(Profile* profile);

// The Pinned sites, newest first as pinned, at most eight. Reads the new tab
// page's list (boring.newtab.shortcuts) and nothing else.
std::vector<ShelfItem> PinnedItems(Profile* profile);

inline constexpr size_t kMaxPinned = 8;
// The most Earlier rows the Shelf holds when it is opened out.
inline constexpr size_t kMaxEarlierRows = 50;
// The newest rows shown in "Saved and downloaded" (bookmarks and downloads).
inline constexpr size_t kMaxSaved = 3;
// Maximum rows rendered in the dedicated Reading List section.
inline constexpr size_t kMaxReadingListRows = 25;
// Maximum notes rendered in the Sidebar Notes list at once.
inline constexpr size_t kMaxVisibleNotes = 15;
// Pref: also list the bookmark bar's top-level bookmarks in the Shelf.
inline constexpr char kShowBookmarksPref[] = "boring.shelf.show_bookmarks";

}  // namespace boring::shelf

#endif  // CHROME_BROWSER_UI_VIEWS_SIDE_PANEL_BORING_SHELF_SHELF_DATA_H_
