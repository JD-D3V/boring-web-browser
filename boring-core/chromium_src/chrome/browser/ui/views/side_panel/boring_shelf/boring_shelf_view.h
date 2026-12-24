// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_SIDE_PANEL_BORING_SHELF_BORING_SHELF_VIEW_H_
#define CHROME_BROWSER_UI_VIEWS_SIDE_PANEL_BORING_SHELF_BORING_SHELF_VIEW_H_

#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>

#include "base/callback_list.h"
#include "base/files/file_path.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_multi_source_observation.h"
#include "base/scoped_observation.h"
#include "base/task/sequenced_task_runner.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/tabs/tab_strip_model_observer.h"
#include "chrome/browser/ui/views/boring/boring_earlier_tabs_service.h"
#include "chrome/browser/ui/views/side_panel/boring_shelf/shelf_data.h"
#include "components/boring/notes/notes_store.h"
#include "components/boring/workspaces/workspace_export.h"
#include "components/download/public/common/download_item.h"
#include "components/prefs/pref_change_registrar.h"
#include "components/reading_list/core/reading_list_model_observer.h"
#include "content/public/browser/download_manager.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/views/controls/scroll_view.h"
#include "ui/views/controls/textfield/textfield_controller.h"
#include "ui/views/view_observer.h"
#include "url/gurl.h"

class BoringWorkspaceStrip;
class BrowserWindowInterface;
class ReadingListModel;
class TabStripModel;

namespace views {
class BoxLayoutView;
class Textarea;
class Textfield;
}  // namespace views

namespace boring::shelf {

// The Shelf with top tabs (screen C03): workspaces, pinned sites, tab groups,
// reading list, page-linked notes, earlier tabs, saved pages and downloads, in
// one column. It only reads local profile models and never fetches from the
// network. Every title is drawn as plain Views text (never HTML).
class BoringShelfView : public views::ScrollView,
                        public views::ViewObserver,
                        public views::TextfieldController,
                        public TabStripModelObserver,
                        public ReadingListModelObserver,
                        public boring::earlier::EarlierTabsService::Observer,
                        public content::DownloadManager::Observer,
                        public download::DownloadItem::Observer {
  METADATA_HEADER(BoringShelfView, views::ScrollView)

 public:
  explicit BoringShelfView(BrowserWindowInterface* browser);
  BoringShelfView(const BoringShelfView&) = delete;
  BoringShelfView& operator=(const BoringShelfView&) = delete;
  ~BoringShelfView() override;

  // Opens the Earlier section out to every entry, in this window's Shelf (now,
  // or when it is next built).
  static void ExpandEarlierFor(BrowserWindowInterface* browser);

  // boring::earlier::EarlierTabsService::Observer:
  void OnEarlierTabsChanged() override;

  // Runs the rebuild now instead of after the current task (tests).
  void RebuildForTesting() { Rebuild(); }

  // views::View:
  void AddedToWidget() override;
  void OnThemeChanged() override;
  void OnPaintBackground(gfx::Canvas* canvas) override;
  void VisibilityChanged(views::View* starting_from, bool is_visible) override;

  // views::ViewObserver:
  void OnViewVisibilityChanged(views::View* observed_view,
                               views::View* starting_view,
                               bool visible) override;
  void OnViewIsDeleting(views::View* observed_view) override;

  // views::TextfieldController:
  void ContentsChanged(views::Textfield* sender,
                       const std::u16string& new_contents) override;

  // TabStripModelObserver:
  void OnTabStripModelChanged(
      TabStripModel* tab_strip_model,
      const TabStripModelChange& change,
      const TabStripSelectionChange& selection) override;
  void OnTabChangedAt(tabs::TabInterface* tab,
                      TabChangeType change_type) override;
  void OnTabGroupChanged(const TabGroupChange& change) override;
  void OnTabStripModelDestroyed(TabStripModel* tab_strip_model) override;

  // ReadingListModelObserver:
  void ReadingListModelLoaded(const ReadingListModel* model) override;
  void ReadingListDidAddEntry(const ReadingListModel* model,
                              const GURL& url,
                              reading_list::EntrySource source) override;
  void ReadingListDidRemoveEntry(const ReadingListModel* model,
                                 const GURL& url) override;
  void ReadingListDidUpdateEntry(const ReadingListModel* model,
                                 const GURL& url) override;
  void ReadingListDidApplyChanges(ReadingListModel* model) override;

  // content::DownloadManager::Observer:
  void OnDownloadCreated(content::DownloadManager* manager,
                         download::DownloadItem* item) override;
  void ManagerGoingDown(content::DownloadManager* manager) override;

  // download::DownloadItem::Observer:
  void OnDownloadUpdated(download::DownloadItem* download) override;
  void OnDownloadDestroyed(download::DownloadItem* download) override;

 private:
  // Asks for a rebuild after the current task. Many events in a row cost one.
  void ScheduleRebuild();
  void UpdateShelfBackground();
  void ClearSectionFieldPointers();
  scoped_refptr<base::SequencedTaskRunner> EnsureIoTaskRunner();
  GURL GetActiveTabUrl() const;
  std::u16string GetActiveTabTitle() const;

  // Side tabs turned on: the list is the Shelf now, so this panel closes
  // (one Shelf at a time, item 14).
  void OnSideTabsChanged();
  void Rebuild();
  void SyncWorkspaceSectionVisibility();
  void DetachWorkspaceSection();

  // Builds one section: its heading and its rows, or nothing.
  std::unique_ptr<views::View> BuildPinned();
  std::unique_ptr<views::View> BuildGroups();
  std::unique_ptr<views::View> BuildReadingList();
  std::unique_ptr<views::View> BuildNotes();
  std::unique_ptr<views::View> BuildWorkspaceTransfer();
  std::unique_ptr<views::View> BuildEarlier();
  std::unique_ptr<views::View> BuildSaved();

  // What pressing a row does.
  void OpenUrl(const GURL& url, bool switch_to_open_tab);
  void ActivateItem(const ShelfItem& item);
  void ActivateOpenGroup(int first_tab_index);
  void ActivateSavedGroup(const std::string& guid);
  void ActivateDownload(const std::string& guid);
  void ShowAllEarlier();

  // Reading List actions (HTTP(S)-only, strictly gated by !IsOffTheRecord).
  void SaveCurrentTabToReadingList();
  void ToggleReadingListReadStatus(const GURL& url, bool mark_read);
  void RemoveReadingListEntry(const GURL& url);
  void ToggleShowReadReadingList();

  // Sidebar Notes actions (all disk I/O runs strictly off-UI on a MayBlock
  // SequencedTaskRunner; never overwrites disk before initial async load).
  void ScheduleNotesLoad();
  void OnNotesLoaded(uint64_t generation, boring::notes::NotesLoadResult result);
  void PersistNotesAsync();
  void OnNotesSaved(uint64_t generation, boring::notes::NotesIoStatus status);
  void SelectNoteForEditing(const std::string& note_id);
  void StartNewNoteDraft();
  void SetDraftNoteScope(boring::notes::NoteScope scope);
  void SaveActiveNote();
  void DeleteNoteById(const std::string& note_id);
  void ToggleShowAllNotes();

  // Workspace Export/Import actions (all file I/O runs strictly off-UI on the
  // MayBlock SequencedTaskRunner; strictly OTR-safe).
  void ExportWorkspacesAction(boring::workspaces::WorkspaceExportFormat format);
  void OnWorkspaceExportComplete(uint64_t generation,
                                 WorkspaceExportWriteResult result);
  void ToggleWorkspaceImportPanel();
  void ImportWorkspacesFromTextAction();
  void ImportWorkspacesFromFileAction();
  void OnWorkspaceImportFileLoaded(uint64_t generation,
                                   WorkspaceImportFileResult result);
  void ApplyImportedWorkspaces(
      const boring::workspaces::WorkspaceImportResult& result);

  // Offline Download Safety Inspector controls (all disk I/O runs strictly off
  // the UI thread on a MayBlock ThreadPool sequence).
  std::unique_ptr<views::View> BuildDownloadInspectorCard(
      const std::string& guid);
  void ToggleDownloadInspector(const std::string& guid);
  void RequestDownloadInspection(const std::string& guid);
  void OnDownloadInspectionComplete(uint64_t generation,
                                    DownloadSafetySnapshot snapshot);
  void CopyDownloadSha256(const std::string& guid);
  void QuarantineDownload(const std::string& guid);
  void OnQuarantineCompleted(const std::string& guid);
  void FinalizeQuarantineRemoval(const std::string& guid);

  // The Shelf lists the regular profile's history of things; a private or
  // guest window shows Pinned and its own open groups only.
  bool IsRegular() const;

  raw_ptr<BrowserWindowInterface> browser_;
  base::CallbackListSubscription paint_as_active_subscription_;
  bool rebuild_pending_ = false;
  bool earlier_expanded_ = false;
  bool show_read_reading_list_ = false;
  raw_ptr<boring::earlier::EarlierTabsService> earlier_service_ = nullptr;
  GURL last_active_tab_url_;

  // Off-UI MayBlock sequenced runner shared by Notes and Workspace file I/O.
  scoped_refptr<base::SequencedTaskRunner> io_task_runner_;
  uint64_t shelf_io_generation_ = 0;

  // Sidebar Notes state.
  boring::notes::NotesStore notes_store_;
  bool notes_load_started_ = false;
  bool notes_loaded_ = false;
  bool notes_can_overwrite_disk_ = true;
  bool show_all_notes_ = false;
  std::string draft_note_id_;
  boring::notes::NoteScope draft_note_scope_ = boring::notes::NoteScope::kPage;
  std::u16string draft_note_title_;
  std::u16string draft_note_body_;
  std::u16string notes_status_text_;

  // Workspace Export/Import state.
  bool workspace_import_expanded_ = false;
  std::u16string workspace_export_dir_input_;
  std::u16string workspace_import_path_input_;
  std::u16string workspace_import_text_input_;
  std::u16string workspace_transfer_status_;

  std::string inspected_download_guid_;
  std::string copied_sha256_guid_;
  uint64_t download_inspection_generation_ = 0;
  std::map<std::string, DownloadSafetySnapshot> download_snapshots_;
  std::set<std::string> download_inspections_in_flight_;

  raw_ptr<views::BoxLayoutView> root_container_ = nullptr;
  raw_ptr<views::View> workspace_section_ = nullptr;
  raw_ptr<BoringWorkspaceStrip> workspace_strip_ = nullptr;
  raw_ptr<views::BoxLayoutView> sections_container_ = nullptr;

  // Child inputs owned by `sections_container_`; cleared before every rebuild
  // and on destruction so controllers and raw_ptrs never dangle.
  raw_ptr<views::Textfield> note_title_field_ = nullptr;
  raw_ptr<views::Textarea> note_body_field_ = nullptr;
  raw_ptr<views::Textfield> workspace_export_dir_field_ = nullptr;
  raw_ptr<views::Textfield> workspace_import_path_field_ = nullptr;
  raw_ptr<views::Textarea> workspace_import_text_field_ = nullptr;

  base::ScopedObservation<views::View, views::ViewObserver>
      workspace_strip_observation_{this};

  PrefChangeRegistrar pref_registrar_;
  raw_ptr<TabStripModel> tabs_ = nullptr;
  base::ScopedObservation<ReadingListModel, ReadingListModelObserver>
      reading_list_{this};
  base::ScopedObservation<content::DownloadManager,
                          content::DownloadManager::Observer>
      downloads_{this};
  base::ScopedMultiSourceObservation<download::DownloadItem,
                                     download::DownloadItem::Observer>
      download_items_{this};

  base::WeakPtrFactory<BoringShelfView> weak_factory_{this};
};

}  // namespace boring::shelf

#endif  // CHROME_BROWSER_UI_VIEWS_SIDE_PANEL_BORING_SHELF_BORING_SHELF_VIEW_H_
