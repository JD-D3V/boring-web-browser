// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/side_panel/boring_shelf/boring_shelf_view.h"

#include <algorithm>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/i18n/rtl.h"
#include "base/no_destructor.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "base/time/time.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/bookmarks/bookmark_model_factory.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/reading_list/reading_list_model_factory.h"
#include "chrome/browser/tab_group_sync/tab_group_sync_service_factory.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/navigator/browser_navigator.h"
#include "chrome/browser/ui/navigator/browser_navigator_params.h"
#include "chrome/browser/ui/tabs/saved_tab_groups/saved_tab_group_utils.h"
#include "chrome/browser/ui/tabs/tab_group_model.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "chrome/browser/ui/views/boring/boring_workspace_strip.h"
#include "chrome/browser/ui/views/side_panel/boring_shelf/boring_shelf_coordinator.h"
#include "chrome/browser/ui/views/side_panel/boring_shelf/shelf_row.h"
#include "chrome/common/pref_names.h"
#include "components/boring/newtab/newtab_ui.h"
#include "components/boring/workspaces/workspace_controller.h"
#include "components/bookmarks/browser/bookmark_model.h"
#include "components/bookmarks/browser/bookmark_node.h"
#include "components/prefs/pref_service.h"
#include "components/reading_list/core/reading_list_entry.h"
#include "components/reading_list/core/reading_list_model.h"
#include "components/saved_tab_groups/public/saved_tab_group.h"
#include "components/saved_tab_groups/public/tab_group_sync_service.h"
#include "components/saved_tab_groups/public/types.h"
#include "components/tabs/public/tab_group.h"
#include "components/url_formatter/elide_url.h"
#include "content/public/browser/web_contents.h"
#include "ui/base/clipboard/clipboard_buffer.h"
#include "ui/base/clipboard/scoped_clipboard_writer.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/page_transition_types.h"
#include "ui/base/window_open_disposition.h"
#include "ui/color/color_provider.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/scoped_canvas.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/scroll_view.h"
#include "ui/views/controls/textarea/textarea.h"
#include "ui/views/controls/textfield/textfield.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/layout/table_layout_view.h"
#include "ui/views/view_class_properties.h"

namespace boring::shelf {

namespace {

constexpr int kSectionGap = 18;
constexpr int kRowGap = 2;
constexpr int kTileGap = 6;
constexpr int kTileColumns = 4;
constexpr int kInspectorCardRadius = 8;
constexpr size_t kMaxUiImportedTabsOpened = 16;

void SetInspectorLabelFont(views::Label* label,
                           int size,
                           gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(base.DeriveWithSizeDelta(size - base.GetFontSize())
                         .DeriveWithWeight(weight));
}

std::unique_ptr<views::MdTextButton> MakeCompactInspectorButton(
    views::Button::PressedCallback callback,
    const std::u16string& label,
    const std::u16string& tooltip,
    ui::ButtonStyle style = ui::ButtonStyle::kTonal) {
  auto button = std::make_unique<views::MdTextButton>(std::move(callback),
                                                      label);
  button->SetStyle(style);
  button->SetCornerRadius(6.0f);
  button->SetCustomPadding(gfx::Insets::VH(3, 8));
  button->SetTooltipText(tooltip);
  button->GetViewAccessibility().SetName(label);
  return button;
}

// A vertical column of children.
std::unique_ptr<views::BoxLayoutView> Column(int spacing) {
  auto column = std::make_unique<views::BoxLayoutView>();
  column->SetOrientation(views::BoxLayout::Orientation::kVertical);
  column->SetBetweenChildSpacing(spacing);
  return column;
}

std::unique_ptr<views::BoxLayoutView> Row(int spacing) {
  auto row = std::make_unique<views::BoxLayoutView>();
  row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  row->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kCenter);
  row->SetBetweenChildSpacing(spacing);
  return row;
}

// A section is its heading and rows; a section with no rows is not drawn.
std::unique_ptr<views::View> Section(const std::u16string& heading,
                                     const std::u16string& note,
                                     std::vector<std::unique_ptr<views::View>>
                                         rows) {
  if (rows.empty()) {
    return nullptr;
  }
  auto column = Column(kRowGap);
  column->AddChildView(std::make_unique<ShelfSectionHeading>(heading, note));
  for (auto& row : rows) {
    column->AddChildView(std::move(row));
  }
  return column;
}

std::unique_ptr<views::Label> MakeQuietLabel(const std::u16string& text,
                                             int size = 11,
                                             gfx::Font::Weight weight =
                                                 gfx::Font::Weight::NORMAL,
                                             ui::ColorId color =
                                                 kColorBoringShelfHeading) {
  auto label = std::make_unique<views::Label>(text);
  label->SetEnabledColor(color);
  label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  label->SetMultiLine(true);
  label->SetAllowCharacterBreak(true);
  SetInspectorLabelFont(label.get(), size, weight);
  return label;
}

// The Shelf of each window, and the windows whose Shelf is to open Earlier out
// when it is built (the command can arrive before the panel exists).
std::map<BrowserWindowInterface*, BoringShelfView*>& LiveShelves() {
  static base::NoDestructor<std::map<BrowserWindowInterface*, BoringShelfView*>>
      shelves;
  return *shelves;
}
std::set<BrowserWindowInterface*>& PendingExpand() {
  static base::NoDestructor<std::set<BrowserWindowInterface*>> pending;
  return *pending;
}

struct SavedRow {
  base::Time when;
  ShelfItem item;
};

struct ReadingListRowEntry {
  GURL url;
  std::u16string title;
  bool is_read = false;
  int64_t update_time = 0;
};

// Shared visibility/activation predicate so BuildSaved(), ActivateDownload(),
// and RequestDownloadInspection() agree strictly on transient, insecure,
// temporary, dangerous, and externally removed downloads.
bool IsDisplayableCompletedDownload(const download::DownloadItem* item) {
  return item && item->GetState() == download::DownloadItem::COMPLETE &&
         !item->IsTemporary() && !item->IsTransient() && !item->IsDangerous() &&
         !item->IsInsecure() && !item->GetFileExternallyRemoved() &&
         !item->GetTargetFilePath().empty();
}

// Self-owning quarantine helper observing DownloadManager so item->Remove()
// and off-thread fallback file deletion complete cleanly even if the user
// closes the Shelf mid-DeleteFile(), while tearing down safely if the profile
// DownloadManager goes down first.
class DetachedDownloadQuarantine : public content::DownloadManager::Observer {
 public:
  static void Start(content::DownloadManager* manager,
                    const std::string& guid,
                    base::FilePath target_path,
                    base::OnceClosure on_done) {
    if (!manager || guid.empty()) {
      return;
    }
    auto* op = new DetachedDownloadQuarantine(
        manager, guid, std::move(target_path), std::move(on_done));
    op->Run();
  }

  DetachedDownloadQuarantine(const DetachedDownloadQuarantine&) = delete;
  DetachedDownloadQuarantine& operator=(const DetachedDownloadQuarantine&) =
      delete;

  void ManagerGoingDown(content::DownloadManager* /*manager*/) override {
    manager_observation_.Reset();
    manager_ = nullptr;
    weak_factory_.InvalidateWeakPtrs();
    delete this;
  }

 private:
  DetachedDownloadQuarantine(content::DownloadManager* manager,
                             std::string guid,
                             base::FilePath target_path,
                             base::OnceClosure on_done)
      : manager_(manager),
        guid_(std::move(guid)),
        target_path_(std::move(target_path)),
        on_done_(std::move(on_done)) {
    manager_observation_.Observe(manager_.get());
  }

  ~DetachedDownloadQuarantine() override = default;

  void Run() {
    download::DownloadItem* item =
        manager_ ? manager_->GetDownloadByGuid(guid_) : nullptr;
    if (!item) {
      Finish();
      return;
    }
    item->DeleteFile(
        base::BindOnce(&DetachedDownloadQuarantine::OnDeleteFileDone,
                       weak_factory_.GetWeakPtr()));
  }

  void OnDeleteFileDone(bool deleted) {
    if (!deleted && !target_path_.empty()) {
      base::ThreadPool::PostTaskAndReplyWithResult(
          FROM_HERE,
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN},
          base::BindOnce(&DeleteDownloadFileOffThread, std::move(target_path_)),
          base::BindOnce(&DetachedDownloadQuarantine::OnFallbackDeleted,
                         weak_factory_.GetWeakPtr()));
      return;
    }
    Finish();
  }

  void OnFallbackDeleted(bool /*deleted*/) { Finish(); }

  void Finish() {
    if (manager_) {
      if (download::DownloadItem* item = manager_->GetDownloadByGuid(guid_)) {
        item->Remove();
      }
    }
    if (on_done_) {
      std::move(on_done_).Run();
    }
    delete this;
  }

  raw_ptr<content::DownloadManager> manager_;
  base::ScopedObservation<content::DownloadManager,
                          content::DownloadManager::Observer>
      manager_observation_{this};
  std::string guid_;
  base::FilePath target_path_;
  base::OnceClosure on_done_;
  base::WeakPtrFactory<DetachedDownloadQuarantine> weak_factory_{this};
};

// The Shelf's edge on the side next to the page: a 1 px line, as drawn, in
// whole pixels: one at 125% and 150%, as the line under the toolbar has. Not a
// border with only one side: at 125% that one also colours a strip along the
// Shelf's foot.
class ShelfEdge : public views::Border {
 public:
  ShelfEdge() { set_color(kColorBoringShelfEdge); }

  // views::Border:
  void Paint(const views::View& view, gfx::Canvas* canvas) override {
    gfx::ScopedCanvas scoped(canvas);
    const float scale = canvas->UndoDeviceScaleFactor();
    gfx::Rect line = gfx::ScaleToEnclosingRect(view.GetLocalBounds(), scale);
    const int width = std::max(1, static_cast<int>(scale));
    if (!base::i18n::IsRTL()) {
      line.set_x(line.right() - width);
    }
    line.set_width(width);
    canvas->FillRect(line, color().ResolveToSkColor(view.GetColorProvider()));
  }
  gfx::Insets GetInsets() const override {
    return base::i18n::IsRTL() ? gfx::Insets::TLBR(0, 1, 0, 0)
                               : gfx::Insets::TLBR(0, 0, 0, 1);
  }
  gfx::Size GetMinimumSize() const override { return gfx::Size(1, 0); }
  void OnViewThemeChanged(views::View* view) override { view->SchedulePaint(); }
};

std::u16string FormatNoteScopeBadge(boring::notes::NoteScope scope) {
  switch (scope) {
    case boring::notes::NoteScope::kPage:
      return u"Page";
    case boring::notes::NoteScope::kOrigin:
      return u"Site";
    case boring::notes::NoteScope::kGeneral:
      return u"General";
  }
  return u"Page";
}

std::string TruncateUtf8Preview(std::string_view text, size_t max_bytes) {
  if (text.size() <= max_bytes) {
    return std::string(text);
  }
  size_t cut = max_bytes;
  while (cut > 0u &&
         (static_cast<unsigned char>(text[cut]) & 0xC0u) == 0x80u) {
    --cut;
  }
  return std::string(text.substr(0u, cut));
}

}  // namespace

BoringShelfView::BoringShelfView(BrowserWindowInterface* browser)
    : browser_(browser),
      notes_store_(browser && browser->GetProfile()
                       ? browser->GetProfile()->IsOffTheRecord()
                       : true) {
  SetBackgroundColor(kColorBoringShelfBackground);
  SetDrawOverflowIndicator(false);
  SetHorizontalScrollBarMode(views::ScrollView::ScrollBarMode::kDisabled);
  // Bounded, so the scroll view sizes its contents to the panel's width and
  // their own height. Unbounded, it leaves them 0 by 0: nothing is drawn and
  // no tile or row can be pressed.
  ClipHeightTo(0, std::numeric_limits<int>::max());
  SetBorder(std::make_unique<ShelfEdge>());
  GetViewAccessibility().SetRole(ax::mojom::Role::kPane);
  GetViewAccessibility().SetName(u"The Shelf");

  Profile* profile = browser_->GetProfile();
  pref_registrar_.Init(profile->GetPrefs());
  auto rebuild = base::BindRepeating(&BoringShelfView::ScheduleRebuild,
                                     base::Unretained(this));
  pref_registrar_.Add(boring::kNewTabShortcutsPref, rebuild);
  pref_registrar_.Add(kShowBookmarksPref, rebuild);
  pref_registrar_.Add(prefs::kVerticalTabsEnabled,
                      base::BindRepeating(&BoringShelfView::OnSideTabsChanged,
                                          base::Unretained(this)));

  tabs_ = browser_->GetTabStripModel();
  tabs_->AddObserver(this);
  last_active_tab_url_ = GetActiveTabUrl();
  LiveShelves()[browser_] = this;
  if (PendingExpand().erase(browser_)) {
    earlier_expanded_ = true;
  }
  if (IsRegular() && !profile->IsOffTheRecord()) {
    // boring: item 16. Earlier tabs changing rebuilds the section.
    earlier_service_ = boring::earlier::EarlierTabsService::Get(profile);
    if (earlier_service_) {
      earlier_service_->AddObserver(this);
    }
    if (ReadingListModel* model =
            ReadingListModelFactory::GetForBrowserContext(profile)) {
      reading_list_.Observe(model);
    }
    if (content::DownloadManager* manager = profile->GetDownloadManager()) {
      downloads_.Observe(manager);
      // Observe pre-existing in-progress and completed downloads so items that
      // began before the Shelf opened still trigger a refresh on completion.
      std::vector<raw_ptr<download::DownloadItem, VectorExperimental>> existing;
      manager->GetAllDownloads(&existing);
      for (download::DownloadItem* item : existing) {
        if (item &&
            (item->GetState() == download::DownloadItem::IN_PROGRESS ||
             item->GetState() == download::DownloadItem::COMPLETE) &&
            !download_items_.IsObservingSource(item)) {
          download_items_.AddObservation(item);
        }
      }
    }
    ScheduleNotesLoad();
  }

  // Persistent root column so the mounted BoringWorkspaceStrip survives section
  // rebuilds without re-registering its TabStripModelObserver on every refresh.
  auto root = Column(kSectionGap);
  root->SetInsideBorderInsets(gfx::Insets::VH(16, 12));
  if (IsRegular() &&
      browser_->GetType() == BrowserWindowInterface::TYPE_NORMAL &&
      boring::workspaces::WorkspaceController::GetForProfile(profile)) {
    auto ws_section = Column(kRowGap);
    ws_section->AddChildView(
        std::make_unique<ShelfSectionHeading>(u"Workspaces", std::u16string()));
    auto ws_strip = std::make_unique<BoringWorkspaceStrip>(browser_);
    ws_strip->SetProperty(views::kMarginsKey, gfx::Insets());
    workspace_strip_ = ws_section->AddChildView(std::move(ws_strip));
    workspace_strip_observation_.Observe(workspace_strip_.get());
    workspace_section_ = root->AddChildView(std::move(ws_section));
    SyncWorkspaceSectionVisibility();
  }
  sections_container_ = root->AddChildView(Column(kSectionGap));
  root_container_ = SetContents(std::move(root));

  Rebuild();
}

BoringShelfView::~BoringShelfView() {
  weak_factory_.InvalidateWeakPtrs();
  ++shelf_io_generation_;
  ClearSectionFieldPointers();
  workspace_strip_observation_.Reset();
  workspace_strip_ = nullptr;
  workspace_section_ = nullptr;
  sections_container_ = nullptr;
  root_container_ = nullptr;

  auto it = LiveShelves().find(browser_);
  if (it != LiveShelves().end() && it->second == this) {
    LiveShelves().erase(it);
  }
  if (earlier_service_) {
    earlier_service_->RemoveObserver(this);
  }
  // TabStripModel takes plain AddObserver, not a ScopedObservation.
  if (tabs_) {
    tabs_->RemoveObserver(this);
  }
}

bool BoringShelfView::IsRegular() const {
  return browser_ && browser_->GetProfile() &&
         browser_->GetProfile()->IsRegularProfile() &&
         !browser_->GetProfile()->IsOffTheRecord();
}

void BoringShelfView::ClearSectionFieldPointers() {
  if (note_title_field_) {
    note_title_field_->set_controller(nullptr);
    note_title_field_ = nullptr;
  }
  if (note_body_field_) {
    note_body_field_->set_controller(nullptr);
    note_body_field_ = nullptr;
  }
  if (workspace_export_dir_field_) {
    workspace_export_dir_field_->set_controller(nullptr);
    workspace_export_dir_field_ = nullptr;
  }
  if (workspace_import_path_field_) {
    workspace_import_path_field_->set_controller(nullptr);
    workspace_import_path_field_ = nullptr;
  }
  if (workspace_import_text_field_) {
    workspace_import_text_field_->set_controller(nullptr);
    workspace_import_text_field_ = nullptr;
  }
}

scoped_refptr<base::SequencedTaskRunner>
BoringShelfView::EnsureIoTaskRunner() {
  if (!io_task_runner_ && base::ThreadPoolInstance::Get()) {
    io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
  }
  return io_task_runner_;
}

GURL BoringShelfView::GetActiveTabUrl() const {
  if (!tabs_) {
    return GURL();
  }
  content::WebContents* contents = tabs_->GetActiveWebContents();
  if (!contents) {
    return GURL();
  }
  return contents->GetLastCommittedURL();
}

std::u16string BoringShelfView::GetActiveTabTitle() const {
  if (!tabs_) {
    return std::u16string();
  }
  content::WebContents* contents = tabs_->GetActiveWebContents();
  if (!contents) {
    return std::u16string();
  }
  return contents->GetTitle();
}

void BoringShelfView::AddedToWidget() {
  views::ScrollView::AddedToWidget();
  if (views::Widget* widget = GetWidget()) {
    paint_as_active_subscription_ = widget->RegisterPaintAsActiveChangedCallback(
        base::BindRepeating(&BoringShelfView::SchedulePaint,
                            base::Unretained(this)));
  }
  UpdateShelfBackground();
  ScheduleRebuild();
}

void BoringShelfView::OnThemeChanged() {
  views::ScrollView::OnThemeChanged();
  UpdateShelfBackground();
}

void BoringShelfView::OnPaintBackground(gfx::Canvas* canvas) {
  const views::Widget* widget = GetWidget();
  if (boring_ui::HasWidgetGlassGradient(widget)) {
    const bool active_window = widget ? widget->ShouldPaintAsActive() : true;
    if (boring_ui::PaintGlassGradient(canvas, this, GetLocalBounds(),
                                      GetColorProvider(),
                                      /*is_toolbar_or_active_tab=*/false,
                                      active_window)) {
      return;
    }
  }
  if (boring_ui::ShouldUseBoringGlass(widget)) {
    if (const ui::ColorProvider* colors = GetColorProvider()) {
      canvas->FillRect(GetLocalBounds(), boring_ui::GlassShelfColor(colors));
    }
    return;
  }
  views::ScrollView::OnPaintBackground(canvas);
}

void BoringShelfView::UpdateShelfBackground() {
  const views::Widget* widget = GetWidget();
  if (boring_ui::ShouldUseBoringGlass(widget) ||
      boring_ui::HasWidgetGlassGradient(widget)) {
    SetBackgroundColor(std::nullopt);
  } else {
    SetBackgroundColor(kColorBoringShelfBackground);
  }
  SchedulePaint();
}

void BoringShelfView::VisibilityChanged(views::View* starting_from,
                                        bool is_visible) {
  views::ScrollView::VisibilityChanged(starting_from, is_visible);
  // A cached view comes back when the panel opens: refresh what could have
  // changed while it was away (closed groups, bookmarks).
  if (is_visible) {
    ScheduleRebuild();
  }
}

void BoringShelfView::OnViewVisibilityChanged(views::View* observed_view,
                                              views::View* /*starting_view*/,
                                              bool /*visible*/) {
  if (observed_view == workspace_strip_) {
    SyncWorkspaceSectionVisibility();
  }
}

void BoringShelfView::OnViewIsDeleting(views::View* observed_view) {
  if (observed_view == workspace_strip_) {
    workspace_strip_observation_.Reset();
    workspace_strip_ = nullptr;
  }
}

void BoringShelfView::ContentsChanged(views::Textfield* sender,
                                      const std::u16string& new_contents) {
  if (sender == note_title_field_) {
    draft_note_title_ = new_contents;
  } else if (sender == note_body_field_) {
    draft_note_body_ = new_contents;
  } else if (sender == workspace_export_dir_field_) {
    workspace_export_dir_input_ = new_contents;
  } else if (sender == workspace_import_path_field_) {
    workspace_import_path_input_ = new_contents;
  } else if (sender == workspace_import_text_field_) {
    workspace_import_text_input_ = new_contents;
  }
}

void BoringShelfView::OnTabStripModelChanged(
    TabStripModel* tab_strip_model,
    const TabStripModelChange& change,
    const TabStripSelectionChange& selection) {
  last_active_tab_url_ = GetActiveTabUrl();
  ScheduleRebuild();
}

void BoringShelfView::OnTabChangedAt(tabs::TabInterface* /*tab*/,
                                     TabChangeType change_type) {
  if (change_type == TabChangeType::kLoadingOnly) {
    return;
  }
  const GURL active_url = GetActiveTabUrl();
  if (active_url != last_active_tab_url_) {
    last_active_tab_url_ = active_url;
    ScheduleRebuild();
  }
}

void BoringShelfView::OnTabGroupChanged(const TabGroupChange& change) {
  ScheduleRebuild();
}

void BoringShelfView::OnTabStripModelDestroyed(TabStripModel* tab_strip_model) {
  // Tear down the mounted BoringWorkspaceStrip before the TabStripModel dies so
  // its destructor removes its TabStripModelObserver cleanly without dangling.
  ++download_inspection_generation_;
  ++shelf_io_generation_;
  download_inspections_in_flight_.clear();
  DetachWorkspaceSection();
  // The window is going away; the model goes first.
  if (tabs_ == tab_strip_model) {
    tabs_->RemoveObserver(this);
    tabs_ = nullptr;
  }
}

void BoringShelfView::ReadingListModelLoaded(const ReadingListModel* model) {
  ScheduleRebuild();
}

void BoringShelfView::ReadingListDidAddEntry(
    const ReadingListModel* model,
    const GURL& url,
    reading_list::EntrySource source) {
  ScheduleRebuild();
}

void BoringShelfView::ReadingListDidRemoveEntry(const ReadingListModel* model,
                                                const GURL& url) {
  ScheduleRebuild();
}

void BoringShelfView::ReadingListDidUpdateEntry(const ReadingListModel* model,
                                                const GURL& url) {
  ScheduleRebuild();
}

void BoringShelfView::ReadingListDidApplyChanges(ReadingListModel* model) {
  ScheduleRebuild();
}

void BoringShelfView::OnDownloadCreated(content::DownloadManager* manager,
                                        download::DownloadItem* item) {
  download_items_.AddObservation(item);
  ScheduleRebuild();
}

void BoringShelfView::ManagerGoingDown(content::DownloadManager* manager) {
  ++download_inspection_generation_;
  download_snapshots_.clear();
  download_inspections_in_flight_.clear();
  inspected_download_guid_.clear();
  copied_sha256_guid_.clear();
  download_items_.RemoveAllObservations();
  downloads_.Reset();
}

void BoringShelfView::OnDownloadUpdated(download::DownloadItem* download) {
  if (download->GetState() == download::DownloadItem::COMPLETE ||
      download->GetFileExternallyRemoved()) {
    const std::string& guid = download->GetGuid();
    download_snapshots_.erase(guid);
    download_inspections_in_flight_.erase(guid);
    ScheduleRebuild();
  }
}

void BoringShelfView::OnDownloadDestroyed(download::DownloadItem* download) {
  const std::string guid = download->GetGuid();
  download_snapshots_.erase(guid);
  download_inspections_in_flight_.erase(guid);
  if (inspected_download_guid_ == guid) {
    inspected_download_guid_.clear();
  }
  if (copied_sha256_guid_ == guid) {
    copied_sha256_guid_.clear();
  }
  if (download_items_.IsObservingSource(download)) {
    download_items_.RemoveObservation(download);
  }
  ScheduleRebuild();
}

void BoringShelfView::ScheduleRebuild() {
  if (rebuild_pending_) {
    return;
  }
  rebuild_pending_ = true;
  // After the current task: a press on a row rebuilds the rows, so the
  // rebuild must not run inside the row's own click.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
                     [](base::WeakPtr<BoringShelfView> view) {
                       if (view) {
                         view->Rebuild();
                       }
                     },
                     weak_factory_.GetWeakPtr()));
}

void BoringShelfView::OnSideTabsChanged() {
  if (!browser_->GetProfile()->GetPrefs()->GetBoolean(
          prefs::kVerticalTabsEnabled)) {
    return;
  }
  // After the current task: closing the panel can delete this view.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
                     [](base::WeakPtr<BoringShelfView> view) {
                       if (view) {
                         CloseShelf(view->browser_);
                       }
                     },
                     weak_factory_.GetWeakPtr()));
}

void BoringShelfView::Rebuild() {
  rebuild_pending_ = false;
  if (!sections_container_ || !tabs_) {
    return;
  }
  ClearSectionFieldPointers();
  sections_container_->RemoveAllChildViews();
  std::unique_ptr<views::View> sections[] = {
      BuildPinned(),   BuildGroups(),           BuildReadingList(),
      BuildNotes(),    BuildWorkspaceTransfer(), BuildEarlier(),
      BuildSaved()};
  for (auto& section : sections) {
    if (section) {
      sections_container_->AddChildView(std::move(section));
    }
  }
  SyncWorkspaceSectionVisibility();
  if (root_container_) {
    root_container_->InvalidateLayout();
  }
  InvalidateLayout();
}

void BoringShelfView::SyncWorkspaceSectionVisibility() {
  if (!workspace_section_) {
    return;
  }
  const bool show = workspace_strip_ && workspace_strip_->GetVisible();
  if (workspace_section_->GetVisible() != show) {
    workspace_section_->SetVisible(show);
    if (root_container_) {
      root_container_->InvalidateLayout();
    }
    InvalidateLayout();
  }
}

void BoringShelfView::DetachWorkspaceSection() {
  workspace_strip_observation_.Reset();
  workspace_strip_ = nullptr;
  if (workspace_section_ && root_container_) {
    views::View* section = workspace_section_.get();
    workspace_section_ = nullptr;
    root_container_->RemoveChildViewT(section);
  } else {
    workspace_section_ = nullptr;
  }
}

std::unique_ptr<views::View> BoringShelfView::BuildPinned() {
  const std::vector<ShelfItem> items = PinnedItems(browser_->GetProfile());
  if (items.empty()) {
    return nullptr;
  }
  auto column = Column(4);  // The heading's own 4 makes the drawn 8.
  column->AddChildView(std::make_unique<ShelfSectionHeading>(u"Pinned",
                                                             std::u16string()));
  auto grid = std::make_unique<views::TableLayoutView>();
  for (int i = 0; i < kTileColumns; ++i) {
    if (i > 0) {
      grid->AddPaddingColumn(views::TableLayout::kFixedSize, kTileGap);
    }
    grid->AddColumn(views::LayoutAlignment::kStretch,
                    views::LayoutAlignment::kStretch, 1.0f,
                    views::TableLayout::ColumnSize::kFixed, 0, 0);
  }
  for (size_t i = 0; i < items.size(); ++i) {
    if (i % kTileColumns == 0) {
      if (i > 0) {
        grid->AddPaddingRow(views::TableLayout::kFixedSize, kTileGap);
      }
      grid->AddRows(1, views::TableLayout::kFixedSize, ShelfTile::kHeight);
    }
    grid->AddChildView(std::make_unique<ShelfTile>(
        base::BindRepeating(&BoringShelfView::ActivateItem,
                            base::Unretained(this), items[i]),
        items[i].mark, items[i].title));
  }
  column->AddChildView(std::move(grid));
  return column;
}

std::unique_ptr<views::View> BoringShelfView::BuildGroups() {
  if (!tabs_) {
    return nullptr;
  }
  std::vector<std::unique_ptr<views::View>> rows;
  TabStripModel* strip = tabs_;
  TabGroupModel* groups = strip->group_model();
  std::vector<base::Uuid> open_saved;
  if (groups) {
    tab_groups::TabGroupSyncService* service =
        IsRegular() ? tab_groups::TabGroupSyncServiceFactory::GetForProfile(
                          browser_->GetProfile())
                    : nullptr;
    for (const tab_groups::TabGroupId& id : groups->ListTabGroups()) {
      const TabGroup* group = groups->GetTabGroup(id);
      if (!group) {
        continue;
      }
      const gfx::Range tabs = group->ListTabs();
      std::u16string title =
          ShelfTitle(group->visual_data()->title(), GURL());
      if (title.empty()) {
        title = u"Group";
      }
      rows.push_back(std::make_unique<ShelfRow>(
          base::BindRepeating(&BoringShelfView::ActivateOpenGroup,
                              base::Unretained(this),
                              static_cast<int>(tabs.start())),
          kBoringFolderIcon, title, TabCountText(tabs.length())));
      if (service) {
        if (auto saved = service->GetGroup(id)) {
          open_saved.push_back(saved->saved_guid());
        }
      }
    }
  }
  // Closed groups that are saved on this device.
  if (IsRegular()) {
    if (tab_groups::TabGroupSyncService* service =
            tab_groups::TabGroupSyncServiceFactory::GetForProfile(
                browser_->GetProfile())) {
      for (const tab_groups::SavedTabGroup& saved : service->GetAllGroups()) {
        if (saved.local_group_id().has_value() ||
            saved.is_shared_tab_group() ||
            std::ranges::contains(open_saved, saved.saved_guid())) {
          continue;
        }
        std::u16string title = ShelfTitle(saved.title(), GURL());
        if (title.empty()) {
          title = u"Group";
        }
        rows.push_back(std::make_unique<ShelfRow>(
            base::BindRepeating(&BoringShelfView::ActivateSavedGroup,
                                base::Unretained(this),
                                saved.saved_guid().AsLowercaseString()),
            kBoringFolderIcon, title, TabCountText(saved.saved_tabs().size())));
      }
    }
  }
  return Section(u"Groups", std::u16string(), std::move(rows));
}

std::unique_ptr<views::View> BoringShelfView::BuildReadingList() {
  if (!IsRegular()) {
    return nullptr;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return nullptr;
  }
  ReadingListModel* reading =
      ReadingListModelFactory::GetForBrowserContext(profile);
  if (!reading || !reading->loaded()) {
    return nullptr;
  }

  std::vector<ReadingListRowEntry> unread_entries;
  std::vector<ReadingListRowEntry> read_entries;
  for (const GURL& url : reading->GetKeys()) {
    if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
      continue;
    }
    scoped_refptr<const ReadingListEntry> entry = reading->GetEntryByURL(url);
    if (!entry) {
      continue;
    }
    ReadingListRowEntry row;
    row.url = url;
    row.title = ShelfTitle(base::UTF8ToUTF16(entry->Title()), url);
    row.is_read = entry->IsRead();
    row.update_time = entry->UpdateTime();
    if (row.is_read) {
      read_entries.push_back(std::move(row));
    } else {
      unread_entries.push_back(std::move(row));
    }
  }

  auto sort_newest = [](const ReadingListRowEntry& a,
                        const ReadingListRowEntry& b) {
    return a.update_time > b.update_time;
  };
  std::stable_sort(unread_entries.begin(), unread_entries.end(), sort_newest);
  std::stable_sort(read_entries.begin(), read_entries.end(), sort_newest);

  const GURL active_url = GetActiveTabUrl();
  const bool active_supported = active_url.is_valid() &&
                                active_url.SchemeIsHTTPOrHTTPS() &&
                                reading->IsUrlSupported(active_url);
  const bool active_already_saved =
      active_supported && reading->GetEntryByURL(active_url) != nullptr;

  if (unread_entries.empty() && read_entries.empty() && !active_supported) {
    return nullptr;
  }

  std::vector<std::unique_ptr<views::View>> rows;

  // Action bar: 1-click "Save current tab" (HTTP(S)-only, !is_otr) + Show read
  // toggle when read entries exist.
  auto controls = Row(6);
  auto save_btn = MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::SaveCurrentTabToReadingList,
                          weak_factory_.GetWeakPtr()),
      active_already_saved ? u"Saved" : u"Save current tab",
      u"Save the active web page to your Reading list");
  save_btn->SetEnabled(active_supported && !active_already_saved);
  controls->AddChildView(std::move(save_btn));

  if (!read_entries.empty()) {
    controls->AddChildView(MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::ToggleShowReadReadingList,
                            weak_factory_.GetWeakPtr()),
        show_read_reading_list_
            ? u"Hide read"
            : u"Read (" + base::NumberToString16(read_entries.size()) + u")",
        u"Show or hide entries already marked read"));
  }
  rows.push_back(std::move(controls));

  std::vector<const ReadingListRowEntry*> display;
  display.reserve(unread_entries.size() +
                  (show_read_reading_list_ ? read_entries.size() : 0u));
  for (const ReadingListRowEntry& e : unread_entries) {
    display.push_back(&e);
  }
  if (show_read_reading_list_) {
    for (const ReadingListRowEntry& e : read_entries) {
      display.push_back(&e);
    }
  }

  const size_t limit = std::min<size_t>(display.size(), kMaxReadingListRows);
  for (size_t i = 0u; i < limit; ++i) {
    const ReadingListRowEntry& entry = *display[i];
    auto item_box = Column(2);
    ShelfItem shelf_item;
    shelf_item.title = entry.title;
    shelf_item.meta = entry.is_read ? u"Read" : u"Read later";
    shelf_item.icon = &kBoringEyeIcon;
    shelf_item.url = entry.url;
    shelf_item.kind = ShelfKind::kReadingList;

    item_box->AddChildView(std::make_unique<ShelfRow>(
        base::BindRepeating(&BoringShelfView::ActivateItem,
                            weak_factory_.GetWeakPtr(), shelf_item),
        kBoringEyeIcon, shelf_item.title, shelf_item.meta));

    auto actions = Row(4);
    actions->SetInsideBorderInsets(gfx::Insets::TLBR(0, 22, 4, 0));
    auto toggle_btn = MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::ToggleReadingListReadStatus,
                            weak_factory_.GetWeakPtr(), entry.url,
                            !entry.is_read),
        entry.is_read ? u"Mark unread" : u"Mark read",
        entry.is_read ? u"Mark entry as unread" : u"Mark entry as read");
    toggle_btn->GetViewAccessibility().SetName(
        (entry.is_read ? u"Mark unread: " : u"Mark read: ") + entry.title);
    actions->AddChildView(std::move(toggle_btn));

    auto remove_btn = MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::RemoveReadingListEntry,
                            weak_factory_.GetWeakPtr(), entry.url),
        u"Remove", u"Remove entry from Reading list");
    remove_btn->GetViewAccessibility().SetName(u"Remove from Reading list: " +
                                               entry.title);
    actions->AddChildView(std::move(remove_btn));

    item_box->AddChildView(std::move(actions));
    rows.push_back(std::move(item_box));
  }

  const std::u16string heading_note =
      unread_entries.empty()
          ? u"Read later"
          : base::NumberToString16(unread_entries.size()) + u" unread";
  return Section(u"Reading list", heading_note, std::move(rows));
}

std::unique_ptr<views::View> BoringShelfView::BuildNotes() {
  if (!IsRegular()) {
    return nullptr;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return nullptr;
  }

  std::vector<std::unique_ptr<views::View>> rows;
  const GURL active_url = GetActiveTabUrl();
  const bool has_web_tab =
      active_url.is_valid() && active_url.SchemeIsHTTPOrHTTPS();
  const boring::notes::CanonicalNoteUrl canon =
      has_web_tab ? boring::notes::CanonicalizeNoteUrl(active_url.spec())
                  : boring::notes::CanonicalNoteUrl();

  std::u16string context_note = u"General";
  if (canon.ok) {
    context_note = url_formatter::FormatUrlForSecurityDisplay(
        active_url, url_formatter::SchemeDisplay::OMIT_HTTP_AND_HTTPS);
  }

  auto card = Column(6);
  card->SetInsideBorderInsets(gfx::Insets::VH(8, 10));
  card->SetBackground(views::CreateRoundedRectBackground(
      kColorBoringShelfTile, kInspectorCardRadius));
  card->SetBorder(views::CreateRoundedRectBorder(1, kInspectorCardRadius,
                                                 kColorBoringShelfTileRing));

  if (!notes_loaded_) {
    card->AddChildView(MakeQuietLabel(u"Loading notes..."));
    rows.push_back(std::move(card));
    return Section(u"Notes", context_note, std::move(rows));
  }

  const bool read_only = !notes_can_overwrite_disk_;
  if (read_only) {
    const std::u16string ro_msg =
        notes_status_text_.empty()
            ? u"Notes are read-only until the existing notes file is readable."
            : notes_status_text_;
    card->AddChildView(MakeQuietLabel(ro_msg, 11, gfx::Font::Weight::SEMIBOLD,
                                      kColorBoringShelfText));
  }

  // Scope selector (Page / Site / General). When editing an existing linked
  // note, preserve its own target eligibility even on a non-HTTP(S) tab.
  const std::optional<boring::notes::NoteEntry> editing_note =
      !draft_note_id_.empty() ? notes_store_.FindNoteById(draft_note_id_)
                              : std::nullopt;
  const bool can_target_page =
      canon.ok || (editing_note.has_value() && !editing_note->url.empty());
  const bool can_target_origin =
      canon.ok || (editing_note.has_value() &&
                   (!editing_note->origin.empty() ||
                    !editing_note->url.empty()));

  boring::notes::NoteScope effective_scope = draft_note_scope_;
  if (effective_scope == boring::notes::NoteScope::kPage && !can_target_page) {
    effective_scope = can_target_origin ? boring::notes::NoteScope::kOrigin
                                        : boring::notes::NoteScope::kGeneral;
  } else if (effective_scope == boring::notes::NoteScope::kOrigin &&
             !can_target_origin) {
    effective_scope = boring::notes::NoteScope::kGeneral;
  }

  auto scope_row = Row(4);
  auto add_scope_btn = [&](boring::notes::NoteScope scope,
                           const std::u16string& label, bool enabled) {
    auto btn = MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::SetDraftNoteScope,
                            weak_factory_.GetWeakPtr(), scope),
        label, u"Choose whether this note links to this page, site, or general",
        effective_scope == scope ? ui::ButtonStyle::kProminent
                                 : ui::ButtonStyle::kTonal);
    btn->SetEnabled(enabled && !read_only);
    scope_row->AddChildView(std::move(btn));
  };
  add_scope_btn(boring::notes::NoteScope::kPage, u"Page", can_target_page);
  add_scope_btn(boring::notes::NoteScope::kOrigin, u"Site", can_target_origin);
  add_scope_btn(boring::notes::NoteScope::kGeneral, u"General", true);
  card->AddChildView(std::move(scope_row));

  // Title input (plain Views Textfield).
  auto title_field = std::make_unique<views::Textfield>();
  title_field->SetPlaceholderText(u"Note title");
  title_field->GetViewAccessibility().SetName(u"Note title");
  title_field->SetText(draft_note_title_);
  title_field->SetReadOnly(read_only);
  title_field->set_controller(this);
  note_title_field_ = card->AddChildView(std::move(title_field));

  // Markdown body editor (plain Views Textarea, zero HTML rendering).
  auto body_field = std::make_unique<views::Textarea>();
  body_field->SetPlaceholderText(u"Write Markdown notes for this page...");
  body_field->GetViewAccessibility().SetName(u"Note body");
  body_field->SetText(draft_note_body_);
  body_field->SetReadOnly(read_only);
  body_field->SetPreferredSize(gfx::Size(0, 72));
  body_field->set_controller(this);
  note_body_field_ = card->AddChildView(std::move(body_field));

  auto editor_actions = Row(4);
  auto save_note_btn = MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::SaveActiveNote,
                          weak_factory_.GetWeakPtr()),
      draft_note_id_.empty() ? u"Save note" : u"Update note",
      u"Save note locally to your profile");
  save_note_btn->SetEnabled(!read_only);
  editor_actions->AddChildView(std::move(save_note_btn));

  auto new_note_btn = MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::StartNewNoteDraft,
                          weak_factory_.GetWeakPtr()),
      u"New", u"Clear editor for a new note");
  new_note_btn->SetEnabled(!read_only);
  editor_actions->AddChildView(std::move(new_note_btn));

  editor_actions->AddChildView(MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::ToggleShowAllNotes,
                          weak_factory_.GetWeakPtr()),
      show_all_notes_ ? u"Page only" : u"All notes",
      u"Toggle between notes for this page and all saved notes"));
  card->AddChildView(std::move(editor_actions));

  if (!read_only && !notes_status_text_.empty()) {
    card->AddChildView(MakeQuietLabel(notes_status_text_));
  }
  rows.push_back(std::move(card));

  // Existing notes matching this page/origin, or all notes.
  std::vector<boring::notes::NoteEntry> listed;
  if (show_all_notes_ || !canon.ok) {
    listed = notes_store_.ListAllNotes(/*general_only=*/false);
  } else {
    listed = notes_store_.FindNotesForUrl(
        active_url.spec(), boring::notes::UrlMatchMode::kPageAndOriginNotes);
  }

  const size_t max_rows = std::min<size_t>(listed.size(), kMaxVisibleNotes);
  for (size_t i = 0u; i < max_rows; ++i) {
    const boring::notes::NoteEntry& note = listed[i];
    std::u16string display_title = base::UTF8ToUTF16(note.title);
    if (display_title.empty()) {
      display_title = base::UTF8ToUTF16(TruncateUtf8Preview(note.body, 48u));
    }
    display_title = ShelfTitle(display_title, GURL());

    auto note_row_box = Column(2);
    note_row_box->AddChildView(std::make_unique<ShelfRow>(
        base::BindRepeating(&BoringShelfView::SelectNoteForEditing,
                            weak_factory_.GetWeakPtr(), note.id),
        kBoringDocIcon, display_title, FormatNoteScopeBadge(note.scope)));

    if (!read_only) {
      auto note_btns = Row(4);
      note_btns->SetInsideBorderInsets(gfx::Insets::TLBR(0, 22, 4, 0));
      auto edit_btn = MakeCompactInspectorButton(
          base::BindRepeating(&BoringShelfView::SelectNoteForEditing,
                              weak_factory_.GetWeakPtr(), note.id),
          u"Edit", u"Load this note into the editor");
      note_btns->AddChildView(std::move(edit_btn));

      auto del_btn = MakeCompactInspectorButton(
          base::BindRepeating(&BoringShelfView::DeleteNoteById,
                              weak_factory_.GetWeakPtr(), note.id),
          u"Delete", u"Delete this note");
      del_btn->GetViewAccessibility().SetName(u"Delete note: " + display_title);
      note_btns->AddChildView(std::move(del_btn));
      note_row_box->AddChildView(std::move(note_btns));
    }
    rows.push_back(std::move(note_row_box));
  }

  return Section(u"Notes", context_note, std::move(rows));
}

std::unique_ptr<views::View> BoringShelfView::BuildWorkspaceTransfer() {
  if (!IsRegular()) {
    return nullptr;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return nullptr;
  }
  if (!boring::workspaces::WorkspaceController::GetForProfile(profile)) {
    return nullptr;
  }

  std::vector<std::unique_ptr<views::View>> rows;
  auto card = Column(6);
  card->SetInsideBorderInsets(gfx::Insets::VH(8, 10));
  card->SetBackground(views::CreateRoundedRectBackground(
      kColorBoringShelfTile, kInspectorCardRadius));
  card->SetBorder(views::CreateRoundedRectBorder(1, kInspectorCardRadius,
                                                 kColorBoringShelfTileRing));

  auto export_btns = Row(4);
  export_btns->AddChildView(MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::ExportWorkspacesAction,
                          weak_factory_.GetWeakPtr(),
                          boring::workspaces::WorkspaceExportFormat::kMarkdown),
      u"Export MD", u"Export workspaces to Markdown in Downloads"));
  export_btns->AddChildView(MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::ExportWorkspacesAction,
                          weak_factory_.GetWeakPtr(),
                          boring::workspaces::WorkspaceExportFormat::kHtml),
      u"Export HTML",
      u"Export workspaces to Netscape Bookmark HTML in Downloads"));
  export_btns->AddChildView(MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::ExportWorkspacesAction,
                          weak_factory_.GetWeakPtr(),
                          boring::workspaces::WorkspaceExportFormat::kJson),
      u"Export JSON", u"Export workspaces to versioned JSON in Downloads"));
  card->AddChildView(std::move(export_btns));

  auto transfer_row = Row(4);
  transfer_row->AddChildView(MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::ToggleWorkspaceImportPanel,
                          weak_factory_.GetWeakPtr()),
      workspace_import_expanded_ ? u"Hide import" : u"Import workspace",
      u"Import workspaces from JSON, HTML, or Markdown"));
  card->AddChildView(std::move(transfer_row));

  if (workspace_import_expanded_) {
    auto export_dir_field = std::make_unique<views::Textfield>();
    export_dir_field->SetPlaceholderText(
        u"Optional export folder (defaults to Downloads)");
    export_dir_field->GetViewAccessibility().SetName(
        u"Workspace export folder");
    export_dir_field->SetText(workspace_export_dir_input_);
    export_dir_field->set_controller(this);
    workspace_export_dir_field_ =
        card->AddChildView(std::move(export_dir_field));

    auto path_row = Row(4);
    auto path_field = std::make_unique<views::Textfield>();
    path_field->SetPlaceholderText(u"File path (.json, .html, .md)");
    path_field->GetViewAccessibility().SetName(u"Workspace import file path");
    path_field->SetText(workspace_import_path_input_);
    path_field->set_controller(this);
    workspace_import_path_field_ =
        path_row->AddChildView(std::move(path_field));
    path_row->SetFlexForView(workspace_import_path_field_, 1);
    path_row->AddChildView(MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::ImportWorkspacesFromFileAction,
                            weak_factory_.GetWeakPtr()),
        u"Load file", u"Read and import a workspace file off the UI thread"));
    card->AddChildView(std::move(path_row));

    auto paste_field = std::make_unique<views::Textarea>();
    paste_field->SetPlaceholderText(
        u"Or paste Markdown, Netscape HTML, or JSON here...");
    paste_field->GetViewAccessibility().SetName(u"Workspace import text");
    paste_field->SetText(workspace_import_text_input_);
    paste_field->SetPreferredSize(gfx::Size(0, 64));
    paste_field->set_controller(this);
    workspace_import_text_field_ = card->AddChildView(std::move(paste_field));

    card->AddChildView(MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::ImportWorkspacesFromTextAction,
                            weak_factory_.GetWeakPtr()),
        u"Import pasted", u"Parse and import pasted workspace data"));
  }

  if (!workspace_transfer_status_.empty()) {
    card->AddChildView(MakeQuietLabel(workspace_transfer_status_));
  }

  rows.push_back(std::move(card));
  return Section(u"Workspace export", std::u16string(), std::move(rows));
}

std::unique_ptr<views::View> BoringShelfView::BuildEarlier() {
  if (!IsRegular()) {
    return nullptr;
  }
  const EarlierState state = GetEarlierState(browser_->GetProfile());
  if (!state.enabled && state.newest.empty()) {
    return nullptr;
  }
  std::vector<std::unique_ptr<views::View>> rows;
  const size_t shown = earlier_expanded_
                           ? state.newest.size()
                           : std::min<size_t>(2, state.newest.size());
  for (size_t i = 0; i < shown; ++i) {
    const ShelfItem& item = state.newest[i];
    rows.push_back(std::make_unique<ShelfRow>(
        base::BindRepeating(&BoringShelfView::ActivateItem,
                            base::Unretained(this), item),
        item.icon ? *item.icon : kBoringDocIcon, item.title, item.meta));
  }
  if (!earlier_expanded_ && state.total > shown) {
    rows.push_back(std::make_unique<ShelfRow>(
        base::BindRepeating(&BoringShelfView::ShowAllEarlier,
                            base::Unretained(this)),
        kBoringClockIcon, ShowAllText(state.total), std::u16string()));
  }
  if (rows.empty()) {
    // Earlier is on but holds nothing yet: say so in one quiet row-less
    // heading is not drawn; the section simply waits.
    return nullptr;
  }
  return Section(u"Earlier", u"kept 30 days", std::move(rows));
}

std::unique_ptr<views::View> BoringShelfView::BuildSaved() {
  if (!IsRegular()) {
    return nullptr;
  }
  Profile* profile = browser_->GetProfile();
  const base::Time now = base::Time::Now();
  std::vector<SavedRow> saved;

  // Bookmarks, when the Bookmarks setting includes the Shelf.
  // (Reading List entries now have their own dedicated section above.)
  if (profile->GetPrefs()->GetBoolean(kShowBookmarksPref)) {
    if (bookmarks::BookmarkModel* model =
            BookmarkModelFactory::GetForBrowserContext(profile);
        model && model->loaded()) {
      for (const auto& node : model->bookmark_bar_node()->children()) {
        if (!node->is_url() || !node->url().SchemeIsHTTPOrHTTPS()) {
          continue;
        }
        ShelfItem item;
        item.title = ShelfTitle(node->GetTitle(), node->url());
        item.icon = &kBoringBookIcon;
        item.url = node->url();
        item.kind = ShelfKind::kBookmark;
        saved.push_back({node->date_added(), std::move(item)});
      }
    }
  }

  // Downloads that finished.
  if (content::DownloadManager* manager = profile->GetDownloadManager()) {
    std::vector<raw_ptr<download::DownloadItem, VectorExperimental>> all;
    manager->GetAllDownloads(&all);
    for (download::DownloadItem* download : all) {
      if (!download) {
        continue;
      }
      if (download->GetState() == download::DownloadItem::IN_PROGRESS) {
        if (!download_items_.IsObservingSource(download)) {
          download_items_.AddObservation(download);
        }
        continue;
      }
      if (!IsDisplayableCompletedDownload(download)) {
        continue;
      }
      if (!download_items_.IsObservingSource(download)) {
        download_items_.AddObservation(download);
      }
      ShelfItem item;
      item.title = ShelfTitle(
          download->GetTargetFilePath().BaseName().AsUTF16Unsafe(), GURL());
      item.meta = AgeText(now, download->GetEndTime());
      item.icon = &kBoringDownIcon;
      item.kind = ShelfKind::kDownload;
      item.id = download->GetGuid();
      saved.push_back({download->GetEndTime(), std::move(item)});
    }
  }

  std::stable_sort(saved.begin(), saved.end(),
                   [](const SavedRow& a, const SavedRow& b) {
                     return a.when > b.when;
                   });
  std::vector<std::unique_ptr<views::View>> rows;
  for (size_t i = 0; i < saved.size() && i < kMaxSaved; ++i) {
    const ShelfItem& item = saved[i].item;
    if (item.kind == ShelfKind::kDownload) {
      auto container = Column(4);
      auto line = std::make_unique<views::BoxLayoutView>();
      line->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
      line->SetCrossAxisAlignment(
          views::BoxLayout::CrossAxisAlignment::kCenter);
      line->SetBetweenChildSpacing(4);

      auto* dl_row = line->AddChildView(std::make_unique<ShelfRow>(
          base::BindRepeating(&BoringShelfView::ActivateDownload,
                              weak_factory_.GetWeakPtr(), item.id),
          *item.icon, item.title, item.meta));
      line->SetFlexForView(dl_row, 1);

      const bool is_expanded = (inspected_download_guid_ == item.id);
      auto inspect_btn = MakeCompactInspectorButton(
          base::BindRepeating(&BoringShelfView::ToggleDownloadInspector,
                              weak_factory_.GetWeakPtr(), item.id),
          is_expanded ? u"Hide" : u"Safety",
          u"Inspect SHA-256, Mark-of-the-Web, and safety findings");
      inspect_btn->GetViewAccessibility().SetName(
          (is_expanded ? u"Hide safety inspector for "
                       : u"Inspect safety for ") +
          item.title);
      line->AddChildView(std::move(inspect_btn));
      container->AddChildView(std::move(line));

      if (is_expanded) {
        container->AddChildView(BuildDownloadInspectorCard(item.id));
      }
      rows.push_back(std::move(container));
    } else {
      rows.push_back(std::make_unique<ShelfRow>(
          base::BindRepeating(&BoringShelfView::ActivateItem,
                              weak_factory_.GetWeakPtr(), item),
          *item.icon, item.title, item.meta));
    }
  }
  return Section(u"Saved and downloaded", std::u16string(), std::move(rows));
}

void BoringShelfView::OpenUrl(const GURL& url, bool switch_to_open_tab) {
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  TabStripModel* strip = browser_->GetTabStripModel();
  if (switch_to_open_tab) {
    // The same site already open here: go to it instead of opening another.
    for (int i = 0; i < strip->count(); ++i) {
      content::WebContents* contents = strip->GetWebContentsAt(i);
      if (contents && contents->GetLastCommittedURL() == url) {
        strip->ActivateTabAt(i);
        return;
      }
    }
  }
  NavigateParams params(browser_, url, ui::PAGE_TRANSITION_AUTO_BOOKMARK);
  params.disposition = WindowOpenDisposition::kNewForegroundTab;
  Navigate(&params);
}

void BoringShelfView::ActivateItem(const ShelfItem& item) {
  if (item.kind == ShelfKind::kEarlier) {
    // A tab that was moved to Earlier comes back as a tab at the end of this
    // window's strip. The address was checked when the list was read.
    if (earlier_service_) {
      earlier_service_->Reopen(item.id, browser_);
    }
    return;
  }
  OpenUrl(item.url, item.kind == ShelfKind::kPinned);
}

void BoringShelfView::ActivateOpenGroup(int first_tab_index) {
  TabStripModel* strip = browser_->GetTabStripModel();
  if (first_tab_index >= 0 && first_tab_index < strip->count()) {
    strip->ActivateTabAt(first_tab_index);
  }
}

void BoringShelfView::ActivateSavedGroup(const std::string& guid) {
  base::Uuid id = base::Uuid::ParseLowercase(guid);
  if (!id.is_valid()) {
    return;
  }
  tab_groups::SavedTabGroupUtils::OpenSavedTabGroup(
      browser_, id, tab_groups::OpeningSource::kOpenedFromRevisitUi);
}

void BoringShelfView::ActivateDownload(const std::string& guid) {
  content::DownloadManager* manager =
      browser_->GetProfile()->GetDownloadManager();
  if (!manager) {
    return;
  }
  download::DownloadItem* item = manager->GetDownloadByGuid(guid);
  // The row was built earlier: check again at the press that the download
  // is still there, finished, and not marked dangerous, insecure or removed
  // since. Otherwise the press does nothing.
  if (!IsDisplayableCompletedDownload(item)) {
    return;
  }
  item->OpenDownload();
}

void BoringShelfView::SaveCurrentTabToReadingList() {
  if (!IsRegular()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  ReadingListModel* reading =
      ReadingListModelFactory::GetForBrowserContext(profile);
  if (!reading || !reading->loaded()) {
    return;
  }
  const GURL url = GetActiveTabUrl();
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS() ||
      !reading->IsUrlSupported(url)) {
    return;
  }
  const std::u16string title = ShelfTitle(GetActiveTabTitle(), url);
  reading->AddOrReplaceEntry(url, base::UTF16ToUTF8(title),
                             reading_list::ADDED_VIA_CURRENT_APP, std::nullopt,
                             std::nullopt);
  ScheduleRebuild();
}

void BoringShelfView::ToggleReadingListReadStatus(const GURL& url,
                                                  bool mark_read) {
  if (!IsRegular() || !url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  ReadingListModel* reading =
      ReadingListModelFactory::GetForBrowserContext(profile);
  if (!reading || !reading->loaded()) {
    return;
  }
  reading->SetReadStatusIfExists(url, mark_read);
  ScheduleRebuild();
}

void BoringShelfView::RemoveReadingListEntry(const GURL& url) {
  if (!IsRegular() || !url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  ReadingListModel* reading =
      ReadingListModelFactory::GetForBrowserContext(profile);
  if (!reading || !reading->loaded()) {
    return;
  }
  reading->RemoveEntryByURL(url, FROM_HERE);
  ScheduleRebuild();
}

void BoringShelfView::ToggleShowReadReadingList() {
  show_read_reading_list_ = !show_read_reading_list_;
  ScheduleRebuild();
}

void BoringShelfView::ScheduleNotesLoad() {
  if (notes_load_started_ || !IsRegular()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    notes_store_.set_off_the_record(true);
    return;
  }
  scoped_refptr<base::SequencedTaskRunner> runner = EnsureIoTaskRunner();
  if (!runner) {
    return;
  }
  notes_load_started_ = true;
  const uint64_t generation = shelf_io_generation_;
  runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&LoadNotesOffThread, profile->GetPath(),
                     /*is_off_the_record=*/false),
      base::BindOnce(&BoringShelfView::OnNotesLoaded,
                     weak_factory_.GetWeakPtr(), generation));
}

void BoringShelfView::OnNotesLoaded(uint64_t generation,
                                    boring::notes::NotesLoadResult result) {
  if (!IsRegular() || generation != shelf_io_generation_) {
    return;
  }
  notes_loaded_ = true;
  notes_can_overwrite_disk_ = result.can_safely_overwrite();
  notes_store_ = std::move(result.store);
  if (result.status == boring::notes::NotesIoStatus::kNewerSchemaVersion) {
    notes_status_text_ = u"Read-only: newer notes format detected.";
  } else if (result.status == boring::notes::NotesIoStatus::kIoError) {
    notes_status_text_ =
        u"Read-only: could not read existing notes file.";
  } else if (result.status == boring::notes::NotesIoStatus::kCorrupt ||
             result.status == boring::notes::NotesIoStatus::kRecoveredPartial) {
    notes_status_text_ =
        notes_can_overwrite_disk_
            ? u"Backed up damaged notes file to .corrupt.bak."
            : u"Read-only: could not back up damaged notes file.";
  }
  ScheduleRebuild();
}

void BoringShelfView::PersistNotesAsync() {
  if (!IsRegular() || !notes_loaded_ || !notes_can_overwrite_disk_) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  scoped_refptr<base::SequencedTaskRunner> runner = EnsureIoTaskRunner();
  if (!runner) {
    return;
  }
  const uint64_t generation = shelf_io_generation_;
  runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&SaveNotesOffThread, profile->GetPath(), notes_store_,
                     /*is_off_the_record=*/false, notes_can_overwrite_disk_),
      base::BindOnce(&BoringShelfView::OnNotesSaved,
                     weak_factory_.GetWeakPtr(), generation));
}

void BoringShelfView::OnNotesSaved(uint64_t generation,
                                   boring::notes::NotesIoStatus status) {
  if (!IsRegular() || generation != shelf_io_generation_) {
    return;
  }
  if (status == boring::notes::NotesIoStatus::kOk) {
    notes_status_text_ = u"Note saved locally.";
  } else if (status == boring::notes::NotesIoStatus::kNewerSchemaVersion) {
    notes_can_overwrite_disk_ = false;
    notes_status_text_ = u"Read-only: newer notes format preserved.";
  } else if (status == boring::notes::NotesIoStatus::kOffTheRecordRefused) {
    notes_status_text_ = u"Notes cannot be saved in private windows.";
  } else {
    notes_status_text_ = u"Could not save notes file.";
  }
  ScheduleRebuild();
}

void BoringShelfView::SelectNoteForEditing(const std::string& note_id) {
  if (!IsRegular() || !notes_loaded_) {
    return;
  }
  const std::optional<boring::notes::NoteEntry> found =
      notes_store_.FindNoteById(note_id);
  if (!found.has_value()) {
    return;
  }
  draft_note_id_ = found->id;
  draft_note_scope_ = found->scope;
  draft_note_title_ = base::UTF8ToUTF16(found->title);
  draft_note_body_ = base::UTF8ToUTF16(found->body);
  notes_status_text_.clear();
  ScheduleRebuild();
}

void BoringShelfView::StartNewNoteDraft() {
  draft_note_id_.clear();
  draft_note_title_.clear();
  draft_note_body_.clear();
  notes_status_text_.clear();
  ScheduleRebuild();
}

void BoringShelfView::SetDraftNoteScope(boring::notes::NoteScope scope) {
  draft_note_scope_ = scope;
  ScheduleRebuild();
}

void BoringShelfView::SaveActiveNote() {
  if (!IsRegular() || !notes_loaded_ || !notes_can_overwrite_disk_) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  if (note_title_field_) {
    draft_note_title_ = std::u16string(note_title_field_->GetText());
  }
  if (note_body_field_) {
    draft_note_body_ = std::u16string(note_body_field_->GetText());
  }

  boring::notes::NoteEntry entry;
  entry.id = draft_note_id_;
  entry.scope = draft_note_scope_;
  entry.title = base::UTF16ToUTF8(draft_note_title_);
  entry.body = base::UTF16ToUTF8(draft_note_body_);

  const GURL active_url = GetActiveTabUrl();
  const bool active_web_url =
      active_url.is_valid() && active_url.SchemeIsHTTPOrHTTPS();
  const std::optional<boring::notes::NoteEntry> existing =
      !draft_note_id_.empty() ? notes_store_.FindNoteById(draft_note_id_)
                              : std::nullopt;
  if (existing.has_value()) {
    entry.pinned = existing->pinned;
    entry.created_at_ms = existing->created_at_ms;
  }

  if (entry.scope == boring::notes::NoteScope::kPage) {
    if (existing.has_value() && !existing->url.empty()) {
      // Preserve the existing note's linked page URL when editing across tabs.
      entry.url = existing->url;
      entry.origin = existing->origin;
    } else if (active_web_url) {
      entry.url = active_url.spec();
    } else if (existing.has_value() && !existing->origin.empty()) {
      entry.scope = boring::notes::NoteScope::kOrigin;
      entry.origin = existing->origin;
    } else {
      entry.scope = boring::notes::NoteScope::kGeneral;
    }
  } else if (entry.scope == boring::notes::NoteScope::kOrigin) {
    if (existing.has_value() && !existing->origin.empty()) {
      // Preserve existing origin (also handles kPage -> kOrigin conversion).
      entry.origin = existing->origin;
    } else if (existing.has_value() && !existing->url.empty()) {
      entry.origin = boring::notes::ExtractCanonicalOrigin(existing->url);
    } else if (active_web_url) {
      entry.origin = boring::notes::ExtractCanonicalOrigin(active_url.spec());
    } else {
      entry.scope = boring::notes::NoteScope::kGeneral;
    }
  }

  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
  const boring::notes::NotesUpsertResult up =
      notes_store_.UpsertNote(entry, now_ms);
  if (!up.ok()) {
    switch (up.status) {
      case boring::notes::NotesStatus::kEmptyNote:
        notes_status_text_ = u"Enter a title or note body before saving.";
        break;
      case boring::notes::NotesStatus::kTitleTooLong:
        notes_status_text_ = u"Note title exceeds 256 bytes.";
        break;
      case boring::notes::NotesStatus::kBodyTooLong:
        notes_status_text_ = u"Note body exceeds 32 KB limit.";
        break;
      case boring::notes::NotesStatus::kCapacityExceeded:
        notes_status_text_ = u"Note limit reached (500 notes).";
        break;
      case boring::notes::NotesStatus::kStoreSizeLimitExceeded:
        notes_status_text_ = u"Notes storage limit reached (2 MB).";
        break;
      case boring::notes::NotesStatus::kInvalidUrl:
        notes_status_text_ = u"Page notes only support HTTP and HTTPS pages.";
        break;
      default:
        notes_status_text_ = u"Could not update note.";
        break;
    }
    ScheduleRebuild();
    return;
  }

  draft_note_id_ = up.note_id;
  notes_status_text_ = u"Saving note...";
  PersistNotesAsync();
  ScheduleRebuild();
}

void BoringShelfView::DeleteNoteById(const std::string& note_id) {
  if (!IsRegular() || !notes_loaded_ || !notes_can_overwrite_disk_ ||
      note_id.empty()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  if (notes_store_.DeleteNote(note_id) != boring::notes::NotesStatus::kOk) {
    return;
  }
  if (draft_note_id_ == note_id) {
    draft_note_id_.clear();
    draft_note_title_.clear();
    draft_note_body_.clear();
  }
  notes_status_text_ = u"Note deleted.";
  PersistNotesAsync();
  ScheduleRebuild();
}

void BoringShelfView::ToggleShowAllNotes() {
  show_all_notes_ = !show_all_notes_;
  ScheduleRebuild();
}

void BoringShelfView::ExportWorkspacesAction(
    boring::workspaces::WorkspaceExportFormat format) {
  if (!IsRegular()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  boring::workspaces::WorkspaceController* controller =
      boring::workspaces::WorkspaceController::GetForProfile(profile);
  if (!controller) {
    return;
  }
  scoped_refptr<base::SequencedTaskRunner> runner = EnsureIoTaskRunner();
  if (!runner) {
    return;
  }

  if (workspace_export_dir_field_) {
    workspace_export_dir_input_ =
        std::u16string(workspace_export_dir_field_->GetText());
  }
  base::FilePath target_dir;
  const std::u16string trimmed_dir(
      base::TrimWhitespace(workspace_export_dir_input_, base::TRIM_ALL));
  if (!trimmed_dir.empty()) {
    target_dir = base::FilePath::FromUTF16Unsafe(trimmed_dir);
  } else {
    target_dir = ResolveWorkspaceExportDirectory(profile);
  }
  if (target_dir.empty()) {
    workspace_transfer_status_ = u"Downloads folder is unavailable.";
    ScheduleRebuild();
    return;
  }

  boring::workspaces::WorkspaceExportBundle bundle =
      BuildWorkspaceExportBundle(controller->model());
  const std::string label =
      bundle.workspaces.size() == 1u ? bundle.workspaces[0].name : "all";
  const uint64_t generation = shelf_io_generation_;
  workspace_transfer_status_ = u"Exporting workspaces...";
  ScheduleRebuild();

  runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&ExportWorkspacesOffThread, std::move(bundle), format,
                     std::move(target_dir), label,
                     /*is_off_the_record=*/false),
      base::BindOnce(&BoringShelfView::OnWorkspaceExportComplete,
                     weak_factory_.GetWeakPtr(), generation));
}

void BoringShelfView::OnWorkspaceExportComplete(
    uint64_t generation,
    WorkspaceExportWriteResult result) {
  if (!IsRegular() || generation != shelf_io_generation_) {
    return;
  }
  if (result.ok) {
    workspace_transfer_status_ =
        u"Exported: " +
        ShelfTitle(result.output_path.BaseName().AsUTF16Unsafe(), GURL());
  } else {
    workspace_transfer_status_ = base::UTF8ToUTF16(result.error);
  }
  ScheduleRebuild();
}

void BoringShelfView::ToggleWorkspaceImportPanel() {
  workspace_import_expanded_ = !workspace_import_expanded_;
  ScheduleRebuild();
}

void BoringShelfView::ImportWorkspacesFromTextAction() {
  if (!IsRegular()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  if (workspace_import_text_field_) {
    workspace_import_text_input_ =
        std::u16string(workspace_import_text_field_->GetText());
  }
  const std::string raw = base::UTF16ToUTF8(workspace_import_text_input_);
  const boring::workspaces::WorkspaceImportResult parsed =
      boring::workspaces::ImportWorkspaceAuto(raw);
  if (!parsed.ok()) {
    workspace_transfer_status_ = u"Could not parse pasted workspace data.";
    ScheduleRebuild();
    return;
  }
  ApplyImportedWorkspaces(parsed);
}

void BoringShelfView::ImportWorkspacesFromFileAction() {
  if (!IsRegular()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  scoped_refptr<base::SequencedTaskRunner> runner = EnsureIoTaskRunner();
  if (!runner) {
    return;
  }
  if (workspace_import_path_field_) {
    workspace_import_path_input_ =
        std::u16string(workspace_import_path_field_->GetText());
  }
  const std::u16string trimmed(
      base::TrimWhitespace(workspace_import_path_input_, base::TRIM_ALL));
  if (trimmed.empty()) {
    workspace_transfer_status_ = u"Enter a workspace file path to import.";
    ScheduleRebuild();
    return;
  }

  const uint64_t generation = shelf_io_generation_;
  workspace_transfer_status_ = u"Importing workspace file...";
  ScheduleRebuild();

  runner->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&ReadAndImportWorkspaceFileOffThread,
                     base::FilePath::FromUTF16Unsafe(trimmed),
                     /*is_off_the_record=*/false),
      base::BindOnce(&BoringShelfView::OnWorkspaceImportFileLoaded,
                     weak_factory_.GetWeakPtr(), generation));
}

void BoringShelfView::OnWorkspaceImportFileLoaded(
    uint64_t generation,
    WorkspaceImportFileResult result) {
  if (!IsRegular() || generation != shelf_io_generation_) {
    return;
  }
  if (!result.ok) {
    workspace_transfer_status_ = base::UTF8ToUTF16(result.error);
    ScheduleRebuild();
    return;
  }
  ApplyImportedWorkspaces(result.import_result);
}

void BoringShelfView::ApplyImportedWorkspaces(
    const boring::workspaces::WorkspaceImportResult& result) {
  if (!IsRegular() || !result.ok()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  boring::workspaces::WorkspaceController* controller =
      boring::workspaces::WorkspaceController::GetForProfile(profile);
  if (!controller) {
    return;
  }

  size_t imported_ws_count = 0u;
  size_t opened_tabs_count = 0u;
  for (const boring::workspaces::ExportedWorkspace& ws :
       result.bundle.workspaces) {
    std::string target_ws_id;
    for (const boring::workspaces::Workspace& existing :
         controller->model().workspaces()) {
      if (base::EqualsCaseInsensitiveASCII(existing.name, ws.name)) {
        target_ws_id = existing.id;
        break;
      }
    }
    if (target_ws_id.empty()) {
      const boring::workspaces::CreateWorkspaceResult created =
          controller->CreateWorkspace(ws.name, ws.icon_id, ws.accent_id,
                                      /*switch_to_new=*/false);
      if (!created.ok()) {
        continue;
      }
      target_ws_id = created.workspace_id;
    }
    ++imported_ws_count;

    if (!ws.tabs.empty() && opened_tabs_count < kMaxUiImportedTabsOpened) {
      controller->SwitchToWorkspace(target_ws_id);
      for (const boring::workspaces::ExportedTab& tab : ws.tabs) {
        if (opened_tabs_count >= kMaxUiImportedTabsOpened) {
          break;
        }
        const GURL url(tab.url);
        if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
          continue;
        }
        NavigateParams params(browser_, url, ui::PAGE_TRANSITION_AUTO_BOOKMARK);
        params.disposition = WindowOpenDisposition::kNewBackgroundTab;
        Navigate(&params);
        ++opened_tabs_count;
      }
    }
  }

  workspace_import_text_input_.clear();
  workspace_transfer_status_ =
      u"Imported " + base::NumberToString16(imported_ws_count) +
      (imported_ws_count == 1u ? u" workspace (" : u" workspaces (") +
      base::NumberToString16(opened_tabs_count) +
      (opened_tabs_count == 1u ? u" tab)" : u" tabs)");
  ScheduleRebuild();
}

std::unique_ptr<views::View> BoringShelfView::BuildDownloadInspectorCard(
    const std::string& guid) {
  auto card = Column(5);
  card->SetInsideBorderInsets(gfx::Insets::VH(8, 10));
  card->SetBackground(views::CreateRoundedRectBackground(
      kColorBoringShelfTile, kInspectorCardRadius));
  card->SetBorder(views::CreateRoundedRectBorder(1, kInspectorCardRadius,
                                                 kColorBoringShelfTileRing));

  auto add_text = [&](const std::u16string& text, int size,
                      gfx::Font::Weight weight, ui::ColorId color,
                      const std::u16string& tooltip = {}) {
    auto* label = card->AddChildView(std::make_unique<views::Label>(text));
    label->SetEnabledColor(color);
    label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    label->SetMultiLine(true);
    label->SetAllowCharacterBreak(true);
    SetInspectorLabelFont(label, size, weight);
    if (!tooltip.empty()) {
      label->SetTooltipText(tooltip);
    }
    return label;
  };

  auto it = download_snapshots_.find(guid);
  if (it == download_snapshots_.end()) {
    add_text(u"Inspecting file locally...", 12, gfx::Font::Weight::NORMAL,
             kColorBoringShelfHeading);
    return card;
  }

  const DownloadSafetySnapshot& snap = it->second;
  add_text(u"Safety: " + FormatDownloadRiskLabel(snap.risk_level), 12,
           gfx::Font::Weight::SEMIBOLD, kColorBoringShelfText);

  if (!snap.summary.empty()) {
    add_text(base::UTF8ToUTF16(snap.summary), 12, gfx::Font::Weight::NORMAL,
             kColorBoringShelfText);
  }

  const size_t max_findings = std::min<size_t>(snap.findings.size(), 3u);
  for (size_t i = 0; i < max_findings; ++i) {
    add_text(u"- " + base::UTF8ToUTF16(snap.findings[i]), 11,
             gfx::Font::Weight::NORMAL, kColorBoringShelfHeading);
  }

  add_text(FormatMotwStatusLabel(snap.motw_state, snap.motw_zone_id), 11,
           gfx::Font::Weight::NORMAL, kColorBoringShelfHeading);

  if (!snap.sha256_hex.empty()) {
    const std::u16string full_hash = base::UTF8ToUTF16(snap.sha256_hex);
    add_text(u"SHA-256: " + FormatShortSha256(snap.sha256_hex), 11,
             gfx::Font::Weight::NORMAL, kColorBoringShelfHeading, full_hash);
  } else if (snap.sha256_skipped_too_large) {
    add_text(u"SHA-256: File exceeds 256 MB local cap", 11,
             gfx::Font::Weight::NORMAL, kColorBoringShelfHeading);
  } else {
    add_text(u"SHA-256: Unavailable", 11, gfx::Font::Weight::NORMAL,
             kColorBoringShelfHeading);
  }

  auto actions = std::make_unique<views::BoxLayoutView>();
  actions->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  actions->SetBetweenChildSpacing(6);

  if (!snap.sha256_hex.empty()) {
    const bool copied = (copied_sha256_guid_ == guid);
    actions->AddChildView(MakeCompactInspectorButton(
        base::BindRepeating(&BoringShelfView::CopyDownloadSha256,
                            weak_factory_.GetWeakPtr(), guid),
        copied ? u"Copied" : u"Copy SHA-256",
        u"Copy full SHA-256 checksum to clipboard"));
  }

  actions->AddChildView(MakeCompactInspectorButton(
      base::BindRepeating(&BoringShelfView::QuarantineDownload,
                          weak_factory_.GetWeakPtr(), guid),
      u"Quarantine",
      u"Delete file from disk and remove from downloads"));

  card->AddChildView(std::move(actions));
  return card;
}

void BoringShelfView::ToggleDownloadInspector(const std::string& guid) {
  if (!browser_ || !IsRegular() || guid.empty()) {
    return;
  }
  copied_sha256_guid_.clear();
  if (inspected_download_guid_ == guid) {
    inspected_download_guid_.clear();
    ScheduleRebuild();
    return;
  }
  inspected_download_guid_ = guid;
  if (!download_snapshots_.contains(guid)) {
    RequestDownloadInspection(guid);
  }
  ScheduleRebuild();
}

void BoringShelfView::RequestDownloadInspection(const std::string& guid) {
  if (!browser_ || !IsRegular() || guid.empty() ||
      download_inspections_in_flight_.contains(guid)) {
    return;
  }
  content::DownloadManager* manager =
      browser_->GetProfile()->GetDownloadManager();
  if (!manager) {
    return;
  }
  download::DownloadItem* item = manager->GetDownloadByGuid(guid);
  if (!IsDisplayableCompletedDownload(item)) {
    return;
  }

  base::FilePath file_path = item->GetTargetFilePath();
  if (file_path.empty()) {
    file_path = item->GetFullPath();
  }
  const std::string raw_hash = item->GetHash();
  const int64_t total_bytes = item->GetReceivedBytes() > 0
                                  ? item->GetReceivedBytes()
                                  : item->GetTotalBytes();
  const bool is_network_download = !item->GetURL().SchemeIsFile();
  const base::Time end_time = item->GetEndTime();
  const uint64_t generation = download_inspection_generation_;

  download_inspections_in_flight_.insert(guid);
  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
      base::BindOnce(&InspectDownloadFileOffThread, guid, std::move(file_path),
                     raw_hash, total_bytes, is_network_download, end_time),
      base::BindOnce(&BoringShelfView::OnDownloadInspectionComplete,
                     weak_factory_.GetWeakPtr(), generation));
}

void BoringShelfView::OnDownloadInspectionComplete(
    uint64_t generation,
    DownloadSafetySnapshot snapshot) {
  if (!browser_ || !IsRegular() ||
      generation != download_inspection_generation_) {
    return;
  }
  download_inspections_in_flight_.erase(snapshot.guid);
  content::DownloadManager* manager =
      browser_->GetProfile()->GetDownloadManager();
  if (!manager) {
    return;
  }
  download::DownloadItem* item = manager->GetDownloadByGuid(snapshot.guid);
  if (!item || item->GetFileExternallyRemoved()) {
    return;
  }
  const std::string guid = snapshot.guid;
  download_snapshots_[guid] = std::move(snapshot);
  if (inspected_download_guid_ == guid) {
    ScheduleRebuild();
  }
}

void BoringShelfView::CopyDownloadSha256(const std::string& guid) {
  if (!browser_ || !IsRegular()) {
    return;
  }
  auto it = download_snapshots_.find(guid);
  if (it == download_snapshots_.end() || it->second.sha256_hex.empty()) {
    return;
  }
  ui::ScopedClipboardWriter writer(ui::ClipboardBuffer::kCopyPaste);
  if (browser_->GetProfile()->IsOffTheRecord()) {
    writer.MarkAsOffTheRecord();
  }
  writer.WriteText(base::UTF8ToUTF16(it->second.sha256_hex));
  copied_sha256_guid_ = guid;
  ScheduleRebuild();
}

void BoringShelfView::QuarantineDownload(const std::string& guid) {
  if (!browser_ || !IsRegular() || guid.empty()) {
    return;
  }
  content::DownloadManager* manager =
      browser_->GetProfile()->GetDownloadManager();
  if (!manager) {
    return;
  }
  download::DownloadItem* item = manager->GetDownloadByGuid(guid);
  if (!item) {
    FinalizeQuarantineRemoval(guid);
    return;
  }

  base::FilePath target_path = item->GetTargetFilePath();
  if (target_path.empty()) {
    target_path = item->GetFullPath();
  }

  if (item->GetState() == download::DownloadItem::IN_PROGRESS ||
      item->GetState() == download::DownloadItem::INTERRUPTED) {
    item->Cancel(/*user_cancel=*/true);
    item->Remove();
    FinalizeQuarantineRemoval(guid);
    return;
  }

  if (item->GetState() == download::DownloadItem::COMPLETE) {
    DetachedDownloadQuarantine::Start(
        manager, guid, std::move(target_path),
        base::BindOnce(&BoringShelfView::OnQuarantineCompleted,
                       weak_factory_.GetWeakPtr(), guid));
    return;
  }

  item->Remove();
  FinalizeQuarantineRemoval(guid);
}

void BoringShelfView::OnQuarantineCompleted(const std::string& guid) {
  if (!browser_ || !IsRegular()) {
    return;
  }
  FinalizeQuarantineRemoval(guid);
}

void BoringShelfView::FinalizeQuarantineRemoval(const std::string& guid) {
  if (!browser_ || !IsRegular()) {
    return;
  }
  if (content::DownloadManager* manager =
          browser_->GetProfile()->GetDownloadManager()) {
    if (download::DownloadItem* item = manager->GetDownloadByGuid(guid)) {
      item->Remove();
    }
  }
  download_snapshots_.erase(guid);
  download_inspections_in_flight_.erase(guid);
  if (inspected_download_guid_ == guid) {
    inspected_download_guid_.clear();
  }
  if (copied_sha256_guid_ == guid) {
    copied_sha256_guid_.clear();
  }
  ScheduleRebuild();
}

// static
void BoringShelfView::ExpandEarlierFor(BrowserWindowInterface* browser) {
  auto it = LiveShelves().find(browser);
  if (it != LiveShelves().end()) {
    it->second->ShowAllEarlier();
  } else {
    PendingExpand().insert(browser);
  }
}

void BoringShelfView::OnEarlierTabsChanged() {
  ScheduleRebuild();
}

void BoringShelfView::ShowAllEarlier() {
  earlier_expanded_ = true;
  ScheduleRebuild();
}

BEGIN_METADATA(BoringShelfView)
END_METADATA

}  // namespace boring::shelf
