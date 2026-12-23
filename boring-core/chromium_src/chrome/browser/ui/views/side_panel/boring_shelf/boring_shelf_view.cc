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
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/strings/utf_string_conversions.h"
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

}  // namespace

BoringShelfView::BoringShelfView(BrowserWindowInterface* browser)
    : browser_(browser) {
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
  LiveShelves()[browser_] = this;
  if (PendingExpand().erase(browser_)) {
    earlier_expanded_ = true;
  }
  if (IsRegular()) {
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
  return browser_->GetProfile()->IsRegularProfile();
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

void BoringShelfView::OnTabStripModelChanged(
    TabStripModel* tab_strip_model,
    const TabStripModelChange& change,
    const TabStripSelectionChange& selection) {
  ScheduleRebuild();
}

void BoringShelfView::OnTabGroupChanged(const TabGroupChange& change) {
  ScheduleRebuild();
}

void BoringShelfView::OnTabStripModelDestroyed(TabStripModel* tab_strip_model) {
  // Tear down the mounted BoringWorkspaceStrip before the TabStripModel dies so
  // its destructor removes its TabStripModelObserver cleanly without dangling.
  ++download_inspection_generation_;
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
  sections_container_->RemoveAllChildViews();
  std::unique_ptr<views::View> sections[] = {BuildPinned(), BuildGroups(),
                                             BuildEarlier(), BuildSaved()};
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

  // Read later: unread reading list entries.
  ReadingListModel* reading = ReadingListModelFactory::GetForBrowserContext(
      profile);
  if (reading && reading->loaded()) {
    for (const GURL& url : reading->GetKeys()) {
      scoped_refptr<const ReadingListEntry> entry =
          reading->GetEntryByURL(url);
      if (!entry || entry->IsRead() || !url.SchemeIsHTTPOrHTTPS()) {
        continue;
      }
      ShelfItem item;
      item.title = ShelfTitle(base::UTF8ToUTF16(entry->Title()), url);
      item.meta = u"Read later";
      item.icon = &kBoringEyeIcon;
      item.url = url;
      item.kind = ShelfKind::kReadingList;
      saved.push_back(
          {base::Time::FromDeltaSinceWindowsEpoch(
               base::Microseconds(entry->UpdateTime())),
           std::move(item)});
    }
  }

  // Bookmarks, when the Bookmarks setting includes the Shelf.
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
