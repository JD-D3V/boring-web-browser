// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_WORKSPACE_STRIP_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_WORKSPACE_STRIP_H_

#include <cstddef>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "base/callback_list.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "chrome/browser/ui/tabs/tab_strip_model_observer.h"
#include "chrome/browser/ui/tabs/vertical_tab_strip_state_controller.h"
#include "chrome/browser/ui/views/boring/boring_workspace_menu.h"
#include "components/boring/performance/memory_summary.h"
#include "components/boring/workspaces/workspace_controller.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/views/context_menu_controller.h"
#include "ui/views/controls/button/button.h"
#include "ui/views/view.h"

class BrowserWindowInterface;
class TabStripModel;

namespace views {
class Label;
}  // namespace views

// Compact workspace pill rendered inside BoringWorkspaceStrip.
// Displays the workspace accent dot / vector icon, elided name, and live tab
// count badge, with active highlight, Quartz/Glass tokens, keyboard focus
// support, and accessible tab metadata.
class BoringWorkspacePillButton : public views::Button {
  METADATA_HEADER(BoringWorkspacePillButton, views::Button)

 public:
  using MemoryRefreshCallback =
      base::RepeatingCallback<boring::performance::WorkspaceMemorySummary()>;

  static constexpr int kHeight = 30;
  static constexpr int kRadius = 10;

  BoringWorkspacePillButton(
      PressedCallback callback,
      const boring::workspaces::WorkspacePillSummary& summary,
      size_t total_workspaces,
      bool compact,
      const boring::performance::WorkspaceMemorySummary& memory_summary = {},
      MemoryRefreshCallback memory_refresh_callback = {});
  BoringWorkspacePillButton(const BoringWorkspacePillButton&) = delete;
  BoringWorkspacePillButton& operator=(const BoringWorkspacePillButton&) =
      delete;
  ~BoringWorkspacePillButton() override;

  const std::string& workspace_id() const { return summary_.id; }
  const boring::workspaces::WorkspacePillSummary& summary() const {
    return summary_;
  }
  const boring::performance::WorkspaceMemorySummary& memory_summary() const {
    return memory_summary_;
  }
  bool is_active() const { return summary_.is_active; }

  void SetMemorySummary(
      const boring::performance::WorkspaceMemorySummary& memory_summary);

  // views::Button:
  void StateChanged(ButtonState old_state) override;
  void OnThemeChanged() override;
  gfx::Size CalculatePreferredSize(
      const views::SizeBounds& available_size) const override;
  bool OnKeyPressed(const ui::KeyEvent& event) override;

 private:
  void UpdateLook();

  const boring::workspaces::WorkspacePillSummary summary_;
  const bool compact_;
  boring::performance::WorkspaceMemorySummary memory_summary_;
  MemoryRefreshCallback memory_refresh_callback_;
  raw_ptr<views::Label> name_label_ = nullptr;
  raw_ptr<views::Label> count_label_ = nullptr;
};

// Native Chromium 159 Side Rail / Shelf Workspace Switcher strip.
//
// Renders compact keyboard-focusable workspace pills + a "+" new-workspace
// button, synchronizes live TabStripModel events with WorkspaceController, and
// hosts BoringWorkspaceMenu for right-click / keyboard context actions.
//
// Shown only in normal windows of regular profiles (private and guest windows
// have no WorkspaceController and keep the strip hidden).
class BoringWorkspaceStrip
    : public views::View,
      public views::ContextMenuController,
      public boring::workspaces::WorkspaceController::Observer,
      public TabStripModelObserver,
      public BoringWorkspaceMenu::Delegate {
  METADATA_HEADER(BoringWorkspaceStrip, views::View)

 public:
  explicit BoringWorkspaceStrip(
      BrowserWindowInterface* browser,
      tabs::VerticalTabStripStateController* vertical_tab_controller = nullptr);
  BoringWorkspaceStrip(const BoringWorkspaceStrip&) = delete;
  BoringWorkspaceStrip& operator=(const BoringWorkspaceStrip&) = delete;
  ~BoringWorkspaceStrip() override;

  // Window-scoped lookup and shortcut dispatchers (matching
  // BoringSideEarlierSection).
  static BoringWorkspaceStrip* ForBrowser(BrowserWindowInterface* browser);
  static bool SwitchToWorkspaceIndexFor(BrowserWindowInterface* browser,
                                        size_t one_based_index);
  static bool SwitchToPreviousWorkspaceFor(BrowserWindowInterface* browser);

  bool SwitchToWorkspaceIndex(size_t one_based_index);
  bool SwitchToPreviousWorkspace();
  BoringWorkspacePillButton* FindPillForWorkspace(
      const std::string& workspace_id) const;

  // views::View:
  void AddedToWidget() override;
  void OnThemeChanged() override;
  bool OnKeyPressed(const ui::KeyEvent& event) override;

  // boring::workspaces::WorkspaceController::Observer:
  void OnWorkspacesChanged() override;
  void OnActiveWorkspaceChanged(
      const boring::workspaces::WorkspaceSwitchResult& result) override;

  // TabStripModelObserver:
  void OnTabStripModelChanged(
      TabStripModel* tab_strip_model,
      const TabStripModelChange& change,
      const TabStripSelectionChange& selection) override;
  void OnTabChangedAt(tabs::TabInterface* tab,
                      TabChangeType change_type) override;
  void OnTabPinnedStateChanged(tabs::TabInterface* tab, int index) override;
  void TabGroupedStateChanged(
      TabStripModel* tab_strip_model,
      std::optional<tab_groups::TabGroupId> old_group,
      std::optional<tab_groups::TabGroupId> new_group,
      tabs::TabInterface* tab,
      int index) override;

  // BoringWorkspaceMenu::Delegate:
  void OnRequestRenameWorkspace(const std::string& workspace_id) override;
  void OnRequestChangeWorkspaceAccent(const std::string& workspace_id,
                                      const std::string& accent_id) override;
  void OnRequestMoveCurrentTabToWorkspace(
      const std::string& workspace_id) override;
  void OnRequestArchiveWorkspaceTabs(const std::string& workspace_id) override;
  void OnRequestDeleteWorkspace(const std::string& workspace_id) override;
  bool CanMoveCurrentTabToWorkspace(
      const std::string& workspace_id) const override;

 private:
  // views::ContextMenuController:
  void ShowContextMenuForViewImpl(
      views::View* source,
      const gfx::Point& point,
      ui::mojom::MenuSourceType source_type) override;

  void OnCollapseChanged(tabs::VerticalTabStripCollapseState state);
  bool IsWide() const;
  void ScheduleRebuild();
  void Rebuild();
  void DetachChildReferences();

  void SyncExistingTabsFromTabStrip();
  void ApplyVisibilityPlan(const boring::workspaces::TabVisibilityPlan& plan);
  boring::workspaces::TabId ActiveStripTabId() const;
  std::map<std::string, boring::performance::WorkspaceMemorySummary>
  ComputeWorkspaceMemorySummaries() const;
  boring::performance::WorkspaceMemorySummary ComputeMemorySummaryForWorkspace(
      const std::string& workspace_id,
      size_t fallback_tab_count) const;

  void OnPillPressed(const std::string& workspace_id);
  void OnAddWorkspacePressed();
  void OnCreateWorkspaceSubmitted(const std::string& name,
                                  const std::string& accent_id);
  void OnRenameWorkspaceSubmitted(const std::string& workspace_id,
                                  const std::string& new_name,
                                  const std::string& accent_id);
  void OnNamePopupClosed();
  void MovePillFocusBy(int delta);

  const raw_ptr<BrowserWindowInterface> browser_;
  const raw_ptr<tabs::VerticalTabStripStateController> vertical_tab_controller_;
  raw_ptr<boring::workspaces::WorkspaceController> controller_ = nullptr;
  raw_ptr<TabStripModel> tab_strip_model_ = nullptr;

  base::ScopedObservation<boring::workspaces::WorkspaceController,
                          boring::workspaces::WorkspaceController::Observer>
      controller_observation_{this};
  base::CallbackListSubscription collapse_subscription_;

  std::unique_ptr<BoringWorkspaceMenu> menu_;
  std::unique_ptr<BoringWorkspaceNamePopup> name_popup_;

  std::vector<raw_ptr<BoringWorkspacePillButton>> pill_buttons_;
  raw_ptr<views::Button> add_button_ = nullptr;

  bool rebuild_pending_ = false;
  bool applying_visibility_ = false;
  base::WeakPtrFactory<BoringWorkspaceStrip> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_WORKSPACE_STRIP_H_
