// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_WORKSPACE_MENU_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_WORKSPACE_MENU_H_

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "components/boring/workspaces/workspace_controller.h"
#include "ui/base/mojom/menu_source_type.mojom-forward.h"
#include "ui/menus/simple_menu_model.h"
#include "ui/views/controls/textfield/textfield_controller.h"
#include "ui/views/widget/widget.h"

namespace gfx {
class Point;
}

namespace views {
class BubbleDialogDelegate;
class Button;
class LabelButton;
class MenuRunner;
class Textfield;
class View;
}  // namespace views

// Right-click context menu for a workspace pill in BoringWorkspaceStrip.
//
// Menu commands:
//   - Rename
//   - Change color (radio submenu of Boring accent tokens)
//   - Move current tab here
//   - Archive tabs
//   - Delete workspace (disabled on the default workspace)
//
// Uses 16px rounded opaque solid menu geometry (`boring_ui::kPopupCornerRadius`)
// and owns its SimpleMenuModel instances with strict destruction order so
// MenuRunner is always torn down before the models it references.
class BoringWorkspaceMenu : public ui::SimpleMenuModel::Delegate {
 public:
  enum CommandId {
    kRenameWorkspace = 1,
    kChangeColorSubmenu = 2,
    kMoveCurrentTabHere = 3,
    kArchiveTabs = 4,
    kDeleteWorkspace = 5,
    kAccentCommandBase = 100,
  };

  class Delegate {
   public:
    virtual ~Delegate() = default;
    virtual void OnRequestRenameWorkspace(const std::string& workspace_id) = 0;
    virtual void OnRequestChangeWorkspaceAccent(
        const std::string& workspace_id,
        const std::string& accent_id) = 0;
    virtual void OnRequestMoveCurrentTabToWorkspace(
        const std::string& workspace_id) = 0;
    virtual void OnRequestArchiveWorkspaceTabs(
        const std::string& workspace_id) = 0;
    virtual void OnRequestDeleteWorkspace(const std::string& workspace_id) = 0;
    virtual bool CanMoveCurrentTabToWorkspace(
        const std::string& workspace_id) const = 0;
  };

  explicit BoringWorkspaceMenu(Delegate* delegate);
  BoringWorkspaceMenu(const BoringWorkspaceMenu&) = delete;
  BoringWorkspaceMenu& operator=(const BoringWorkspaceMenu&) = delete;
  ~BoringWorkspaceMenu() override;

  void Show(views::View* source,
            const gfx::Point& screen_point,
            ui::mojom::MenuSourceType source_type,
            const boring::workspaces::WorkspacePillSummary& workspace,
            size_t total_workspace_count);

  bool IsRunning() const;
  void Cancel();

  // Exposed for inspection/testing of command enablement without opening a
  // native menu HWND.
  const ui::SimpleMenuModel* menu_model() const { return menu_model_.get(); }
  const ui::SimpleMenuModel* color_submenu_model() const {
    return color_submenu_model_.get();
  }

  // ui::SimpleMenuModel::Delegate:
  bool IsCommandIdChecked(int command_id) const override;
  bool IsCommandIdEnabled(int command_id) const override;
  void ExecuteCommand(int command_id, int event_flags) override;

 private:
  void BuildModels();
  void OnMenuClosed();

  const raw_ptr<Delegate> delegate_;
  boring::workspaces::WorkspacePillSummary target_workspace_;
  size_t total_workspace_count_ = 0;

  // Declared before `runner_` so MenuRunner is always destroyed first and
  // never dereferences a freed SimpleMenuModel during shutdown.
  std::unique_ptr<ui::SimpleMenuModel> color_submenu_model_;
  std::unique_ptr<ui::SimpleMenuModel> menu_model_;
  std::unique_ptr<views::MenuRunner> runner_;

  base::WeakPtrFactory<BoringWorkspaceMenu> weak_factory_{this};
};

// Compact 16px opaque solid popup bubble used for creating a new workspace
// (name + accent swatch picker) or renaming an existing workspace.
// Styled with `boring_ui::CreateSatinPopupBackground` and Quartz/Glass tokens.
class BoringWorkspaceNamePopup : public views::TextfieldController {
 public:
  enum class Mode {
    kCreate = 0,
    kRename,
  };

  using SubmitCallback =
      base::OnceCallback<void(const std::string& name,
                              const std::string& accent_id)>;

  BoringWorkspaceNamePopup(views::View* anchor,
                           Mode mode,
                           const std::string& initial_name,
                           const std::string& initial_accent_id,
                           SubmitCallback on_submit,
                           base::OnceClosure on_closed);
  BoringWorkspaceNamePopup(const BoringWorkspaceNamePopup&) = delete;
  BoringWorkspaceNamePopup& operator=(const BoringWorkspaceNamePopup&) = delete;
  ~BoringWorkspaceNamePopup() override;

  void Show();
  void Close();

  // views::TextfieldController:
  void ContentsChanged(views::Textfield* sender,
                       const std::u16string& new_contents) override;
  bool HandleKeyEvent(views::Textfield* sender,
                      const ui::KeyEvent& key_event) override;

 private:
  void SelectAccent(const std::string& accent_id);
  void UpdateSubmitEnabled();
  void OnSubmit();
  void OnCancel();
  void OnCloseRequested(views::Widget::ClosedReason reason);

  const Mode mode_;
  std::string selected_accent_id_;
  SubmitCallback on_submit_;
  base::OnceClosure on_closed_;

  raw_ptr<views::Textfield> name_field_ = nullptr;
  raw_ptr<views::LabelButton> submit_button_ = nullptr;
  std::vector<std::pair<std::string, raw_ptr<views::Button>>> swatch_buttons_;

  // The delegate must outlive the widget, so it is declared first and
  // destroyed last (matching BoringEarlierPopup).
  std::unique_ptr<views::BubbleDialogDelegate> delegate_;
  std::unique_ptr<views::Widget> widget_;
  base::WeakPtrFactory<BoringWorkspaceNamePopup> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_WORKSPACE_MENU_H_
