// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_CONTAINER_BADGE_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_CONTAINER_BADGE_H_

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "chrome/browser/ui/views/boring/boring_container_menu.h"
#include "components/boring/containers/container_model.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/views/context_menu_controller.h"
#include "ui/views/controls/button/button.h"

namespace views {
class Label;
}  // namespace views

// Compact colored omnibox / tab pill badge showing the active Cookie Container
// name, accent dot, and optional active proxy pill (for example
// "Work - SOCKS5 :1080" or "Work - Direct").
//
// Hidden automatically on the default Personal container so everyday browsing
// stays boring and calm. Clicking or invoking the keyboard menu opens
// BoringContainerMenu with 16px rounded corners.
class BoringContainerBadge : public views::Button,
                             public views::ContextMenuController {
  METADATA_HEADER(BoringContainerBadge, views::Button)

 public:
  static constexpr int kHeight = 24;
  static constexpr float kRadius = kHeight / 2.0f;
  static constexpr int kHorizontalPadding = 8;
  static constexpr int kChildGap = 6;
  static constexpr int kMaxNameWidth = 104;
  static constexpr int kMaxNameWithProxyWidth = 188;

  explicit BoringContainerBadge(BoringContainerMenu::Delegate* menu_delegate);
  explicit BoringContainerBadge(
      std::unique_ptr<BoringContainerMenu::Delegate> owned_menu_delegate);
  BoringContainerBadge(const BoringContainerBadge&) = delete;
  BoringContainerBadge& operator=(const BoringContainerBadge&) = delete;
  ~BoringContainerBadge() override;

  // Returns false for the default Personal container (or empty IDs) so the
  // badge stays hidden unless the tab runs inside an isolated container.
  static bool ShouldShowForContainer(const BoringContainerItem& container);

  // Formats the visible badge label text ("Work", "Work - SOCKS5 :1080", or
  // "Work - Direct") using ASCII hyphen separators only.
  static std::u16string FormatBadgeText(const BoringContainerItem& container);

  // Updates badge visibility, accent dot, label, tooltip, and accessible name
  // from an explicit list of container snapshots.
  void SetContainerState(std::vector<BoringContainerItem> containers,
                         std::string_view active_container_id,
                         std::string_view current_host);

  // Convenience overload deriving container snapshots directly from
  // boring::containers::ContainerModel.
  void SetContainerStateFromModel(
      const boring::containers::ContainerModel& model,
      std::string_view active_container_id,
      std::string_view current_host);

  // Width occupied by the badge when visible, or 0 while hidden on Personal.
  int LayoutWidth() const;

  const BoringContainerItem& active_container() const {
    return active_container_;
  }
  const std::string& current_host() const { return current_host_; }
  bool IsMenuShowing() const;

  void ShowMenu(ui::mojom::MenuSourceType source_type);
  void CancelMenu();
  void SetAllowSiteRuleEdits(bool allow);

  // views::Button:
  gfx::Size CalculatePreferredSize(
      const views::SizeBounds& available_size) const override;
  void StateChanged(ButtonState old_state) override;
  void OnThemeChanged() override;
  void AddedToWidget() override;
  bool OnKeyPressed(const ui::KeyEvent& event) override;
  bool HandleAccessibleAction(const ui::AXActionData& action_data) override;

 private:
  // views::ContextMenuController:
  void ShowContextMenuForViewImpl(
      views::View* source,
      const gfx::Point& point,
      ui::mojom::MenuSourceType source_type) override;

  void InitializeView();
  void OnPressed();
  void OnMenuClosed();
  void UpdateLook();

  std::vector<BoringContainerItem> containers_;
  BoringContainerItem active_container_;
  std::string current_host_;

  raw_ptr<views::View> dot_view_ = nullptr;
  raw_ptr<views::Label> name_label_ = nullptr;
  // Declared before `menu_` so the menu is always destroyed before an owned
  // delegate (zero dangling raw_ptr during LocationBarView teardown).
  std::unique_ptr<BoringContainerMenu::Delegate> owned_menu_delegate_;
  std::unique_ptr<BoringContainerMenu> menu_;
  base::WeakPtrFactory<BoringContainerBadge> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_CONTAINER_BADGE_H_
