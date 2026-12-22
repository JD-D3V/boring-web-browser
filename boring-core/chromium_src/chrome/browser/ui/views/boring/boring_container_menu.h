// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_CONTAINER_MENU_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_CONTAINER_MENU_H_

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "components/boring/containers/container_model.h"
#include "ui/base/mojom/menu_source_type.mojom-forward.h"
#include "ui/menus/simple_menu_model.h"

namespace gfx {
class Point;
}

namespace views {
class MenuRunner;
class View;
}  // namespace views

// Lightweight display snapshot of a Cookie Container consumed by
// BoringContainerBadge and BoringContainerMenu.
struct BoringContainerItem {
  std::string id;
  std::string name;
  std::string icon_id;
  std::string accent_id;
  std::string accent_hex;
  bool is_default = false;
  bool is_active = false;
  bool is_site_rule_target = false;

  static BoringContainerItem FromContainer(
      const boring::containers::Container& container,
      std::string_view active_container_id,
      std::string_view site_rule_container_id = "");

  static std::vector<BoringContainerItem> FromModel(
      const boring::containers::ContainerModel& model,
      std::string_view active_container_id,
      std::string_view current_host = "");

  bool operator==(const BoringContainerItem& other) const = default;
};

// Click / context menu anchored to BoringContainerBadge in the omnibox or tab
// strip.
//
// Menu commands:
//   - "Open current site in..." (radio submenu of all containers with color
//     dots)
//   - "Always open this site in <Container>" (checkable auto-open rule toggle;
//     disabled on default Personal container or non-routable hosts)
//   - "Clear <Container> cookies and site data" (disabled on default container)
//   - "Manage containers"
//
// Uses 16px rounded opaque solid menu geometry (`boring_ui::kPopupCornerRadius`)
// and owns its SimpleMenuModel instances with strict destruction order so
// MenuRunner is always torn down before the models it references.
class BoringContainerMenu : public ui::SimpleMenuModel::Delegate {
 public:
  enum CommandId {
    kOpenCurrentSiteInSubmenu = 1,
    kAlwaysOpenSiteInContainer = 2,
    kClearContainerSiteData = 3,
    kManageContainers = 4,
    kOpenInContainerCommandBase = 100,
  };

  class Delegate {
   public:
    virtual ~Delegate() = default;
    virtual void OnRequestOpenCurrentSiteInContainer(
        const std::string& container_id) = 0;
    virtual void OnRequestAlwaysOpenSiteInContainer(
        const std::string& host,
        const std::string& container_id,
        bool enable) = 0;
    virtual void OnRequestClearContainerSiteData(
        const std::string& container_id) = 0;
    virtual void OnRequestManageContainers() = 0;
  };

  explicit BoringContainerMenu(Delegate* delegate);
  BoringContainerMenu(const BoringContainerMenu&) = delete;
  BoringContainerMenu& operator=(const BoringContainerMenu&) = delete;
  ~BoringContainerMenu() override;

  void Show(views::View* source,
            const gfx::Point& screen_point,
            ui::mojom::MenuSourceType source_type,
            const std::vector<BoringContainerItem>& containers,
            const BoringContainerItem& active_container,
            std::string_view current_host,
            base::OnceClosure on_closed = {});

  bool IsRunning() const;
  void Cancel();

  // Controls whether the "Always open this site in <Container>" toggle is
  // enabled. Disabled in off-the-record contexts so OTR never persists site
  // auto-open rules.
  void SetAllowSiteRuleEdits(bool allow) { allow_site_rule_edits_ = allow; }
  bool allow_site_rule_edits() const { return allow_site_rule_edits_; }

  // Exposed for inspection/testing of command enablement and labels without
  // opening a native menu HWND.
  const ui::SimpleMenuModel* menu_model() const { return menu_model_.get(); }
  const ui::SimpleMenuModel* open_in_submenu_model() const {
    return open_in_submenu_model_.get();
  }

  // ui::SimpleMenuModel::Delegate:
  bool IsCommandIdChecked(int command_id) const override;
  bool IsCommandIdEnabled(int command_id) const override;
  void ExecuteCommand(int command_id, int event_flags) override;

 private:
  void BuildModels();
  void OnMenuClosed();

  const raw_ptr<Delegate> delegate_;
  bool allow_site_rule_edits_ = true;
  std::vector<BoringContainerItem> containers_;
  BoringContainerItem active_container_;
  std::string current_host_;
  base::OnceClosure on_closed_;

  // Declared before `runner_` so MenuRunner is always destroyed first and
  // never dereferences a freed SimpleMenuModel during shutdown.
  std::unique_ptr<ui::SimpleMenuModel> open_in_submenu_model_;
  std::unique_ptr<ui::SimpleMenuModel> menu_model_;
  std::unique_ptr<views::MenuRunner> runner_;

  base::WeakPtrFactory<BoringContainerMenu> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_CONTAINER_MENU_H_
