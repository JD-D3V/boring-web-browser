// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_container_menu.h"

#include <optional>
#include <utility>

#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "cc/paint/paint_flags.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/base/models/image_model.h"
#include "ui/base/models/menu_separator_types.h"
#include "ui/base/mojom/menu_source_type.mojom.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/geometry/point.h"
#include "ui/gfx/geometry/point_f.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rounded_corners_f.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/image/canvas_image_source.h"
#include "ui/views/controls/menu/menu_runner.h"
#include "ui/views/controls/menu/menu_types.h"
#include "ui/views/view.h"

namespace {

constexpr int kContainerRadioGroupId = 1;
constexpr int kMenuDotCanvasSize = 14;
constexpr float kMenuDotRadius = 4.0f;

SkColor ParseContainerAccent(std::string_view hex) {
  SkColor color = SkColorSetRGB(0x4f, 0x46, 0xe5);
  if (boring_ui::ParseGlassHexRgb(hex, &color)) {
    return color;
  }
  return color;
}

class ContainerMenuDotImageSource : public gfx::CanvasImageSource {
 public:
  explicit ContainerMenuDotImageSource(SkColor color)
      : gfx::CanvasImageSource(
            gfx::Size(kMenuDotCanvasSize, kMenuDotCanvasSize)),
        color_(color) {}

  void Draw(gfx::Canvas* canvas) override {
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);
    flags.setColor(color_);
    canvas->DrawCircle(
        gfx::PointF(size().width() / 2.0f, size().height() / 2.0f),
        kMenuDotRadius, flags);
  }

 private:
  const SkColor color_;
};

ui::ImageModel MakeContainerDotImage(std::string_view accent_hex) {
  return ui::ImageModel::FromImageSkia(
      gfx::CanvasImageSource::MakeImageSkia<ContainerMenuDotImageSource>(
          ParseContainerAccent(accent_hex)));
}

}  // namespace

// static
BoringContainerItem BoringContainerItem::FromContainer(
    const boring::containers::Container& container,
    std::string_view active_container_id,
    std::string_view site_rule_container_id) {
  BoringContainerItem item;
  item.id = container.id;
  item.name = container.name;
  item.icon_id = container.icon_id;
  item.accent_id = container.accent_id;
  item.accent_hex =
      std::string(boring::containers::AccentHexColor(container.accent_id));
  item.is_default = container.is_default;
  item.is_active = (!active_container_id.empty() &&
                    container.id == active_container_id);
  item.is_site_rule_target = (!site_rule_container_id.empty() &&
                              container.id == site_rule_container_id);
  return item;
}

// static
std::vector<BoringContainerItem> BoringContainerItem::FromModel(
    const boring::containers::ContainerModel& model,
    std::string_view active_container_id,
    std::string_view current_host) {
  std::string matched_rule_container;
  if (!current_host.empty()) {
    const boring::containers::SiteMatchResult match =
        model.MatchSiteRule(current_host);
    if (match.matched_rule) {
      matched_rule_container = match.container_id;
    }
  }
  std::vector<BoringContainerItem> items;
  items.reserve(model.containers().size());
  for (const boring::containers::Container& container : model.containers()) {
    items.push_back(FromContainer(container, active_container_id,
                                  matched_rule_container));
  }
  return items;
}

BoringContainerMenu::BoringContainerMenu(Delegate* delegate)
    : delegate_(delegate) {}

BoringContainerMenu::~BoringContainerMenu() {
  Cancel();
}

void BoringContainerMenu::Show(
    views::View* source,
    const gfx::Point& screen_point,
    ui::mojom::MenuSourceType source_type,
    const std::vector<BoringContainerItem>& containers,
    const BoringContainerItem& active_container,
    std::string_view current_host,
    base::OnceClosure on_closed) {
  Cancel();
  if (!source || !source->GetWidget()) {
    if (on_closed) {
      base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
          FROM_HERE, std::move(on_closed));
    }
    return;
  }

  containers_ = containers;
  active_container_ = active_container;
  const std::optional<std::string> normalized_host =
      boring::containers::NormalizeAndValidateRuleHost(current_host);
  current_host_ = normalized_host.value_or(std::string());
  on_closed_ = std::move(on_closed);

  BuildModels();

  runner_ = std::make_unique<views::MenuRunner>(
      menu_model_.get(),
      views::MenuRunner::HAS_MNEMONICS | views::MenuRunner::CONTEXT_MENU,
      base::BindRepeating(&BoringContainerMenu::OnMenuClosed,
                          weak_factory_.GetWeakPtr()));
  runner_->RunMenuAt(
      source->GetWidget(), nullptr, gfx::Rect(screen_point, gfx::Size()),
      views::MenuAnchorPosition::kTopLeft, source_type, gfx::NativeView(),
      gfx::RoundedCornersF(boring_ui::kPopupCornerRadius));
}

bool BoringContainerMenu::IsRunning() const {
  return runner_ && runner_->IsRunning();
}

void BoringContainerMenu::Cancel() {
  on_closed_.Reset();
  weak_factory_.InvalidateWeakPtrs();
  if (runner_) {
    runner_->Cancel();
    runner_.reset();
  }
  menu_model_.reset();
  open_in_submenu_model_.reset();
}

bool BoringContainerMenu::IsCommandIdChecked(int command_id) const {
  if (command_id == kAlwaysOpenSiteInContainer) {
    return !current_host_.empty() && active_container_.is_site_rule_target;
  }
  if (command_id >= kOpenInContainerCommandBase) {
    const size_t idx =
        static_cast<size_t>(command_id - kOpenInContainerCommandBase);
    if (idx < containers_.size()) {
      return containers_[idx].id == active_container_.id;
    }
  }
  return false;
}

bool BoringContainerMenu::IsCommandIdEnabled(int command_id) const {
  switch (command_id) {
    case kOpenCurrentSiteInSubmenu:
      return delegate_ != nullptr && !current_host_.empty() &&
             !containers_.empty();
    case kAlwaysOpenSiteInContainer:
      return delegate_ != nullptr && allow_site_rule_edits_ &&
             !current_host_.empty() && !active_container_.id.empty() &&
             !active_container_.is_default &&
             active_container_.id != boring::containers::kDefaultContainerId;
    case kClearContainerSiteData:
      // Never clear Chromium's standard default storage partition from the
      // container menu.
      return delegate_ != nullptr && !active_container_.id.empty() &&
             !active_container_.is_default &&
             active_container_.id != boring::containers::kDefaultContainerId;
    case kManageContainers:
      return delegate_ != nullptr;
    default: {
      if (command_id >= kOpenInContainerCommandBase) {
        const size_t idx =
            static_cast<size_t>(command_id - kOpenInContainerCommandBase);
        return delegate_ != nullptr && !current_host_.empty() &&
               idx < containers_.size();
      }
      return false;
    }
  }
}

void BoringContainerMenu::ExecuteCommand(int command_id, int /*event_flags*/) {
  if (!delegate_) {
    return;
  }
  if (command_id == kAlwaysOpenSiteInContainer) {
    if (allow_site_rule_edits_ && !current_host_.empty() &&
        !active_container_.id.empty() && !active_container_.is_default &&
        active_container_.id != boring::containers::kDefaultContainerId) {
      const bool enable = !active_container_.is_site_rule_target;
      delegate_->OnRequestAlwaysOpenSiteInContainer(
          current_host_, active_container_.id, enable);
    }
    return;
  }
  if (command_id == kClearContainerSiteData) {
    if (!active_container_.id.empty() && !active_container_.is_default &&
        active_container_.id != boring::containers::kDefaultContainerId) {
      delegate_->OnRequestClearContainerSiteData(active_container_.id);
    }
    return;
  }
  if (command_id == kManageContainers) {
    delegate_->OnRequestManageContainers();
    return;
  }
  if (command_id >= kOpenInContainerCommandBase) {
    const size_t idx =
        static_cast<size_t>(command_id - kOpenInContainerCommandBase);
    if (idx < containers_.size()) {
      delegate_->OnRequestOpenCurrentSiteInContainer(containers_[idx].id);
    }
  }
}

void BoringContainerMenu::BuildModels() {
  open_in_submenu_model_ = std::make_unique<ui::SimpleMenuModel>(this);
  for (size_t i = 0; i < containers_.size(); ++i) {
    const int cmd_id = kOpenInContainerCommandBase + static_cast<int>(i);
    open_in_submenu_model_->AddRadioItem(
        cmd_id, base::UTF8ToUTF16(containers_[i].name), kContainerRadioGroupId);
    open_in_submenu_model_->SetIconForCommandId(
        cmd_id, MakeContainerDotImage(containers_[i].accent_hex));
  }

  const std::u16string container_name =
      active_container_.name.empty()
          ? u"Container"
          : base::UTF8ToUTF16(active_container_.name);

  menu_model_ = std::make_unique<ui::SimpleMenuModel>(this);
  menu_model_->AddSubMenu(kOpenCurrentSiteInSubmenu,
                          u"Open current site in...",
                          open_in_submenu_model_.get());
  menu_model_->AddCheckItem(kAlwaysOpenSiteInContainer,
                            u"Always open this site in " + container_name);
  menu_model_->AddSeparator(ui::NORMAL_SEPARATOR);
  menu_model_->AddItem(
      kClearContainerSiteData,
      u"Clear " + container_name + u" cookies and site data");
  menu_model_->AddSeparator(ui::NORMAL_SEPARATOR);
  menu_model_->AddItem(kManageContainers, u"Manage containers");
}

void BoringContainerMenu::OnMenuClosed() {
  base::OnceClosure closed = std::move(on_closed_);
  // Defer runner reset so we do not destroy MenuRunner inside its own close
  // notification callback.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
                     [](base::WeakPtr<BoringContainerMenu> self,
                        base::OnceClosure on_closed) {
                       if (!self || self->IsRunning()) {
                         return;
                       }
                       self->runner_.reset();
                       if (on_closed) {
                         std::move(on_closed).Run();
                       }
                     },
                     weak_factory_.GetWeakPtr(), std::move(closed)));
}
