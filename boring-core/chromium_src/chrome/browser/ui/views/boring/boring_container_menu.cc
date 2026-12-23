// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_container_menu.h"

#include <optional>
#include <utility>

#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "cc/paint/paint_flags.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/base/models/image_model.h"
#include "ui/base/models/menu_separator_types.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/mojom/menu_source_type.mojom.h"
#include "ui/events/event.h"
#include "ui/events/keycodes/keyboard_codes.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/point.h"
#include "ui/gfx/geometry/point_f.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rounded_corners_f.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/image/canvas_image_source.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/controls/button/label_button.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/menu/menu_runner.h"
#include "ui/views/controls/menu/menu_types.h"
#include "ui/views/controls/separator.h"
#include "ui/views/controls/textfield/textfield.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view.h"

namespace {

constexpr int kContainerRadioGroupId = 1;
constexpr int kProxyModeRadioGroupId = 2;
constexpr int kMenuDotCanvasSize = 14;
constexpr float kMenuDotRadius = 4.0f;
constexpr int kProxyPopupWidth = 340;
constexpr int kProxyPopupPadding = 12;

void SetProxyPopupLabelFont(views::Label* label,
                            int size,
                            gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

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
  item.proxy = container.proxy;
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

BoringContainerProxyPopup::BoringContainerProxyPopup(
    views::View* anchor,
    const std::string& container_name,
    const boring::containers::ContainerProxyConfig& initial_proxy,
    SubmitCallback on_submit,
    base::OnceClosure on_closed)
    : on_submit_(std::move(on_submit)),
      on_closed_(std::move(on_closed)),
      owner_widget_(anchor && anchor->GetWidget()
                        ? anchor->GetWidget()->GetWeakPtr()
                        : nullptr) {
  delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      anchor, views::BubbleBorder::TOP_RIGHT);
  const std::u16string title =
      container_name.empty()
          ? u"Container proxy"
          : (u"Proxy for " + base::UTF8ToUTF16(container_name));
  delegate_->SetAccessibleTitle(title);
  delegate_->SetShowTitle(false);
  delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  delegate_->SetEnableArrowKeyTraversal(true);
  delegate_->set_margins(gfx::Insets());
  delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);
  delegate_->set_fixed_width(kProxyPopupWidth);

  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      owner_widget_.get(), ui::kColorBubbleBackground));
  auto* layout = contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical,
      gfx::Insets(kProxyPopupPadding), 8));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);

  auto* heading = contents->AddChildView(std::make_unique<views::Label>(title));
  heading->SetEnabledColor(kColorBoringShelfText);
  heading->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  SetProxyPopupLabelFont(heading, 14, gfx::Font::Weight::SEMIBOLD);

  auto* spec_label = contents->AddChildView(std::make_unique<views::Label>(
      u"Proxy server (blank to inherit, direct, or scheme://host:port)"));
  spec_label->SetEnabledColor(kColorBoringShelfHeading);
  spec_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  spec_label->SetMultiLine(true);
  SetProxyPopupLabelFont(spec_label, 12, gfx::Font::Weight::MEDIUM);

  spec_field_ = contents->AddChildView(std::make_unique<views::Textfield>());
  spec_field_->SetPlaceholderText(u"socks5://127.0.0.1:1080");
  spec_field_->SetText(base::UTF8ToUTF16(
      boring::containers::FormatContainerProxySpec(initial_proxy)));
  spec_field_->SelectAll(false);
  spec_field_->SetController(this);
  spec_field_->GetViewAccessibility().SetName(u"Proxy server address");

  auto* bypass_label = contents->AddChildView(std::make_unique<views::Label>(
      u"Bypass hosts (optional, comma-separated)"));
  bypass_label->SetEnabledColor(kColorBoringShelfHeading);
  bypass_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  SetProxyPopupLabelFont(bypass_label, 12, gfx::Font::Weight::MEDIUM);

  bypass_field_ = contents->AddChildView(std::make_unique<views::Textfield>());
  bypass_field_->SetPlaceholderText(u"localhost, 127.0.0.1, .local");
  bypass_field_->SetText(
      base::UTF8ToUTF16(boring::containers::FormatBypassRules(initial_proxy)));
  bypass_field_->SetController(this);
  bypass_field_->GetViewAccessibility().SetName(u"Proxy bypass hosts");

  validation_label_ = contents->AddChildView(std::make_unique<views::Label>());
  validation_label_->SetEnabledColor(kColorBoringPassportBad);
  validation_label_->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  validation_label_->SetMultiLine(true);
  validation_label_->SetVisible(false);
  SetProxyPopupLabelFont(validation_label_, 12, gfx::Font::Weight::MEDIUM);

  dns_note_label_ = contents->AddChildView(std::make_unique<views::Label>(
      base::UTF8ToUTF16(
          boring::containers::DescribeDnsPrivacyNote(initial_proxy))));
  dns_note_label_->SetEnabledColor(kColorBoringShelfHeading);
  dns_note_label_->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  dns_note_label_->SetMultiLine(true);
  SetProxyPopupLabelFont(dns_note_label_, 11, gfx::Font::Weight::NORMAL);

  auto* sep = contents->AddChildView(std::make_unique<views::Separator>());
  sep->SetColorId(kColorBoringShelfEdge);

  auto* actions =
      contents->AddChildView(std::make_unique<views::BoxLayoutView>());
  actions->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  actions->SetMainAxisAlignment(views::BoxLayout::MainAxisAlignment::kEnd);
  actions->SetBetweenChildSpacing(8);

  auto* cancel_btn = actions->AddChildView(std::make_unique<views::MdTextButton>(
      base::BindRepeating(&BoringContainerProxyPopup::OnCancel,
                          base::Unretained(this)),
      u"Cancel"));
  cancel_btn->SetCornerRadius(boring_ui::kPopupRowRadius);

  auto* submit_btn = actions->AddChildView(std::make_unique<views::MdTextButton>(
      base::BindRepeating(&BoringContainerProxyPopup::OnSubmit,
                          base::Unretained(this)),
      u"Apply"));
  submit_btn->SetStyle(ui::ButtonStyle::kProminent);
  submit_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
  submit_button_ = submit_btn;

  delegate_->SetInitiallyFocusedView(spec_field_);
  delegate_->SetContentsView(std::move(contents));
  UpdateValidationState();
}

BoringContainerProxyPopup::~BoringContainerProxyPopup() {
  weak_factory_.InvalidateWeakPtrs();
  if (spec_field_) {
    spec_field_->SetController(nullptr);
    spec_field_ = nullptr;
  }
  if (bypass_field_) {
    bypass_field_->SetController(nullptr);
    bypass_field_ = nullptr;
  }
  validation_label_ = nullptr;
  dns_note_label_ = nullptr;
  submit_button_ = nullptr;
  widget_.reset();
}

void BoringContainerProxyPopup::Show() {
  if (!owner_widget_ || owner_widget_->IsClosed()) {
    return;
  }
  widget_ = views::BubbleDialogDelegate::CreateBubble(
      delegate_.get(),
      base::BindOnce(&BoringContainerProxyPopup::OnCloseRequested,
                     weak_factory_.GetWeakPtr()));
  widget_->Show();
}

void BoringContainerProxyPopup::Close() {
  if (widget_ && !widget_->IsClosed()) {
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

void BoringContainerProxyPopup::ContentsChanged(
    views::Textfield* /*sender*/,
    const std::u16string& /*new_contents*/) {
  UpdateValidationState();
}

bool BoringContainerProxyPopup::HandleKeyEvent(
    views::Textfield* /*sender*/,
    const ui::KeyEvent& key_event) {
  if (key_event.type() != ui::EventType::kKeyPressed) {
    return false;
  }
  if (key_event.key_code() == ui::VKEY_RETURN) {
    OnSubmit();
    return true;
  }
  if (key_event.key_code() == ui::VKEY_ESCAPE) {
    OnCancel();
    return true;
  }
  return false;
}

void BoringContainerProxyPopup::UpdateValidationState() {
  if (!spec_field_ || !bypass_field_ || !validation_label_ ||
      !dns_note_label_ || !submit_button_) {
    return;
  }
  const std::string raw_spec = base::UTF16ToUTF8(spec_field_->GetText());
  const std::string raw_bypass = base::UTF16ToUTF8(bypass_field_->GetText());
  const boring::containers::ProxyParseResult parsed =
      boring::containers::ParseContainerProxySpec(raw_spec, raw_bypass);
  if (parsed.ok()) {
    validation_label_->SetText(std::u16string());
    validation_label_->SetVisible(false);
    dns_note_label_->SetText(base::UTF8ToUTF16(
        boring::containers::DescribeDnsPrivacyNote(parsed.config)));
    submit_button_->SetEnabled(true);
  } else {
    validation_label_->SetText(base::UTF8ToUTF16(parsed.message));
    validation_label_->SetVisible(true);
    submit_button_->SetEnabled(false);
  }
}

void BoringContainerProxyPopup::OnSubmit() {
  if (!spec_field_ || !bypass_field_) {
    return;
  }
  const std::string raw_spec = base::UTF16ToUTF8(spec_field_->GetText());
  const std::string raw_bypass = base::UTF16ToUTF8(bypass_field_->GetText());
  const boring::containers::ProxyParseResult parsed =
      boring::containers::ParseContainerProxySpec(raw_spec, raw_bypass);
  if (!parsed.ok()) {
    UpdateValidationState();
    return;
  }
  base::WeakPtr<BoringContainerProxyPopup> self = weak_factory_.GetWeakPtr();
  if (on_submit_) {
    std::move(on_submit_).Run(parsed.config);
  }
  if (self) {
    Close();
  }
}

void BoringContainerProxyPopup::OnCancel() {
  Close();
}

void BoringContainerProxyPopup::OnCloseRequested(
    views::Widget::ClosedReason /*reason*/) {
  if (on_closed_) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, std::move(on_closed_));
  }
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

  anchor_tracker_.SetView(source);
  anchor_widget_ = source->GetWidget()->GetWeakPtr();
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
  proxy_popup_.reset();
  menu_model_.reset();
  proxy_submenu_model_.reset();
  open_in_submenu_model_.reset();
  anchor_tracker_.SetView(nullptr);
  anchor_widget_.reset();
}

bool BoringContainerMenu::IsCommandIdChecked(int command_id) const {
  if (command_id == kAlwaysOpenSiteInContainer) {
    return !current_host_.empty() && active_container_.is_site_rule_target;
  }
  if (command_id == kProxyModeInherit) {
    return active_container_.proxy.mode ==
           boring::containers::ContainerProxyMode::kInherit;
  }
  if (command_id == kProxyModeDirect) {
    return active_container_.proxy.mode ==
           boring::containers::ContainerProxyMode::kDirect;
  }
  if (command_id == kProxySetFixedServer) {
    return active_container_.proxy.mode ==
           boring::containers::ContainerProxyMode::kFixedServer;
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
    case kProxySubmenu:
    case kProxyModeInherit:
    case kProxyModeDirect:
    case kProxySetFixedServer:
      return delegate_ != nullptr && allow_site_rule_edits_ &&
             !active_container_.id.empty() && !active_container_.is_default &&
             active_container_.id != boring::containers::kDefaultContainerId;
    case kProxyDnsNote:
      return false;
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
  if (command_id == kProxyModeInherit) {
    if (allow_site_rule_edits_ && !active_container_.id.empty() &&
        !active_container_.is_default &&
        active_container_.id != boring::containers::kDefaultContainerId) {
      delegate_->OnRequestSetContainerProxy(
          active_container_.id, boring::containers::MakeInheritProxyConfig());
    }
    return;
  }
  if (command_id == kProxyModeDirect) {
    if (allow_site_rule_edits_ && !active_container_.id.empty() &&
        !active_container_.is_default &&
        active_container_.id != boring::containers::kDefaultContainerId) {
      delegate_->OnRequestSetContainerProxy(
          active_container_.id, boring::containers::MakeDirectProxyConfig());
    }
    return;
  }
  if (command_id == kProxySetFixedServer) {
    if (allow_site_rule_edits_ && !active_container_.id.empty() &&
        !active_container_.is_default &&
        active_container_.id != boring::containers::kDefaultContainerId) {
      base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
          FROM_HERE,
          base::BindOnce(&BoringContainerMenu::ShowProxyPopup,
                         weak_factory_.GetWeakPtr(), active_container_));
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

  proxy_submenu_model_ = std::make_unique<ui::SimpleMenuModel>(this);
  proxy_submenu_model_->AddRadioItem(
      kProxyModeInherit, u"Inherit system / profile proxy",
      kProxyModeRadioGroupId);
  proxy_submenu_model_->AddRadioItem(
      kProxyModeDirect, u"Direct (bypass system proxy)",
      kProxyModeRadioGroupId);
  const std::string active_proxy_label =
      boring::containers::FormatShortBadgeLabel(active_container_.proxy);
  const std::u16string fixed_label =
      active_container_.proxy.mode ==
                  boring::containers::ContainerProxyMode::kFixedServer &&
              !active_proxy_label.empty()
          ? (u"Set proxy server (" + base::UTF8ToUTF16(active_proxy_label) +
             u")...")
          : u"Set proxy server...";
  proxy_submenu_model_->AddRadioItem(kProxySetFixedServer, fixed_label,
                                     kProxyModeRadioGroupId);
  proxy_submenu_model_->AddSeparator(ui::NORMAL_SEPARATOR);
  proxy_submenu_model_->AddItem(
      kProxyDnsNote, base::UTF8ToUTF16(
                         boring::containers::DescribeDnsPrivacyNote(
                             active_container_.proxy)));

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
  const std::u16string proxy_submenu_title =
      active_proxy_label.empty()
          ? u"Container proxy"
          : (u"Container proxy (" + base::UTF8ToUTF16(active_proxy_label) +
             u")");
  menu_model_->AddSubMenu(kProxySubmenu, proxy_submenu_title,
                          proxy_submenu_model_.get());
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

void BoringContainerMenu::ShowProxyPopup(BoringContainerItem container) {
  views::View* anchor = anchor_tracker_.view();
  if (!anchor || !anchor_widget_ || anchor_widget_->IsClosed()) {
    return;
  }
  proxy_popup_.reset();
  proxy_popup_ = std::make_unique<BoringContainerProxyPopup>(
      anchor, container.name, container.proxy,
      base::BindOnce(&BoringContainerMenu::OnProxyPopupSubmitted,
                     weak_factory_.GetWeakPtr(), container.id),
      base::BindOnce(&BoringContainerMenu::OnProxyPopupClosed,
                     weak_factory_.GetWeakPtr()));
  proxy_popup_->Show();
}

void BoringContainerMenu::OnProxyPopupSubmitted(
    const std::string& container_id,
    const boring::containers::ContainerProxyConfig& proxy) {
  if (!delegate_ || !allow_site_rule_edits_ || container_id.empty() ||
      container_id == boring::containers::kDefaultContainerId) {
    return;
  }
  delegate_->OnRequestSetContainerProxy(container_id, proxy);
}

void BoringContainerMenu::OnProxyPopupClosed() {
  proxy_popup_.reset();
}
