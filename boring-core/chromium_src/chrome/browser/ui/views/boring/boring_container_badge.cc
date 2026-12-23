// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_container_badge.h"

#include <algorithm>
#include <utility>

#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "cc/paint/paint_flags.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "components/boring/containers/container_proxy.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/accessibility/ax_action_data.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/mojom/menu_source_type.mojom.h"
#include "ui/color/color_provider.h"
#include "ui/events/event.h"
#include "ui/events/keycodes/keyboard_codes.h"
#include "ui/gfx/canvas.h"
#include "ui/gfx/color_utils.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/point.h"
#include "ui/gfx/geometry/point_f.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rect_f.h"
#include "ui/gfx/geometry/size.h"
#include "ui/native_theme/native_theme.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/controls/focus_ring.h"
#include "ui/views/controls/highlight_path_generator.h"
#include "ui/views/controls/label.h"
#include "ui/views/layout/box_layout.h"

namespace {

constexpr int kDotBoxSize = 8;
constexpr float kDotRadius = 3.5f;
constexpr int kBadgeFontSize = 12;

SkColor ResolveBadgeAccent(std::string_view accent_hex) {
  SkColor color = SkColorSetRGB(0x4f, 0x46, 0xe5);
  if (boring_ui::ParseGlassHexRgb(accent_hex, &color)) {
    return color;
  }
  return color;
}

void SetBadgeFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

std::u16string BuildBadgeAccessibleName(const BoringContainerItem& item) {
  std::u16string name =
      item.name.empty() ? u"Container"
                        : (u"Container: " + base::UTF8ToUTF16(item.name));
  const std::string proxy_pill =
      boring::containers::FormatShortBadgeLabel(item.proxy);
  if (!proxy_pill.empty()) {
    name += u" (Proxy: ";
    name += base::UTF8ToUTF16(proxy_pill);
    name += u")";
  }
  return name;
}

std::u16string BuildBadgeTooltip(const BoringContainerItem& item,
                                 std::string_view current_host) {
  std::u16string tip =
      item.name.empty() ? u"Container" : base::UTF8ToUTF16(item.name);
  tip += u" container";
  if (!current_host.empty()) {
    tip += u" for ";
    tip += base::UTF8ToUTF16(current_host);
  }
  tip += u" (isolated cookies and site data)";

  const std::string proxy_pill =
      boring::containers::FormatShortBadgeLabel(item.proxy);
  if (!proxy_pill.empty()) {
    tip += u" - Proxy: ";
    tip += base::UTF8ToUTF16(proxy_pill);
    const std::string dns_note =
        boring::containers::DescribeDnsPrivacyNote(item.proxy);
    if (!dns_note.empty()) {
      tip += u". ";
      tip += base::UTF8ToUTF16(dns_note);
    }
  }
  return tip;
}

class ContainerBadgeDotView : public views::View {
  METADATA_HEADER(ContainerBadgeDotView, views::View)

 public:
  ContainerBadgeDotView() {
    SetCanProcessEventsWithinSubtree(false);
    SetPreferredSize(gfx::Size(kDotBoxSize, kDotBoxSize));
  }

  ContainerBadgeDotView(const ContainerBadgeDotView&) = delete;
  ContainerBadgeDotView& operator=(const ContainerBadgeDotView&) = delete;
  ~ContainerBadgeDotView() override = default;

  void SetColor(SkColor color) {
    if (color_ == color) {
      return;
    }
    color_ = color;
    SchedulePaint();
  }

  void OnPaint(gfx::Canvas* canvas) override {
    const gfx::RectF bounds(GetLocalBounds());
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);
    flags.setColor(color_);
    canvas->DrawCircle(bounds.CenterPoint(), kDotRadius, flags);
  }

 private:
  SkColor color_ = SkColorSetRGB(0x4f, 0x46, 0xe5);
};

BEGIN_METADATA(ContainerBadgeDotView)
END_METADATA

class ContainerBadgeBackground : public views::Background {
 public:
  ContainerBadgeBackground(SkColor accent_color, bool hot, bool menu_open)
      : accent_color_(accent_color), hot_(hot), menu_open_(menu_open) {}

  void Paint(gfx::Canvas* canvas, views::View* view) const override {
    const ui::ColorProvider* colors = view->GetColorProvider();
    if (!colors) {
      return;
    }
    const ui::NativeTheme* native_theme =
        ui::NativeTheme::GetInstanceForNativeUi();
    const bool high_contrast =
        native_theme && native_theme->preferred_contrast() ==
                            ui::NativeTheme::PreferredContrast::kMore;

    const gfx::RectF bounds(view->GetLocalBounds());
    const float radius = bounds.height() / 2.0f;
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);

    if (high_contrast) {
      flags.setColor(colors->GetColor(kColorToolbar));
      canvas->DrawRoundRect(bounds, radius, flags);
      gfx::RectF edge = bounds;
      edge.Inset(0.5f);
      flags.setStyle(cc::PaintFlags::kStroke_Style);
      flags.setStrokeWidth(1.5f);
      flags.setColor(colors->GetColor(kColorBoringEdge));
      canvas->DrawRoundRect(edge, std::max(0.0f, radius - 0.5f), flags);
      return;
    }

    const bool use_glass = boring_ui::ShouldUseBoringGlass(view->GetWidget());
    const SkColor surface =
        use_glass ? boring_ui::GlassToolbarColor(colors)
                  : colors->GetColor(kColorToolbar);
    const bool dark = boring_ui::IsDarkGlassSurface(colors);
    float wash = dark ? 0.18f : 0.12f;
    if (menu_open_) {
      wash = dark ? 0.28f : 0.20f;
    } else if (hot_) {
      wash = dark ? 0.24f : 0.17f;
    }

    const SkColor fill = color_utils::AlphaBlend(
        SkColorSetA(accent_color_, SK_AlphaOPAQUE), surface, wash);
    flags.setColor(fill);
    canvas->DrawRoundRect(bounds, radius, flags);

    gfx::RectF outline = bounds;
    outline.Inset(0.5f);
    flags.setStyle(cc::PaintFlags::kStroke_Style);
    flags.setStrokeWidth(1.0f);
    flags.setColor(SkColorSetA(accent_color_, dark ? 0x80 : 0x5C));
    canvas->DrawRoundRect(outline, std::max(0.0f, radius - 0.5f), flags);
  }

 private:
  const SkColor accent_color_;
  const bool hot_;
  const bool menu_open_;
};

}  // namespace

BoringContainerBadge::BoringContainerBadge(
    BoringContainerMenu::Delegate* menu_delegate)
    : views::Button(views::Button::PressedCallback()),
      menu_(std::make_unique<BoringContainerMenu>(menu_delegate)) {
  InitializeView();
}

BoringContainerBadge::BoringContainerBadge(
    std::unique_ptr<BoringContainerMenu::Delegate> owned_menu_delegate)
    : views::Button(views::Button::PressedCallback()),
      owned_menu_delegate_(std::move(owned_menu_delegate)),
      menu_(
          std::make_unique<BoringContainerMenu>(owned_menu_delegate_.get())) {
  InitializeView();
}

void BoringContainerBadge::InitializeView() {
  SetCallback(base::BindRepeating(&BoringContainerBadge::OnPressed,
                                  base::Unretained(this)));
  set_context_menu_controller(this);
  SetFocusBehavior(FocusBehavior::ALWAYS);

  auto* layout = SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kHorizontal,
      gfx::Insets::VH(0, kHorizontalPadding), kChildGap));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);

  dot_view_ = AddChildView(std::make_unique<ContainerBadgeDotView>());

  name_label_ = AddChildView(std::make_unique<views::Label>());
  name_label_->SetEnabledColor(kColorOmniboxText);
  name_label_->SetAutoColorReadabilityEnabled(false);
  name_label_->SetSubpixelRenderingEnabled(false);
  name_label_->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  name_label_->SetElideBehavior(gfx::ELIDE_TAIL);
  name_label_->SetMultiLine(false);
  name_label_->SetAllowCharacterBreak(false);
  name_label_->SetMaximumWidthSingleLine(kMaxNameWidth);
  name_label_->SetCanProcessEventsWithinSubtree(false);
  SetBadgeFont(name_label_, kBadgeFontSize, gfx::Font::Weight::SEMIBOLD);

  views::InstallRoundRectHighlightPathGenerator(this, gfx::Insets(), kRadius);
  if (views::FocusRing* ring = views::FocusRing::Get(this)) {
    ring->SetOutsetFocusRingDisabled(true);
    ring->SetHaloInset(1);
  }

  GetViewAccessibility().SetRole(ax::mojom::Role::kButton);
  GetViewAccessibility().SetHasPopup(ax::mojom::HasPopup::kMenu);
  GetViewAccessibility().SetIsCollapsed();
  GetViewAccessibility().SetName(u"Container");

  // Default state is Personal (hidden) so everyday browsing stays boring and
  // calm until an isolated container is active.
  SetVisible(false);
}

BoringContainerBadge::~BoringContainerBadge() {
  set_context_menu_controller(nullptr);
  if (menu_) {
    menu_->Cancel();
  }
  menu_.reset();
  owned_menu_delegate_.reset();
}

// static
bool BoringContainerBadge::ShouldShowForContainer(
    const BoringContainerItem& container) {
  return !container.id.empty() && !container.is_default &&
         container.id != boring::containers::kDefaultContainerId;
}

// static
std::u16string BoringContainerBadge::FormatBadgeText(
    const BoringContainerItem& container) {
  std::u16string label = base::UTF8ToUTF16(container.name);
  const std::string proxy_pill =
      boring::containers::FormatShortBadgeLabel(container.proxy);
  if (!proxy_pill.empty()) {
    if (!label.empty()) {
      label += u" - ";
    }
    label += base::UTF8ToUTF16(proxy_pill);
  }
  return label;
}

void BoringContainerBadge::SetContainerState(
    std::vector<BoringContainerItem> containers,
    std::string_view active_container_id,
    std::string_view current_host) {
  containers_ = std::move(containers);
  current_host_ = std::string(current_host);

  BoringContainerItem resolved;
  for (const BoringContainerItem& item : containers_) {
    if (item.id == active_container_id) {
      resolved = item;
      break;
    }
  }
  if (resolved.id.empty() && !active_container_id.empty()) {
    resolved.id = std::string(active_container_id);
    resolved.is_default =
        (resolved.id == boring::containers::kDefaultContainerId);
    resolved.name = resolved.is_default
                        ? std::string(boring::containers::kDefaultContainerName)
                        : resolved.id;
    resolved.accent_id = std::string(boring::containers::kDefaultAccentId);
    resolved.accent_hex = std::string(
        boring::containers::AccentHexColor(resolved.accent_id));
  }
  active_container_ = std::move(resolved);

  const bool show = ShouldShowForContainer(active_container_);
  if (show) {
    const bool has_proxy_pill =
        !boring::containers::FormatShortBadgeLabel(active_container_.proxy)
             .empty();
    name_label_->SetMaximumWidthSingleLine(
        has_proxy_pill ? kMaxNameWithProxyWidth : kMaxNameWidth);
    name_label_->SetText(FormatBadgeText(active_container_));
    static_cast<ContainerBadgeDotView*>(dot_view_.get())
        ->SetColor(ResolveBadgeAccent(active_container_.accent_hex));
    GetViewAccessibility().SetName(BuildBadgeAccessibleName(active_container_));
    SetTooltipText(BuildBadgeTooltip(active_container_, current_host_));
  } else {
    CancelMenu();
    name_label_->SetMaximumWidthSingleLine(kMaxNameWidth);
    name_label_->SetText(std::u16string());
    GetViewAccessibility().SetName(u"Personal container");
    SetTooltipText(std::u16string());
  }

  if (show != GetVisible()) {
    SetVisible(show);
    if (parent()) {
      parent()->InvalidateLayout();
    }
  }
  UpdateLook();
  PreferredSizeChanged();
}

void BoringContainerBadge::SetContainerStateFromModel(
    const boring::containers::ContainerModel& model,
    std::string_view active_container_id,
    std::string_view current_host) {
  SetContainerState(
      BoringContainerItem::FromModel(model, active_container_id, current_host),
      active_container_id, current_host);
}

int BoringContainerBadge::LayoutWidth() const {
  return GetVisible() ? GetPreferredSize().width() : 0;
}

bool BoringContainerBadge::IsMenuShowing() const {
  return menu_ && menu_->IsRunning();
}

void BoringContainerBadge::ShowMenu(ui::mojom::MenuSourceType source_type) {
  if (!menu_ || !GetVisible() || !GetWidget()) {
    return;
  }
  if (menu_->IsRunning()) {
    CancelMenu();
    return;
  }
  const gfx::Point anchor_pt = GetBoundsInScreen().bottom_left();
  GetViewAccessibility().SetIsExpanded();
  menu_->Show(this, anchor_pt, source_type, containers_, active_container_,
              current_host_,
              base::BindOnce(&BoringContainerBadge::OnMenuClosed,
                             weak_factory_.GetWeakPtr()));
  UpdateLook();
}

void BoringContainerBadge::CancelMenu() {
  if (menu_) {
    menu_->Cancel();
  }
  GetViewAccessibility().SetIsCollapsed();
  UpdateLook();
}

void BoringContainerBadge::SetAllowSiteRuleEdits(bool allow) {
  if (menu_) {
    menu_->SetAllowSiteRuleEdits(allow);
  }
}

gfx::Size BoringContainerBadge::CalculatePreferredSize(
    const views::SizeBounds& available_size) const {
  return gfx::Size(
      views::Button::CalculatePreferredSize(available_size).width(), kHeight);
}

void BoringContainerBadge::StateChanged(ButtonState old_state) {
  views::Button::StateChanged(old_state);
  UpdateLook();
}

void BoringContainerBadge::OnThemeChanged() {
  views::Button::OnThemeChanged();
  UpdateLook();
}

void BoringContainerBadge::AddedToWidget() {
  views::Button::AddedToWidget();
  UpdateLook();
}

bool BoringContainerBadge::OnKeyPressed(const ui::KeyEvent& event) {
  if (event.key_code() == ui::VKEY_APPS ||
      (event.key_code() == ui::VKEY_F10 && event.IsShiftDown())) {
    ShowMenu(ui::mojom::MenuSourceType::kKeyboard);
    return true;
  }
  return views::Button::OnKeyPressed(event);
}

bool BoringContainerBadge::HandleAccessibleAction(
    const ui::AXActionData& action_data) {
  if (action_data.action == ax::mojom::Action::kExpand) {
    ShowMenu(ui::mojom::MenuSourceType::kKeyboard);
    return true;
  }
  if (action_data.action == ax::mojom::Action::kCollapse) {
    CancelMenu();
    return true;
  }
  return views::Button::HandleAccessibleAction(action_data);
}

void BoringContainerBadge::ShowContextMenuForViewImpl(
    views::View* /*source*/,
    const gfx::Point& point,
    ui::mojom::MenuSourceType source_type) {
  if (!menu_ || !GetVisible() || !GetWidget()) {
    return;
  }
  GetViewAccessibility().SetIsExpanded();
  menu_->Show(this, point, source_type, containers_, active_container_,
              current_host_,
              base::BindOnce(&BoringContainerBadge::OnMenuClosed,
                             weak_factory_.GetWeakPtr()));
  UpdateLook();
}

void BoringContainerBadge::OnPressed() {
  ShowMenu(ui::mojom::MenuSourceType::kMouse);
}

void BoringContainerBadge::OnMenuClosed() {
  GetViewAccessibility().SetIsCollapsed();
  UpdateLook();
}

void BoringContainerBadge::UpdateLook() {
  if (!GetVisible()) {
    SetBackground(nullptr);
    return;
  }
  const ButtonState state = GetState();
  const bool hot = state == STATE_HOVERED || state == STATE_PRESSED;
  SetBackground(std::make_unique<ContainerBadgeBackground>(
      ResolveBadgeAccent(active_container_.accent_hex), hot, IsMenuShowing()));
  SchedulePaint();
}

BEGIN_METADATA(BoringContainerBadge)
END_METADATA
