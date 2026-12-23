// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_workspace_strip.h"

#include <algorithm>
#include <map>
#include <set>
#include <utility>

#include "base/auto_reset.h"
#include "base/functional/bind.h"
#include "base/no_destructor.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "cc/paint/paint_flags.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/layout_constants.h"
#include "chrome/browser/ui/performance_controls/tab_resource_usage_tab_helper.h"
#include "chrome/browser/ui/tabs/tab_enums.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/tabs/tab_strip_user_gesture_details.h"
#include "chrome/browser/ui/views/boring/boring_glass.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "components/boring/i18n/i18n.h"
#include "components/tab_groups/tab_group_id.h"
#include "components/tabs/public/tab_interface.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/models/image_model.h"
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
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/rect_f.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/vector_icon_types.h"
#include "ui/native_theme/native_theme.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/controls/focus_ring.h"
#include "ui/views/controls/highlight_path_generator.h"
#include "ui/views/controls/image_view.h"
#include "ui/views/controls/label.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view_class_properties.h"
#include "ui/views/view_utils.h"

namespace {

constexpr int kStripGap = 4;
constexpr int kSectionTopMargin = 8;
constexpr int kSectionBottomMargin = 8;
constexpr int kPillHorizontalPadding = 8;
constexpr int kPillChildGap = 6;
constexpr int kPillDotBox = 10;
constexpr int kPillIconSize = 14;
constexpr int kAddButtonHeight = 28;
constexpr int kAddButtonRadius = 10;

std::map<BrowserWindowInterface*, BoringWorkspaceStrip*>& Strips() {
  static base::NoDestructor<
      std::map<BrowserWindowInterface*, BoringWorkspaceStrip*>>
      strips;
  return *strips;
}

void SetPillFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

// Plain antialiasing matches BoringSideEarlierSection and BoringNewTabRow so
// labels painted over translucent Acrylic side rails never render heavier.
void DisableSubpixelText(views::View* view) {
  if (auto* label = views::AsViewClass<views::Label>(view)) {
    label->SetSubpixelRenderingEnabled(false);
  }
  for (views::View* child : view->children()) {
    DisableSubpixelText(child);
  }
}

SkColor ParseAccentColor(std::string_view accent_hex) {
  SkColor color = SkColorSetRGB(0x4f, 0x46, 0xe5);
  if (boring_ui::ParseGlassHexRgb(accent_hex, &color)) {
    return color;
  }
  return color;
}

const gfx::VectorIcon& VectorIconForWorkspace(std::string_view icon_id) {
  if (icon_id == "home") {
    return kHomeIcon;
  }
  if (icon_id == "briefcase") {
    return kBoringBoxIcon;
  }
  if (icon_id == "book") {
    return kBoringBookIcon;
  }
  if (icon_id == "code") {
    return kBoringCodeIcon;
  }
  if (icon_id == "globe") {
    return kGlobeIcon;
  }
  if (icon_id == "flask") {
    return kBoringToolsIcon;
  }
  if (icon_id == "star") {
    return kStarIcon;
  }
  if (icon_id == "shield") {
    return kBoringProtectionIcon;
  }
  if (icon_id == "folder") {
    return kBoringFolderIcon;
  }
  if (icon_id == "music") {
    return kBoringDocIcon;
  }
  if (icon_id == "shopping") {
    return kBoringCardIcon;
  }
  if (icon_id == "chat") {
    return kBoringMailIcon;
  }
  return kBoringFolderIcon;
}

boring::workspaces::TabId TabIdFromInterface(const tabs::TabInterface* tab) {
  if (!tab) {
    return boring::workspaces::kInvalidTabId;
  }
  const int32_t raw = tab->GetHandle().raw_value();
  return raw > 0 ? static_cast<boring::workspaces::TabId>(raw)
                 : boring::workspaces::kInvalidTabId;
}

uint64_t ReadTabMemoryBytes(tabs::TabInterface* tab) {
  if (!tab) {
    return 0;
  }
  TabResourceUsageTabHelper* helper = TabResourceUsageTabHelper::From(tab);
  if (!helper) {
    return 0;
  }
  return helper->GetMemoryUsage().InBytes();
}

boring::workspaces::WorkspaceTab BuildWorkspaceTab(TabStripModel* model,
                                                   tabs::TabInterface* tab,
                                                   int index) {
  boring::workspaces::WorkspaceTab out;
  out.id = TabIdFromInterface(tab);
  if (!tab) {
    return out;
  }
  out.url = tab->GetURL().spec();
  out.title = base::UTF16ToUTF8(tab->GetTitle());
  if (model && index >= 0 && index < model->count()) {
    out.pinned = model->IsTabPinned(index);
    if (std::optional<tab_groups::TabGroupId> grp =
            model->GetTabGroupForTab(index)) {
      out.group_id = grp->ToString();
    }
  }
  return out;
}

boring::i18n::Locale CurrentWorkspaceLocale() {
  return boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
}

std::u16string BuildAccessiblePillName(
    const boring::workspaces::WorkspacePillSummary& summary,
    const boring::performance::WorkspaceMemorySummary& memory_summary) {
  const boring::i18n::Locale locale = CurrentWorkspaceLocale();
  const std::u16string name = base::UTF8ToUTF16(summary.name);
  const std::u16string count = base::NumberToString16(summary.tab_count);
  std::u16string text = boring::i18n::FormatString16(
      summary.tab_count == 1 ? boring::i18n::StringId::kWorkspacesPillA11yOne
                             : boring::i18n::StringId::kWorkspacesPillA11yMany,
      locale, {std::u16string_view(name), std::u16string_view(count)});
  const std::string ram_badge =
      boring::performance::FormatCompactBadge(memory_summary);
  if (!ram_badge.empty()) {
    text += u", ";
    text += base::UTF8ToUTF16(ram_badge);
  }
  if (summary.is_active) {
    text = boring::i18n::FormatString16(
        boring::i18n::StringId::kWorkspacesPillA11yActive, locale,
        {std::u16string_view(text)});
  }
  return text;
}

std::u16string BuildPillTooltip(
    const boring::workspaces::WorkspacePillSummary& summary,
    const boring::performance::WorkspaceMemorySummary& memory_summary) {
  const boring::i18n::Locale locale = CurrentWorkspaceLocale();
  const size_t shortcut_num = summary.display_index + 1;
  const bool has_shortcut =
      shortcut_num >= boring::workspaces::kMinShortcutIndex &&
      shortcut_num <= boring::workspaces::kMaxShortcutIndex;

  boring::performance::WorkspaceMemorySummary effective = memory_summary;
  effective.tab_count = summary.tab_count;

  if (locale == boring::i18n::Locale::kEn) {
    return base::UTF8ToUTF16(boring::performance::FormatWorkspaceMemoryTooltip(
        summary.name, effective, has_shortcut ? shortcut_num : 0));
  }

  const std::u16string name = base::UTF8ToUTF16(summary.name);
  const std::u16string count = base::NumberToString16(summary.tab_count);
  std::u16string tip;
  if (has_shortcut) {
    const std::u16string num = base::NumberToString16(shortcut_num);
    tip = boring::i18n::FormatString16(
        summary.tab_count == 1
            ? boring::i18n::StringId::kWorkspacesPillTooltipShortcutOne
            : boring::i18n::StringId::kWorkspacesPillTooltipShortcutMany,
        locale,
        {std::u16string_view(name), std::u16string_view(count),
         std::u16string_view(num)});
  } else {
    tip = boring::i18n::FormatString16(
        summary.tab_count == 1
            ? boring::i18n::StringId::kWorkspacesPillTooltipOne
            : boring::i18n::StringId::kWorkspacesPillTooltipMany,
        locale, {std::u16string_view(name), std::u16string_view(count)});
  }
  const std::string ram_badge =
      boring::performance::FormatCompactBadge(effective);
  if (!ram_badge.empty()) {
    tip += u" - ";
    tip += base::UTF8ToUTF16(ram_badge);
  }
  if (effective.heavy_tab_count > 0) {
    tip += u" (";
    tip += base::NumberToString16(effective.heavy_tab_count);
    tip += u" heavy)";
  }
  return tip;
}

// Anti-aliased accent dot drawn inside each workspace pill.
class WorkspaceAccentDotView : public views::View {
  METADATA_HEADER(WorkspaceAccentDotView, views::View)

 public:
  WorkspaceAccentDotView(SkColor accent_color, bool active)
      : accent_color_(accent_color), active_(active) {
    SetCanProcessEventsWithinSubtree(false);
    SetPreferredSize(gfx::Size(kPillDotBox, kPillDotBox));
  }

  WorkspaceAccentDotView(const WorkspaceAccentDotView&) = delete;
  WorkspaceAccentDotView& operator=(const WorkspaceAccentDotView&) = delete;
  ~WorkspaceAccentDotView() override = default;

  void OnPaint(gfx::Canvas* canvas) override {
    const gfx::RectF bounds(GetLocalBounds());
    const gfx::PointF center = bounds.CenterPoint();
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);
    if (active_) {
      flags.setColor(SkColorSetA(accent_color_, 0x3D));
      canvas->DrawCircle(center, 4.8f, flags);
    }
    flags.setColor(accent_color_);
    canvas->DrawCircle(center, active_ ? 3.5f : 3.0f, flags);
  }

 private:
  const SkColor accent_color_;
  const bool active_;
};

BEGIN_METADATA(WorkspaceAccentDotView)
END_METADATA

// Active pill background blending Boring's Quartz/Glass shelf tile with a
// subtle accent wash while keeping full Windows High Contrast legibility.
class ActivePillBackground : public views::Background {
 public:
  ActivePillBackground(SkColor accent_color, float radius)
      : accent_color_(accent_color), radius_(radius) {}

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
    cc::PaintFlags flags;
    flags.setAntiAlias(true);
    flags.setStyle(cc::PaintFlags::kFill_Style);

    if (high_contrast) {
      flags.setColor(colors->GetColor(kColorBoringShelfTile));
      canvas->DrawRoundRect(bounds, radius_, flags);
      gfx::RectF edge = bounds;
      edge.Inset(0.5f);
      flags.setStyle(cc::PaintFlags::kStroke_Style);
      flags.setStrokeWidth(1.5f);
      flags.setColor(colors->GetColor(kColorBoringEdge));
      canvas->DrawRoundRect(edge, std::max(0.0f, radius_ - 0.5f), flags);
      return;
    }

    const bool use_glass = boring_ui::ShouldUseBoringGlass(view->GetWidget());
    const SkColor base =
        use_glass ? boring_ui::GlassShelfTileColor(colors)
                  : colors->GetColor(kColorBoringShelfTile);
    const bool dark = boring_ui::IsDarkGlassSurface(colors);
    const SkColor fill = color_utils::AlphaBlend(
        SkColorSetA(accent_color_, SK_AlphaOPAQUE), base,
        dark ? 0.16f : 0.11f);
    flags.setColor(fill);
    canvas->DrawRoundRect(bounds, radius_, flags);

    gfx::RectF outer = bounds;
    outer.Inset(0.5f);
    flags.setStyle(cc::PaintFlags::kStroke_Style);
    flags.setStrokeWidth(1.0f);
    flags.setColor(SkColorSetA(accent_color_, dark ? 0x80 : 0x66));
    canvas->DrawRoundRect(outer, std::max(0.0f, radius_ - 0.5f), flags);

    if (use_glass) {
      const SkColor specular = boring_ui::GlassSpecularColor(colors);
      if (SkColorGetA(specular) != SK_AlphaTRANSPARENT) {
        gfx::RectF inner = bounds;
        inner.Inset(1.5f);
        flags.setColor(specular);
        canvas->DrawRoundRect(inner, std::max(0.0f, radius_ - 1.5f), flags);
      }
    }
  }

 private:
  const SkColor accent_color_;
  const float radius_;
};

// Compact "+" new-workspace button sitting at the end of the workspace strip.
class BoringWorkspaceAddButton : public views::Button {
  METADATA_HEADER(BoringWorkspaceAddButton, views::Button)

 public:
  BoringWorkspaceAddButton(PressedCallback callback, bool compact)
      : views::Button(std::move(callback)), compact_(compact) {
    SetFocusBehavior(FocusBehavior::ALWAYS);
    auto* layout = SetLayoutManager(std::make_unique<views::BoxLayout>(
        views::BoxLayout::Orientation::kHorizontal,
        gfx::Insets::VH(0, compact_ ? 6 : 8), 6));
    layout->set_main_axis_alignment(
        compact_ ? views::BoxLayout::MainAxisAlignment::kCenter
                 : views::BoxLayout::MainAxisAlignment::kStart);
    layout->set_cross_axis_alignment(
        views::BoxLayout::CrossAxisAlignment::kCenter);

    auto* plus = AddChildView(std::make_unique<views::ImageView>());
    plus->SetImage(ui::ImageModel::FromVectorIcon(
        kBoringPlusIcon, kColorBoringShelfHeading, kPillIconSize));
    plus->SetCanProcessEventsWithinSubtree(false);

    const std::u16string new_ws_label = boring::i18n::GetString16(
        boring::i18n::StringId::kWorkspacesNewWorkspace,
        CurrentWorkspaceLocale());
    if (!compact_) {
      auto* label = AddChildView(std::make_unique<views::Label>(new_ws_label));
      label->SetEnabledColor(kColorBoringShelfHeading);
      label->SetAutoColorReadabilityEnabled(false);
      label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      label->SetCanProcessEventsWithinSubtree(false);
      SetPillFont(label, 12, gfx::Font::Weight::MEDIUM);
    }

    views::InstallRoundRectHighlightPathGenerator(this, gfx::Insets(),
                                                  kAddButtonRadius);
    if (views::FocusRing* ring = views::FocusRing::Get(this)) {
      ring->SetOutsetFocusRingDisabled(true);
      ring->SetHaloInset(1);
    }
    GetViewAccessibility().SetRole(ax::mojom::Role::kButton);
    GetViewAccessibility().SetName(new_ws_label);
    SetTooltipText(new_ws_label);
    UpdateLook();
  }

  BoringWorkspaceAddButton(const BoringWorkspaceAddButton&) = delete;
  BoringWorkspaceAddButton& operator=(const BoringWorkspaceAddButton&) = delete;
  ~BoringWorkspaceAddButton() override = default;

  gfx::Size CalculatePreferredSize(
      const views::SizeBounds& available_size) const override {
    if (compact_) {
      return gfx::Size(kAddButtonHeight, kAddButtonHeight);
    }
    return gfx::Size(
        views::Button::CalculatePreferredSize(available_size).width(),
        kAddButtonHeight);
  }

  void StateChanged(ButtonState old_state) override {
    views::Button::StateChanged(old_state);
    UpdateLook();
  }

  void OnThemeChanged() override {
    views::Button::OnThemeChanged();
    UpdateLook();
  }

 private:
  void UpdateLook() {
    const ButtonState state = GetState();
    const bool hot = state == STATE_HOVERED || state == STATE_PRESSED;
    if (hot) {
      SetBackground(views::CreateRoundedRectBackground(kColorBoringShelfRowHover,
                                                       kAddButtonRadius));
    } else {
      SetBackground(nullptr);
    }
    SetBorder(views::CreateRoundedRectBorder(1, kAddButtonRadius,
                                             kColorBoringSideNewTabRing));
  }

  const bool compact_;
};

BEGIN_METADATA(BoringWorkspaceAddButton)
END_METADATA

}  // namespace

BoringWorkspacePillButton::BoringWorkspacePillButton(
    PressedCallback callback,
    const boring::workspaces::WorkspacePillSummary& summary,
    size_t total_workspaces,
    bool compact,
    const boring::performance::WorkspaceMemorySummary& memory_summary,
    MemoryRefreshCallback memory_refresh_callback)
    : views::Button(std::move(callback)),
      summary_(summary),
      compact_(compact),
      memory_summary_(memory_summary),
      memory_refresh_callback_(std::move(memory_refresh_callback)) {
  SetFocusBehavior(FocusBehavior::ALWAYS);
  auto* layout = SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kHorizontal,
      gfx::Insets::VH(0, compact_ ? 6 : kPillHorizontalPadding),
      kPillChildGap));
  layout->set_main_axis_alignment(
      compact_ ? views::BoxLayout::MainAxisAlignment::kCenter
               : views::BoxLayout::MainAxisAlignment::kStart);
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);

  const SkColor accent_color = ParseAccentColor(summary_.accent_hex);
  AddChildView(
      std::make_unique<WorkspaceAccentDotView>(accent_color, summary_.is_active));

  auto* icon = AddChildView(std::make_unique<views::ImageView>());
  icon->SetImage(ui::ImageModel::FromVectorIcon(
      VectorIconForWorkspace(summary_.icon_id),
      summary_.is_active ? kColorBoringShelfText : kColorBoringShelfHeading,
      kPillIconSize));
  icon->SetCanProcessEventsWithinSubtree(false);

  if (!compact_) {
    name_label_ = AddChildView(
        std::make_unique<views::Label>(base::UTF8ToUTF16(summary_.name)));
    name_label_->SetEnabledColor(summary_.is_active ? kColorBoringShelfText
                                                    : kColorBoringShelfHeading);
    name_label_->SetAutoColorReadabilityEnabled(false);
    name_label_->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    name_label_->SetElideBehavior(gfx::ELIDE_TAIL);
    name_label_->SetMultiLine(false);
    name_label_->SetAllowCharacterBreak(false);
    name_label_->SetCanProcessEventsWithinSubtree(false);
    SetPillFont(name_label_, 13,
                summary_.is_active ? gfx::Font::Weight::SEMIBOLD
                                   : gfx::Font::Weight::NORMAL);
    layout->SetFlexForView(name_label_, 1);

    count_label_ = AddChildView(std::make_unique<views::Label>(
        base::NumberToString16(summary_.tab_count)));
    count_label_->SetEnabledColor(
        summary_.is_active ? kColorBoringShelfText : kColorBoringShelfHeading);
    count_label_->SetAutoColorReadabilityEnabled(false);
    count_label_->SetCanProcessEventsWithinSubtree(false);
    SetPillFont(count_label_, 11, gfx::Font::Weight::SEMIBOLD);
    count_label_->SetBorder(
        views::CreateEmptyBorder(gfx::Insets::VH(1, 5)));
  }

  views::InstallRoundRectHighlightPathGenerator(this, gfx::Insets(), kRadius);
  if (views::FocusRing* ring = views::FocusRing::Get(this)) {
    ring->SetOutsetFocusRingDisabled(true);
    ring->SetHaloInset(1);
  }

  GetViewAccessibility().SetRole(ax::mojom::Role::kTab);
  GetViewAccessibility().SetIsSelected(summary_.is_active);
  GetViewAccessibility().SetPosInSet(
      static_cast<int>(summary_.display_index + 1));
  GetViewAccessibility().SetSetSize(static_cast<int>(total_workspaces));
  GetViewAccessibility().SetName(
      BuildAccessiblePillName(summary_, memory_summary_));
  SetTooltipText(BuildPillTooltip(summary_, memory_summary_));

  UpdateLook();
}

BoringWorkspacePillButton::~BoringWorkspacePillButton() = default;

void BoringWorkspacePillButton::SetMemorySummary(
    const boring::performance::WorkspaceMemorySummary& memory_summary) {
  if (memory_summary_ == memory_summary) {
    return;
  }
  memory_summary_ = memory_summary;
  GetViewAccessibility().SetName(
      BuildAccessiblePillName(summary_, memory_summary_));
  SetTooltipText(BuildPillTooltip(summary_, memory_summary_));
}

void BoringWorkspacePillButton::StateChanged(ButtonState old_state) {
  views::Button::StateChanged(old_state);
  if (GetState() == STATE_HOVERED && memory_refresh_callback_) {
    SetMemorySummary(memory_refresh_callback_.Run());
  }
  UpdateLook();
}

void BoringWorkspacePillButton::OnThemeChanged() {
  views::Button::OnThemeChanged();
  UpdateLook();
}

gfx::Size BoringWorkspacePillButton::CalculatePreferredSize(
    const views::SizeBounds& available_size) const {
  return gfx::Size(
      views::Button::CalculatePreferredSize(available_size).width(), kHeight);
}

bool BoringWorkspacePillButton::OnKeyPressed(const ui::KeyEvent& event) {
  // Support standard keyboard context menu activation (Apps key or Shift+F10).
  if (event.key_code() == ui::VKEY_APPS ||
      (event.key_code() == ui::VKEY_F10 && event.IsShiftDown())) {
    const gfx::Point screen_pt = GetBoundsInScreen().bottom_left();
    ShowContextMenu(screen_pt, ui::mojom::MenuSourceType::kKeyboard);
    return true;
  }
  return views::Button::OnKeyPressed(event);
}

void BoringWorkspacePillButton::UpdateLook() {
  const ButtonState state = GetState();
  const bool hot = state == STATE_HOVERED || state == STATE_PRESSED;
  if (summary_.is_active) {
    SetBackground(std::make_unique<ActivePillBackground>(
        ParseAccentColor(summary_.accent_hex), static_cast<float>(kRadius)));
  } else if (hot) {
    SetBackground(
        views::CreateRoundedRectBackground(kColorBoringShelfRowHover, kRadius));
  } else {
    SetBackground(nullptr);
  }

  if (count_label_) {
    const ui::ColorProvider* colors = GetColorProvider();
    if (colors) {
      const SkColor badge_bg =
          summary_.is_active
              ? SkColorSetA(colors->GetColor(kColorBoringShelfText), 0x18)
              : SkColorSetA(colors->GetColor(kColorBoringShelfHeading), 0x16);
      count_label_->SetBackground(
          views::CreateRoundedRectBackground(badge_bg, 6));
    }
  }
}

BEGIN_METADATA(BoringWorkspacePillButton)
END_METADATA

BoringWorkspaceStrip::BoringWorkspaceStrip(
    BrowserWindowInterface* browser,
    tabs::VerticalTabStripStateController* vertical_tab_controller)
    : browser_(browser),
      vertical_tab_controller_(vertical_tab_controller),
      menu_(std::make_unique<BoringWorkspaceMenu>(this)) {
  SetLayoutManager(std::make_unique<views::BoxLayout>(
                       views::BoxLayout::Orientation::kVertical, gfx::Insets(),
                       kStripGap))
      ->set_cross_axis_alignment(
          views::BoxLayout::CrossAxisAlignment::kStretch);

  const int side =
      GetLayoutConstant(LayoutConstant::kVerticalTabStripHorizontalPadding);
  SetProperty(views::kMarginsKey,
              gfx::Insets::TLBR(kSectionTopMargin, side, kSectionBottomMargin,
                                side));
  GetViewAccessibility().SetRole(ax::mojom::Role::kTabList);
  GetViewAccessibility().SetName(boring::i18n::GetString16(
      boring::i18n::StringId::kWorkspacesTitle, CurrentWorkspaceLocale()));
  SetVisible(false);

  if (!browser_ ||
      browser_->GetType() != BrowserWindowInterface::TYPE_NORMAL) {
    return;
  }

  controller_ =
      boring::workspaces::WorkspaceController::GetForProfile(
          browser_->GetProfile());
  if (!controller_) {
    return;
  }

  Strips()[browser_] = this;
  controller_observation_.Observe(controller_.get());

  tab_strip_model_ = browser_->GetTabStripModel();
  if (tab_strip_model_) {
    tab_strip_model_->AddObserver(this);
    SyncExistingTabsFromTabStrip();
  }

  if (vertical_tab_controller_) {
    collapse_subscription_ =
        vertical_tab_controller_->RegisterOnCollapseChanged(base::BindRepeating(
            &BoringWorkspaceStrip::OnCollapseChanged, base::Unretained(this)));
  }

  Rebuild();
}

BoringWorkspaceStrip::~BoringWorkspaceStrip() {
  // Tear down popups and menus first so no callback can invoke `this` during
  // view hierarchy destruction.
  if (menu_) {
    menu_->Cancel();
  }
  name_popup_.reset();

  auto it = Strips().find(browser_);
  if (it != Strips().end() && it->second == this) {
    Strips().erase(it);
  }

  if (tab_strip_model_) {
    tab_strip_model_->RemoveObserver(this);
    tab_strip_model_ = nullptr;
  }
  controller_observation_.Reset();
  DetachChildReferences();
}

// static
BoringWorkspaceStrip* BoringWorkspaceStrip::ForBrowser(
    BrowserWindowInterface* browser) {
  auto it = Strips().find(browser);
  return it == Strips().end() ? nullptr : it->second;
}

// static
bool BoringWorkspaceStrip::SwitchToWorkspaceIndexFor(
    BrowserWindowInterface* browser,
    size_t one_based_index) {
  BoringWorkspaceStrip* strip = ForBrowser(browser);
  return strip && strip->SwitchToWorkspaceIndex(one_based_index);
}

// static
bool BoringWorkspaceStrip::SwitchToPreviousWorkspaceFor(
    BrowserWindowInterface* browser) {
  BoringWorkspaceStrip* strip = ForBrowser(browser);
  return strip && strip->SwitchToPreviousWorkspace();
}

bool BoringWorkspaceStrip::SwitchToWorkspaceIndex(size_t one_based_index) {
  if (!controller_) {
    return false;
  }
  const boring::workspaces::WorkspaceSwitchResult res =
      controller_->SwitchToWorkspaceIndex(one_based_index);
  return res.ok();
}

bool BoringWorkspaceStrip::SwitchToPreviousWorkspace() {
  if (!controller_) {
    return false;
  }
  const boring::workspaces::WorkspaceSwitchResult res =
      controller_->SwitchToPreviousWorkspace();
  return res.ok();
}

void BoringWorkspaceStrip::AddedToWidget() {
  views::View::AddedToWidget();
  ScheduleRebuild();
}

void BoringWorkspaceStrip::OnThemeChanged() {
  views::View::OnThemeChanged();
  ScheduleRebuild();
}

bool BoringWorkspaceStrip::OnKeyPressed(const ui::KeyEvent& event) {
  if (event.key_code() == ui::VKEY_UP || event.key_code() == ui::VKEY_LEFT) {
    MovePillFocusBy(-1);
    return true;
  }
  if (event.key_code() == ui::VKEY_DOWN || event.key_code() == ui::VKEY_RIGHT) {
    MovePillFocusBy(1);
    return true;
  }
  return views::View::OnKeyPressed(event);
}

void BoringWorkspaceStrip::OnWorkspacesChanged() {
  ScheduleRebuild();
}

void BoringWorkspaceStrip::OnActiveWorkspaceChanged(
    const boring::workspaces::WorkspaceSwitchResult& result) {
  ApplyVisibilityPlan(result.visibility);
  ScheduleRebuild();
}

void BoringWorkspaceStrip::OnTabStripModelChanged(
    TabStripModel* tab_strip_model,
    const TabStripModelChange& change,
    const TabStripSelectionChange& selection) {
  if (!controller_ || !tab_strip_model || applying_visibility_) {
    return;
  }

  switch (change.type()) {
    case TabStripModelChange::kInserted:
      for (const auto& entry : change.GetInsert()->contents) {
        boring::workspaces::WorkspaceTab tab =
            BuildWorkspaceTab(tab_strip_model, entry.tab, entry.index);
        if (tab.id != boring::workspaces::kInvalidTabId) {
          std::string target_ws = controller_->active_workspace_id();
          if (!tab.group_id.empty()) {
            const std::string group_owner =
                controller_->model().OwnerWorkspaceOfGroup(tab.group_id);
            if (!group_owner.empty()) {
              target_ws = group_owner;
            } else if (boring::workspaces::IsValidGroupId(tab.group_id)) {
              boring::workspaces::WorkspaceTabGroup grp;
              grp.id = tab.group_id;
              controller_->OnTabGroupUpserted(target_ws, std::move(grp));
            } else {
              tab.group_id.clear();
            }
          }
          controller_->OnTabCreated(
              std::move(tab), target_ws, std::nullopt,
              /*activate=*/(selection.new_tab == entry.tab));
        }
      }
      break;
    case TabStripModelChange::kRemoved:
      for (const auto& entry : change.GetRemove()->contents) {
        const boring::workspaces::TabId tid = TabIdFromInterface(entry.tab);
        if (tid != boring::workspaces::kInvalidTabId) {
          controller_->OnTabClosed(tid);
        }
      }
      break;
    case TabStripModelChange::kMoved: {
      const auto* move = change.GetMove();
      const boring::workspaces::TabId tid = TabIdFromInterface(move->tab);
      if (tid != boring::workspaces::kInvalidTabId && move->to_index >= 0) {
        const std::string owner_ws =
            controller_->model().OwnerWorkspaceOfTab(tid);
        size_t relative_index = 0;
        if (!owner_ws.empty()) {
          const int limit =
              std::min(move->to_index, tab_strip_model->count());
          for (int i = 0; i < limit; ++i) {
            const boring::workspaces::TabId other =
                TabIdFromInterface(tab_strip_model->GetTabAtIndex(i));
            if (other != boring::workspaces::kInvalidTabId && other != tid &&
                controller_->model().OwnerWorkspaceOfTab(other) == owner_ws) {
              ++relative_index;
            }
          }
        }
        controller_->OnTabMoved(tid, relative_index);
      }
      break;
    }
    case TabStripModelChange::kReplaced:
    case TabStripModelChange::kSelectionOnly:
      break;
  }

  if (selection.active_tab_changed() && selection.new_tab) {
    const boring::workspaces::TabId active_tid =
        TabIdFromInterface(selection.new_tab);
    if (active_tid != boring::workspaces::kInvalidTabId) {
      controller_->OnTabActivated(active_tid,
                                  /*follow_unpinned_tab_workspace=*/false);
    }
  }
}

void BoringWorkspaceStrip::OnTabChangedAt(tabs::TabInterface* tab,
                                          TabChangeType change_type) {
  if (change_type == TabChangeType::kLoadingOnly || !controller_ ||
      !tab_strip_model_ || applying_visibility_ || !tab) {
    return;
  }
  const int index = tab_strip_model_->GetIndexOfTab(tab);
  if (index < 0 || index >= tab_strip_model_->count()) {
    return;
  }
  const boring::workspaces::WorkspaceTab updated =
      BuildWorkspaceTab(tab_strip_model_, tab, index);
  if (updated.id != boring::workspaces::kInvalidTabId) {
    controller_->OnTabUpdated(updated.id, updated.url, updated.title,
                              updated.pinned);
  }
}

void BoringWorkspaceStrip::OnTabPinnedStateChanged(tabs::TabInterface* tab,
                                                   int index) {
  if (!controller_ || !tab_strip_model_ || applying_visibility_ || !tab) {
    return;
  }
  const boring::workspaces::WorkspaceTab updated =
      BuildWorkspaceTab(tab_strip_model_, tab, index);
  if (updated.id != boring::workspaces::kInvalidTabId) {
    controller_->OnTabUpdated(updated.id, updated.url, updated.title,
                              updated.pinned);
  }
}

void BoringWorkspaceStrip::TabGroupedStateChanged(
    TabStripModel* tab_strip_model,
    std::optional<tab_groups::TabGroupId> /*old_group*/,
    std::optional<tab_groups::TabGroupId> new_group,
    tabs::TabInterface* tab,
    int /*index*/) {
  if (!controller_ || !tab_strip_model || applying_visibility_ || !tab) {
    return;
  }
  const boring::workspaces::TabId tid = TabIdFromInterface(tab);
  if (tid == boring::workspaces::kInvalidTabId) {
    return;
  }
  if (new_group.has_value()) {
    const std::string group_id = new_group->ToString();
    const std::string owner_ws = controller_->model().OwnerWorkspaceOfTab(tid);
    if (!owner_ws.empty() && !controller_->model().FindGroup(group_id)) {
      boring::workspaces::WorkspaceTabGroup grp;
      grp.id = group_id;
      controller_->OnTabGroupUpserted(owner_ws, std::move(grp));
    }
    controller_->OnTabAssignedToGroup(tid, group_id);
  } else {
    controller_->OnTabAssignedToGroup(tid, "");
  }
}

void BoringWorkspaceStrip::OnRequestRenameWorkspace(
    const std::string& workspace_id) {
  if (!controller_) {
    return;
  }
  const boring::workspaces::Workspace* ws =
      controller_->model().FindWorkspace(workspace_id);
  if (!ws) {
    return;
  }
  // Anchor to the strip itself so background tab updates that trigger Rebuild()
  // never tear down the bubble's anchor view mid-edit.
  name_popup_.reset();
  name_popup_ = std::make_unique<BoringWorkspaceNamePopup>(
      this, BoringWorkspaceNamePopup::Mode::kRename, ws->name, ws->accent_id,
      base::BindOnce(&BoringWorkspaceStrip::OnRenameWorkspaceSubmitted,
                     weak_factory_.GetWeakPtr(), workspace_id),
      base::BindOnce(&BoringWorkspaceStrip::OnNamePopupClosed,
                     weak_factory_.GetWeakPtr()));
  name_popup_->Show();
}

void BoringWorkspaceStrip::OnRequestChangeWorkspaceAccent(
    const std::string& workspace_id,
    const std::string& accent_id) {
  if (!controller_) {
    return;
  }
  controller_->SetWorkspaceAccent(workspace_id, accent_id);
}

void BoringWorkspaceStrip::OnRequestMoveCurrentTabToWorkspace(
    const std::string& workspace_id) {
  if (!controller_) {
    return;
  }
  const boring::workspaces::TabId active_tid = ActiveStripTabId();
  if (active_tid == boring::workspaces::kInvalidTabId) {
    return;
  }
  controller_->MoveActiveTabToWorkspace(workspace_id, active_tid);
}

void BoringWorkspaceStrip::OnRequestArchiveWorkspaceTabs(
    const std::string& workspace_id) {
  if (!controller_) {
    return;
  }
  const boring::workspaces::ArchiveWorkspaceTabsResult res =
      controller_->ArchiveWorkspaceTabs(workspace_id, /*include_pinned=*/false);
  if (!res.ok() || res.archived_tab_ids.empty() || !tab_strip_model_) {
    return;
  }
  // Close archived tabs in the live strip while keeping at least one tab open
  // so the browser window never closes unexpectedly. If a tab had to remain
  // open as the sole surviving tab in the window, restore it from the archive
  // so the model and live strip never desync or duplicate it.
  const std::set<boring::workspaces::TabId> to_close(
      res.archived_tab_ids.begin(), res.archived_tab_ids.end());
  base::AutoReset<bool> guard(&applying_visibility_, true);
  for (int i = tab_strip_model_->count() - 1;
       i >= 0 && tab_strip_model_->count() > 1; --i) {
    tabs::TabInterface* tab = tab_strip_model_->GetTabAtIndex(i);
    if (to_close.find(TabIdFromInterface(tab)) != to_close.end()) {
      tab_strip_model_->CloseWebContentsAt(
          i, TabCloseTypes::CLOSE_USER_GESTURE |
                 TabCloseTypes::CLOSE_CREATE_HISTORICAL_TAB);
    }
  }
  for (int i = 0; i < tab_strip_model_->count(); ++i) {
    tabs::TabInterface* tab = tab_strip_model_->GetTabAtIndex(i);
    const boring::workspaces::TabId tid = TabIdFromInterface(tab);
    if (tid == boring::workspaces::kInvalidTabId ||
        to_close.find(tid) == to_close.end() ||
        controller_->model().FindTab(tid) != nullptr) {
      continue;
    }
    const auto& archived = controller_->model().archived_tabs();
    bool restored = false;
    for (size_t idx = archived.size(); idx > 0; --idx) {
      if (archived[idx - 1].original_tab_id == tid) {
        restored = controller_->RestoreArchivedTab(idx - 1, workspace_id,
                                                   tid) ==
                   boring::workspaces::WorkspaceStatus::kOk;
        break;
      }
    }
    if (!restored) {
      boring::workspaces::WorkspaceTab surviving =
          BuildWorkspaceTab(tab_strip_model_, tab, i);
      surviving.group_id.clear();
      controller_->OnTabCreated(std::move(surviving), workspace_id,
                                std::nullopt, /*activate=*/true);
    }
  }
}

void BoringWorkspaceStrip::OnRequestDeleteWorkspace(
    const std::string& workspace_id) {
  if (!controller_) {
    return;
  }
  // Safe deletion moves any remaining tabs to the default workspace so zero
  // tabs are ever orphaned.
  controller_->DeleteWorkspace(
      workspace_id, boring::workspaces::DeleteTabPolicy::kMoveToDefault);
}

bool BoringWorkspaceStrip::CanMoveCurrentTabToWorkspace(
    const std::string& workspace_id) const {
  if (!controller_) {
    return false;
  }
  const boring::workspaces::TabId active_tid = ActiveStripTabId();
  if (active_tid == boring::workspaces::kInvalidTabId) {
    return false;
  }
  const std::string owner =
      controller_->model().OwnerWorkspaceOfTab(active_tid);
  return !owner.empty() && owner != workspace_id;
}

void BoringWorkspaceStrip::ShowContextMenuForViewImpl(
    views::View* source,
    const gfx::Point& point,
    ui::mojom::MenuSourceType source_type) {
  if (!controller_ || !menu_ || !source) {
    return;
  }
  auto* pill = views::AsViewClass<BoringWorkspacePillButton>(source);
  if (!pill) {
    return;
  }
  const std::vector<boring::workspaces::WorkspacePillSummary> summaries =
      controller_->GetWorkspaceSummaries();
  for (const auto& summary : summaries) {
    if (summary.id == pill->workspace_id()) {
      menu_->Show(pill, point, source_type, summary, summaries.size());
      return;
    }
  }
}

void BoringWorkspaceStrip::OnCollapseChanged(
    tabs::VerticalTabStripCollapseState /*state*/) {
  ScheduleRebuild();
}

bool BoringWorkspaceStrip::IsWide() const {
  return !vertical_tab_controller_ ||
         vertical_tab_controller_->GetCollapseState() ==
             tabs::VerticalTabStripCollapseState::kExpanded;
}

void BoringWorkspaceStrip::ScheduleRebuild() {
  if (rebuild_pending_) {
    return;
  }
  rebuild_pending_ = true;
  // Defer rebuild so clicking a pill or triggering a context menu action never
  // destroys the invoking child view inside its own event handler.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
                     [](base::WeakPtr<BoringWorkspaceStrip> self) {
                       if (self) {
                         self->Rebuild();
                       }
                     },
                     weak_factory_.GetWeakPtr()));
}

void BoringWorkspaceStrip::DetachChildReferences() {
  for (BoringWorkspacePillButton* pill : pill_buttons_) {
    if (pill && pill->context_menu_controller() == this) {
      pill->set_context_menu_controller(nullptr);
    }
  }
  pill_buttons_.clear();
  add_button_ = nullptr;
}

void BoringWorkspaceStrip::Rebuild() {
  rebuild_pending_ = false;
  std::string focused_workspace_id;
  const bool add_button_focused = add_button_ && add_button_->HasFocus();
  for (BoringWorkspacePillButton* pill : pill_buttons_) {
    if (pill && pill->HasFocus()) {
      focused_workspace_id = pill->workspace_id();
      break;
    }
  }
  if (menu_ && menu_->IsRunning()) {
    menu_->Cancel();
  }
  DetachChildReferences();
  RemoveAllChildViews();

  if (!controller_) {
    SetVisible(false);
    return;
  }

  const std::vector<boring::workspaces::WorkspacePillSummary> summaries =
      controller_->GetWorkspaceSummaries();
  if (summaries.empty()) {
    SetVisible(false);
    return;
  }

  const std::map<std::string, boring::performance::WorkspaceMemorySummary>
      memory_by_workspace = ComputeWorkspaceMemorySummaries();
  const bool compact = !IsWide();
  for (const auto& summary : summaries) {
    boring::performance::WorkspaceMemorySummary mem_summary;
    if (auto it = memory_by_workspace.find(summary.id);
        it != memory_by_workspace.end()) {
      mem_summary = it->second;
    }
    mem_summary.tab_count = summary.tab_count;

    auto refresh_cb = base::BindRepeating(
        [](base::WeakPtr<BoringWorkspaceStrip> self, std::string ws_id,
           size_t fallback_count)
            -> boring::performance::WorkspaceMemorySummary {
          if (!self) {
            return {};
          }
          return self->ComputeMemorySummaryForWorkspace(ws_id, fallback_count);
        },
        weak_factory_.GetWeakPtr(), summary.id, summary.tab_count);

    auto pill = std::make_unique<BoringWorkspacePillButton>(
        base::BindRepeating(&BoringWorkspaceStrip::OnPillPressed,
                            base::Unretained(this), summary.id),
        summary, summaries.size(), compact, mem_summary, std::move(refresh_cb));
    pill->set_context_menu_controller(this);
    pill_buttons_.push_back(AddChildView(std::move(pill)));
  }

  auto add_btn = std::make_unique<BoringWorkspaceAddButton>(
      base::BindRepeating(&BoringWorkspaceStrip::OnAddWorkspacePressed,
                          base::Unretained(this)),
      compact);
  add_btn->SetEnabled(summaries.size() < boring::workspaces::kMaxWorkspaces);
  add_button_ = AddChildView(std::move(add_btn));

  DisableSubpixelText(this);
  SetVisible(true);
  if (!focused_workspace_id.empty()) {
    if (BoringWorkspacePillButton* pill =
            FindPillForWorkspace(focused_workspace_id)) {
      pill->RequestFocus();
    }
  } else if (add_button_focused && add_button_ && add_button_->GetEnabled()) {
    add_button_->RequestFocus();
  }
  PreferredSizeChanged();
}

void BoringWorkspaceStrip::SyncExistingTabsFromTabStrip() {
  if (!controller_ || !tab_strip_model_) {
    return;
  }
  // WorkspaceController is Profile-scoped across all open normal windows of
  // this profile. Collect live tabs across every registered strip sharing
  // `controller_` so opening a second window never prunes Window 1's tabs.
  std::vector<boring::workspaces::WorkspaceTab> live_tabs;
  std::set<boring::workspaces::TabId> seen_ids;
  auto collect_from = [&](TabStripModel* model) {
    if (!model) {
      return;
    }
    for (int i = 0; i < model->count(); ++i) {
      tabs::TabInterface* tab = model->GetTabAtIndex(i);
      boring::workspaces::WorkspaceTab item =
          BuildWorkspaceTab(model, tab, i);
      if (item.id != boring::workspaces::kInvalidTabId &&
          seen_ids.insert(item.id).second) {
        live_tabs.push_back(std::move(item));
      }
    }
  };
  for (const auto& [window, strip] : Strips()) {
    if (strip && strip->controller_ == controller_) {
      collect_from(strip->tab_strip_model_);
    }
  }
  collect_from(tab_strip_model_);
  controller_->ReconcileLiveTabs(live_tabs, ActiveStripTabId());
}

void BoringWorkspaceStrip::ApplyVisibilityPlan(
    const boring::workspaces::TabVisibilityPlan& plan) {
  if (!tab_strip_model_ ||
      plan.tab_to_activate == boring::workspaces::kInvalidTabId) {
    return;
  }
  base::AutoReset<bool> guard(&applying_visibility_, true);
  for (int i = 0; i < tab_strip_model_->count(); ++i) {
    tabs::TabInterface* tab = tab_strip_model_->GetTabAtIndex(i);
    if (TabIdFromInterface(tab) == plan.tab_to_activate) {
      if (tab_strip_model_->active_index() != i) {
        tab_strip_model_->ActivateTabAt(
            i, TabStripUserGestureDetails(
                   TabStripUserGestureDetails::GestureType::kOther));
      }
      return;
    }
  }
}

boring::workspaces::TabId BoringWorkspaceStrip::ActiveStripTabId() const {
  if (!tab_strip_model_) {
    return boring::workspaces::kInvalidTabId;
  }
  return TabIdFromInterface(tab_strip_model_->GetActiveTab());
}

std::map<std::string, boring::performance::WorkspaceMemorySummary>
BoringWorkspaceStrip::ComputeWorkspaceMemorySummaries() const {
  std::map<std::string, boring::performance::WorkspaceMemorySummary> summaries;
  if (!controller_) {
    return summaries;
  }
  std::set<boring::workspaces::TabId> seen_ids;
  auto collect_from = [&](TabStripModel* model) {
    if (!model) {
      return;
    }
    for (int i = 0; i < model->count(); ++i) {
      tabs::TabInterface* tab = model->GetTabAtIndex(i);
      const boring::workspaces::TabId tid = TabIdFromInterface(tab);
      if (tid == boring::workspaces::kInvalidTabId ||
          !seen_ids.insert(tid).second) {
        continue;
      }
      const std::string owner_ws =
          controller_->model().OwnerWorkspaceOfTab(tid);
      if (owner_ws.empty()) {
        continue;
      }
      summaries[owner_ws].AddTabMemory(ReadTabMemoryBytes(tab));
    }
  };
  for (const auto& [window, strip] : Strips()) {
    if (strip && strip->controller_ == controller_) {
      collect_from(strip->tab_strip_model_);
    }
  }
  collect_from(tab_strip_model_);
  return summaries;
}

boring::performance::WorkspaceMemorySummary
BoringWorkspaceStrip::ComputeMemorySummaryForWorkspace(
    const std::string& workspace_id,
    size_t fallback_tab_count) const {
  boring::performance::WorkspaceMemorySummary result;
  if (!controller_ || workspace_id.empty()) {
    result.tab_count = fallback_tab_count;
    return result;
  }
  const boring::workspaces::Workspace* ws =
      controller_->model().FindWorkspace(workspace_id);
  if (!ws) {
    result.tab_count = fallback_tab_count;
    return result;
  }
  if (ws->tab_ids.empty()) {
    result.tab_count = 0;
    return result;
  }

  const std::set<boring::workspaces::TabId> target_tabs(ws->tab_ids.begin(),
                                                        ws->tab_ids.end());
  std::set<boring::workspaces::TabId> seen_ids;
  auto collect_from = [&](TabStripModel* model) {
    if (!model || seen_ids.size() >= target_tabs.size()) {
      return;
    }
    for (int i = 0;
         i < model->count() && seen_ids.size() < target_tabs.size(); ++i) {
      tabs::TabInterface* tab = model->GetTabAtIndex(i);
      const boring::workspaces::TabId tid = TabIdFromInterface(tab);
      if (tid == boring::workspaces::kInvalidTabId ||
          !target_tabs.contains(tid) || !seen_ids.insert(tid).second) {
        continue;
      }
      result.AddTabMemory(ReadTabMemoryBytes(tab));
    }
  };
  collect_from(tab_strip_model_);
  if (seen_ids.size() < target_tabs.size()) {
    for (const auto& [window, strip] : Strips()) {
      if (strip && strip != this && strip->controller_ == controller_) {
        collect_from(strip->tab_strip_model_);
        if (seen_ids.size() >= target_tabs.size()) {
          break;
        }
      }
    }
  }
  result.tab_count = ws->tab_ids.size();
  return result;
}

BoringWorkspacePillButton* BoringWorkspaceStrip::FindPillForWorkspace(
    const std::string& workspace_id) const {
  for (BoringWorkspacePillButton* pill : pill_buttons_) {
    if (pill && pill->workspace_id() == workspace_id) {
      return pill;
    }
  }
  return nullptr;
}

void BoringWorkspaceStrip::OnPillPressed(const std::string& workspace_id) {
  if (!controller_) {
    return;
  }
  controller_->SwitchToWorkspace(workspace_id);
}

void BoringWorkspaceStrip::OnAddWorkspacePressed() {
  if (!controller_ || !add_button_) {
    return;
  }
  name_popup_.reset();
  const auto accents = boring::workspaces::KnownAccents();
  const size_t next_idx = controller_->model().workspaces().size();
  const std::string default_accent =
      accents.empty()
          ? std::string(boring::workspaces::kDefaultAccentId)
          : std::string(accents[next_idx % accents.size()].id);

  name_popup_ = std::make_unique<BoringWorkspaceNamePopup>(
      this, BoringWorkspaceNamePopup::Mode::kCreate, /*initial_name=*/"",
      default_accent,
      base::BindOnce(&BoringWorkspaceStrip::OnCreateWorkspaceSubmitted,
                     weak_factory_.GetWeakPtr()),
      base::BindOnce(&BoringWorkspaceStrip::OnNamePopupClosed,
                     weak_factory_.GetWeakPtr()));
  name_popup_->Show();
}

void BoringWorkspaceStrip::OnCreateWorkspaceSubmitted(
    const std::string& name,
    const std::string& accent_id) {
  if (!controller_) {
    return;
  }
  controller_->CreateWorkspace(name, "folder", accent_id,
                               /*switch_to_new=*/true);
}

void BoringWorkspaceStrip::OnRenameWorkspaceSubmitted(
    const std::string& workspace_id,
    const std::string& new_name,
    const std::string& /*accent_id*/) {
  if (!controller_) {
    return;
  }
  controller_->RenameWorkspace(workspace_id, new_name);
}

void BoringWorkspaceStrip::OnNamePopupClosed() {
  name_popup_.reset();
}

void BoringWorkspaceStrip::MovePillFocusBy(int delta) {
  if (pill_buttons_.empty()) {
    return;
  }
  int focused = -1;
  for (size_t i = 0; i < pill_buttons_.size(); ++i) {
    if (pill_buttons_[i] && pill_buttons_[i]->HasFocus()) {
      focused = static_cast<int>(i);
      break;
    }
  }
  const int count = static_cast<int>(pill_buttons_.size());
  const int next =
      focused < 0 ? 0 : ((focused + delta) % count + count) % count;
  if (pill_buttons_[static_cast<size_t>(next)]) {
    pill_buttons_[static_cast<size_t>(next)]->RequestFocus();
  }
}

BEGIN_METADATA(BoringWorkspaceStrip)
END_METADATA
