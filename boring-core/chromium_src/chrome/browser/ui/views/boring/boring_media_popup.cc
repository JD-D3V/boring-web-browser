// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_media_popup.h"

#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "base/time/time.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/tabs/tab_strip_user_gesture_details.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "components/boring/i18n/i18n.h"
#include "components/tabs/public/tab_interface.h"
#include "components/vector_icons/vector_icons.h"
#include "content/public/browser/web_contents.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/base_window.h"
#include "ui/base/models/image_model.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/ui_base_types.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/vector_icon_types.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/image_view.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/scroll_view.h"
#include "ui/views/controls/separator.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view.h"
#include "url/gurl.h"

namespace {

constexpr int kPopupWidth = 368;
constexpr int kPopupMargin = 10;
constexpr int kMaxListHeight = 380;
constexpr int kMaxDiagnosticsHeight = 280;
constexpr int kCardPadding = 10;
constexpr int kBadgeIconSize = 13;

void SetLabelFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

boring::media::TabId TabIdFromInterface(const tabs::TabInterface* tab) {
  if (!tab) {
    return boring::media::kInvalidTabId;
  }
  const int32_t raw = tab->GetHandle().raw_value();
  return raw > 0 ? static_cast<boring::media::TabId>(raw)
                 : boring::media::kInvalidTabId;
}

boring::i18n::Locale CurrentMediaLocale() {
  return boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
}

std::u16string LocalizedMediaLabel(boring::i18n::StringId id,
                                   std::u16string_view en_fallback) {
  const boring::i18n::Locale locale = CurrentMediaLocale();
  if (locale == boring::i18n::Locale::kEn) {
    return std::u16string(en_fallback);
  }
  return boring::i18n::GetString16(id, locale);
}

std::u16string FormatCountSubtitle(size_t total) {
  const boring::i18n::Locale locale = CurrentMediaLocale();
  if (total == 0) {
    return LocalizedMediaLabel(boring::i18n::StringId::kMediaNoActiveMedia,
                               u"No active media");
  }
  const std::u16string count = base::NumberToString16(total);
  return boring::i18n::FormatString16(
      total == 1 ? boring::i18n::StringId::kMediaActiveTabOne
                 : boring::i18n::StringId::kMediaActiveTabMany,
      locale, {std::u16string_view(count)});
}

std::u16string FormatAutoplayButtonText(boring::media::AutoplayPolicy policy) {
  switch (policy) {
    case boring::media::AutoplayPolicy::kAllow:
      return LocalizedMediaLabel(boring::i18n::StringId::kMediaAutoplayAllow,
                                 u"Autoplay: Allow");
    case boring::media::AutoplayPolicy::kMuteAutoplay:
      return LocalizedMediaLabel(boring::i18n::StringId::kMediaAutoplayMute,
                                 u"Autoplay: Mute");
    case boring::media::AutoplayPolicy::kBlockAutoplay:
      return LocalizedMediaLabel(boring::i18n::StringId::kMediaAutoplayBlock,
                                 u"Autoplay: Block");
  }
  return LocalizedMediaLabel(boring::i18n::StringId::kMediaAutoplayAllow,
                             u"Autoplay: Allow");
}

struct StatusBadgeSpec {
  std::u16string text;
  const gfx::VectorIcon* icon;
  ui::ColorId fg_color;
};

StatusBadgeSpec BuildStatusBadgeSpec(
    const boring::media::MediaTabRowSummary& row) {
  if (row.muted) {
    return {LocalizedMediaLabel(boring::i18n::StringId::kMediaStatusMuted,
                                u"Muted"),
            &vector_icons::kVolumeOffIcon, kColorBoringShelfHeading};
  }
  if (row.in_pip && row.is_playing()) {
    return {
        LocalizedMediaLabel(boring::i18n::StringId::kMediaStatusPip, u"PiP"),
        &kPictureInPictureAltIcon, kColorBoringOk};
  }
  if (row.is_playing()) {
    return {LocalizedMediaLabel(boring::i18n::StringId::kMediaStatusPlaying,
                                u"Playing"),
            &kPlayCircleIcon, kColorBoringOk};
  }
  if (row.is_paused()) {
    return {LocalizedMediaLabel(boring::i18n::StringId::kMediaStatusPaused,
                                u"Paused"),
            &kPauseCircleIcon, kColorBoringShelfHeading};
  }
  return {LocalizedMediaLabel(boring::i18n::StringId::kMediaStatusStopped,
                              u"Stopped"),
          &vector_icons::kVolumeUpIcon, kColorBoringShelfHeading};
}

std::unique_ptr<views::MdTextButton> MakeActionPillButton(
    views::Button::PressedCallback callback,
    const std::u16string& label,
    const std::u16string& accessible_name,
    const std::u16string& tooltip) {
  auto button = std::make_unique<views::MdTextButton>(std::move(callback),
                                                      label);
  button->SetCornerRadius(boring_ui::kPopupRowRadius);
  button->SetStyle(ui::ButtonStyle::kTonal);
  button->GetViewAccessibility().SetName(accessible_name);
  if (!tooltip.empty()) {
    button->SetTooltipText(tooltip);
  }
  return button;
}

std::u16string FormatCooldownSeconds(int64_t remaining_ms) {
  if (remaining_ms <= 0) {
    return std::u16string();
  }
  const int64_t secs = (remaining_ms + 999) / 1000;
  return base::NumberToString16(secs > 0 ? secs : 1) + u"s";
}

std::u16string FormatDiagnosticsSummaryPill(
    const boring::media::MediaDiagnosticsReport& report) {
  if (report.recovery.banner_state ==
      boring::media::GpuRecoveryBannerState::kRepeatedCrashFallback) {
    return u"GPU fallback";
  }
  if (report.recovery.banner_visible) {
    return u"GPU recovered";
  }
  if (report.webrtc.strict_udp_warning) {
    return u"Check WebRTC";
  }
  if (report.gpu_backend.software_fallback) {
    return u"Software";
  }
  return u"Ready";
}

}  // namespace

BoringMediaPopup::BoringMediaPopup(views::View* anchor,
                                   BrowserWindowInterface* browser,
                                   base::OnceClosure closed,
                                   ActionDelegate* action_delegate)
    : browser_(browser),
      action_delegate_(action_delegate),
      controller_(
          browser_ ? boring::media::MediaHubController::GetForProfile(
                         browser_->GetProfile())
                   : nullptr),
      owner_widget_(anchor && anchor->GetWidget()
                        ? anchor->GetWidget()->GetWeakPtr()
                        : nullptr),
      closed_(std::move(closed)) {
  delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      anchor, views::BubbleBorder::TOP_RIGHT);
  delegate_->SetAccessibleTitle(LocalizedMediaLabel(
      boring::i18n::StringId::kMediaPopupA11yTitle, u"Media controls"));
  delegate_->SetShowTitle(false);
  delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  delegate_->SetEnableArrowKeyTraversal(true);
  delegate_->set_margins(gfx::Insets());
  delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);
  delegate_->set_fixed_width(kPopupWidth);

  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      owner_widget_.get(), ui::kColorBubbleBackground));
  auto* layout = contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets(kPopupMargin), 8));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  contents_ = contents.get();
  delegate_->SetContentsView(std::move(contents));

  if (controller_) {
    controller_observation_.Observe(controller_.get());
  }
  Rebuild();
}

BoringMediaPopup::~BoringMediaPopup() {
  cooldown_refresh_timer_.Stop();
  weak_factory_.InvalidateWeakPtrs();
  controller_observation_.Reset();
  contents_ = nullptr;
  widget_.reset();
}

void BoringMediaPopup::Show() {
  if (widget_) {
    widget_->Show();
    return;
  }
  widget_ = views::BubbleDialogDelegate::CreateBubble(
      delegate_.get(),
      base::BindOnce(&BoringMediaPopup::OnCloseRequested,
                     weak_factory_.GetWeakPtr()));
  widget_->Show();
}

void BoringMediaPopup::Close() {
  if (widget_) {
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

bool BoringMediaPopup::IsShowing() const {
  return widget_ && widget_->IsVisible();
}

void BoringMediaPopup::OnMediaHubChanged() {
  ScheduleRebuild();
}

void BoringMediaPopup::ScheduleRebuild() {
  if (rebuild_pending_) {
    return;
  }
  rebuild_pending_ = true;
  // Defer rebuild so clicking a button inside the popup never destroys the
  // invoking button synchronously inside its own event handler.
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE, base::BindOnce(
                     [](base::WeakPtr<BoringMediaPopup> self) {
                       if (self) {
                         self->rebuild_pending_ = false;
                         self->Rebuild();
                       }
                     },
                     weak_factory_.GetWeakPtr()));
}

void BoringMediaPopup::Rebuild() {
  if (!contents_) {
    return;
  }
  contents_->RemoveAllChildViews();

  const std::vector<boring::media::MediaTabRowSummary> rows =
      controller_ ? controller_->GetOrderedTabSummaries()
                  : std::vector<boring::media::MediaTabRowSummary>();

  // Header row: title + active media count.
  auto* header =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  header->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  header->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kCenter);
  header->SetBetweenChildSpacing(8);
  header->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(2, 4)));

  auto* title = header->AddChildView(std::make_unique<views::Label>(
      LocalizedMediaLabel(boring::i18n::StringId::kMediaPopupTitle, u"Media")));
  title->SetEnabledColor(kColorBoringShelfText);
  title->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  SetLabelFont(title, 14, gfx::Font::Weight::SEMIBOLD);
  header->SetFlexForView(title, 1);

  auto* count_label = header->AddChildView(
      std::make_unique<views::Label>(FormatCountSubtitle(rows.size())));
  count_label->SetEnabledColor(kColorBoringShelfHeading);
  count_label->SetHorizontalAlignment(gfx::ALIGN_RIGHT);
  SetLabelFont(count_label, 12, gfx::Font::Weight::NORMAL);

  if (rows.empty()) {
    auto* empty = contents_->AddChildView(std::make_unique<views::Label>(
        LocalizedMediaLabel(boring::i18n::StringId::kMediaEmptyState,
                            u"No tabs are playing media right now.")));
    empty->SetEnabledColor(kColorBoringShelfHeading);
    empty->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    empty->SetMultiLine(true);
    empty->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(10, 4)));
    SetLabelFont(empty, 13, gfx::Font::Weight::NORMAL);
  } else {
    auto* scroll_view =
        contents_->AddChildView(std::make_unique<views::ScrollView>());
    scroll_view->ClipHeightTo(0, kMaxListHeight);
    scroll_view->SetBackgroundColor(std::nullopt);
    scroll_view->SetDrawOverflowIndicator(false);

    auto list_container = std::make_unique<views::BoxLayoutView>();
    list_container->SetOrientation(views::BoxLayout::Orientation::kVertical);
    list_container->SetCrossAxisAlignment(
        views::BoxLayout::CrossAxisAlignment::kStretch);
    list_container->SetBetweenChildSpacing(8);

    for (const boring::media::MediaTabRowSummary& row : rows) {
      list_container->AddChildView(BuildMediaTabCard(row, rows.size()));
    }
    scroll_view->SetContents(std::move(list_container));
  }

  // Footer controls: Mute all + Restore mutes.
  auto* separator =
      contents_->AddChildView(std::make_unique<views::Separator>());
  separator->SetColorId(kColorBoringShelfEdge);

  auto* footer =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  footer->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  footer->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kCenter);
  footer->SetBetweenChildSpacing(8);

  bool any_unmuted = false;
  for (const boring::media::MediaTabRowSummary& row : rows) {
    if (!row.muted) {
      any_unmuted = true;
      break;
    }
  }

  auto* mute_all_btn = footer->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnMuteAllPressed,
                          weak_factory_.GetWeakPtr()),
      LocalizedMediaLabel(boring::i18n::StringId::kMediaMuteAll, u"Mute all"),
      LocalizedMediaLabel(boring::i18n::StringId::kMediaMuteAllA11y,
                          u"Mute all media tabs"),
      LocalizedMediaLabel(boring::i18n::StringId::kMediaMuteAllTooltip,
                          u"Mute every active media tab")));
  mute_all_btn->SetEnabled(controller_ != nullptr && any_unmuted);

  auto* spacer = footer->AddChildView(std::make_unique<views::View>());
  footer->SetFlexForView(spacer, 1);

  const bool can_restore =
      controller_ != nullptr && controller_->CanRestorePreviousMuteState();
  const std::u16string restore_label = LocalizedMediaLabel(
      boring::i18n::StringId::kMediaRestoreMutes, u"Restore mutes");
  auto* restore_btn = footer->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnRestoreMutesPressed,
                          weak_factory_.GetWeakPtr()),
      restore_label, restore_label,
      LocalizedMediaLabel(boring::i18n::StringId::kMediaRestoreMutesTooltip,
                          u"Restore previous tab mute states")));
  restore_btn->SetEnabled(can_restore);

  // Collapsible Media & Call Readiness diagnostics section (hardware codecs,
  // WebRTC call readiness, honest DRM note, and crash-aware GPU restart).
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  const boring::media::MediaDiagnosticsReport diagnostics =
      boring::media::GetMediaDiagnosticsReport(profile);
  if (!diagnostics_user_toggled_ && diagnostics.recovery.banner_visible) {
    diagnostics_expanded_ = true;
  }

  auto* diag_separator =
      contents_->AddChildView(std::make_unique<views::Separator>());
  diag_separator->SetColorId(kColorBoringShelfEdge);

  views::View* diagnostics_toggle = nullptr;
  contents_->AddChildView(
      BuildDiagnosticsSection(diagnostics, &diagnostics_toggle));

  if (diagnostics_expanded_ && !diagnostics.recovery.can_restart_now &&
      diagnostics.recovery.cooldown_remaining_ms > 0) {
    ScheduleCooldownRefresh(diagnostics.recovery.cooldown_remaining_ms);
  } else {
    cooldown_refresh_timer_.Stop();
  }

  contents_->InvalidateLayout();
  if (widget_ && !widget_->IsClosed()) {
    delegate_->SizeToContents();
    if (restore_diagnostics_toggle_focus_ && diagnostics_toggle) {
      diagnostics_toggle->RequestFocus();
    }
  }
  restore_diagnostics_toggle_focus_ = false;
}

std::unique_ptr<views::View> BoringMediaPopup::BuildMediaTabCard(
    const boring::media::MediaTabRowSummary& row,
    size_t total_tabs) {
  auto card = std::make_unique<views::BoxLayoutView>();
  card->SetOrientation(views::BoxLayout::Orientation::kVertical);
  card->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kStretch);
  card->SetBetweenChildSpacing(8);
  card->SetInsideBorderInsets(gfx::Insets(kCardPadding));
  card->SetBackground(boring_ui::CreateTonalChipBackground(
      owner_widget_.get(), static_cast<float>(boring_ui::kPopupCardRadius)));

  const boring::i18n::Locale locale = CurrentMediaLocale();
  const std::u16string display_title =
      !row.title.empty()
          ? base::UTF8ToUTF16(row.title)
          : (!row.host.empty()
                 ? base::UTF8ToUTF16(row.host)
                 : LocalizedMediaLabel(
                       boring::i18n::StringId::kMediaUntitledTab,
                       u"Untitled tab"));
  const std::u16string display_origin =
      !row.host.empty() ? base::UTF8ToUTF16(row.host)
                        : base::UTF8ToUTF16(row.origin);

  // Top row: title/origin column + play/mute status badge.
  auto* top_row = card->AddChildView(std::make_unique<views::BoxLayoutView>());
  top_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  top_row->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kStart);
  top_row->SetBetweenChildSpacing(8);

  auto* meta_col =
      top_row->AddChildView(std::make_unique<views::BoxLayoutView>());
  meta_col->SetOrientation(views::BoxLayout::Orientation::kVertical);
  meta_col->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  meta_col->SetBetweenChildSpacing(2);
  top_row->SetFlexForView(meta_col, 1);

  auto* title_label =
      meta_col->AddChildView(std::make_unique<views::Label>(display_title));
  title_label->SetEnabledColor(kColorBoringShelfText);
  title_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  title_label->SetElideBehavior(gfx::ELIDE_TAIL);
  title_label->SetMultiLine(false);
  SetLabelFont(title_label, 13, gfx::Font::Weight::SEMIBOLD);

  if (!display_origin.empty()) {
    auto* origin_label =
        meta_col->AddChildView(std::make_unique<views::Label>(display_origin));
    origin_label->SetEnabledColor(kColorBoringShelfHeading);
    origin_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    origin_label->SetElideBehavior(gfx::ELIDE_TAIL);
    origin_label->SetMultiLine(false);
    SetLabelFont(origin_label, 12, gfx::Font::Weight::NORMAL);
  }

  const StatusBadgeSpec badge_spec = BuildStatusBadgeSpec(row);
  auto* status_badge =
      top_row->AddChildView(std::make_unique<views::BoxLayoutView>());
  status_badge->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  status_badge->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  status_badge->SetBetweenChildSpacing(4);
  status_badge->SetInsideBorderInsets(gfx::Insets::VH(2, 7));
  status_badge->SetBackground(
      boring_ui::CreateTonalChipBackground(owner_widget_.get(), -1.0f, 0x20));

  auto* badge_icon =
      status_badge->AddChildView(std::make_unique<views::ImageView>());
  badge_icon->SetImage(ui::ImageModel::FromVectorIcon(
      *badge_spec.icon, badge_spec.fg_color, kBadgeIconSize));
  badge_icon->SetCanProcessEventsWithinSubtree(false);

  auto* badge_text = status_badge->AddChildView(
      std::make_unique<views::Label>(badge_spec.text));
  badge_text->SetEnabledColor(badge_spec.fg_color);
  badge_text->SetCanProcessEventsWithinSubtree(false);
  SetLabelFont(badge_text, 11, gfx::Font::Weight::SEMIBOLD);

  // Primary action row: Focus tab, Mute / Unmute, Mute all others.
  auto* primary_actions =
      card->AddChildView(std::make_unique<views::BoxLayoutView>());
  primary_actions->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  primary_actions->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  primary_actions->SetBetweenChildSpacing(6);

  primary_actions->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnFocusTabPressed,
                          weak_factory_.GetWeakPtr(), row.tab_id),
      LocalizedMediaLabel(boring::i18n::StringId::kMediaFocusTab, u"Focus tab"),
      boring::i18n::FormatString16(boring::i18n::StringId::kMediaFocusTabA11y,
                                   locale, {std::u16string_view(display_title)}),
      boring::i18n::FormatString16(
          boring::i18n::StringId::kMediaFocusTabTooltip, locale,
          {std::u16string_view(display_title)})));

  const std::u16string mute_label =
      row.muted ? LocalizedMediaLabel(boring::i18n::StringId::kMediaUnmute,
                                      u"Unmute")
                : LocalizedMediaLabel(boring::i18n::StringId::kMediaMute,
                                      u"Mute");
  primary_actions->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnToggleMutePressed,
                          weak_factory_.GetWeakPtr(), row.tab_id),
      mute_label,
      boring::i18n::FormatString16(
          boring::i18n::StringId::kMediaMuteToggleA11y, locale,
          {std::u16string_view(mute_label), std::u16string_view(display_title)}),
      boring::i18n::FormatString16(
          boring::i18n::StringId::kMediaMuteToggleTooltip, locale,
          {std::u16string_view(mute_label)})));

  auto* mute_others_btn = primary_actions->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnMuteAllOthersPressed,
                          weak_factory_.GetWeakPtr(), row.tab_id),
      LocalizedMediaLabel(boring::i18n::StringId::kMediaMuteAllOthers,
                          u"Mute all others"),
      boring::i18n::FormatString16(
          boring::i18n::StringId::kMediaMuteAllOthersA11y, locale,
          {std::u16string_view(display_title)}),
      LocalizedMediaLabel(
          boring::i18n::StringId::kMediaMuteAllOthersTooltip,
          u"Mute every other media tab and keep this tab audible")));
  mute_others_btn->SetEnabled(total_tabs > 1);

  // Secondary row: Picture-in-Picture toggle and per-site autoplay policy.
  auto* site_row =
      card->AddChildView(std::make_unique<views::BoxLayoutView>());
  site_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  site_row->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  site_row->SetBetweenChildSpacing(6);

  const std::u16string pip_label =
      row.in_pip ? LocalizedMediaLabel(boring::i18n::StringId::kMediaExitPip,
                                       u"Exit PiP")
                 : LocalizedMediaLabel(boring::i18n::StringId::kMediaPip,
                                       u"PiP");
  site_row->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnTogglePipPressed,
                          weak_factory_.GetWeakPtr(), row.tab_id),
      pip_label,
      boring::i18n::FormatString16(
          boring::i18n::StringId::kMediaPipA11y, locale,
          {std::u16string_view(pip_label), std::u16string_view(display_title)}),
      boring::i18n::FormatString16(boring::i18n::StringId::kMediaPipTooltip,
                                   locale,
                                   {std::u16string_view(display_title)})));

  if (!row.host.empty()) {
    const std::u16string autoplay_text =
        FormatAutoplayButtonText(row.effective_autoplay_policy);
    const std::u16string host_u16 = base::UTF8ToUTF16(row.host);
    site_row->AddChildView(MakeActionPillButton(
        base::BindRepeating(&BoringMediaPopup::OnCycleAutoplayPressed,
                            weak_factory_.GetWeakPtr(), row.host),
        autoplay_text,
        boring::i18n::FormatString16(
            boring::i18n::StringId::kMediaAutoplayA11y, locale,
            {std::u16string_view(autoplay_text),
             std::u16string_view(host_u16)}),
        boring::i18n::FormatString16(
            boring::i18n::StringId::kMediaAutoplayTooltip, locale,
            {std::u16string_view(host_u16)})));
  }

  return card;
}

std::unique_ptr<views::View> BoringMediaPopup::BuildDiagnosticsSection(
    const boring::media::MediaDiagnosticsReport& report,
    views::View** toggle_button_out) {
  auto section = std::make_unique<views::BoxLayoutView>();
  section->SetOrientation(views::BoxLayout::Orientation::kVertical);
  section->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  section->SetBetweenChildSpacing(8);

  // Header row: keyboard-accessible collapsible toggle + concise status pill.
  auto* toggle_row =
      section->AddChildView(std::make_unique<views::BoxLayoutView>());
  toggle_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  toggle_row->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  toggle_row->SetBetweenChildSpacing(8);

  const std::u16string toggle_label =
      diagnostics_expanded_ ? u"Media & Call Readiness (-)"
                            : u"Media & Call Readiness (+)";
  const std::u16string toggle_a11y =
      diagnostics_expanded_
          ? u"Collapse Media & Call Readiness diagnostics"
          : u"Expand Media & Call Readiness diagnostics";
  auto* toggle_btn = toggle_row->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnToggleDiagnosticsPressed,
                          weak_factory_.GetWeakPtr()),
      toggle_label, toggle_a11y,
      u"Show hardware codecs, WebRTC call readiness, DRM status, and GPU "
      u"recovery controls"));
  toggle_btn->SetFocusBehavior(views::View::FocusBehavior::ALWAYS);
  if (diagnostics_expanded_) {
    toggle_btn->GetViewAccessibility().SetIsExpanded();
  } else {
    toggle_btn->GetViewAccessibility().SetIsCollapsed();
  }
  toggle_row->SetFlexForView(toggle_btn, 1);
  if (toggle_button_out) {
    *toggle_button_out = toggle_btn;
  }

  const ui::ColorId pill_color =
      (report.recovery.banner_visible || report.webrtc.strict_udp_warning ||
       report.gpu_backend.software_fallback)
          ? kColorBoringPassportWarnText
          : kColorBoringOk;
  auto* summary_pill =
      toggle_row->AddChildView(std::make_unique<views::BoxLayoutView>());
  summary_pill->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  summary_pill->SetCrossAxisAlignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  summary_pill->SetInsideBorderInsets(gfx::Insets::VH(2, 7));
  summary_pill->SetBackground(
      boring_ui::CreateTonalChipBackground(owner_widget_.get(), -1.0f, 0x20));
  auto* summary_label = summary_pill->AddChildView(
      std::make_unique<views::Label>(FormatDiagnosticsSummaryPill(report)));
  summary_label->SetEnabledColor(pill_color);
  SetLabelFont(summary_label, 11, gfx::Font::Weight::SEMIBOLD);

  if (!diagnostics_expanded_) {
    return section;
  }

  auto* scroll_view =
      section->AddChildView(std::make_unique<views::ScrollView>());
  scroll_view->ClipHeightTo(0, kMaxDiagnosticsHeight);
  scroll_view->SetBackgroundColor(std::nullopt);
  scroll_view->SetDrawOverflowIndicator(false);

  auto panel = std::make_unique<views::BoxLayoutView>();
  panel->SetOrientation(views::BoxLayout::Orientation::kVertical);
  panel->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kStretch);
  panel->SetBetweenChildSpacing(8);
  panel->SetInsideBorderInsets(gfx::Insets(kCardPadding));
  panel->SetBackground(boring_ui::CreateTonalChipBackground(
      owner_widget_.get(), static_cast<float>(boring_ui::kPopupCardRadius)));

  // 1. GPU Backend + Hardware Codec Matrix (AV1, HEVC, VP9, H.264).
  auto* gpu_title = panel->AddChildView(std::make_unique<views::Label>(
      u"Hardware Codecs & GPU: " +
      base::UTF8ToUTF16(report.gpu_backend.label)));
  gpu_title->SetEnabledColor(kColorBoringShelfText);
  gpu_title->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  gpu_title->SetMultiLine(true);
  SetLabelFont(gpu_title, 12, gfx::Font::Weight::SEMIBOLD);

  auto* gpu_sub = panel->AddChildView(std::make_unique<views::Label>(
      base::UTF8ToUTF16(report.gpu_backend.summary)));
  gpu_sub->SetEnabledColor(kColorBoringShelfHeading);
  gpu_sub->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  gpu_sub->SetMultiLine(true);
  SetLabelFont(gpu_sub, 11, gfx::Font::Weight::NORMAL);

  // Two compact rows of two codec pills (AV1/HEVC, VP9/H.264).
  for (size_t row_start = 0; row_start < report.codecs.codecs.size();
       row_start += 2) {
    auto* codec_row =
        panel->AddChildView(std::make_unique<views::BoxLayoutView>());
    codec_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
    codec_row->SetCrossAxisAlignment(
        views::BoxLayout::CrossAxisAlignment::kStretch);
    codec_row->SetBetweenChildSpacing(6);

    for (size_t offset = 0;
         offset < 2 && row_start + offset < report.codecs.codecs.size();
         ++offset) {
      const boring::media::CodecSupportEntry& codec =
          report.codecs.codecs[row_start + offset];
      auto* pill =
          codec_row->AddChildView(std::make_unique<views::BoxLayoutView>());
      pill->SetOrientation(views::BoxLayout::Orientation::kVertical);
      pill->SetCrossAxisAlignment(
          views::BoxLayout::CrossAxisAlignment::kStretch);
      pill->SetInsideBorderInsets(gfx::Insets::VH(4, 7));
      pill->SetBackground(boring_ui::CreateTonalChipBackground(
          owner_widget_.get(), static_cast<float>(boring_ui::kPopupRowRadius),
          0x20));
      codec_row->SetFlexForView(pill, 1);

      const std::u16string pill_u16 = base::UTF8ToUTF16(codec.pill_text);
      auto* pill_lbl =
          pill->AddChildView(std::make_unique<views::Label>(pill_u16));
      pill_lbl->SetEnabledColor(
          (codec.hw_decode || codec.hw_encode) ? kColorBoringShelfText
                                               : kColorBoringShelfHeading);
      pill_lbl->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      pill_lbl->SetElideBehavior(gfx::ELIDE_TAIL);
      pill_lbl->SetTooltipText(pill_u16);
      SetLabelFont(pill_lbl, 11, gfx::Font::Weight::MEDIUM);
    }
  }

  // 2. WebRTC Call Readiness (counts only, GPO & OTR aware).
  auto* webrtc_sep = panel->AddChildView(std::make_unique<views::Separator>());
  webrtc_sep->SetColorId(kColorBoringShelfEdge);

  auto* webrtc_title = panel->AddChildView(std::make_unique<views::Label>(
      u"WebRTC Calls: " + base::UTF8ToUTF16(report.webrtc.badge_label)));
  webrtc_title->SetEnabledColor(report.webrtc.strict_udp_warning
                                    ? kColorBoringPassportWarnText
                                    : kColorBoringShelfText);
  webrtc_title->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  webrtc_title->SetMultiLine(true);
  SetLabelFont(webrtc_title, 12, gfx::Font::Weight::SEMIBOLD);

  auto* webrtc_summary = panel->AddChildView(std::make_unique<views::Label>(
      base::UTF8ToUTF16(report.webrtc.summary)));
  webrtc_summary->SetEnabledColor(kColorBoringShelfHeading);
  webrtc_summary->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  webrtc_summary->SetMultiLine(true);
  SetLabelFont(webrtc_summary, 11, gfx::Font::Weight::NORMAL);

  if (!report.webrtc.remediation.empty()) {
    auto* webrtc_hint = panel->AddChildView(std::make_unique<views::Label>(
        base::UTF8ToUTF16(report.webrtc.remediation)));
    webrtc_hint->SetEnabledColor(report.webrtc.strict_udp_warning
                                     ? kColorBoringPassportWarnText
                                     : kColorBoringShelfHeading);
    webrtc_hint->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    webrtc_hint->SetMultiLine(true);
    SetLabelFont(webrtc_hint, 11, gfx::Font::Weight::NORMAL);
  }

  if (report.webrtc.strict_udp_warning &&
      report.webrtc.can_switch_to_recommended_policy) {
    auto* fix_webrtc_btn = panel->AddChildView(MakeActionPillButton(
        base::BindRepeating(&BoringMediaPopup::OnUseRecommendedWebRtcPressed,
                            weak_factory_.GetWeakPtr()),
        u"Use Recommended WebRTC policy",
        u"Switch WebRTC IP policy to Recommended public IP only",
        u"Allow reliable WebRTC calls while continuing to hide local network "
        u"IP addresses"));
    fix_webrtc_btn->SetFocusBehavior(views::View::FocusBehavior::ALWAYS);
  }

  // 3. Honest DRM / Streaming Note.
  auto* drm_sep = panel->AddChildView(std::make_unique<views::Separator>());
  drm_sep->SetColorId(kColorBoringShelfEdge);

  auto* drm_title = panel->AddChildView(std::make_unique<views::Label>(
      u"DRM & Streaming: " + base::UTF8ToUTF16(report.drm.badge_label)));
  drm_title->SetEnabledColor(kColorBoringShelfText);
  drm_title->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  drm_title->SetMultiLine(true);
  SetLabelFont(drm_title, 12, gfx::Font::Weight::SEMIBOLD);

  auto* drm_summary = panel->AddChildView(std::make_unique<views::Label>(
      base::UTF8ToUTF16(report.drm.summary)));
  drm_summary->SetEnabledColor(kColorBoringShelfHeading);
  drm_summary->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  drm_summary->SetMultiLine(true);
  SetLabelFont(drm_summary, 11, gfx::Font::Weight::NORMAL);

  if (!report.drm.note.empty()) {
    auto* drm_note = panel->AddChildView(std::make_unique<views::Label>(
        base::UTF8ToUTF16(report.drm.note)));
    drm_note->SetEnabledColor(kColorBoringShelfHeading);
    drm_note->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    drm_note->SetMultiLine(true);
    SetLabelFont(drm_note, 11, gfx::Font::Weight::NORMAL);
  }

  // 4. Crash-Aware GPU & Media Recovery Control (>= 10s cooldown).
  auto* recovery_sep = panel->AddChildView(std::make_unique<views::Separator>());
  recovery_sep->SetColorId(kColorBoringShelfEdge);

  if (report.recovery.banner_visible && !report.recovery.banner_text.empty()) {
    auto* banner_lbl = panel->AddChildView(std::make_unique<views::Label>(
        base::UTF8ToUTF16(report.recovery.banner_text)));
    banner_lbl->SetEnabledColor(
        report.recovery.banner_state ==
                boring::media::GpuRecoveryBannerState::kRepeatedCrashFallback
            ? kColorBoringPassportBad
            : kColorBoringPassportWarnText);
    banner_lbl->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    banner_lbl->SetMultiLine(true);
    SetLabelFont(banner_lbl, 11, gfx::Font::Weight::MEDIUM);
  }

  std::u16string restart_label = u"Restart GPU & Media Process";
  if (!report.recovery.can_restart_now &&
      report.recovery.cooldown_remaining_ms > 0) {
    restart_label +=
        u" (" + FormatCooldownSeconds(report.recovery.cooldown_remaining_ms) +
        u")";
  }
  auto* restart_btn = panel->AddChildView(MakeActionPillButton(
      base::BindRepeating(&BoringMediaPopup::OnRestartGpuProcessPressed,
                          weak_factory_.GetWeakPtr()),
      restart_label, u"Restart GPU and media process",
      u"Safely restart the sandboxed GPU and media process (10-second "
      u"cooldown between restarts)"));
  restart_btn->SetFocusBehavior(views::View::FocusBehavior::ALWAYS);
  restart_btn->SetEnabled(report.recovery.can_restart_now);

  if (!gpu_restart_feedback_.empty()) {
    auto* feedback_lbl = panel->AddChildView(
        std::make_unique<views::Label>(gpu_restart_feedback_));
    feedback_lbl->SetEnabledColor(kColorBoringShelfHeading);
    feedback_lbl->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    feedback_lbl->SetMultiLine(true);
    SetLabelFont(feedback_lbl, 11, gfx::Font::Weight::NORMAL);
  }

  scroll_view->SetContents(std::move(panel));
  return section;
}

void BoringMediaPopup::OnFocusTabPressed(boring::media::TabId tab_id) {
  base::WeakPtr<BoringMediaPopup> self = weak_factory_.GetWeakPtr();
  if (action_delegate_) {
    action_delegate_->OnFocusMediaTab(tab_id);
    if (self) {
      self->Close();
    }
    return;
  }
  if (browser_) {
    if (TabStripModel* model = browser_->GetTabStripModel()) {
      for (int i = 0; i < model->count(); ++i) {
        tabs::TabInterface* tab = model->GetTabAtIndex(i);
        if (TabIdFromInterface(tab) == tab_id) {
          model->ActivateTabAt(
              i, TabStripUserGestureDetails(
                     TabStripUserGestureDetails::GestureType::kOther));
          if (self && self->browser_) {
            if (ui::BaseWindow* window = self->browser_->GetWindow()) {
              window->Activate();
            }
          }
          break;
        }
      }
    }
  }
  if (self) {
    self->Close();
  }
}

void BoringMediaPopup::OnToggleMutePressed(boring::media::TabId tab_id) {
  if (!controller_) {
    return;
  }
  if (controller_->ToggleTabMuted(tab_id) == boring::media::MediaHubStatus::kOk) {
    if (const boring::media::MediaTabSession* tab =
            controller_->model().FindMediaTab(tab_id)) {
      SyncTabMuteToStrip(tab_id, tab->muted);
    }
  }
}

void BoringMediaPopup::OnMuteAllOthersPressed(boring::media::TabId tab_id) {
  if (!controller_) {
    return;
  }
  if (controller_->MuteAllExcept(tab_id).ok()) {
    SyncAllTabsMuteStateToStrip();
  }
}

void BoringMediaPopup::OnTogglePipPressed(boring::media::TabId tab_id) {
  if (!controller_ || !browser_) {
    return;
  }
  TabStripModel* model = browser_->GetTabStripModel();
  if (!model) {
    return;
  }
  for (int i = 0; i < model->count(); ++i) {
    tabs::TabInterface* tab = model->GetTabAtIndex(i);
    if (TabIdFromInterface(tab) == tab_id) {
      if (content::WebContents* contents = tab->GetContents()) {
        controller_->InjectPipControlsIntoWebContents(contents,
                                                      /*toggle_pip=*/true);
      }
      return;
    }
  }
}

void BoringMediaPopup::OnMuteAllPressed() {
  if (!controller_) {
    return;
  }
  if (controller_->MuteAll().ok()) {
    SyncAllTabsMuteStateToStrip();
  }
}

void BoringMediaPopup::OnRestoreMutesPressed() {
  if (!controller_) {
    return;
  }
  if (controller_->RestorePreviousMuteState().ok()) {
    SyncAllTabsMuteStateToStrip();
  }
}

void BoringMediaPopup::OnCycleAutoplayPressed(const std::string& host) {
  if (!controller_ || host.empty()) {
    return;
  }
  const boring::media::CycleAutoplayResult result =
      controller_->CycleSiteAutoplayPolicy(host);
  if (!result.ok() || result.normalized_host.empty() || !browser_) {
    return;
  }

  TabStripModel* model = browser_->GetTabStripModel();
  if (!model) {
    return;
  }

  struct MatchingTab {
    boring::media::TabId tab_id = boring::media::kInvalidTabId;
    std::string tab_host;
    base::WeakPtr<content::WebContents> web_contents;
  };
  std::vector<MatchingTab> matching_tabs;
  for (int i = 0; i < model->count(); ++i) {
    tabs::TabInterface* tab = model->GetTabAtIndex(i);
    if (!tab) {
      continue;
    }
    content::WebContents* contents = tab->GetContents();
    if (!contents || contents->IsBeingDestroyed()) {
      continue;
    }
    const GURL& url = contents->GetLastCommittedURL();
    if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
      continue;
    }
    const std::string tab_host = boring::media::NormalizeMediaHost(url.host());
    if (tab_host.empty() ||
        !boring::media::HostMatchesRule(tab_host, result.normalized_host)) {
      continue;
    }
    matching_tabs.push_back(
        {TabIdFromInterface(tab), tab_host, contents->GetWeakPtr()});
  }

  base::WeakPtr<BoringMediaPopup> self = weak_factory_.GetWeakPtr();
  for (const MatchingTab& entry : matching_tabs) {
    if (!self || !self->controller_) {
      return;
    }
    content::WebContents* contents = entry.web_contents.get();
    if (!contents || contents->IsBeingDestroyed()) {
      continue;
    }
    // Recompute WebPreferences so Blink applies the updated AutoplayPolicy
    // immediately without requiring a page reload.
    contents->OnWebPreferencesChanged();
    if (!self || !self->controller_) {
      return;
    }

    // Resolve the effective policy for this specific tab host so a more
    // specific subdomain rule (e.g. music.youtube.com) keeps precedence over a
    // parent domain cycle (e.g. youtube.com).
    const boring::media::AutoplayPolicy effective_policy =
        self->controller_->ResolveAutoplayPolicy(entry.tab_host);

    if (effective_policy == boring::media::AutoplayPolicy::kMuteAutoplay) {
      if (!contents->IsAudioMuted()) {
        contents->SetAudioMuted(true);
        if (self && self->controller_ &&
            entry.tab_id != boring::media::kInvalidTabId) {
          self->controller_->MarkTabAutoMutedByAutoplay(entry.tab_id);
        }
      }
    } else if (effective_policy == boring::media::AutoplayPolicy::kAllow) {
      if (entry.tab_id != boring::media::kInvalidTabId &&
          self->controller_->ConsumeTabAutoMutedByAutoplay(entry.tab_id)) {
        contents->SetAudioMuted(false);
      }
    }
  }
}

void BoringMediaPopup::OnToggleDiagnosticsPressed() {
  diagnostics_user_toggled_ = true;
  diagnostics_expanded_ = !diagnostics_expanded_;
  restore_diagnostics_toggle_focus_ = true;
  if (!diagnostics_expanded_) {
    cooldown_refresh_timer_.Stop();
  }
  ScheduleRebuild();
}

void BoringMediaPopup::OnUseRecommendedWebRtcPressed() {
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  // OTR safety: never persist profile preferences from a private window.
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  if (boring::media::SetWebRtcIpHandlingPolicyForProfile(
          profile, boring::media::kWebRtcPolicyDefaultPublicInterfaceOnly)) {
    ScheduleRebuild();
  }
}

void BoringMediaPopup::OnRestartGpuProcessPressed() {
  const boring::media::GpuRestartDecision decision =
      boring::media::TryRestartGpuProcess();
  gpu_restart_feedback_ = base::UTF8ToUTF16(decision.status_message);
  if (decision.cooldown_remaining_ms > 0) {
    ScheduleCooldownRefresh(decision.cooldown_remaining_ms);
  }
  ScheduleRebuild();
}

void BoringMediaPopup::ScheduleCooldownRefresh(int64_t cooldown_remaining_ms) {
  if (cooldown_remaining_ms <= 0) {
    cooldown_refresh_timer_.Stop();
    return;
  }
  cooldown_refresh_timer_.Start(
      FROM_HERE, base::Milliseconds(cooldown_remaining_ms + 50),
      base::BindOnce(&BoringMediaPopup::ScheduleRebuild,
                     weak_factory_.GetWeakPtr()));
}

void BoringMediaPopup::SyncTabMuteToStrip(boring::media::TabId tab_id,
                                          bool muted) {
  if (action_delegate_) {
    action_delegate_->OnApplyTabMuted(tab_id, muted);
    return;
  }
  if (!browser_) {
    return;
  }
  TabStripModel* model = browser_->GetTabStripModel();
  if (!model) {
    return;
  }
  for (int i = 0; i < model->count(); ++i) {
    tabs::TabInterface* tab = model->GetTabAtIndex(i);
    if (TabIdFromInterface(tab) == tab_id) {
      if (content::WebContents* contents = tab->GetContents()) {
        contents->SetAudioMuted(muted);
      }
      return;
    }
  }
}

void BoringMediaPopup::SyncAllTabsMuteStateToStrip() {
  if (!controller_) {
    return;
  }
  std::vector<std::pair<boring::media::TabId, bool>> snapshot;
  snapshot.reserve(controller_->model().tabs().size());
  for (const auto& [tab_id, session] : controller_->model().tabs()) {
    snapshot.emplace_back(tab_id, session.muted);
  }
  base::WeakPtr<BoringMediaPopup> self = weak_factory_.GetWeakPtr();
  for (const auto& [tab_id, muted] : snapshot) {
    if (!self) {
      return;
    }
    self->SyncTabMuteToStrip(tab_id, muted);
  }
}

void BoringMediaPopup::OnCloseRequested(
    views::Widget::ClosedReason /*reason*/) {
  if (closed_) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, std::move(closed_));
  }
}
