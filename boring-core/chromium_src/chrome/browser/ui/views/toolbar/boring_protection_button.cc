// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/toolbar/boring_protection_button.h"

#include <memory>
#include <optional>
#include <utility>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/time/time.h"
#include "chrome/app/chrome_command_ids.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_commands.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/chrome_pages.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/layout_constants.h"
#include "chrome/browser/ui/views/boring/boring_forget.h"
#include "components/boring/adblock/adblock_service.h"
#include "components/boring/adblock/blocked_counts.h"
#include "components/boring/adblock/blocking_off_sites.h"
#include "components/boring/adblock/element_picker.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/performance/never_sleep_sites.h"
#include "components/boring/scam/scam_service.h"
#include "components/prefs/pref_service.h"
#include "components/tabs/public/tab_interface.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/reload_type.h"
#include "content/public/browser/web_contents.h"
#include "ui/accessibility/ax_action_data.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/models/image_model.h"
#include "ui/color/color_id.h"
#include "ui/color/color_provider.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/gfx/geometry/rect.h"
#include "ui/gfx/geometry/size.h"
#include "ui/gfx/image/image_skia.h"
#include "ui/gfx/text_utils.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/animation/ink_drop.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/controls/button/button.h"
#include "ui/views/controls/button/label_button.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/button/toggle_button.h"
#include "ui/views/controls/highlight_path_generator.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/separator.h"
#include "ui/views/style/typography.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/view.h"

namespace {

// How long to wait before asking the services again while a list is
// still loading. Neither service has anything to subscribe to, and the
// lists settle within a second or two of startup, so a short look is
// enough and it stops as soon as there is an answer.
constexpr base::TimeDelta kWhileLoading = base::Seconds(1);

// The panel is one calm column. Every line starts 18 from the edge, as in our
// other pop-ups: 6 around the rows, and 12 inside them for their hover.
constexpr int kPanelWidth = 300;
constexpr int kPanelCorner = boring_ui::kPopupCornerRadius;
constexpr int kRowInset = 12;
constexpr int kContentsInset = 18 - kRowInset;
// The size of text in all our pop-ups: 13 on a 20 line.
constexpr views::style::TextStyle kTextStyle = views::style::STYLE_BODY_3;
// Buttons in our pop-ups, as drawn.
constexpr int kButtonHeight = 36;

// The compiled design's switch, as in Customize toolbar and unlike Chromium's
// 26 by 16: a 34 by 20 track and a 16 knob, 2 from its edge on or off.
constexpr gfx::Size kSwitchSize(34, 20);
constexpr int kSwitchKnobInset = 2;

// As drawn: 10 either side of the shield and its word, 7 between the two.
constexpr int kSidePadding = 10;
constexpr int kShieldWordGap = 7;

// The word goes when the address field would come out narrower than this
// beside it, the width under which the Bar's Ctrl+K hint goes too, and is
// back once there is a little more, so that no width can make it flicker.
// With side tabs in a 1280 wide window the field has 393, so the word stays
// there with two more buttons in the row (34 each).
constexpr int kFieldBesideWord = 320;
constexpr int kFieldSlack = 8;

// The shield from the approved icon set, drawn in the state's colour.
ui::ImageModel MakeShieldImageModel(const gfx::VectorIcon& icon,
                                    ui::ColorId color_id,
                                    int size) {
  return ui::ImageModel::FromVectorIcon(icon, color_id, size);
}

class PanelSwitch : public views::ToggleButton {
  METADATA_HEADER(PanelSwitch, views::ToggleButton)

 public:
  explicit PanelSwitch(PressedCallback callback)
      : views::ToggleButton(std::move(callback)) {
    SetInnerBorderEnabled(false);
  }

  // views::ToggleButton:
  gfx::Size CalculatePreferredSize(
      const views::SizeBounds& available_size) const override {
    return kSwitchSize;
  }

 protected:
  // views::ToggleButton:
  gfx::Rect GetTrackBounds() const override {
    gfx::Rect track = GetContentsBounds();
    track.ClampToCenteredSize(kSwitchSize);
    return track;
  }
  gfx::Rect GetThumbBounds() const override {
    gfx::Rect knob = GetTrackBounds();
    knob.Inset(kSwitchKnobInset);
    knob.Offset(static_cast<int>(GetAnimationProgress() *
                                 (knob.width() - knob.height())),
                0);
    knob.set_width(knob.height());
    return knob;
  }
};

BEGIN_METADATA(PanelSwitch)
END_METADATA

// A plain row that acts, like a menu item: full width, left aligned,
// hover and focus shown by the ink drop.
views::LabelButton* AddActionRow(views::View* parent,
                                 views::Button::PressedCallback callback,
                                 const std::u16string& text) {
  auto* row = parent->AddChildView(
      std::make_unique<views::LabelButton>(std::move(callback), text));
  row->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  row->SetLabelStyle(kTextStyle);
  row->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(6, kRowInset)));
  views::InkDrop::Get(row)->SetMode(views::InkDropHost::InkDropMode::ON);
  row->SetHasInkDropActionOnClick(true);
  views::InstallRoundRectHighlightPathGenerator(
      row, gfx::Insets(), boring_ui::kPopupRowRadius);
  return row;
}

// A setting with its switch: the label says what it is, and the switch,
// a real toggle, carries the same name for a screen reader.
views::ToggleButton* AddToggleRow(views::View* parent,
                                  const std::u16string& text,
                                  bool is_on,
                                  views::Button::PressedCallback callback) {
  auto* row = parent->AddChildView(std::make_unique<views::View>());
  auto* layout = row->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kHorizontal,
      gfx::Insets::VH(6, kRowInset), 12));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kCenter);
  auto* label = row->AddChildView(std::make_unique<views::Label>(
      text, views::style::CONTEXT_LABEL, kTextStyle));
  label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  layout->SetFlexForView(label, 1);
  auto* toggle =
      row->AddChildView(std::make_unique<PanelSwitch>(std::move(callback)));
  toggle->SetIsOn(is_on);
  toggle->GetViewAccessibility().SetName(text);
  return toggle;
}

// boring: what was blocked on the page, as one short count and the kinds
// that make it up, for the top of the panel.
std::u16string CountOf(uint32_t n, const char16_t* one, const char16_t* many) {
  return base::NumberToString16(n) + u" " + (n == 1 ? one : many);
}

void AddBlockedSummary(views::View* parent, const boring::BlockedTotals& totals) {
  std::u16string headline = u"Nothing blocked on this page.";
  std::u16string kinds;
  if (const uint32_t total = totals.total()) {
    headline = base::NumberToString16(total) + u" blocked on this page";
    const std::pair<boring::BlockedKind, std::pair<const char16_t*, const char16_t*>>
        names[] = {{boring::BlockedKind::kAds, {u"ad", u"ads"}},
                   {boring::BlockedKind::kTrackers, {u"tracker", u"trackers"}},
                   {boring::BlockedKind::kCookieBanners,
                    {u"cookie banner", u"cookie banners"}},
                   {boring::BlockedKind::kScripts, {u"script", u"scripts"}}};
    for (const auto& [kind, words] : names) {
      if (const uint32_t n = totals.of(kind)) {
        kinds += (kinds.empty() ? u"" : u", ") +
                 CountOf(n, words.first, words.second);
      }
    }
  }
  auto add = [&](const std::u16string& text, ui::ColorId color) {
    auto* label = parent->AddChildView(std::make_unique<views::Label>(
        text, views::style::CONTEXT_LABEL, kTextStyle));
    label->SetEnabledColor(color);
    label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    label->SetMultiLine(true);
    label->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(2, kRowInset)));
  };
  add(headline, ui::kColorLabelForeground);
  if (!kinds.empty()) {
    add(kinds, ui::kColorLabelForegroundSecondary);
  }
  parent->AddChildView(std::make_unique<views::Separator>())
      ->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(4, 0)));
}

// boring: the question that takes the place of the "Forget this site" row
// once it is pressed. It is in the panel, not a dialog.
std::unique_ptr<views::View> MakeForgetConfirm(
    views::Button::PressedCallback forget,
    views::Button::PressedCallback cancel) {
  auto view = std::make_unique<views::View>();
  view->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets::VH(6, kRowInset),
      8));
  auto* question = view->AddChildView(std::make_unique<views::Label>(
      u"Forget this site? You will be signed out of it.",
      views::style::CONTEXT_LABEL, kTextStyle));
  question->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  question->SetMultiLine(true);
  auto* buttons = view->AddChildView(std::make_unique<views::View>());
  auto* layout = buttons->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kHorizontal, gfx::Insets(), 8));
  layout->set_main_axis_alignment(views::BoxLayout::MainAxisAlignment::kEnd);
  auto* cancel_button = buttons->AddChildView(
      std::make_unique<views::MdTextButton>(std::move(cancel), u"Cancel"));
  cancel_button->SetCornerRadius(kButtonHeight / 2);
  cancel_button->SetBgColorIdOverride(ui::kColorBubbleFooterBackground);
  cancel_button->SetStrokeColorIdOverride(ui::kColorBubbleBorder);
  auto* forget_button = buttons->AddChildView(
      std::make_unique<views::MdTextButton>(std::move(forget), u"Forget"));
  forget_button->SetStyle(ui::ButtonStyle::kProminent);
  forget_button->SetCornerRadius(kButtonHeight / 2);
  for (views::View* button : buttons->children()) {
    button->SetPreferredSize(
        gfx::Size(button->GetPreferredSize().width(), kButtonHeight));
  }
  return view;
}

}  // namespace

BoringProtectionButton::BoringProtectionButton(BrowserWindowInterface* browser)
    : ToolbarButton(base::BindRepeating(&BoringProtectionButton::OnPressed,
                                        base::Unretained(this))),
      browser_(browser) {
  // The shield and the label are painted below, by UpdateState().

  // Opening a window is a good moment to make sure the lists are loading,
  // the same as opening the Protection page, so what the shield says is
  // about the lists and not about timing.
  // Only the services this build actually has; see
  // components/boring/core/boring_capabilities.h.
  if (boring::kScamBlockingAvailable) {
    boring::ScamService::GetInstance()->EnsureLoading();
  }
  boring::AdblockService::GetInstance()->EnsureLoading();

  // What the shield says depends on the tab's site too, so follow the
  // active tab, and the list of sites wherever it is changed from.
  tab_changed_ = browser_->RegisterActiveTabDidChange(base::BindRepeating(
      [](BoringProtectionButton* self, BrowserWindowInterface*) {
        self->FollowActiveTab();
      },
      base::Unretained(this)));
  pref_change_registrar_.Init(browser_->GetProfile()->GetPrefs());
  pref_change_registrar_.Add(
      boring::prefs::kBlockingOffSites,
      base::BindRepeating(&BoringProtectionButton::UpdateState,
                          base::Unretained(this)));
  FollowActiveTab();

  // boring: the shield first (a toolbar button puts its image last unless
  // told otherwise), 7 DIP to the word, and 13px text at weight 500, as
  // drawn, the weight of Forget beside it. The padding is UpdateState()'s.
  SetImageLabelSpacing(kShieldWordGap);
  SetHorizontalAlignment(gfx::ALIGN_LEFT);
  const gfx::FontList& current_font = label()->font_list();
  label()->SetFontList(
      current_font.DeriveWithSizeDelta(13 - current_font.GetFontSize())
          .DeriveWithWeight(gfx::Font::Weight::MEDIUM));
}

BoringProtectionButton::~BoringProtectionButton() {
  // The panel is anchored to this view, so it goes first.
  panel_motion_.Detach();
  panel_.reset();
}

void BoringProtectionButton::OnThemeChanged() {
  ToolbarButton::OnThemeChanged();
  // The shield and the label both carry a colour, so both have to be
  // repainted once a new theme is in place.
  UpdateState();
}

bool BoringProtectionButton::HandleAccessibleAction(
    const ui::AXActionData& action_data) {
  // On a web page the shield says it opens a dialog, so UI Automation
  // offers Expand and Collapse for it and no Invoke; View answers neither.
  if (action_data.action == ax::mojom::Action::kExpand) {
    if (!panel_) {
      ShowPanel();
    }
    return true;
  }
  if (action_data.action == ax::mojom::Action::kCollapse) {
    ClosePanel();
    return true;
  }
  return ToolbarButton::HandleAccessibleAction(action_data);
}

void BoringProtectionButton::UpdateColorsAndInsets() {
  ToolbarButton::UpdateColorsAndInsets();
  // Chromium's puts the word back in its own colour at every new size.
  if (word_color_) {
    SetEnabledTextColors(*word_color_);
  }
}

int BoringProtectionButton::WordWidth() const {
  // With the word: 10, the icon, 7, the word, 10. Without: the round button.
  return 2 * kSidePadding + GetIconSize() + kShieldWordGap +
         gfx::GetStringWidth(word_, label()->font_list()) -
         GetLayoutConstant(LayoutConstant::kToolbarButtonHeight);
}

void BoringProtectionButton::FitBesideField(int field_width) {
  if (field_width <= 0) {
    return;
  }
  // What the field has, or would have, beside the word. It gets exactly what
  // the word gives up, so hiding it never brings it back.
  const int beside_word = field_width - (word_hidden_ ? WordWidth() : 0);
  const bool hide =
      beside_word < kFieldBesideWord + (word_hidden_ ? kFieldSlack : 0);
  if (word_hidden_ != hide) {
    word_hidden_ = hide;
    UpdateState();
  }
}

void BoringProtectionButton::FollowActiveTab() {
  tabs::TabInterface* active = browser_->GetActiveTabInterface();
  // The panel speaks for one site; another tab is another site.
  ClosePanel();
  Observe(active ? active->GetContents() : nullptr);
  UpdateState();
}

void BoringProtectionButton::PrimaryPageChanged(content::Page& page) {
  if (CurrentSite() != panel_site_) {
    ClosePanel();
  }
  UpdateState();
}

std::string BoringProtectionButton::CurrentSite() const {
  return web_contents()
             ? boring::GetBlockingSite(web_contents()->GetLastCommittedURL())
             : std::string();
}

bool BoringProtectionButton::IsOffHere() const {
  const std::string site = CurrentSite();
  return !site.empty() && browser_->GetProfile()
                              ->GetPrefs()
                              ->GetList(boring::prefs::kBlockingOffSites)
                              .contains(site);
}

BoringProtectionButton::State BoringProtectionButton::ReadState() const {
  // Turned off for this run (a test switch): nothing is blocked, so the
  // shield must not say it is.
  if (boring::AdblockService::IsDisabled()) {
    return State::kFailed;
  }
  const auto ads = boring::AdblockService::GetInstance()->status();

  // The shield speaks for the protections this build has, scam blocking
  // among them; see components/boring/core/boring_capabilities.h.
  if (boring::kScamBlockingAvailable) {
    const auto scam = boring::ScamService::GetInstance()->status();
    // A failure anywhere is the thing worth saying, so it wins over a
    // list that is still loading.
    if (scam == boring::ScamService::Status::kFailed) {
      return State::kFailed;
    }
    if (scam == boring::ScamService::Status::kLoading) {
      return State::kLoading;
    }
  }
  if (ads == boring::AdblockService::Status::kFailed) {
    return State::kFailed;
  }
  // A choice the person made for this site is settled, so it is worth
  // saying even while the lists are still loading.
  if (IsOffHere()) {
    return State::kOffHere;
  }
  if (ads == boring::AdblockService::Status::kLoading) {
    return State::kLoading;
  }
  return State::kWorking;
}

void BoringProtectionButton::UpdateState() {
  state_ = ReadState();

  // The label always spells out which state this is, not just the
  // colour, so a forced-colours or high-contrast theme still tells the
  // states apart once the accent and the muted colour collapse together.
  ui::ColorId color_id = ui::kColorSysPrimary;
  // The shield's colour; the same as the word's except when on.
  std::optional<ui::ColorId> icon_color_id;
  std::u16string label = u"Protection";
  std::u16string accessible_name;

  if (state_ == State::kFailed) {
    // Say it on the toolbar rather than waiting to be asked. Coloured
    // text and a coloured shield, not a filled chip: this is a browser that
    // stays quiet, and a red pill in the toolbar is shouting.
    color_id = ui::kColorAlertHighSeverity;
    label = u"Needs attention";
    SetTooltipText(u"Something is not being blocked. Open Protection.");
    accessible_name = u"Protection, needs attention";
  } else if (state_ == State::kOffHere) {
    const std::u16string site = base::UTF8ToUTF16(CurrentSite());
    color_id = kColorToolbarButtonIconInactive;
    label = u"Blocking off";
    SetTooltipText(u"Ads and trackers are not blocked on " + site + u".");
    accessible_name = u"Protection, blocking off for " + site;
  } else if (state_ == State::kWorking) {
    // The word says the state, as drawn: "Protected", beside the shield.
    label = u"Protected";
    // As drawn: the word in the toolbar's ink, the shield in the ok green
    // (kColorBoringOk, from cui-colours.patch).
    color_id = kColorToolbarText;
    if (browser_->GetProfile()->IsOffTheRecord()) {
      // A private window keeps Chromium's colours, where the toolbar's text
      // is a step greyer than the words on its buttons, Forget and Incognito.
      color_id = ui::kColorLabelForeground;
    }
    icon_color_id = kColorBoringOk;
    SetTooltipText(u"Protection is on. Scam sites and ads are blocked.");
    accessible_name = u"Protection, on";
  } else {
    color_id = kColorToolbarButtonIconInactive;
    SetTooltipText(u"Protection is starting up.");
    accessible_name = u"Protection, starting up";
  }

  word_ = label;
  word_color_ = color_id;
  SetText(word_hidden_ ? std::u16string() : word_);
  // After SetText(), which sets the accessible name to the label: the
  // label alone ("Protection") would not tell a screen reader the state.
  GetViewAccessibility().SetName(accessible_name);
  SetEnabledTextColors(color_id);
  SetImageModel(views::Button::STATE_NORMAL,
                MakeShieldImageModel(state_ == State::kWorking
                                         ? kBoringProtectionOnIcon
                                         : kBoringProtectionIcon,
                                     icon_color_id.value_or(color_id),
                                     GetIconSize()));
  // As high as the row's other buttons, 6 + the 20 icon + 6, and without its
  // word a round one like them. After the word the padding is 2 here and the
  // 8 (half the corner of a 32 high button) ToolbarButton adds: 10 as before
  // the shield.
  const int above = ::GetLayoutInsets(TOOLBAR_BUTTON).top();
  SetLayoutInsets(word_hidden_
                      ? gfx::Insets(above)
                      : gfx::Insets::TLBR(above, kSidePadding, above, 2));

  // Ask again only while there is nothing to report yet.
  if (state_ == State::kLoading) {
    while_loading_.Start(FROM_HERE, kWhileLoading,
                         base::BindOnce(&BoringProtectionButton::UpdateState,
                                        base::Unretained(this)));
  }

  // On a web page the shield opens a panel, and says so to a screen
  // reader; anywhere else it opens the Protection page directly.
  GetViewAccessibility().SetHasPopup(CurrentSite().empty()
                                         ? ax::mojom::HasPopup::kFalse
                                         : ax::mojom::HasPopup::kDialog);
}

void BoringProtectionButton::OnPressed(const ui::Event& event) {
  // Pressing the shield again puts the panel away.
  if (panel_) {
    ClosePanel();
    return;
  }
  ShowPanel();
}

void BoringProtectionButton::ShowPanel() {
  panel_site_ = CurrentSite();
  if (panel_site_.empty() || !web_contents()) {
    chrome::ExecuteCommand(browser_, IDC_BORING_PROTECTION);
    return;
  }
  panel_url_ = web_contents()->GetLastCommittedURL();
  const std::u16string site = base::UTF8ToUTF16(panel_site_);
  const bool off = IsOffHere();
  Profile* profile = browser_->GetProfile();
  PrefService* prefs = profile->GetPrefs();

  panel_delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      this, views::BubbleBorder::TOP_RIGHT);
  panel_delegate_->SetTitle(off ? u"Blocking is off on " + site
                                : u"Blocking is on for " + site);
  // The heading inside shows it, in the type of our other pop-ups.
  panel_delegate_->SetShowTitle(false);
  panel_delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  panel_delegate_->SetEnableArrowKeyTraversal(true);
  panel_delegate_->set_margins(gfx::Insets());
  panel_delegate_->set_corner_radius(kPanelCorner);
  panel_delegate_->set_fixed_width(kPanelWidth);
  panel_delegate_->set_highlight_button_when_shown(true);
  // boring: test hook. A test window never has the keyboard, and a panel
  // that closes when its window loses it would go the moment it opened.
  // The panel also opens without taking the keyboard, so a test never
  // pulls it away from the person at the desk. Does nothing unless the
  // switch is given.
  const bool for_test = base::CommandLine::ForCurrentProcess()->HasSwitch(
      "boring-shield-panel-test");
  if (for_test) {
    panel_delegate_->set_close_on_deactivate(false);
  }

  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      GetWidget(), ui::kColorBubbleBackground));
  contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical,
      gfx::Insets::TLBR(0, kContentsInset, 8, kContentsInset), 2));

  auto* heading = contents->AddChildView(std::make_unique<views::Label>(
      std::u16string(panel_delegate_->GetWindowTitle())));
  const gfx::FontList& heading_font = heading->font_list();
  heading->SetFontList(
      heading_font.DeriveWithSizeDelta(14 - heading_font.GetFontSize())
          .DeriveWithWeight(gfx::Font::Weight::SEMIBOLD));
  heading->SetEnabledColor(ui::kColorLabelForeground);
  heading->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  heading->SetMultiLine(true);
  heading->SetBorder(views::CreateEmptyBorder(
      gfx::Insets::TLBR(16, kRowInset, 2, kRowInset)));

  // boring: what was blocked here, so a broken page can be explained.
  if (!off) {
    AddBlockedSummary(contents.get(), boring::BlockedCounts::Get(panel_url_));
  }

  // The level belongs to the profile, not the site. The engine picks it
  // up from the next page load.
  aggressive_ = AddToggleRow(
      contents.get(), u"Aggressive blocking",
      prefs->GetInteger(boring::prefs::kBoringBlockingLevel) == 1,
      base::BindRepeating(&BoringProtectionButton::OnAggressiveToggled,
                          base::Unretained(this)));
  never_sleep_ = nullptr;
  if (!boring::performance::GetNeverSleepKey(panel_url_).empty()) {
    never_sleep_ = AddToggleRow(
        contents.get(), u"Never sleep this site",
        boring::performance::IsNeverSleep(profile, panel_url_),
        base::BindRepeating(&BoringProtectionButton::OnNeverSleepToggled,
                            base::Unretained(this)));
  }

  contents->AddChildView(std::make_unique<views::Separator>())
      ->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(4, 0)));
  AddActionRow(
      contents.get(),
      base::BindRepeating(&BoringProtectionButton::OnToggleSite,
                          base::Unretained(this)),
      off ? u"Turn blocking back on" : u"Turn off blocking for this site");
  // Nothing to pick where nothing is being blocked.
  if (!off && !boring::AdblockService::IsDisabled()) {
    AddActionRow(contents.get(),
                 base::BindRepeating(&BoringProtectionButton::OnBlockElement,
                                     base::Unretained(this)),
                 u"Block this element");
  }
  contents->AddChildView(std::make_unique<views::Separator>())
      ->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(4, 0)));
  // boring: this site's rules in one place (feat/site-panel).
  AddActionRow(
      contents.get(),
      base::BindRepeating(&BoringProtectionButton::OnOpenSiteSettings,
                          base::Unretained(this)),
      u"Settings for this site");
  // boring: clears the site's data after one question (feat/forget-site).
  forget_row_ = AddActionRow(
      contents.get(),
      base::BindRepeating(&BoringProtectionButton::OnForgetAsk,
                          base::Unretained(this)),
      u"Forget this site");
  forget_confirm_ = contents->AddChildView(MakeForgetConfirm(
      base::BindRepeating(&BoringProtectionButton::OnForgetConfirmed,
                          base::Unretained(this)),
      base::BindRepeating(&BoringProtectionButton::OnForgetCancel,
                          base::Unretained(this))));
  forget_confirm_->SetVisible(false);
  AddActionRow(contents.get(),
               base::BindRepeating(&BoringProtectionButton::OnOpenProtection,
                                   base::Unretained(this)),
               u"Open Protection");

  panel_delegate_->SetContentsView(std::move(contents));
  panel_ = views::BubbleDialogDelegate::CreateBubble(
      panel_delegate_.get(),
      base::BindOnce(&BoringProtectionButton::OnPanelCloseRequested,
                     weak_factory_.GetWeakPtr()));
  panel_motion_.Open(panel_.get());
  if (for_test) {
    panel_->ShowInactive();
  } else {
    panel_->Show();
  }
}

void BoringProtectionButton::ClosePanel() {
  if (panel_ && !panel_motion_.closing()) {
    panel_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

void BoringProtectionButton::OnPanelCloseRequested(
    views::Widget::ClosedReason reason) {
  // Escape, a click elsewhere or a choice: play out first, then go.
  panel_motion_.Close(base::BindOnce(&BoringProtectionButton::OnPanelClosed,
                                     weak_factory_.GetWeakPtr()));
}

void BoringProtectionButton::OnPanelClosed() {
  aggressive_ = nullptr;
  never_sleep_ = nullptr;
  forget_row_ = nullptr;
  forget_confirm_ = nullptr;
  panel_motion_.Detach();
  panel_.reset();
  panel_delegate_.reset();
}

void BoringProtectionButton::OnAggressiveToggled() {
  if (aggressive_) {
    browser_->GetProfile()->GetPrefs()->SetInteger(
        boring::prefs::kBoringBlockingLevel, aggressive_->GetIsOn() ? 1 : 0);
  }
}

void BoringProtectionButton::OnNeverSleepToggled() {
  if (never_sleep_) {
    boring::performance::SetNeverSleep(browser_->GetProfile(), panel_url_,
                                       never_sleep_->GetIsOn());
  }
}

void BoringProtectionButton::OnToggleSite() {
  if (panel_site_.empty()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  PrefService* prefs = profile->GetPrefs();
  const bool off =
      prefs->GetList(boring::prefs::kBlockingOffSites).contains(panel_site_);
  boring::SetBlockingOffForSite(prefs, panel_site_, !off);
  // Bring the copy the renderer checks read up to date now, rather than
  // at the reload's first request.
  boring::BlockingOffSites::ForContext(profile);
  ClosePanel();
  // What was blocked, or is now to be blocked, only changes with a fresh
  // load, so reload the page the choice was made on.
  ReloadPanelSite();
}

void BoringProtectionButton::OnBlockElement() {
  ClosePanel();
  if (web_contents() && CurrentSite() == panel_site_) {
    boring::StartElementPicker(web_contents());
  }
}

void BoringProtectionButton::OnOpenProtection() {
  ClosePanel();
  chrome::ExecuteCommand(browser_, IDC_BORING_PROTECTION);
}

void BoringProtectionButton::OnOpenSiteSettings() {
  const GURL url = panel_url_;
  ClosePanel();
  chrome::ShowSiteSettings(browser_, url);
}

void BoringProtectionButton::OnForgetAsk() {
  if (forget_row_ && forget_confirm_) {
    forget_row_->SetVisible(false);
    forget_confirm_->SetVisible(true);
    panel_delegate_->SizeToContents();
  }
}

void BoringProtectionButton::OnForgetCancel() {
  if (forget_row_ && forget_confirm_) {
    forget_confirm_->SetVisible(false);
    forget_row_->SetVisible(true);
    panel_delegate_->SizeToContents();
  }
}

void BoringProtectionButton::OnForgetConfirmed() {
  const std::string site = panel_site_;
  const GURL url = panel_url_;
  ClosePanel();
  if (web_contents() && CurrentSite() == site) {
    boring::ForgetSite(browser_->GetProfile(), site, url,
                       web_contents()->GetWeakPtr());
  }
}

void BoringProtectionButton::ReloadPanelSite() {
  if (web_contents() && CurrentSite() == panel_site_) {
    web_contents()->GetController().Reload(content::ReloadType::NORMAL,
                                           /*check_for_repost=*/true);
  }
}

BEGIN_METADATA(BoringProtectionButton)
END_METADATA
