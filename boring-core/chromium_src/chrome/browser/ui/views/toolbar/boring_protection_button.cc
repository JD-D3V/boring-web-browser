// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/toolbar/boring_protection_button.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/time/time.h"
#include "chrome/app/chrome_command_ids.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/content_settings/host_content_settings_map_factory.h"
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
#include "components/boring/adblock/custom_rules.h"
#include "components/boring/adblock/element_picker.h"
#include "components/boring/adblock/privacy_activity_log.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/performance/never_sleep_sites.h"
#include "components/boring/privacy/bounce_purge_scheduler.h"
#include "components/boring/privacy/fingerprint_audit.h"
#include "components/boring/privacy/privacy_shields_throttle.h"
#include "components/boring/privacy/privacy_shields_v2.h"
#include "components/boring/privacy/privacy_state.h"
#include "components/boring/privacy/site_troubleshooter.h"
#include "components/boring/scam/scam_service.h"
#include "components/content_settings/core/browser/host_content_settings_map.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/tabs/public/tab_interface.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/reload_type.h"
#include "content/public/browser/web_contents.h"
#include "ui/accessibility/ax_action_data.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/clipboard/clipboard_buffer.h"
#include "ui/base/clipboard/scoped_clipboard_writer.h"
#include "ui/base/data_transfer_policy/data_transfer_endpoint.h"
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

// Cap matching boring::privacy::kMaxEphemeralSiteEntries.
constexpr size_t kMaxEphemeralSiteEntries = 500;
// Bounded in-memory cap for 1-click "Site broken? Relax protections" snapshots.
constexpr size_t kMaxRelaxedSnapshots = 64;

bool IsFingerprintShieldManaged(const PrefService* prefs) {
  return prefs &&
         (prefs->IsManagedPreference(boring::prefs::kFingerprintNoise) ||
          prefs->IsManagedPreference(
              boring::prefs::kBoringFingerprintAllowlist));
}

bool IsPrivateOrLocalEphemeralHost(std::string_view host) {
  if (host.empty() || host == "localhost" ||
      host.find('.') == std::string_view::npos) {
    return true;
  }
  constexpr std::string_view kNonPublicSuffixes[] = {
      ".local", ".internal", ".localhost", ".localdomain",
      ".lan",   ".home.arpa", ".corp",     ".intranet",
  };
  for (std::string_view suffix : kNonPublicSuffixes) {
    if (host.ends_with(suffix)) {
      return true;
    }
  }
  return false;
}

std::optional<std::string> RemoveLastBlockedElementRuleForHost(
    std::string_view rules_text,
    std::string_view host) {
  if (host.empty() || host.front() == '[' || rules_text.empty()) {
    return std::nullopt;
  }
  const std::string prefix = base::ToLowerASCII(host) + "##";

  std::vector<std::string_view> lines;
  size_t pos = 0;
  while (pos <= rules_text.size()) {
    const size_t nl = rules_text.find('\n', pos);
    std::string_view line = (nl == std::string_view::npos)
                                ? rules_text.substr(pos)
                                : rules_text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (nl == std::string_view::npos && line.empty()) {
      break;
    }
    lines.push_back(line);
    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1;
  }

  std::optional<size_t> match_index;
  for (size_t i = lines.size(); i > 0; --i) {
    const std::string_view trimmed =
        base::TrimWhitespaceASCII(lines[i - 1], base::TRIM_ALL);
    if (trimmed.size() <= prefix.size()) {
      continue;
    }
    if (base::ToLowerASCII(trimmed.substr(0, prefix.size())) == prefix) {
      match_index = i - 1;
      break;
    }
  }
  if (!match_index.has_value()) {
    return std::nullopt;
  }

  lines.erase(lines.begin() + static_cast<std::ptrdiff_t>(*match_index));
  std::string updated;
  for (size_t i = 0; i < lines.size(); ++i) {
    if (i > 0) {
      updated.push_back('\n');
    }
    updated.append(lines[i]);
  }
  if (!updated.empty()) {
    updated.push_back('\n');
  }
  return updated;
}

bool HasBlockedElementRuleForHost(std::string_view rules_text,
                                  std::string_view host) {
  return RemoveLastBlockedElementRuleForHost(rules_text, host).has_value();
}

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

// Compact host-only live privacy audit rows (CNAME uncloaking, redirect/link
// unwrapping, and bounce-tracker purge state). Never called in OTR windows so
// private browsing hosts never appear in or leak through regular UI.
void AddPrivacyAuditSection(views::View* parent,
                            const boring::SitePrivacyActivitySummary& audit,
                            size_t pending_bounces) {
  if (audit.cname_uncloaked_count == 0u &&
      audit.debounce_unwrapped_count == 0u &&
      audit.bounce_purged_count == 0u && pending_bounces == 0u) {
    return;
  }

  std::u16string parts;
  auto append_part = [&](const std::u16string& piece) {
    if (!parts.empty()) {
      parts += u", ";
    }
    parts += piece;
  };
  if (audit.cname_uncloaked_count > 0u) {
    append_part(CountOf(static_cast<uint32_t>(audit.cname_uncloaked_count),
                        u"CNAME tracker uncloaked",
                        u"CNAME trackers uncloaked"));
  }
  if (audit.debounce_unwrapped_count > 0u) {
    append_part(CountOf(static_cast<uint32_t>(audit.debounce_unwrapped_count),
                        u"tracking link unwrapped",
                        u"tracking links unwrapped"));
  }
  if (pending_bounces > 0u) {
    append_part(CountOf(static_cast<uint32_t>(pending_bounces),
                        u"bounce tracker pending purge",
                        u"bounce trackers pending purge"));
  } else if (audit.bounce_purged_count > 0u) {
    append_part(CountOf(static_cast<uint32_t>(audit.bounce_purged_count),
                        u"bounce tracker purged", u"bounce trackers purged"));
  }

  auto add_audit_label = [&](const std::u16string& text, ui::ColorId color) {
    auto* label = parent->AddChildView(std::make_unique<views::Label>(
        text, views::style::CONTEXT_LABEL, kTextStyle));
    label->SetEnabledColor(color);
    label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    label->SetMultiLine(true);
    label->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(2, kRowInset)));
  };

  add_audit_label(u"Live privacy audit: " + parts, ui::kColorLabelForeground);
  for (const boring::PrivacyActivityEvent& event : audit.recent_events) {
    if (event.detail_host.empty()) {
      continue;
    }
    std::u16string prefix;
    switch (event.kind) {
      case boring::PrivacyActivityKind::kCnameUncloaked:
        prefix = u"CNAME uncloaked: ";
        break;
      case boring::PrivacyActivityKind::kDebounceUnwrapped:
        prefix = u"Link unwrapped: ";
        break;
      case boring::PrivacyActivityKind::kBouncePurged:
        prefix = u"Bounce purged: ";
        break;
    }
    add_audit_label(prefix + base::UTF8ToUTF16(event.detail_host),
                    ui::kColorLabelForegroundSecondary);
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
  cancel_button->SetBgColorOverride(ui::kColorBubbleFooterBackground);
  cancel_button->SetStrokeColorOverride(ui::kColorBubbleBorder);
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

// static
void BoringProtectionButton::StartBlockElementForWebContents(
    content::WebContents* contents) {
  if (!contents || contents->IsBeingDestroyed() ||
      boring::AdblockService::IsDisabled()) {
    return;
  }
  content::BrowserContext* context = contents->GetBrowserContext();
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  const GURL url = contents->GetLastCommittedURL();
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  if (Profile* profile = Profile::FromBrowserContext(context)) {
    if (boring::IsBlockingOffForSite(profile->GetPrefs(), url)) {
      return;
    }
  }
  boring::StartElementPicker(contents);
}

// static
void BoringProtectionButton::StartBlockElementForBrowser(
    BrowserWindowInterface* browser) {
  if (!browser) {
    return;
  }
  tabs::TabInterface* active = browser->GetActiveTabInterface();
  StartBlockElementForWebContents(active ? active->GetContents() : nullptr);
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

bool BoringProtectionButton::IsJavaScriptBlockedHere() const {
  if (!panel_url_.is_valid() || !panel_url_.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  HostContentSettingsMap* map =
      HostContentSettingsMapFactory::GetForProfile(browser_->GetProfile());
  if (!map) {
    return false;
  }
  return map->GetContentSetting(panel_url_, panel_url_,
                                ContentSettingsType::JAVASCRIPT) ==
         CONTENT_SETTING_BLOCK;
}

bool BoringProtectionButton::IsJavaScriptManagedHere() const {
  if (!panel_url_.is_valid() || !panel_url_.SchemeIsHTTPOrHTTPS()) {
    return false;
  }
  HostContentSettingsMap* map =
      HostContentSettingsMapFactory::GetForProfile(browser_->GetProfile());
  if (!map) {
    return false;
  }
  content_settings::SettingInfo info;
  map->GetContentSetting(panel_url_, panel_url_,
                         ContentSettingsType::JAVASCRIPT, &info);
  return info.source == content_settings::SettingSource::kPolicy ||
         info.source == content_settings::SettingSource::kSupervised;
}

bool BoringProtectionButton::IsFingerprintAllowlistedHere() const {
  const PrefService* prefs = browser_->GetProfile()->GetPrefs();
  if (!prefs || panel_site_.empty()) {
    return false;
  }
  const std::string host =
      panel_url_.is_valid() ? panel_url_.HostNoBrackets() : panel_site_;
  return boring::IsHostInPrivacyAllowlist(
             prefs, boring::prefs::kBoringFingerprintAllowlist, host) ||
         boring::IsHostInPrivacyAllowlist(
             prefs, boring::prefs::kBoringFingerprintAllowlist, panel_site_);
}

std::string BoringProtectionButton::EphemeralSiteKey() const {
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord() || !panel_url_.is_valid() ||
      !panel_url_.SchemeIsHTTPOrHTTPS() || panel_site_.empty()) {
    return {};
  }
  const std::string normalized = boring::NormalizePrivacyAllowlistHost(
      panel_site_, /*allow_ip_literals=*/false);
  if (IsPrivateOrLocalEphemeralHost(normalized)) {
    return {};
  }
  return normalized;
}

bool BoringProtectionButton::IsForgetOnCloseHere() const {
  const std::string key = EphemeralSiteKey();
  const PrefService* prefs = browser_->GetProfile()->GetPrefs();
  if (key.empty() || !prefs) {
    return false;
  }
  const bool global_enabled =
      prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
      prefs->GetBoolean(boring::prefs::kBoringEphemeralGlobal);
  const bool global_managed =
      prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
      prefs->IsManagedPreference(boring::prefs::kBoringEphemeralGlobal);
  if (global_managed && global_enabled) {
    return true;
  }
  if (prefs->FindPreference(boring::prefs::kBoringEphemeralKeepSites) &&
      prefs->GetList(boring::prefs::kBoringEphemeralKeepSites).contains(key)) {
    return false;
  }
  if (global_enabled) {
    return true;
  }
  return prefs->FindPreference(boring::prefs::kBoringEphemeralSites) &&
         prefs->GetList(boring::prefs::kBoringEphemeralSites).contains(key);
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

  const bool is_otr = profile->IsOffTheRecord();
  const boring::BlockedTotals blocked_totals =
      boring::BlockedCounts::Get(panel_url_);

  // boring: what was blocked here, so a broken page can be explained.
  if (!off) {
    AddBlockedSummary(contents.get(), blocked_totals);
  }

  // Live host-only CNAME / Debounce / Bounce audit rows (strictly empty/clean
  // in off-the-record windows so private hosts never leak into regular UI).
  boring::SitePrivacyActivitySummary privacy_audit;
  size_t pending_bounces = 0u;
  if (!is_otr) {
    privacy_audit = boring::PrivacyActivityLog::GetInstance().GetSummaryForSite(
        panel_site_, /*max_recent=*/3);
    if (boring::PrivacyShieldsContextState* shields_state =
            boring::PrivacyShieldsContextState::ForContext(profile)) {
      pending_bounces = shields_state->PendingBounceCount();
    }
    AddPrivacyAuditSection(contents.get(), privacy_audit, pending_bounces);
  }

  // The level belongs to the profile, not the site. The engine picks it
  // up from the next page load.
  const bool blocking_level_managed =
      prefs->IsManagedPreference(boring::prefs::kBoringBlockingLevel);
  aggressive_ = AddToggleRow(
      contents.get(), u"Aggressive blocking",
      prefs->GetInteger(boring::prefs::kBoringBlockingLevel) == 1,
      base::BindRepeating(&BoringProtectionButton::OnAggressiveToggled,
                          base::Unretained(this)));
  if (blocking_level_managed || is_otr) {
    aggressive_->SetEnabled(false);
    aggressive_->SetTooltipText(blocking_level_managed
                                    ? u"Managed by your organization's policy."
                                    : u"Unavailable in private windows.");
  }
  never_sleep_ = nullptr;
  if (!boring::performance::GetNeverSleepKey(panel_url_).empty()) {
    never_sleep_ = AddToggleRow(
        contents.get(), u"Never sleep this site",
        boring::performance::IsNeverSleep(profile, panel_url_),
        base::BindRepeating(&BoringProtectionButton::OnNeverSleepToggled,
                            base::Unretained(this)));
    if (is_otr) {
      never_sleep_->SetEnabled(false);
      never_sleep_->SetTooltipText(u"Unavailable in private windows.");
    }
  }

  // boring: Brave-grade per-site Shields granularity (Block JS, Fingerprint
  // Shield per site, and Ephemeral forget-on-close).
  block_js_ = AddToggleRow(
      contents.get(), u"Block JavaScript on this site",
      IsJavaScriptBlockedHere(),
      base::BindRepeating(&BoringProtectionButton::OnBlockJavaScriptToggled,
                          base::Unretained(this)));
  if (IsJavaScriptManagedHere()) {
    block_js_->SetEnabled(false);
    block_js_->SetTooltipText(u"Managed by your organization's policy.");
  }

  fingerprint_shield_ = nullptr;
  const std::string fp_site = boring::NormalizePrivacyAllowlistHost(
      panel_site_, /*allow_ip_literals=*/false);
  if (!fp_site.empty()) {
    const bool fp_global_on =
        prefs->GetBoolean(boring::prefs::kFingerprintNoise);
    const bool fp_managed = IsFingerprintShieldManaged(prefs);
    const bool fp_active = fp_global_on && !IsFingerprintAllowlistedHere();
    fingerprint_shield_ = AddToggleRow(
        contents.get(), u"Fingerprint Shield for this site", fp_active,
        base::BindRepeating(
            &BoringProtectionButton::OnFingerprintShieldToggled,
            base::Unretained(this)));
    if (fp_managed || is_otr || !fp_global_on) {
      fingerprint_shield_->SetEnabled(false);
      if (fp_managed) {
        fingerprint_shield_->SetTooltipText(
            u"Managed by your organization's policy.");
      } else if (is_otr) {
        fingerprint_shield_->SetTooltipText(
            u"Unavailable in private windows.");
      }
    }
  }

  forget_on_close_ = nullptr;
  if (!EphemeralSiteKey().empty()) {
    const bool ephemeral_global_managed =
        prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
        prefs->IsManagedPreference(boring::prefs::kBoringEphemeralGlobal);
    const bool ephemeral_global_on =
        prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
        prefs->GetBoolean(boring::prefs::kBoringEphemeralGlobal);
    forget_on_close_ = AddToggleRow(
        contents.get(), u"Forget site data when closed",
        IsForgetOnCloseHere(),
        base::BindRepeating(&BoringProtectionButton::OnForgetOnCloseToggled,
                            base::Unretained(this)));
    if (ephemeral_global_managed && ephemeral_global_on) {
      forget_on_close_->SetEnabled(false);
      forget_on_close_->SetTooltipText(
          u"Managed by your organization's policy.");
    }
  }

  contents->AddChildView(std::make_unique<views::Separator>())
      ->SetBorder(views::CreateEmptyBorder(gfx::Insets::VH(4, 0)));
  if (!is_otr) {
    AddActionRow(
        contents.get(),
        base::BindRepeating(&BoringProtectionButton::OnToggleSite,
                            base::Unretained(this)),
        off ? u"Turn blocking back on" : u"Turn off blocking for this site");
    const bool has_relax_snapshot = relaxed_sites_.contains(panel_site_);
    if (has_relax_snapshot) {
      AddActionRow(contents.get(),
                   base::BindRepeating(&BoringProtectionButton::OnRestoreSite,
                                       base::Unretained(this)),
                   u"Restore protections");
    } else if (!off || (!IsFingerprintShieldManaged(prefs) &&
                        prefs->GetBoolean(boring::prefs::kFingerprintNoise) &&
                        !IsFingerprintAllowlistedHere())) {
      AddActionRow(contents.get(),
                   base::BindRepeating(&BoringProtectionButton::OnRelaxSite,
                                       base::Unretained(this)),
                   u"Site broken? Relax protections");
    }
  }
  // Nothing to pick where nothing is being blocked, and never persist custom
  // rules to regular-profile Preferences from a private window.
  if (!is_otr && !off && !boring::AdblockService::IsDisabled()) {
    AddActionRow(contents.get(),
                 base::BindRepeating(&BoringProtectionButton::OnBlockElement,
                                     base::Unretained(this)),
                 u"Block this element");
  }
  if (!is_otr && HasBlockedElementRuleForHost(
                     prefs->GetString(boring::prefs::kBoringCustomRules),
                     panel_url_.GetHost())) {
    AddActionRow(
        contents.get(),
        base::BindRepeating(&BoringProtectionButton::OnUndoLastBlockedElement,
                            base::Unretained(this)),
        u"Undo last blocked element");
  }
  if (!is_otr && pending_bounces > 0u) {
    AddActionRow(
        contents.get(),
        base::BindRepeating(
            [](BoringProtectionButton* self) {
              Profile* cb_profile = self->browser_->GetProfile();
              if (!cb_profile || cb_profile->IsOffTheRecord()) {
                return;
              }
              boring::BouncePurgeScheduler::StartForBrowserContext(cb_profile);
              boring::BouncePurgeScheduler* scheduler =
                  boring::BouncePurgeScheduler::GetForBrowserContext(
                      cb_profile);
              boring::PrivacyShieldsContextState* state =
                  boring::PrivacyShieldsContextState::ForContext(cb_profile);
              if (!scheduler || !state) {
                return;
              }
              const int64_t now_ms =
                  base::Time::Now().InMillisecondsSinceUnixEpoch();
              const int64_t purge_at_ms =
                  now_ms + boring::privacy::kDefaultPurgeGraceWindowMs + 1;
              const std::vector<boring::privacy::BouncePurgeCandidate>
                  candidates = state->CollectSitesDueForStoragePurge(
                      purge_at_ms, /*consume_collected=*/false);
              const size_t purged = scheduler->RunPurgeCycleAt(purge_at_ms);
              if (purged > 0u) {
                for (const boring::privacy::BouncePurgeCandidate& cand :
                     candidates) {
                  boring::PrivacyActivityLog::GetInstance().RecordEvent(
                      boring::PrivacyActivityKind::kBouncePurged,
                      self->panel_site_, cand.site, /*is_otr=*/false, now_ms);
                }
              }
              self->ClosePanel();
            },
            base::Unretained(this)),
        u"Purge bounce trackers now (" +
            base::NumberToString16(pending_bounces) + u")");
  }

  // Targeted minimal-relaxation site troubleshooter (strictly respects OTR
  // and enterprise GPO locks before suggesting or applying any fix).
  {
    boring::privacy::SiteProtectionState ts_state;
    ts_state.site_host = panel_site_;
    ts_state.blocking_enabled = !off && !boring::AdblockService::IsDisabled();
    ts_state.aggressive_mode =
        prefs->GetInteger(boring::prefs::kBoringBlockingLevel) == 1;
    ts_state.fingerprint_shield_enabled =
        prefs->GetBoolean(boring::prefs::kFingerprintNoise) &&
        !IsFingerprintAllowlistedHere();
    ts_state.js_blocked = IsJavaScriptBlockedHere();
    ts_state.blocked_request_count = blocked_totals.total();
    ts_state.cname_blocked_count =
        is_otr ? 0u : static_cast<uint32_t>(privacy_audit.cname_uncloaked_count);
    ts_state.debounce_hop_count =
        is_otr ? 0u
               : static_cast<uint32_t>(privacy_audit.debounce_unwrapped_count);
    ts_state.bounce_tracker_flagged = !is_otr && pending_bounces > 0u;
    ts_state.is_otr = is_otr;
    ts_state.already_relaxed = relaxed_sites_.contains(panel_site_);
    const bool lna_already_allowlisted =
        boring::IsHostInPrivacyAllowlist(
            prefs, boring::prefs::kBoringLnaAllowlist, panel_site_) ||
        (panel_url_.is_valid() &&
         boring::IsHostInPrivacyAllowlist(
             prefs, boring::prefs::kBoringLnaAllowlist,
             panel_url_.HostNoBrackets()));
    const boring::privacy::HostClassificationResult host_cls =
        boring::privacy::ClassifyHost(panel_site_);
    ts_state.is_local_or_private_host =
        !lna_already_allowlisted && host_cls.valid &&
        (host_cls.space == boring::privacy::NetworkAddressSpace::kLoopback ||
         host_cls.space == boring::privacy::NetworkAddressSpace::kPrivate);

    if (blocking_level_managed) {
      ts_state.gpo_locked_flags |= boring::privacy::kGpoLockBlockingLevel;
    }
    if (prefs->IsManagedPreference(boring::prefs::kBlockingOffSites)) {
      ts_state.gpo_locked_flags |= boring::privacy::kGpoLockBlockingOffSites;
    }
    if (IsFingerprintShieldManaged(prefs)) {
      ts_state.gpo_locked_flags |= boring::privacy::kGpoLockFingerprintShield;
    }
    if (IsJavaScriptManagedHere()) {
      ts_state.gpo_locked_flags |= boring::privacy::kGpoLockJavaScript;
    }
    if (prefs->FindPreference(boring::prefs::kBoringLnaAllowlist) &&
        prefs->IsManagedPreference(boring::prefs::kBoringLnaAllowlist)) {
      ts_state.gpo_locked_flags |= boring::privacy::kGpoLockLocalNetwork;
    }
    if (prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
        prefs->IsManagedPreference(boring::prefs::kBoringEphemeralGlobal)) {
      ts_state.gpo_locked_flags |= boring::privacy::kGpoLockEphemeralGlobal;
    }

    const boring::privacy::TroubleshootReport ts_report =
        boring::privacy::DiagnoseSiteBreakage(ts_state);
    auto troubleshoot_box = std::make_unique<views::View>();
    troubleshoot_box->SetLayoutManager(std::make_unique<views::BoxLayout>(
        views::BoxLayout::Orientation::kVertical, gfx::Insets::TLBR(2, 8, 4, 0),
        2));
    auto* ts_summary = troubleshoot_box->AddChildView(
        std::make_unique<views::Label>(base::UTF8ToUTF16(ts_report.summary),
                                       views::style::CONTEXT_LABEL,
                                       kTextStyle));
    ts_summary->SetEnabledColor(ui::kColorLabelForegroundSecondary);
    ts_summary->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    ts_summary->SetMultiLine(true);
    ts_summary->SetBorder(
        views::CreateEmptyBorder(gfx::Insets::VH(2, kRowInset)));

    const size_t max_rows = std::min<size_t>(ts_report.suggestions.size(), 4u);
    for (size_t i = 0u; i < max_rows; ++i) {
      const boring::privacy::TroubleshootSuggestion& suggestion =
          ts_report.suggestions[i];
      if (!suggestion.actionable) {
        auto* locked_label = troubleshoot_box->AddChildView(
            std::make_unique<views::Label>(
                base::UTF8ToUTF16(suggestion.title + " (" +
                                  suggestion.lock_reason + ")"),
                views::style::CONTEXT_LABEL, kTextStyle));
        locked_label->SetEnabledColor(ui::kColorLabelForegroundSecondary);
        locked_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
        locked_label->SetMultiLine(true);
        locked_label->SetBorder(
            views::CreateEmptyBorder(gfx::Insets::VH(2, kRowInset)));
        continue;
      }

      auto* fix_row = AddActionRow(
          troubleshoot_box.get(),
          base::BindRepeating(
              [](BoringProtectionButton* self,
                 boring::privacy::TroubleshootActionKind action) {
                Profile* cb_profile = self->browser_->GetProfile();
                PrefService* cb_prefs =
                    cb_profile ? cb_profile->GetPrefs() : nullptr;
                if (!cb_profile || !cb_prefs) {
                  return;
                }
                const bool cb_otr = cb_profile->IsOffTheRecord();
                switch (action) {
                  case boring::privacy::TroubleshootActionKind::
                      kUnblockJavaScript: {
                    if (!self->panel_url_.is_valid() ||
                        !self->panel_url_.SchemeIsHTTPOrHTTPS() ||
                        self->IsJavaScriptManagedHere()) {
                      return;
                    }
                    HostContentSettingsMap* map =
                        HostContentSettingsMapFactory::GetForProfile(
                            cb_profile);
                    if (!map) {
                      return;
                    }
                    const ContentSetting global_default =
                        map->GetDefaultContentSetting(
                            ContentSettingsType::JAVASCRIPT);
                    const ContentSetting next =
                        (global_default == CONTENT_SETTING_BLOCK)
                            ? CONTENT_SETTING_ALLOW
                            : CONTENT_SETTING_DEFAULT;
                    map->SetContentSettingDefaultScope(
                        self->panel_url_, self->panel_url_,
                        ContentSettingsType::JAVASCRIPT, next);
                    self->ClosePanel();
                    self->ReloadPanelSite();
                    break;
                  }
                  case boring::privacy::TroubleshootActionKind::
                      kRelaxFingerprintShield: {
                    if (cb_otr || IsFingerprintShieldManaged(cb_prefs) ||
                        !cb_prefs->GetBoolean(
                            boring::prefs::kFingerprintNoise) ||
                        self->panel_site_.empty()) {
                      return;
                    }
                    boring::AddPrivacyAllowlistHost(
                        cb_prefs, boring::prefs::kBoringFingerprintAllowlist,
                        self->panel_site_, /*allow_ip_literals=*/false);
                    self->ClosePanel();
                    self->ReloadPanelSite();
                    break;
                  }
                  case boring::privacy::TroubleshootActionKind::
                      kAllowLocalNetworkAccess: {
                    if (cb_otr || self->panel_site_.empty() ||
                        !cb_prefs->FindPreference(
                            boring::prefs::kBoringLnaAllowlist) ||
                        cb_prefs->IsManagedPreference(
                            boring::prefs::kBoringLnaAllowlist)) {
                      return;
                    }
                    boring::AddPrivacyAllowlistHost(
                        cb_prefs, boring::prefs::kBoringLnaAllowlist,
                        self->panel_site_, /*allow_ip_literals=*/true);
                    self->ClosePanel();
                    self->ReloadPanelSite();
                    break;
                  }
                  case boring::privacy::TroubleshootActionKind::
                      kDisableAggressiveBlocking: {
                    if (cb_otr ||
                        cb_prefs->IsManagedPreference(
                            boring::prefs::kBoringBlockingLevel)) {
                      return;
                    }
                    cb_prefs->SetInteger(boring::prefs::kBoringBlockingLevel,
                                         0);
                    self->ClosePanel();
                    self->ReloadPanelSite();
                    break;
                  }
                  case boring::privacy::TroubleshootActionKind::
                      kRelaxAllProtections:
                    self->OnRelaxSite();
                    break;
                  case boring::privacy::TroubleshootActionKind::
                      kRestoreProtections:
                    self->OnRestoreSite();
                    break;
                  case boring::privacy::TroubleshootActionKind::
                      kInspectSiteSettings:
                    self->OnOpenSiteSettings();
                    break;
                }
              },
              base::Unretained(this), suggestion.action),
          base::UTF8ToUTF16(suggestion.title));
      fix_row->SetTooltipText(base::UTF8ToUTF16(suggestion.explanation));
    }

    troubleshoot_box->SetVisible(false);
    views::View* ts_box_ptr = troubleshoot_box.get();
    AddActionRow(
        contents.get(),
        base::BindRepeating(
            [](BoringProtectionButton* self, views::View* box) {
              if (!box) {
                return;
              }
              box->SetVisible(!box->GetVisible());
              if (self->panel_delegate_) {
                self->panel_delegate_->SizeToContents();
              }
            },
            base::Unretained(this), base::Unretained(ts_box_ptr)),
        u"Troubleshoot this site");
    contents->AddChildView(std::move(troubleshoot_box));
  }

  // Expandable offline "Privacy & Fingerprint Proof" section: live graded
  // per-surface posture pills and 1-click OTR-safe "Copy proof summary".
  {
    const boring::privacy::AuditReport proof_report =
        BuildCurrentSiteAuditReport();
    auto proof_box = std::make_unique<views::View>();
    proof_box->SetLayoutManager(std::make_unique<views::BoxLayout>(
        views::BoxLayout::Orientation::kVertical, gfx::Insets::TLBR(2, 8, 4, 0),
        2));

    std::u16string headline =
        u"Score " + base::NumberToString16(proof_report.overall_score) +
        u"/100 (" + base::UTF8ToUTF16(proof_report.grade) + u") - " +
        base::NumberToString16(proof_report.protected_count) + u" protected, " +
        base::NumberToString16(proof_report.caution_count) + u" caution, " +
        base::NumberToString16(proof_report.exposed_count) + u" exposed";
    if (proof_report.is_otr) {
      headline += u" (Private window)";
    } else if (proof_report.has_gpo_locks) {
      headline += u" (Policy managed)";
    }
    auto* proof_summary = proof_box->AddChildView(
        std::make_unique<views::Label>(headline, views::style::CONTEXT_LABEL,
                                       kTextStyle));
    proof_summary->SetEnabledColor(ui::kColorLabelForegroundSecondary);
    proof_summary->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    proof_summary->SetMultiLine(true);
    proof_summary->SetBorder(
        views::CreateEmptyBorder(gfx::Insets::VH(2, kRowInset)));

    for (const boring::privacy::AuditSurfaceResult& surface :
         proof_report.surfaces) {
      auto* row = proof_box->AddChildView(std::make_unique<views::View>());
      auto* row_layout = row->SetLayoutManager(
          std::make_unique<views::BoxLayout>(
              views::BoxLayout::Orientation::kHorizontal,
              gfx::Insets::VH(1, kRowInset), 8));
      row_layout->set_cross_axis_alignment(
          views::BoxLayout::CrossAxisAlignment::kCenter);

      auto* name_label = row->AddChildView(std::make_unique<views::Label>(
          base::UTF8ToUTF16(surface.short_label), views::style::CONTEXT_LABEL,
          kTextStyle));
      name_label->SetEnabledColor(ui::kColorLabelForeground);
      name_label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      row_layout->SetFlexForView(name_label, 1);

      std::u16string pill_text = base::UTF8ToUTF16(
          boring::privacy::AuditStatusToDisplayLabel(surface.status));
      if (surface.gpo_locked) {
        pill_text += u" [GPO]";
      }
      ui::ColorId pill_color = ui::kColorLabelForegroundSecondary;
      switch (surface.status) {
        case boring::privacy::AuditStatus::kProtected:
          pill_color = kColorBoringOk;
          break;
        case boring::privacy::AuditStatus::kCaution:
          pill_color = ui::kColorAlertMediumSeverityText;
          break;
        case boring::privacy::AuditStatus::kExposed:
          pill_color = ui::kColorAlertHighSeverity;
          break;
        case boring::privacy::AuditStatus::kNotApplicable:
          pill_color = ui::kColorLabelForegroundSecondary;
          break;
      }
      auto* pill_label = row->AddChildView(std::make_unique<views::Label>(
          pill_text, views::style::CONTEXT_LABEL, kTextStyle));
      pill_label->SetEnabledColor(pill_color);
      pill_label->SetHorizontalAlignment(gfx::ALIGN_RIGHT);
      row->SetTooltipText(base::UTF8ToUTF16(surface.detail));
    }

    copy_proof_button_ = AddActionRow(
        proof_box.get(),
        base::BindRepeating(&BoringProtectionButton::OnCopyProofSummary,
                            base::Unretained(this)),
        u"Copy proof summary");
    copy_proof_button_->SetTooltipText(
        is_otr ? u"Copies a host-only proof summary marked off-the-record so "
                 u"clipboard history does not retain it."
               : u"Copies a host-only offline privacy and fingerprint proof "
                 u"summary.");

    proof_box->SetVisible(false);
    views::View* proof_box_ptr = proof_box.get();
    AddActionRow(
        contents.get(),
        base::BindRepeating(
            [](BoringProtectionButton* self, views::View* box) {
              if (!box) {
                return;
              }
              box->SetVisible(!box->GetVisible());
              if (self->panel_delegate_) {
                self->panel_delegate_->SizeToContents();
              }
            },
            base::Unretained(this), base::Unretained(proof_box_ptr)),
        u"Privacy & Fingerprint Proof (" +
            base::NumberToString16(proof_report.overall_score) + u"/100)");
    contents->AddChildView(std::move(proof_box));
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
  block_js_ = nullptr;
  fingerprint_shield_ = nullptr;
  forget_on_close_ = nullptr;
  copy_proof_button_ = nullptr;
  forget_row_ = nullptr;
  forget_confirm_ = nullptr;
  panel_motion_.Detach();
  panel_.reset();
  panel_delegate_.reset();
}

void BoringProtectionButton::OnAggressiveToggled() {
  if (!aggressive_) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  PrefService* prefs = profile ? profile->GetPrefs() : nullptr;
  if (!profile || profile->IsOffTheRecord() || !prefs ||
      prefs->IsManagedPreference(boring::prefs::kBoringBlockingLevel)) {
    if (prefs) {
      aggressive_->SetIsOn(
          prefs->GetInteger(boring::prefs::kBoringBlockingLevel) == 1);
    }
    return;
  }
  prefs->SetInteger(boring::prefs::kBoringBlockingLevel,
                    aggressive_->GetIsOn() ? 1 : 0);
}

void BoringProtectionButton::OnNeverSleepToggled() {
  if (!never_sleep_) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    if (profile) {
      never_sleep_->SetIsOn(
          boring::performance::IsNeverSleep(profile, panel_url_));
    }
    return;
  }
  boring::performance::SetNeverSleep(profile, panel_url_,
                                     never_sleep_->GetIsOn());
}

void BoringProtectionButton::OnBlockJavaScriptToggled() {
  if (!block_js_ || !panel_url_.is_valid() ||
      !panel_url_.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  HostContentSettingsMap* map =
      HostContentSettingsMapFactory::GetForProfile(browser_->GetProfile());
  if (!map) {
    return;
  }
  if (IsJavaScriptManagedHere()) {
    block_js_->SetIsOn(IsJavaScriptBlockedHere());
    return;
  }
  ContentSetting next = CONTENT_SETTING_BLOCK;
  if (!block_js_->GetIsOn()) {
    const ContentSetting global_default =
        map->GetDefaultContentSetting(ContentSettingsType::JAVASCRIPT);
    next = (global_default == CONTENT_SETTING_BLOCK) ? CONTENT_SETTING_ALLOW
                                                     : CONTENT_SETTING_DEFAULT;
  }
  map->SetContentSettingDefaultScope(panel_url_, panel_url_,
                                     ContentSettingsType::JAVASCRIPT, next);
  ReloadPanelSite();
}

void BoringProtectionButton::OnFingerprintShieldToggled() {
  if (!fingerprint_shield_ || panel_site_.empty()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  PrefService* prefs = profile ? profile->GetPrefs() : nullptr;
  if (!profile || profile->IsOffTheRecord() || !prefs ||
      IsFingerprintShieldManaged(prefs) ||
      !prefs->GetBoolean(boring::prefs::kFingerprintNoise)) {
    fingerprint_shield_->SetIsOn(
        prefs && prefs->GetBoolean(boring::prefs::kFingerprintNoise) &&
        !IsFingerprintAllowlistedHere());
    return;
  }
  const bool shield_on = fingerprint_shield_->GetIsOn();
  if (shield_on) {
    relaxed_sites_.erase(panel_site_);
    if (panel_url_.is_valid()) {
      boring::RemovePrivacyAllowlistHost(
          prefs, boring::prefs::kBoringFingerprintAllowlist,
          panel_url_.HostNoBrackets(), /*allow_ip_literals=*/false);
    }
    boring::RemovePrivacyAllowlistHost(
        prefs, boring::prefs::kBoringFingerprintAllowlist, panel_site_,
        /*allow_ip_literals=*/false);
  } else {
    boring::AddPrivacyAllowlistHost(
        prefs, boring::prefs::kBoringFingerprintAllowlist, panel_site_,
        /*allow_ip_literals=*/false);
  }
  ReloadPanelSite();
}

void BoringProtectionButton::OnForgetOnCloseToggled() {
  if (!forget_on_close_) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  const std::string key = EphemeralSiteKey();
  PrefService* prefs = profile->GetPrefs();
  if (key.empty() || !prefs ||
      !prefs->FindPreference(boring::prefs::kBoringEphemeralSites)) {
    return;
  }
  const bool forget = forget_on_close_->GetIsOn();
  const bool global_enabled =
      prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
      prefs->GetBoolean(boring::prefs::kBoringEphemeralGlobal);
  const bool global_managed =
      prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
      prefs->IsManagedPreference(boring::prefs::kBoringEphemeralGlobal);

  if (global_managed && global_enabled) {
    forget_on_close_->SetIsOn(true);
    return;
  }

  if (forget) {
    if (!global_managed &&
        prefs->FindPreference(boring::prefs::kBoringEphemeralKeepSites) &&
        prefs->GetList(boring::prefs::kBoringEphemeralKeepSites)
            .contains(key)) {
      ScopedListPrefUpdate keep_update(
          prefs, boring::prefs::kBoringEphemeralKeepSites);
      keep_update->EraseValue(base::Value(key));
    }
    if (!global_enabled) {
      const base::ListValue& current =
          prefs->GetList(boring::prefs::kBoringEphemeralSites);
      if (!current.contains(key) && current.size() < kMaxEphemeralSiteEntries) {
        ScopedListPrefUpdate sites_update(
            prefs, boring::prefs::kBoringEphemeralSites);
        sites_update->Append(key);
      }
    }
  } else {
    if (prefs->GetList(boring::prefs::kBoringEphemeralSites).contains(key)) {
      ScopedListPrefUpdate sites_update(prefs,
                                        boring::prefs::kBoringEphemeralSites);
      sites_update->EraseValue(base::Value(key));
    }
    if (global_enabled && !global_managed &&
        prefs->FindPreference(boring::prefs::kBoringEphemeralKeepSites)) {
      const base::ListValue& keep =
          prefs->GetList(boring::prefs::kBoringEphemeralKeepSites);
      if (!keep.contains(key) && keep.size() < kMaxEphemeralSiteEntries) {
        ScopedListPrefUpdate keep_update(
            prefs, boring::prefs::kBoringEphemeralKeepSites);
        keep_update->Append(key);
      }
    }
  }
}

void BoringProtectionButton::OnToggleSite() {
  if (panel_site_.empty()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    ClosePanel();
    return;
  }
  PrefService* prefs = profile->GetPrefs();
  if (!prefs) {
    return;
  }
  const bool off =
      prefs->GetList(boring::prefs::kBlockingOffSites).contains(panel_site_);
  if (off) {
    relaxed_sites_.erase(panel_site_);
  }
  boring::SetBlockingOffForSite(prefs, panel_site_, !off,
                                profile->IsOffTheRecord());
  // Bring the copy the renderer checks read up to date now, rather than
  // at the reload's first request.
  boring::BlockingOffSites::ForContext(profile);
  ClosePanel();
  // What was blocked, or is now to be blocked, only changes with a fresh
  // load, so reload the page the choice was made on.
  ReloadPanelSite();
}

void BoringProtectionButton::OnRelaxSite() {
  if (panel_site_.empty()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  PrefService* prefs = profile->GetPrefs();
  if (!prefs) {
    return;
  }

  RelaxedSiteSnapshot snapshot;
  snapshot.blocking_was_off =
      prefs->GetList(boring::prefs::kBlockingOffSites).contains(panel_site_);
  snapshot.fingerprint_was_allowlisted = IsFingerprintAllowlistedHere();

  // Atomically relax adblock and (when not policy-locked) fingerprint shield.
  if (!snapshot.blocking_was_off) {
    boring::SetBlockingOffForSite(prefs, panel_site_, true);
    boring::BlockingOffSites::ForContext(profile);
  }
  if (!snapshot.fingerprint_was_allowlisted &&
      !IsFingerprintShieldManaged(prefs) &&
      prefs->GetBoolean(boring::prefs::kFingerprintNoise)) {
    std::string normalized;
    if (boring::AddPrivacyAllowlistHost(
            prefs, boring::prefs::kBoringFingerprintAllowlist, panel_site_,
            /*allow_ip_literals=*/false, &normalized)) {
      snapshot.fingerprint_modified = true;
      snapshot.fingerprint_host = std::move(normalized);
    }
  }

  if (relaxed_sites_.size() >= kMaxRelaxedSnapshots &&
      !relaxed_sites_.contains(panel_site_)) {
    relaxed_sites_.erase(relaxed_sites_.begin());
  }
  relaxed_sites_[panel_site_] = std::move(snapshot);
  ClosePanel();
  ReloadPanelSite();
}

void BoringProtectionButton::OnRestoreSite() {
  if (panel_site_.empty()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  const auto it = relaxed_sites_.find(panel_site_);
  if (it == relaxed_sites_.end()) {
    return;
  }
  const RelaxedSiteSnapshot snapshot = std::move(it->second);
  relaxed_sites_.erase(it);

  PrefService* prefs = profile->GetPrefs();
  if (!prefs) {
    return;
  }
  boring::SetBlockingOffForSite(prefs, panel_site_, snapshot.blocking_was_off);
  boring::BlockingOffSites::ForContext(profile);
  if (snapshot.fingerprint_modified && !snapshot.fingerprint_was_allowlisted &&
      !IsFingerprintShieldManaged(prefs) &&
      !snapshot.fingerprint_host.empty()) {
    boring::RemovePrivacyAllowlistHost(
        prefs, boring::prefs::kBoringFingerprintAllowlist,
        snapshot.fingerprint_host, /*allow_ip_literals=*/false);
  }
  ClosePanel();
  ReloadPanelSite();
}

void BoringProtectionButton::OnBlockElement() {
  Profile* profile = browser_->GetProfile();
  ClosePanel();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  if (web_contents() && CurrentSite() == panel_site_) {
    StartBlockElementForWebContents(web_contents());
  }
}

void BoringProtectionButton::OnUndoLastBlockedElement() {
  if (!panel_url_.is_valid() || !panel_url_.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  Profile* profile = browser_->GetProfile();
  if (!profile || profile->IsOffTheRecord()) {
    return;
  }
  PrefService* prefs = profile->GetPrefs();
  if (!prefs) {
    return;
  }
  const std::optional<std::string> updated =
      RemoveLastBlockedElementRuleForHost(
          prefs->GetString(boring::prefs::kBoringCustomRules),
          panel_url_.GetHost());
  if (!updated.has_value()) {
    return;
  }
  prefs->SetString(boring::prefs::kBoringCustomRules, *updated);
  boring::ApplyCustomRules(profile);
  ClosePanel();
  ReloadPanelSite();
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

boring::privacy::AuditReport
BoringProtectionButton::BuildCurrentSiteAuditReport() const {
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  PrefService* prefs = profile ? profile->GetPrefs() : nullptr;
  const bool is_otr = profile && profile->IsOffTheRecord();

  boring::privacy::AuditPostureInput posture;
  posture.site_host = panel_site_;
  posture.is_otr = is_otr;
  posture.js_blocked_for_site = IsJavaScriptBlockedHere();
  posture.lna_blocking_enabled = true;
  posture.referer_trimming_enabled = true;
  posture.referer_mode =
      boring::privacy::RefererPolicyMode::kStrictOriginCrossSite;
  posture.bounce_protection_enabled = true;

  if (prefs) {
    posture.fingerprint_shield_global_enabled =
        prefs->GetBoolean(boring::prefs::kFingerprintNoise);
    posture.fingerprint_allowlisted_for_site = IsFingerprintAllowlistedHere();
    posture.lna_allowlisted_for_site =
        boring::IsHostInPrivacyAllowlist(
            prefs, boring::prefs::kBoringLnaAllowlist, panel_site_) ||
        (panel_url_.is_valid() &&
         boring::IsHostInPrivacyAllowlist(
             prefs, boring::prefs::kBoringLnaAllowlist,
             panel_url_.HostNoBrackets()));
    if (prefs->IsManagedPreference(boring::prefs::kBoringBlockingLevel)) {
      posture.gpo_locked_flags |= boring::privacy::kGpoLockBlockingLevel;
    }
    if (prefs->IsManagedPreference(boring::prefs::kBlockingOffSites)) {
      posture.gpo_locked_flags |= boring::privacy::kGpoLockBlockingOffSites;
    }
    if (IsFingerprintShieldManaged(prefs)) {
      posture.gpo_locked_flags |= boring::privacy::kGpoLockFingerprintShield;
    }
    if (IsJavaScriptManagedHere()) {
      posture.gpo_locked_flags |= boring::privacy::kGpoLockJavaScript;
    }
    if (prefs->FindPreference(boring::prefs::kBoringLnaAllowlist) &&
        prefs->IsManagedPreference(boring::prefs::kBoringLnaAllowlist)) {
      posture.gpo_locked_flags |= boring::privacy::kGpoLockLocalNetwork;
    }
    if (prefs->FindPreference(boring::prefs::kBoringEphemeralGlobal) &&
        prefs->IsManagedPreference(boring::prefs::kBoringEphemeralGlobal)) {
      posture.gpo_locked_flags |= boring::privacy::kGpoLockEphemeralGlobal;
    }
  }

  if (profile) {
    if (!is_otr) {
      if (boring::PrivacyShieldsContextState* shields_state =
              boring::PrivacyShieldsContextState::ForContext(profile)) {
        posture.pending_bounce_count = shields_state->PendingBounceCount();
      }
    }
    const boring::PrivacyState priv_state = boring::GetPrivacyState(profile);
    posture.webrtc_policy = priv_state.webrtc_policy;
    posture.doh_mode = priv_state.dns_mode;
    posture.doh_provider_id = priv_state.dns_provider_id;
    posture.doh_filters_threats = priv_state.dns_filters_threats;
    posture.doh_managed =
        priv_state.dns_managed || priv_state.dns_templates_managed;
    posture.https_first_enabled = priv_state.https_first;
  }

  return boring::privacy::EvaluateFingerprintAudit(posture);
}

void BoringProtectionButton::OnCopyProofSummary() {
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  const bool is_otr = profile && profile->IsOffTheRecord();
  const boring::privacy::AuditReport report = BuildCurrentSiteAuditReport();
  const std::string summary =
      boring::privacy::FormatCompactProofSummary(report);
  if (summary.empty()) {
    return;
  }

  std::unique_ptr<ui::DataTransferEndpoint> data_src;
  if (panel_url_.is_valid()) {
    ui::DataTransferEndpointOptions dte_options;
    dte_options.off_the_record = is_otr;
    data_src =
        std::make_unique<ui::DataTransferEndpoint>(panel_url_, dte_options);
  } else {
    data_src =
        std::make_unique<ui::DataTransferEndpoint>(ui::EndpointType::kDefault);
  }

  ui::ScopedClipboardWriter scw(ui::ClipboardBuffer::kCopyPaste,
                                std::move(data_src));
  if (is_otr) {
    scw.MarkAsOffTheRecord();
  }
  scw.WriteText(base::UTF8ToUTF16(summary));

  if (copy_proof_button_) {
    copy_proof_button_->SetText(u"Proof summary copied");
  }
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
