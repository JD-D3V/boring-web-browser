// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_passport_bubble.h"

#include <algorithm>
#include <utility>

#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/memory/ptr_util.h"
#include "base/no_destructor.h"
#include "base/strings/stringprintf.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/sequenced_task_runner.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/history/history_service_factory.h"
#include "chrome/browser/lookalikes/lookalike_url_service.h"
#include "chrome/browser/lookalikes/lookalike_url_service_factory.h"
#include "chrome/browser/lookalikes/safety_tip_ui_helper.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/browser_window/public/global_browser_collection.h"
#include "chrome/browser/ui/color/chrome_color_id.h"
#include "chrome/browser/ui/views/boring/boring_forget.h"
#include "chrome/browser/ui/views/boring/boring_passport_chip.h"
#include "chrome/browser/ui/views/boring/boring_passport_tab_helper.h"
#include "chrome/browser/ui/views/frame/browser_view.h"
#include "chrome/browser/ui/views/location_bar/location_bar_view.h"
#include "chrome/browser/ui/views/location_bar/location_icon_view.h"
#include "chrome/browser/ui/views/page_info/page_info_bubble_view_base.h"
#include "components/blocked_content/popup_blocker_tab_helper.h"
#include "components/boring/adblock/blocked_counts.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/passport/passport_test.h"
#include "components/boring/passport/registry_answers.h"
#include "components/boring/passport/registry_check.h"
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "components/history/core/browser/history_service.h"
#include "components/keyed_service/core/service_access_type.h"
#include "components/omnibox/browser/location_bar_model.h"
#include "components/prefs/pref_service.h"
#include "components/security_state/core/security_state.h"
#include "components/site_engagement/content/site_engagement_service.h"
#include "components/url_formatter/elide_url.h"
#include "components/url_formatter/url_formatter.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/web_contents.h"
#include "ui/accessibility/ax_enums.mojom.h"
#include "ui/base/models/image_model.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/page_transition_types.h"
#include "ui/base/ui_base_types.h"
#include "ui/base/window_open_disposition.h"
#include "ui/color/color_provider.h"
#include "ui/events/event.h"
#include "ui/events/keycodes/keyboard_codes.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/text_constants.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/background.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/image_view.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/separator.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/view.h"
#include "ui/views/view_utils.h"
#include "url/gurl.h"

namespace {

using boring::passport::Chip;
using boring::passport::Fact;

constexpr int kWidth = 384;
constexpr int kPanelCorner = boring_ui::kPopupCornerRadius;
constexpr float kRiskCardRadius = 10.f;
constexpr int kIconSize = 16;
constexpr int kRowButtonHeight = 32;
constexpr int kButtonHeight = 36;
constexpr int kFactFontSize = 13;

std::unique_ptr<BoringPassportBubble>& Current() {
  static base::NoDestructor<std::unique_ptr<BoringPassportBubble>> bubble;
  return *bubble;
}

gfx::FontList Font(int size, gfx::Font::Weight weight) {
  const gfx::FontList& base = views::Label::GetDefaultFontList();
  return base.DeriveWithSizeDelta(size - base.GetFontSize())
      .DeriveWithWeight(weight);
}

std::unique_ptr<views::Label> MakeLabel(const std::u16string& text,
                                        int size,
                                        gfx::Font::Weight weight,
                                        ui::ColorId color) {
  auto label = std::make_unique<views::Label>(text);
  label->SetFontList(Font(size, weight));
  label->SetEnabledColor(color);
  label->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  return label;
}

// A hairline. Not a border with only a top side: at 125 and 150% that one
// also colours a strip along the bottom.
void AddRule(views::View* parent) {
  parent->AddChildView(std::make_unique<views::Separator>())
      ->SetColorId(kColorBoringPassportLine);
}

const gfx::VectorIcon& IconFor(Fact fact) {
  switch (fact) {
    case Fact::kScamList:
      return kBoringProtectionIcon;
    case Fact::kVisits:
      return kBoringEyeIcon;
    case Fact::kTwin:
      return kBoringTwinIcon;
    case Fact::kCard:
      return kBoringCardIcon;
    case Fact::kSignIn:
      return kBoringKeyIcon;
    case Fact::kConnection:
      return kBoringLockIcon;
    case Fact::kPassword:
      return kBoringKeyIcon;
    case Fact::kRegistry:
      return kBoringCalIcon;
  }
  return kBoringEyeIcon;
}

const char* IconName(Fact fact) {
  switch (fact) {
    case Fact::kScamList:
      return "shieldPlain";
    case Fact::kVisits:
      return "eye";
    case Fact::kTwin:
      return "twin";
    case Fact::kCard:
      return "card";
    case Fact::kSignIn:
      return "signIn";
    case Fact::kConnection:
      return "lock";
    case Fact::kPassword:
      return "key";
    case Fact::kRegistry:
      return "cal";
  }
  return "";
}

const char* RiskSeverityName(boring::passport::RiskSeverity severity) {
  switch (severity) {
    case boring::passport::RiskSeverity::kNone:
      return "none";
    case boring::passport::RiskSeverity::kCaution:
      return "caution";
    case boring::passport::RiskSeverity::kHighRisk:
      return "highRisk";
  }
  return "none";
}

// The verdict's tone, and its name for the test hook.
std::pair<ui::ColorId, const char*> VerdictTone(Chip layout) {
  if (layout == Chip::kKnown) {
    return {kColorBoringOk, "ok"};
  }
  if (layout == Chip::kNewToYou) {
    return {kColorBoringPassportWarnText, "warn"};
  }
  return {kColorBoringPassportBad, "bad"};
}

// Site settings, I know this site, Check registration date: an outline
// button as drawn, ink text and a 1px edge on the pop-up's own surface.
void StyleOutline(views::MdTextButton* button) {
  button->SetStyle(ui::ButtonStyle::kDefault);
  button->SetBgColorOverride(ui::kColorBubbleBackground);
  button->SetStrokeColorOverride(kColorBoringEdge);
  button->SetEnabledTextColors(kColorOmniboxText);
}

bool ConnectionPrivate(content::WebContents* contents) {
  BrowserWindowInterface* window =
      GlobalBrowserCollection::GetInstance()->FindBrowserWithTab(contents);
  BrowserView* view =
      window ? BrowserView::GetBrowserViewForBrowser(window) : nullptr;
  LocationBarView* bar = view ? view->GetLocationBarView() : nullptr;
  if (!bar || !bar->GetLocationBarModel()) {
    return false;
  }
  const security_state::SecurityLevel level =
      bar->GetLocationBarModel()->GetSecurityLevel();
  return level == security_state::SECURE;
}

boring::i18n::Locale CurrentPassportLocale() {
  return boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
}

std::u16string LocalizePassportVerdict(Chip layout,
                                       boring::i18n::Locale locale) {
  if (locale == boring::i18n::Locale::kEn) {
    return boring::passport::Verdict(layout);
  }
  switch (layout) {
    case Chip::kKnown:
      return boring::i18n::GetString16(
          boring::i18n::StringId::kPassportVerdictKnown, locale);
    case Chip::kNewToYou:
      return boring::i18n::GetString16(
          boring::i18n::StringId::kPassportVerdictNew, locale);
    case Chip::kScamList:
      return boring::i18n::GetString16(
          boring::i18n::StringId::kPassportVerdictScam, locale);
    case Chip::kBlocked:
    case Chip::kNone:
      break;
  }
  return boring::passport::Verdict(layout);
}

std::u16string LocalizePassportButton(const std::u16string& canonical,
                                      boring::i18n::Locale locale) {
  if (locale == boring::i18n::Locale::kEn) {
    return canonical;
  }
  if (canonical == boring::passport::kSiteSettings) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnSiteSettings, locale);
  }
  if (canonical == boring::passport::kForgetThisSite) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnForgetThisSite, locale);
  }
  if (canonical == boring::passport::kLeaveThisSite) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnLeaveThisSite, locale);
  }
  if (canonical == boring::passport::kIKnowThisSite) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnIKnowThisSite, locale);
  }
  if (canonical == boring::passport::kCancel) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnCancel, locale);
  }
  if (canonical == boring::passport::kForget) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnForget, locale);
  }
  if (canonical == boring::passport::kCheckRegistrationDate) {
    return boring::i18n::GetString16(
        boring::i18n::StringId::kPassportBtnCheckRegistry, locale);
  }
  return canonical;
}

}  // namespace

BoringPassportBubble::BoringPassportBubble(LocationIconView* icon,
                                           content::WebContents* contents,
                                           Chip layout)
    : contents_(contents->GetWeakPtr()), layout_(layout) {
  icon_.SetView(icon);
  url_ = contents->GetLastCommittedURL();
  const boring::i18n::Locale locale = CurrentPassportLocale();
  verdict_ = LocalizePassportVerdict(layout, locale);
  // The committed origin's host, the way page info and the omnibox show it
  // (IDN spoof checks included). Never the page's title or any page text.
  host_ = url_formatter::FormatUrlForSecurityDisplay(
      url_, url_formatter::SchemeDisplay::OMIT_HTTP_AND_HTTPS);
  registry_domain_ = boring::passport::RegistryDomainFor(url_);
  if (!registry_domain_.empty()) {
    // From our own list of endings, in the script people read it in.
    registry_ending_ = url_formatter::IDNToUnicode(
        boring::passport::EndingOf(registry_domain_));
    registry_answer_ =
        boring::passport::RegistryAnswers::Get(contents->GetBrowserContext())
            ->Find(registry_domain_);
  }
  rows_ = MakeRows(contents);
  risk_summary_ = MakeRiskSummary(contents);

  const boring::BlockedTotals totals = boring::BlockedCounts::Get(url_);
  auto* popups =
      blocked_content::PopupBlockerTabHelper::FromWebContents(contents);
  const uint32_t popup_count =
      popups ? static_cast<uint32_t>(popups->GetBlockedPopupsCount()) : 0;
  footer_ = boring::passport::FooterText(
      totals.of(boring::BlockedKind::kAds),
      totals.of(boring::BlockedKind::kTrackers),
      totals.of(boring::BlockedKind::kCookieBanners),
      totals.of(boring::BlockedKind::kScripts), popup_count);
  if (locale != boring::i18n::Locale::kEn &&
      totals.of(boring::BlockedKind::kAds) == 0 &&
      totals.of(boring::BlockedKind::kTrackers) == 0 &&
      totals.of(boring::BlockedKind::kCookieBanners) == 0 &&
      totals.of(boring::BlockedKind::kScripts) == 0 && popup_count == 0) {
    footer_ = boring::i18n::GetString16(
        boring::i18n::StringId::kPassportFooterNothingBlocked, locale);
  }
}

std::vector<BoringPassportBubble::Row> BoringPassportBubble::MakeRows(
    content::WebContents* contents) const {
  std::vector<Row> rows;
  BoringPassportTabHelper* helper =
      BoringPassportTabHelper::GetOrCreate(contents);
  const BoringPassportTabHelper::Facts& facts = helper->facts();
  const bool same_page = helper->FactsAreFor(url_);
  boring::passport::FactInputs in;
  in.lookalike = same_page && facts.lookalike;
  in.punycode_spoof = same_page && facts.punycode_spoof;
  in.asks_card = same_page && facts.asks_card;
  in.asks_password = same_page && facts.asks_password;
  in.connection_private = ConnectionPrivate(contents);
  in.saved_password = same_page && facts.saved_password;
  in.registry = !registry_domain_.empty();
  const boring::i18n::Locale locale = CurrentPassportLocale();
  for (Fact fact : boring::passport::FactsFor(layout_, in)) {
    Row row{std::u16string(), IconName(fact), "ink2"};
    switch (fact) {
      case Fact::kScamList:
        row.text = locale == boring::i18n::Locale::kEn
                       ? boring::passport::ScamListFact()
                       : boring::i18n::GetString16(
                             boring::i18n::StringId::kPassportFactScamList,
                             locale);
        row.color = "bad";
        break;
      case Fact::kVisits: {
        base::Time::Exploded first = {};
        base::Time::Exploded now = {};
        base::Time::Now().LocalExplode(&now);
        if (!facts.first_visit.is_null()) {
          facts.first_visit.LocalExplode(&first);
        }
        const bool today = facts.first_visit.is_null() ||
                           facts.first_visit >= base::Time::Now().LocalMidnight();
        const int visits_before = same_page ? facts.visits_before : 0;
        if (visits_before <= 0 && locale != boring::i18n::Locale::kEn) {
          row.text = boring::i18n::GetString16(
              boring::i18n::StringId::kPassportFactFirstVisit, locale);
        } else {
          row.text = boring::passport::VisitsFact(
              visits_before, same_page ? facts.visits_total : 0, first.year,
              today, now.year,
              facts.first_visit.is_null()
                  ? std::u16string()
                  : boring::passport::MonthName(first.month));
        }
        break;
      }
      case Fact::kTwin:
        // From the person's own site engagement, Chromium's lookalike checks,
        // or our brand list, shown with the same IDN rules as the omnibox.
        if (facts.lookalike_of.empty() && locale != boring::i18n::Locale::kEn) {
          row.text = boring::i18n::GetString16(
              boring::i18n::StringId::kPassportFactPunycode, locale);
        } else {
          row.text = boring::passport::TwinFact(
              url_formatter::IDNToUnicode(facts.lookalike_of),
              facts.lookalike_used_site, same_page && facts.punycode_spoof);
        }
        row.color = "warnDot";
        break;
      case Fact::kCard:
        row.text = locale == boring::i18n::Locale::kEn
                       ? boring::passport::CardFact()
                       : boring::i18n::GetString16(
                             boring::i18n::StringId::kPassportFactCard, locale);
        row.color = "warnDot";
        break;
      case Fact::kSignIn:
        row.text =
            locale == boring::i18n::Locale::kEn
                ? boring::passport::SignInFact()
                : boring::i18n::GetString16(
                      boring::i18n::StringId::kPassportFactSignIn, locale);
        row.color = "warnDot";
        break;
      case Fact::kConnection:
        row.text =
            locale == boring::i18n::Locale::kEn
                ? boring::passport::ConnectionFact(in.connection_private)
                : boring::i18n::GetString16(
                      in.connection_private
                          ? boring::i18n::StringId::kPassportFactConnectionPrivate
                          : boring::i18n::StringId::kPassportFactConnectionNotPrivate,
                      locale);
        row.color = in.connection_private ? "ink2" : "warnDot";
        break;
      case Fact::kPassword:
        row.text = locale == boring::i18n::Locale::kEn
                       ? boring::passport::PasswordFact()
                       : boring::i18n::GetString16(
                             boring::i18n::StringId::kPassportFactSavedPassword,
                             locale);
        break;
      case Fact::kRegistry:
        row = RegistryRow();
        break;
    }
    rows.push_back(std::move(row));
  }
  return rows;
}

boring::passport::RiskSummary BoringPassportBubble::MakeRiskSummary(
    content::WebContents* contents) const {
  BoringPassportTabHelper* helper =
      BoringPassportTabHelper::GetOrCreate(contents);
  const BoringPassportTabHelper::Facts& facts = helper->facts();
  const bool same_page = helper->FactsAreFor(url_);
  boring::passport::RiskInputs in;
  in.layout = layout_;
  in.first_visit = !same_page || facts.visits_before <= 0;
  in.lookalike = same_page && facts.lookalike;
  if (same_page && !facts.lookalike_of.empty()) {
    in.lookalike_official = url_formatter::IDNToUnicode(facts.lookalike_of);
  }
  in.lookalike_used_site = same_page && facts.lookalike_used_site;
  in.punycode_spoof = same_page && facts.punycode_spoof;
  in.asks_card = same_page && facts.asks_card;
  in.asks_password = same_page && facts.asks_password;
  if (registry_answer_) {
    const int64_t now =
        (base::Time::Now() - base::Time::UnixEpoch()).InSeconds();
    in.recent_rdap = boring::passport::IsRecent(*registry_answer_, now);
  }
  in.insecure_http = !ConnectionPrivate(contents);
  in.phone_scam = contents && boring::TakeoverTabHelper::LooksLikeScam(contents);
  return boring::passport::ExplainRisk(in);
}

// static
void BoringPassportBubble::FactsChangedFor(content::WebContents* contents) {
  BoringPassportBubble* bubble = Current().get();
  if (!bubble || !contents || bubble->contents_.get() != contents ||
      !bubble->widget_ || !bubble->facts_view_ || bubble->motion_.closing() ||
      contents->GetLastCommittedURL() != bubble->url_) {
    return;
  }
  std::vector<Row> rows = bubble->MakeRows(contents);
  boring::passport::RiskSummary risk = bubble->MakeRiskSummary(contents);
  const auto same = [](const Row& a, const Row& b) {
    return a.text == b.text && a.icon == b.icon && a.color == b.color;
  };
  if (std::ranges::equal(rows, bubble->rows_, same) &&
      risk == bubble->risk_summary_) {
    return;
  }
  bubble->rows_ = std::move(rows);
  bubble->risk_summary_ = std::move(risk);
  bubble->RedrawFacts();
}

// static
void BoringPassportBubble::PageChangedFor(content::WebContents* contents) {
  BoringPassportBubble* bubble = Current().get();
  // A pop-up that is closing has already stopped asking, and keeps its shape
  // while it fades: Leave this site closes it and then changes the page.
  if (!bubble || !contents || bubble->contents_.get() != contents ||
      bubble->motion_.closing() || bubble->registry_domain_.empty() ||
      bubble->registry_answer_ ||
      boring::passport::RegistryDomainFor(contents->GetLastCommittedURL()) ==
          bubble->registry_domain_) {
    return;
  }
  // The tab shows another site now: the question about this one stops, and
  // is no longer offered. The other facts stay as they were read.
  bubble->registry_check_.reset();
  bubble->registry_domain_.clear();
  std::erase_if(bubble->rows_, [](const Row& row) {
    return row.icon == IconName(Fact::kRegistry);
  });
  bubble->RedrawFacts();
}

BoringPassportBubble::Row BoringPassportBubble::RegistryRow() const {
  const boring::i18n::Locale locale = CurrentPassportLocale();
  Row row{std::u16string(), IconName(Fact::kRegistry), "ink2"};
  if (registry_answer_) {
    const int64_t now =
        (base::Time::Now() - base::Time::UnixEpoch()).InSeconds();
    row.text = boring::passport::RegistryFact(*registry_answer_, now,
                                              registry_ending_);
    if (boring::passport::IsRecent(*registry_answer_, now)) {
      row.color = "warnDot";
    }
  } else if (registry_check_) {
    row.text = locale == boring::i18n::Locale::kEn
                   ? std::u16string(boring::passport::kCheckingRegistry)
                   : boring::i18n::GetString16(
                         boring::i18n::StringId::kPassportCheckingRegistry,
                         locale);
  } else {
    row.text = boring::passport::RegistryNote(registry_ending_);
    row.button = LocalizePassportButton(
        std::u16string(boring::passport::kCheckRegistrationDate), locale);
  }
  return row;
}

void BoringPassportBubble::RegistryChanged() {
  for (Row& row : rows_) {
    if (row.icon == IconName(Fact::kRegistry)) {
      row = RegistryRow();
    }
  }
  if (content::WebContents* contents = contents_.get()) {
    risk_summary_ = MakeRiskSummary(contents);
  }
  RedrawFacts();
}

// The button's press: the one place that sends anything, and only the name
// RegistryDomainFor gave for the page the Passport was opened on.
void BoringPassportBubble::CheckRegistry() {
  content::WebContents* contents = contents_.get();
  if (registry_domain_.empty() || registry_check_ || registry_answer_ ||
      motion_.closing()) {
    return;
  }
  // The tab must still show that site.
  if (!contents ||
      boring::passport::RegistryDomainFor(contents->GetLastCommittedURL()) !=
          registry_domain_) {
    Close();
    return;
  }
  const int epoch =
      boring::passport::RegistryAnswers::Get(contents->GetBrowserContext())
          ->epoch();
  registry_check_ = std::make_unique<boring::passport::RegistryCheck>();
  registry_check_->Start(
      contents->GetBrowserContext(), registry_domain_,
      base::BindOnce(&BoringPassportBubble::OnRegistryAnswer,
                     weak_factory_.GetWeakPtr(), epoch));
  RegistryChanged();
}

void BoringPassportBubble::OnRegistryAnswer(
    int epoch,
    const boring::passport::RegistryAnswer& answer) {
  registry_answer_ = answer;
  registry_check_.reset();
  if (content::WebContents* contents = contents_.get()) {
    boring::passport::RegistryAnswers::Get(contents->GetBrowserContext())
        ->Keep(registry_domain_, *registry_answer_, epoch);
  }
  RegistryChanged();
  if (facts_view_) {
    facts_view_->GetViewAccessibility().AnnouncePolitely(RegistryRow().text);
  }
}

BoringPassportBubble::~BoringPassportBubble() = default;

// static
bool BoringPassportBubble::Show(LocationIconView* icon) {
  LocationBarView* bar = PassportChip::BarFor(icon);
  content::WebContents* contents = bar ? bar->GetWebContents() : nullptr;
  const Chip layout = PassportChip::LayoutFor(icon);
  if (!contents ||
      (layout != Chip::kKnown && layout != Chip::kNewToYou &&
       layout != Chip::kScamList)) {
    return false;
  }
  if (Current()) {
    Current()->Close();
    return true;
  }
  // Card and sign-in fields a page added after it loaded count from here on
  // (item 56).
  BoringPassportTabHelper::GetOrCreate(contents)->AskPageForSensitiveFields();
  Current() = base::WrapUnique(new BoringPassportBubble(icon, contents, layout));
  BoringPassportBubble* bubble = Current().get();

  bubble->delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      icon, views::BubbleBorder::TOP_LEFT);
  bubble->delegate_->SetTitle(boring::i18n::GetString16(
      boring::i18n::StringId::kPassportName, CurrentPassportLocale()));
  bubble->delegate_->SetShowTitle(false);
  bubble->delegate_->SetAccessibleWindowRole(ax::mojom::Role::kDialog);
  bubble->delegate_->SetButtons(
      static_cast<int>(ui::mojom::DialogButton::kNone));
  bubble->delegate_->set_margins(gfx::Insets());
  bubble->delegate_->set_fixed_width(kWidth);
  bubble->delegate_->set_corner_radius(kPanelCorner);
  if (base::CommandLine::ForCurrentProcess()->HasSwitch(
          boring::passport::kPassportTestSwitch)) {
    // A test window never has the keyboard; see the shield panel.
    bubble->delegate_->set_close_on_deactivate(false);
  }
  bubble->delegate_->SetContentsView(bubble->MakeContents());
  bubble->widget_ = views::BubbleDialogDelegate::CreateBubble(
      bubble->delegate_.get(),
      base::BindOnce(&BoringPassportBubble::OnCloseRequested,
                     bubble->weak_factory_.GetWeakPtr()));
  bubble->motion_.Open(bubble->widget_.get());
  bubble->widget_->Show();
  icon->Update(/*suppress_animations=*/true);
  return true;
}

// static
bool BoringPassportBubble::IsShowingFor(const LocationIconView* icon) {
  return Current() && Current()->icon_.view() == icon;
}

// static
BoringPassportBubble* BoringPassportBubble::GetShowing() {
  return Current().get();
}

std::unique_ptr<views::View> BoringPassportBubble::MakeContents() {
  views::Widget* owner = icon_.view() ? icon_.view()->GetWidget() : nullptr;
  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      owner, ui::kColorBubbleBackground));
  contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical));

  // Head: the verdict in its tone, then the host.
  auto* head = contents->AddChildView(std::make_unique<views::View>());
  head->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets::TLBR(16, 18, 14, 18),
      4));
  head->AddChildView(MakeLabel(verdict_, 12, gfx::Font::Weight::SEMIBOLD,
                               VerdictTone(layout_).first));
  auto* host = head->AddChildView(MakeLabel(host_, 16, gfx::Font::Weight::SEMIBOLD,
                                            kColorOmniboxText));
  // Keep the registrable end visible on a long name.
  host->SetElideBehavior(gfx::ELIDE_HEAD);

  // Composite risk callout at the top of the bubble when severity >= kCaution.
  risk_view_ = contents->AddChildView(std::make_unique<views::View>());
  risk_view_->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical,
      gfx::Insets::TLBR(0, 14, 10, 14)));
  FillRiskCallout();

  // Facts: one row each, a line on top of each.
  facts_view_ = contents->AddChildView(std::make_unique<views::View>());
  facts_view_->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical, gfx::Insets::VH(0, 8)));
  FillFacts();

  // Buttons, or the Forget question in their place.
  button_row_ = contents->AddChildView(std::make_unique<views::View>());
  button_row_
      ->SetLayoutManager(std::make_unique<views::BoxLayout>(
          views::BoxLayout::Orientation::kHorizontal,
          gfx::Insets::TLBR(14, 18, 16, 18), 8))
      // The question runs to two lines; the buttons beside it keep their size.
      ->set_cross_axis_alignment(views::BoxLayout::CrossAxisAlignment::kCenter);
  ShowButtons();

  // Footer: what was blocked on this page, under a line.
  AddRule(contents.get());
  auto* footer = contents->AddChildView(MakeLabel(
      footer_, 12, gfx::Font::Weight::NORMAL, ui::kColorLabelForegroundSecondary));
  footer->SetMultiLine(true);
  footer->SetBorder(
      views::CreateEmptyBorder(gfx::Insets::TLBR(11, 18, 10, 18)));
  footer->SetBackground(boring_ui::CreateSatinFooterBackground(
      owner, gfx::RoundedCornersF(0, 0, kPanelCorner, kPanelCorner),
      kColorBoringPassportFooter));
  return contents;
}

void BoringPassportBubble::RedrawFacts() {
  if (!widget_ || !facts_view_) {
    return;
  }
  if (risk_view_) {
    risk_view_->RemoveAllChildViews();
    FillRiskCallout();
  }
  facts_view_->RemoveAllChildViews();
  FillFacts();
  widget_->GetRootView()->DeprecatedLayoutImmediately();
  delegate_->SizeToContents();
}

void BoringPassportBubble::FillRiskCallout() {
  if (!risk_view_) {
    return;
  }
  const bool show =
      risk_summary_.severity >= boring::passport::RiskSeverity::kCaution;
  risk_view_->SetVisible(show);
  if (!show) {
    return;
  }
  const bool high_risk =
      risk_summary_.severity == boring::passport::RiskSeverity::kHighRisk;
  const ui::ColorId fill_color =
      high_risk ? kColorBoringPassportBadTint : kColorBoringPassportWarnTint;
  const ui::ColorId border_color =
      high_risk ? kColorBoringPassportBad : kColorBoringPassportWarnLine;
  const ui::ColorId accent_color =
      high_risk ? kColorBoringPassportBad : kColorBoringPassportWarnText;

  auto* card = risk_view_->AddChildView(std::make_unique<views::View>());
  card->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical,
      gfx::Insets::TLBR(10, 12, 10, 12), 6));
  card->SetBackground(views::CreateRoundedRectBackground(
      fill_color, kRiskCardRadius, /*for_border_thickness=*/1));
  card->SetBorder(
      views::CreateRoundedRectBorder(1, kRiskCardRadius, border_color));
  card->GetViewAccessibility().SetRole(high_risk ? ax::mojom::Role::kAlert
                                                 : ax::mojom::Role::kRegion);
  card->GetViewAccessibility().SetName(risk_summary_.headline);

  auto* headline = card->AddChildView(MakeLabel(
      risk_summary_.headline, kFactFontSize, gfx::Font::Weight::SEMIBOLD,
      accent_color));
  headline->SetMultiLine(true);

  for (const std::u16string& bullet : risk_summary_.bullets) {
    auto* row = card->AddChildView(std::make_unique<views::View>());
    auto* row_layout = row->SetLayoutManager(std::make_unique<views::BoxLayout>(
        views::BoxLayout::Orientation::kHorizontal, gfx::Insets(), 6));
    row_layout->set_cross_axis_alignment(
        views::BoxLayout::CrossAxisAlignment::kStart);
    row->AddChildView(
        MakeLabel(u"\u2022", 12, gfx::Font::Weight::BOLD, accent_color));
    auto* item = row->AddChildView(
        MakeLabel(bullet, 12, gfx::Font::Weight::NORMAL, kColorOmniboxText));
    item->SetMultiLine(true);
    row_layout->SetFlexForView(item, 1);
  }

  if (!risk_summary_.guidance.empty()) {
    auto* guidance = card->AddChildView(MakeLabel(
        risk_summary_.guidance, 12, gfx::Font::Weight::MEDIUM, accent_color));
    guidance->SetMultiLine(true);
    guidance->SetBorder(
        views::CreateEmptyBorder(gfx::Insets::TLBR(2, 0, 0, 0)));
  }
}

void BoringPassportBubble::FillFacts() {
  for (const Row& row : rows_) {
    AddRule(facts_view_);
    auto* line = facts_view_->AddChildView(std::make_unique<views::View>());
    auto* layout = line->SetLayoutManager(std::make_unique<views::BoxLayout>(
        views::BoxLayout::Orientation::kHorizontal, gfx::Insets::TLBR(9, 10, 9, 10),
        12));
    layout->set_cross_axis_alignment(
        views::BoxLayout::CrossAxisAlignment::kStart);
    ui::ColorId color = ui::kColorLabelForegroundSecondary;
    if (row.color == "bad") {
      color = kColorBoringPassportBad;
    } else if (row.color == "warnDot") {
      color = kColorBoringPassportWarnDot;
    }
    Fact fact = Fact::kVisits;
    for (Fact f : {Fact::kScamList, Fact::kVisits, Fact::kTwin, Fact::kCard,
                   Fact::kSignIn, Fact::kConnection, Fact::kPassword,
                   Fact::kRegistry}) {
      if (row.icon == IconName(f)) {
        fact = f;
      }
    }
    auto* image = line->AddChildView(std::make_unique<views::ImageView>(
        ui::ImageModel::FromVectorIcon(IconFor(fact), color, kIconSize)));
    if (!row.button.empty()) {
      // The icon in the middle of the button, what it does underneath.
      image->SetBorder(views::CreateEmptyBorder(
          gfx::Insets::TLBR((kRowButtonHeight - kIconSize) / 2, 0, 0, 0)));
      auto* column = line->AddChildView(std::make_unique<views::View>());
      column->SetLayoutManager(std::make_unique<views::BoxLayout>(
          views::BoxLayout::Orientation::kVertical, gfx::Insets(), 6));
      layout->SetFlexForView(column, 1);
      // In a line of its own, so it is as wide as its words.
      auto* button_line = column->AddChildView(std::make_unique<views::View>());
      button_line->SetLayoutManager(std::make_unique<views::BoxLayout>(
          views::BoxLayout::Orientation::kHorizontal));
      auto* button =
          button_line->AddChildView(std::make_unique<views::MdTextButton>(
              base::BindRepeating(&BoringPassportBubble::CheckRegistry,
                                  base::Unretained(this)),
              row.button));
      button->SetPreferredSize(
          gfx::Size(button->GetPreferredSize().width(), kRowButtonHeight));
      button->SetCornerRadius(kRowButtonHeight / 2);
      StyleOutline(button);
      button->GetViewAccessibility().SetDescription(row.text);
      auto* note = column->AddChildView(
          MakeLabel(row.text, 12, gfx::Font::Weight::NORMAL,
                    ui::kColorLabelForegroundSecondary));
      note->SetMultiLine(true);
      continue;
    }
    // In the middle of the first line: the label's line is 20, the icon 16.
    image->SetBorder(views::CreateEmptyBorder(gfx::Insets::TLBR(2, 0, 0, 0)));
    auto* text = line->AddChildView(MakeLabel(
        row.text, kFactFontSize, gfx::Font::Weight::NORMAL, kColorOmniboxText));
    text->SetMultiLine(true);
    layout->SetFlexForView(text, 1);
  }
}

void BoringPassportBubble::ShowButtons() {
  asking_ = false;
  button_row_->RemoveAllChildViews();
  const boring::i18n::Locale locale = CurrentPassportLocale();
  const std::vector<std::u16string> labels =
      boring::passport::ButtonsFor(layout_);
  for (const std::u16string& label : labels) {
    auto* button = button_row_->AddChildView(std::make_unique<views::MdTextButton>(
        base::BindRepeating(&BoringPassportBubble::Press,
                            base::Unretained(this), label),
        LocalizePassportButton(label, locale)));
    // The buttons that share the row ask for no width of their own, so they
    // come out equal; Forget this site is as wide as its words.
    const bool shares_row = label != boring::passport::kForgetThisSite;
    button->SetPreferredSize(
        gfx::Size(shares_row ? 1 : button->GetPreferredSize().width(),
                  kButtonHeight));
    button->SetCornerRadius(kButtonHeight / 2);
    if (label == boring::passport::kLeaveThisSite) {
      // The one solid button: the way out.
      button->SetStyle(ui::ButtonStyle::kProminent);
      button->SetBgColorOverride(kColorBoringPassportSolid);
      button->SetEnabledTextColors(kColorBoringPassportSolidText);
    } else if (label == boring::passport::kForgetThisSite) {
      // Plain quiet text on the pop-up's own surface, no tint at rest.
      button->SetStyle(ui::ButtonStyle::kText);
      button->SetBgColorOverride(ui::kColorBubbleBackground);
      button->SetEnabledTextColors(ui::kColorLabelForegroundSecondary);
    } else {
      StyleOutline(button);
    }
    if (shares_row) {
      static_cast<views::BoxLayout*>(button_row_->GetLayoutManager())
          ->SetFlexForView(button, 1);
    }
  }
  if (widget_) {
    widget_->GetRootView()->DeprecatedLayoutImmediately();
    delegate_->SizeToContents();
  }
}

void BoringPassportBubble::ShowQuestion() {
  asking_ = true;
  button_row_->RemoveAllChildViews();
  const boring::i18n::Locale locale = CurrentPassportLocale();
  const std::u16string question_text =
      locale == boring::i18n::Locale::kEn
          ? std::u16string(boring::passport::kForgetQuestion)
          : boring::i18n::GetString16(
                boring::i18n::StringId::kPassportForgetQuestion, locale);
  auto* question = button_row_->AddChildView(
      MakeLabel(question_text, kFactFontSize, gfx::Font::Weight::NORMAL,
                kColorOmniboxText));
  question->SetMultiLine(true);
  static_cast<views::BoxLayout*>(button_row_->GetLayoutManager())
      ->SetFlexForView(question, 1);
  for (const char16_t* label :
       {boring::passport::kCancel, boring::passport::kForget}) {
    const std::u16string canonical(label);
    auto* button = button_row_->AddChildView(std::make_unique<views::MdTextButton>(
        base::BindRepeating(&BoringPassportBubble::Press,
                            base::Unretained(this), canonical),
        LocalizePassportButton(canonical, locale)));
    if (canonical == boring::passport::kForget) {
      button->SetStyle(ui::ButtonStyle::kProminent);
    }
    // The size and full-pill corners of the buttons these take the place of.
    button->SetPreferredSize(
        gfx::Size(button->GetPreferredSize().width(), kButtonHeight));
    button->SetCornerRadius(kButtonHeight / 2);
  }
  widget_->GetRootView()->DeprecatedLayoutImmediately();
  delegate_->SizeToContents();
}

void BoringPassportBubble::Press(const std::u16string& label) {
  content::WebContents* contents = contents_.get();
  // The page under the Passport must still be the one it was opened for.
  if (!contents || contents->GetLastCommittedURL() != url_) {
    Close();
    return;
  }
  BoringPassportTabHelper* helper =
      BoringPassportTabHelper::GetOrCreate(contents);
  if (label == boring::passport::kLeaveThisSite) {
    Close();
    // Replaces the page with the new tab page; nothing is stored.
    LeaveSiteFromSafetyTip(contents, GURL());
  } else if (label == boring::passport::kIKnowThisSite &&
             layout_ == Chip::kNewToYou) {
    helper->SetMarkedKnown(true);
    Close();
  } else if (label == boring::passport::kSiteSettings) {
    LocationBarView* bar =
        PassportChip::BarFor(static_cast<LocationIconView*>(icon_.view()));
    Close();
    // Chromium's page info from the same chip: permissions, cookies, the
    // connection and the link to this site's settings (Q3).
    if (bar) {
      bar->ShowPageInfoDialog();
    }
  } else if (label == boring::passport::kForgetThisSite) {
    ShowQuestion();
  } else if (label == boring::passport::kCancel && asking_) {
    ShowButtons();
  } else if (label == boring::passport::kForget && asking_) {
    const std::string site = boring::GetBlockingSite(url_);
    const GURL url = url_;
    helper->SetMarkedKnown(false);
    Close();
    // What the shield's Forget does, unchanged; history is kept (Q6).
    boring::ForgetSite(
        Profile::FromBrowserContext(contents->GetBrowserContext()), site, url,
        contents->GetWeakPtr());
  }
}

void BoringPassportBubble::Close() {
  if (widget_ && !motion_.closing()) {
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

void BoringPassportBubble::OnCloseRequested(
    views::Widget::ClosedReason reason) {
  registry_check_.reset();  // Nobody waits for the answer any more.
  motion_.Close(base::BindOnce(&BoringPassportBubble::OnClosed,
                               weak_factory_.GetWeakPtr()));
}

void BoringPassportBubble::OnClosed() {
  views::View* icon = icon_.view();
  motion_.Detach();
  risk_view_ = nullptr;
  facts_view_ = nullptr;
  button_row_ = nullptr;
  widget_.reset();
  delegate_.reset();
  // Last: this deletes `this`.
  std::unique_ptr<BoringPassportBubble> self = std::move(Current());
  if (icon) {
    static_cast<LocationIconView*>(icon)->Update(/*suppress_animations=*/true);
  }
}

base::DictValue BoringPassportBubble::StateForTesting() const {
  base::DictValue out;
  out.Set("open", true);
  out.Set("name", std::u16string(boring::passport::kPassportName));
  out.Set("verdict", verdict_);
  out.Set("verdictTone", VerdictTone(layout_).second);
  out.Set("host", host_);
  base::DictValue risk;
  risk.Set("severity", RiskSeverityName(risk_summary_.severity));
  risk.Set("headline", risk_summary_.headline);
  base::ListValue risk_bullets;
  for (const std::u16string& bullet : risk_summary_.bullets) {
    risk_bullets.Append(bullet);
  }
  risk.Set("bullets", std::move(risk_bullets));
  risk.Set("guidance", risk_summary_.guidance);
  out.Set("risk", std::move(risk));
  base::ListValue facts;
  for (size_t i = 0; i < rows_.size(); ++i) {
    const Row& row = rows_[i];
    auto fact = base::DictValue()
                    .Set("text", row.text)
                    .Set("icon", row.icon)
                    .Set("color", row.color);
    if (facts_view_ && row.button.empty()) {
      // How far the icon's middle is under the middle of the first line of
      // the text. A rule comes before each row.
      const views::View* line = facts_view_->children()[2 * i + 1];
      const views::View* icon = line->children()[0];
      const auto* text = views::AsViewClass<views::Label>(line->children()[1]);
      fact.Set("iconDrop", icon->y() + icon->GetContentsBounds().CenterPoint().y() -
                               text->y() - text->GetLineHeight() / 2);
    }
    facts.Append(std::move(fact));
  }
  out.Set("facts", std::move(facts));
  out.Set("registry", RegistryStateForTesting());
  base::ListValue buttons;
  if (asking_) {
    buttons.Append(boring::passport::kCancel);
    buttons.Append(boring::passport::kForget);
    out.Set("question", boring::passport::kForgetQuestion);
  } else {
    for (const std::u16string& label : boring::passport::ButtonsFor(layout_)) {
      buttons.Append(label);
    }
  }
  out.Set("buttons", std::move(buttons));
  // How the buttons and hairlines are drawn (screens C04, C05).
  if (const ui::ColorProvider* colors =
          button_row_ ? button_row_->GetColorProvider() : nullptr) {
    base::ListValue looks;
    for (views::View* child : button_row_->children()) {
      auto* button = views::AsViewClass<views::MdTextButton>(child);
      if (!button) {
        continue;
      }
      const SkColor text = button->GetCurrentTextColor();
      looks.Append(
          base::DictValue()
              .Set("label", button->GetText())
              .Set("solid", button->GetStyle() == ui::ButtonStyle::kProminent)
              .Set("onSurface", button->GetBgColorOverride() ==
                                    std::optional<ui::ColorVariant>(
                                        ui::kColorBubbleBackground))
              .Set("edge", button->GetStrokeColorOverride() ==
                               std::optional<ui::ColorVariant>(kColorBoringEdge))
              .Set("textInk", text == colors->GetColor(kColorOmniboxText))
              .Set("textQuiet",
                   text == colors->GetColor(ui::kColorLabelForegroundSecondary))
              .Set("focused", button->HasFocus())
              .Set("width", button->width())
              .Set("height", button->height()));
    }
    out.Set("buttonLook", std::move(looks));
    const SkColor line = colors->GetColor(kColorBoringPassportLine);
    out.Set("line", base::StringPrintf("#%02x%02x%02x", SkColorGetR(line),
                                       SkColorGetG(line), SkColorGetB(line)));
  }
  out.Set("footer", footer_);
  if (widget_) {
    const gfx::Rect bounds = widget_->GetWindowBoundsInScreen();
    out.Set("width", bounds.width());
  }
  return out;
}

base::DictValue BoringPassportBubble::RegistryStateForTesting() const {
  base::DictValue out;
  const auto row = std::ranges::find(
      rows_, std::string(IconName(Fact::kRegistry)), &Row::icon);
  if (row == rows_.end()) {
    out.Set("state", "absent");
    return out;
  }
  out.Set("state", registry_answer_  ? "answered"
                   : registry_check_ ? "checking"
                                     : "offered");
  out.Set("domain", registry_domain_);
  out.Set("text", row->text);
  out.Set("button", row->button);
  out.Set("color", row->color);
  if (!row->button.empty() && facts_view_ && !facts_view_->children().empty()) {
    // Where the button and its icon are drawn: their middles must agree.
    const views::View* line = facts_view_->children().back();
    const views::View* icon = line->children()[0];
    const views::View* button =
        line->children()[1]->children()[0]->children()[0];
    const gfx::Rect icon_at = views::View::ConvertRectToTarget(
        icon, line, icon->GetContentsBounds());
    const gfx::Rect button_at = views::View::ConvertRectToTarget(
        button, line, button->GetLocalBounds());
    out.Set("iconMiddle", icon_at.CenterPoint().y());
    out.Set("buttonMiddle", button_at.CenterPoint().y());
    out.Set("buttonHeight", button_at.height());
  }
  return out;
}

bool BoringPassportBubble::PressForTesting(const std::u16string& label) {
  if (label == boring::passport::kCheckRegistrationDate) {
    const bool offered = std::ranges::any_of(
        rows_, [](const Row& row) { return !row.button.empty(); });
    if (offered) {
      CheckRegistry();
    }
    return offered;
  }
  if (asking_) {
    if (label != boring::passport::kCancel && label != boring::passport::kForget) {
      return false;
    }
  } else {
    const auto labels = boring::passport::ButtonsFor(layout_);
    if (std::find(labels.begin(), labels.end(), label) == labels.end()) {
      return false;
    }
  }
  Press(label);
  return true;
}

// The new tab page's half: components/boring/passport/passport_test.h.
namespace boring::passport {

namespace {

base::WeakPtr<content::WebContents>& TestTab() {
  static base::NoDestructor<base::WeakPtr<content::WebContents>> tab;
  return *tab;
}

LocationBarView* BarForPage(content::WebContents* page) {
  if (!page) {
    return nullptr;
  }
  BrowserWindowInterface* window =
      GlobalBrowserCollection::GetInstance()->FindBrowserWithTab(page);
  BrowserView* view =
      window ? BrowserView::GetBrowserViewForBrowser(window) : nullptr;
  return view ? view->GetLocationBarView() : nullptr;
}

std::string ColorName(std::optional<SkColor> color, const ui::ColorProvider* p) {
  if (!color || !p) {
    return "";
  }
  const std::pair<ui::ColorId, const char*> names[] = {
      {kColorBoringPassportWarnText, "warn"},
      {kColorBoringPassportBad, "bad"},
      {kColorOmniboxText, "ink"}};
  for (const auto& [id, name] : names) {
    if (p->GetColor(id) == *color) {
      return name;
    }
  }
  return "other";
}

}  // namespace

base::Value RunPassportTestCommand(content::WebContents* page,
                                   const base::ListValue& args) {
  if (!base::CommandLine::ForCurrentProcess()->HasSwitch(kPassportTestSwitch) ||
      args.empty() || !args[0].is_string()) {
    return base::Value();
  }
  const std::string& command = args[0].GetString();
  const std::string arg =
      args.size() > 1 && args[1].is_string() ? args[1].GetString() : "";
  LocationBarView* bar = BarForPage(page);
  content::WebContents* active = bar ? bar->GetWebContents() : nullptr;
  LocationIconView* icon = bar ? bar->location_icon_view() : nullptr;
  BoringPassportBubble* bubble = BoringPassportBubble::GetShowing();
  base::DictValue out;

  if (command == "openTab" && page && !arg.empty()) {
    content::WebContents* tab = page->OpenURL(
        content::OpenURLParams(GURL(arg), content::Referrer(),
                               WindowOpenDisposition::kNewForegroundTab,
                               ui::PAGE_TRANSITION_TYPED,
                               /*is_renderer_initiated=*/false),
        /*navigation_handle_callback=*/{});
    TestTab() = tab ? tab->GetWeakPtr() : base::WeakPtr<content::WebContents>();
    out.Set("opened", !!tab);
  } else if (command == "navigate" && active && !arg.empty()) {
    active->GetController().LoadURL(GURL(arg), content::Referrer(),
                                    ui::PAGE_TRANSITION_TYPED, std::string());
  } else if (command == "closeTab") {
    if (content::WebContents* tab = TestTab().get()) {
      tab->Close();
    }
  } else if (command == "passportState" && active) {
    out = BoringPassportTabHelper::GetOrCreate(active)->StateForTesting();
    out.Set("activeUrl", active->GetLastCommittedURL().spec());
    out.Set("canGoBack", active->GetController().CanGoBack());
    out.Set("entries", active->GetController().GetEntryCount());
  } else if (command == "chipState" && icon) {
    const Chip chip = PassportChip::ChipFor(icon);
    out.Set("chip", static_cast<int>(chip));
    out.Set("text", PassportChip::Text(icon));
    out.Set("label", std::u16string(icon->GetText()));
    out.Set("textColor",
            ColorName(PassportChip::Foreground(icon), icon->GetColorProvider()));
    out.Set("layout", static_cast<int>(PassportChip::LayoutFor(icon)));
    out.Set("a11yName",
            icon->GetViewAccessibility().GetCachedName());
    out.Set("visible", icon->GetVisible());
    out.Set("width", icon->width());
    out.Set("height", icon->height());
    // Whether the word is drawn, and what else the field has: the address's
    // width and where its last part ends, against the field's own width.
    out.Set("wordShown", icon->ShouldShowLabel());
    out.Set("tooltip", std::u16string(icon->GetTooltipText()));
    out.Set("fieldWidth", bar->width());
    int last = 0;
    for (const views::View* child : bar->children()) {
      if (!child->GetVisible() || child->GetClassName() == "FocusRing") {
        continue;
      }
      last = std::max(last, child->bounds().right());
      if (child->GetClassName() == "OmniboxViewViews") {
        out.Set("addressWidth", child->width());
      }
    }
    out.Set("lastRight", last);
    out.Set("expanded", BoringPassportBubble::IsShowingFor(icon));
    out.Set("securityLevel",
            static_cast<int>(bar->GetLocationBarModel()->GetSecurityLevel()));
  } else if (command == "pressChip" && icon) {
    // What a keyboard press on the chip does.
    const ui::KeyEvent press(ui::EventType::kKeyPressed, ui::VKEY_RETURN,
                             ui::EF_NONE);
    out.Set("handled", icon->ShowBubble(press));
    out.Set("passportShowing", !!BoringPassportBubble::GetShowing());
    out.Set("pageInfoShowing", PageInfoBubbleViewBase::IsShowing(active));
  } else if (command == "passportPopup") {
    if (bubble) {
      out = bubble->StateForTesting();
    } else {
      out.Set("open", false);
    }
    out.Set("pageInfoShowing", PageInfoBubbleViewBase::IsShowing(active));
  } else if (command == "pressButton" && bubble && !arg.empty()) {
    out.Set("pressed", bubble->PressForTesting(base::UTF8ToUTF16(arg)));
  } else if (command == "closePopup") {
    if (bubble) {
      bubble->Close();
    }
    if (views::BubbleDialogDelegateView* info =
            PageInfoBubbleViewBase::GetPageInfoBubbleForTesting(active)) {
      info->GetWidget()->CloseNow();
    }
  } else if (command == "addVisit" && active && !arg.empty() &&
             args.size() > 2 && args[2].is_int()) {
    // A visit in the past: typed by default, as if the person had gone
    // there, or "link" as a fourth argument, as if a page had loaded it.
    Profile* profile = Profile::FromBrowserContext(active->GetBrowserContext());
    if (history::HistoryService* history = HistoryServiceFactory::GetForProfile(
            profile, ServiceAccessType::EXPLICIT_ACCESS)) {
      const bool link = args.size() > 3 && args[3].is_string() &&
                        args[3].GetString() == "link";
      history->AddPage(GURL(arg), base::Time::Now() - base::Days(args[2].GetInt()),
                       /*context_id=*/0, /*nav_entry_id=*/0, GURL(),
                       history::RedirectList(),
                       link ? ui::PAGE_TRANSITION_LINK : ui::PAGE_TRANSITION_TYPED,
                       history::SOURCE_BROWSED,
                       history::VisitResponseCodeCategory::kNot404,
                       /*did_replace_entry=*/false);
      out.Set("added", true);
    }
  } else if (command == "setFirstSeen" && active && !arg.empty() &&
             args.size() > 2 && args[2].is_int()) {
    // As if the active tab had first shown that site some days ago.
    BoringPassportTabHelper::GetOrCreate(active)->SetFirstSeenForTesting(
        GURL(arg), base::Time::Now() - base::Days(args[2].GetInt()));
    out.Set("set", true);
  } else if (command == "engage" && active && !arg.empty() && args.size() > 2 &&
             args[2].is_int()) {
    Profile* profile = Profile::FromBrowserContext(active->GetBrowserContext());
    if (auto* engagement = site_engagement::SiteEngagementService::Get(profile)) {
      engagement->ResetBaseScoreForURL(GURL(arg), args[2].GetInt());
      // As if the engagement were older than the look-alike service's
      // 60 second cache of engaged sites: refresh that cache now.
      if (LookalikeUrlService* lookalikes =
              LookalikeUrlServiceFactory::GetForProfile(profile)) {
        lookalikes->ForceUpdateEngagedSites(base::DoNothing());
      }
      out.Set("engaged", true);
    }
  } else if (command == "knownSites" && active) {
    out.Set("sites", Profile::FromBrowserContext(active->GetBrowserContext())
                         ->GetPrefs()
                         ->GetList(boring::prefs::kPassportKnownSites)
                         .Clone());
    out.Set("registryDates",
            Profile::FromBrowserContext(active->GetBrowserContext())
                ->GetPrefs()
                ->GetDict(boring::prefs::kPassportRegistryDates)
                .Clone());
  } else {
    out.Set("error", "unknown command or nothing to act on");
  }
  return base::Value(std::move(out));
}

}  // namespace boring::passport
