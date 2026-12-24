// Copyright 2026 boring. BSD style license.

#include "chrome/browser/autocomplete/boring_bar_provider.h"

#include <string_view>
#include <utility>

#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/i18n/case_conversion.h"
#include "base/location.h"
#include "base/memory/scoped_refptr.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/themes/theme_service.h"
#include "chrome/browser/themes/theme_service_factory.h"
#include "components/boring/search/search_bangs.h"
#include "components/omnibox/browser/actions/tab_switch_action.h"
#include "components/omnibox/browser/autocomplete_input.h"
#include "components/omnibox/browser/autocomplete_match.h"
#include "components/omnibox/browser/autocomplete_match_classification.h"
#include "components/omnibox/browser/autocomplete_provider_client.h"
#include "components/omnibox/browser/tab_matcher.h"
#include "components/prefs/pref_service.h"
#include "components/url_formatter/elide_url.h"
#include "third_party/metrics_proto/omnibox_event.pb.h"
#include "third_party/omnibox_proto/groups.pb.h"
#include "third_party/skia/include/core/SkColor.h"
#include "ui/base/page_transition_types.h"
#include "ui/native_theme/native_theme.h"
#include "url/gurl.h"
#include "url/origin.h"
#include "url/url_constants.h"

namespace {

// A Do row. `id` is what boring_bar_run.cc runs; `glyph` names the row's
// icon (boring_bar_<glyph>.svg beside the results page's other icons).
struct DoRow {
  const char* id;
  const char16_t* title;
  const char16_t* keywords;
  const char* glyph;
  // Only dark and light may become the row Enter takes (bar.md, Q2).
  bool may_be_default;
};

// Every row runs a command the main menu already has (bar.md, Q1). The
// dark and light rows are filled in at match time: only the one that is
// not the current mode is offered.
constexpr DoRow kDoRows[] = {
    {"newtab", u"New tab", u"new tab", "plus", false},
    {"newwindow", u"New window", u"new window", "win", false},
    {"incognito", u"New Incognito window", u"incognito private", "priv",
     false},
    {"history", u"Show history", u"history", "clock", false},
    {"downloads", u"Show downloads", u"downloads", "down", false},
    {"print", u"Print this page", u"print", "print", false},
    {"find", u"Find on this page", u"find", "find", false},
    {"zoomin", u"Zoom in", u"zoom bigger", "zoom", false},
    {"zoomout", u"Zoom out", u"zoom smaller", "zoom", false},
    {"zoomreset", u"Reset zoom", u"zoom", "zoom", false},
    // These two open a page or a dialog that asks first, and never take
    // Enter on their own.
    {"delete", u"Delete browsing data", u"delete clear data cookies", "trash",
     false},
    {"forget", u"Forget this session", u"forget session", "erase", false},
};

constexpr DoRow kDarkRow = {"dark", u"Turn on dark mode",
                            u"dark light mode night theme", "moon", true};
constexpr DoRow kLightRow = {"light", u"Turn on light mode",
                             u"dark light mode night theme", "moon", true};

// Settings pages: screen C10's sections and its Appearance rows. The paths
// are checked against the Settings routes by tools/tests/test_bar_tables.py.
struct SettingsRow {
  const char16_t* title;
  const char16_t* keywords;
  const char* url;
};

constexpr SettingsRow kSettingsRows[] = {
    {u"Appearance: light or dark", u"appearance dark light mode theme",
     "chrome://settings/appearance"},
    {u"Appearance: look and accent",
     u"look accent colour color soft slate dusk",
     "chrome://settings/appearance"},
    {u"Appearance: translucent surfaces",
     u"translucent surfaces glass acrylic blur",
     "chrome://settings/appearance"},
    {u"Appearance: side tabs and shelf",
     u"tabs top side vertical shelf sidebar", "chrome://settings/appearance"},
    {u"Appearance: bookmarks bar", u"bookmarks bar",
     "chrome://settings/appearance"},
    {u"Appearance: toolbar buttons", u"toolbar buttons",
     "chrome://settings/appearance"},
    {u"Customize profile and theme color",
     u"profile theme color colour customize avatar",
     "chrome://settings/manageProfile"},
    {u"Protection", u"protection blocking ads scam trackers",
     "chrome://settings/protection"},
    {u"Reading", u"reading reader mode font", "chrome://settings/reading"},
    {u"Page summaries", u"page summaries ai summarize key",
     "chrome://settings/summaries"},
    {u"Accounts", u"accounts mail email calendar files",
     "chrome://settings/accounts"},
    {u"Search engine", u"search engine duckduckgo",
     "chrome://settings/search"},
    {u"Privacy", u"privacy cookies permissions", "chrome://settings/privacy"},
    {u"Passwords", u"passwords", "chrome://password-manager"},
    {u"Performance", u"performance memory saver sleep tabs speed",
     "chrome://settings/performance"},
    {u"Downloads", u"downloads folder", "chrome://settings/downloads"},
    {u"Languages", u"languages spelling", "chrome://settings/languages"},
    {u"Extensions", u"extensions addons plugins", "chrome://extensions"},
    {u"Reset settings", u"reset settings restore default",
     "chrome://settings/reset"},
    {u"About Boring Browser", u"about version update",
     "chrome://settings/help"},
};

constexpr int kBangDefaultRelevance = 1450;
constexpr int kBangDiscoveryRelevance = 1250;
constexpr size_t kMaxBangDiscoveryRows = 6;
constexpr int kDoDefaultRelevance = 1350;
constexpr int kDoRelevance = 700;
// Never default, and below what the person typed as an address. When the
// same page is also a history row that may not take Enter, deduplication
// keeps the Open tabs row by its type (AutocompleteMatch::BetterDuplicate
// prefers kOpenTab). A row that may take Enter (the typed address, or one
// history completes inline) wins over this one (bar.patch's "boring:" hunk
// in autocomplete_match.cc), so Enter never falls through to a search.
constexpr int kOpenTabRelevance = 800;
constexpr int kSettingsRelevance = 650;
constexpr size_t kMaxOpenTabRows = 3;
constexpr size_t kMinInputLength = 2;
constexpr size_t kMinDefaultKeywordLength = 3;

// The page classifications the address field itself sends
// (LocationBarModelImpl::GetPageClassification, typed input). An allow-list:
// a search box added later gets no rows until it is named here.
bool IsAddressFieldPage(metrics::OmniboxEventProto::PageClassification page) {
  using metrics::OmniboxEventProto;
  switch (page) {
    case OmniboxEventProto::OTHER:
    case OmniboxEventProto::INVALID_SPEC:
    case OmniboxEventProto::BLANK:
    case OmniboxEventProto::HOME_PAGE:
    case OmniboxEventProto::INSTANT_NTP_WITH_OMNIBOX_AS_STARTING_FOCUS:
    case OmniboxEventProto::SEARCH_RESULT_PAGE_NO_SEARCH_TERM_REPLACEMENT:
    case OmniboxEventProto::SEARCH_RESULT_PAGE_DOING_SEARCH_TERM_REPLACEMENT:
      return true;
    default:
      return false;
  }
}

// Split at spaces and at every ASCII punctuation mark, so a title such as
// "<b>Turn on dark mode</b>" has the word "turn" like its visible text.
std::vector<std::u16string> Words(std::u16string_view text) {
  return base::SplitString(base::i18n::ToLower(text),
                           u" \t!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
                           base::TRIM_WHITESPACE, base::SPLIT_WANT_NONEMPTY);
}

// True when every typed word starts one of the row's words. The same rule
// for every kind of row, so what shows up is easy to predict.
bool Matches(const std::vector<std::u16string>& typed,
             const std::vector<std::u16string>& row) {
  for (const std::u16string& word : typed) {
    bool found = false;
    for (const std::u16string& candidate : row) {
      if (candidate.starts_with(word)) {
        found = true;
        break;
      }
    }
    if (!found) {
      return false;
    }
  }
  return true;
}

// True when a typed word is a whole keyword of three letters or more.
bool TypesWholeKeyword(const std::vector<std::u16string>& typed,
                       const std::vector<std::u16string>& keywords) {
  for (const std::u16string& word : typed) {
    if (word.size() >= kMinDefaultKeywordLength &&
        std::ranges::find(keywords, word) != keywords.end()) {
      return true;
    }
  }
  return false;
}

std::vector<std::u16string> RowWords(const char16_t* title,
                                     const char16_t* keywords) {
  std::vector<std::u16string> words = Words(title);
  for (std::u16string& word : Words(keywords)) {
    words.push_back(std::move(word));
  }
  return words;
}

// Plain text, no highlighting: the classifications only say "no style".
void SetPlainText(AutocompleteMatch& match,
                  std::u16string contents,
                  std::u16string description) {
  match.contents = std::move(contents);
  match.contents_class = {ACMatchClassification(0, ACMatchClassification::NONE)};
  match.description = std::move(description);
  match.description_class = {
      ACMatchClassification(0, ACMatchClassification::NONE)};
}

// For a row shown swapped (AutocompleteController::AggregateNewMatches): the
// contents, at the row's right end, are in the quiet ink. From Chromium 158
// text with no style is drawn in the full ink there.
void SetQuietContents(AutocompleteMatch& match) {
  match.contents_class = {ACMatchClassification(0, ACMatchClassification::DIM)};
}

bool IsDarkNow(Profile* profile) {
  const ThemeService* themes = ThemeServiceFactory::GetForProfile(profile);
  const ThemeService::BrowserColorScheme scheme =
      themes ? themes->GetBrowserColorScheme()
             : ThemeService::BrowserColorScheme::kSystem;
  if (scheme != ThemeService::BrowserColorScheme::kSystem) {
    return scheme == ThemeService::BrowserColorScheme::kDark;
  }
  return ui::NativeTheme::GetInstanceForNativeUi()->preferred_color_scheme() ==
         ui::NativeTheme::PreferredColorScheme::kDark;
}

// The Look pref (components/boring/core/boring_prefs.h kAppearanceLook).
constexpr char kLookPref[] = "boring.appearance.look";
// Chromium's profile theme colour and greyscale prefs (theme_service.cc).
constexpr char kUserColorPref[] = "browser.theme.user_color2";
constexpr char kGrayscalePref[] = "browser.theme.is_grayscale2";
// Our registered default seed (frame-color.patch, cui-colours.patch).
constexpr SkColor kBoringSeed = SkColorSetRGB(0x4f, 0x46, 0xe5);

bool HasPickedOrGreyTheme(Profile* profile) {
  const ThemeService* themes = ThemeServiceFactory::GetForProfile(profile);
  if (themes && (themes->GetThemeSupplier() || themes->UsingPolicyTheme() ||
                 themes->UsingDeviceTheme())) {
    return false;
  }
  const PrefService* prefs = profile->GetPrefs();
  if (prefs->FindPreference(kGrayscalePref) &&
      prefs->GetBoolean(kGrayscalePref)) {
    return true;
  }
  if (!prefs->FindPreference(kUserColorPref)) {
    return false;
  }
  const SkColor user_color =
      static_cast<SkColor>(prefs->GetInteger(kUserColorPref));
  return user_color != SK_ColorTRANSPARENT && user_color != kBoringSeed;
}

bool IsDusk(Profile* profile) {
  const PrefService* prefs = profile->GetPrefs();
  return prefs->FindPreference(kLookPref) &&
         prefs->GetString(kLookPref) == "dusk" &&
         !HasPickedOrGreyTheme(profile);
}

}  // namespace

BoringBarProvider::BoringBarProvider(AutocompleteProviderClient* client,
                                     Profile* profile)
    : AutocompleteProvider(AutocompleteProvider::Type::kBoringBar),
      client_(client),
      profile_(profile) {
  // Defer LoadCustomBangsFile() until the first omnibox input starting with '!'
  // so browser startup and profile init perform zero bangs disk I/O.
}

BoringBarProvider::~BoringBarProvider() = default;

void BoringBarProvider::ScheduleCustomBangsLoad() {
  if (custom_bangs_load_started_ || !profile_ ||
      !base::ThreadPoolInstance::Get()) {
    return;
  }
  custom_bangs_load_started_ = true;
  const bool is_otr = profile_->IsOffTheRecord();
  const base::FilePath profile_path = profile_->GetPath();
  if (profile_path.empty()) {
    custom_bangs_loaded_ = true;
    return;
  }
  if (!bang_io_task_runner_) {
    bang_io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
        {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
         base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN});
  }
  const std::string store_path =
      boring::CustomBangsPathUtf8(profile_path.AsUTF8Unsafe());
  bang_io_task_runner_->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(
          [](std::string path, bool off_the_record) {
            boring::BangStoreLoadOptions options;
            options.is_off_the_record = off_the_record;
            options.quarantine_corrupt_file = !off_the_record;
            return boring::LoadCustomBangsFile(path, options);
          },
          store_path, is_otr),
      base::BindOnce(&BoringBarProvider::OnCustomBangsLoaded,
                     weak_factory_.GetWeakPtr()));
}

void BoringBarProvider::OnCustomBangsLoaded(
    boring::BangStoreLoadResult result) {
  custom_bangs_loaded_ = true;
  custom_bangs_ = std::move(result.store);
}

void BoringBarProvider::Start(const AutocompleteInput& input,
                              bool minimal_changes) {
  matches_.clear();
  done_ = true;
  // Typed text only: not on focus, not in a keyword mode, and not for the
  // classifier (paste and go, drops), which asks for synchronous results
  // only and must keep treating text as a search or an address.
  if (input.IsZeroSuggest() || input.in_keyword_mode() ||
      input.omit_asynchronous_matches()) {
    return;
  }
  // The Bar only: every other search box (the New Tab page's, a side panel's,
  // any WebUI one) cannot run these rows.
  if (!IsAddressFieldPage(input.current_page_classification())) {
    return;
  }
  // Typing chrome:// or file:// addresses stays the address bar's own.
  if (input.type() == metrics::OmniboxInputType::URL &&
      input.parts().scheme.is_nonempty() && input.scheme() != u"http" &&
      input.scheme() != u"https") {
    return;
  }
  // Local zero-telemetry !bang search shortcuts run before the two-character
  // Words() filter so typing "!" immediately surfaces bang discovery.
  if (AddSearchBangRows(input)) {
    return;
  }
  const std::vector<std::u16string> words = Words(input.text());
  if (base::TrimWhitespace(input.text(), base::TRIM_ALL).size() <
          kMinInputLength ||
      words.empty()) {
    return;
  }
  AddDoRows(words);
  AddOpenTabRows(input, words);
  AddSettingsRows(words);
}

bool BoringBarProvider::AddSearchBangRows(const AutocompleteInput& input) {
  const std::u16string_view trimmed =
      base::TrimWhitespace(input.text(), base::TRIM_LEADING);
  if (trimmed.empty() || trimmed.front() != u'!') {
    return false;
  }
  if (!custom_bangs_load_started_) {
    ScheduleCustomBangsLoad();
  }

  const std::string utf8_input = base::UTF16ToUTF8(input.text());
  const boring::ParsedBangInput parsed = boring::ParseBangInput(utf8_input);
  if (parsed.kind == boring::BangInputKind::kQuery) {
    const boring::BangExpansionResult expanded = boring::ExpandBangQuery(
        parsed.trigger, parsed.query, &custom_bangs_);
    if (!expanded.ok) {
      return false;
    }
    const GURL destination(expanded.expanded_url);
    if (!destination.is_valid() || !destination.SchemeIs(url::kHttpsScheme)) {
      return false;
    }
    AutocompleteMatch match(
        this, kBangDefaultRelevance, /*deletable=*/false,
        omnibox::AutocompleteMatchType::kSearchWhatYouTyped);
    match.destination_url = destination;
    match.stripped_destination_url = destination;
    match.fill_into_edit = input.text();
    match.allowed_to_be_default_match = true;
    match.suggestion_group_id = omnibox::GROUP_SEARCH;
    match.transition = ui::PAGE_TRANSITION_GENERATED;
    const std::u16string query_u16 = base::UTF8ToUTF16(expanded.query);
    const std::u16string name_u16 = base::UTF8ToUTF16(expanded.bang.name);
    const std::u16string contents =
        u"!" + base::UTF8ToUTF16(expanded.bang.trigger) + u" " + query_u16;
    const std::u16string description =
        u"Search " + name_u16 + u" for " + query_u16;
    SetPlainText(match, contents, description);
    match.RecordAdditionalInfo(kIconKey, "find");
    matches_.push_back(std::move(match));
    return true;
  }

  if (parsed.kind == boring::BangInputKind::kPrefix) {
    const std::vector<boring::SearchBang> suggestions = boring::MatchBangPrefix(
        utf8_input, &custom_bangs_, kMaxBangDiscoveryRows);
    if (suggestions.empty()) {
      return false;
    }
    for (size_t i = 0; i < suggestions.size(); ++i) {
      const boring::SearchBang& bang = suggestions[i];
      const GURL home_url(std::string("https://") + bang.host + "/");
      if (!home_url.is_valid() || !home_url.SchemeIs(url::kHttpsScheme)) {
        continue;
      }
      AutocompleteMatch match(
          this, kBangDiscoveryRelevance - static_cast<int>(i),
          /*deletable=*/false,
          omnibox::AutocompleteMatchType::kSearchWhatYouTyped);
      match.destination_url = home_url;
      match.stripped_destination_url = home_url;
      const std::u16string bang_token =
          u"!" + base::UTF8ToUTF16(bang.trigger);
      match.fill_into_edit = bang_token + u" ";
      match.allowed_to_be_default_match = false;
      match.suggestion_group_id = omnibox::GROUP_SEARCH;
      match.transition = ui::PAGE_TRANSITION_GENERATED;
      const std::u16string description =
          u"Search " + base::UTF8ToUTF16(bang.name) + u" (" +
          base::UTF8ToUTF16(bang.host) + u")";
      SetPlainText(match, bang_token, description);
      match.RecordAdditionalInfo(kIconKey, "find");
      matches_.push_back(std::move(match));
    }
    return !matches_.empty();
  }

  return false;
}

void BoringBarProvider::AddDoRows(const std::vector<std::u16string>& words) {
  auto add = [&](const DoRow& row) {
    if (!Matches(words, RowWords(row.title, row.keywords))) {
      return;
    }
    // Enter takes the row only for its own word, "dark" or "light" (its
    // id), never for "mode", "night" or "theme" (bar.md, Q2).
    const bool is_default =
        row.may_be_default &&
        TypesWholeKeyword(words, {base::UTF8ToUTF16(row.id)});
    // Not kPedal: a pedal row must carry a takeover action, and this row is
    // run by boring_bar_run.cc instead.
    AutocompleteMatch match(this,
                            is_default ? kDoDefaultRelevance : kDoRelevance,
                            /*deletable=*/false,
                            omnibox::AutocompleteMatchType::kNavsuggest);
    // Never opened: boring_bar_run.cc runs the row by its id instead. The
    // address only keeps rows apart when results are deduplicated.
    match.destination_url =
        GURL(std::string("chrome://boring-bar/do/") + row.id);
    match.fill_into_edit = row.title;
    match.allowed_to_be_default_match = is_default;
    match.suggestion_group_id = omnibox::GROUP_BORING_DO;
    // The popup draws "Enter" beside the selected Do row itself.
    SetPlainText(match, row.title, std::u16string());
    match.RecordAdditionalInfo(kDoKey, row.id);
    match.RecordAdditionalInfo(kIconKey, row.glyph);
    matches_.push_back(std::move(match));
  };
  // Dusk is always dark, so neither row would change anything there.
  if (!IsDusk(profile_)) {
    add(IsDarkNow(profile_) ? kLightRow : kDarkRow);
  }
  for (const DoRow& row : kDoRows) {
    add(row);
  }
}

void BoringBarProvider::AddSettingsRows(
    const std::vector<std::u16string>& words) {
  for (const SettingsRow& row : kSettingsRows) {
    if (!Matches(words, RowWords(row.title, row.keywords))) {
      continue;
    }
    AutocompleteMatch match(this, kSettingsRelevance, /*deletable=*/false,
                            omnibox::AutocompleteMatchType::kNavsuggest);
    match.destination_url = GURL(row.url);
    match.fill_into_edit = base::UTF8ToUTF16(row.url);
    match.allowed_to_be_default_match = false;
    match.suggestion_group_id = omnibox::GROUP_BORING_SETTINGS;
    // The controller swaps contents and description for a row that is not a
    // search, so the popup shows the title first and "Open" at the right.
    SetPlainText(match, u"Open", row.title);
    SetQuietContents(match);
    match.RecordAdditionalInfo(kIconKey, "sliders");
    matches_.push_back(std::move(match));
  }
}

void BoringBarProvider::AddOpenTabRows(
    const AutocompleteInput& input,
    const std::vector<std::u16string>& words) {
  size_t added = 0;
  // The active tab is left out, and an Incognito window sees only its own
  // tabs: TabMatcher does both.
  for (const TabMatcher::TabWrapper& tab :
       client_->GetTabMatcher().GetOpenTabs(&input)) {
    if (added == kMaxOpenTabRows) {
      break;
    }
    if (!tab.url.is_valid() || !tab.url.SchemeIsHTTPOrHTTPS()) {
      continue;
    }
    // The title is the page's own text. It is only ever shown as plain
    // text under "Open tabs" and can never run anything: the row's only
    // action is switching to that tab.
    std::vector<std::u16string> row_words = Words(tab.title);
    for (std::u16string& part : Words(base::UTF8ToUTF16(tab.url.host()))) {
      if (part != u"www") {
        row_words.push_back(std::move(part));
      }
    }
    if (!Matches(words, row_words)) {
      continue;
    }
    AutocompleteMatch match(this, kOpenTabRelevance, /*deletable=*/false,
                            omnibox::AutocompleteMatchType::kOpenTab);
    match.destination_url = tab.url;
    match.fill_into_edit = base::UTF8ToUTF16(tab.url.spec());
    match.allowed_to_be_default_match = false;
    match.suggestion_group_id = omnibox::GROUP_BORING_OPEN_TABS;
    // The tab's site beside its title, the way the address field shows a
    // host (IDN spoof checks included), so a title alone cannot pass for
    // another site.
    const std::u16string site = url_formatter::FormatOriginForSecurityDisplay(
        url::Origin::Create(tab.url),
        url_formatter::SchemeDisplay::OMIT_HTTP_AND_HTTPS);
    // Shown swapped (AutocompleteController::AggregateNewMatches): the title
    // with its site after it in the quiet ink, and "Switch to tab" at the
    // right. The site is its own fragment so the popup keeps it in view when
    // a long title is cut.
    SetPlainText(match, u"Switch to tab",
                 tab.title.empty() ? site : tab.title + u" " + site);
    SetQuietContents(match);
    if (!tab.title.empty()) {
      match.description_class.push_back(ACMatchClassification(
          tab.title.size() + 1, ACMatchClassification::DIM));
    }
    // Already marked, so AutocompleteResult adds no second switch button;
    // Enter on the row switches to the tab.
    match.has_tab_match = true;
    match.takeover_action = base::MakeRefCounted<TabSwitchAction>(tab.url);
    match.RecordAdditionalInfo(kIconKey, "tab");
    matches_.push_back(std::move(match));
    ++added;
  }
}
