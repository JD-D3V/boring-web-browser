// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/boring/boring_translate_bubble.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/no_destructor.h"
#include "base/path_service.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/actions/chrome_action_id.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "chrome/browser/ui/views/frame/browser_view.h"
#include "chrome/browser/ui/views/frame/toolbar_button_provider.h"
#include "chrome/common/chrome_paths.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/translate/bergamot_worker_host.h"
#include "components/boring/translate/language_detector.h"
#include "components/boring/translate/spellcheck_pack_installer.h"
#include "components/boring/translate/translate_bar_state.h"
#include "components/vector_icons/vector_icons.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/web_contents.h"
#include "ui/base/models/combobox_model.h"
#include "ui/base/models/image_model.h"
#include "ui/base/mojom/dialog_button.mojom.h"
#include "ui/base/ui_base_types.h"
#include "ui/color/color_id.h"
#include "ui/gfx/font.h"
#include "ui/gfx/font_list.h"
#include "ui/gfx/geometry/insets.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "ui/views/border.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/combobox/combobox.h"
#include "ui/views/controls/image_view.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/separator.h"
#include "ui/views/layout/box_layout.h"
#include "ui/views/layout/box_layout_view.h"
#include "ui/views/view.h"

namespace {

constexpr int kTranslateBubbleWidth = 352;
constexpr int kTranslateBubbleMargin = 14;
constexpr int kHeaderIconSize = 18;

struct ActiveTranslateBubbleSlot {
  uint64_t generation = 0;
  raw_ptr<BrowserWindowInterface> browser = nullptr;
  std::unique_ptr<BoringTranslateBubble> bubble;
};

ActiveTranslateBubbleSlot& ActiveBubbleSlot() {
  static base::NoDestructor<ActiveTranslateBubbleSlot> slot;
  return *slot;
}

void SetLabelFont(views::Label* label, int size, gfx::Font::Weight weight) {
  const gfx::FontList base = label->font_list();
  label->SetFontList(
      base.DeriveWithSizeDelta(size - base.GetFontSize())
          .DeriveWithWeight(weight));
}

class SimpleStringComboboxModel : public ui::ComboboxModel {
 public:
  SimpleStringComboboxModel(std::vector<std::u16string> items,
                            size_t default_index)
      : items_(std::move(items)), default_index_(default_index) {}

  size_t GetItemCount() const override { return items_.size(); }

  std::u16string GetItemAt(size_t index) const override {
    return index < items_.size() ? items_[index] : std::u16string();
  }

  std::optional<size_t> GetDefaultIndex() const override {
    return items_.empty() ? std::nullopt
                          : std::optional<size_t>(
                                std::min(default_index_, items_.size() - 1));
  }

 private:
  std::vector<std::u16string> items_;
  size_t default_index_ = 0;
};

base::FilePath ResolveSpellcheckTargetDir() {
  base::FilePath user_data_dir;
  if (!base::PathService::Get(chrome::DIR_USER_DATA, &user_data_dir) ||
      user_data_dir.empty()) {
    return base::FilePath();
  }
  return boring::translate::SpellcheckPackInstaller::ResolveSpellcheckTargetDir(
      user_data_dir);
}

// Caches the parsed baked-in kDefaultPackCatalogJson spellcheck catalog once
// per process via base::NoDestructor so opening the translate bubble never
// re-parses the full catalog JSON on the UI thread.
const std::vector<boring::translate::SpellcheckPackSpec>&
CachedBakedInSpellcheckPacks() {
  static const base::NoDestructor<
      std::vector<boring::translate::SpellcheckPackSpec>>
      kCachedSpellcheckPacks(
          boring::translate::PackDownloader::LoadBakedInCatalog()
              .spellcheck_packs);
  return *kCachedSpellcheckPacks;
}

boring::i18n::Locale CurrentTranslateLocale() {
  return boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
}

std::string DescribeSpellcheckError(boring::translate::StoreError err) {
  const boring::i18n::Locale locale = CurrentTranslateLocale();
  switch (err) {
    case boring::translate::StoreError::kOk:
      return std::string(boring::i18n::GetString(
          boring::i18n::StringId::kTranslateSpellcheckInstalled, locale));
    case boring::translate::StoreError::kDownloadRequiresExplicitUserRequest:
      return std::string(boring::i18n::GetString(
          boring::i18n::StringId::kTranslateSpellcheckClickInstall, locale));
    case boring::translate::StoreError::kChecksumInvalid:
    case boring::translate::StoreError::kChecksumMismatch:
    case boring::translate::StoreError::kSizeMismatch:
    case boring::translate::StoreError::kInvalidManifest:
      return std::string(boring::i18n::GetString(
          boring::i18n::StringId::kTranslateSpellcheckVerifyFailed, locale));
    default:
      return std::string(boring::i18n::GetString(
          boring::i18n::StringId::kTranslateSpellcheckDownloadFailed, locale));
  }
}

}  // namespace

// static
bool BoringTranslateBubble::ToggleForBrowser(BrowserWindowInterface* browser) {
  if (!browser) {
    return false;
  }
  ActiveTranslateBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble && slot.browser == browser && slot.bubble->IsShowing()) {
    slot.bubble->Close();
    return true;
  }
  return ShowForBrowser(browser);
}

// static
bool BoringTranslateBubble::ShowForBrowser(BrowserWindowInterface* browser) {
  if (!browser || browser->IsDeleteScheduled()) {
    return false;
  }
  TabStripModel* strip = browser->GetTabStripModel();
  content::WebContents* contents = strip ? strip->GetActiveWebContents() : nullptr;
  if (!contents) {
    return false;
  }
  boring::translate::TranslateTabHelper* helper =
      boring::translate::TranslateTabHelper::FromWebContents(contents);
  if (!helper) {
    return false;
  }

  Profile* profile = browser->GetProfile();
  if (profile && !helper->HasRuntimeCallbacks()) {
    boring::translate::TranslateRuntimeBinder::BindToTabHelper(
        helper, profile,
        profile->GetDefaultStoragePartition()
            ->GetURLLoaderFactoryForBrowserProcess());
  }

  BrowserView* browser_view = BrowserView::GetBrowserViewForBrowser(browser);
  if (!browser_view || !browser_view->toolbar_button_provider()) {
    return false;
  }
  views::BubbleAnchor anchor =
      browser_view->toolbar_button_provider()->GetBubbleAnchor(
          kActionShowTranslate);

  ActiveTranslateBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble) {
    slot.browser = nullptr;
    slot.bubble.reset();
  }

  const uint64_t generation = ++slot.generation;
  auto clear_slot = base::BindOnce(
      [](uint64_t expected_generation) {
        ActiveTranslateBubbleSlot& s = ActiveBubbleSlot();
        if (s.generation == expected_generation) {
          s.browser = nullptr;
          s.bubble.reset();
        }
      },
      generation);

  slot.browser = browser;
  slot.bubble = std::make_unique<BoringTranslateBubble>(
      anchor, browser_view->GetWidget(), browser, helper,
      std::move(clear_slot));
  slot.bubble->Show();
  return true;
}

// static
void BoringTranslateBubble::CloseForBrowser(BrowserWindowInterface* browser) {
  ActiveTranslateBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble && (!browser || slot.browser == browser)) {
    slot.bubble->Close();
  }
}

// static
BoringTranslateBubble* BoringTranslateBubble::GetShowingForTesting() {
  ActiveTranslateBubbleSlot& slot = ActiveBubbleSlot();
  return (slot.bubble && slot.bubble->IsShowing()) ? slot.bubble.get() : nullptr;
}

BoringTranslateBubble::BoringTranslateBubble(
    views::BubbleAnchor anchor,
    views::Widget* owner_widget,
    BrowserWindowInterface* browser,
    boring::translate::TranslateTabHelper* tab_helper,
    base::OnceClosure closed)
    : browser_(browser),
      tab_helper_(tab_helper ? tab_helper->GetWeakPtr() : nullptr),
      owner_widget_(owner_widget ? owner_widget->GetWeakPtr() : nullptr),
      closed_(std::move(closed)) {
  if (browser_) {
    browser_did_close_subscription_ = browser_->RegisterBrowserDidClose(
        base::BindRepeating(&BoringTranslateBubble::OnBrowserDidClose,
                            weak_factory_.GetWeakPtr()));
    active_tab_changed_subscription_ = browser_->RegisterActiveTabDidChange(
        base::BindRepeating(&BoringTranslateBubble::OnActiveTabDidChange,
                            weak_factory_.GetWeakPtr()));
  }
  delegate_ = std::make_unique<views::BubbleDialogDelegate>(
      anchor, views::BubbleBorder::TOP_RIGHT);
  delegate_->SetAccessibleTitle(boring::i18n::GetString16(
      boring::i18n::StringId::kTranslateBubbleTitle, CurrentTranslateLocale()));
  delegate_->SetShowTitle(false);
  delegate_->SetButtons(static_cast<int>(ui::mojom::DialogButton::kNone));
  delegate_->SetEnableArrowKeyTraversal(true);
  delegate_->set_margins(gfx::Insets());
  delegate_->set_corner_radius(boring_ui::kPopupCornerRadius);
  delegate_->set_fixed_width(kTranslateBubbleWidth);

  auto contents = std::make_unique<views::View>();
  contents->SetBackground(boring_ui::CreateSatinPopupBackground(
      owner_widget_.get(), ui::kColorBubbleBackground));
  auto* layout = contents->SetLayoutManager(std::make_unique<views::BoxLayout>(
      views::BoxLayout::Orientation::kVertical,
      gfx::Insets(kTranslateBubbleMargin), 10));
  layout->set_cross_axis_alignment(
      views::BoxLayout::CrossAxisAlignment::kStretch);
  contents_ = contents.get();
  delegate_->SetContentsView(std::move(contents));

  spellcheck_packs_ = CachedBakedInSpellcheckPacks();

  if (tab_helper_) {
    translate_observation_.Observe(tab_helper_.get());
    const boring::translate::TranslateBarSnapshot snap =
        tab_helper_->GetBarSnapshot();
    const std::string detected =
        boring::translate::NormalizeLanguageCode(snap.detected_lang);
    for (const auto& sp : spellcheck_packs_) {
      if (sp.lang_code == detected) {
        selected_spellcheck_locale_ = sp.locale;
        break;
      }
    }
  }
  if (selected_spellcheck_locale_.empty() && !spellcheck_packs_.empty()) {
    selected_spellcheck_locale_ = spellcheck_packs_.front().locale;
  }

  Rebuild();
}

BoringTranslateBubble::~BoringTranslateBubble() {
  weak_factory_.InvalidateWeakPtrs();
  translate_observation_.Reset();
  browser_did_close_subscription_ = {};
  active_tab_changed_subscription_ = {};
  tab_helper_.reset();
  browser_ = nullptr;
  target_combobox_ = nullptr;
  spellcheck_combobox_ = nullptr;
  contents_ = nullptr;
  widget_.reset();
}

void BoringTranslateBubble::Show() {
  if (widget_) {
    widget_->Show();
    return;
  }
  widget_ = views::BubbleDialogDelegate::CreateBubble(
      delegate_.get(),
      base::BindOnce(&BoringTranslateBubble::OnCloseRequested,
                     weak_factory_.GetWeakPtr()));
  widget_->Show();
}

void BoringTranslateBubble::Close() {
  if (widget_) {
    widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
  }
}

bool BoringTranslateBubble::IsShowing() const {
  return widget_ && widget_->IsVisible();
}

void BoringTranslateBubble::OnTranslateBarStateChanged(
    const boring::translate::TranslateBarSnapshot& snapshot) {
  if (snapshot.phase == boring::translate::TranslateBarPhase::kHidden) {
    Close();
    return;
  }
  ScheduleRebuild();
}

void BoringTranslateBubble::OnTranslateTabHelperDestroyed() {
  DestroySynchronously();
}

void BoringTranslateBubble::OnBrowserDidClose(BrowserWindowInterface* browser) {
  DestroySynchronously();
}

void BoringTranslateBubble::OnActiveTabDidChange(
    BrowserWindowInterface* browser) {
  DestroySynchronously();
}

void BoringTranslateBubble::DestroySynchronously() {
  weak_factory_.InvalidateWeakPtrs();
  translate_observation_.Reset();
  browser_did_close_subscription_ = {};
  active_tab_changed_subscription_ = {};
  tab_helper_.reset();
  browser_ = nullptr;
  target_combobox_ = nullptr;
  spellcheck_combobox_ = nullptr;
  contents_ = nullptr;
  ActiveTranslateBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble.get() == this) {
    slot.browser = nullptr;
  }
  base::OnceClosure closed = std::move(closed_);
  widget_.reset();
  if (closed) {
    // May synchronously delete `this` via ActiveBubbleSlot().bubble.reset().
    // Do not access any member of `this` after this call.
    std::move(closed).Run();
  }
}

void BoringTranslateBubble::ScheduleRebuild() {
  if (rebuild_pending_) {
    return;
  }
  rebuild_pending_ = true;
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](base::WeakPtr<BoringTranslateBubble> self) {
            if (self) {
              self->rebuild_pending_ = false;
              self->Rebuild();
            }
          },
          weak_factory_.GetWeakPtr()));
}

void BoringTranslateBubble::Rebuild() {
  if (!contents_ || !tab_helper_) {
    return;
  }
  target_combobox_ = nullptr;
  spellcheck_combobox_ = nullptr;
  contents_->RemoveAllChildViews();

  const boring::translate::TranslateBarSnapshot snap =
      tab_helper_->GetBarSnapshot();
  const boring::translate::TranslateBarLabels labels =
      tab_helper_->GetBarLabels();

  // Header row: icon + headline.
  auto* header =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  header->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  header->SetCrossAxisAlignment(views::BoxLayout::CrossAxisAlignment::kCenter);
  header->SetBetweenChildSpacing(8);

  auto* icon = header->AddChildView(std::make_unique<views::ImageView>());
  icon->SetImage(ui::ImageModel::FromVectorIcon(
      vector_icons::kGTranslateIcon, ui::kColorIcon, kHeaderIconSize));

  const boring::i18n::Locale locale = CurrentTranslateLocale();
  const std::u16string headline_text =
      labels.headline.empty()
          ? boring::i18n::GetString16(
                boring::i18n::StringId::kTranslateHeadlineFallback, locale)
          : base::UTF8ToUTF16(labels.headline);
  auto* title =
      header->AddChildView(std::make_unique<views::Label>(headline_text));
  title->SetEnabledColor(ui::kColorLabelForeground);
  title->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  title->SetMultiLine(true);
  SetLabelFont(title, 14, gfx::Font::Weight::SEMIBOLD);
  header->SetFlexForView(title, 1);

  // Detail & download size disclosure (plain language, zero em dashes).
  if (!labels.detail.empty()) {
    auto* detail = contents_->AddChildView(
        std::make_unique<views::Label>(base::UTF8ToUTF16(labels.detail)));
    detail->SetEnabledColor(ui::kColorLabelForegroundSecondary);
    detail->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    detail->SetMultiLine(true);
    SetLabelFont(detail, 12, gfx::Font::Weight::NORMAL);
  }

  // Target language picker (never auto-downloads when changed).
  target_language_codes_ = tab_helper_->GetSupportedTargetLanguages();
  if (!target_language_codes_.empty()) {
    auto* lang_row =
        contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
    lang_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
    lang_row->SetCrossAxisAlignment(
        views::BoxLayout::CrossAxisAlignment::kCenter);
    lang_row->SetBetweenChildSpacing(8);

    auto* lang_label = lang_row->AddChildView(std::make_unique<views::Label>(
        boring::i18n::GetString16(boring::i18n::StringId::kTranslateTranslateTo,
                                  locale)));
    lang_label->SetEnabledColor(ui::kColorLabelForegroundSecondary);
    SetLabelFont(lang_label, 12, gfx::Font::Weight::MEDIUM);

    std::vector<std::u16string> display_names;
    display_names.reserve(target_language_codes_.size());
    size_t selected_idx = 0;
    const std::string cur_target =
        boring::translate::NormalizeLanguageCode(snap.target_lang);
    for (size_t i = 0; i < target_language_codes_.size(); ++i) {
      display_names.push_back(base::UTF8ToUTF16(
          boring::translate::LanguageDisplayName(target_language_codes_[i])));
      if (target_language_codes_[i] == cur_target) {
        selected_idx = i;
      }
    }
    auto combo = std::make_unique<views::Combobox>(
        std::make_unique<SimpleStringComboboxModel>(std::move(display_names),
                                                    selected_idx));
    combo->GetViewAccessibility().SetName(boring::i18n::GetString16(
        boring::i18n::StringId::kTranslateTargetA11y, locale));
    combo->SetCallback(
        base::BindRepeating(&BoringTranslateBubble::OnTargetLanguageChanged,
                            weak_factory_.GetWeakPtr()));
    target_combobox_ = lang_row->AddChildView(std::move(combo));
    lang_row->SetFlexForView(target_combobox_, 1);
  }

  // Primary + secondary action row (Translate / Download & translate / Show original).
  auto* actions =
      contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
  actions->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
  actions->SetBetweenChildSpacing(8);

  if (!labels.primary_action.empty()) {
    auto primary = std::make_unique<views::MdTextButton>(
        base::BindRepeating(&BoringTranslateBubble::OnTranslatePrimaryPressed,
                            weak_factory_.GetWeakPtr()),
        base::UTF8ToUTF16(labels.primary_action));
    primary->SetStyle(ui::ButtonStyle::kProminent);
    primary->SetCornerRadius(boring_ui::kPopupRowRadius);
    auto* primary_ptr = actions->AddChildView(std::move(primary));
    actions->SetFlexForView(primary_ptr, 1);
  }

  if (!labels.secondary_action.empty()) {
    auto secondary = std::make_unique<views::MdTextButton>(
        base::BindRepeating(&BoringTranslateBubble::OnSecondaryActionPressed,
                            weak_factory_.GetWeakPtr()),
        base::UTF8ToUTF16(labels.secondary_action));
    secondary->SetStyle(ui::ButtonStyle::kTonal);
    secondary->SetCornerRadius(boring_ui::kPopupRowRadius);
    actions->AddChildView(std::move(secondary));
  }

  // Never-translate controls (language and site).
  if (!labels.never_lang_label.empty() || !labels.never_site_label.empty()) {
    auto* never_row =
        contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
    never_row->SetOrientation(views::BoxLayout::Orientation::kVertical);
    never_row->SetBetweenChildSpacing(4);

    if (!labels.never_lang_label.empty()) {
      auto btn = std::make_unique<views::MdTextButton>(
          base::BindRepeating(
              &BoringTranslateBubble::OnNeverTranslateLanguagePressed,
              weak_factory_.GetWeakPtr()),
          base::UTF8ToUTF16(labels.never_lang_label));
      btn->SetStyle(ui::ButtonStyle::kText);
      btn->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      never_row->AddChildView(std::move(btn));
    }
    if (!labels.never_site_label.empty()) {
      auto btn = std::make_unique<views::MdTextButton>(
          base::BindRepeating(
              &BoringTranslateBubble::OnNeverTranslateSitePressed,
              weak_factory_.GetWeakPtr()),
          base::UTF8ToUTF16(labels.never_site_label));
      btn->SetStyle(ui::ButtonStyle::kText);
      btn->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      never_row->AddChildView(std::move(btn));
    }
  }

  // Opt-in Hunspell .bdic spellcheck dictionary pack row (regular profile only).
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  if (profile && !profile->IsOffTheRecord() && !spellcheck_packs_.empty()) {
    contents_->AddChildView(std::make_unique<views::Separator>());

    auto* sp_heading = contents_->AddChildView(std::make_unique<views::Label>(
        boring::i18n::GetString16(
            boring::i18n::StringId::kTranslateSpellcheckHeading, locale)));
    sp_heading->SetEnabledColor(ui::kColorLabelForeground);
    sp_heading->SetHorizontalAlignment(gfx::ALIGN_LEFT);
    SetLabelFont(sp_heading, 12, gfx::Font::Weight::SEMIBOLD);

    auto* sp_row =
        contents_->AddChildView(std::make_unique<views::BoxLayoutView>());
    sp_row->SetOrientation(views::BoxLayout::Orientation::kHorizontal);
    sp_row->SetCrossAxisAlignment(
        views::BoxLayout::CrossAxisAlignment::kCenter);
    sp_row->SetBetweenChildSpacing(8);

    std::vector<std::u16string> sp_labels;
    sp_labels.reserve(spellcheck_packs_.size());
    size_t sp_selected = 0;
    for (size_t i = 0; i < spellcheck_packs_.size(); ++i) {
      const auto& sp = spellcheck_packs_[i];
      sp_labels.push_back(base::UTF8ToUTF16(
          sp.display_name + " (" +
          boring::translate::FormatModelSize(sp.size_bytes) + ")"));
      if (sp.locale == selected_spellcheck_locale_) {
        sp_selected = i;
      }
    }

    auto sp_combo = std::make_unique<views::Combobox>(
        std::make_unique<SimpleStringComboboxModel>(std::move(sp_labels),
                                                    sp_selected));
    sp_combo->GetViewAccessibility().SetName(boring::i18n::GetString16(
        boring::i18n::StringId::kTranslateSpellcheckA11y, locale));
    sp_combo->SetCallback(base::BindRepeating(
        &BoringTranslateBubble::OnSpellcheckLanguageChanged,
        weak_factory_.GetWeakPtr()));
    spellcheck_combobox_ = sp_row->AddChildView(std::move(sp_combo));
    sp_row->SetFlexForView(spellcheck_combobox_, 1);

    const bool enabled_in_prefs =
        boring::translate::SpellcheckPackInstaller::IsLocaleEnabledInPrefs(
            profile->GetPrefs(), selected_spellcheck_locale_);
    if (enabled_in_prefs) {
      auto remove_btn = std::make_unique<views::MdTextButton>(
          base::BindRepeating(
              &BoringTranslateBubble::OnRemoveSpellcheckPackPressed,
              weak_factory_.GetWeakPtr()),
          boring::i18n::GetString16(
              boring::i18n::StringId::kTranslateSpellcheckRemove, locale));
      remove_btn->SetStyle(ui::ButtonStyle::kTonal);
      remove_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
      sp_row->AddChildView(std::move(remove_btn));
    } else {
      auto install_btn = std::make_unique<views::MdTextButton>(
          base::BindRepeating(
              &BoringTranslateBubble::OnInstallSpellcheckPackPressed,
              weak_factory_.GetWeakPtr()),
          boring::i18n::GetString16(
              spellcheck_install_in_flight_
                  ? boring::i18n::StringId::kTranslateSpellcheckInstalling
                  : boring::i18n::StringId::kTranslateSpellcheckInstall,
              locale));
      install_btn->SetStyle(ui::ButtonStyle::kTonal);
      install_btn->SetCornerRadius(boring_ui::kPopupRowRadius);
      install_btn->SetEnabled(!spellcheck_install_in_flight_);
      sp_row->AddChildView(std::move(install_btn));
    }

    if (!spellcheck_status_note_.empty()) {
      auto* note = contents_->AddChildView(std::make_unique<views::Label>(
          base::UTF8ToUTF16(spellcheck_status_note_)));
      note->SetEnabledColor(ui::kColorLabelForegroundSecondary);
      note->SetHorizontalAlignment(gfx::ALIGN_LEFT);
      note->SetMultiLine(true);
      SetLabelFont(note, 11, gfx::Font::Weight::NORMAL);
    }
  }

  if (widget_) {
    delegate_->SizeToContents();
  }
}

void BoringTranslateBubble::OnTranslatePrimaryPressed() {
  if (!tab_helper_) {
    return;
  }
  const boring::translate::TranslateBarSnapshot snap =
      tab_helper_->GetBarSnapshot();
  if (snap.phase == boring::translate::TranslateBarPhase::kTranslated) {
    tab_helper_->RevertToOriginal();
    return;
  }
  // Explicit user click + confirmed gesture: allowed to download missing
  // models and run on-device translation.
  tab_helper_->RequestTranslate(
      boring::translate::DownloadTrigger::kExplicitUserRequest,
      /*user_gesture_confirmed=*/true);
}

void BoringTranslateBubble::OnSecondaryActionPressed() {
  if (!tab_helper_) {
    Close();
    return;
  }
  const boring::translate::TranslateBarSnapshot snap =
      tab_helper_->GetBarSnapshot();
  if (snap.phase == boring::translate::TranslateBarPhase::kDownloadingModel ||
      snap.phase == boring::translate::TranslateBarPhase::kTranslating) {
    tab_helper_->RevertToOriginal();
    return;
  }
  if (snap.phase == boring::translate::TranslateBarPhase::kOfferTranslate) {
    tab_helper_->DismissBar();
  }
  Close();
}

void BoringTranslateBubble::OnTargetLanguageChanged() {
  if (!tab_helper_ || !target_combobox_) {
    return;
  }
  const std::optional<size_t> idx = target_combobox_->GetSelectedIndex();
  if (!idx.has_value() || *idx >= target_language_codes_.size()) {
    return;
  }
  tab_helper_->ChangeTargetLanguage(target_language_codes_[*idx]);
}

void BoringTranslateBubble::OnNeverTranslateLanguagePressed() {
  if (!tab_helper_) {
    return;
  }
  const boring::translate::TranslateBarSnapshot snap =
      tab_helper_->GetBarSnapshot();
  if (!snap.detected_lang.empty()) {
    tab_helper_->SetNeverTranslateLanguage(snap.detected_lang, true);
  }
  Close();
}

void BoringTranslateBubble::OnNeverTranslateSitePressed() {
  if (!tab_helper_) {
    return;
  }
  const boring::translate::TranslateBarSnapshot snap =
      tab_helper_->GetBarSnapshot();
  if (!snap.page_host.empty()) {
    tab_helper_->SetNeverTranslateSite(snap.page_host, true);
  }
  Close();
}

void BoringTranslateBubble::OnSpellcheckLanguageChanged() {
  if (!spellcheck_combobox_) {
    return;
  }
  const std::optional<size_t> idx = spellcheck_combobox_->GetSelectedIndex();
  if (!idx.has_value() || *idx >= spellcheck_packs_.size()) {
    return;
  }
  selected_spellcheck_locale_ = spellcheck_packs_[*idx].locale;
  spellcheck_status_note_.clear();
  ScheduleRebuild();
}

void BoringTranslateBubble::OnInstallSpellcheckPackPressed() {
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  if (!profile || profile->IsOffTheRecord() || spellcheck_install_in_flight_ ||
      selected_spellcheck_locale_.empty()) {
    return;
  }
  boring::translate::TranslateRuntimeBinder* binder =
      boring::translate::TranslateRuntimeBinder::GetForBrowserContext(
          profile, profile->GetDefaultStoragePartition()
                       ->GetURLLoaderFactoryForBrowserProcess());
  const boring::i18n::Locale locale = CurrentTranslateLocale();
  if (!binder || !binder->spellcheck_installer()) {
    spellcheck_status_note_ = std::string(boring::i18n::GetString(
        boring::i18n::StringId::kTranslateSpellcheckUnavailable, locale));
    ScheduleRebuild();
    return;
  }

  boring::translate::DownloadRequest req;
  req.pair_id = selected_spellcheck_locale_;
  req.trigger = boring::translate::DownloadTrigger::kExplicitUserRequest;
  req.user_gesture_confirmed = true;

  spellcheck_install_in_flight_ = true;
  spellcheck_status_note_ = std::string(boring::i18n::GetString(
      boring::i18n::StringId::kTranslateSpellcheckDownloading, locale));
  ScheduleRebuild();

  binder->spellcheck_installer()->InstallPack(
      selected_spellcheck_locale_, req, ResolveSpellcheckTargetDir(),
      profile->GetPrefs(),
      base::BindOnce(&BoringTranslateBubble::OnSpellcheckInstallFinished,
                     weak_factory_.GetWeakPtr()));
}

void BoringTranslateBubble::OnRemoveSpellcheckPackPressed() {
  Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
  if (!profile || profile->IsOffTheRecord() ||
      selected_spellcheck_locale_.empty()) {
    return;
  }
  for (const auto& sp : spellcheck_packs_) {
    if (sp.locale == selected_spellcheck_locale_) {
      boring::translate::SpellcheckPackInstaller::DisableLocaleInPrefs(
          profile->GetPrefs(), sp.locale);
      const base::FilePath target_dir = ResolveSpellcheckTargetDir();
      base::ThreadPool::PostTask(
          FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
          base::BindOnce(
              [](boring::translate::SpellcheckPackSpec spec,
                 base::FilePath dir) {
                boring::translate::SpellcheckPackInstaller::RemovePack(
                    spec, dir, nullptr);
              },
              sp, target_dir));
      spellcheck_status_note_ = std::string(boring::i18n::GetString(
          boring::i18n::StringId::kTranslateSpellcheckRemoved,
          CurrentTranslateLocale()));
      ScheduleRebuild();
      return;
    }
  }
}

void BoringTranslateBubble::OnSpellcheckInstallFinished(
    boring::translate::StoreError error,
    std::string locale) {
  spellcheck_install_in_flight_ = false;
  spellcheck_status_note_ = DescribeSpellcheckError(error);
  ScheduleRebuild();
}

void BoringTranslateBubble::OnCloseRequested(
    views::Widget::ClosedReason reason) {
  weak_factory_.InvalidateWeakPtrs();
  translate_observation_.Reset();
  browser_did_close_subscription_ = {};
  active_tab_changed_subscription_ = {};
  tab_helper_.reset();
  browser_ = nullptr;
  ActiveTranslateBubbleSlot& slot = ActiveBubbleSlot();
  if (slot.bubble.get() == this) {
    slot.browser = nullptr;
  }
  if (closed_) {
    base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
        FROM_HERE, std::move(closed_));
  }
}
