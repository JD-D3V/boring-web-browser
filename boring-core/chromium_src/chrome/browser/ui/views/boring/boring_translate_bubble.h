// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_TRANSLATE_BUBBLE_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_TRANSLATE_BUBBLE_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/callback_list.h"
#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/scoped_observation.h"
#include "components/boring/translate/pack_downloader.h"
#include "components/boring/translate/translate_tab_helper.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/widget/widget.h"

class BrowserWindowInterface;

namespace views {
class Combobox;
class View;
}  // namespace views

// Compact satin Views bubble anchored to the omnibox Translate page action
// (`kActionShowTranslate`).
//
// Offers private on-device Bergamot translation with explicit user click and
// model download size disclosure, target language picker, Show original,
// Never translate language / site, and an opt-in Hunspell .bdic spellcheck
// dictionary pack installer row.
//
// Safe lifetime guarantees:
//   - `delegate_` is declared before `widget_` so the BubbleDialogDelegate
//     always outlives its Widget during teardown.
//   - TranslateTabHelper observation uses `base::ScopedObservation` and is
//     cleared before widget teardown.
//   - All asynchronous UI rebuilds and close notifications guard `this` with
//     `base::WeakPtr`.
class BoringTranslateBubble
    : public boring::translate::TranslateTabHelper::Observer {
 public:
  // Toggles the bubble for |browser|'s active tab. Returns true when Boring's
  // on-device TranslateTabHelper handled the request (so callers do not open
  // Chromium's cloud Translate bubble).
  static bool ToggleForBrowser(BrowserWindowInterface* browser);
  static bool ShowForBrowser(BrowserWindowInterface* browser);
  static void CloseForBrowser(BrowserWindowInterface* browser);
  static BoringTranslateBubble* GetShowingForTesting();

  BoringTranslateBubble(views::BubbleAnchor anchor,
                        views::Widget* owner_widget,
                        BrowserWindowInterface* browser,
                        boring::translate::TranslateTabHelper* tab_helper,
                        base::OnceClosure closed);
  BoringTranslateBubble(const BoringTranslateBubble&) = delete;
  BoringTranslateBubble& operator=(const BoringTranslateBubble&) = delete;
  ~BoringTranslateBubble() override;

  void Show();
  void Close();
  bool IsShowing() const;

  // boring::translate::TranslateTabHelper::Observer:
  void OnTranslateBarStateChanged(
      const boring::translate::TranslateBarSnapshot& snapshot) override;
  void OnTranslateTabHelperDestroyed() override;

 private:
  void OnBrowserDidClose(BrowserWindowInterface* browser);
  void OnActiveTabDidChange(BrowserWindowInterface* browser);
  void DestroySynchronously();

  void ScheduleRebuild();
  void Rebuild();

  void OnTranslatePrimaryPressed();
  void OnSecondaryActionPressed();
  void OnTargetLanguageChanged();
  void OnNeverTranslateLanguagePressed();
  void OnNeverTranslateSitePressed();

  void OnSpellcheckLanguageChanged();
  void OnInstallSpellcheckPackPressed();
  void OnRemoveSpellcheckPackPressed();
  void OnSpellcheckInstallFinished(boring::translate::StoreError error,
                                   std::string locale);

  void OnCloseRequested(views::Widget::ClosedReason reason);

  raw_ptr<BrowserWindowInterface> browser_ = nullptr;
  base::WeakPtr<boring::translate::TranslateTabHelper> tab_helper_;
  base::WeakPtr<views::Widget> owner_widget_;
  base::CallbackListSubscription browser_did_close_subscription_;
  base::CallbackListSubscription active_tab_changed_subscription_;
  base::OnceClosure closed_;
  bool rebuild_pending_ = false;

  std::vector<std::string> target_language_codes_;
  std::vector<boring::translate::SpellcheckPackSpec> spellcheck_packs_;
  std::string selected_spellcheck_locale_;
  bool spellcheck_install_in_flight_ = false;
  std::string spellcheck_status_note_;

  raw_ptr<views::Combobox> target_combobox_ = nullptr;
  raw_ptr<views::Combobox> spellcheck_combobox_ = nullptr;

  base::ScopedObservation<boring::translate::TranslateTabHelper,
                          boring::translate::TranslateTabHelper::Observer>
      translate_observation_{this};

  // `delegate_` must outlive `widget_` during teardown.
  std::unique_ptr<views::BubbleDialogDelegate> delegate_;
  std::unique_ptr<views::Widget> widget_;
  raw_ptr<views::View> contents_ = nullptr;
  base::WeakPtrFactory<BoringTranslateBubble> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_TRANSLATE_BUBBLE_H_
