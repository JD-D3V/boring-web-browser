// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_PROTECTION_BUTTON_H_
#define CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_PROTECTION_BUTTON_H_

#include <map>
#include <memory>
#include <optional>
#include <string>

#include "base/callback_list.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/timer/timer.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "chrome/browser/ui/views/toolbar/toolbar_button.h"
#include "components/prefs/pref_change_registrar.h"
#include "content/public/browser/web_contents_observer.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/color/color_id.h"
#include "ui/views/widget/widget.h"
#include "url/gurl.h"

class BrowserWindowInterface;

namespace boring::privacy {
struct AuditReport;
}

namespace ui {
class Event;
}

namespace views {
class BubbleDialogDelegate;
class LabelButton;
class ToggleButton;
class View;
}  // namespace views

// The shield in the toolbar. It says whether scam and ad blocking are
// really running, without being asked, and grows a "Needs attention"
// label when a list did not load, or "Blocking off" on a site where the
// person turned it off. Pressing it on a web page opens a short panel:
// what was blocked on the page, Aggressive blocking, Never sleep this
// site, turn blocking off or back on for the site, Block this element,
// Settings for this site, Forget this site (asks first, in the panel),
// and Open Protection. Anywhere
// else it opens the Protection page.
class BoringProtectionButton : public ToolbarButton,
                               public content::WebContentsObserver {
  METADATA_HEADER(BoringProtectionButton, ToolbarButton)

 public:
  explicit BoringProtectionButton(BrowserWindowInterface* browser);

  BoringProtectionButton(const BoringProtectionButton&) = delete;
  BoringProtectionButton& operator=(const BoringProtectionButton&) = delete;

  ~BoringProtectionButton() override;

  // The toolbar's layout says how wide the address field came out. Short of
  // room, the shield gives up its word before the address gives up anything:
  // the state stays in the shield's shape and colour, the tooltip and the
  // accessible name.
  void FitBesideField(int field_width);

  // Entry points for invoking the cosmetic element picker outside the panel
  // (such as the right-click "Block element" context menu item). No-op for
  // non-HTTP(S) pages or when ad blocking is disabled.
  static void StartBlockElementForWebContents(content::WebContents* contents);
  static void StartBlockElementForBrowser(BrowserWindowInterface* browser);

  // ToolbarButton:
  void OnThemeChanged() override;
  bool HandleAccessibleAction(const ui::AXActionData& action_data) override;

  // content::WebContentsObserver:
  void PrimaryPageChanged(content::Page& page) override;

 protected:
  // ToolbarButton:
  void UpdateColorsAndInsets() override;

 private:
  // What the shield is currently saying.
  enum class State {
    kWorking,  // both lists loaded, everything is being blocked
    kLoading,  // at least one list has not finished, nothing to report yet
    kFailed,   // a list is missing, so something is not being blocked
    kOffHere,  // the person turned blocking off for this tab's site
  };

  // Reads the two services and paints what it finds. While a list is
  // still loading it asks again shortly and stops once there is an
  // answer, because neither service has anything to subscribe to.
  void UpdateState();

  // How much wider the button is with its word than without.
  int WordWidth() const;

  State ReadState() const;
  void OnPressed(const ui::Event& event);

  // Points us at whichever tab the window is showing now.
  void FollowActiveTab();

  // The site of the page in the tab, see boring::GetBlockingSite().
  // Empty on pages that are not http or https.
  std::string CurrentSite() const;
  bool IsOffHere() const;

  // The panel.
  void ShowPanel();
  void ClosePanel();
  void OnPanelCloseRequested(views::Widget::ClosedReason reason);
  void OnPanelClosed();
  void OnAggressiveToggled();
  void OnNeverSleepToggled();
  void OnBlockJavaScriptToggled();
  void OnFingerprintShieldToggled();
  void OnForgetOnCloseToggled();
  void OnToggleSite();
  void OnRelaxSite();
  void OnRestoreSite();
  void OnBlockElement();
  void OnUndoLastBlockedElement();
  void OnOpenProtection();
  void OnOpenSiteSettings();
  boring::privacy::AuditReport BuildCurrentSiteAuditReport() const;
  void OnCopyProofSummary();
  // Forget this site: the row asks, the question that replaces it answers.
  void OnForgetAsk();
  void OnForgetCancel();
  void OnForgetConfirmed();
  // Reloads the page the panel is about, when it still shows that site.
  void ReloadPanelSite();

  // Prior per-site state remembered by 1-click "Site broken? Relax
  // protections" so 1-click "Restore protections" puts everything back.
  struct RelaxedSiteSnapshot {
    bool blocking_was_off = false;
    bool fingerprint_was_allowlisted = false;
    bool fingerprint_modified = false;
    std::string fingerprint_host;
  };

  bool IsJavaScriptBlockedHere() const;
  bool IsJavaScriptManagedHere() const;
  bool IsFingerprintAllowlistedHere() const;
  std::string EphemeralSiteKey() const;
  bool IsForgetOnCloseHere() const;

  const raw_ptr<BrowserWindowInterface> browser_;
  State state_ = State::kLoading;
  // The state's word and its colour; the word is hidden in a short row.
  std::u16string word_;
  std::optional<ui::ColorId> word_color_;
  bool word_hidden_ = false;
  base::OneShotTimer while_loading_;
  base::CallbackListSubscription tab_changed_;
  // Repaints when a site is added or removed anywhere, the Protection
  // page or another window included.
  PrefChangeRegistrar pref_change_registrar_;
  // The site the open panel is about, so a choice acts on the site that
  // was shown even if the tab moves on while the panel is open.
  std::string panel_site_;
  GURL panel_url_;
  std::map<std::string, RelaxedSiteSnapshot> relaxed_sites_;
  raw_ptr<views::ToggleButton> aggressive_ = nullptr;
  raw_ptr<views::ToggleButton> never_sleep_ = nullptr;
  raw_ptr<views::ToggleButton> block_js_ = nullptr;
  raw_ptr<views::ToggleButton> fingerprint_shield_ = nullptr;
  raw_ptr<views::ToggleButton> forget_on_close_ = nullptr;
  raw_ptr<views::LabelButton> copy_proof_button_ = nullptr;
  raw_ptr<views::View> forget_row_ = nullptr;
  raw_ptr<views::View> forget_confirm_ = nullptr;

  // The delegate must outlive the widget: declared first, destroyed last.
  std::unique_ptr<views::BubbleDialogDelegate> panel_delegate_;
  std::unique_ptr<views::Widget> panel_;
  boring_ui::PopupMotion panel_motion_{boring_ui::PopupMotion::Style::kDrop};
  base::WeakPtrFactory<BoringProtectionButton> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_PROTECTION_BUTTON_H_
