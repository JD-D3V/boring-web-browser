// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_BORING_BORING_PASSPORT_BUBBLE_H_
#define CHROME_BROWSER_UI_VIEWS_BORING_BORING_PASSPORT_BUBBLE_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/values.h"
#include "chrome/browser/ui/views/boring/boring_popup.h"
#include "components/boring/passport/passport_words.h"
#include "components/boring/passport/registry_rules.h"
#include "components/boring/passport/risk_explainer.h"
#include "ui/views/view_tracker.h"
#include "ui/views/widget/widget.h"
#include "url/gurl.h"

class LocationIconView;

namespace boring::passport {
class RegistryCheck;
}

namespace content {
class WebContents;
}

namespace views {
class BubbleDialogDelegate;
class View;
}  // namespace views

// "Site passport": the pop-up under the address field's chip (screens C04
// and C05). A snapshot of the tab's facts when it opens; it changes only
// after its own buttons, and gains the card row if that answer comes late.
// A browser view: a page cannot open, close, press or draw into it, and
// every string in it is ours, a count, a month name, the committed origin's
// host formatted for security display, or a domain from the person's own
// site engagement.
//
// "Check registration date", on a site that is New to you, is its one
// question to anyone outside this machine: asked only by a press of that
// button, with what it sends said under it first (registry_check.h). The
// answer adds a fact. It never changes the verdict, the chip or the mark.
class BoringPassportBubble {
 public:
  ~BoringPassportBubble();

  // Opens the Passport for the page under `icon` and returns true, or
  // returns false where there is none (no chip, or Blocked, which keeps
  // Chromium's page info).
  static bool Show(LocationIconView* icon);
  static bool IsShowingFor(const LocationIconView* icon);
  static BoringPassportBubble* GetShowing();
  // A fact the rows rest on changed for `contents` (a late card answer): an
  // open Passport for that tab's same page rebuilds its rows. The layout,
  // verdict and buttons stay as they were.
  static void FactsChangedFor(content::WebContents* contents);
  // `contents` shows a new page. If that is another site's, a question to
  // the old one's registry stops and is no longer offered.
  static void PageChangedFor(content::WebContents* contents);

  void Close();

  // Test only.
  base::DictValue StateForTesting() const;
  bool PressForTesting(const std::u16string& label);

 private:
  struct Row {
    std::u16string text;
    std::string icon;
    std::string color;
    // Not empty: the row is this button, with `text` under it.
    std::u16string button;
  };

  BoringPassportBubble(LocationIconView* icon,
                       content::WebContents* contents,
                       boring::passport::Chip layout);

  std::vector<Row> MakeRows(content::WebContents* contents) const;
  boring::passport::RiskSummary MakeRiskSummary(
      content::WebContents* contents) const;
  std::unique_ptr<views::View> MakeContents();
  void FillRiskCallout();
  void FillFacts();
  void RedrawFacts();
  // The registration date row as it stands: the button, "Checking..." or
  // the answer.
  Row RegistryRow() const;
  void RegistryChanged();
  void CheckRegistry();
  void OnRegistryAnswer(int epoch,
                        const boring::passport::RegistryAnswer& answer);
  base::DictValue RegistryStateForTesting() const;
  void ShowButtons();
  void ShowQuestion();
  void Press(const std::u16string& label);
  void OnCloseRequested(views::Widget::ClosedReason reason);
  void OnClosed();

  views::ViewTracker icon_;
  base::WeakPtr<content::WebContents> contents_;
  const boring::passport::Chip layout_;
  GURL url_;
  std::u16string verdict_;
  std::u16string host_;
  boring::passport::RiskSummary risk_summary_;
  std::vector<Row> rows_;
  // The name the registry would be asked about, empty where there is none
  // to ask, and its ending as shown. The check exists while an answer is on
  // its way; dropping it stops the request.
  std::string registry_domain_;
  std::u16string registry_ending_;
  std::unique_ptr<boring::passport::RegistryCheck> registry_check_;
  std::optional<boring::passport::RegistryAnswer> registry_answer_;
  std::u16string footer_;
  bool asking_ = false;
  raw_ptr<views::View> risk_view_ = nullptr;
  raw_ptr<views::View> facts_view_ = nullptr;
  raw_ptr<views::View> button_row_ = nullptr;
  std::unique_ptr<views::BubbleDialogDelegate> delegate_;
  std::unique_ptr<views::Widget> widget_;
  boring_ui::PopupMotion motion_{boring_ui::PopupMotion::Style::kDrop};
  base::WeakPtrFactory<BoringPassportBubble> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_BORING_BORING_PASSPORT_BUBBLE_H_
