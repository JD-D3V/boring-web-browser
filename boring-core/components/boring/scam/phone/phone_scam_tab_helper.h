// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_PHONE_PHONE_SCAM_TAB_HELPER_H_
#define COMPONENTS_BORING_SCAM_PHONE_PHONE_SCAM_TAB_HELPER_H_

#include <optional>
#include <string>

#include "base/memory/weak_ptr.h"
#include "base/timer/timer.h"
#include "base/values.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"

class GURL;

namespace content {
class NavigationHandle;
}

namespace boring {

// Looks at each page of one tab for:
//   1. Tech support scam pop-ups (a scary warning that shows a phone number),
//      via phone_scam_detect.js.
//   2. Fake banking / credential-harvesting login and payment-form brand
//      impersonation, via login_impersonation_detect.js + login_impersonation.h.
//
// When either fires it puts a quiet bar on the tab before the user acts and
// marks the tab as one that looked like a scam, the same signal the takeover
// detector sets, so the scam guards and Passport risk explainer surface the
// warning consistently.
//
// Scripts run in an isolated world in this tab's own process and never read
// form input values. Nothing is sent anywhere. Covered by the "Warn about
// scam tricks" switch.
class PhoneScamTabHelper
    : public content::WebContentsObserver,
      public content::WebContentsUserData<PhoneScamTabHelper> {
 public:
  ~PhoneScamTabHelper() override;

  // content::WebContentsObserver:
  void DocumentOnLoadCompletedInPrimaryMainFrame() override;
  void DidFinishNavigation(content::NavigationHandle* handle) override;

 private:
  friend class content::WebContentsUserData<PhoneScamTabHelper>;

  explicit PhoneScamTabHelper(content::WebContents* web_contents);

  // `document` is which page this was asked about: a scan that comes back
  // after the tab has moved on is dropped.
  void Scan(int document, bool is_second_look);
  bool ResolveShouldScanDom(content::WebContents* contents, const GURL& url);
  void OnCombinedScanned(int document,
                         GURL scanned_url,
                         bool scan_untrusted_dom,
                         base::Value result);
  void OnScanned(int document, const base::DictValue& dict);
  void OnLoginScanned(int document,
                      const GURL& scanned_url,
                      const base::DictValue& dict);
  void Warn();
  void WarnWithMessage(std::u16string message);

  int document_ = 0;
  // The bar has gone up for this document.
  bool warned_ = false;
  // True once the isolated-world globalThis.__boringScamBundle has been
  // bootstrapped for this document so the t+3s second look invokes cached
  // functions instead of recompiling both detector scripts.
  bool bundle_installed_for_document_ = false;
  // Cached cheap/engaged-site pre-check result for the current document so the
  // second look never deep-copies GetLatestEngagedSites() twice.
  std::optional<bool> should_scan_dom_for_document_;
  base::OneShotTimer second_look_timer_;

  base::WeakPtrFactory<PhoneScamTabHelper> weak_factory_{this};
  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_PHONE_PHONE_SCAM_TAB_HELPER_H_
