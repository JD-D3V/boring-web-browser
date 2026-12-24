// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SCAM_PHONE_PHONE_SCAM_TAB_HELPER_H_
#define COMPONENTS_BORING_SCAM_PHONE_PHONE_SCAM_TAB_HELPER_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "base/files/file_path.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/task/sequenced_task_runner.h"
#include "base/timer/timer.h"
#include "base/values.h"
#include "components/boring/scam/safety_log.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"

class GURL;

namespace content {
class NavigationHandle;
}

namespace boring {

// Returns the process-wide per-profile MayBlock SequencedTaskRunner that
// serializes all reads, appends, clears, and exports of
// <Profile>/boring_safety_log.json across tab helpers and Protection WebUI.
scoped_refptr<base::SequencedTaskRunner> GetSafetyLogTaskRunner(
    const base::FilePath& profile_path);

// Records one sanitized safety event off the UI thread on the profile's
// MayBlock SequencedTaskRunner. Strictly a no-op with zero disk I/O when
// |is_off_the_record| is true or |profile_path| is empty.
void RecordSafetyLogEventAsync(const base::FilePath& profile_path,
                               bool is_off_the_record,
                               SafetyEventCategory category,
                               std::string raw_url_or_host,
                               std::string action);

// Looks at each page of one tab for:
//   1. Tech support scam pop-ups (a scary warning that shows a phone number),
//      via phone_scam_detect.js.
//   2. Fake banking / credential-harvesting login and payment-form brand
//      impersonation, via login_impersonation_detect.js + login_impersonation.h.
//   3. ClearFake / SocGholish fake browser update overlays (without needing a
//      phone number), via fake_update_detect.js.
//   4. Browser-in-the-Browser (BitB) fake OS login popups, via bitb_detect.js
//      + bitb_oauth_guard.h.
//   5. OAuth/SSO over-privileged consent phishing and device-code phishing
//      lures on real identity-provider navigation URLs, via bitb_oauth_guard.h.
//   6. Crypto-wallet seed-phrase phishing and Web3 drainer lures, via
//      wallet_seed_detect.js + wallet_seed_guard.h.
//
// When any fires it puts a quiet bar on the tab before the user acts, marks
// the tab as one that looked like a scam (so the scam guards and Passport risk
// explainer surface the warning consistently), and logs a sanitized host-only
// event to boring_safety_log.json off the UI thread (non-OTR only).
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
  void DidRedirectNavigation(content::NavigationHandle* handle) override;
  void DidFinishNavigation(content::NavigationHandle* handle) override;

 private:
  friend class content::WebContentsUserData<PhoneScamTabHelper>;

  struct PendingOAuthWarning {
    int64_t navigation_id = 0;
    std::string action;
    std::string warning_message;
  };

  explicit PhoneScamTabHelper(content::WebContents* web_contents);

  // `document` is which page this was asked about: a scan that comes back
  // after the tab has moved on is dropped.
  void Scan(int document, bool is_second_look);
  bool ResolveShouldScanDom(content::WebContents* contents, const GURL& url);
  void CheckOAuthNavigation(content::NavigationHandle* handle,
                            bool is_committed);
  void OnCombinedScanned(int document,
                         GURL scanned_url,
                         bool scan_untrusted_dom,
                         base::Value result);
  void OnScanned(int document,
                 const GURL& scanned_url,
                 const base::DictValue& dict);
  void OnLoginScanned(int document,
                      const GURL& scanned_url,
                      const base::DictValue& dict);
  void OnBitbScanned(int document,
                     const GURL& scanned_url,
                     const base::DictValue& dict);
  void OnWalletSeedScanned(int document,
                           const GURL& scanned_url,
                           const base::DictValue& dict);
  void OnFakeUpdateScanned(int document,
                           const GURL& scanned_url,
                           const base::DictValue& dict);
  void RecordSafetyEvent(SafetyEventCategory category,
                         const GURL& url,
                         std::string_view action);
  void Warn();
  void WarnWithMessage(std::u16string message);

  int document_ = 0;
  // The bar has gone up for this document.
  bool warned_ = false;
  // True once the isolated-world globalThis.__boringScamBundle has been
  // bootstrapped for this document so the t+3s second look invokes cached
  // functions instead of recompiling any detector scripts.
  bool bundle_installed_for_document_ = false;
  // Cached cheap/engaged-site pre-check result for the current document so the
  // second look never deep-copies GetLatestEngagedSites() twice.
  std::optional<bool> should_scan_dom_for_document_;
  // High-risk OAuth/device-code verdict seen on a redirect hop before commit
  // (holds only sanitized action and plain-language warning, zero query/token
  // PII) so the bar appears cleanly once the navigation commits.
  std::optional<PendingOAuthWarning> pending_oauth_warning_;
  base::OneShotTimer second_look_timer_;

  base::WeakPtrFactory<PhoneScamTabHelper> weak_factory_{this};
  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace boring

#endif  // COMPONENTS_BORING_SCAM_PHONE_PHONE_SCAM_TAB_HELPER_H_
