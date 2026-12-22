// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_TAB_HELPER_H_
#define COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_TAB_HELPER_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/memory/weak_ptr.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"

class GURL;
class PrefRegistrySimple;

namespace content {
class NavigationHandle;
class RenderFrameHost;
}  // namespace content

namespace boring::drm_handoff {

class DrmHandoffInfoBarDelegate;

// Observes one tab for unsupported proprietary-DRM streaming navigations and
// EME / Widevine key-system failure signals, and shows a calm infobar offering
// to open the current public HTTPS page in Microsoft Edge.
//
// Security and privacy invariants:
//   - Never makes automatic network requests.
//   - Never auto-launches Microsoft Edge (launching occurs ONLY inside
//     DrmHandoffInfoBarDelegate::Accept() after an explicit user click).
//   - Never shows in Incognito / off-the-record tabs.
//   - Never shows on non-HTTPS, private/local-network, or raw IP URLs.
//   - Respects global (kPrefNeverAsk, kPrefPromptOnKnownSites) and per-site
//     (kPrefDismissedSites) preferences.
class DrmHandoffTabHelper
    : public content::WebContentsObserver,
      public content::WebContentsUserData<DrmHandoffTabHelper> {
 public:
  ~DrmHandoffTabHelper() override;

  DrmHandoffTabHelper(const DrmHandoffTabHelper&) = delete;
  DrmHandoffTabHelper& operator=(const DrmHandoffTabHelper&) = delete;

  // Registers per-profile DRM handoff preferences (non-syncable). Accepts
  // either PrefRegistrySimple* or user_prefs::PrefRegistrySyncable*.
  static void RegisterProfilePrefs(PrefRegistrySimple* registry);

  // Static convenience entrypoint for media / EME callers that observe a
  // key-system failure on `web_contents`.
  static void NotifyEmeKeySystemUnavailable(content::WebContents* web_contents,
                                            std::string_view key_system);

  // Records an EME / Widevine key-system error signal for the current primary
  // document and shows the calm infobar if policy allows.
  void OnEmeKeySystemUnavailable(std::string_view key_system);

  // Evaluates the tab's currently committed primary URL against DRM handoff
  // policy and shows the calm infobar when eligible. Returns true if an
  // infobar was displayed.
  bool MaybePromptForCurrentNavigation();

  // Persists `site_key` to kPrefDismissedSites (on non-incognito profiles) and
  // suppresses future prompts for the site.
  void DismissSitePermanently(const std::string& site_key);

  bool HasPromptedForCurrentDocument() const { return prompted_for_document_; }
  bool HasObservedEmeError() const { return eme_error_observed_; }
  const std::string& last_observed_key_system() const {
    return last_observed_key_system_;
  }

  // content::WebContentsObserver:
  void DidFinishNavigation(
      content::NavigationHandle* navigation_handle) override;
  void OnDidAddMessageToConsole(
      content::RenderFrameHost* source_frame,
      blink::mojom::ConsoleMessageLevel log_level,
      const std::u16string& message,
      int32_t line_no,
      const std::u16string& source_id,
      const std::optional<std::u16string>& untrusted_stack_trace) override;

 private:
  friend class content::WebContentsUserData<DrmHandoffTabHelper>;

  explicit DrmHandoffTabHelper(content::WebContents* web_contents);

  bool EvaluateAndMaybePrompt(const GURL& url,
                              bool eme_key_system_failed,
                              std::string_view eme_key_system);
  void OnInfoBarDismissed();
  void ResetForNewDocument();

  bool prompted_for_document_ = false;
  bool eme_error_observed_ = false;
  std::string last_observed_key_system_;
  std::vector<std::string> session_dismissed_sites_;
  base::WeakPtr<DrmHandoffInfoBarDelegate> active_infobar_;

  base::WeakPtrFactory<DrmHandoffTabHelper> weak_factory_{this};
  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace boring::drm_handoff

#endif  // COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_TAB_HELPER_H_
