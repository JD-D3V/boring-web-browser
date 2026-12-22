// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_INFOBAR_H_
#define COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_INFOBAR_H_

#include <string>

#include "base/functional/callback.h"
#include "base/memory/weak_ptr.h"
#include "components/boring/drm_handoff/drm_handoff.h"
#include "components/infobars/core/confirm_infobar_delegate.h"

namespace content {
class WebContents;
}

namespace boring::drm_handoff {

// Calm plain-language infobar copy (no em dashes).
inline constexpr char16_t kDrmInfoBarMessage[] =
    u"This site needs Google Widevine DRM to play protected video.";
inline constexpr char16_t kDrmOpenInEdgeLabel[] = u"Open in Edge";
inline constexpr char16_t kDrmNeverAskSiteLabel[] = u"Don't ask on this site";

// Calm, explicit-consent infobar offering to open the current public HTTPS
// streaming page in Microsoft Edge on Windows.
//
// Security invariants:
//   - Never shown in off-the-record (Incognito/Guest) tabs.
//   - Never shown for non-HTTPS, private-IP, or otherwise unsafe URLs.
//   - Never auto-launches Edge. Launching happens ONLY inside Accept() when
//     the user explicitly clicks "Open in Edge", after re-validating through
//     PrepareExplicitUserLaunch() and calling ShellExecuteExW() with
//     SEE_MASK_FLAG_NO_UI and no shell command concatenation.
class DrmHandoffInfoBarDelegate : public ConfirmInfoBarDelegate {
 public:
  using NeverAskSiteCallback =
      base::OnceCallback<void(const std::string& site_key)>;
  using DismissedCallback = base::OnceClosure;

  // Shows the DRM handoff infobar on `web_contents` when `decision` is
  // eligible and the tab is non-incognito with a valid public HTTPS URL.
  // Returns null if no infobar could be shown (incognito, unsafe URL, missing
  // infobar manager, or duplicate bar already visible).
  static base::WeakPtr<DrmHandoffInfoBarDelegate> Show(
      content::WebContents* web_contents,
      const HandoffDecision& decision,
      NeverAskSiteCallback on_never_ask_site,
      DismissedCallback on_dismissed = DismissedCallback());

  DrmHandoffInfoBarDelegate(const DrmHandoffInfoBarDelegate&) = delete;
  DrmHandoffInfoBarDelegate& operator=(const DrmHandoffInfoBarDelegate&) =
      delete;
  ~DrmHandoffInfoBarDelegate() override;

  // Closes the infobar programmatically without persisting a site dismissal.
  void Close();

  const std::string& target_url() const { return target_url_; }
  const std::string& site_key() const { return site_key_; }

  // infobars::InfoBarDelegate:
  infobars::InfoBarDelegate::InfoBarIdentifier GetIdentifier() const override;
  infobars::InfoBarDelegate::InfobarPriority GetPriority() const override;
  const gfx::VectorIcon& GetVectorIcon() const override;
  bool EqualsDelegate(infobars::InfoBarDelegate* delegate) const override;
  bool ShouldExpire(const NavigationDetails& details) const override;
  bool IsCloseable() const override;
  void InfoBarDismissed() override;

  // ConfirmInfoBarDelegate:
  std::u16string GetMessageText() const override;
  int GetButtons() const override;
  std::u16string GetButtonLabel(InfoBarButton button) const override;
  bool Accept() override;
  bool Cancel() override;

 private:
  DrmHandoffInfoBarDelegate(std::string target_url,
                            std::string site_key,
                            NeverAskSiteCallback on_never_ask_site,
                            DismissedCallback on_dismissed);

  const std::string target_url_;
  const std::string site_key_;
  NeverAskSiteCallback on_never_ask_site_;
  DismissedCallback on_dismissed_;
  bool handled_ = false;
  base::WeakPtrFactory<DrmHandoffInfoBarDelegate> weak_factory_{this};
};

}  // namespace boring::drm_handoff

#endif  // COMPONENTS_BORING_DRM_HANDOFF_DRM_HANDOFF_INFOBAR_H_
