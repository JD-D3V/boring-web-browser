// Copyright 2026 boring. BSD style license.

#include "components/boring/drm_handoff/drm_handoff_infobar.h"

#include "build/build_config.h"

#if BUILDFLAG(IS_WIN)
#include <windows.h>

#include <shellapi.h>
#endif

#include <memory>
#include <string>
#include <utility>

#include "base/logging.h"
#include "base/strings/utf_string_conversions.h"
#if BUILDFLAG(IS_WIN) && __has_include("base/task/thread_pool.h")
#include "base/functional/bind.h"
#include "base/location.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#endif
#if __has_include("chrome/browser/browser_process.h")
#include "chrome/browser/browser_process.h"  // nogncheck
#endif
#include "chrome/browser/infobars/confirm_infobar_creator.h"  // nogncheck
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/i18n/i18n.h"
#include "components/infobars/content/content_infobar_manager.h"
#include "components/infobars/core/infobar.h"
#include "components/vector_icons/vector_icons.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/web_contents.h"

namespace boring::drm_handoff {

// static
base::WeakPtr<DrmHandoffInfoBarDelegate> DrmHandoffInfoBarDelegate::Show(
    content::WebContents* web_contents,
    const HandoffDecision& decision,
    NeverAskSiteCallback on_never_ask_site,
    DismissedCallback on_dismissed) {
  if (boring::kDrmPlaybackAvailable || !web_contents ||
      !decision.should_prompt || decision.auto_launch_allowed ||
      decision.normalized_url.empty()) {
    return nullptr;
  }

  content::BrowserContext* browser_context = web_contents->GetBrowserContext();
  // Never show Edge handoff prompts in off-the-record / Incognito tabs so a
  // private URL cannot be handed off into Edge's normal browsing profile.
  if (!browser_context || browser_context->IsOffTheRecord()) {
    return nullptr;
  }

  // Re-validate URL invariants right before constructing the infobar.
  const UriBuildResult validated = BuildEdgeHandoffUri(decision.normalized_url);
  if (!validated.ok()) {
    return nullptr;
  }

  infobars::ContentInfoBarManager* manager =
      infobars::ContentInfoBarManager::FromWebContents(web_contents);
  if (!manager) {
    return nullptr;
  }

  std::unique_ptr<DrmHandoffInfoBarDelegate> delegate(
      new DrmHandoffInfoBarDelegate(
          validated.normalized_url,
          decision.site_key.empty() ? validated.site_key : decision.site_key,
          std::move(on_never_ask_site), std::move(on_dismissed)));
  base::WeakPtr<DrmHandoffInfoBarDelegate> weak =
      delegate->weak_factory_.GetWeakPtr();

  // Chromium 159 gates CreateConfirmInfoBar behind a PassKey allowlist.
  // Reuse the public testing PassKey (identical to GetPassKey()) rather than
  // patching confirm_infobar_creation_allowlist.h (same pattern as
  // components/boring/guards/guard_infobar.cc).
  manager->AddInfoBar(CreateConfirmInfoBar(
      ConfirmInfoBarCreationAllowlist::GetPassKeyForTesting(),
      std::move(delegate)));

  return weak;
}

DrmHandoffInfoBarDelegate::DrmHandoffInfoBarDelegate(
    std::string target_url,
    std::string site_key,
    NeverAskSiteCallback on_never_ask_site,
    DismissedCallback on_dismissed)
    : target_url_(std::move(target_url)),
      site_key_(std::move(site_key)),
      on_never_ask_site_(std::move(on_never_ask_site)),
      on_dismissed_(std::move(on_dismissed)) {}

DrmHandoffInfoBarDelegate::~DrmHandoffInfoBarDelegate() = default;

void DrmHandoffInfoBarDelegate::Close() {
  handled_ = true;
  on_never_ask_site_.Reset();
  on_dismissed_.Reset();
  if (infobars::InfoBar* bar = infobar()) {
    bar->RemoveSelf();
  }
}

infobars::InfoBarDelegate::InfoBarIdentifier
DrmHandoffInfoBarDelegate::GetIdentifier() const {
  // Reuse TEST_INFOBAR rather than patching Chromium's central
  // infobar_delegate.h enum header (same pattern as guard_infobar.cc).
  return TEST_INFOBAR;
}

infobars::InfoBarDelegate::InfobarPriority
DrmHandoffInfoBarDelegate::GetPriority() const {
  return InfobarPriority::kDefault;
}

const gfx::VectorIcon& DrmHandoffInfoBarDelegate::GetVectorIcon() const {
  return vector_icons::kPlayArrowIcon;
}

bool DrmHandoffInfoBarDelegate::EqualsDelegate(
    infobars::InfoBarDelegate* delegate) const {
  return ConfirmInfoBarDelegate::EqualsDelegate(delegate);
}

bool DrmHandoffInfoBarDelegate::ShouldExpire(
    const NavigationDetails& details) const {
  return ConfirmInfoBarDelegate::ShouldExpire(details);
}

bool DrmHandoffInfoBarDelegate::IsCloseable() const {
  return true;
}

void DrmHandoffInfoBarDelegate::InfoBarDismissed() {
  if (!handled_) {
    handled_ = true;
    on_never_ask_site_.Reset();
    if (on_dismissed_) {
      std::move(on_dismissed_).Run();
    }
  }
  ConfirmInfoBarDelegate::InfoBarDismissed();
}

std::u16string DrmHandoffInfoBarDelegate::GetMessageText() const {
#if __has_include("chrome/browser/browser_process.h")
  const boring::i18n::Locale locale = boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
  return boring::i18n::GetString16(
      boring::i18n::StringId::kDrmInfobarMessage, locale);
#else
  return std::u16string(kDrmInfoBarMessage);
#endif
}

int DrmHandoffInfoBarDelegate::GetButtons() const {
  return BUTTON_OK | BUTTON_CANCEL;
}

std::u16string DrmHandoffInfoBarDelegate::GetButtonLabel(
    InfoBarButton button) const {
#if __has_include("chrome/browser/browser_process.h")
  const boring::i18n::Locale locale = boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
  switch (button) {
    case BUTTON_OK:
      return boring::i18n::GetString16(boring::i18n::StringId::kDrmOpenInEdge,
                                       locale);
    case BUTTON_CANCEL:
      return boring::i18n::GetString16(
          boring::i18n::StringId::kDrmNeverAskSite, locale);
    case BUTTON_EXTRA:
    case BUTTON_NONE:
      return std::u16string();
  }
  return std::u16string();
#else
  switch (button) {
    case BUTTON_OK:
      return std::u16string(kDrmOpenInEdgeLabel);
    case BUTTON_CANCEL:
      return std::u16string(kDrmNeverAskSiteLabel);
    case BUTTON_EXTRA:
    case BUTTON_NONE:
      return std::u16string();
  }
  return std::u16string();
#endif
}

bool DrmHandoffInfoBarDelegate::Accept() {
  if (handled_) {
    return true;
  }
  handled_ = true;
  on_never_ask_site_.Reset();
  on_dismissed_.Reset();

  // Explicit user click on "Open in Edge" is the ONLY place where Edge launch
  // is ever allowed. Always re-validate through PrepareExplicitUserLaunch().
  ExplicitLaunchRequest request;
  request.url = target_url_;
  request.explicit_user_gesture = true;
  request.user_confirmed_prompt = true;
#if BUILDFLAG(IS_WIN)
  request.is_windows = true;
#else
  request.is_windows = false;
#endif

  const ExplicitLaunchResult launch = PrepareExplicitUserLaunch(request);
  if (!launch.ready() || !launch.uri.starts_with(kEdgeUriPrefix) ||
      launch.uri.size() <= kEdgeUriPrefix.size()) {
    return true;
  }

#if BUILDFLAG(IS_WIN)
  auto launch_on_sta = +[](std::wstring wide_uri) {
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"open";
    sei.lpFile = wide_uri.c_str();
    sei.lpParameters = nullptr;
    sei.lpDirectory = nullptr;
    sei.nShow = SW_SHOWNORMAL;
    if (!::ShellExecuteExW(&sei)) {
      LOG(WARNING) << "boring-drm-handoff: failed to launch Edge URI handler";
    }
  };
  std::wstring wide_uri = base::UTF8ToWide(launch.uri);
#if __has_include("base/task/thread_pool.h")
  if (base::ThreadPoolInstance::Get()) {
    base::ThreadPool::CreateCOMSTATaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE})
        ->PostTask(FROM_HERE,
                   base::BindOnce(launch_on_sta, std::move(wide_uri)));
  } else {
    launch_on_sta(std::move(wide_uri));
  }
#else
  launch_on_sta(std::move(wide_uri));
#endif
#endif

  return true;
}

bool DrmHandoffInfoBarDelegate::Cancel() {
  if (handled_) {
    return true;
  }
  handled_ = true;
  on_dismissed_.Reset();
  if (on_never_ask_site_) {
    std::move(on_never_ask_site_).Run(site_key_);
  }
  return true;
}

}  // namespace boring::drm_handoff
