// Copyright 2026 boring. BSD style license.

#include "components/boring/drm_handoff/drm_handoff_tab_helper.h"

#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "base/values.h"
#include "build/build_config.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/drm_handoff/drm_handoff.h"
#include "components/boring/drm_handoff/drm_handoff_infobar.h"
#include "components/prefs/pref_registry_simple.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "url/gurl.h"

namespace boring::drm_handoff {

namespace {

std::string ToLowerAscii(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    if (c >= 'A' && c <= 'Z') {
      out.push_back(static_cast<char>(c - 'A' + 'a'));
    } else {
      out.push_back(c);
    }
  }
  return out;
}

bool ContainsAny(std::string_view haystack,
                 std::initializer_list<std::string_view> needles) {
  for (std::string_view needle : needles) {
    if (haystack.find(needle) != std::string_view::npos) {
      return true;
    }
  }
  return false;
}

// Inspects a renderer warning/error console message for EME / Widevine
// key-system failure diagnostics without needing a Chromium renderer patch.
// Returns the detected proprietary key system or empty string when unrelated
// or ClearKey-only.
std::string DetectProprietaryDrmKeySystemFromConsole(std::string_view message) {
  if (message.size() < 12) {
    return {};
  }
  const std::string lower = ToLowerAscii(message);
  if (lower.find("org.w3.clearkey") != std::string::npos &&
      lower.find("widevine") == std::string::npos &&
      lower.find("playready") == std::string::npos &&
      lower.find("com.apple.fps") == std::string::npos) {
    return {};
  }

  const bool has_failure_context = ContainsAny(
      lower,
      {"requestmediakeysystemaccess", "unsupported", "not supported",
       "keysystem", "key system", "unavailable", "not available", "failed",
       "error", "denied", "missing", "cdm", "drm", "notsupportederror"});
  if (!has_failure_context) {
    return {};
  }

  if (lower.find("com.widevine.alpha") != std::string::npos) {
    return "com.widevine.alpha";
  }
  if (lower.find("com.microsoft.playready") != std::string::npos) {
    return "com.microsoft.playready";
  }
  if (lower.find("com.apple.fps") != std::string::npos) {
    return "com.apple.fps";
  }
  if (lower.find("requestmediakeysystemaccess") != std::string::npos &&
      ContainsAny(lower, {"widevine", "drm", "unsupported key",
                          "key system", "keysystem"})) {
    return "com.widevine.alpha";
  }
  return {};
}

std::vector<std::string> CollectDismissedSites(
    PrefService* prefs,
    const std::vector<std::string>& session_dismissed) {
  std::vector<std::string> combined = session_dismissed;
  if (prefs && prefs->FindPreference(kPrefDismissedSites)) {
    const base::ListValue& stored = prefs->GetList(kPrefDismissedSites);
    for (const base::Value& entry : stored) {
      if (const std::string* site = entry.GetIfString()) {
        AddDismissedSite(*site, &combined);
      }
    }
  }
  return combined;
}

}  // namespace

WEB_CONTENTS_USER_DATA_KEY_IMPL(DrmHandoffTabHelper);

// static
void DrmHandoffTabHelper::RegisterProfilePrefs(PrefRegistrySimple* registry) {
  if (!registry) {
    return;
  }
  registry->RegisterListPref(kPrefDismissedSites);
  registry->RegisterBooleanPref(kPrefNeverAsk, false);
  registry->RegisterBooleanPref(kPrefPromptOnKnownSites, true);
}

// static
void DrmHandoffTabHelper::NotifyEmeKeySystemUnavailable(
    content::WebContents* web_contents,
    std::string_view key_system) {
  if (!web_contents) {
    return;
  }
  if (DrmHandoffTabHelper* helper = FromWebContents(web_contents)) {
    helper->OnEmeKeySystemUnavailable(key_system);
  }
}

DrmHandoffTabHelper::DrmHandoffTabHelper(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<DrmHandoffTabHelper>(*web_contents) {}

DrmHandoffTabHelper::~DrmHandoffTabHelper() = default;

void DrmHandoffTabHelper::OnEmeKeySystemUnavailable(
    std::string_view key_system) {
  if (!key_system.empty() && !IsWidevineOrDrmKeySystem(key_system)) {
    return;
  }
  eme_error_observed_ = true;
  last_observed_key_system_ = std::string(key_system);

  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  EvaluateAndMaybePrompt(contents->GetLastCommittedURL(),
                         /*eme_key_system_failed=*/true, key_system);
}

bool DrmHandoffTabHelper::MaybePromptForCurrentNavigation() {
  content::WebContents* contents = web_contents();
  if (!contents) {
    return false;
  }
  return EvaluateAndMaybePrompt(contents->GetLastCommittedURL(),
                                eme_error_observed_, last_observed_key_system_);
}

void DrmHandoffTabHelper::DismissSitePermanently(const std::string& site_key) {
  const std::string normalized = NormalizeSiteKey(site_key);
  if (normalized.empty()) {
    return;
  }
  AddDismissedSite(normalized, &session_dismissed_sites_);
  active_infobar_.reset();

  content::WebContents* contents = web_contents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  PrefService* prefs = user_prefs::UserPrefs::Get(context);
  if (!prefs || !prefs->FindPreference(kPrefDismissedSites)) {
    return;
  }

  std::vector<std::string> existing;
  const base::ListValue& current_list = prefs->GetList(kPrefDismissedSites);
  for (const base::Value& entry : current_list) {
    if (const std::string* item = entry.GetIfString()) {
      existing.push_back(*item);
    }
  }
  if (!AddDismissedSite(normalized, &existing)) {
    return;
  }

  ScopedListPrefUpdate update(prefs, kPrefDismissedSites);
  update->Append(std::string_view(normalized));
}

void DrmHandoffTabHelper::DidFinishNavigation(
    content::NavigationHandle* navigation_handle) {
  if (!navigation_handle || !navigation_handle->IsInPrimaryMainFrame() ||
      !navigation_handle->HasCommitted()) {
    return;
  }
  if (navigation_handle->IsSameDocument()) {
    return;
  }

  ResetForNewDocument();

  if (navigation_handle->IsErrorPage()) {
    return;
  }
  EvaluateAndMaybePrompt(navigation_handle->GetURL(),
                         /*eme_key_system_failed=*/false,
                         /*eme_key_system=*/std::string_view());
}

void DrmHandoffTabHelper::OnDidAddMessageToConsole(
    content::RenderFrameHost* source_frame,
    blink::mojom::ConsoleMessageLevel log_level,
    const std::u16string& message,
    int32_t /*line_no*/,
    const std::u16string& /*source_id*/,
    const std::optional<std::u16string>& /*untrusted_stack_trace*/) {
  if (log_level != blink::mojom::ConsoleMessageLevel::kWarning &&
      log_level != blink::mojom::ConsoleMessageLevel::kError) {
    return;
  }
  if (prompted_for_document_ || message.empty()) {
    return;
  }
  // Ignore messages from non-primary pages (e.g. prerendering frames), while
  // still observing embedded video-player subframes inside the primary page.
  if (source_frame && web_contents() &&
      source_frame->GetOutermostMainFrame() !=
          web_contents()->GetPrimaryMainFrame()) {
    return;
  }
  const std::string detected =
      DetectProprietaryDrmKeySystemFromConsole(base::UTF16ToUTF8(message));
  if (!detected.empty()) {
    OnEmeKeySystemUnavailable(detected);
  }
}

bool DrmHandoffTabHelper::EvaluateAndMaybePrompt(
    const GURL& url,
    bool eme_key_system_failed,
    std::string_view eme_key_system) {
  if (boring::kDrmPlaybackAvailable || prompted_for_document_ ||
      active_infobar_) {
    return false;
  }

  content::WebContents* contents = web_contents();
  content::BrowserContext* context =
      contents ? contents->GetBrowserContext() : nullptr;
  // Never prompt on incognito / off-the-record profiles.
  if (!context || context->IsOffTheRecord()) {
    return false;
  }

  // Never prompt on error pages or non-HTTPS URLs.
  content::RenderFrameHost* primary_frame = contents->GetPrimaryMainFrame();
  if (!primary_frame || primary_frame->IsErrorDocument()) {
    return false;
  }
  if (!url.is_valid() || !url.SchemeIs("https") || !url.has_host()) {
    return false;
  }

  PrefService* prefs = user_prefs::UserPrefs::Get(context);
  const bool global_never_ask =
      prefs && prefs->FindPreference(kPrefNeverAsk)
          ? prefs->GetBoolean(kPrefNeverAsk)
          : false;
  const bool prompt_on_known_sites =
      prefs && prefs->FindPreference(kPrefPromptOnKnownSites)
          ? prefs->GetBoolean(kPrefPromptOnKnownSites)
          : true;

  PromptPolicyInput input;
  input.url = url.spec();
  input.drm_playback_available = boring::kDrmPlaybackAvailable;
  input.eme_key_system_failed = eme_key_system_failed;
  input.eme_key_system = std::string(eme_key_system);
  input.prompt_on_known_drm_site = prompt_on_known_sites;
  input.global_never_ask = global_never_ask;
  input.dismissed_sites =
      CollectDismissedSites(prefs, session_dismissed_sites_);
  input.is_incognito = context->IsOffTheRecord();
#if BUILDFLAG(IS_WIN)
  input.is_windows = true;
#else
  input.is_windows = false;
#endif

  const HandoffDecision decision = EvaluateHandoffPolicy(input);
  if (!decision.should_prompt || decision.auto_launch_allowed) {
    return false;
  }

  active_infobar_ = DrmHandoffInfoBarDelegate::Show(
      contents, decision,
      base::BindOnce(&DrmHandoffTabHelper::DismissSitePermanently,
                     weak_factory_.GetWeakPtr()),
      base::BindOnce(&DrmHandoffTabHelper::OnInfoBarDismissed,
                     weak_factory_.GetWeakPtr()));
  if (!active_infobar_) {
    return false;
  }

  prompted_for_document_ = true;
  return true;
}

void DrmHandoffTabHelper::OnInfoBarDismissed() {
  active_infobar_.reset();
}

void DrmHandoffTabHelper::ResetForNewDocument() {
  prompted_for_document_ = false;
  eme_error_observed_ = false;
  last_observed_key_system_.clear();
  if (active_infobar_) {
    active_infobar_->Close();
    active_infobar_.reset();
  }
}

}  // namespace boring::drm_handoff
