// Copyright 2026 boring. BSD style license.

#include "components/boring/accessibility/a11y_applier.h"

#include <cmath>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#if !defined(BORING_A11Y_APPLIER_STANDALONE)
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/strings/utf_string_conversions.h"
#include "components/boring/accessibility/accessibility_scripts.h"
#include "components/boring/core/boring_prefs.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/host_zoom_map.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "third_party/blink/public/common/page/page_zoom.h"
#include "url/gurl.h"
#endif  // !defined(BORING_A11Y_APPLIER_STANDALONE)

namespace boring::accessibility {

namespace {

constexpr double kBlinkZoomStepRatio = 1.2;

char ToLowerAscii(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
      return false;
    }
  }
  return true;
}

// Encodes `text` as a safe JavaScript string literal (escaping quotes,
// backslashes, control characters, and U+2028/U+2029/script-tag hazards).
std::string EncodeJsStringLiteral(std::string_view text) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 16);
  out.push_back('"');
  for (unsigned char c : text) {
    switch (c) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      case '<':
        out.append("\\u003c");
        break;
      case '>':
        out.append("\\u003e");
        break;
      default:
        if (c < 0x20u || c == 0x7Fu) {
          out.append("\\u00");
          out.push_back(kHex[(c >> 4) & 0x0Fu]);
          out.push_back(kHex[c & 0x0Fu]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

#if !defined(BORING_A11Y_APPLIER_STANDALONE)

// Matches ISOLATED_WORLD_ID_CHROME_INTERNAL in
// chrome/common/chrome_isolated_world_ids.h without pulling //chrome headers
// into //components. Isolated from page scripts and within
// ISOLATED_WORLD_ID_MAX.
constexpr int32_t kA11yIsolatedWorldId =
    content::ISOLATED_WORLD_ID_CONTENT_END + 3;

constexpr char kProfileObserverUserDataKey[] =
    "boring_a11y_profile_observer";

constexpr const char* kWatchedA11yPrefs[] = {
    boring::prefs::kBoringA11yDefaultZoomPct,
    boring::prefs::kBoringA11yMinFontSizePx,
    boring::prefs::kBoringA11yAlwaysShowFocusRing,
    boring::prefs::kBoringA11yForceReducedMotion,
    boring::prefs::kBoringA11yHighLegibilityFont,
    boring::prefs::kBoringA11yUnderlineAllLinks,
};

PrefService* GetUserPrefsIfInitialized(content::BrowserContext* context) {
  if (!context || !user_prefs::UserPrefs::IsInitialized(context)) {
    return nullptr;
  }
  return user_prefs::UserPrefs::Get(context);
}

#endif  // !defined(BORING_A11Y_APPLIER_STANDALONE)

}  // namespace

bool ShouldApplyA11yToUrl(std::string_view url_spec) {
  if (url_spec.empty() || url_spec.size() > 8192u) {
    return false;
  }
  for (unsigned char c : url_spec) {
    if (c <= 0x20u || c == 0x7Fu) {
      return false;
    }
  }
  const size_t sep = url_spec.find("://");
  if (sep == std::string_view::npos || sep == 0) {
    return false;
  }
  const std::string_view scheme = url_spec.substr(0, sep);
  if (!EqualsIgnoreCaseAscii(scheme, "http") &&
      !EqualsIgnoreCaseAscii(scheme, "https")) {
    return false;
  }
  const std::string_view rest = url_spec.substr(sep + 3);
  if (rest.empty()) {
    return false;
  }
  // Must have a non-empty authority host before any '/', '?', or '#'.
  const size_t auth_end = rest.find_first_of("/?#");
  const std::string_view authority =
      (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
  return !authority.empty() && authority[0] != '.' && authority[0] != ':';
}

bool HasActivePageA11yOverrides(const A11yPrefs& prefs) {
  const A11yPrefs safe = SanitizeA11yPrefs(prefs);
  return safe.always_show_focus_ring || safe.force_reduced_motion ||
         safe.high_legibility_font || safe.underline_all_links ||
         safe.min_font_size_px > 0;
}

double ZoomPctToBlinkZoomLevel(int zoom_pct) {
  const int clamped = ClampZoomPct(zoom_pct);
  if (clamped == kDefaultZoomPct) {
    return 0.0;
  }
  const double factor = static_cast<double>(clamped) / 100.0;
#if defined(BORING_A11Y_APPLIER_STANDALONE)
  return std::log(factor) / std::log(kBlinkZoomStepRatio);
#else
  (void)kBlinkZoomStepRatio;
  return blink::ZoomFactorToZoomLevel(factor);
#endif
}

std::string BuildA11yInjectionScript(const A11yPrefs& prefs,
                                     std::string_view helper_script_js) {
  const A11yPrefs safe = SanitizeA11yPrefs(prefs);
  const std::string css = GenerateA11yStylesheet(safe);
  if (css.empty()) {
    return {};
  }

  std::string script;
  script.reserve(helper_script_js.size() + css.size() + 1024);
  script.append("(function() {\n");
  script.append("  'use strict';\n");
  script.append("  if (typeof document === 'undefined' || !document) {\n");
  script.append("    return;\n");
  script.append("  }\n");

  if (!helper_script_js.empty()) {
    script.append("  if (!globalThis.__boringA11yApi) {\n");
    script.append("    var __boringA11yMod = { exports: {} };\n");
    script.append("    (function(module, exports) {\n");
    script.append(helper_script_js);
    script.append("\n    })(__boringA11yMod, __boringA11yMod.exports);\n");
    script.append("    globalThis.__boringA11yApi = __boringA11yMod.exports;\n");
    script.append("  }\n");
    script.append(
        "  if (!globalThis.__boringA11yController && "
        "globalThis.__boringA11yApi && "
        "typeof globalThis.__boringA11yApi.attachAccessibilityHelper === "
        "'function') {\n");
    script.append(
        "    globalThis.__boringA11yController = "
        "globalThis.__boringA11yApi.attachAccessibilityHelper(document, {});\n");
    script.append("  }\n");
    script.append("  if (globalThis.__boringA11yController && "
                  "typeof globalThis.__boringA11yController.applyStyles === "
                  "'function') {\n");
    script.append("    globalThis.__boringA11yController.applyStyles({\n");
    script.append("      alwaysShowFocusRing: ");
    script.append(safe.always_show_focus_ring ? "true" : "false");
    script.append(",\n      forceReducedMotion: ");
    script.append(safe.force_reduced_motion ? "true" : "false");
    script.append(",\n      underlineAllLinks: ");
    script.append(safe.underline_all_links ? "true" : "false");
    script.append(",\n      highLegibilityFont: ");
    script.append(safe.high_legibility_font ? "true" : "false");
    script.append(",\n      minFontSizePx: ");
    script.append(std::to_string(safe.min_font_size_px));
    script.append("\n    });\n");
    script.append("  }\n");
  }

  script.append("  var cssText = ");
  script.append(EncodeJsStringLiteral(css));
  script.append(";\n");
  script.append(
      "  var styleEl = document.querySelector("
      "'style[data-boring-a11y-style=\"true\"]');\n");
  script.append("  if (!styleEl) {\n");
  script.append(
      "    var mount = document.head || document.documentElement || "
      "document.body;\n");
  script.append("    if (mount && typeof mount.appendChild === 'function') {\n");
  script.append("      styleEl = document.createElement('style');\n");
  script.append("      styleEl.setAttribute('data-boring-a11y-style', 'true');\n");
  script.append("      styleEl.setAttribute('type', 'text/css');\n");
  script.append("      mount.appendChild(styleEl);\n");
  script.append("    }\n");
  script.append("  }\n");
  script.append("  if (styleEl) {\n");
  script.append("    styleEl.textContent = cssText;\n");
  script.append("  }\n");
  script.append("})();\n");
  return script;
}

std::string BuildA11yTeardownScript() {
  return "(function() {\n"
         "  'use strict';\n"
         "  if (globalThis.__boringA11yController && "
         "typeof globalThis.__boringA11yController.detach === 'function') {\n"
         "    globalThis.__boringA11yController.detach();\n"
         "    globalThis.__boringA11yController = null;\n"
         "  }\n"
         "  if (typeof document !== 'undefined' && document && "
         "typeof document.querySelectorAll === 'function') {\n"
         "    var nodes = document.querySelectorAll("
         "'style[data-boring-a11y-style=\"true\"]');\n"
         "    for (var i = 0; i < nodes.length; i++) {\n"
         "      if (nodes[i] && nodes[i].parentNode) {\n"
         "        nodes[i].parentNode.removeChild(nodes[i]);\n"
         "      }\n"
         "    }\n"
         "  }\n"
         "})();\n";
}

#if !defined(BORING_A11Y_APPLIER_STANDALONE)

A11yPrefs ReadA11yPrefsFromService(const PrefService* prefs) {
  A11yPrefs out;
  if (!prefs) {
    return out;
  }
  if (prefs->FindPreference(boring::prefs::kBoringA11yDefaultZoomPct)) {
    out.default_zoom_pct =
        prefs->GetInteger(boring::prefs::kBoringA11yDefaultZoomPct);
  }
  if (prefs->FindPreference(boring::prefs::kBoringA11yMinFontSizePx)) {
    out.min_font_size_px =
        prefs->GetInteger(boring::prefs::kBoringA11yMinFontSizePx);
  }
  if (prefs->FindPreference(boring::prefs::kBoringA11yAlwaysShowFocusRing)) {
    out.always_show_focus_ring =
        prefs->GetBoolean(boring::prefs::kBoringA11yAlwaysShowFocusRing);
  }
  if (prefs->FindPreference(boring::prefs::kBoringA11yForceReducedMotion)) {
    out.force_reduced_motion =
        prefs->GetBoolean(boring::prefs::kBoringA11yForceReducedMotion);
  }
  if (prefs->FindPreference(boring::prefs::kBoringA11yHighLegibilityFont)) {
    out.high_legibility_font =
        prefs->GetBoolean(boring::prefs::kBoringA11yHighLegibilityFont);
  }
  if (prefs->FindPreference(boring::prefs::kBoringA11yUnderlineAllLinks)) {
    out.underline_all_links =
        prefs->GetBoolean(boring::prefs::kBoringA11yUnderlineAllLinks);
  }
  return SanitizeA11yPrefs(std::move(out));
}

// --- A11yProfileObserver ----------------------------------------------------

// static
A11yProfileObserver* A11yProfileObserver::EnsureForBrowserContext(
    content::BrowserContext* context) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  // Never attach to OffTheRecordProfileImpl: ~OffTheRecordProfileImpl()
  // destroys its PrefService before ~SupportsUserData() runs.
  if (!context || context->IsOffTheRecord()) {
    return nullptr;
  }
  if (auto* existing = GetForBrowserContext(context)) {
    return existing;
  }
  auto owned = std::make_unique<A11yProfileObserver>(context);
  A11yProfileObserver* raw = owned.get();
  context->SetUserData(kProfileObserverUserDataKey, std::move(owned));
  return raw;
}

// static
A11yProfileObserver* A11yProfileObserver::GetForBrowserContext(
    content::BrowserContext* context) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!context || context->IsOffTheRecord()) {
    return nullptr;
  }
  return static_cast<A11yProfileObserver*>(
      context->GetUserData(kProfileObserverUserDataKey));
}

A11yProfileObserver::A11yProfileObserver(content::BrowserContext* context)
    : browser_context_(context),
      prefs_((context && !context->IsOffTheRecord())
                 ? GetUserPrefsIfInitialized(context)
                 : nullptr) {
  if (prefs_) {
    pref_registrar_.Init(prefs_);
    for (const char* pref_name : kWatchedA11yPrefs) {
      if (prefs_->FindPreference(pref_name)) {
        pref_registrar_.Add(
            pref_name,
            base::BindRepeating(&A11yProfileObserver::OnA11yPrefChanged,
                                base::Unretained(this)));
      }
    }
  }
  cached_prefs_ = ReadA11yPrefsFromService(prefs_);
  ApplyProfileLevelSettings();
}

A11yProfileObserver::~A11yProfileObserver() {
  pref_registrar_.Reset();
  prefs_ = nullptr;
}

A11yPrefs A11yProfileObserver::CurrentPrefs() const {
  return cached_prefs_;
}

void A11yProfileObserver::ApplyProfileLevelSettings() {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!browser_context_ || !prefs_) {
    return;
  }

  cached_prefs_ = ReadA11yPrefsFromService(prefs_);
  const A11yPrefs& current = cached_prefs_;

  const bool manage_zoom =
      applied_default_zoom_ || current.default_zoom_pct != kDefaultZoomPct ||
      prefs_->HasPrefPath(boring::prefs::kBoringA11yDefaultZoomPct);
  if (manage_zoom) {
    if (content::HostZoomMap* zoom_map =
            content::HostZoomMap::GetDefaultForBrowserContext(
                browser_context_)) {
      const double target_level =
          ZoomPctToBlinkZoomLevel(current.default_zoom_pct);
      if (!blink::ZoomValuesEqual(zoom_map->GetDefaultZoomLevel(),
                                  target_level)) {
        zoom_map->SetDefaultZoomLevel(target_level);
      }
      applied_default_zoom_ = true;
    }
  }

  // Only synchronize Chromium's persistent webkit.webprefs.minimum_font_size
  // pref on regular (non-OTR) profiles so incognito sessions never mutate
  // profile prefs on disk; OTR tabs still get min-font CSS via A11yApplier.
  if (!browser_context_->IsOffTheRecord() &&
      prefs_->FindPreference(kWebKitMinimumFontSizePref)) {
    const bool manage_min_font =
        applied_min_font_size_ || current.min_font_size_px > 0 ||
        prefs_->HasPrefPath(boring::prefs::kBoringA11yMinFontSizePx);
    if (manage_min_font) {
      if (prefs_->GetInteger(kWebKitMinimumFontSizePref) !=
          current.min_font_size_px) {
        prefs_->SetInteger(kWebKitMinimumFontSizePref,
                           current.min_font_size_px);
      }
      applied_min_font_size_ = true;
    }
  }
}

base::CallbackListSubscription A11yProfileObserver::Subscribe(
    base::RepeatingClosure callback) {
  return changed_callbacks_.Add(std::move(callback));
}

void A11yProfileObserver::OnA11yPrefChanged() {
  ApplyProfileLevelSettings();
  changed_callbacks_.Notify();
}

// --- A11yApplier ------------------------------------------------------------

WEB_CONTENTS_USER_DATA_KEY_IMPL(A11yApplier);

// static
void A11yApplier::Attach(content::WebContents* web_contents) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!web_contents) {
    return;
  }
  A11yProfileObserver::EnsureForBrowserContext(
      web_contents->GetBrowserContext());
  CreateForWebContents(web_contents);
}

// static
int32_t A11yApplier::IsolatedWorldId() {
  return kA11yIsolatedWorldId;
}

A11yApplier::A11yApplier(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<A11yApplier>(*web_contents) {
  content::BrowserContext* context = web_contents->GetBrowserContext();
  if (context && context->IsOffTheRecord()) {
    // WebContentsUserData is always destroyed before
    // OffTheRecordProfileImpl::prefs_, so binding an OTR PrefChangeRegistrar
    // here (and resetting it in both WebContentsDestroyed and ~A11yApplier)
    // avoids any dangling PrefService pointer on Incognito window close.
    if (PrefService* prefs = GetUserPrefsIfInitialized(context)) {
      otr_pref_registrar_.Init(prefs);
      for (const char* pref_name : kWatchedA11yPrefs) {
        if (prefs->FindPreference(pref_name)) {
          otr_pref_registrar_.Add(
              pref_name,
              base::BindRepeating(&A11yApplier::OnProfilePrefsChanged,
                                  base::Unretained(this)));
        }
      }
    }
  } else if (A11yProfileObserver* observer =
                 A11yProfileObserver::EnsureForBrowserContext(context)) {
    pref_subscription_ = observer->Subscribe(base::BindRepeating(
        &A11yApplier::OnProfilePrefsChanged, base::Unretained(this)));
  }
  ApplyToPrimaryMainFrame(/*allow_teardown=*/false);
}

A11yApplier::~A11yApplier() {
  pref_subscription_ = {};
  otr_pref_registrar_.Reset();
}

void A11yApplier::DidFinishNavigation(
    content::NavigationHandle* navigation_handle) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!navigation_handle || !navigation_handle->IsInPrimaryMainFrame() ||
      !navigation_handle->HasCommitted() ||
      navigation_handle->IsSameDocument()) {
    return;
  }
  injected_on_current_document_ = false;
  if (navigation_handle->IsErrorPage()) {
    return;
  }
  if (!ShouldApplyA11yToUrl(navigation_handle->GetURL().spec())) {
    return;
  }
  ApplyToPrimaryMainFrame(/*allow_teardown=*/false);
}

void A11yApplier::DOMContentLoaded(
    content::RenderFrameHost* render_frame_host) {
  DCHECK_CURRENTLY_ON(content::BrowserThread::UI);
  if (!render_frame_host || !render_frame_host->IsInPrimaryMainFrame()) {
    return;
  }
  if (injected_on_current_document_) {
    return;
  }
  ApplyToPrimaryMainFrame(/*allow_teardown=*/false);
}

void A11yApplier::WebContentsDestroyed() {
  pref_subscription_ = {};
  otr_pref_registrar_.Reset();
  injected_on_current_document_ = false;
}

void A11yApplier::OnProfilePrefsChanged() {
  ApplyToPrimaryMainFrame(/*allow_teardown=*/true);
}

void A11yApplier::ApplyToPrimaryMainFrame(bool allow_teardown) {
  content::WebContents* contents = web_contents();
  if (!contents) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame || !frame->IsRenderFrameLive() || frame->IsErrorDocument()) {
    return;
  }
  const GURL& url = frame->GetLastCommittedURL();
  if (!url.is_valid() || !ShouldApplyA11yToUrl(url.spec())) {
    return;
  }

  content::BrowserContext* context = contents->GetBrowserContext();
  A11yProfileObserver* observer =
      A11yProfileObserver::GetForBrowserContext(context);
  const A11yPrefs current =
      observer ? observer->CurrentPrefs()
               : ReadA11yPrefsFromService(GetUserPrefsIfInitialized(context));

  if (HasActivePageA11yOverrides(current)) {
    const std::string script = BuildA11yInjectionScript(
        current, boring::kA11yHighContrastHelperScript);
    if (!script.empty()) {
      frame->ExecuteJavaScriptInIsolatedWorld(
          base::UTF8ToUTF16(script), base::NullCallback(),
          kA11yIsolatedWorldId);
      injected_on_current_document_ = true;
    }
    return;
  }

  if (allow_teardown && injected_on_current_document_) {
    frame->ExecuteJavaScriptInIsolatedWorld(
        base::UTF8ToUTF16(BuildA11yTeardownScript()), base::NullCallback(),
        kA11yIsolatedWorldId);
    injected_on_current_document_ = false;
  }
}

#endif  // !defined(BORING_A11Y_APPLIER_STANDALONE)

}  // namespace boring::accessibility
