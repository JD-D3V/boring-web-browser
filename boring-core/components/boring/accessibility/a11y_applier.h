// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_ACCESSIBILITY_A11Y_APPLIER_H_
#define COMPONENTS_BORING_ACCESSIBILITY_A11Y_APPLIER_H_

#include <cstdint>
#include <string>
#include <string_view>

#include "components/boring/accessibility/a11y_prefs.h"

#if !defined(BORING_A11Y_APPLIER_STANDALONE)
#include "base/callback_list.h"
#include "base/memory/raw_ptr.h"
#include "base/supports_user_data.h"
#include "components/prefs/pref_change_registrar.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"

class PrefService;

namespace content {
class BrowserContext;
class NavigationHandle;
class RenderFrameHost;
class WebContents;
}  // namespace content
#endif  // !defined(BORING_A11Y_APPLIER_STANDALONE)

namespace boring::accessibility {

// Chromium's built-in Blink minimum font size pref (chrome/common/pref_names.h)
// referenced by name so components/boring/accessibility stays free of //chrome
// dependencies.
inline constexpr char kWebKitMinimumFontSizePref[] =
    "webkit.webprefs.minimum_font_size";

// Returns true ONLY for standard web documents (http:// and https:// with a
// non-empty host). Strictly returns false for chrome://, chrome-untrusted://,
// devtools://, chrome-extension://, file://, about:, data:, javascript:,
// view-source:, or malformed URLs so internal browser UI is never altered.
bool ShouldApplyA11yToUrl(std::string_view url_spec);

// Returns true when any page-level CSS/keyboard comfort override is enabled.
bool HasActivePageA11yOverrides(const A11yPrefs& prefs);

// Converts a clamped Reading Comfort zoom percentage ([50, 300]) to Chromium's
// logarithmic HostZoomMap zoom level (0.0 at 100%).
double ZoomPctToBlinkZoomLevel(int zoom_pct);

// Builds an isolated-world script that attaches the embedded
// `high_contrast_helper.js` keyboard/focus helper and applies the exact C++
// `GenerateA11yStylesheet(prefs)` rules via `textContent` (zero innerHTML,
// zero remote URLs, zero page-world globals). Returns an empty string when no
// page-level overrides are active.
std::string BuildA11yInjectionScript(const A11yPrefs& prefs,
                                     std::string_view helper_script_js);

// Builds an isolated-world script that cleanly detaches any previously
// attached accessibility helper and removes its dedicated <style> element.
std::string BuildA11yTeardownScript();

#if !defined(BORING_A11Y_APPLIER_STANDALONE)

// Reads and sanitizes the 6 profile `boring.accessibility.*` prefs defensively
// (safe even if a test PrefService did not register them).
A11yPrefs ReadA11yPrefsFromService(const PrefService* prefs);

// Per-BrowserContext observer (regular non-OTR profiles ONLY) that keeps
// Chromium's HostZoomMap default zoom level and
// `webkit.webprefs.minimum_font_size` in sync with `boring.accessibility.*`
// prefs, and broadcasts live changes to all open `A11yApplier` tabs.
//
// Never attached to OffTheRecordProfileImpl because ~OffTheRecordProfileImpl()
// destroys its PrefService before ~SupportsUserData() runs; OTR tabs observe
// pref updates on the per-WebContents `A11yApplier` instead and inherit zoom
// from OffTheRecordProfileImpl::TrackZoomLevelsFromParent().
class A11yProfileObserver : public base::SupportsUserData::Data {
 public:
  static A11yProfileObserver* EnsureForBrowserContext(
      content::BrowserContext* context);
  static A11yProfileObserver* GetForBrowserContext(
      content::BrowserContext* context);

  explicit A11yProfileObserver(content::BrowserContext* context);
  A11yProfileObserver(const A11yProfileObserver&) = delete;
  A11yProfileObserver& operator=(const A11yProfileObserver&) = delete;
  ~A11yProfileObserver() override;

  A11yPrefs CurrentPrefs() const;
  void ApplyProfileLevelSettings();

  base::CallbackListSubscription Subscribe(base::RepeatingClosure callback);

 private:
  void OnA11yPrefChanged();

  const raw_ptr<content::BrowserContext> browser_context_;
  raw_ptr<PrefService> prefs_ = nullptr;
  PrefChangeRegistrar pref_registrar_;
  A11yPrefs cached_prefs_;
  base::RepeatingCallbackList<void()> changed_callbacks_;
  bool applied_default_zoom_ = false;
  bool applied_min_font_size_ = false;
};

// Per-WebContents live applier for Reading Comfort & Accessibility settings.
//
// Responsibilities:
//   - On regular (non-OTR) profiles, ensures `A11yProfileObserver` is active so
//     default zoom (`HostZoomMap`) and `webkit.webprefs.minimum_font_size` take
//     effect immediately at boot and on every live pref update. On OTR tabs,
//     observes `boring.accessibility.*` directly on the per-WebContents
//     `otr_pref_registrar_` so no `SupportsUserData` observer ever outlives
//     `OffTheRecordProfileImpl::prefs_`.
//   - On `DidFinishNavigation` and `DOMContentLoaded` (primary main frame
//     http/https documents only; never `chrome://`, `devtools://`, or error
//     pages), injects `GenerateA11yStylesheet()` and embedded
//     `high_contrast_helper.js` into an isolated world.
//   - Re-applies or tears down styles live across open tabs whenever the user
//     changes Reading Comfort settings, with zero dangling `raw_ptr`s.
class A11yApplier : public content::WebContentsObserver,
                    public content::WebContentsUserData<A11yApplier> {
 public:
  // Attaches `A11yApplier` to `web_contents` and (for regular non-OTR
  // profiles) ensures the profile-level `A11yProfileObserver` is active.
  static void Attach(content::WebContents* web_contents);

  static int32_t IsolatedWorldId();

  A11yApplier(const A11yApplier&) = delete;
  A11yApplier& operator=(const A11yApplier&) = delete;
  ~A11yApplier() override;

  // content::WebContentsObserver:
  void DidFinishNavigation(
      content::NavigationHandle* navigation_handle) override;
  void DOMContentLoaded(content::RenderFrameHost* render_frame_host) override;
  void WebContentsDestroyed() override;

 private:
  friend class content::WebContentsUserData<A11yApplier>;

  explicit A11yApplier(content::WebContents* web_contents);

  void OnProfilePrefsChanged();
  void ApplyToPrimaryMainFrame(bool allow_teardown);

  base::CallbackListSubscription pref_subscription_;
  // Used only on Off-The-Record WebContents (whose lifetime always ends before
  // OffTheRecordProfileImpl::prefs_ is destroyed). Always reset in both
  // WebContentsDestroyed() and ~A11yApplier().
  PrefChangeRegistrar otr_pref_registrar_;
  bool injected_on_current_document_ = false;

  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

#endif  // !defined(BORING_A11Y_APPLIER_STANDALONE)

}  // namespace boring::accessibility

#endif  // COMPONENTS_BORING_ACCESSIBILITY_A11Y_APPLIER_H_
