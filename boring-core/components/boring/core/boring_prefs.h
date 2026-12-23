// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CORE_BORING_PREFS_H_
#define COMPONENTS_BORING_CORE_BORING_PREFS_H_

#include <cstddef>
#include <string>
#include <string_view>

class GURL;
class PrefRegistrySimple;
class PrefService;

namespace user_prefs {
class PrefRegistrySyncable;
}

namespace boring {

namespace prefs {

// "Stop screen takeovers": do not let a page lock the screen, keyboard
// or pointer behind fake alerts. On by default. The rules that read it
// come in a later change; for now this is the switch and its pref.
inline constexpr char kStopTakeovers[] = "boring.protection.stop_takeovers";

// "Warn about scam tricks": ask before a download of a remote access tool
// (AnyDesk, TeamViewer and the like) and stop a page from putting a
// command on the clipboard for the person to paste into Windows. On by
// default. See components/boring/guards.
inline constexpr char kWarnScamTricks[] = "boring.protection.warn_scam_tricks";

// "No way past scam warnings": the scam warning page has no "continue
// anyway". Off by default.
inline constexpr char kNoScamBypass[] = "boring.protection.no_scam_bypass";

// Look-alike sites (by eTLD+1) the person chose "Continue anyway" on, so
// the warning does not come back for them. Per profile, never synced and
// never sent anywhere. Not used in private windows.
inline constexpr char kLookalikeAllowedSites[] =
    "boring.protection.lookalike_allowed_sites";

// boring: cui-passport. Sites (keys from GetBlockingSite()) the person
// marked "I know this site" on the Passport. Only changes the chip and the
// Passport's layout; never skips a warning or turns off any blocking. Per
// profile, never synced and never sent anywhere. In a private window the
// marks are read through and new ones stay in memory.
inline constexpr char kPassportKnownSites[] = "boring.passport.known_sites";

// boring: r4 passport-registry. What the registries answered to "Check
// registration date", by site name (components/boring/passport/
// registry_answers.cc). Emptied with history and Forget this session, one
// name by Forget this site. Never written from a private window. Per
// profile, never synced and never sent anywhere.
inline constexpr char kPassportRegistryDates[] =
    "boring.passport.registration_dates";

// boring: cui-earlier. Earlier tabs: a tab not used for a day moves off the
// tab strip into a list kept for 30 days. Off by default, for new and
// existing profiles; while it is off nothing is recorded. Per profile and
// never synced (the list itself is a file in the profile folder).
inline constexpr char kEarlierEnabled[] = "boring.earlier.enabled";

// "Hide sponsored results": hide sponsored results on search pages
// instead of only labeling them. On by default.
inline constexpr char kHideSponsoredResults[] = "boring.hide_sponsored_results";

// Keep the ad and tracker lists current by downloading newer ones.
// On by default: a list that is never replaced stops recognising what
// is being served this month. (No scam list ships in this version, see
// boring_capabilities.h.)
inline constexpr char kListUpdates[] = "boring.list_updates";

// Add a little noise to what pages can read back from canvas drawing,
// text measurement and element sizes, so those readings stop working as
// a fingerprint. Uses ungoogled-chromium's own switches (from Bromite),
// passed to each page's process for this profile. On by default.
inline constexpr char kFingerprintNoise[] = "boring.fingerprint_noise";

// Take known tracking parameters (fbclid, gclid and the rest of Brave's
// list) out of an address when one site sends a person to another.
// On by default.
inline constexpr char kStripTrackingParams[] = "boring.strip_tracking_params";

// Skip tracking redirects and AMP cache pages: a link that goes through
// a known redirector opens the page it leads to instead (Brave's debounce
// rules, plus ours for Facebook, Google and similar). On by default.
inline constexpr char kSkipRedirects[] = "boring.privacy.skip_redirects";

// Sites where the person turned ad, tracker and tab-under blocking off,
// from the toolbar shield. A list of site keys, see GetBlockingSite().
// Per profile and never synced: a site one person trusts on one
// computer is not a choice for their other devices.
inline constexpr char kBlockingOffSites[] = "boring.blocking_off_sites";

// Block cookie banners: hide them with the Easylist Cookie List
// (boring\cookies.txt) and answer the ones we know how to with "reject"
// (components/boring/adblock/cosmetic/cookie_reject.js). On by default.
// Off leaves the cookie list out of use and every banner alone. Per
// profile, and a site with blocking turned off is left alone too.
inline constexpr char kBoringBlockCookieBanners[] =
    "boring.privacy.block_cookie_banners";

// Regional lists to block with as well, by id from
// boring\regional\index.json (see IsValidRegionalListId()). Empty by
// default. Per profile and never synced.
inline constexpr char kBoringRegionalLists[] = "boring.adblock.regional_lists";

// Blocking level: 0 standard, 1 aggressive (extra lists, see
// components/boring/adblock). Standard by default.
inline constexpr char kBoringBlockingLevel[] = "boring.adblock.level";

// The person's own filter rules, as typed on the Protection page, one
// per line. Standard permissions only: never trusted scriptlets.
inline constexpr char kBoringCustomRules[] = "boring.adblock.custom_rules";

// Filter lists added by address: a list of {url, updated, tried, error}.
// The downloaded copies live in the profile folder. Per profile and
// never synced.
inline constexpr char kBoringUserLists[] = "boring.adblock.user_lists";

// Sites (scheme://host) whose tabs are never frozen or put to sleep.
inline constexpr char kBoringNeverSleepSites[] =
    "boring.performance.never_sleep_sites";

// Native messaging hosts (apps on this computer) the person switched on,
// by host name. With no enterprise policy, a host that is not in this
// list is blocked: chrome_messaging_delegate.cc (patch
// native-hosts-check) reads it by this name. Per profile, never synced.
inline constexpr char kNativeHostsAllowed[] = "boring.native_hosts_allowed";

// Set once the list above has been started for the profile, see
// MigrateObsoleteProfilePrefs().
inline constexpr char kNativeHostsDecided[] = "boring.native_hosts_decided";

// "Keep a copy in a folder": the folder the person picked, or empty when
// the row is off. Per profile and never synced. See
// components/boring/folder_copy.
inline constexpr char kBoringFolderCopyDir[] = "boring.folder_copy.dir";

// True once the browser may write into that folder: it had no copy yet,
// or the person loaded it, or chose to save over it. A folder that
// already holds a copy waits, so a new computer does not replace another
// computer's files with its own empty ones.
inline constexpr char kBoringFolderCopyArmed[] = "boring.folder_copy.armed";

// Encrypted bidirectional BYO-folder sync (components/boring/folder_copy/
// folder_sync_service.{h,cc}). Per profile, never synced across devices, and
// never stores any passphrase or key material.
inline constexpr char kBoringFolderSyncEnabled[] =
    "boring.folder_sync.enabled";

// Folder holding boring-sync.vault and boring-sync.vault.bak, or empty when
// encrypted folder sync is off. Per profile and never synced.
inline constexpr char kBoringFolderSyncDir[] = "boring.folder_sync.dir";

// Whether encrypted folder sync runs automatically after edits and on a calm
// interval while unlocked. Turn off to sync only when clicking Sync now.
inline constexpr char kBoringFolderSyncAutoSync[] =
    "boring.folder_sync.auto_sync";

// Non-secret device identifier and last-known status metadata mirrored from
// FolderSyncService for display across restarts. Never holds any passphrase,
// key material, or vault plaintext.
inline constexpr char kBoringFolderSyncDeviceId[] =
    "boring.folder_sync.device_id";
inline constexpr char kBoringFolderSyncLastState[] =
    "boring.folder_sync.last_state";
inline constexpr char kBoringFolderSyncLastStatus[] =
    "boring.folder_sync.last_status";
inline constexpr char kBoringFolderSyncLastSyncTimeMs[] =
    "boring.folder_sync.last_sync_time_ms";

// The Look in Settings, Appearance: the window's palette, "soft_white"
// (the default), "slate" or "dusk". Any other value is Soft white.
// theme_service.cc reads it by this name and repaints when it changes,
// boring_color_mixer.cc holds the palettes (patches/157/cui-colours.patch).
inline constexpr char kAppearanceLook[] = "boring.appearance.look";
inline constexpr char kLookSoftWhite[] = "soft_white";
inline constexpr char kLookSlate[] = "slate";
inline constexpr char kLookDusk[] = "dusk";

// The accent in Settings, Appearance: a colour as "#rrggbb", the indigo
// the compiled design is drawn with by default. Anything that is not
// exactly "#" and six hex digits is the default. theme_service.cc reads
// it by this name and repaints when it changes; boring_color_mixer.cc
// keeps it readable (patches/157/cui-colours.patch).
inline constexpr char kAppearanceAccent[] = "boring.appearance.accent";
inline constexpr char kAccentDefault[] = "#4f46e5";

// Translucent surfaces in Settings, Appearance: Win11 Mica Alt window frame
// and frosted panels and bubbles. On by default; turns off automatically when
// Windows transparency effects are off, high contrast is on, or a custom theme
// is active. Non-syncable.
inline constexpr char kAppearanceGlass[] = "boring.appearance.glass";

// Frosted glass gradient top bar preset in Settings, Appearance: "none"
// (default), "iridescent", "quartz", "sunset", or "custom". Any other value is
// treated as "none". Non-syncable.
inline constexpr char kAppearanceGradient[] = "boring.appearance.gradient";
inline constexpr char kAppearanceGradientDefault[] = "none";

// Comma-separated 2 or 3 "#rrggbb" hex color stops for the "custom" top bar
// gradient preset. Non-syncable.
inline constexpr char kAppearanceGradientColors[] =
    "boring.appearance.gradient_colors";
inline constexpr char kAppearanceGradientColorsDefault[] =
    "#38bdf8,#f472b6,#fbbf24";

// Reading comfort & accessibility preferences (components/boring/accessibility/
// a11y_prefs.{h,cc}). Per profile, non-secret, and never synced.
inline constexpr char kBoringA11yDefaultZoomPct[] =
    "boring.accessibility.default_zoom_pct";
inline constexpr char kBoringA11yMinFontSizePx[] =
    "boring.accessibility.min_font_size_px";
inline constexpr char kBoringA11yAlwaysShowFocusRing[] =
    "boring.accessibility.always_show_focus_ring";
inline constexpr char kBoringA11yForceReducedMotion[] =
    "boring.accessibility.force_reduced_motion";
inline constexpr char kBoringA11yHighLegibilityFont[] =
    "boring.accessibility.high_legibility_font";
inline constexpr char kBoringA11yUnderlineAllLinks[] =
    "boring.accessibility.underline_all_links";

// Local Network Access (LAN / router / localhost) allowlist: normalized
// lowercase hostnames or IP literals allowed to bypass PNA/LNA blocking.
// Per profile and never synced.
inline constexpr char kBoringLnaAllowlist[] = "boring.privacy.lna_allowlist";

// Per-site Fingerprint Shield exceptions: normalized lowercase hostnames
// where fingerprint noise and screen/audio hardening are paused so sites with
// strict CAPTCHAs or Canvas apps keep working without disabling global
// fingerprint protection. Per profile and never synced.
inline constexpr char kBoringFingerprintAllowlist[] =
    "boring.privacy.fingerprint_allowlist";

// Whether to show the calm captive-portal and split-DNS Wi-Fi tip card on
// chrome://boring-protection. Per profile and never synced.
inline constexpr char kBoringDohCaptivePortalBanner[] =
    "boring.privacy.doh_captive_portal_banner";

// Local State pref: opt-in toggle for Chromium's Web App Install APIs
// (disabled by default; takes effect after restart).
inline constexpr char kBoringWebAppInstallApis[] =
    "boring.features.web_app_install_apis";

// Signed uBO scriptlet hot-updates: downloads reviewed, ECDSA-signed scriptlet
// updates separately from daily filter lists. On by default. Per profile and
// never synced.
inline constexpr char kBoringScriptletHotUpdates[] =
    "boring.lists.scriptlet_hot_updates";

// Ephemeral "Forget me when I close this site" storage: when enabled globally,
// clears cookies, DOM storage, and cache shortly after the last tab for a site
// closes unless the site is in kBoringEphemeralKeepSites. Off by default. Per
// profile and never synced.
inline constexpr char kBoringEphemeralGlobal[] =
    "boring.privacy.ephemeral_global";

// Per-site opt-in list (eTLD+1 keys) whose site data is cleared shortly after
// the last tab for that site closes. Per profile and never synced.
inline constexpr char kBoringEphemeralSites[] = "boring.privacy.ephemeral_sites";

// Per-site opt-out list (eTLD+1 keys) kept signed in even when
// kBoringEphemeralGlobal is enabled. Per profile and never synced.
inline constexpr char kBoringEphemeralKeepSites[] =
    "boring.privacy.ephemeral_keep_sites";

// Opt-in self-hosted sync server settings: endpoint URL, enabled switch, and
// non-secret last-known status message. Bearer tokens are stored separately
// encrypted with Windows DPAPI and never written to prefs. Per profile and
// never synced.
inline constexpr char kBoringSelfHostSyncUrl[] = "boring.sync.self_host_url";
inline constexpr char kBoringSelfHostSyncEnabled[] =
    "boring.sync.self_host_enabled";
inline constexpr char kBoringSelfHostSyncLastStatus[] =
    "boring.sync.self_host_last_status";

// Enterprise GPO-controlled toggle allowing or disabling per-container proxy
// overrides on Cookie Containers. Default true (allowed unless corporate
// proxy_config::prefs::kProxy is managed or this pref is locked false).
// Per profile and never synced.
inline constexpr char kBoringContainerProxyAllowed[] =
    "boring.containers.proxy_allowed";

// Local State enterprise GPO-controlled toggle allowing or disabling automatic
// and manual browser update checks and installer launches. Default true.
inline constexpr char kBoringUpdatesEnabled[] = "boring.updates.enabled";

}  // namespace prefs

// Maximum entries stored in each per-site privacy allowlist pref.
inline constexpr size_t kMaxPrivacyAllowlistEntries = 128;

// Chromium WebRTC IP handling policy strings exposed on Protection surfaces.
inline constexpr char kWebRtcPolicyDefaultPublicInterfaceOnly[] =
    "default_public_interface_only";
inline constexpr char kWebRtcPolicyDisableNonProxiedUdp[] =
    "disable_non_proxied_udp";

// True only for the two privacy-preserving WebRTC IP handling policies offered
// by Boring Browser (strictly rejects arbitrary or weaker policy strings).
bool IsValidBoringWebRtcPolicy(std::string_view policy);

// Strictly validates and canonicalizes a hostname (or IP literal when
// `allow_ip_literals` is true) for privacy allowlist prefs. Accepts a bare
// host, host:port, or http(s):// URL and returns the canonical lowercase host
// (IPv6 without brackets, trailing dot stripped), or empty string if invalid.
// Always rejects unspecified addresses (0.0.0.0, ::), cloud metadata IP
// (169.254.169.254), wildcards, credentials, non-HTTP(S) schemes, control
// characters, and oversized hosts.
std::string NormalizePrivacyAllowlistHost(std::string_view raw,
                                          bool allow_ip_literals);

// Normalizes `raw_host` and appends it to the bounded list pref `pref_name`
// (up to `kMaxPrivacyAllowlistEntries`). Returns true if the normalized entry
// is now in the list (including if it was already present); false if invalid,
// missing pref, or the list is full.
bool AddPrivacyAllowlistHost(PrefService* prefs,
                             const char* pref_name,
                             std::string_view raw_host,
                             bool allow_ip_literals,
                             std::string* normalized_out = nullptr);

// Removes `host` (matching exact or normalized form) from the list pref
// `pref_name`. Returns true if an entry was removed.
bool RemovePrivacyAllowlistHost(PrefService* prefs,
                                const char* pref_name,
                                std::string_view host,
                                bool allow_ip_literals);

// True when `host` matches an entry in `pref_name` (exact match, or
// dot-boundary subdomain match for DNS hostnames).
bool IsHostInPrivacyAllowlist(const PrefService* prefs,
                              const char* pref_name,
                              std::string_view host);

void RegisterLocalStatePrefs(PrefRegistrySimple* registry);
void RegisterProfilePrefs(user_prefs::PrefRegistrySyncable* registry);

// Run once for each profile as it loads, from Chromium's
// MigrateObsoleteProfilePrefs(). A profile that had the old all-in-one
// mode on starts with all three switches it covered on, and the old
// pref is cleared either way. A profile that existed before native
// messaging hosts could be switched keeps the hosts registered now, a
// new one starts with none (see kNativeHostsAllowed). The colour state
// the retired Customize colour picker wrote (release 2's Green and Beige,
// any other swatch, grey, device colours) goes back to a new profile's;
// a profile that had Green starts on the green accent if its accent was
// still the default (ledger 61). This runs before ThemeService exists:
// profile_impl.cc CHECKs that it has not been created yet.
void MigrateObsoleteProfilePrefs(PrefService* prefs);

// The key the per site switch is stored under: the registrable domain
// of the page (eTLD+1, counting private registries such as github.io),
// so news.example.co.uk and www.example.co.uk are one site and
// alice.github.io and bob.github.io are two. Scheme and port are
// ignored, so http and https share one answer. An IP address, localhost
// or an intranet name is its own site. Empty for anything that is not
// http or https, where the switch is not offered.
std::string GetBlockingSite(const GURL& url);

// True when blocking is off for the site of `top_frame_url`, the page
// in the tab. Always false with no prefs or no site.
bool IsBlockingOffForSite(const PrefService* prefs, const GURL& top_frame_url);

// Adds `site` (a key from GetBlockingSite()) to the list, or takes it
// off. Does nothing for an empty site, off-the-record callers, read-only pref
// stores, or managed preferences.
void SetBlockingOffForSite(PrefService* prefs,
                           const std::string& site,
                           bool off,
                           bool is_off_the_record = false);

}  // namespace boring

#endif  // COMPONENTS_BORING_CORE_BORING_PREFS_H_
