// Copyright 2026 boring. BSD style license.

#include "components/boring/newtab/newtab_ui.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/command_line.h"
#include "base/containers/span.h"
#include "base/functional/bind.h"
#include "base/memory/ref_counted_memory.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/escape.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/cancelable_task_tracker.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "components/boring/accounts/accounts_store.h"
#include "components/boring/adblock/adblock_service.h"
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/newtab/newtab_wallpapers.h"
#include "components/boring/newtab/search_engine_menu.h"
#include "components/boring/passport/passport_test.h"   // cui-passport
#include "components/boring/passport/passport_words.h"  // cui-passport
#include "components/boring/scam/scam_service.h"
#include "components/boring/search/search_engines.h"
#include "components/pref_registry/pref_registry_syncable.h"
#include "components/prefs/pref_change_registrar.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/page_navigator.h"
#include "content/public/browser/url_data_source.h"
#include "content/public/browser/visibility.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/referrer.h"
#include "content/public/common/url_constants.h"
#include "services/network/public/mojom/content_security_policy.mojom.h"
#include "ui/base/page_transition_types.h"
#include "ui/base/window_open_disposition.h"
#include "url/gurl.h"

namespace boring {

namespace {

// Enough to be useful, few enough that the page stays calm.
constexpr size_t kMaxShortcuts = 8;
constexpr size_t kMaxTitleLength = 40;
// "Pick up where you left off" shows this many pages, as drawn.
constexpr size_t kMaxRecentPages = 3;
constexpr size_t kMaxHistoryFetch = 48;
constexpr size_t kMaxAutoSiteCandidates = 16;
constexpr size_t kMaxRecentTitleLength = 200;

// The two shortcuts a fresh profile starts with. They are written once,
// the first time this page loads on a profile that has never had a
// shortcut list, see kNewTabDefaultsSeededPref below. "Reading" points at
// our own settings page; "Wikipedia" is a plain, useful web address.
constexpr char kNewTabDefaultsSeededPref[] = "boring.newtab.defaults_seeded";
constexpr char kDefaultReadingTitle[] = "Reading";
constexpr char kDefaultReadingUrl[] = "chrome://settings/reading";
constexpr char kDefaultWikipediaTitle[] = "Wikipedia";
constexpr char kDefaultWikipediaUrl[] = "https://www.wikipedia.org/";

// Default search provider prefs mirrored by Chromium whenever the default
// search engine changes. Used as a fallback before TemplateURLService loads
// and observed so the search placeholder stays in sync live.
constexpr const char* kSearchEnginePrefs[] = {
    "default_search_provider_data.template_url_data",
    "default_search_provider_data.mirrored_template_url_data",
};
constexpr char kDefaultSearchName[] = "DuckDuckGo";
constexpr char kDefaultSearchTemplate[] =
    "https://duckduckgo.com/?q={searchTerms}";
constexpr char kAiModeSearchPrefix[] =
    "https://www.google.com/search?udm=50&q=";
constexpr char kGeminiAppUrl[] = "https://gemini.google.com/app";

constexpr char kPage[] = R"PAGE(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title data-i18n="newtab.title">New tab</title>
<link rel="icon" type="image/svg+xml" href="brand.svg">
<link rel="stylesheet" href="chrome://theme/colors.css?sets=ui,chrome">
<style>
  /* The colours are the window's own (chrome://theme/colors.css), so the
     page follows the Look and the accent the person chose. The TOKENS
     rows of the compiled design, light and dark, are the fallbacks. */
  :root { color-scheme: light dark;
    --page: var(--color-new-tab-page-background, light-dark(#f8f7f4, #151514));
    --paper: var(--color-dialog-background, light-dark(#ffffff, #20201e));
    --surface: var(--color-toolbar, light-dark(#ffffff, #1c1c1a));
    --field: var(--color-location-bar-background, light-dark(#f4f3ef, #121211));
    --hover: light-dark(#ebe9e4, #333330);
    --line: var(--color-toolbar-separator, light-dark(#e2dfd9, #2d2d2a));
    --edge: var(--color-boring-edge, light-dark(#8a867d, #77756d));
    --ink: var(--color-toolbar-text, light-dark(#1f1e1c, #ecebe7));
    /* Not the inactive icon's colour, which is the same in our windows but a
       disabled grey in private ones. */
    --ink2: var(--color-omnibox-text-dimmed, light-dark(#5d5a54, #a9a79f));
    --ok: light-dark(#1a7f55, #4cc38a);
    --bad: light-dark(#a3271c, #ff9a8f);
    --bad-tint: light-dark(#fbe6e3, #3b1c1a);
    --solid: light-dark(#1a1c22, #e8e9ed);
    --solid-ink: light-dark(#ffffff, #14151a);
    --accent: var(--color-sys-primary, light-dark(#4f46e5, #9b98ff));
    --glass-mesh:
      radial-gradient(ellipse 68% 56% at 14% 8%,
        color-mix(in srgb, var(--accent) 20%, transparent) 0%,
        color-mix(in srgb, var(--accent) 7%, transparent) 46%,
        transparent 74%),
      radial-gradient(ellipse 60% 52% at 86% 14%,
        var(--boring-glass-mesh-a, rgba(125, 182, 248, 0.22)) 0%,
        color-mix(in srgb, var(--boring-glass-mesh-a, rgba(125, 182, 248, 0.22)) 38%, transparent) 46%,
        transparent 72%),
      radial-gradient(ellipse 56% 48% at 52% 46%,
        var(--boring-glass-mesh-b, rgba(192, 174, 246, 0.20)) 0%,
        color-mix(in srgb, var(--boring-glass-mesh-b, rgba(192, 174, 246, 0.20)) 42%, transparent) 48%,
        transparent 74%),
      radial-gradient(ellipse 68% 48% at 62% 96%,
        color-mix(in srgb, var(--accent) 17%, transparent) 0%,
        transparent 66%);
    --card-bg: light-dark(rgba(255, 255, 255, 0.90), rgba(20, 22, 30, 0.82));
    --card-bg-hover: light-dark(rgba(255, 255, 255, 0.97), rgba(28, 31, 42, 0.90));
    --pill-bg: light-dark(rgba(255, 255, 255, 0.92), rgba(20, 22, 30, 0.82));
    --dock-bg: light-dark(rgba(255, 255, 255, 0.84), rgba(18, 20, 28, 0.74));
    --dock-blur: blur(26px) saturate(1.45);
    --card-ink: light-dark(#1a1c22, #f2f3f7);
    --card-ink2: light-dark(#525663, #aeb3c2);
    --card-blur: blur(22px) saturate(1.4);
    --card-specular: light-dark(rgba(255, 255, 255, 0.82), rgba(255, 255, 255, 0.16));
    --card-outer-ring: light-dark(rgba(16, 24, 40, 0.10), rgba(0, 0, 0, 0.44));
    --card-shadow: light-dark(
        0 8px 26px -8px rgba(10, 16, 30, 0.24),
        0 10px 30px -8px rgba(0, 0, 0, 0.54));
    --card-hover-row: light-dark(rgba(16, 24, 40, 0.05), rgba(255, 255, 255, 0.08));
    --hero-ink: #ffffff;
    --hero-shadow: 0 2px 14px rgba(0, 0, 0, 0.52);
    --caption-ink: #ffffff;
    --caption-shadow: 0 1px 10px rgba(0, 0, 0, 0.65);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --glass-mesh:
        radial-gradient(ellipse 68% 56% at 14% 8%,
          color-mix(in srgb, var(--accent) 30%, transparent) 0%,
          color-mix(in srgb, var(--accent) 12%, transparent) 46%,
          transparent 74%),
        radial-gradient(ellipse 60% 52% at 86% 14%,
          var(--boring-glass-mesh-a, rgba(96, 156, 248, 0.26)) 0%,
          color-mix(in srgb, var(--boring-glass-mesh-a, rgba(96, 156, 248, 0.26)) 38%, transparent) 46%,
          transparent 72%),
        radial-gradient(ellipse 56% 48% at 52% 46%,
          var(--boring-glass-mesh-b, rgba(154, 134, 238, 0.24)) 0%,
          color-mix(in srgb, var(--boring-glass-mesh-b, rgba(154, 134, 238, 0.24)) 38%, transparent) 48%,
          transparent 74%),
        radial-gradient(ellipse 68% 48% at 62% 96%,
          color-mix(in srgb, var(--accent) 22%, transparent) 0%,
          transparent 66%);
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: flex; flex-direction: column;
         align-items: center; background-color: var(--page);
         background-image: var(--glass-mesh); background-attachment: fixed;
         color: var(--ink); font: 13px/1.4 system-ui, "Segoe UI", sans-serif;
         overflow-x: hidden; }
  /* Always wins over any author display rule, no matter its specificity,
     so a form or popover given the hidden attribute is always hidden. */
  [hidden] { display: none !important; }
  .sr-only { position: absolute; width: 1px; height: 1px; padding: 0;
             margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0);
             white-space: nowrap; border: 0; }
  button { font: inherit; color: inherit; border: 0; background: none;
           padding: 0; cursor: pointer; text-align: start; }

  /* Full-bleed offline wallpaper layer + atmospheric contrast scrim. */
  .wallpaper, .scrim { position: fixed; inset: 0; pointer-events: none; z-index: 0; }
  .wallpaper { background-image: url("wallpapers/twilight-forest.webp");
               background-size: cover; background-position: center;
               background-repeat: no-repeat;
               transition: opacity 200ms ease-out; }
  body[data-wallpaper="studio-frost"] .wallpaper,
  body[data-wallpaper="studio-frost"] .scrim { display: none; }
  body[data-backdrop-tone="dark"] {
    --hero-ink: #ffffff;
    --hero-shadow: 0 2px 14px rgba(0, 0, 0, 0.52);
    --caption-ink: #ffffff;
    --caption-shadow: 0 1px 10px rgba(0, 0, 0, 0.65);
  }
  body[data-backdrop-tone="dark"] .scrim {
    background: linear-gradient(180deg,
        rgba(8, 12, 20, 0.22) 0%,
        rgba(8, 12, 20, 0.12) 42%,
        rgba(8, 12, 20, 0.42) 100%);
  }
  body[data-backdrop-tone="light"] {
    --hero-ink: #181a20;
    --hero-shadow: 0 1px 10px rgba(255, 255, 255, 0.7);
    --caption-ink: #181a20;
    --caption-shadow: 0 1px 10px rgba(255, 255, 255, 0.85),
                      0 0 4px rgba(255, 255, 255, 0.75);
  }
  body[data-backdrop-tone="light"] .scrim {
    background: linear-gradient(180deg,
        rgba(255, 255, 255, 0.20) 0%,
        rgba(255, 255, 255, 0.05) 45%,
        rgba(16, 24, 40, 0.14) 100%);
  }
  body[data-backdrop-tone="theme"] {
    --hero-ink: var(--ink);
    --hero-shadow: none;
    --caption-ink: var(--ink);
    --caption-shadow: none;
  }
  body[data-backdrop-tone="theme"] .scrim { display: none; }

  /* The account chips (Accounts, below). One row is 56px: 11 above
     and below a 34px chip. Chips that do not fit start another row. */
  .top { align-self: stretch; min-height: 56px; flex: none; display: flex;
         flex-wrap: wrap; align-items: center; justify-content: flex-end;
         gap: 6px; padding: 11px 20px; position: relative; z-index: 2; }
  /* boring: Accounts. A chip per account, then Add account. */
  .chip { height: 34px; display: flex; align-items: center; gap: 9px;
          padding: 0 12px 0 5px; border-radius: 17px; flex: none;
          max-width: 100%;
          background-color: var(--pill-bg);
          backdrop-filter: var(--card-blur);
          box-shadow: inset 0 1px 0 var(--card-specular),
                      0 0 0 1px var(--card-outer-ring),
                      0 4px 14px -4px rgba(0, 0, 0, 0.22);
          color: var(--card-ink); text-decoration: none; white-space: nowrap;
          transition: background-color 150ms ease-out,
                      transform 120ms ease-out; }
  .chip:active { transform: scale(0.98); }
  @media (hover: hover) { .chip:hover { background-color: var(--card-bg-hover); } }
  .chip-mark { width: 24px; height: 24px; flex: none; display: grid;
               place-items: center; border-radius: 12px; font-size: 12px;
               font-weight: 600; color: var(--solid-ink); }
  /* Only a chip wider than the page is cut: first the name, then the
     company or address. */
  .chip .name { font-weight: 500; max-width: 160px; flex-shrink: 99;
                overflow: hidden; text-overflow: ellipsis; }
  .chip .provider { color: var(--card-ink2); overflow: hidden;
                    text-overflow: ellipsis; }
  .chip.add { gap: 6px; padding: 0 13px; color: var(--card-ink); }
  /* boring: end Accounts. */

  /* Upper-center hero column: keeps the scenic wallpaper open below. */
  .home { width: 560px; max-width: calc(100% - 40px);
          margin-top: clamp(24px, 10vh, 96px);
          display: flex; flex-direction: column; align-items: center;
          gap: 18px; position: relative; z-index: 2; }

  /* Hero brand mark + editorial Instrument Serif wordmark. */
  .brand-head { display: flex; align-items: center; justify-content: center;
                gap: 12px; margin-bottom: 2px; user-select: none; }
  .brand-mark { width: 34px; height: 34px; flex: none; display: block;
                border-radius: 9px;
                filter: drop-shadow(0 4px 12px rgba(0, 0, 0, 0.26)); }
  .brand-wordmark { font-family: var(--boring-font-display, 'Boring Display',
                      'Sitka Display', Georgia, serif);
                    font-size: 48px; font-weight: 400; letter-spacing: -0.02em;
                    line-height: 1.05; color: var(--hero-ink);
                    text-shadow: var(--hero-shadow); }

  /* Hero centered frosted pill search bar. */
  .search-bar { width: 100%; max-width: 560px; height: 48px;
                border-radius: 999px; display: flex; align-items: center;
                gap: 10px; padding: 0 8px 0 18px;
                background-color: var(--pill-bg);
                backdrop-filter: var(--card-blur);
                box-shadow: inset 0 1px 0 var(--card-specular),
                            0 0 0 1px var(--card-outer-ring),
                            var(--card-shadow);
                transition: box-shadow 150ms ease-out,
                            background-color 150ms ease-out; }
  .search-bar:focus-within {
    background-color: var(--card-bg-hover);
    box-shadow: 0 0 0 2px var(--accent), var(--card-shadow);
  }
  .search-icon { width: 20px; height: 20px; flex: none; display: inline-flex;
                 align-items: center; justify-content: center;
                 color: var(--card-ink2); }
  .search-icon svg { display: block; }
  .search-input { flex: 1; min-width: 0; height: 100%; border: 0;
                  background: transparent; color: var(--card-ink);
                  font: 14.5px/1.3 system-ui, "Segoe UI", sans-serif;
                  outline: none; }
  .search-input:focus,
  .search-input:focus-visible { outline: none; }
  .search-input::placeholder { color: var(--card-ink2); opacity: 1; }
  .ask-ai-pill { height: 32px; flex: none; padding: 0 13px;
                 border-radius: 999px; display: inline-flex;
                 align-items: center; gap: 6px; text-decoration: none;
                 white-space: nowrap; font-size: 12.5px; font-weight: 600;
                 color: var(--color-link-foreground, var(--accent));
                 background: light-dark(
                     color-mix(in srgb, var(--accent) 12%, transparent),
                     color-mix(in srgb, var(--accent) 18%, transparent));
                 box-shadow: inset 0 0 0 1px
                             light-dark(
                                 color-mix(in srgb, var(--accent) 26%, transparent),
                                 color-mix(in srgb, var(--accent) 34%, transparent));
                 transition: background-color 150ms ease-out,
                             transform 120ms ease-out; }
  .ask-ai-pill svg { flex: none; }
  .ask-ai-pill:active { transform: scale(0.97); }
  @media (hover: hover) {
    .ask-ai-pill:hover {
      background: light-dark(
          color-mix(in srgb, var(--accent) 18%, transparent),
          color-mix(in srgb, var(--accent) 26%, transparent));
    }
  }

  /* Floating bottom frosted glass dock: slim capsule matching search-bar height,
     stretched generously across the bottom of the viewport. */
  .ntp-dock { position: fixed; left: 50%; bottom: 24px;
              transform: translateX(-50%); z-index: 20;
              min-width: min(700px, calc(100vw - 40px));
              max-width: calc(100vw - 32px);
              display: inline-flex; align-items: center;
              justify-content: space-between; gap: 16px;
              padding: 6px 26px 5px; border-radius: 28px;
              background-color: var(--dock-bg);
              backdrop-filter: var(--dock-blur);
              box-shadow: inset 0 1px 0 var(--card-specular),
                          0 0 0 1px var(--card-outer-ring),
                          0 12px 32px -10px rgba(0, 0, 0, 0.30);
              color: var(--card-ink); }
  .dock-pinned { flex: 1; display: flex; align-items: center;
                 justify-content: space-evenly; min-width: 0; }
  .shortcuts { flex: 1; display: flex; flex-wrap: nowrap; align-items: flex-start;
               justify-content: space-evenly; gap: 10px;
               margin: 0; padding: 0; list-style: none; }
  .shortcuts li { position: relative; width: 82px; flex: none; }
  @keyframes tile-in { from { opacity: 0; transform: translateY(4px); } }
  @keyframes tile-fade { from { opacity: 0; } }
  .shortcuts.appear li { animation: tile-in 220ms ease-out both;
                         animation-delay: calc(var(--i, 0) * 28ms); }
  .shortcut { position: relative; width: 82px; display: flex;
              flex-direction: column; align-items: center; gap: 3px;
              border-radius: 10px; text-decoration: none;
              color: var(--card-ink);
              transition: transform 150ms ease-out; }
  .shortcut:active { transform: scale(0.95); }
  .shortcut-mark { width: 28px; height: 28px; flex: none; display: grid;
                   place-items: center; border-radius: 8px;
                   background-color: light-dark(
                       rgba(16, 24, 40, 0.06),
                       rgba(255, 255, 255, 0.09));
                   box-shadow: inset 0 0 0 1px light-dark(
                       rgba(16, 24, 40, 0.09),
                       rgba(255, 255, 255, 0.14));
                   color: var(--card-ink); font-size: 13px; font-weight: 600;
                   transition: background-color 150ms ease-out,
                               transform 150ms ease-out,
                               box-shadow 150ms ease-out; }
  .shortcut-mark.tinted { background-color: var(--mark-bg);
                          color: var(--mark-fg); }
  .shortcut-mark.has-favicon {
    background-color: light-dark(
        rgba(255, 255, 255, 0.90),
        rgba(255, 255, 255, 0.94));
    box-shadow: inset 0 0 0 1px light-dark(
        rgba(16, 24, 40, 0.08),
        rgba(255, 255, 255, 0.28)),
        0 1px 4px rgba(0, 0, 0, 0.14);
  }
  .shortcut-mark .site-favicon { width: 18px; height: 18px; border-radius: 4px;
                                 object-fit: contain; display: block; }
  .shortcut-mark .site-svg { width: 16px; height: 16px; display: block; }
  .dock-label,
  .shortcut .name { display: block; width: 100%; max-width: 82px;
                    text-align: center; font-size: 10.5px; font-weight: 500;
                    line-height: 1.2; color: var(--card-ink); opacity: 0.88;
                    white-space: nowrap; overflow: hidden;
                    text-overflow: ellipsis; }
  @media (hover: hover) {
    .shortcut:hover .shortcut-mark {
      background-color: light-dark(
          rgba(16, 24, 40, 0.12),
          rgba(255, 255, 255, 0.18));
      transform: translateY(-2px) scale(1.04);
      box-shadow: inset 0 0 0 1px light-dark(
          rgba(16, 24, 40, 0.14),
          rgba(255, 255, 255, 0.26)),
          0 4px 10px -2px rgba(0, 0, 0, 0.24);
    }
    .shortcut:hover .shortcut-mark.has-favicon {
      background-color: #ffffff;
    }
    .shortcut:hover .name { opacity: 1; }
  }
  .shortcut.add .shortcut-mark { color: var(--card-ink); }
  /* Subtle hover edit & remove actions on dock shortcut badges (solid opaque). */
  .tile-action { position: absolute; top: -6px; width: 16px; height: 16px;
                 border-radius: 8px; display: grid; place-items: center;
                 background-color: var(--surface); color: var(--ink2);
                 box-shadow: 0 0 0 1px var(--line),
                             0 2px 5px rgba(0, 0, 0, 0.24);
                 opacity: 0; pointer-events: none; z-index: 3;
                 transition: opacity 130ms ease-out, color 130ms ease-out,
                             transform 120ms ease-out; }
  .tile-action.edit-tile { left: 16px; }
  .tile-action.remove { right: 16px; }
  .shortcuts li:hover .tile-action,
  .shortcuts li:focus-within .tile-action { opacity: 1; pointer-events: auto; }
  .tile-action:active { transform: scale(0.92); }
  @media (hover: hover) {
    .tile-action:hover { color: var(--ink); }
    .tile-action.remove:hover { color: var(--bad); }
  }
  @media (hover: none) {
    .tile-action { opacity: 0.9; pointer-events: auto; }
  }

  .dock-divider { width: 1px; height: 28px; flex: none;
                  background-color: color-mix(in srgb, currentColor 16%, transparent); }

  /* Uniform slim icon + label dock buttons (Recent & Backdrop) aligned with site icons. */
  .dock-pill,
  .customize-btn { width: 72px; flex: none; display: inline-flex;
                   flex-direction: column; align-items: center; gap: 3px;
                   border-radius: 10px; color: var(--card-ink);
                   background: transparent;
                   transition: transform 150ms ease-out; }
  .dock-pill:active,
  .customize-btn:active { transform: scale(0.95); }
  .dock-icon-box { position: relative; width: 28px; height: 28px; flex: none;
                   border-radius: 8px; display: grid; place-items: center;
                   background-color: light-dark(
                       rgba(16, 24, 40, 0.06),
                       rgba(255, 255, 255, 0.09));
                   box-shadow: inset 0 0 0 1px light-dark(
                       rgba(16, 24, 40, 0.09),
                       rgba(255, 255, 255, 0.14));
                   color: var(--card-ink);
                   transition: background-color 150ms ease-out,
                               transform 150ms ease-out,
                               box-shadow 150ms ease-out; }
  .dock-icon-box svg { flex: none; color: currentColor; }
  .dock-pill[aria-expanded="true"] .dock-icon-box,
  .customize-btn[aria-expanded="true"] .dock-icon-box {
    background-color: light-dark(
        rgba(16, 24, 40, 0.14),
        rgba(255, 255, 255, 0.19));
    box-shadow: inset 0 0 0 1px var(--accent);
  }
  @media (hover: hover) {
    .dock-pill:hover .dock-icon-box,
    .customize-btn:hover .dock-icon-box {
      background-color: light-dark(
          rgba(16, 24, 40, 0.12),
          rgba(255, 255, 255, 0.18));
      transform: translateY(-2px) scale(1.04);
      box-shadow: inset 0 0 0 1px light-dark(
          rgba(16, 24, 40, 0.14),
          rgba(255, 255, 255, 0.26)),
          0 4px 10px -2px rgba(0, 0, 0, 0.24);
    }
    .dock-pill:hover .dock-label,
    .customize-btn:hover .dock-label { opacity: 1; }
  }
  .recent-count { position: absolute; top: -5px; right: -6px;
                  min-width: 15px; height: 15px; padding: 0 4px;
                  border-radius: 999px; display: inline-grid;
                  place-items: center; font-size: 9.5px; font-weight: 700;
                  color: var(--solid-ink);
                  background-color: var(--accent);
                  box-shadow: 0 1px 4px rgba(0, 0, 0, 0.28); }

  /* Alert-only Protection tile (hidden while healthy since toolbar shows Protected). */
  .dock-protection { height: 32px; flex: none; padding: 0 12px;
                     border-radius: 999px; display: inline-flex;
                     align-items: center; gap: 6px; text-decoration: none;
                     font-size: 12px; font-weight: 600; white-space: nowrap;
                     color: var(--bad); background-color: var(--bad-tint);
                     box-shadow: inset 0 0 0 1px
                         color-mix(in srgb, var(--bad) 34%, transparent);
                     transition: background-color 150ms ease-out,
                                 transform 120ms ease-out; }
  .dock-protection svg { flex: none; color: currentColor; }
  .dock-protection:active { transform: scale(0.97); }

  /* 100% solid opaque Recent popover anchored above the dock. */
  .recent-panel { position: fixed; left: 50%; bottom: 92px;
                  transform: translateX(-50%); z-index: 30;
                  width: 420px; max-width: calc(100vw - 24px);
                  padding: 14px 16px 10px; border-radius: 18px;
                  background-color: var(--color-bubble-background, var(--paper));
                  color: var(--ink);
                  border: 1px solid var(--color-bubble-border, var(--line));
                  box-shadow: 0 14px 36px rgba(0, 0, 0, 0.22);
                  display: flex; flex-direction: column; gap: 8px; }
  .recent-panel:focus,
  .recent-panel:focus-visible { outline: none; }
  .recent-list { margin: 0 -16px; padding: 0; list-style: none; }
  .recent-list li + li { box-shadow: inset 0 1px 0
                             color-mix(in srgb, var(--line) 72%, transparent); }
  .recent-row { height: 42px; display: flex; align-items: center; gap: 11px;
                padding: 0 16px; text-decoration: none; color: var(--ink); }
  @media (hover: hover) {
    .recent-row:hover { background-color: var(--color-menu-item-background-highlighted, var(--hover)); }
  }
  .recent-mark { width: 26px; height: 26px; flex: none; border-radius: 7px;
                 display: grid; place-items: center; font-size: 11.5px;
                 font-weight: 600;
                 background-color: var(--color-bubble-footer-background, var(--field));
                 color: var(--ink); }
  .recent-mark.tinted { background-color: var(--mark-bg);
                        color: var(--mark-fg); }
  .recent-mark.has-favicon { background-color: rgba(255, 255, 255, 0.92);
                             box-shadow: inset 0 0 0 1px rgba(16, 24, 40, 0.08); }
  .recent-mark .site-favicon { width: 20px; height: 20px; border-radius: 5px;
                               object-fit: contain; display: block; }
  .recent-mark .site-svg { width: 16px; height: 16px; display: block; }
  .recent-row .title { flex: 1; min-width: 0; overflow: hidden;
                       text-overflow: ellipsis; white-space: nowrap;
                       font-weight: 500; }
  /* The host is never hidden or cut: the page's own title gives way first. */
  .recent-row .site { flex: none; color: var(--ink2); white-space: nowrap;
                      font-size: 12px; }
  .recent-row .when { width: 66px; flex: none; text-align: end;
                      font-size: 12px; color: var(--ink2); }

  /* 100% solid opaque Customize popover anchored above the dock. */
  .customize-panel { position: fixed; left: 50%; bottom: 92px;
                     transform: translateX(-50%); z-index: 30;
                     width: 304px; max-width: calc(100vw - 24px);
                     padding: 16px; border-radius: 18px;
                     background-color: var(--color-bubble-background, var(--paper));
                     color: var(--ink);
                     border: 1px solid var(--color-bubble-border, var(--line));
                     box-shadow: 0 14px 36px rgba(0, 0, 0, 0.22);
                     display: flex; flex-direction: column; gap: 12px; }
  .customize-panel:focus,
  .customize-panel:focus-visible { outline: none; }
  .panel-head { display: flex; align-items: center;
                justify-content: space-between; }
  .panel-title { margin: 0; font-size: 14px; font-weight: 600;
                 color: var(--ink); }
  .panel-close { width: 28px; height: 28px; border-radius: 999px; display: grid;
                 place-items: center; color: var(--ink2); }
  @media (hover: hover) {
    .panel-close:hover { background-color: var(--color-menu-item-background-highlighted, var(--hover));
                         color: var(--ink); }
  }
  .wp-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr));
             gap: 10px; }
  .wp-option { display: flex; flex-direction: column; gap: 5px; padding: 4px;
               border-radius: 14px; text-align: start;
               background-color: transparent;
               transition: background-color 130ms ease-out; }
  @media (hover: hover) {
    .wp-option:hover { background-color: var(--color-menu-item-background-highlighted, var(--hover)); }
  }
  .wp-thumb { width: 100%; height: 62px; border-radius: 10px;
              background-size: cover; background-position: center;
              box-shadow: inset 0 0 0 1px var(--color-bubble-border, var(--line));
              position: relative; }
  .wp-option[aria-pressed="true"] .wp-thumb {
    box-shadow: 0 0 0 2px var(--accent);
  }
  .wp-thumb.twilight { background-image: url("wallpapers/twilight-forest.webp"); }
  .wp-thumb.glacier { background-image: url("wallpapers/glacier-dusk.webp"); }
  .wp-thumb.alpine { background-image: url("wallpapers/alpine-dawn.webp"); }
  .wp-thumb.studio { background-color: var(--page);
                     background-image: var(--glass-mesh); }
  .wp-label { font-size: 12px; font-weight: 500; color: var(--ink);
              padding: 0 2px; }
  .wp-actions { display: flex; flex-direction: column; gap: 8px; }
  .wp-btn { height: 34px; padding: 0 14px; border-radius: 999px;
            display: flex; align-items: center; justify-content: center;
            gap: 7px; font-size: 12.5px; font-weight: 500;
            background-color: var(--color-bubble-footer-background, var(--field));
            color: var(--ink);
            box-shadow: inset 0 0 0 1px var(--color-bubble-border, var(--line)); }
  @media (hover: hover) {
    .wp-btn:hover { background-color: var(--color-menu-item-background-highlighted, var(--hover)); }
  }
  .wp-btn.danger { color: var(--bad); background-color: var(--bad-tint);
                   box-shadow: none; }
  .wp-error { margin: 0; font-size: 12px; color: var(--bad); }
  .panel-divider { height: 1px;
                   background-color: var(--color-bubble-border, var(--line)); }
  .customize-link { display: flex; align-items: center;
                    justify-content: space-between; padding: 6px 10px;
                    margin: -2px -8px -4px; border-radius: 999px;
                    font-size: 12.5px; font-weight: 500; color: var(--ink);
                    text-decoration: none; }
  @media (hover: hover) {
    .customize-link:hover { background-color: var(--color-menu-item-background-highlighted, var(--hover)); }
  }

  /* 100% solid opaque Add/Edit Shortcut dialog (zero bleed-through). */
  .modal-backdrop { position: fixed; inset: 0; z-index: 40; display: grid;
                    place-items: center; background: rgba(8, 12, 20, 0.48);
                    padding: 16px; }
  .editor { width: 360px; max-width: 100%; display: grid; gap: 12px;
            padding: 20px 22px; border-radius: 18px;
            background-color: var(--color-bubble-background, var(--paper));
            color: var(--ink);
            border: 1px solid var(--color-bubble-border, var(--line));
            box-shadow: 0 16px 42px rgba(0, 0, 0, 0.28); }
  .editor-title { margin: 0; font-size: 15px; font-weight: 600;
                  color: var(--ink); }
  .editor label { display: grid; gap: 5px; font-size: 12.5px;
                  font-weight: 500; color: var(--ink2); }
  .editor input { height: 36px; padding: 0 12px; border: 0;
                  border-radius: 12px;
                  background-color: var(--color-bubble-footer-background, var(--field));
                  color: var(--ink); font: inherit;
                  box-shadow: inset 0 0 0 1px var(--color-bubble-border, var(--line)); }
  .editor input:focus,
  .editor input:focus-visible { outline: none;
                                box-shadow: 0 0 0 2px var(--accent); }
  .buttons { display: flex; gap: 8px; flex-wrap: wrap; align-items: center;
             margin-top: 2px; }
  .primary, .secondary { height: 34px; padding: 0 16px; border-radius: 999px;
                         font-weight: 500;
                         transition: transform 120ms ease-out; }
  .primary { background-color: var(--solid); color: var(--solid-ink); }
  .secondary { background-color: var(--color-bubble-background, var(--paper));
               color: var(--ink);
               box-shadow: inset 0 0 0 1px var(--color-bubble-border, var(--line)); }
  .danger-link { margin-inline-start: auto; color: var(--bad);
                 font-size: 12.5px; font-weight: 500; padding: 6px 12px;
                 border-radius: 999px; }
  .primary:active, .secondary:active { transform: scale(0.98); }
  .bad { color: var(--bad); margin: 0; font-size: 12.5px; }

  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .search-input:focus-visible,
  .editor input:focus-visible,
  .recent-panel:focus-visible,
  .customize-panel:focus-visible { outline: none; }

  @media (max-width: 680px) {
    .ntp-dock { min-width: 0; flex-wrap: wrap; justify-content: center; gap: 6px;
                padding: 7px 12px 6px; border-radius: 20px; }
    .dock-pinned, .shortcuts { flex: 0 1 auto; }
    .shortcuts { flex-wrap: wrap; justify-content: center; gap: 6px; }
    .shortcuts li, .shortcut, .dock-pill, .customize-btn { width: 56px; }
    .dock-label, .shortcut .name { max-width: 56px; font-size: 10px; }
    .tile-action.edit-tile { left: 4px; }
    .tile-action.remove { right: 4px; }
    .dock-divider { display: none; }
  }
  @media (max-width: 520px) {
    .brand-wordmark { font-size: 38px; }
  }
  /* Compact vertical rhythm on shorter windows (such as 1404x631) so the hero
     and floating bottom dock breathe with zero scrollbar. */
  @media (max-height: 620px) {
    .home { margin-top: clamp(12px, 6vh, 44px); gap: 14px; }
    .brand-head { gap: 10px; margin-bottom: 0; }
    .brand-mark { width: 30px; height: 30px; }
    .brand-wordmark { font-size: 40px; }
    .search-bar { height: 46px; }
    .ntp-dock { bottom: 14px; }
    .recent-panel, .customize-panel { bottom: 80px; }
  }
  @media (prefers-reduced-motion: reduce) {
    .wallpaper, .chip, .search-bar, .ask-ai-pill, .shortcut, .shortcut-mark,
    .dock-icon-box, .tile-action, .dock-pill, .dock-protection, .customize-btn,
    .wp-option, .primary, .secondary { transition: none; }
    .chip:active, .ask-ai-pill:active, .shortcut:active,
    .shortcut:hover .shortcut-mark, .dock-pill:hover .dock-icon-box,
    .customize-btn:hover .dock-icon-box, .tile-action:active, .dock-pill:active,
    .dock-protection:active, .customize-btn:active, .primary:active,
    .secondary:active { transform: none; }
    .shortcuts.appear li { animation: tile-fade 150ms ease-out both;
                           animation-delay: 0ms; }
  }
  @media (prefers-reduced-transparency: reduce),
         (prefers-contrast: more),
         (forced-colors: active) {
    :root {
      --glass-mesh: none;
      --card-bg: var(--surface);
      --card-bg-hover: var(--hover);
      --pill-bg: var(--surface);
      --dock-bg: var(--surface);
      --dock-blur: none;
      --card-ink: var(--ink);
      --card-ink2: var(--ink2);
      --card-blur: none;
      --card-specular: transparent;
      --card-outer-ring: var(--line);
      --card-shadow: 0 0 0 0 transparent;
      --card-hover-row: var(--hover);
    }
  }
  @media (prefers-contrast: more), (forced-colors: active) {
    .wallpaper, .scrim { display: none; }
    body[data-backdrop-tone] {
      --hero-ink: var(--ink);
      --hero-shadow: none;
      --caption-ink: var(--ink);
      --caption-shadow: none;
    }
  }
  @container style(--boring-glass: 0) {
    body {
      --glass-mesh: none;
      --card-bg: var(--surface);
      --card-bg-hover: var(--hover);
      --pill-bg: var(--surface);
      --dock-bg: var(--surface);
      --dock-blur: none;
      --card-ink: var(--ink);
      --card-ink2: var(--ink2);
      --card-blur: none;
      --card-specular: transparent;
      --card-outer-ring: var(--line);
      --card-shadow: 0 4px 16px -6px rgba(0, 0, 0, 0.24);
      --card-hover-row: var(--hover);
    }
  }
  @media (forced-colors: active) {
    .chip, .search-bar, .ntp-dock, .shortcut-mark, .dock-pill,
    .dock-protection, .customize-btn, .recent-panel, .customize-panel,
    .editor, .editor input, button { border: 1px solid ButtonText; }
    .chip-mark { border: 1px solid CanvasText; }
    .brand-mark { filter: none; }
    .dock-protection svg { color: CanvasText; }
  }
</style>
</head>
<body data-wallpaper="twilight-forest" data-backdrop-tone="dark">
<div class="wallpaper" id="wallpaper" aria-hidden="true"></div>
<div class="scrim" id="scrim" aria-hidden="true"></div>
<div class="top" id="accounts"></div>
<main class="home">
  <div class="brand-head">
    <img class="brand-mark" src="brand.svg" width="34" height="34" alt="" aria-hidden="true">
    <span class="brand-wordmark">Boring Browser</span>
  </div>
  <form class="search-bar" id="ntp-search-form" autocomplete="off">
    <span class="search-icon" id="ntp-search-icon" aria-hidden="true"></span>
    <input class="search-input" id="ntp-search" type="text"
           placeholder="Search DuckDuckGo or type a URL"
           aria-label="Search the web or type a URL"
           data-i18n-aria-label="newtab.search_aria_label"
           autocomplete="off" spellcheck="false">
    <button class="ask-ai-pill" id="ask-ai" type="button"
            title="Ask Google AI Mode or open Gemini"
            data-i18n-title="newtab.ai_mode_title"
            aria-label="AI Mode"
            data-i18n-aria-label="newtab.ai_mode">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="currentColor"
           aria-hidden="true">
        <path d="M12 2.5L14.4 9.6L21.5 12L14.4 14.4L12 21.5L9.6 14.4L2.5 12L9.6 9.6Z"></path>
      </svg>
      <span data-i18n="newtab.ai_mode">AI Mode</span>
    </button>
  </form>
</main>
<nav class="ntp-dock" id="ntp-dock" aria-label="New tab dock"
     data-i18n-aria-label="newtab.dock_aria_label">
  <section class="dock-pinned" id="pinned" aria-labelledby="pinned-label">
    <h2 class="sr-only" id="pinned-label" data-i18n="newtab.pinned_sites">Pinned sites</h2>
    <ul class="shortcuts" id="shortcuts" aria-labelledby="pinned-label"></ul>
  </section>
  <span class="dock-divider" id="pinned-divider" aria-hidden="true"></span>
  <button class="dock-pill recent-btn" id="recent-btn" type="button" hidden
          aria-haspopup="dialog" aria-expanded="false"
          aria-controls="recent-panel">
    <span class="dock-icon-box" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="15" height="15" fill="none"
           stroke="currentColor" stroke-width="1.9" stroke-linecap="round"
           stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="9"></circle>
        <path d="M12 7v5l3 2"></path>
      </svg>
      <span class="recent-count" id="recent-count">0</span>
    </span>
    <span class="dock-label" data-i18n="newtab.recent">Recent</span>
  </button>
  <a class="dock-protection" id="protection" href="chrome://boring-protection"
     hidden role="status">
    <svg viewBox="0 0 24 24" width="16" height="16" fill="none"
         stroke="currentColor" stroke-width="2" stroke-linejoin="round"
         aria-hidden="true"><path d="M12 3l7.5 2.8v5.7c0 4.3-3 7.7-7.5 9-4.5-1.3-7.5-4.7-7.5-9V5.8z"></path></svg>
    <span id="protection-text" data-i18n="newtab.protected">Protected</span>
  </a>
  <button class="customize-btn" id="customize-btn" type="button"
          title="Customize wallpaper" aria-label="Customize wallpaper"
          data-i18n-title="newtab.customize_wallpaper"
          data-i18n-aria-label="newtab.customize_wallpaper"
          aria-haspopup="dialog" aria-expanded="false"
          aria-controls="customize-panel">
    <span class="dock-icon-box" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="15" height="15" fill="none"
           stroke="currentColor" stroke-width="1.9" stroke-linecap="round"
           stroke-linejoin="round" aria-hidden="true">
        <rect x="3" y="4" width="18" height="16" rx="3"></rect>
        <circle cx="8.5" cy="9.5" r="1.5"></circle>
        <path d="M21 15.5l-4.5-4.5a1.5 1.5 0 0 0-2.1 0L7 18.5"></path>
      </svg>
    </span>
    <span class="dock-label" data-i18n="newtab.backdrop">Backdrop</span>
  </button>
</nav>
<div class="recent-panel" id="recent-panel" role="dialog"
     aria-labelledby="recent-label" tabindex="-1" hidden>
  <div class="panel-head">
    <h2 class="panel-title" id="recent-label" data-i18n="newtab.recent_heading">Pick up where you left off</h2>
    <button class="panel-close" id="recent-close" type="button"
            aria-label="Close recent pages"
            data-i18n-aria-label="newtab.recent_close">
      <svg viewBox="0 0 24 24" width="15" height="15" fill="none"
           stroke="currentColor" stroke-width="2" stroke-linecap="round"
           aria-hidden="true">
        <path d="M6.5 6.5l11 11M17.5 6.5l-11 11"></path>
      </svg>
    </button>
  </div>
  <ul class="recent-list" id="recent-list" aria-labelledby="recent-label"></ul>
</div>
<div class="customize-panel" id="customize-panel" role="dialog"
     aria-label="Customize New Tab" data-i18n-aria-label="newtab.customize_heading"
     tabindex="-1" hidden>
  <div class="panel-head">
    <h2 class="panel-title" data-i18n="newtab.customize_heading">Customize New Tab</h2>
    <button class="panel-close" id="customize-close" type="button"
            aria-label="Close customize panel"
            data-i18n-aria-label="newtab.customize_close">
      <svg viewBox="0 0 24 24" width="15" height="15" fill="none"
           stroke="currentColor" stroke-width="2" stroke-linecap="round"
           aria-hidden="true">
        <path d="M6.5 6.5l11 11M17.5 6.5l-11 11"></path>
      </svg>
    </button>
  </div>
  <div class="wp-grid" id="wp-grid">
    <button class="wp-option" type="button" data-wp="twilight-forest" aria-pressed="true">
      <span class="wp-thumb twilight" aria-hidden="true"></span>
      <span class="wp-label" data-i18n="newtab.wp_twilight">Twilight Forest</span>
    </button>
    <button class="wp-option" type="button" data-wp="glacier-dusk" aria-pressed="false">
      <span class="wp-thumb glacier" aria-hidden="true"></span>
      <span class="wp-label" data-i18n="newtab.wp_glacier">Glacier Dusk</span>
    </button>
    <button class="wp-option" type="button" data-wp="alpine-dawn" aria-pressed="false">
      <span class="wp-thumb alpine" aria-hidden="true"></span>
      <span class="wp-label" data-i18n="newtab.wp_alpine">Alpine Dawn</span>
    </button>
    <button class="wp-option" type="button" data-wp="studio-frost" aria-pressed="false">
      <span class="wp-thumb studio" aria-hidden="true"></span>
      <span class="wp-label" data-i18n="newtab.wp_studio">Studio Frost</span>
    </button>
  </div>
  <div class="wp-actions">
    <input type="file" id="wp-file-input" accept="image/*" hidden>
    <button class="wp-btn" id="wp-upload-btn" type="button" data-i18n="newtab.wp_upload">Upload your own photo</button>
    <button class="wp-btn danger" id="wp-remove-custom" type="button" hidden data-i18n="newtab.wp_remove_custom">Remove custom photo</button>
    <p class="wp-error" id="wp-error" hidden role="alert"></p>
  </div>
  <div class="panel-divider"></div>
  <a class="customize-link" id="appearance-link" href="chrome://settings/appearance">
    <span data-i18n="newtab.more_appearance">More appearance settings</span>
    <svg viewBox="0 0 24 24" width="14" height="14" fill="none"
         stroke="currentColor" stroke-width="2" stroke-linecap="round"
         stroke-linejoin="round" aria-hidden="true">
      <path d="M9 6l6 6-6 6"></path>
    </svg>
  </a>
</div>
<div class="modal-backdrop" id="shortcut-modal" hidden>
  <form class="editor" id="add-form" hidden>
    <h2 class="editor-title" id="add-heading" data-i18n="newtab.add_shortcut">Add shortcut</h2>
    <label><span data-i18n="newtab.shortcut_name">Name</span> <input id="add-title" maxlength="40" autocomplete="off"></label>
    <label><span data-i18n="newtab.shortcut_address">Address</span> <input id="add-url" autocomplete="off"
           placeholder="example.com" spellcheck="false"></label>
    <p id="add-bad" class="bad" hidden role="alert" data-i18n="newtab.shortcut_bad_url">Not a web address.</p>
    <div class="buttons">
      <button class="primary" id="add-submit" type="submit" data-i18n="newtab.btn_add">Add</button>
      <button class="secondary" type="button" id="add-cancel" data-i18n="newtab.btn_cancel">Cancel</button>
      <button class="danger-link" type="button" id="add-remove" hidden data-i18n="newtab.btn_remove">Remove</button>
    </div>
  </form>
</div>
<script src="i18n.js"></script>
<script src="newtab.js"></script>
</body>
</html>
)PAGE";

constexpr char kScript[] = R"SCRIPT(
function el(id) { return document.getElementById(id); }

function t(key, fallback) {
  var map = window.BORING_I18N;
  return (map && typeof map[key] === 'string') ? map[key] : fallback;
}

function tFmt(key, fallback, args) {
  var text = t(key, fallback);
  if (!args) return text;
  return text.replace(/\{(\d+)\}/g, function(m, idx) {
    var i = Number(idx);
    return (i >= 0 && i < args.length) ? String(args[i]) : m;
  });
}

function applyI18n() {
  var map = window.BORING_I18N;
  if (!map || !document.querySelectorAll) return;
  var textNodes = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < textNodes.length; i++) {
    var key = textNodes[i].getAttribute('data-i18n');
    if (key && typeof map[key] === 'string') {
      textNodes[i].textContent = map[key];
    }
  }
  var attrs = [
    ['data-i18n-aria-label', 'aria-label'],
    ['data-i18n-title', 'title'],
    ['data-i18n-placeholder', 'placeholder']
  ];
  for (var a = 0; a < attrs.length; a++) {
    var attrNodes = document.querySelectorAll('[' + attrs[a][0] + ']');
    for (var j = 0; j < attrNodes.length; j++) {
      var aKey = attrNodes[j].getAttribute(attrs[a][0]);
      if (aKey && typeof map[aKey] === 'string') {
        attrNodes[j].setAttribute(attrs[a][1], map[aKey]);
      }
    }
  }
}

applyI18n();

function node(tag, className, text) {
  var n = document.createElement(tag);
  if (className) n.className = className;
  if (text !== undefined) n.textContent = text;
  return n;
}

// A 2px line icon, as the design draws them.
function glyph(d, size) {
  var ns = 'http://www.w3.org/2000/svg';
  var svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  var path = document.createElementNS(ns, 'path');
  path.setAttribute('d', d);
  svg.append(path);
  return svg;
}
var PLUS_ICON = 'M12 5v14M5 12h14';
var CROSS_ICON = 'M6.5 6.5l11 11M17.5 6.5l-11 11';
var PENCIL_ICON = 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z';

// Offline wallpaper presets and smart backdrop tone.
var WP_STORAGE_KEY = 'boring.newtab.wallpaper';
var WP_CUSTOM_KEY = 'boring.newtab.customWallpaper';
var WP_PRESETS = {
  'twilight-forest': { url: 'wallpapers/twilight-forest.webp', tone: 'dark' },
  'glacier-dusk': { url: 'wallpapers/glacier-dusk.webp', tone: 'dark' },
  'alpine-dawn': { url: 'wallpapers/alpine-dawn.webp', tone: 'light' },
  'studio-frost': { url: '', tone: 'theme' }
};

function safeReadStorage(key) {
  try { return localStorage.getItem(key); } catch (e) { return null; }
}

function safeWriteStorage(key, value) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
    return true;
  } catch (e) {
    return false;
  }
}

function readCustomWallpaper() {
  var data = safeReadStorage(WP_CUSTOM_KEY);
  if (data && /^data:image\/(jpeg|png|webp);base64,/i.test(data)) {
    return data;
  }
  return null;
}

function applyWallpaper(choice) {
  var wp = el('wallpaper');
  var custom = readCustomWallpaper();
  var active = choice;
  if (active === 'custom' && !custom) {
    active = 'twilight-forest';
  }
  if (active !== 'custom' && !WP_PRESETS[active]) {
    active = 'twilight-forest';
  }
  if (active === 'custom') {
    document.body.dataset.wallpaper = 'custom';
    document.body.dataset.backdropTone = 'dark';
    wp.style.backgroundImage = 'url("' + custom + '")';
  } else {
    var preset = WP_PRESETS[active];
    document.body.dataset.wallpaper = active;
    document.body.dataset.backdropTone = preset.tone;
    wp.style.backgroundImage = preset.url ? 'url("' + preset.url + '")' : 'none';
  }
  var buttons = document.querySelectorAll('#wp-grid .wp-option');
  for (var i = 0; i < buttons.length; i++) {
    buttons[i].setAttribute(
        'aria-pressed', buttons[i].dataset.wp === active ? 'true' : 'false');
  }
  el('wp-remove-custom').hidden = active !== 'custom';
}

function selectWallpaper(choice) {
  safeWriteStorage(WP_STORAGE_KEY, choice);
  el('wp-error').hidden = true;
  applyWallpaper(choice);
}

applyWallpaper(safeReadStorage(WP_STORAGE_KEY) || 'twilight-forest');

// Dock popovers (Recent + Customize) open/close and offline custom photo resizing.
var recentBtn = el('recent-btn');
var recentPanel = el('recent-panel');
var customizeBtn = el('customize-btn');
var customizePanel = el('customize-panel');

function setRecentOpen(open, returnFocus) {
  recentPanel.hidden = !open;
  recentBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) {
    if (!customizePanel.hidden) setCustomizeOpen(false, false);
    recentPanel.focus();
  } else if (returnFocus && !recentBtn.hidden) {
    recentBtn.focus();
  }
}

function setCustomizeOpen(open, returnFocus) {
  customizePanel.hidden = !open;
  customizeBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  if (open) {
    if (!recentPanel.hidden) setRecentOpen(false, false);
    el('wp-error').hidden = true;
    customizePanel.focus();
  } else if (returnFocus) {
    customizeBtn.focus();
  }
}

recentBtn.addEventListener('click', function() {
  setRecentOpen(recentPanel.hidden, false);
});
el('recent-close').addEventListener('click', function() {
  setRecentOpen(false, true);
});
customizeBtn.addEventListener('click', function() {
  setCustomizeOpen(customizePanel.hidden, false);
});
el('customize-close').addEventListener('click', function() {
  setCustomizeOpen(false, true);
});
el('wp-grid').addEventListener('click', function(e) {
  var btn = e.target.closest('.wp-option');
  if (btn && btn.dataset.wp) {
    selectWallpaper(btn.dataset.wp);
  }
});
el('wp-upload-btn').addEventListener('click', function() {
  el('wp-file-input').value = '';
  el('wp-file-input').click();
});
el('wp-remove-custom').addEventListener('click', function() {
  safeWriteStorage(WP_CUSTOM_KEY, null);
  selectWallpaper('twilight-forest');
});

el('wp-file-input').addEventListener('change', function() {
  var file = this.files && this.files[0];
  if (!file) return;
  var err = el('wp-error');
  err.hidden = true;
  var reader = new FileReader();
  reader.onload = function() {
    var img = new Image();
    img.onload = function() {
      var maxDim = 1600;
      var w = img.naturalWidth || img.width;
      var h = img.naturalHeight || img.height;
      if (!w || !h) {
        err.textContent = t('newtab.wp_err_read', 'Could not read that image.');
        err.hidden = false;
        return;
      }
      var scale = Math.min(1, maxDim / Math.max(w, h));
      var cw = Math.max(1, Math.round(w * scale));
      var ch = Math.max(1, Math.round(h * scale));
      var canvas = document.createElement('canvas');
      canvas.width = cw;
      canvas.height = ch;
      var ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, cw, ch);
      var encoded = canvas.toDataURL('image/jpeg', 0.85);
      if (!safeWriteStorage(WP_CUSTOM_KEY, encoded)) {
        encoded = canvas.toDataURL('image/jpeg', 0.72);
        if (!safeWriteStorage(WP_CUSTOM_KEY, encoded)) {
          err.textContent = t('newtab.wp_err_large',
                              'Photo is too large to save offline.');
          err.hidden = false;
          return;
        }
      }
      selectWallpaper('custom');
    };
    img.onerror = function() {
      err.textContent = t('newtab.wp_err_read', 'Could not read that image.');
      err.hidden = false;
    };
    img.src = String(reader.result || '');
  };
  reader.readAsDataURL(file);
});

document.addEventListener('click', function(e) {
  if (!customizePanel.hidden &&
      !customizePanel.contains(e.target) &&
      !customizeBtn.contains(e.target)) {
    setCustomizeOpen(false, false);
  }
  if (!recentPanel.hidden &&
      !recentPanel.contains(e.target) &&
      !recentBtn.contains(e.target)) {
    setRecentOpen(false, false);
  }
});

// Search bar submission -> C++ default search engine / direct URL handler.
el('ntp-search-form').addEventListener('submit', function(e) {
  e.preventDefault();
  var q = el('ntp-search').value.trim();
  if (!q) return;
  chrome.send('search', [q]);
});
el('ask-ai').addEventListener('click', function() {
  chrome.send('aiMode', [el('ntp-search').value.trim()]);
});
el('ntp-search').addEventListener('keydown', function(e) {
  if (e.key === 'Enter' && e.shiftKey) {
    e.preventDefault();
    chrome.send('aiMode', [el('ntp-search').value.trim()]);
  }
});

function svgEl(tag, attrs) {
  var ns = 'http://www.w3.org/2000/svg';
  var elNode = document.createElementNS(ns, tag);
  for (var k in attrs) {
    if (Object.prototype.hasOwnProperty.call(attrs, k)) {
      elNode.setAttribute(k, attrs[k]);
    }
  }
  return elNode;
}

function identifySearchEngine(name, url) {
  var hay = (String(name || '') + ' ' + String(url || '')).toLowerCase();
  if (hay.indexOf('google') !== -1) return 'google';
  if (hay.indexOf('duckduckgo') !== -1 || hay.indexOf('ddg.gg') !== -1 ||
      String(name || '').toLowerCase() === 'ddg') return 'duckduckgo';
  if (hay.indexOf('kagi') !== -1) return 'kagi';
  if (hay.indexOf('startpage') !== -1) return 'startpage';
  if (hay.indexOf('brave') !== -1) return 'brave';
  if (hay.indexOf('ecosia') !== -1) return 'ecosia';
  if (hay.indexOf('bing') !== -1) return 'bing';
  if (hay.indexOf('yahoo') !== -1) return 'yahoo';
  return 'generic';
}

function buildSearchEngineSvg(engineKey) {
  var svg = svgEl('svg', {
    viewBox: '0 0 24 24',
    width: '18',
    height: '18',
    'aria-hidden': 'true'
  });
  if (engineKey === 'google') {
    svg.append(
      svgEl('path', {
        fill: '#4285F4',
        d: 'M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z'
      }),
      svgEl('path', {
        fill: '#34A853',
        d: 'M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z'
      }),
      svgEl('path', {
        fill: '#FBBC05',
        d: 'M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z'
      }),
      svgEl('path', {
        fill: '#EA4335',
        d: 'M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z'
      })
    );
    return svg;
  }
  if (engineKey === 'duckduckgo') {
    svg.append(
      svgEl('circle', { cx: '12', cy: '12', r: '11', fill: '#DE5833' }),
      svgEl('path', {
        fill: '#FFFFFF',
        d: 'M7.4 20.6C7.1 17 7 13.8 7.5 10.8C8 7.7 10.1 5.7 12.8 5.7C15.2 5.7 16.9 7.3 17.2 9.6C17.4 11.4 16.5 13 15.2 13.9C15.1 16.2 15.3 18.6 15.8 20.8C14.6 21.5 13.3 22 12 22C10.3 22 8.7 21.5 7.4 20.6Z'
      }),
      svgEl('path', {
        fill: '#FFFFFF',
        d: 'M11.1 6C11.4 4.7 12.8 4.2 13.9 4.8C13.2 5.3 12.8 5.7 12.7 6.2Z'
      }),
      svgEl('path', {
        fill: '#F7C631',
        d: 'M14.3 10.6C16.6 10.1 19.6 10.2 20.5 11.3C21.1 12 20.4 13.1 18.5 13.4C16.7 13.7 15 13.4 14.1 12.7C13.6 12.3 13.6 10.8 14.3 10.6Z'
      }),
      svgEl('circle', { cx: '12.8', cy: '9.2', r: '1.15', fill: '#1F2937' }),
      svgEl('circle', { cx: '13.15', cy: '8.85', r: '0.38', fill: '#FFFFFF' }),
      svgEl('path', {
        fill: '#65BC46',
        d: 'M12.2 17.8L9.2 16.2V19.4Z M12.2 17.8L15.2 16.2V19.4Z'
      }),
      svgEl('circle', { cx: '12.2', cy: '17.8', r: '1.15', fill: '#65BC46' })
    );
    return svg;
  }
  if (engineKey === 'kagi') {
    svg.append(
      svgEl('circle', { cx: '12', cy: '12', r: '10.8', fill: '#FFB319' }),
      svgEl('path', {
        fill: '#1C1F33',
        d: 'M7.8 6.4H10.5V11.2L14.7 6.4H17.9L13.1 11.8L18.2 17.6H14.9L10.5 12.5V17.6H7.8Z'
      })
    );
    return svg;
  }
  if (engineKey === 'startpage') {
    svg.append(
      svgEl('circle', {
        cx: '10.8', cy: '10.8', r: '6.6',
        fill: 'none', stroke: '#6573FF', 'stroke-width': '3.1'
      }),
      svgEl('path', {
        d: 'M15.8 15.8L20.6 20.6',
        fill: 'none', stroke: '#FF5C5C', 'stroke-width': '3.3',
        'stroke-linecap': 'round'
      })
    );
    return svg;
  }
  if (engineKey === 'brave') {
    svg.append(
      svgEl('path', {
        fill: '#FB542B',
        d: 'M12 2L19.8 5.2L21.2 10.6L18.4 18.4L12 22L5.6 18.4L2.8 10.6L4.2 5.2Z'
      }),
      svgEl('path', {
        fill: '#FFFFFF',
        d: 'M7 9.4L12 7.4L17 9.4L15.3 13.8L12 16.8L8.7 13.8Z'
      }),
      svgEl('path', {
        fill: '#FB542B',
        d: 'M10.2 12.2H13.8L12 14.3Z'
      })
    );
    return svg;
  }
  if (engineKey === 'ecosia') {
    svg.append(
      svgEl('path', {
        fill: '#008009',
        d: 'M19.5 4.5C12.5 4.2 6.8 7.8 5.2 14.5C4.8 16.2 5.2 17.9 6.3 19C7.5 20.1 9.4 20.4 11.4 19.8C17.6 18 20.3 12.2 19.5 4.5Z'
      }),
      svgEl('path', {
        d: 'M6.4 19Q11.8 13 17 7.2',
        fill: 'none', stroke: '#FFFFFF', 'stroke-width': '2.1',
        'stroke-linecap': 'round'
      })
    );
    return svg;
  }
  if (engineKey === 'bing') {
    svg.append(
      svgEl('path', {
        fill: '#008373',
        d: 'M6.2 2.8L10.2 4.3V15.8L15.9 12.6L13.1 11.3L11.5 7.4L19.4 10.2V14.6L10.2 19.9L6.2 17.7Z'
      })
    );
    return svg;
  }
  if (engineKey === 'yahoo') {
    svg.append(
      svgEl('path', {
        fill: '#6001D2',
        d: 'M2.8 6.5H6.8L9.5 13.2L12.2 6.5H16L10 20.2H6.4L8 16.4Z'
      }),
      svgEl('path', {
        fill: '#6001D2',
        d: 'M18.6 5H21.4L19.8 13.6H17.4Z'
      }),
      svgEl('circle', { cx: '18.1', cy: '16.6', r: '1.55', fill: '#6001D2' })
    );
    return svg;
  }
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.append(
    svgEl('circle', { cx: '11', cy: '11', r: '7' }),
    svgEl('path', { d: 'M20 20l-3.5-3.5' })
  );
  return svg;
}

function renderSearchEngineIcon(name, url) {
  var host = el('ntp-search-icon');
  if (!host) return;
  var key = identifySearchEngine(name, url);
  host.dataset.engine = key;
  host.replaceChildren(buildSearchEngineSvg(key));
}

renderSearchEngineIcon('DuckDuckGo', '');

window.loadSearch = function(info) {
  var name = info && info.searchEngineName ? String(info.searchEngineName) : '';
  var url = info && info.searchEngineUrl ? String(info.searchEngineUrl) : '';
  var input = el('ntp-search');
  input.placeholder = name
      ? tFmt('newtab.search_placeholder_engine',
             'Search {0} or type a URL', [name])
      : t('newtab.search_placeholder_generic',
          'Search the web or type a URL');
  input.dataset.engine = name;
  renderSearchEngineIcon(name, url);
};

// Offline local favicons + built-in crisp SVGs + dismissed auto-sites store.
var DISMISSED_AUTO_KEY = 'boring.newtab.dismissedAutoSites';
var favicon2State = 'pending';
var lastRecentList = [];

function normalizeSiteHost(urlOrHost) {
  var raw = String(urlOrHost || '').trim();
  if (!raw) return '';
  try {
    var parsed = new URL(raw);
    if (parsed.hostname) {
      return parsed.hostname.toLowerCase().replace(/^www\./, '');
    }
  } catch (e) {}
  return raw.toLowerCase().replace(/^www\./, '');
}

function readDismissedAutoHosts() {
  var out = {};
  var raw = safeReadStorage(DISMISSED_AUTO_KEY);
  if (!raw) return out;
  try {
    var arr = JSON.parse(raw);
    if (Array.isArray(arr)) {
      for (var i = 0; i < arr.length; i++) {
        var h = normalizeSiteHost(arr[i]);
        if (h) out[h] = true;
      }
    }
  } catch (e) {}
  return out;
}

function writeDismissedAutoHosts(map) {
  var list = [];
  for (var k in map) {
    if (Object.prototype.hasOwnProperty.call(map, k) && map[k]) {
      list.push(k);
    }
  }
  safeWriteStorage(DISMISSED_AUTO_KEY, JSON.stringify(list));
}

function dismissAutoHost(urlOrHost) {
  var host = normalizeSiteHost(urlOrHost);
  if (!host) return;
  var map = readDismissedAutoHosts();
  map[host] = true;
  writeDismissedAutoHosts(map);
}

function undismissAutoHost(urlOrHost) {
  var host = normalizeSiteHost(urlOrHost);
  if (!host) return;
  var map = readDismissedAutoHosts();
  if (map[host]) {
    delete map[host];
    writeDismissedAutoHosts(map);
  }
}

function localFaviconUrl(url, visited) {
  var raw = String(url || '');
  if (!/^https?:\/\//i.test(raw)) return '';
  if (favicon2State === 'ok') {
    return 'chrome://favicon2/?size=32&scaleFactor=2x' +
           '&allowGoogleServerFallback=0&forceEmptyDefaultFavicon=1&pageUrl=' +
           encodeURIComponent(raw);
  }
  if (favicon2State === 'no' && visited) {
    return 'chrome://favicon/size/32@2x/' + raw;
  }
  return '';
}

function buildBuiltinSiteSvg(url, size) {
  var raw = String(url || '').toLowerCase();
  var sz = String(size);
  if (raw.indexOf('chrome://settings/reading') === 0) {
    var book = svgEl('svg', {
      class: 'site-svg', viewBox: '0 0 24 24', width: sz, height: sz,
      fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round',
      'aria-hidden': 'true'
    });
    book.append(
      svgEl('path', {
        d: 'M2.5 5.5A3.5 3.5 0 0 1 6 4h4.2a2.5 2.5 0 0 1 1.8.8A2.5 2.5 0 0 1 13.8 4H18a3.5 3.5 0 0 1 3.5 1.5V19a1 1 0 0 1-1.3.95A6.5 6.5 0 0 0 18 19.5h-4.2a2.3 2.3 0 0 0-1.8.85 2.3 2.3 0 0 0-1.8-.85H6a6.5 6.5 0 0 0-2.2.45A1 1 0 0 1 2.5 19Z'
      }),
      svgEl('path', { d: 'M12 4.8v15.5' })
    );
    return book;
  }
  if (raw.indexOf('chrome://settings') === 0) {
    var gear = svgEl('svg', {
      class: 'site-svg', viewBox: '0 0 24 24', width: sz, height: sz,
      fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round',
      'aria-hidden': 'true'
    });
    gear.append(
      svgEl('circle', { cx: '12', cy: '12', r: '3.2' }),
      svgEl('path', {
        d: 'M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.2a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.2a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3h.1a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.2a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8v.1a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.2a1.6 1.6 0 0 0-1.4 1Z'
      })
    );
    return gear;
  }
  if (raw.indexOf('chrome://boring-protection') === 0) {
    var shield = svgEl('svg', {
      class: 'site-svg', viewBox: '0 0 24 24', width: sz, height: sz,
      fill: 'none', stroke: 'currentColor', 'stroke-width': '1.9',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round',
      'aria-hidden': 'true'
    });
    shield.append(
      svgEl('path', { d: 'M12 3l7.5 2.8v5.7c0 4.3-3 7.7-7.5 9-4.5-1.3-7.5-4.7-7.5-9V5.8Z' }),
      svgEl('path', { d: 'M9 12.2l2.1 2.1 4-4.2' })
    );
    return shield;
  }
  if (raw.indexOf('chrome://boring-ai') === 0) {
    var doc = svgEl('svg', {
      class: 'site-svg', viewBox: '0 0 24 24', width: sz, height: sz,
      fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round',
      'aria-hidden': 'true'
    });
    doc.append(
      svgEl('path', { d: 'M6.5 3.5h7l4 4v13a1 1 0 0 1-1 1h-10a1 1 0 0 1-1-1v-16a1 1 0 0 1 1-1Z' }),
      svgEl('path', { d: 'M13.5 3.5v4h4' }),
      svgEl('path', {
        fill: 'currentColor', stroke: 'none',
        d: 'M11.5 10.5L12.5 13.1L15.1 14.1L12.5 15.1L11.5 17.7L10.5 15.1L7.9 14.1L10.5 13.1Z'
      })
    );
    return doc;
  }
  var host = normalizeSiteHost(raw);
  if (host === 'wikipedia.org' || host.endsWith('.wikipedia.org')) {
    var wiki = svgEl('svg', {
      class: 'site-svg', viewBox: '0 0 24 24', width: sz, height: sz,
      fill: 'currentColor', 'aria-hidden': 'true'
    });
    wiki.append(
      svgEl('path', {
        d: 'M2.2 6.2h4.2v.8l-1.1.3 2.9 7.8 2.2-5.6-1-2.2-1.1-.3v-.8h4.2v.8l-1.1.3 1.1 2.5 1.1-2.5-1.1-.3v-.8h3.7v.8l-1.1.3-1.8 4.1 2.1 5.1 2.9-8.4-1.2-.3v-.8h3.6v.8l-1.1.3-4.3 11.4h-.8l-2.8-6.7-2.8 6.7h-.8L3.4 7.3l-1.2-.3v-.8Z'
      })
    );
    return wiki;
  }
  return null;
}

var MONOGRAM_TINTS = [
  { bg: 'light-dark(rgba(79, 70, 229, 0.14), rgba(155, 152, 255, 0.22))', fg: 'light-dark(#3b33b8, #c7c5ff)' },
  { bg: 'light-dark(rgba(15, 118, 110, 0.14), rgba(94, 234, 212, 0.20))', fg: 'light-dark(#0f665f, #7ee8db)' },
  { bg: 'light-dark(rgba(29, 78, 216, 0.14), rgba(147, 197, 253, 0.20))', fg: 'light-dark(#1e40af, #9ec5fe)' },
  { bg: 'light-dark(rgba(180, 83, 9, 0.14), rgba(252, 211, 77, 0.20))', fg: 'light-dark(#92400e, #fcd34d)' },
  { bg: 'light-dark(rgba(190, 24, 93, 0.14), rgba(249, 168, 212, 0.20))', fg: 'light-dark(#9d174d, #f9a8d4)' },
  { bg: 'light-dark(rgba(21, 128, 61, 0.14), rgba(134, 239, 172, 0.20))', fg: 'light-dark(#166534, #86efac)' },
  { bg: 'light-dark(rgba(126, 34, 206, 0.14), rgba(216, 180, 254, 0.20))', fg: 'light-dark(#6b21a8, #d8b4fe)' },
  { bg: 'light-dark(rgba(185, 28, 28, 0.14), rgba(252, 165, 165, 0.20))', fg: 'light-dark(#991b1b, #fca5a5)' }
];

function monogramTintFor(seed) {
  var s = String(seed || '?');
  var h = 0;
  for (var i = 0; i < s.length; i++) {
    h = (h * 31 + s.charCodeAt(i)) & 0x7fffffff;
  }
  return MONOGRAM_TINTS[h % MONOGRAM_TINTS.length];
}

function populateSiteMark(mark, item, imgSize, svgSize) {
  mark.replaceChildren();
  mark.classList.remove('tinted', 'has-favicon');
  mark.style.removeProperty('--mark-bg');
  mark.style.removeProperty('--mark-fg');

  function applyFallback() {
    mark.replaceChildren();
    mark.classList.remove('has-favicon');
    var builtin = buildBuiltinSiteSvg(item.url, svgSize);
    if (builtin) {
      mark.classList.remove('tinted');
      mark.append(builtin);
      return;
    }
    var name = String(item.title || item.host || '').replace(/^www\./i, '');
    var initial = (name || '?').charAt(0).toUpperCase();
    var tint = monogramTintFor(normalizeSiteHost(item.url) || name || '?');
    mark.classList.add('tinted');
    mark.style.setProperty('--mark-bg', tint.bg);
    mark.style.setProperty('--mark-fg', tint.fg);
    mark.textContent = initial;
  }

  var favSrc = localFaviconUrl(item.url, !!item.visited);
  if (favSrc) {
    var img = document.createElement('img');
    img.className = 'site-favicon';
    img.width = imgSize;
    img.height = imgSize;
    img.alt = '';
    img.setAttribute('aria-hidden', 'true');
    img.onload = function() {
      mark.classList.add('has-favicon');
    };
    img.onerror = function() {
      applyFallback();
    };
    img.src = favSrc;
    if (img.complete && img.naturalWidth > 0) {
      mark.classList.add('has-favicon');
    }
    mark.append(img);
  } else {
    applyFallback();
  }
}

function refreshRenderedIcons() {
  if (tilesShown) {
    var marks = document.querySelectorAll('#shortcuts a.shortcut .shortcut-mark');
    for (var i = 0; i < marks.length && i < shortcutList.length; i++) {
      populateSiteMark(marks[i], shortcutList[i], 18, 16);
    }
  }
  if (lastRecentList.length > 0) {
    window.loadRecent(lastRecentList);
  }
}

(function probeFavicon2() {
  var probe = new Image();
  probe.onload = function() {
    favicon2State = 'ok';
    refreshRenderedIcons();
  };
  probe.onerror = function() {
    favicon2State = 'no';
    refreshRenderedIcons();
  };
  probe.src = 'chrome://favicon2/?size=16&allowGoogleServerFallback=0&pageUrl=' +
              encodeURIComponent('https://example.invalid/');
})();

// Shortcuts strip + solid opaque Add/Edit shortcut dialog.
var pinnedShortcuts = [];
var autoCandidates = [];
var shortcutList = [];
var shortcutCount = 0;
var tilesShown = false;
var lastShortcutSig = '';
var editingIndex = -1;
var editingAuto = null;

function mergeDockShortcuts(pinned, autos) {
  var merged = [];
  var seen = {};
  for (var i = 0; i < pinned.length && merged.length < 8; i++) {
    var p = pinned[i];
    var copy = {
      title: p.title || '',
      url: p.url || '',
      host: p.host || '',
      visited: !!p.visited,
      auto: false,
      pinIndex: i
    };
    var h = normalizeSiteHost(copy.url);
    if (h) seen[h] = true;
    merged.push(copy);
  }
  if (Array.isArray(autos) && merged.length < 8) {
    var dismissed = readDismissedAutoHosts();
    for (var j = 0; j < autos.length && merged.length < 8; j++) {
      var a = autos[j];
      var ah = normalizeSiteHost(a.url);
      if (!ah || seen[ah] || dismissed[ah]) continue;
      seen[ah] = true;
      merged.push({
        title: a.title || '',
        url: a.url || '',
        host: a.host || '',
        visited: true,
        auto: true,
        pinIndex: -1
      });
    }
  }
  return merged;
}

function shortcutListSignature(list) {
  var parts = [];
  for (var i = 0; i < list.length; i++) {
    var it = list[i];
    parts.push([it.url, it.title, it.host, it.auto ? '1' : '0',
                it.visited ? '1' : '0', String(it.pinIndex)].join('\t'));
  }
  return parts.join('\n');
}

function renderDockShortcuts() {
  var ul = el('shortcuts');
  var list = mergeDockShortcuts(pinnedShortcuts, autoCandidates);
  var sig = shortcutListSignature(list);
  if (tilesShown && sig === lastShortcutSig) {
    return;
  }
  lastShortcutSig = sig;
  ul.replaceChildren();
  shortcutList = list.slice();
  shortcutCount = list.length;
  // Only the first time: a tile added or removed later should not make
  // the whole strip arrive again.
  ul.classList.toggle('appear', !tilesShown);
  tilesShown = true;
  el('pinned').classList.toggle('empty', list.length === 0);
  list.forEach(function(item, index) {
    var li = node('li');
    li.style.setProperty('--i', index);
    if (item.auto) li.dataset.auto = '1';
    var a = node('a', 'shortcut');
    a.href = item.url;
    var name = item.title || item.host;
    a.title = name;
    var mark = node('span', 'shortcut-mark');
    populateSiteMark(mark, item, 18, 16);
    a.append(mark, node('span', 'name', name));
    a.setAttribute('aria-label', name);
    var editBtn = node('button', 'tile-action edit-tile');
    editBtn.type = 'button';
    editBtn.append(glyph(PENCIL_ICON, 11));
    editBtn.setAttribute('aria-label',
        item.auto
            ? tFmt('newtab.action_pin_item', 'Pin {0}', [name])
            : tFmt('newtab.action_edit_item', 'Edit {0}', [name]));
    editBtn.addEventListener('click', function() {
      openEditForm(index);
    });
    var remove = node('button', 'tile-action remove');
    remove.type = 'button';
    remove.append(glyph(CROSS_ICON, 12));
    remove.setAttribute('aria-label',
                        tFmt('newtab.action_remove_item', 'Remove {0}', [name]));
    remove.addEventListener('click', function() {
      if (item.auto) {
        dismissAutoHost(item.url);
        renderDockShortcuts();
      } else {
        chrome.send('removeShortcut', [item.pinIndex]);
      }
    });
    li.append(a, editBtn, remove);
    ul.append(li);
  });
  if (list.length < 8) {
    var li = node('li', 'add-cell');
    li.style.setProperty('--i', list.length);
    var add = node('button', 'shortcut add');
    add.type = 'button';
    add.id = 'add-open';
    var addLabel = t('newtab.add_shortcut', 'Add shortcut');
    add.title = addLabel;
    add.setAttribute('aria-label', addLabel);
    var mark = node('span', 'shortcut-mark');
    mark.append(glyph(PLUS_ICON, 14));
    add.append(mark, node('span', 'name', t('newtab.btn_add', 'Add')));
    add.addEventListener('click', openForm);
    li.append(add);
    ul.append(li);
  }
}

function showShortcuts(list, autos) {
  pinnedShortcuts = Array.isArray(list) ? list.slice() : [];
  autoCandidates = Array.isArray(autos) ? autos.slice() : [];
  renderDockShortcuts();
}

function openForm() {
  editingIndex = -1;
  editingAuto = null;
  el('add-heading').textContent = t('newtab.add_shortcut', 'Add shortcut');
  el('add-submit').textContent = t('newtab.btn_add', 'Add');
  el('add-remove').hidden = true;
  el('add-title').value = '';
  el('add-url').value = '';
  el('add-bad').hidden = true;
  el('shortcut-modal').hidden = false;
  el('add-form').hidden = false;
  el('add-title').focus();
}

function openEditForm(index) {
  var item = shortcutList[index];
  if (!item) return;
  if (item.auto) {
    editingIndex = -1;
    editingAuto = item;
    el('add-heading').textContent = t('newtab.pin_shortcut', 'Pin shortcut');
    el('add-submit').textContent = t('newtab.btn_pin', 'Pin');
  } else {
    editingIndex = item.pinIndex;
    editingAuto = null;
    el('add-heading').textContent = t('newtab.edit_shortcut', 'Edit shortcut');
    el('add-submit').textContent = t('newtab.btn_save', 'Save');
  }
  el('add-remove').hidden = false;
  el('add-title').value = item.title || '';
  el('add-url').value = item.url || '';
  el('add-bad').hidden = true;
  el('shortcut-modal').hidden = false;
  el('add-form').hidden = false;
  el('add-title').focus();
}

function closeForm() {
  editingIndex = -1;
  editingAuto = null;
  el('shortcut-modal').hidden = true;
  el('add-form').hidden = true;
  el('add-title').value = '';
  el('add-url').value = '';
  var open = el('add-open');
  if (open) open.focus();
}

el('add-form').addEventListener('submit', function(e) {
  e.preventDefault();
  if (editingIndex >= 0) {
    chrome.send('editShortcut',
                [editingIndex, el('add-title').value, el('add-url').value]);
  } else {
    undismissAutoHost(el('add-url').value);
    chrome.send('addShortcut', [el('add-title').value, el('add-url').value]);
  }
});
el('add-cancel').addEventListener('click', closeForm);
el('add-remove').addEventListener('click', function() {
  if (editingAuto) {
    var target = editingAuto;
    closeForm();
    dismissAutoHost(target.url);
    renderDockShortcuts();
  } else if (editingIndex >= 0) {
    var idx = editingIndex;
    closeForm();
    chrome.send('removeShortcut', [idx]);
  }
});
el('shortcut-modal').addEventListener('click', function(e) {
  if (e.target === el('shortcut-modal')) {
    closeForm();
  }
});

document.addEventListener('keydown', function(e) {
  if (e.key !== 'Escape') return;
  if (!el('shortcut-modal').hidden) {
    e.preventDefault();
    closeForm();
  } else if (!recentPanel.hidden) {
    e.preventDefault();
    setRecentOpen(false, true);
  } else if (!customizePanel.hidden) {
    e.preventDefault();
    setCustomizeOpen(false, true);
  }
});

// Today, Yesterday, a weekday within the week, a date before that.
function whenText(ms) {
  var then = new Date(ms);
  var day = new Date(ms);
  day.setHours(0, 0, 0, 0);
  var today = new Date();
  today.setHours(0, 0, 0, 0);
  var days = Math.round((today - day) / 86400000);
  if (days <= 0) return t('newtab.today', 'Today');
  if (days === 1) return t('newtab.yesterday', 'Yesterday');
  var pageLang = (document.documentElement && document.documentElement.lang) || undefined;
  if (days < 7) return then.toLocaleDateString(pageLang, {weekday: 'long'});
  return then.toLocaleDateString(pageLang, {day: 'numeric', month: 'short'});
}

// The last few pages from history. Titles come from the sites, so they
// only ever go in as text.
window.loadRecent = function(list) {
  lastRecentList = Array.isArray(list) ? list.slice() : [];
  var ul = el('recent-list');
  ul.replaceChildren();
  lastRecentList.forEach(function(item) {
    var li = node('li');
    var a = node('a', 'recent-row');
    a.href = item.url;
    var mark = node('span', 'recent-mark');
    mark.setAttribute('aria-hidden', 'true');
    populateSiteMark(mark, {
      url: item.url,
      host: item.host,
      title: item.title,
      visited: true
    }, 20, 16);
    a.append(mark,
             node('span', 'title', item.title || item.host),
             node('span', 'site', item.host),
             node('span', 'when', whenText(item.when)));
    li.append(a);
    ul.append(li);
  });
  el('recent-count').textContent = String(lastRecentList.length);
  var empty = lastRecentList.length === 0;
  recentBtn.hidden = empty;
  if (empty && !recentPanel.hidden) {
    setRecentOpen(false, false);
  }
};

// Only claims a state the browser can actually back up: real status from
// the scam and ad-blocking services, never a guess. When everything is
// healthy, the toolbar already shows Protected so the bottom dock stays
// clean; if a service fails, the dock surfaces a Needs attention alert link.
function showProtection(p) {
  var box = el('protection');
  var text = el('protection-text');
  var scamOk = p.scam === 'ready' || p.scam === 'off';
  var ready = scamOk && p.ads === 'ready';
  var failed = p.scam === 'failed' || p.ads === 'failed';
  if (failed) {
    document.documentElement.dataset.protectionState = 'failed';
    box.hidden = false;
    box.classList.add('off');
    text.textContent = t('newtab.needs_attention', 'Needs attention');
  } else if (ready) {
    document.documentElement.dataset.protectionState = 'ready';
    box.hidden = true;
    box.classList.remove('off');
    text.textContent = t('newtab.protected', 'Protected');
  } else {
    document.documentElement.dataset.protectionState = 'loading';
    box.hidden = true;
    setTimeout(function() { chrome.send('getProtection'); }, 2000);
  }
}

// boring: Accounts. Chips for the accounts the person keeps (Settings,
// Accounts), in their order. Names are the person's own text, so they only
// ever go in as text. A chip asks the browser to open that account's mail
// in this tab by id; the address never reaches the page. null means this
// window shows none (Incognito, guest).
var ACCOUNT_COLOURS = [
  'var(--accent)',
  'var(--color-tab-group-tab-strip-frame-active-cyan, light-dark(#0f6f66, #6fcfc4))',
  'var(--color-tab-group-tab-strip-frame-active-blue, light-dark(#2f5fb3, #8ab4f8))',
  'var(--color-tab-group-tab-strip-frame-active-red, light-dark(#b3261e, #f28b82))',
  'var(--color-tab-group-tab-strip-frame-active-yellow, light-dark(#835c00, #f2c35b))',
  'var(--color-tab-group-tab-strip-frame-active-green, light-dark(#1e7a3c, #7fcf96))',
  'var(--color-tab-group-tab-strip-frame-active-pink, light-dark(#ad2f69, #f48fb9))',
  'var(--color-tab-group-tab-strip-frame-active-purple, light-dark(#6b45b8, #c3a6f5))',
  'var(--color-tab-group-tab-strip-frame-active-orange, light-dark(#9c4700, #f5a35c))'
];
window.loadAccounts = function(list) {
  var row = el('accounts');
  row.replaceChildren();
  // When no accounts are configured (or off the record), keep the sky clean;
  // the toolbar Accounts button already handles adding the first account.
  if (!list || list.length === 0) return;
  list.forEach(function(item, index) {
    var chip = node('button', 'chip');
    chip.type = 'button';
    var mark = node('span', 'chip-mark', item.initial);
    mark.setAttribute('aria-hidden', 'true');
    var colour = index === 0 ? 0 : 1 + (index - 1) % (ACCOUNT_COLOURS.length - 1);
    mark.style.background = ACCOUNT_COLOURS[colour];
    if (colour === 0) {
      mark.style.color = 'var(--color-sys-on-primary, var(--solid-ink))';
    }
    chip.append(mark, node('span', 'name', item.name),
                node('span', 'provider', item.provider));
    chip.setAttribute('aria-label', item.name + ', ' + item.provider + ' mail');
    chip.addEventListener('click', function() {
      chrome.send('openAccount', [item.id]);
    });
    row.append(chip);
  });
  var add = node('a', 'chip add');
  add.href = 'chrome://settings/accounts';
  var plus = glyph(PLUS_ICON, 14);
  plus.setAttribute('stroke-width', '1.7');
  add.append(plus, t('newtab.add_account', 'Add account'));
  row.append(add);
};
// boring: end Accounts.

window.loadShortcuts = function(list, added, rejected, autoSites) {
  showShortcuts(list, autoSites);
  if (rejected) {
    el('add-bad').hidden = false;
    el('add-url').focus();
  } else if (added) {
    closeForm();
  }
};
var colorSeq = 0;
function refreshThemeColors() {
  var seq = ++colorSeq;
  var old = document.querySelector(
      'link[rel="stylesheet"][href^="chrome://theme/colors.css"]');
  if (!old || !old.parentNode) return;
  var next = document.createElement('link');
  next.rel = 'stylesheet';
  next.href = 'chrome://theme/colors.css?sets=ui,chrome&v=' + seq;
  next.onload = function() {
    if (seq !== colorSeq) { next.remove(); return; }
    var links = document.querySelectorAll(
        'link[rel="stylesheet"][href^="chrome://theme/colors.css"]');
    for (var i = 0; i < links.length; i++) {
      if (links[i] !== next) links[i].remove();
    }
  };
  next.onerror = function() { next.remove(); };
  old.parentNode.insertBefore(next, old.nextSibling);
}
window.refreshThemeColors = refreshThemeColors;

window.loadProtection = showProtection;
// Test only, see kSearchMenuTestSwitch.
window.searchMenuTestResult = function(result) {
  window.lastSearchMenuTest = result;
};
// Test only, see kPassportTestSwitch (cui-passport).
window.passportTestResult = function(result) {
  window.lastPassportTest = result;
};
chrome.send('getSearch');
chrome.send('getAccounts');
chrome.send('getShortcuts');
chrome.send('getRecent');
chrome.send('getProtection');
)SCRIPT";

template <typename Status>
const char* StatusName(Status status) {
  switch (status) {
    case Status::kReady:
      return "ready";
    case Status::kFailed:
      return "failed";
    case Status::kLoading:
      return "loading";
  }
  return "loading";
}

// Turns what a person typed into a web address, or an empty GURL when it
// is not one. Only http and https: a shortcut must never run script or
// open a local file.
GURL ShortcutUrl(const std::string& typed) {
  std::string text(base::TrimWhitespaceASCII(typed, base::TRIM_ALL));
  if (text.empty()) {
    return GURL();
  }
  GURL url(text);
  if (!url.is_valid() || !url.has_scheme() || !url.has_host()) {
    url = GURL("https://" + text);
  }
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS() || !url.has_host() ||
      url.host().find('.') == std::string::npos) {
    return GURL();
  }
  return url;
}

// A shortcut address a person could never type into the add form above
// (that only ever accepts http/https), but that our own code is willing
// to seed as a default: one of our own settings pages.
bool IsAllowedInternalShortcut(const GURL& url) {
  return url.is_valid() && url.SchemeIs(content::kChromeUIScheme) &&
         url.host() == "settings" && url.path() == "/reading";
}

struct DefaultSearchInfo {
  std::string name;
  std::string url_template;
};

DefaultSearchInfo ResolveDefaultSearch(content::BrowserContext* context,
                                       PrefService* prefs) {
  const std::vector<SearchEngine> engines = GetSearchEngines(context);
  for (const SearchEngine& engine : engines) {
    if (engine.is_default) {
      return {engine.name, engine.url};
    }
  }
  if (prefs) {
    for (const char* pref_name : kSearchEnginePrefs) {
      if (!prefs->FindPreference(pref_name)) {
        continue;
      }
      const base::DictValue& dict = prefs->GetDict(pref_name);
      const std::string* url = dict.FindString("url");
      const std::string* name = dict.FindString("short_name");
      if (url && !url->empty() &&
          url->find("{searchTerms}") != std::string::npos) {
        return {name ? *name : std::string(), *url};
      }
    }
  }
  return {kDefaultSearchName, kDefaultSearchTemplate};
}

// Builds a concrete search URL from an engine template (with {searchTerms})
// and the user's query. Returns an empty GURL if the result is not HTTP(S).
GURL BuildSearchUrl(const std::string& url_template, const std::string& query) {
  const std::string terms = "{searchTerms}";
  size_t at = url_template.find(terms);
  if (at == std::string::npos) {
    return GURL();
  }
  std::string out = url_template;
  base::ReplaceSubstringsAfterOffset(&out, 0, "{google:baseURL}",
                                     "https://www.google.com/");
  base::ReplaceSubstringsAfterOffset(&out, 0, "{inputEncoding}", "UTF-8");
  base::ReplaceSubstringsAfterOffset(&out, 0, "{outputEncoding}", "UTF-8");
  const std::string encoded =
      base::EscapeQueryParamValue(query, /*use_plus=*/true);
  base::ReplaceSubstringsAfterOffset(&out, 0, terms, encoded);
  // Strip any remaining optional template tokens like {google:RLZ}.
  while ((at = out.find('{')) != std::string::npos) {
    const size_t end = out.find('}', at);
    if (end == std::string::npos) {
      return GURL();
    }
    out.erase(at, end - at + 1);
  }
  GURL parsed(out);
  return parsed.is_valid() && parsed.SchemeIsHTTPOrHTTPS() ? parsed : GURL();
}

bool HasAlphabeticOrPunycodeTld(std::string_view host) {
  const size_t dot = host.rfind('.');
  if (dot == std::string_view::npos || dot + 1 >= host.size()) {
    return false;
  }
  const std::string_view tld = host.substr(dot + 1);
  if (tld.size() >= 6 &&
      base::StartsWith(tld, "xn--", base::CompareCase::INSENSITIVE_ASCII)) {
    return true;
  }
  if (tld.size() < 2) {
    return false;
  }
  for (char c : tld) {
    if (!std::isalpha(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

// Returns a navigable direct URL when user input clearly looks like an
// address (explicit http/https/chrome scheme, localhost, IP address, or
// domain without whitespace), or an empty GURL to treat input as a search.
GURL TryDirectUrl(std::string_view text) {
  if (text.empty() || text.find_first_of(" \t\r\n") != std::string_view::npos) {
    return GURL();
  }
  if (text.find("://") != std::string_view::npos) {
    GURL direct(text);
    if (direct.is_valid() &&
        (direct.SchemeIsHTTPOrHTTPS() ||
         direct.SchemeIs(content::kChromeUIScheme))) {
      return direct;
    }
    return GURL();
  }
  if (base::EqualsCaseInsensitiveASCII(text, "localhost") ||
      base::StartsWith(text, "localhost:", base::CompareCase::INSENSITIVE_ASCII) ||
      base::StartsWith(text, "localhost/", base::CompareCase::INSENSITIVE_ASCII)) {
    GURL local(std::string("http://") + std::string(text));
    if (local.is_valid() && local.SchemeIsHTTPOrHTTPS()) {
      return local;
    }
  }
  GURL local_ip(std::string("http://") + std::string(text));
  if (local_ip.is_valid() && local_ip.HostIsIPAddress()) {
    return local_ip;
  }
  if (text.find('.') != std::string_view::npos && !text.starts_with('.') &&
      !text.ends_with('.') && text.find("..") == std::string_view::npos) {
    // Reject non-web schemes such as javascript:foo.bar before prefixing https.
    const size_t colon = text.find(':');
    const size_t slash = text.find('/');
    const size_t dot = text.find('.');
    if (colon != std::string_view::npos &&
        (slash == std::string_view::npos || colon < slash) &&
        colon < dot) {
      return GURL();
    }
    GURL web(std::string("https://") + std::string(text));
    if (web.is_valid() && web.SchemeIsHTTPOrHTTPS() && web.has_host() &&
        HasAlphabeticOrPunycodeTld(web.host())) {
      return web;
    }
  }
  return GURL();
}

std::string NormalizeSiteHost(const GURL& url) {
  if (!url.is_valid() || !url.has_host()) {
    return std::string();
  }
  std::string host = base::ToLowerASCII(url.host());
  if (base::StartsWith(host, "www.")) {
    host.erase(0, 4);
  }
  return host;
}

bool IsSearchResultsUrl(const GURL& url) {
  if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS() || !url.has_query()) {
    return false;
  }
  const std::string host = NormalizeSiteHost(url);
  const bool is_search_host =
      host == "duckduckgo.com" || host == "kagi.com" ||
      host == "startpage.com" || host == "ecosia.org" ||
      host == "bing.com" || host == "search.brave.com" ||
      host == "search.yahoo.com" || host == "google.com" ||
      base::StartsWith(host, "google.") ||
      base::EndsWith(host, ".google.com");
  if (!is_search_host) {
    return false;
  }
  const std::string_view path = url.path();
  return path == "/" || path == "/search" || path == "/web" ||
         path == "/do/search" || path == "/sp/search" ||
         base::StartsWith(path, "/search");
}

std::string AutoSiteTitle(const std::string& normalized_host,
                          const std::u16string& page_title,
                          const GURL& page_url) {
  if (page_url.path() == "/" && !page_title.empty()) {
    std::string title(
        base::TrimWhitespaceASCII(base::UTF16ToUTF8(page_title), base::TRIM_ALL));
    if (!title.empty() && title.size() <= kMaxTitleLength) {
      return title;
    }
  }
  if (normalized_host.empty()) {
    return std::string();
  }
  std::string label = normalized_host;
  label[0] = static_cast<char>(
      std::toupper(static_cast<unsigned char>(label[0])));
  return label;
}

base::ListValue BuildAutoSiteCandidates(
    const std::vector<RecentPage>& pages,
    const std::set<std::string>& pinned_hosts) {
  struct HostEntry {
    std::string host;
    std::string title;
    GURL url;
    size_t count = 0;
    base::Time latest_when;
  };
  std::map<std::string, HostEntry> by_host;
  for (const RecentPage& page : pages) {
    if (!page.url.SchemeIsHTTPOrHTTPS() || !page.url.has_host() ||
        IsSearchResultsUrl(page.url)) {
      continue;
    }
    const std::string norm = NormalizeSiteHost(page.url);
    if (norm.empty() || pinned_hosts.contains(norm)) {
      continue;
    }
    auto it = by_host.find(norm);
    if (it == by_host.end()) {
      HostEntry entry;
      entry.host = page.url.host();
      entry.url = page.url.GetWithEmptyPath();
      entry.title = AutoSiteTitle(norm, page.title, page.url);
      entry.count = 1;
      entry.latest_when = page.when;
      by_host.emplace(norm, std::move(entry));
    } else {
      it->second.count++;
      if (page.when > it->second.latest_when) {
        it->second.latest_when = page.when;
      }
      if (page.url.path() == "/" && !page.title.empty()) {
        it->second.title = AutoSiteTitle(norm, page.title, page.url);
      }
    }
  }
  std::vector<HostEntry> ranked;
  ranked.reserve(by_host.size());
  for (auto& kv : by_host) {
    ranked.push_back(std::move(kv.second));
  }
  std::sort(ranked.begin(), ranked.end(),
            [](const HostEntry& a, const HostEntry& b) {
              if (a.count != b.count) {
                return a.count > b.count;
              }
              return a.latest_when > b.latest_when;
            });
  base::ListValue out;
  for (const HostEntry& entry : ranked) {
    if (out.size() >= kMaxAutoSiteCandidates) {
      break;
    }
    base::DictValue item;
    item.Set("title", entry.title);
    item.Set("url", entry.url.spec());
    item.Set("host", entry.host);
    item.Set("visited", true);
    out.Append(std::move(item));
  }
  return out;
}

// Custom URLDataSource so .webp offline wallpapers are served with exact
// image/webp MIME type and strict offline CSP allowing self, data:, and local
// Chromium favicon DB sources while blocking external network requests.
class NewTabDataSource : public content::URLDataSource {
 public:
  NewTabDataSource() = default;
  ~NewTabDataSource() override = default;

  std::string GetSource() override { return kBoringNewTabHost; }

  bool AllowCaching() override { return false; }

  bool ShouldServeMimeTypeAsContentTypeHeader() override { return true; }

  std::string GetMimeType(const GURL& url) override {
    const std::string_view file_path = url.path();
    if (base::EndsWith(file_path, ".webp",
                       base::CompareCase::INSENSITIVE_ASCII)) {
      return "image/webp";
    }
    if (base::EndsWith(file_path, ".svg",
                       base::CompareCase::INSENSITIVE_ASCII)) {
      return "image/svg+xml";
    }
    if (base::EndsWith(file_path, ".js",
                       base::CompareCase::INSENSITIVE_ASCII)) {
      return "application/javascript";
    }
    if (base::EndsWith(file_path, ".css",
                       base::CompareCase::INSENSITIVE_ASCII)) {
      return "text/css";
    }
    return "text/html";
  }

  std::string GetContentSecurityPolicy(
      network::mojom::CSPDirectiveName directive) override {
    switch (directive) {
      case network::mojom::CSPDirectiveName::ImgSrc:
        return "img-src 'self' data: chrome://favicon2 chrome://favicon;";
      case network::mojom::CSPDirectiveName::FontSrc:
        return "font-src 'self' data:;";
      case network::mojom::CSPDirectiveName::ConnectSrc:
        return "connect-src 'self';";
      default:
        return content::URLDataSource::GetContentSecurityPolicy(directive);
    }
  }

  void StartDataRequest(const GURL& url,
                        const content::WebContents::Getter& wc_getter,
                        GotDataCallback callback) override {
    std::string path = content::URLDataSource::URLToRequestPath(url);
    const size_t query = path.find_first_of("?#");
    if (query != std::string::npos) {
      path.erase(query);
    }
    if (path == "newtab.js") {
      std::move(callback).Run(
          base::MakeRefCounted<base::RefCountedString>(std::string(kScript)));
      return;
    }
    if (path == "i18n.js") {
      const i18n::Locale locale = i18n::ResolveLocaleOrDefault(
          g_browser_process ? g_browser_process->GetApplicationLocale()
                            : std::string_view("en"));
      std::string payload = "window.BORING_I18N = " +
                            i18n::SerializeWebUiStringsJson(locale, "newtab.") +
                            ";\n";
      std::move(callback).Run(
          base::MakeRefCounted<base::RefCountedString>(std::move(payload)));
      return;
    }
    if (path == "brand.svg") {
      std::move(callback).Run(base::MakeRefCounted<base::RefCountedString>(
          std::string(branding::kBrandTileSvg)));
      return;
    }
    if (path == "wallpapers/twilight-forest.webp") {
      std::move(callback).Run(
          base::MakeRefCounted<base::RefCountedStaticMemory>(
              base::span<const uint8_t>(
                  newtab_wallpapers::kTwilightForestWebp)));
      return;
    }
    if (path == "wallpapers/glacier-dusk.webp") {
      std::move(callback).Run(
          base::MakeRefCounted<base::RefCountedStaticMemory>(
              base::span<const uint8_t>(newtab_wallpapers::kGlacierDuskWebp)));
      return;
    }
    if (path == "wallpapers/alpine-dawn.webp") {
      std::move(callback).Run(
          base::MakeRefCounted<base::RefCountedStaticMemory>(
              base::span<const uint8_t>(newtab_wallpapers::kAlpineDawnWebp)));
      return;
    }
    if (path.empty()) {
      const i18n::Locale locale = i18n::ResolveLocaleOrDefault(
          g_browser_process ? g_browser_process->GetApplicationLocale()
                            : std::string_view("en"));
      std::move(callback).Run(base::MakeRefCounted<base::RefCountedString>(
          i18n::LocalizeHtmlLang(kPage, locale)));
      return;
    }
    std::move(callback).Run(nullptr);
  }
};

class NewTabMessageHandler : public content::WebUIMessageHandler,
                             public content::WebContentsObserver {
 public:
  NewTabMessageHandler() = default;
  ~NewTabMessageHandler() override = default;

  void OnJavascriptAllowed() override {
    Observe(web_ui()->GetWebContents());
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
  }

  void OnColorProviderChanged() override {
    if (IsJavascriptAllowed()) {
      CallJavascriptFunction("refreshThemeColors");
    }
  }

  void OnVisibilityChanged(content::Visibility visibility) override {
    if (visibility == content::Visibility::VISIBLE && IsJavascriptAllowed()) {
      HandleGetRecent(base::ListValue());
    }
  }

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "getSearch",
        base::BindRepeating(&NewTabMessageHandler::HandleGetSearch,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "search",
        base::BindRepeating(&NewTabMessageHandler::HandleSearch,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "aiMode",
        base::BindRepeating(&NewTabMessageHandler::HandleAiMode,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getShortcuts",
        base::BindRepeating(&NewTabMessageHandler::HandleGetShortcuts,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addShortcut",
        base::BindRepeating(&NewTabMessageHandler::HandleAddShortcut,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "editShortcut",
        base::BindRepeating(&NewTabMessageHandler::HandleEditShortcut,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeShortcut",
        base::BindRepeating(&NewTabMessageHandler::HandleRemoveShortcut,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getRecent",
        base::BindRepeating(&NewTabMessageHandler::HandleGetRecent,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getProtection",
        base::BindRepeating(&NewTabMessageHandler::HandleGetProtection,
                            base::Unretained(this)));
    // boring: Accounts.
    web_ui()->RegisterMessageCallback(
        "getAccounts",
        base::BindRepeating(&NewTabMessageHandler::HandleGetAccounts,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "openAccount",
        base::BindRepeating(&NewTabMessageHandler::HandleOpenAccount,
                            base::Unretained(this)));
    // Forget this session, or any other history deletion, empties the rows
    // of a page that is already open, not only of the next one.
    history_watch_ = WatchHistoryDeletions(
        web_ui()->GetWebContents(),
        base::BindRepeating(&NewTabMessageHandler::OnHistoryDeleted,
                            weak_factory_.GetWeakPtr()));
    // Test only: nothing a page can ask for without the switch. Drives the
    // address bar's engine menu (smoke_search_menu.py).
    if (base::CommandLine::ForCurrentProcess()->HasSwitch(
            kSearchMenuTestSwitch)) {
      web_ui()->RegisterMessageCallback(
          "searchMenuTest",
          base::BindRepeating(&NewTabMessageHandler::HandleSearchMenuTest,
                              base::Unretained(this)));
    }
    // cui-passport: test only, the same way as the search menu above.
    if (base::CommandLine::ForCurrentProcess()->HasSwitch(
            boring::passport::kPassportTestSwitch)) {
      web_ui()->RegisterMessageCallback(
          "passportTest",
          base::BindRepeating(&NewTabMessageHandler::HandlePassportTest,
                              base::Unretained(this)));
    }
  }

 private:
  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void SendSearchInfo() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const DefaultSearchInfo info = ResolveDefaultSearch(context, GetPrefs());
    base::DictValue out;
    out.Set("searchEngineName", info.name);
    out.Set("searchEngineUrl", info.url_template);
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadSearch", out);
  }

  void HandleGetSearch(const base::ListValue& args) {
    if (!search_registrar_.prefs() && GetPrefs()) {
      PrefService* prefs = GetPrefs();
      search_registrar_.Init(prefs);
      for (const char* pref_name : kSearchEnginePrefs) {
        if (prefs->FindPreference(pref_name)) {
          search_registrar_.Add(
              pref_name,
              base::BindRepeating(&NewTabMessageHandler::SendSearchInfo,
                                  base::Unretained(this)));
        }
      }
    }
    SendSearchInfo();
  }

  void HandleSearch(const base::ListValue& args) {
    if (args.empty() || !args[0].is_string()) {
      return;
    }
    std::string text(
        base::TrimWhitespaceASCII(args[0].GetString(), base::TRIM_ALL));
    if (text.empty()) {
      return;
    }
    GURL target = TryDirectUrl(text);
    ui::PageTransition transition = ui::PAGE_TRANSITION_TYPED;
    if (!target.is_valid()) {
      content::BrowserContext* context =
          web_ui()->GetWebContents()->GetBrowserContext();
      const DefaultSearchInfo info = ResolveDefaultSearch(context, GetPrefs());
      target = BuildSearchUrl(info.url_template, text);
      if (!target.is_valid()) {
        target = BuildSearchUrl(kDefaultSearchTemplate, text);
      }
      transition = ui::PAGE_TRANSITION_GENERATED;
    }
    if (!target.is_valid()) {
      return;
    }
    web_ui()->GetWebContents()->OpenURL(
        content::OpenURLParams(target, content::Referrer(),
                               WindowOpenDisposition::kCurrentTab, transition,
                               /*is_renderer_initiated=*/false),
        /*navigation_handle_callback=*/{});
  }

  // Opens Google AI Mode for a typed query, or Google Gemini directly when
  // clicked with an empty search box (matching Chrome's AI Mode / Gemini flow).
  void HandleAiMode(const base::ListValue& args) {
    std::string text;
    if (!args.empty() && args[0].is_string()) {
      text = std::string(
          base::TrimWhitespaceASCII(args[0].GetString(), base::TRIM_ALL));
    }
    const GURL target =
        text.empty()
            ? GURL(kGeminiAppUrl)
            : GURL(std::string(kAiModeSearchPrefix) +
                   base::EscapeQueryParamValue(text, /*use_plus=*/true));
    if (!target.is_valid()) {
      return;
    }
    web_ui()->GetWebContents()->OpenURL(
        content::OpenURLParams(target, content::Referrer(),
                               WindowOpenDisposition::kCurrentTab,
                               ui::PAGE_TRANSITION_GENERATED,
                               /*is_renderer_initiated=*/false),
        /*navigation_handle_callback=*/{});
  }

  void SendShortcuts(bool added, bool rejected) {
    base::ListValue list;
    std::set<std::string> pinned_hosts;
    std::set<std::string> visited_hosts;
    for (const RecentPage& page : recent_pages_) {
      const std::string norm = NormalizeSiteHost(page.url);
      if (!norm.empty()) {
        visited_hosts.insert(norm);
      }
    }
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& item : prefs->GetList(kNewTabShortcutsPref)) {
        if (!item.is_dict()) {
          continue;
        }
        const std::string* title = item.GetDict().FindString("title");
        const std::string* url = item.GetDict().FindString("url");
        // Checked again on the way out, in case the profile was edited
        // by hand. A default we seeded ourselves (see
        // EnsureDefaultShortcuts) can point at one of our own settings
        // pages; anything else has to be a plain http(s) address.
        GURL parsed = url ? ShortcutUrl(*url) : GURL();
        if (!parsed.is_valid() && url) {
          GURL internal(*url);
          if (IsAllowedInternalShortcut(internal)) {
            parsed = internal;
          }
        }
        if (!parsed.is_valid()) {
          continue;
        }
        const std::string norm = NormalizeSiteHost(parsed);
        if (!norm.empty()) {
          pinned_hosts.insert(norm);
        }
        base::DictValue out;
        out.Set("title", title ? *title : std::string());
        out.Set("url", parsed.spec());
        out.Set("host", parsed.host());
        out.Set("visited", !norm.empty() && visited_hosts.contains(norm));
        list.Append(std::move(out));
      }
    }
    base::ListValue auto_sites =
        BuildAutoSiteCandidates(recent_pages_, pinned_hosts);
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe(
        "loadShortcuts", list, base::Value(added), base::Value(rejected),
        auto_sites);
  }

  void HandleGetShortcuts(const base::ListValue& args) {
    EnsureDefaultShortcuts(GetPrefs());
    SendShortcuts(/*added=*/false, /*rejected=*/false);
  }

  // Writes the two default shortcuts the very first time this page loads
  // on a profile, and never again. Once boring.newtab.defaults_seeded is
  // set, a person's own edits, including removing everything, are never
  // quietly put back.
  void EnsureDefaultShortcuts(PrefService* prefs) {
    if (!prefs || prefs->GetBoolean(kNewTabDefaultsSeededPref)) {
      return;
    }
    {
      ScopedListPrefUpdate update(prefs, kNewTabShortcutsPref);
      if (update->empty()) {
        base::DictValue reading;
        reading.Set("title", kDefaultReadingTitle);
        reading.Set("url", kDefaultReadingUrl);
        update->Append(std::move(reading));
        base::DictValue wiki;
        wiki.Set("title", kDefaultWikipediaTitle);
        wiki.Set("url", kDefaultWikipediaUrl);
        update->Append(std::move(wiki));
      }
    }
    prefs->SetBoolean(kNewTabDefaultsSeededPref, true);
  }

  void HandleAddShortcut(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!prefs || args.size() < 2 || !args[0].is_string() ||
        !args[1].is_string()) {
      return;
    }
    GURL url = ShortcutUrl(args[1].GetString());
    if (!url.is_valid()) {
      SendShortcuts(/*added=*/false, /*rejected=*/true);
      return;
    }
    std::string title(
        base::TrimWhitespaceASCII(args[0].GetString(), base::TRIM_ALL));
    // Cut on a character boundary, as the recent rows are.
    if (title.size() > kMaxTitleLength) {
      title.resize(base::TruncateUTF8ToByteSize(title, kMaxTitleLength).size());
    }
    {
      ScopedListPrefUpdate update(prefs, kNewTabShortcutsPref);
      if (update->size() >= kMaxShortcuts) {
        SendShortcuts(/*added=*/false, /*rejected=*/false);
        return;
      }
      base::DictValue item;
      item.Set("title", title);
      item.Set("url", url.spec());
      update->Append(std::move(item));
    }
    SendShortcuts(/*added=*/true, /*rejected=*/false);
  }

  void HandleEditShortcut(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!prefs || args.size() < 3 || !args[0].is_int() ||
        !args[1].is_string() || !args[2].is_string()) {
      return;
    }
    const int index = args[0].GetInt();
    GURL url = ShortcutUrl(args[2].GetString());
    if (!url.is_valid()) {
      GURL internal(
          base::TrimWhitespaceASCII(args[2].GetString(), base::TRIM_ALL));
      if (IsAllowedInternalShortcut(internal)) {
        url = internal;
      }
    }
    if (!url.is_valid()) {
      SendShortcuts(/*added=*/false, /*rejected=*/true);
      return;
    }
    std::string title(
        base::TrimWhitespaceASCII(args[1].GetString(), base::TRIM_ALL));
    if (title.size() > kMaxTitleLength) {
      title.resize(base::TruncateUTF8ToByteSize(title, kMaxTitleLength).size());
    }
    {
      ScopedListPrefUpdate update(prefs, kNewTabShortcutsPref);
      if (index < 0 || static_cast<size_t>(index) >= update->size()) {
        SendShortcuts(/*added=*/false, /*rejected=*/false);
        return;
      }
      base::DictValue item;
      item.Set("title", title);
      item.Set("url", url.spec());
      (*update)[static_cast<size_t>(index)] = base::Value(std::move(item));
    }
    SendShortcuts(/*added=*/true, /*rejected=*/false);
  }

  void HandleRemoveShortcut(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && !args.empty() && args[0].is_int()) {
      int index = args[0].GetInt();
      ScopedListPrefUpdate update(prefs, kNewTabShortcutsPref);
      if (index >= 0 && static_cast<size_t>(index) < update->size()) {
        update->erase(update->begin() + index);
      }
    }
    SendShortcuts(/*added=*/false, /*rejected=*/false);
  }

  // "Pick up where you left off": the last few web pages in history, plus
  // aggregated top-visited hosts for automatic dock icons.
  void HandleGetRecent(const base::ListValue& args) {
    tracker_.TryCancelAll();
    GetRecentPagesForPage(
        web_ui()->GetWebContents(), kMaxHistoryFetch, &tracker_,
        base::BindOnce(&NewTabMessageHandler::OnRecentPages,
                       weak_factory_.GetWeakPtr()));
  }

  void OnRecentPages(std::vector<RecentPage> pages) {
    recent_pages_ = std::move(pages);
    base::ListValue list;
    for (const RecentPage& page : recent_pages_) {
      // Checked again here: only a web address becomes a link.
      if (!page.url.SchemeIsHTTPOrHTTPS()) {
        continue;
      }
      std::string title = base::UTF16ToUTF8(page.title);
      // Cut on a character boundary, never inside one: a half character
      // is not UTF-8, and base::Value refuses it.
      if (title.size() > kMaxRecentTitleLength) {
        title.resize(
            base::TruncateUTF8ToByteSize(title, kMaxRecentTitleLength).size());
      }
      base::DictValue item;
      item.Set("title", title);
      item.Set("url", page.url.spec());
      item.Set("host", page.url.host());
      item.Set("when", page.when.InMillisecondsFSinceUnixEpoch());
      list.Append(std::move(item));
      if (list.size() >= kMaxRecentPages) {
        break;
      }
    }
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadRecent", list);
    SendShortcuts(/*added=*/false, /*rejected=*/false);
  }

  void OnHistoryDeleted() {
    recent_pages_.clear();
    if (IsJavascriptAllowed()) {
      HandleGetRecent(base::ListValue());
    }
  }

  void HandleSearchMenuTest(const base::ListValue& args) {
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe(
        "searchMenuTestResult",
        RunSearchEngineMenuTestCommand(web_ui()->GetWebContents(), args));
  }

  // cui-passport.
  void HandlePassportTest(const base::ListValue& args) {
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe(
        "passportTestResult",
        boring::passport::RunPassportTestCommand(web_ui()->GetWebContents(),
                                                 args));
  }

  void HandleGetProtection(const base::ListValue& args) {
    ScamService* scam = ScamService::GetInstance();
    AdblockService* ads = AdblockService::GetInstance();
    if (kScamBlockingAvailable) {
      scam->EnsureLoading();
    }
    ads->EnsureLoading();
    base::DictValue out;
    out.Set("scam",
            kScamBlockingAvailable ? StatusName(scam->status()) : "off");
    out.Set("ads", StatusName(ads->status()));
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadProtection", out);
  }

  // boring: Accounts. The chips: id, initial, name and provider for each
  // account the person keeps, never an address. None in Incognito or guest
  // windows (both are off the record), where nobody is signed in.
  bool ShowsAccounts() {
    return !web_ui()->GetWebContents()->GetBrowserContext()->IsOffTheRecord();
  }

  void SendAccounts() {
    base::Value list;
    if (PrefService* prefs = GetPrefs(); prefs && ShowsAccounts()) {
      base::ListValue chips;
      for (const accounts::Account& account : accounts::GetAccounts(*prefs)) {
        base::DictValue chip;
        chip.Set("id", account.id);
        chip.Set("initial", accounts::Initial(account));
        chip.Set("name", account.name);
        chip.Set("provider", accounts::ProviderName(account));
        chips.Append(std::move(chip));
      }
      list = base::Value(std::move(chips));
    }
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadAccounts", list);
  }

  void HandleGetAccounts(const base::ListValue& args) {
    // Chips follow the list as it changes in the panel or in Settings.
    if (!accounts_registrar_.prefs() && GetPrefs()) {
      accounts_registrar_.Init(GetPrefs());
      accounts_registrar_.Add(
          accounts::kAccountsPref,
          base::BindRepeating(&NewTabMessageHandler::SendAccounts,
                              base::Unretained(this)));
    }
    SendAccounts();
  }

  // [id]. Opens that account's mail in this tab. The page names an account;
  // the address comes from the store, checked again as it is read.
  void HandleOpenAccount(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (!prefs || !ShowsAccounts() || args.size() != 1 || !args[0].is_string()) {
      return;
    }
    std::optional<accounts::Account> account =
        accounts::FindAccount(*prefs, args[0].GetString());
    if (!account || !account->links.mail.is_valid()) {
      return;
    }
    web_ui()->GetWebContents()->OpenURL(
        content::OpenURLParams(account->links.mail, content::Referrer(),
                               WindowOpenDisposition::kCurrentTab,
                               ui::PAGE_TRANSITION_AUTO_BOOKMARK,
                               /*is_renderer_initiated=*/false),
        /*navigation_handle_callback=*/{});
  }

  PrefChangeRegistrar search_registrar_;
  PrefChangeRegistrar accounts_registrar_;
  // boring: end Accounts.

  // Cancels a history query still running when the page goes away.
  base::CancelableTaskTracker tracker_;
  std::vector<RecentPage> recent_pages_;
  std::unique_ptr<HistoryDeletionWatch> history_watch_;
  base::WeakPtrFactory<NewTabMessageHandler> weak_factory_{this};
};

}  // namespace

void RegisterNewTabPrefs(user_prefs::PrefRegistrySyncable* registry) {
  registry->RegisterListPref(kNewTabShortcutsPref);
  registry->RegisterBooleanPref(kNewTabDefaultsSeededPref, false);
}

BoringNewTabUI::BoringNewTabUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::URLDataSource::Add(web_ui->GetWebContents()->GetBrowserContext(),
                              std::make_unique<NewTabDataSource>());
  web_ui->AddMessageHandler(std::make_unique<NewTabMessageHandler>());
}

BoringNewTabUI::~BoringNewTabUI() = default;

BoringNewTabUIConfig::BoringNewTabUIConfig()
    : content::DefaultWebUIConfig<BoringNewTabUI>(content::kChromeUIScheme,
                                                  kBoringNewTabHost) {}

}  // namespace boring
