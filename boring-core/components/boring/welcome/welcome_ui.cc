// Copyright 2026 boring. BSD style license.

#include "components/boring/welcome/welcome_ui.h"

#include <memory>
#include <optional>
#include <string>

#include "base/functional/bind.h"
#include "base/memory/ref_counted_memory.h"
#include "base/memory/weak_ptr.h"
#include "base/task/thread_pool.h"
#include "base/values.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/importer/chromium_profiles.h"
#include "components/boring/importer/extension_inventory.h"
#include "components/boring/importer/firefox_profile_discovery.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_data_source.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/url_constants.h"

namespace boring {

namespace {

constexpr char kPage[] = R"PAGE(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title data-i18n="welcome.title">Welcome to Boring Browser</title>
<link rel="icon" type="image/svg+xml" href="brand.svg">
<link rel="stylesheet" href="chrome://theme/colors.css?sets=ui,chrome">
<style>
  :root { color-scheme: light dark;
    --surface: var(--color-new-tab-page-background, light-dark(#f8f7f4, #151514));
    --paper: var(--color-dialog-background, light-dark(#ffffff, #20201e));
    --ink: var(--color-dialog-foreground, light-dark(#1f1e1c, #ecebe7));
    --muted: var(--color-label-foreground-secondary, light-dark(#5d5a54, #a9a79f));
    --line: var(--color-bubble-border, light-dark(#e2dfd9, #2d2d2a));
    --accent: var(--color-sys-primary, light-dark(#4f46e5, #9b98ff));
    --on-accent: var(--color-sys-on-primary, light-dark(#ffffff, #111110));
    --soft: var(--color-sys-primary-container, light-dark(#f0eeea, #292927));
    --link: var(--color-link-foreground, light-dark(#3b33c9, #b4b2ff));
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
    --glass-surface: var(--color-boring-glass-surface,
        light-dark(rgba(255, 255, 255, 0.55), rgba(28, 28, 26, 0.52)));
    --glass-specular: var(--color-boring-glass-specular,
        light-dark(rgba(255, 255, 255, 0.88), rgba(255, 255, 255, 0.25)));
    --glass-line: var(--color-boring-glass-line,
        light-dark(rgba(255, 255, 255, 0.65), rgba(255, 255, 255, 0.20)));
    --glass-blur: var(--boring-glass-blur, blur(28px) saturate(190%));
    --glass-sheen: linear-gradient(180deg,
        light-dark(rgba(255, 255, 255, 0.34), rgba(255, 255, 255, 0.11)) 0%,
        light-dark(rgba(255, 255, 255, 0.08), rgba(255, 255, 255, 0.03)) 18%,
        transparent 48%);
    --glass-ring: light-dark(rgba(16, 24, 40, 0.07), rgba(0, 0, 0, 0.34));
    --glass-shadow-a: light-dark(rgba(16, 24, 40, 0.05), rgba(0, 0, 0, 0.34));
    --glass-shadow-b: light-dark(rgba(16, 24, 40, 0.12), rgba(0, 0, 0, 0.50));
    --glass-shadow: 0 0 0 1px var(--glass-ring),
        0 2px 6px var(--glass-shadow-a),
        0 14px 36px -8px var(--glass-shadow-b);
    --glass-control: color-mix(in srgb, var(--paper) 68%, transparent);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --link: color-mix(in srgb,
          var(--color-link-foreground, #b4b2ff) 86%, #ffffff);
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
  /* A switch that is turned on shortens the page. The scroll bar's room is
     kept on both sides, so the column never moves. */
  html { scrollbar-gutter: stable both-edges; }
  body { font: 14px/1.6 "Segoe UI", system-ui, sans-serif; margin: 0;
         min-height: 100vh;
         background-color: var(--surface); background-image: var(--glass-mesh);
         background-attachment: fixed; color: var(--ink);
         padding: 4em 1.5em; display: flex; justify-content: center;
         align-items: flex-start; }
  .page { width: 40em; max-width: 100%; }
  .brand { display: block; width: 44px; height: 44px; margin: 0 auto 24px; }
  h1 { font-family: var(--boring-font-display, 'Boring Display',
         'Sitka Display', Georgia, serif);
       font-size: 2.85em; letter-spacing: -0.02em; font-weight: 400;
       line-height: 1.08; margin: 0 0 0.78em; text-align: center; }
  .panel { background-color: var(--glass-surface);
           background-image: var(--glass-sheen);
           backdrop-filter: var(--glass-blur);
           border: 1px solid var(--glass-line);
           border-radius: 12px; padding: 1.3em 1.5em; margin: 0 0 1.2em;
           box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow); }
  .row { display: flex; align-items: center; justify-content: space-between;
         gap: 1em; }
  /* The button keeps its width and its label stays on one line, however
     long the words beside it are. */
  .row > button { flex: none; white-space: nowrap; }
  .option + .option { margin-top: 1.1em; }
  .primary, .secondary { min-height: 40px; padding: 10px 18px;
                          border-radius: 7px; font-weight: 600;
                          font-size: 13px; border: none; cursor: pointer;
                          font-family: inherit; }
  .primary { background: var(--accent); color: var(--on-accent); }
  .secondary { border: 1px solid var(--line); background: var(--glass-control);
               color: var(--ink); }
  .why { margin: 0.2em 0 0; font-size: 13px; color: var(--muted); }
  .done { color: var(--link); font-weight: 600; font-size: 13px;
          margin: 0; }
  a { color: var(--link); font-weight: 600; font-size: 13px;
      text-underline-offset: 3px; }
  .links { display: grid; gap: 0.7em; }
  .links button { justify-self: start; }
  .guide-title { margin: 0 0 0.35em; font-size: 14px; font-weight: 600; }
  .steps { margin: 0.45em 0 0.9em; padding-left: 1.3em; font-size: 13px;
           color: var(--muted); }
  .steps li + li { margin-top: 0.25em; }
  .guide-actions { display: flex; flex-wrap: wrap; gap: 0.7em;
                   align-items: center; }
  .ext-list { list-style: none; margin: 0.8em 0 0; padding: 0;
              display: grid; gap: 0.55em; }
  .ext-item { display: flex; align-items: center; justify-content: space-between;
              gap: 0.8em; padding-top: 0.55em;
              border-top: 1px solid var(--line); font-size: 13px; }
  .ext-meta { min-width: 0; }
  .ext-name { font-weight: 600; }
  .ext-sub { margin: 0.15em 0 0; font-size: 12px; color: var(--muted); }
  .ext-badge { flex: none; padding: 2px 8px; border-radius: 999px;
               background: var(--soft); color: var(--ink); font-size: 12px;
               font-weight: 600; }
  .start { margin-top: 1.5em; display: flex; justify-content: flex-end; }
  /* Press and hover: colour and a small scale only, so input never waits. */
  .primary, .secondary, .text-button {
    transition: background-color 150ms ease-out, color 150ms ease-out,
                border-color 150ms ease-out, transform 150ms ease-out; }
  .primary:active, .secondary:active { transform: scale(0.98); }
  .text-button:active { transform: scale(0.98); }
  @media (hover: hover) {
    .primary:hover { background: color-mix(in srgb, var(--accent) 86%, var(--ink)); }
    .text-button:hover { text-decoration: underline; text-underline-offset: 3px; }
  }
  @media (hover: hover) { .secondary:hover { background: var(--soft); } }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .hidden { display: none; }
  @media (prefers-reduced-motion: reduce) {
    .primary, .secondary, .text-button { transition: none; }
    .primary:active, .secondary:active, .text-button:active { transform: none; }
  }
  @media (prefers-reduced-transparency: reduce),
         (prefers-contrast: more),
         (forced-colors: active) {
    :root {
      --glass-mesh: none; --glass-sheen: none; --glass-blur: none;
      --glass-surface: var(--paper); --glass-specular: transparent;
      --glass-line: var(--line); --glass-control: var(--paper);
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @container style(--boring-glass: 0) {
    body {
      --glass-mesh: none; --glass-sheen: none; --glass-blur: none;
      --glass-control: var(--paper);
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @media (forced-colors: active) {
    button, .panel { border: 1px solid ButtonText; }
    .primary { background: Highlight; color: HighlightText; }
  }
</style>
</head>
<body>
<main class="page">
  <img class="brand" src="brand.svg" width="44" height="44" alt=""
      aria-hidden="true">
  <h1 data-i18n="welcome.title">Welcome to Boring Browser</h1>

  <div class="panel links">
    <button class="secondary hidden" id="import-chromium"
        data-i18n="welcome.import_chrome_edge">Import from Chrome
    or Edge</button>
    <a id="import-other" href="chrome://settings/importData"
        data-i18n="welcome.import_other">Import bookmarks,
    history, and search engines</a>
    <a href="chrome://settings/defaultBrowser"
        data-i18n="welcome.make_default">Make Boring Browser your
    default browser</a>
  </div>

  <div class="panel" id="csv-password-guide">
    <p class="guide-title" data-i18n="welcome.csv_title">Move saved passwords with a CSV file</p>
    <p class="why" data-i18n="welcome.csv_why">Other browsers lock saved passwords to their own app, so
    moving them takes two quick steps using Chromium's built-in Password
    Manager:</p>
    <ol class="steps">
      <li data-i18n="welcome.csv_step1">Export your passwords as a CSV file from Chrome, Edge, Brave, or
      Firefox password settings.</li>
      <li data-i18n="welcome.csv_step2">Open Password Manager below, choose Import passwords, pick the CSV
      file, then delete the temporary CSV file afterward.</li>
    </ol>
    <div class="guide-actions">
      <button class="secondary" id="open-password-manager"
          data-i18n="welcome.open_password_manager">Open Password
      Manager</button>
      <a href="chrome://settings/importData"
          data-i18n="welcome.open_import_settings">Open Import Bookmarks and
      Settings</a>
    </div>
  </div>

  <div class="panel" id="extension-migration">
    <div class="row">
      <div>
        <strong data-i18n="welcome.ext_title">Review extensions from other browsers</strong>
        <p class="why" data-i18n="welcome.ext_why">Read-only check of extension names in Chrome, Edge,
        Brave, Vivaldi, Opera, and Firefox. Nothing is copied or installed
        automatically.</p>
      </div>
      <button class="secondary" id="scan-extensions"
          data-i18n="welcome.ext_scan_btn">Review extensions</button>
    </div>
    <p class="why hidden" id="ext-status"></p>
    <ul class="ext-list hidden" id="ext-list"></ul>
  </div>

  <div class="panel">
    <div class="option">
      <div id="no-bypass-off" class="row">
        <div>
          <strong data-i18n="welcome.no_bypass_title">No way past scam warnings</strong>
          <p class="why" data-i18n="welcome.no_bypass_why">Takes away the continue anyway link on a scam
          warning.</p>
        </div>
        <button class="secondary" id="no-bypass-on"
            data-i18n="welcome.turn_on">Turn on</button>
      </div>
      <p id="no-bypass-done" class="done hidden" tabindex="-1"
          data-i18n="welcome.no_bypass_done">No way past
      scam warnings is on.</p>
    </div>
    <div class="option">
      <div id="earlier-off" class="row">
        <div>
          <strong data-i18n="welcome.earlier_title">Tidy old tabs away</strong>
          <p class="why" data-i18n="welcome.earlier_why">Tabs you have not used for a day move to Earlier, at
          the end of the tab strip. You can turn this off in Settings.</p>
        </div>
        <button class="secondary" id="earlier-on"
            data-i18n="welcome.turn_on">Turn on</button>
      </div>
      <p id="earlier-done" class="done hidden" tabindex="-1"
          data-i18n="welcome.earlier_done">Earlier tabs is
      on.</p>
    </div>
  </div>

  <div class="start">
    <button class="primary" id="start"
        data-i18n="welcome.start_browsing">Start browsing</button>
  </div>
</main>
<script src="i18n.js"></script>
<script src="welcome.js"></script>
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
  var nodes = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < nodes.length; i++) {
    var key = nodes[i].getAttribute('data-i18n');
    if (key && typeof map[key] === 'string') {
      nodes[i].textContent = map[key];
    }
  }
}

applyI18n();

// The switches that start off, by the id their elements are named with.
var switches = ['no-bypass', 'earlier'];

switches.forEach(function(id) {
  el(id + '-on').addEventListener('click', function() {
    chrome.send('turnOnSwitch', [id]);
  });
});

el('start').addEventListener('click', function() {
  location.href = 'chrome://newtab';
});

el('import-chromium').addEventListener('click', function() {
  location.href = 'chrome://settings/importData';
});

el('open-password-manager').addEventListener('click', function() {
  location.href = 'chrome://password-manager/settings';
});

el('scan-extensions').addEventListener('click', function() {
  var btn = el('scan-extensions');
  var status = el('ext-status');
  btn.disabled = true;
  status.textContent = t('welcome.ext_scanning',
                         'Scanning installed browsers (read-only)...');
  status.classList.remove('hidden');
  chrome.send('getExtensionInventory');
});

window.loadExtensionInventory = function(data) {
  var btn = el('scan-extensions');
  var status = el('ext-status');
  var list = el('ext-list');
  btn.disabled = false;
  list.textContent = '';
  var items = (data && Array.isArray(data.extensions)) ? data.extensions : [];
  if (items.length === 0) {
    status.textContent = t(
        'welcome.ext_none_found',
        'No third-party extensions found in other browsers.');
    status.classList.remove('hidden');
    list.classList.add('hidden');
    return;
  }
  status.textContent = items.length === 1
      ? tFmt('welcome.ext_found_one',
             'Found {0} extension. Built-in protections are marked; open the ' +
             'Web Store only for items you still want.', [items.length])
      : tFmt('welcome.ext_found_many',
             'Found {0} extensions. Built-in protections are marked; open ' +
             'the Web Store only for items you still want.', [items.length]);
  status.classList.remove('hidden');
  items.forEach(function(item) {
    var li = document.createElement('li');
    li.className = 'ext-item';
    var meta = document.createElement('div');
    meta.className = 'ext-meta';
    var title = document.createElement('div');
    title.className = 'ext-name';
    title.textContent = item.name || item.id ||
        t('welcome.ext_fallback_name', 'Extension');
    meta.appendChild(title);
    var sub = document.createElement('p');
    sub.className = 'ext-sub';
    var source = item.browserName ||
        t('welcome.ext_other_browser', 'Other browser');
    if (item.profileLabel) {
      source += ' (' + item.profileLabel + ')';
    }
    if (item.disposition === 'built_in' && item.builtInNote) {
      sub.textContent = source + ': ' + item.builtInNote;
    } else {
      sub.textContent = source;
    }
    meta.appendChild(sub);
    li.appendChild(meta);
    if (item.disposition === 'built_in') {
      var badge = document.createElement('span');
      badge.className = 'ext-badge';
      badge.textContent = t('welcome.ext_built_in', 'Built in');
      li.appendChild(badge);
    } else if (item.disposition === 'store_link' &&
               typeof item.storeUrl === 'string' &&
               /^https:\/\/[a-z0-9.-]+\/detail\/[a-p]{32}$/.test(
                   item.storeUrl)) {
      var link = document.createElement('a');
      link.href = item.storeUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = t('welcome.ext_open_store', 'Open in Web Store');
      li.appendChild(link);
    } else {
      var manual = document.createElement('span');
      manual.className = 'ext-badge';
      manual.textContent = t('welcome.ext_firefox_addon', 'Firefox add-on');
      li.appendChild(manual);
    }
    list.appendChild(li);
  });
  list.classList.remove('hidden');
};

window.loadWelcome = function(state) {
  switches.forEach(function(id) {
    var wasOff = !el(id + '-off').classList.contains('hidden');
    var on = state[id];
    el(id + '-off').classList.toggle('hidden', on);
    el(id + '-done').classList.toggle('hidden', !on);
    // The button that had focus is gone, so say what happened in its
    // place.
    if (on && wasOff && document.activeElement === document.body) {
      el(id + '-done').focus();
    }
  });
  // Offer detected browsers by name, opening the native import dialog.
  var hasAny = !!(state.chromium || state.firefox);
  var btn = el('import-chromium');
  if (state.chromium && state.firefox) {
    btn.textContent = t('welcome.import_chrome_edge_firefox',
                        'Import from Chrome, Edge, or Firefox');
  } else if (state.firefox) {
    btn.textContent = t('welcome.import_firefox', 'Import from Firefox');
  } else {
    btn.textContent = t('welcome.import_chrome_edge',
                        'Import from Chrome or Edge');
  }
  btn.classList.toggle('hidden', !hasAny);
  el('import-other').classList.toggle('hidden', hasAny);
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

chrome.send('getWelcome');
)SCRIPT";

class WelcomeMessageHandler : public content::WebUIMessageHandler,
                              public content::WebContentsObserver {
 public:
  WelcomeMessageHandler() = default;
  ~WelcomeMessageHandler() override = default;

  void OnJavascriptAllowed() override {
    Observe(web_ui()->GetWebContents());
  }

  void OnColorProviderChanged() override {
    if (IsJavascriptAllowed()) {
      CallJavascriptFunction("refreshThemeColors");
    }
  }

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "getWelcome", base::BindRepeating(&WelcomeMessageHandler::HandleGet,
                                          base::Unretained(this)));
    // Only ever turns a switch on. Turning it off lives on the Protection
    // page, behind its warning.
    web_ui()->RegisterMessageCallback(
        "turnOnSwitch",
        base::BindRepeating(&WelcomeMessageHandler::HandleTurnOn,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getExtensionInventory",
        base::BindRepeating(&WelcomeMessageHandler::HandleGetExtensionInventory,
                            base::Unretained(this)));
  }

 private:
  struct DetectedBrowsers {
    bool chromium = false;
    bool firefox = false;
  };

  static DetectedBrowsers DetectAvailableBrowsers() {
    DetectedBrowsers found;
    found.chromium = HasChromiumProfiles();
    found.firefox = HasWindowsFirefoxProfiles();
    return found;
  }

  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void HandleGet(const base::ListValue& args) {
    AllowJavascript();
    Send();
    if (detected_.has_value() || detecting_) {
      return;
    }
    // Looking for Chrome, Edge, and Firefox reads the disk, so it happens off
    // the UI thread and the page hears again when it is done.
    detecting_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&WelcomeMessageHandler::DetectAvailableBrowsers),
        base::BindOnce(&WelcomeMessageHandler::OnDetected,
                       weak_factory_.GetWeakPtr()));
  }

  void OnDetected(DetectedBrowsers found) {
    detecting_ = false;
    detected_ = found;
    if (IsJavascriptAllowed()) {
      Send();
    }
  }

  void HandleGetExtensionInventory(const base::ListValue& args) {
    AllowJavascript();
    if (scanning_extensions_) {
      return;
    }
    scanning_extensions_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&ScanInstalledBrowserExtensions),
        base::BindOnce(&WelcomeMessageHandler::OnExtensionsScanned,
                       weak_factory_.GetWeakPtr()));
  }

  void OnExtensionsScanned(std::vector<InstalledExtensionRecord> records) {
    scanning_extensions_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::DictValue out;
    out.Set("readOnly", kExtensionMigrationReadOnly);
    out.Set("autoInstallAllowed", kExtensionAutoInstallAllowed);
    base::ListValue items;
    for (const InstalledExtensionRecord& rec : records) {
      base::DictValue entry;
      entry.Set("id", rec.id);
      entry.Set("name", rec.name);
      entry.Set("browserName", rec.browser_name);
      entry.Set("profileLabel", rec.profile_label);
      entry.Set("fromFirefox", rec.from_firefox);
      entry.Set("disposition", ExtensionDispositionToString(rec.disposition));
      entry.Set("builtInNote", rec.built_in_note);
      entry.Set("storeUrl", rec.store_url);
      items.Append(std::move(entry));
    }
    out.Set("extensions", std::move(items));
    web_ui()->CallJavascriptFunctionUnsafe("loadExtensionInventory", out);
  }

  void Send() {
    base::DictValue out;
    PrefService* prefs = GetPrefs();
    out.Set("no-bypass", prefs && prefs->GetBoolean(prefs::kNoScamBypass));
    out.Set("earlier", prefs && prefs->GetBoolean(prefs::kEarlierEnabled));
    out.Set("chromium", detected_ ? detected_->chromium : false);
    out.Set("firefox", detected_ ? detected_->firefox : false);
    web_ui()->CallJavascriptFunctionUnsafe("loadWelcome", out);
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
    weak_factory_.InvalidateWeakPtrs();
    detecting_ = false;
    scanning_extensions_ = false;
  }

  void HandleTurnOn(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && !args.empty() && args[0].is_string()) {
      const std::string& id = args[0].GetString();
      if (id == "no-bypass") {
        prefs->SetBoolean(prefs::kNoScamBypass, true);
      } else if (id == "earlier") {
        // boring: item 16. Nothing is preselected; this is the only way the
        // first-run page turns it on.
        prefs->SetBoolean(prefs::kEarlierEnabled, true);
      }
    }
    HandleGet(args);
  }

  // Whether Chromium or Firefox profiles were found, once known.
  std::optional<DetectedBrowsers> detected_;
  bool detecting_ = false;
  bool scanning_extensions_ = false;
  base::WeakPtrFactory<WelcomeMessageHandler> weak_factory_{this};
};

bool ShouldHandle(const std::string& path) {
  return path.empty() || path == "welcome.js" || path == "i18n.js" ||
         path == "brand.svg";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  // brand.svg is the tab icon and the mark above the heading. Its type
  // comes from the .svg ending (WebUIDataSourceImpl::GetMimeType).
  const i18n::Locale locale = i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
  std::string body;
  if (path == "welcome.js") {
    body = kScript;
  } else if (path == "i18n.js") {
    body = "window.BORING_I18N = " +
           i18n::SerializeWebUiStringsJson(locale, "welcome.") + ";\n";
  } else if (path == "brand.svg") {
    body = branding::kBrandTileSvg;
  } else {
    body = i18n::LocalizeHtmlLang(kPage, locale);
  }
  std::move(callback).Run(
      base::MakeRefCounted<base::RefCountedString>(std::move(body)));
}

}  // namespace

BoringWelcomeUI::BoringWelcomeUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::WebUIDataSource* source = content::WebUIDataSource::CreateAndAdd(
      web_ui->GetWebContents()->GetBrowserContext(), kBoringWelcomeHost);
  source->SetRequestFilter(base::BindRepeating(&ShouldHandle),
                           base::BindRepeating(&Handle));
  web_ui->AddMessageHandler(std::make_unique<WelcomeMessageHandler>());
}

BoringWelcomeUI::~BoringWelcomeUI() = default;

BoringWelcomeUIConfig::BoringWelcomeUIConfig()
    : content::DefaultWebUIConfig<BoringWelcomeUI>(content::kChromeUIScheme,
                                                   kBoringWelcomeHost) {}

}  // namespace boring
