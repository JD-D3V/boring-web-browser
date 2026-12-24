// Copyright 2026 boring. BSD style license.

#include "components/boring/welcome/welcome_ui.h"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/ref_counted_memory.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/browser/bookmarks/bookmark_model_factory.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "chrome/browser/ui/select_file_policy/chrome_select_file_policy.h"
#include "components/bookmarks/browser/bookmark_model.h"
#include "components/bookmarks/browser/bookmark_node.h"
#include "components/bookmarks/browser/bookmark_utils.h"
#include "components/bookmarks/common/bookmark_metrics.h"
#include "components/boring/bookmarks/bookmark_hygiene.h"
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/importer/bookmarks_html_importer.h"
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
#include "ui/shell_dialogs/select_file_dialog.h"
#include "ui/shell_dialogs/selected_file_info.h"
#include "url/gurl.h"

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
  .import-html-block { display: grid; gap: 0.35em; justify-items: start;
                       padding-top: 0.35em;
                       border-top: 1px solid var(--line); }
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
  .hygiene-metrics { display: flex; flex-wrap: wrap; gap: 0.45em;
                     margin-top: 0.7em; }
  .hygiene-pill { display: inline-block; padding: 3px 9px; border-radius: 999px;
                  background: var(--soft); color: var(--ink); font-size: 12px;
                  font-weight: 600; }
  .hygiene-actions { margin-top: 0.85em; }
  .hygiene-url { overflow-wrap: anywhere; }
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
    <div class="import-html-block">
      <button class="secondary" id="import-bookmarks-html"
          data-i18n="welcome.import_bookmarks_html">Import
      bookmarks.html</button>
      <p class="why" data-i18n="welcome.import_bookmarks_html_why">Import
      bookmarks or a Reading List HTML export from Firefox, Safari, Chrome,
      Edge, Arc, or Zen.</p>
      <p class="why hidden" id="bookmarks-html-status" role="status"
          aria-live="polite"></p>
    </div>
    <a href="chrome://settings/defaultBrowser"
        data-i18n="welcome.make_default">Make Boring Browser your
    default browser</a>
  </div>

  <div class="panel" id="csv-password-guide">
    <p class="guide-title" data-i18n="welcome.csv_title">Move saved passwords with a CSV file</p>
    <p class="why" data-i18n="welcome.csv_why_3step">Other browsers lock saved passwords to their own app, and
    Boring Browser never reads or decrypts another browser's password database.
    Move saved passwords safely in three quick steps:</p>
    <ol class="steps">
      <li data-i18n="welcome.csv_step1">Export your passwords as a CSV file from Chrome, Edge, Brave, or
      Firefox password settings.</li>
      <li data-i18n="welcome.csv_step2_import">Select Import passwords (CSV) below, then choose Import
      passwords in Password Manager and pick your CSV file.</li>
      <li data-i18n="welcome.csv_step3_delete">Delete the temporary CSV file afterward so your passwords are
      not left on disk in plain text.</li>
    </ol>
    <div class="guide-actions">
      <button class="secondary" id="open-password-manager"
          data-i18n="welcome.import_passwords_csv">Import passwords
      (CSV)</button>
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

  <div class="panel" id="bookmark-hygiene">
    <div class="row">
      <div>
        <strong>Bookmark hygiene</strong>
        <p class="why">Offline preview of duplicate bookmarks, tracking
        parameters, empty folders, and plain HTTP links. Nothing changes until
        you apply, and one click restores the previous state.</p>
      </div>
      <button class="secondary" id="hygiene-scan">Scan bookmarks</button>
    </div>
    <p class="why hidden" id="hygiene-status" role="status"
        aria-live="polite"></p>
    <div class="hygiene-metrics hidden" id="hygiene-summary"></div>
    <div class="guide-actions hygiene-actions hidden" id="hygiene-actions">
      <button class="primary hidden" id="hygiene-apply">Clean bookmarks</button>
      <button class="secondary hidden" id="hygiene-undo">Undo last
      cleanup</button>
    </div>
    <ul class="ext-list hidden" id="hygiene-preview"></ul>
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

var importHtmlBtn = el('import-bookmarks-html');
if (importHtmlBtn) {
  importHtmlBtn.addEventListener('click', function() {
    var status = el('bookmarks-html-status');
    importHtmlBtn.disabled = true;
    if (status) {
      status.className = 'why';
      status.textContent = t(
          'welcome.import_bookmarks_html_picking',
          'Choose a bookmarks.html file to import...');
    }
    chrome.send('importBookmarksHtml');
  });
}

window.loadBookmarksHtmlImportResult = function(data) {
  var btn = el('import-bookmarks-html');
  var status = el('bookmarks-html-status');
  var isOtr = !!(data && data.error === 'off_the_record');
  if (btn) {
    btn.disabled = isOtr;
  }
  if (!status) {
    return;
  }
  if (data && data.canceled) {
    status.textContent = '';
    status.className = 'why hidden';
    return;
  }
  if (!data || !data.ok) {
    status.className = 'why';
    status.textContent = (data && typeof data.message === 'string' &&
                          data.message.length > 0)
        ? data.message
        : t('welcome.import_bookmarks_html_error',
            'Could not import that bookmarks.html file.');
    return;
  }
  var imported = Number(data.imported || 0);
  var skippedDuplicates = Number(data.skippedDuplicates || 0);
  var readingListCount = Number(data.readingListCount || 0);
  if (imported > 0) {
    status.className = 'done';
    var msg = imported === 1
        ? tFmt('welcome.import_bookmarks_html_one',
               'Imported {0} bookmark into Imported Bookmarks.', [imported])
        : tFmt('welcome.import_bookmarks_html_many',
               'Imported {0} bookmarks into Imported Bookmarks.', [imported]);
    if (readingListCount > 0) {
      msg += ' ' + (readingListCount === 1
          ? tFmt('welcome.import_bookmarks_html_rl_one',
                 'Includes {0} Reading List item.', [readingListCount])
          : tFmt('welcome.import_bookmarks_html_rl_many',
                 'Includes {0} Reading List items.', [readingListCount]));
    }
    if (skippedDuplicates > 0) {
      msg += ' ' + (skippedDuplicates === 1
          ? tFmt('welcome.import_bookmarks_html_dup_one',
                 'Skipped {0} duplicate.', [skippedDuplicates])
          : tFmt('welcome.import_bookmarks_html_dup_many',
                 'Skipped {0} duplicates.', [skippedDuplicates]));
    }
    status.textContent = msg;
  } else if (skippedDuplicates > 0) {
    status.className = 'why';
    status.textContent = skippedDuplicates === 1
        ? tFmt('welcome.import_bookmarks_html_all_dup_one',
               'All {0} bookmark in that file is already in Imported Bookmarks.',
               [skippedDuplicates])
        : tFmt('welcome.import_bookmarks_html_all_dup_many',
               'All {0} bookmarks in that file are already in Imported Bookmarks.',
               [skippedDuplicates]);
  } else {
    status.className = 'why';
    status.textContent = (typeof data.message === 'string' &&
                          data.message.length > 0)
        ? data.message
        : t('welcome.import_bookmarks_html_empty',
            'No web bookmarks were found in that file.');
  }
};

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

var hygieneScanBtn = el('hygiene-scan');
var hygieneApplyBtn = el('hygiene-apply');
var hygieneUndoBtn = el('hygiene-undo');

function setHygieneBusy(busy) {
  if (hygieneScanBtn) hygieneScanBtn.disabled = busy;
  if (hygieneApplyBtn) hygieneApplyBtn.disabled = busy;
  if (hygieneUndoBtn) hygieneUndoBtn.disabled = busy;
}

function updateHygieneActionsVisibility(showApply, showUndo) {
  var actions = el('hygiene-actions');
  if (hygieneApplyBtn) hygieneApplyBtn.classList.toggle('hidden', !showApply);
  if (hygieneUndoBtn) hygieneUndoBtn.classList.toggle('hidden', !showUndo);
  if (actions) actions.classList.toggle('hidden', !showApply && !showUndo);
}

if (hygieneScanBtn) {
  hygieneScanBtn.addEventListener('click', function() {
    var status = el('hygiene-status');
    setHygieneBusy(true);
    if (status) {
      status.className = 'why';
      status.textContent = 'Scanning bookmarks offline...';
    }
    chrome.send('boringScanBookmarkHygiene');
  });
}

if (hygieneApplyBtn) {
  hygieneApplyBtn.addEventListener('click', function() {
    var status = el('hygiene-status');
    setHygieneBusy(true);
    if (status) {
      status.className = 'why';
      status.textContent = 'Saving undo snapshot and cleaning bookmarks...';
    }
    chrome.send('boringApplyBookmarkHygiene');
  });
}

if (hygieneUndoBtn) {
  hygieneUndoBtn.addEventListener('click', function() {
    var status = el('hygiene-status');
    setHygieneBusy(true);
    if (status) {
      status.className = 'why';
      status.textContent = 'Restoring previous bookmarks...';
    }
    chrome.send('boringUndoBookmarkHygiene');
  });
}

window.loadBookmarkHygieneScan = function(data) {
  var status = el('hygiene-status');
  var summary = el('hygiene-summary');
  var preview = el('hygiene-preview');
  var isOtr = !!(data && (data.offTheRecord || data.error === 'off_the_record'));
  setHygieneBusy(isOtr);
  if (summary) {
    summary.textContent = '';
    summary.classList.add('hidden');
  }
  if (preview) {
    preview.textContent = '';
    preview.classList.add('hidden');
  }
  if (!data || !data.ok) {
    updateHygieneActionsVisibility(false, !isOtr && !!(data && data.hasUndo));
    if (status) {
      status.className = 'why';
      status.textContent = (data && typeof data.message === 'string' &&
                            data.message.length > 0)
          ? data.message
          : 'Could not scan bookmarks right now.';
    }
    return;
  }

  var urlsToClean = Number(data.urlsToClean || 0);
  var dups = Number(data.duplicatesToRemove || 0);
  var emptyFolders = Number(data.emptyFoldersToRemove || 0);
  var insecureHttp = Number(data.insecureHttpCount || 0);
  var hasChanges = !!(data.hasChanges || urlsToClean > 0 || dups > 0 ||
                      emptyFolders > 0);
  var hasUndo = !!data.hasUndo;

  if (summary) {
    var pills = [
      urlsToClean + (urlsToClean === 1 ? ' tracking URL' : ' tracking URLs'),
      dups + (dups === 1 ? ' duplicate' : ' duplicates'),
      emptyFolders + (emptyFolders === 1 ? ' empty folder' : ' empty folders'),
    ];
    if (insecureHttp > 0) {
      pills.push(insecureHttp + (insecureHttp === 1
          ? ' plain HTTP link (info only)'
          : ' plain HTTP links (info only)'));
    }
    pills.forEach(function(label) {
      var span = document.createElement('span');
      span.className = 'hygiene-pill';
      span.textContent = label;
      summary.appendChild(span);
    });
    summary.classList.remove('hidden');
  }

  if (status) {
    status.className = hasChanges ? 'why' : 'done';
    if (hasChanges) {
      status.textContent =
          'Dry-run preview ready. Review below, then select Clean bookmarks ' +
          'to apply with automatic undo backup.';
    } else if (insecureHttp > 0) {
      status.textContent =
          'No tracking parameters, duplicates, or empty folders found. ' +
          'Plain HTTP links are listed for awareness and are never rewritten.';
    } else {
      status.textContent = 'Bookmarks already look clean.';
    }
  }

  updateHygieneActionsVisibility(hasChanges, hasUndo);

  if (preview && Array.isArray(data.previewItems) &&
      data.previewItems.length > 0) {
    data.previewItems.forEach(function(item) {
      var li = document.createElement('li');
      li.className = 'ext-item';
      var meta = document.createElement('div');
      meta.className = 'ext-meta';
      var name = document.createElement('div');
      name.className = 'ext-name';
      name.textContent = item.title || item.before || 'Bookmark';
      meta.appendChild(name);
      var sub = document.createElement('p');
      sub.className = 'ext-sub hygiene-url';
      if (item.kind === 'clean_url') {
        sub.textContent = 'Clean URL: ' + (item.after || '');
      } else if (item.kind === 'remove_duplicate') {
        sub.textContent = 'Remove duplicate: ' + (item.before || '');
      } else {
        sub.textContent = 'Remove empty folder';
      }
      meta.appendChild(sub);
      li.appendChild(meta);
      var badge = document.createElement('span');
      badge.className = 'ext-badge';
      if (item.kind === 'clean_url') {
        badge.textContent = 'Clean URL';
      } else if (item.kind === 'remove_duplicate') {
        badge.textContent = 'Duplicate';
      } else {
        badge.textContent = 'Empty folder';
      }
      li.appendChild(badge);
      preview.appendChild(li);
    });
    preview.classList.remove('hidden');
  }
};

window.loadBookmarkHygieneApply = function(data) {
  var status = el('hygiene-status');
  var preview = el('hygiene-preview');
  var isOtr = !!(data && (data.offTheRecord || data.error === 'off_the_record'));
  setHygieneBusy(isOtr);
  if (!data || !data.ok) {
    updateHygieneActionsVisibility(false, !isOtr && !!(data && data.hasUndo));
    if (status) {
      status.className = 'why';
      status.textContent = (data && typeof data.message === 'string' &&
                            data.message.length > 0)
          ? data.message
          : 'Could not clean bookmarks. No bookmarks were changed.';
    }
    return;
  }
  if (preview) {
    preview.textContent = '';
    preview.classList.add('hidden');
  }
  var cleaned = Number(data.cleanedUrls || 0);
  var removedDups = Number(data.removedDuplicates || 0);
  var removedFolders = Number(data.removedEmptyFolders || 0);
  if (status) {
    status.className = 'done';
    status.textContent =
        'Cleanup applied: ' + cleaned + ' URLs cleaned, ' + removedDups +
        ' duplicates removed, ' + removedFolders + ' empty folders removed. ' +
        'Undo snapshot saved.';
  }
  updateHygieneActionsVisibility(false, !!data.hasUndo);
};

window.loadBookmarkHygieneUndo = function(data) {
  var status = el('hygiene-status');
  var isOtr = !!(data && (data.offTheRecord || data.error === 'off_the_record'));
  setHygieneBusy(isOtr);
  if (!data || !data.ok) {
    updateHygieneActionsVisibility(false, !isOtr && !!(data && data.hasUndo));
    if (status) {
      status.className = 'why';
      status.textContent = (data && typeof data.message === 'string' &&
                            data.message.length > 0)
          ? data.message
          : 'Could not restore the previous cleanup.';
    }
    return;
  }
  var restoredUrls = Number(data.restoredUrls || 0);
  var restoredBookmarks = Number(data.restoredBookmarks || 0);
  var restoredFolders = Number(data.restoredFolders || 0);
  if (status) {
    status.className = 'done';
    status.textContent =
        'Restored ' + restoredUrls + ' URLs, ' + restoredBookmarks +
        ' bookmarks, and ' + restoredFolders + ' folders.';
  }
  updateHygieneActionsVisibility(false, !!data.hasUndo);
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
  var htmlBtn = el('import-bookmarks-html');
  var htmlStatus = el('bookmarks-html-status');
  if (htmlBtn && state && state.offTheRecord) {
    htmlBtn.disabled = true;
    if (htmlStatus) {
      htmlStatus.className = 'why';
      htmlStatus.textContent = t(
          'welcome.import_bookmarks_html_otr',
          'Switch to a regular window to import bookmarks.');
    }
  }
  var hStatus = el('hygiene-status');
  if (state && state.offTheRecord) {
    setHygieneBusy(true);
    updateHygieneActionsVisibility(false, false);
    if (hStatus) {
      hStatus.className = 'why';
      hStatus.textContent =
          'Switch to a regular window to scan or clean bookmarks.';
    }
  } else if (state && state.hasBookmarkHygieneUndo && hygieneUndoBtn) {
    var applyVisible = !!(hygieneApplyBtn &&
                          !hygieneApplyBtn.classList.contains('hidden'));
    updateHygieneActionsVisibility(applyVisible, true);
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

chrome.send('getWelcome');
)SCRIPT";

constexpr char16_t kImportedBookmarksFolderTitle[] = u"Imported Bookmarks";

class ScopedExtensiveBookmarkChanges {
 public:
  explicit ScopedExtensiveBookmarkChanges(bookmarks::BookmarkModel* model)
      : model_(model) {
    if (model_) {
      model_->BeginExtensiveChanges();
    }
  }
  ScopedExtensiveBookmarkChanges(const ScopedExtensiveBookmarkChanges&) =
      delete;
  ScopedExtensiveBookmarkChanges& operator=(
      const ScopedExtensiveBookmarkChanges&) = delete;
  ~ScopedExtensiveBookmarkChanges() {
    if (model_) {
      model_->EndExtensiveChanges();
    }
  }

 private:
  raw_ptr<bookmarks::BookmarkModel> model_;
};

const bookmarks::BookmarkNode* FindChildFolderByTitle(
    const bookmarks::BookmarkNode* parent,
    const std::u16string& title) {
  if (!parent) {
    return nullptr;
  }
  for (const auto& child : parent->children()) {
    if (child->is_folder() && child->GetTitle() == title) {
      return child.get();
    }
  }
  return nullptr;
}

class WelcomeMessageHandler : public content::WebUIMessageHandler,
                              public content::WebContentsObserver,
                              public ui::SelectFileDialog::Listener {
 public:
  WelcomeMessageHandler() = default;
  ~WelcomeMessageHandler() override { CancelPendingFileDialog(); }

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
    web_ui()->RegisterMessageCallback(
        "importBookmarksHtml",
        base::BindRepeating(&WelcomeMessageHandler::HandleImportBookmarksHtml,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringScanBookmarkHygiene",
        base::BindRepeating(&WelcomeMessageHandler::HandleScanBookmarkHygiene,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringApplyBookmarkHygiene",
        base::BindRepeating(&WelcomeMessageHandler::HandleApplyBookmarkHygiene,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringUndoBookmarkHygiene",
        base::BindRepeating(&WelcomeMessageHandler::HandleUndoBookmarkHygiene,
                            base::Unretained(this)));
  }

 private:
  struct DetectedBrowsers {
    bool chromium = false;
    bool firefox = false;
  };

  struct BookmarksHtmlFileLoadResult {
    bool read_ok = false;
    bool too_large = false;
    BookmarksHtmlParseResult parsed;
  };

  static DetectedBrowsers DetectAvailableBrowsers() {
    DetectedBrowsers found;
    found.chromium = HasChromiumProfiles();
    found.firefox = HasWindowsFirefoxProfiles();
    return found;
  }

  static bool CheckHygieneUndoFileExists(std::string undo_path) {
    if (undo_path.empty()) {
      return false;
    }
    return base::PathExists(base::FilePath::FromUTF8Unsafe(undo_path));
  }

  static BookmarkHygieneIoStatus PersistHygieneUndoOffUiThread(
      std::string undo_path,
      BookmarkHygieneUndoRecord record) {
    if (undo_path.empty()) {
      return BookmarkHygieneIoStatus::kIoError;
    }
    // Never clobber an existing undo snapshot written by a newer schema or
    // unreadable due to a transient I/O error. Pass non-OTR with quarantine
    // disabled so read-only peek never modifies disk or triggers OTR guards.
    BookmarkHygieneLoadOptions peek_opts;
    peek_opts.is_off_the_record = false;
    peek_opts.quarantine_corrupt_file = false;
    const BookmarkHygieneUndoLoadResult existing =
        LoadBookmarkHygieneUndoFile(undo_path, peek_opts);
    if (!existing.can_safely_overwrite()) {
      return existing.status;
    }
    BookmarkHygieneSaveOptions save_opts;
    save_opts.is_off_the_record = false;
    save_opts.can_safely_overwrite = existing.can_safely_overwrite();
    return SaveBookmarkHygieneUndoFile(undo_path, record, save_opts);
  }

  static BookmarkHygieneUndoLoadResult LoadHygieneUndoOffUiThread(
      std::string undo_path) {
    BookmarkHygieneLoadOptions load_opts;
    load_opts.is_off_the_record = false;
    load_opts.quarantine_corrupt_file = true;
    return LoadBookmarkHygieneUndoFile(undo_path, load_opts);
  }

  static void DeleteHygieneUndoOffUiThread(std::string undo_path,
                                           bool can_safely_overwrite) {
    BookmarkHygieneSaveOptions opts;
    opts.is_off_the_record = false;
    opts.can_safely_overwrite = can_safely_overwrite;
    DeleteBookmarkHygieneUndoFile(undo_path, opts);
  }

  scoped_refptr<base::SequencedTaskRunner> GetHygieneIoTaskRunner() {
    if (!hygiene_io_task_runner_) {
      hygiene_io_task_runner_ = base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
           base::TaskShutdownBehavior::BLOCK_SHUTDOWN});
    }
    return hygiene_io_task_runner_;
  }

  std::string GetBookmarkHygieneUndoPathUtf8() {
    if (IsOffTheRecord()) {
      return {};
    }
    content::WebContents* contents = web_ui()->GetWebContents();
    content::BrowserContext* context =
        contents ? contents->GetBrowserContext() : nullptr;
    if (!context || context->IsOffTheRecord()) {
      return {};
    }
    const base::FilePath profile_path = context->GetPath();
    if (profile_path.empty()) {
      return {};
    }
    return BookmarkHygieneUndoPathUtf8(profile_path.AsUTF8Unsafe());
  }

  bookmarks::BookmarkModel* GetLoadedBookmarkModel() {
    content::WebContents* contents = web_ui()->GetWebContents();
    content::BrowserContext* context =
        contents ? contents->GetBrowserContext() : nullptr;
    if (!context || context->IsOffTheRecord()) {
      return nullptr;
    }
    bookmarks::BookmarkModel* model =
        BookmarkModelFactory::GetForBrowserContext(context);
    if (!model || !model->loaded()) {
      return nullptr;
    }
    return model;
  }

  // Iteratively snapshots the live BookmarkModel tree without recursion.
  static bool SnapshotBookmarkModel(const bookmarks::BookmarkModel* model,
                                    std::vector<BookmarkNodeSnapshot>* out) {
    out->clear();
    if (!model || !model->loaded() || !model->root_node()) {
      return false;
    }
    const bookmarks::BookmarkNode* local_bar = model->bookmark_bar_node();
    const bookmarks::BookmarkNode* account_bar =
        model->account_bookmark_bar_node();

    struct Frame {
      raw_ptr<const bookmarks::BookmarkNode> node;
      size_t index_in_parent = 0u;
      size_t depth = 0u;
    };
    std::vector<Frame> stack;
    stack.push_back(Frame{model->root_node(), 0u, 0u});

    while (!stack.empty()) {
      const Frame frame = stack.back();
      stack.pop_back();
      const bookmarks::BookmarkNode* node = frame.node;
      if (!node) {
        continue;
      }
      if (out->size() >= kMaxBookmarkHygieneNodes ||
          frame.depth > kMaxBookmarkHygieneDepth) {
        return false;
      }

      BookmarkNodeSnapshot snap;
      snap.id = node->id();
      snap.parent_id = node->parent() ? node->parent()->id() : node->id();
      snap.is_folder = node->is_folder();
      snap.title = base::UTF16ToUTF8(node->GetTitle());
      if (node->is_url()) {
        snap.url = node->url().spec();
      }
      snap.date_added_ms = node->date_added().InMillisecondsSinceUnixEpoch();
      snap.is_permanent_root = model->is_permanent_node(node);
      snap.is_bookmark_bar = (node == local_bar || node == account_bar);
      snap.index_in_parent = frame.index_in_parent;
      out->push_back(std::move(snap));

      const auto& children = node->children();
      for (size_t i = children.size(); i > 0u; --i) {
        stack.push_back(
            Frame{children[i - 1u].get(), i - 1u, frame.depth + 1u});
      }
    }
    return true;
  }

  void SendBookmarkHygieneError(const char* js_callback,
                                const std::string& code,
                                const std::string& message) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::DictValue out;
    out.Set("ok", false);
    out.Set("offTheRecord", code == "off_the_record");
    out.Set("hasUndo", has_bookmark_hygiene_undo_);
    out.Set("error", code);
    out.Set("message", message);
    web_ui()->CallJavascriptFunctionUnsafe(js_callback, out);
  }

  void HandleScanBookmarkHygiene(const base::ListValue& args) {
    AllowJavascript();
    if (IsOffTheRecord()) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneScan", "off_the_record",
          "Switch to a regular window to scan or clean bookmarks.");
      return;
    }
    bookmarks::BookmarkModel* model = GetLoadedBookmarkModel();
    if (!model) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneScan", "model_not_ready",
          "Bookmarks are still loading. Try again in a moment.");
      return;
    }
    std::vector<BookmarkNodeSnapshot> snapshot;
    if (!SnapshotBookmarkModel(model, &snapshot)) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneScan", "bounds_exceeded",
          "Bookmark library exceeds safe offline scan limits.");
      return;
    }

    BookmarkHygieneOptions opts;
    opts.is_off_the_record = false;
    const BookmarkHygienePlan plan = BuildBookmarkHygienePlan(snapshot, opts);
    if (!plan.ok) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneScan", "plan_failed",
          "Could not build a safe bookmark cleanup plan.");
      return;
    }

    base::DictValue out;
    out.Set("ok", true);
    out.Set("offTheRecord", false);
    out.Set("hasUndo", has_bookmark_hygiene_undo_);
    out.Set("totalBookmarks", static_cast<int>(plan.total_bookmarks_scanned));
    out.Set("totalFolders", static_cast<int>(plan.total_folders_scanned));
    out.Set("urlsToClean", static_cast<int>(plan.urls_to_clean.size()));
    out.Set("duplicatesToRemove",
            static_cast<int>(plan.duplicates_to_remove.size()));
    out.Set("emptyFoldersToRemove",
            static_cast<int>(plan.empty_folders_to_remove.size()));
    out.Set("insecureHttpCount", static_cast<int>(plan.insecure_http_count));
    out.Set("hasChanges", plan.has_changes());
    base::ListValue preview;
    for (const HygienePreviewItem& item : plan.preview_items) {
      base::DictValue row;
      row.Set("kind", item.kind);
      row.Set("title", item.title);
      row.Set("before", item.before);
      row.Set("after", item.after);
      preview.Append(std::move(row));
    }
    out.Set("previewItems", std::move(preview));
    web_ui()->CallJavascriptFunctionUnsafe("loadBookmarkHygieneScan", out);
  }

  void HandleApplyBookmarkHygiene(const base::ListValue& args) {
    AllowJavascript();
    if (IsOffTheRecord()) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneApply", "off_the_record",
          "Switch to a regular window to clean bookmarks.");
      return;
    }
    if (hygiene_busy_) {
      return;
    }
    bookmarks::BookmarkModel* model = GetLoadedBookmarkModel();
    if (!model) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneApply", "model_not_ready",
          "Bookmarks are still loading. Try again in a moment.");
      return;
    }
    const std::string undo_path = GetBookmarkHygieneUndoPathUtf8();
    if (undo_path.empty()) {
      SendBookmarkHygieneError("loadBookmarkHygieneApply", "no_profile_path",
                               "Could not locate profile folder for undo.");
      return;
    }

    std::vector<BookmarkNodeSnapshot> snapshot;
    if (!SnapshotBookmarkModel(model, &snapshot)) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneApply", "bounds_exceeded",
          "Bookmark library exceeds safe offline cleanup limits.");
      return;
    }

    BookmarkHygieneOptions opts;
    opts.is_off_the_record = false;
    BookmarkHygienePlan plan = BuildBookmarkHygienePlan(snapshot, opts);
    if (!plan.ok) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneApply", "plan_failed",
          "Could not build a safe bookmark cleanup plan.");
      return;
    }
    if (!plan.has_changes()) {
      base::DictValue out;
      out.Set("ok", true);
      out.Set("offTheRecord", false);
      out.Set("hasUndo", has_bookmark_hygiene_undo_);
      out.Set("cleanedUrls", 0);
      out.Set("removedDuplicates", 0);
      out.Set("removedEmptyFolders", 0);
      web_ui()->CallJavascriptFunctionUnsafe("loadBookmarkHygieneApply", out);
      return;
    }

    BookmarkHygieneUndoRecord undo_record = BuildUndoRecordFromPlan(
        plan, base::Time::Now().InMillisecondsSinceUnixEpoch());
    hygiene_busy_ = true;
    // Crash-safe ordering: persist <Profile>/boring_bookmarks_undo.json off
    // the UI thread FIRST, and mutate BookmarkModel ONLY after save succeeds.
    GetHygieneIoTaskRunner()->PostTaskAndReplyWithResult(
        FROM_HERE,
        base::BindOnce(&WelcomeMessageHandler::PersistHygieneUndoOffUiThread,
                       undo_path, std::move(undo_record)),
        base::BindOnce(&WelcomeMessageHandler::OnBookmarkHygieneUndoSaved,
                       weak_factory_.GetWeakPtr(), std::move(plan)));
  }

  void OnBookmarkHygieneUndoSaved(BookmarkHygienePlan plan,
                                  BookmarkHygieneIoStatus save_status) {
    hygiene_busy_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    if (IsOffTheRecord()) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneApply", "off_the_record",
          "Switch to a regular window to clean bookmarks.");
      return;
    }
    if (save_status != BookmarkHygieneIoStatus::kOk) {
      const char* code =
          (save_status == BookmarkHygieneIoStatus::kNewerSchemaVersion)
              ? "newer_schema"
              : ((save_status == BookmarkHygieneIoStatus::kTooLarge)
                     ? "undo_too_large"
                     : "undo_save_failed");
      const char* msg =
          (save_status == BookmarkHygieneIoStatus::kNewerSchemaVersion)
              ? "An existing undo snapshot was written by a newer version. No "
                "bookmarks were changed."
              : "Could not save the undo snapshot. No bookmarks were changed.";
      SendBookmarkHygieneError("loadBookmarkHygieneApply", code, msg);
      return;
    }

    bookmarks::BookmarkModel* model = GetLoadedBookmarkModel();
    if (!model) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneApply", "model_not_ready",
          "Bookmarks are not ready. Undo snapshot was saved without changes.");
      return;
    }

    int cleaned_urls = 0;
    int removed_duplicates = 0;
    int removed_empty_folders = 0;
    {
      ScopedExtensiveBookmarkChanges extensive_changes(model);

      // 1. Clean tracking parameters on surviving bookmarks.
      for (const UrlCleanAction& action : plan.urls_to_clean) {
        const bookmarks::BookmarkNode* node =
            bookmarks::GetBookmarkNodeByID(model, action.node_id);
        if (!node || !node->is_url() || model->is_permanent_node(node)) {
          continue;
        }
        if (node->url().spec() != action.old_url) {
          continue;
        }
        const GURL new_gurl(action.new_url);
        if (!new_gurl.is_valid() || !new_gurl.SchemeIsHTTPOrHTTPS()) {
          continue;
        }
        model->SetURL(node, new_gurl, bookmarks::metrics::BookmarkEditSource::kUser);
        ++cleaned_urls;
      }

      // 2. Remove duplicate bookmarks.
      for (const DuplicateRemoveAction& action : plan.duplicates_to_remove) {
        const bookmarks::BookmarkNode* node =
            bookmarks::GetBookmarkNodeByID(model, action.node_id);
        if (!node || !node->is_url() || model->is_permanent_node(node)) {
          continue;
        }
        if (node->url().spec() != action.url) {
          continue;
        }
        model->Remove(node, bookmarks::metrics::BookmarkEditSource::kUser,
                      FROM_HERE);
        ++removed_duplicates;
      }

      // 3. Remove empty folders strictly bottom-up after live emptiness check.
      for (const EmptyFolderRemoveAction& action :
           plan.empty_folders_to_remove) {
        const bookmarks::BookmarkNode* node =
            bookmarks::GetBookmarkNodeByID(model, action.node_id);
        if (!node || !node->is_folder() || model->is_permanent_node(node) ||
            !node->children().empty()) {
          continue;
        }
        model->Remove(node, bookmarks::metrics::BookmarkEditSource::kUser,
                      FROM_HERE);
        ++removed_empty_folders;
      }
    }

    has_bookmark_hygiene_undo_ = true;
    base::DictValue out;
    out.Set("ok", true);
    out.Set("offTheRecord", false);
    out.Set("hasUndo", has_bookmark_hygiene_undo_);
    out.Set("cleanedUrls", cleaned_urls);
    out.Set("removedDuplicates", removed_duplicates);
    out.Set("removedEmptyFolders", removed_empty_folders);
    web_ui()->CallJavascriptFunctionUnsafe("loadBookmarkHygieneApply", out);
  }

  void HandleUndoBookmarkHygiene(const base::ListValue& args) {
    AllowJavascript();
    if (IsOffTheRecord()) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "off_the_record",
          "Switch to a regular window to undo bookmark cleanup.");
      return;
    }
    if (hygiene_busy_) {
      return;
    }
    bookmarks::BookmarkModel* model = GetLoadedBookmarkModel();
    if (!model) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "model_not_ready",
          "Bookmarks are still loading. Try again in a moment.");
      return;
    }
    const std::string undo_path = GetBookmarkHygieneUndoPathUtf8();
    if (undo_path.empty()) {
      SendBookmarkHygieneError("loadBookmarkHygieneUndo", "no_profile_path",
                               "Could not locate profile folder for undo.");
      return;
    }

    hygiene_busy_ = true;
    GetHygieneIoTaskRunner()->PostTaskAndReplyWithResult(
        FROM_HERE,
        base::BindOnce(&WelcomeMessageHandler::LoadHygieneUndoOffUiThread,
                       undo_path),
        base::BindOnce(&WelcomeMessageHandler::OnBookmarkHygieneUndoLoaded,
                       weak_factory_.GetWeakPtr(), undo_path));
  }

  void OnBookmarkHygieneUndoLoaded(std::string undo_path,
                                   BookmarkHygieneUndoLoadResult loaded) {
    hygiene_busy_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    if (IsOffTheRecord()) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "off_the_record",
          "Switch to a regular window to undo bookmark cleanup.");
      return;
    }
    if (loaded.status == BookmarkHygieneIoStatus::kNotFound) {
      has_bookmark_hygiene_undo_ = false;
      SendBookmarkHygieneError("loadBookmarkHygieneUndo", "not_found",
                               "No bookmark cleanup undo snapshot was found.");
      return;
    }
    if (loaded.status == BookmarkHygieneIoStatus::kNewerSchemaVersion) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "newer_schema",
          "That undo snapshot was saved by a newer version and was left "
          "untouched.");
      return;
    }
    if (loaded.status == BookmarkHygieneIoStatus::kTooLarge) {
      has_bookmark_hygiene_undo_ = false;
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "too_large",
          "The saved undo snapshot exceeded the 10 MB safety limit and was "
          "backed up as .corrupt.bak.");
      return;
    }
    if (loaded.status != BookmarkHygieneIoStatus::kOk &&
        loaded.status != BookmarkHygieneIoStatus::kRecoveredPartial) {
      has_bookmark_hygiene_undo_ = false;
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "corrupt",
          "The saved undo snapshot was damaged and backed up as .corrupt.bak.");
      return;
    }
    if (loaded.record.empty()) {
      has_bookmark_hygiene_undo_ = false;
      SendBookmarkHygieneError("loadBookmarkHygieneUndo", "empty",
                               "The saved undo snapshot had nothing to undo.");
      return;
    }

    bookmarks::BookmarkModel* model = GetLoadedBookmarkModel();
    if (!model) {
      SendBookmarkHygieneError(
          "loadBookmarkHygieneUndo", "model_not_ready",
          "Bookmarks are still loading. Try again in a moment.");
      return;
    }

    const bookmarks::BookmarkNode* fallback_parent =
        model->other_node() ? model->other_node() : model->bookmark_bar_node();
    if (!fallback_parent) {
      SendBookmarkHygieneError("loadBookmarkHygieneUndo", "model_not_ready",
                               "Bookmarks folder is not available yet.");
      return;
    }

    int restored_folders = 0;
    int restored_bookmarks = 0;
    int restored_urls = 0;
    {
      ScopedExtensiveBookmarkChanges extensive_changes(model);

      // 1. Restore removed folders strictly top-down (parent before child).
      std::unordered_map<int64_t, const bookmarks::BookmarkNode*>
          restored_folder_map;
      auto resolve_parent = [&](int64_t parent_id)
          -> const bookmarks::BookmarkNode* {
        if (const auto it = restored_folder_map.find(parent_id);
            it != restored_folder_map.end() && it->second) {
          return it->second;
        }
        const bookmarks::BookmarkNode* existing =
            bookmarks::GetBookmarkNodeByID(model, parent_id);
        if (existing && existing->is_folder()) {
          return existing;
        }
        return fallback_parent;
      };

      for (const UndoFolderRecord& folder : loaded.record.removed_folders) {
        const bookmarks::BookmarkNode* parent =
            resolve_parent(folder.parent_id);
        const size_t idx =
            std::min(folder.index_in_parent, parent->children().size());
        std::optional<base::Time> creation_time;
        if (folder.date_added_ms > 0) {
          creation_time =
              base::Time::FromMillisecondsSinceUnixEpoch(folder.date_added_ms);
        }
        const bookmarks::BookmarkNode* added = model->AddFolder(
            parent, idx, base::UTF8ToUTF16(folder.title),
            /*meta_info=*/nullptr, creation_time);
        if (added) {
          restored_folder_map.emplace(folder.original_id, added);
          ++restored_folders;
        }
      }

      // 2. Restore removed duplicate bookmarks into their original folders.
      for (const UndoBookmarkRecord& bm : loaded.record.removed_bookmarks) {
        const GURL gurl(bm.url);
        if (!gurl.is_valid()) {
          continue;
        }
        const bookmarks::BookmarkNode* parent = resolve_parent(bm.parent_id);
        const size_t idx =
            std::min(bm.index_in_parent, parent->children().size());
        std::optional<base::Time> creation_time;
        if (bm.date_added_ms > 0) {
          creation_time =
              base::Time::FromMillisecondsSinceUnixEpoch(bm.date_added_ms);
        }
        const bookmarks::BookmarkNode* added = model->AddURL(
            parent, idx, base::UTF8ToUTF16(bm.title), gurl,
            /*meta_info=*/nullptr, creation_time, /*uuid=*/std::nullopt,
            /*added_by_user=*/true);
        if (added) {
          ++restored_bookmarks;
        }
      }

      // 3. Restore original URLs on cleaned bookmarks.
      for (const UndoUrlRecord& u : loaded.record.cleaned_urls) {
        const bookmarks::BookmarkNode* node =
            bookmarks::GetBookmarkNodeByID(model, u.node_id);
        if (!node || !node->is_url() || model->is_permanent_node(node)) {
          continue;
        }
        const GURL old_gurl(u.old_url);
        if (!old_gurl.is_valid()) {
          continue;
        }
        model->SetURL(node, old_gurl,
                      bookmarks::metrics::BookmarkEditSource::kUser);
        ++restored_urls;
      }
    }

    has_bookmark_hygiene_undo_ = false;
    if (loaded.can_safely_overwrite()) {
      GetHygieneIoTaskRunner()->PostTask(
          FROM_HERE,
          base::BindOnce(&WelcomeMessageHandler::DeleteHygieneUndoOffUiThread,
                         std::move(undo_path), loaded.can_safely_overwrite()));
    }

    base::DictValue out;
    out.Set("ok", true);
    out.Set("offTheRecord", false);
    out.Set("hasUndo", has_bookmark_hygiene_undo_);
    out.Set("restoredFolders", restored_folders);
    out.Set("restoredBookmarks", restored_bookmarks);
    out.Set("restoredUrls", restored_urls);
    web_ui()->CallJavascriptFunctionUnsafe("loadBookmarkHygieneUndo", out);
  }

  static BookmarksHtmlFileLoadResult ReadAndParseBookmarksHtmlFile(
      base::FilePath path) {
    BookmarksHtmlFileLoadResult out;
    if (path.empty() || path.ReferencesParent()) {
      return out;
    }
    if (std::optional<int64_t> file_size = base::GetFileSize(path);
        file_size.has_value() &&
        *file_size > static_cast<int64_t>(kMaxBookmarksHtmlBytes)) {
      out.too_large = true;
      out.parsed.input_too_large = true;
      return out;
    }
    std::string raw_html;
    if (!base::ReadFileToStringWithMaxSize(path, &raw_html,
                                           kMaxBookmarksHtmlBytes)) {
      if (raw_html.size() >= kMaxBookmarksHtmlBytes) {
        out.too_large = true;
        out.parsed.input_too_large = true;
      }
      return out;
    }
    out.read_ok = true;
    out.parsed = ParseBookmarksHtml(raw_html);
    out.too_large = out.parsed.input_too_large;
    return out;
  }

  void CancelPendingFileDialog() {
    if (select_file_dialog_) {
      select_file_dialog_->ListenerDestroyed();
      select_file_dialog_.reset();
    }
  }

  bool IsOffTheRecord() {
    content::WebContents* contents = web_ui()->GetWebContents();
    content::BrowserContext* context =
        contents ? contents->GetBrowserContext() : nullptr;
    return !context || context->IsOffTheRecord();
  }

  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void SendBookmarksHtmlImportError(const std::string& code,
                                    const std::string& message) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::DictValue out;
    out.Set("ok", false);
    out.Set("canceled", false);
    out.Set("error", code);
    out.Set("message", message);
    web_ui()->CallJavascriptFunctionUnsafe("loadBookmarksHtmlImportResult",
                                           out);
  }

  void HandleImportBookmarksHtml(const base::ListValue& args) {
    AllowJavascript();
    if (IsOffTheRecord()) {
      SendBookmarksHtmlImportError(
          "off_the_record", "Switch to a regular window to import bookmarks.");
      return;
    }
    if (select_file_dialog_ || importing_bookmarks_html_) {
      return;
    }
    content::WebContents* contents = web_ui()->GetWebContents();
    if (!contents) {
      SendBookmarksHtmlImportError("no_window",
                                   "Could not open the file picker.");
      return;
    }
    select_file_dialog_ = ui::SelectFileDialog::Create(
        this, std::make_unique<ChromeSelectFilePolicy>(contents));
    if (!select_file_dialog_) {
      SendBookmarksHtmlImportError("no_dialog",
                                   "Could not open the file picker.");
      return;
    }
    ui::SelectFileDialog::FileTypeInfo file_types;
    file_types.extensions = {
        {FILE_PATH_LITERAL("html"), FILE_PATH_LITERAL("htm")}};
    file_types.extension_description_overrides = {u"HTML Bookmarks File"};
    file_types.include_all_files = false;
    file_types.allowed_paths = ui::SelectFileDialog::FileTypeInfo::NATIVE_PATH;
    select_file_dialog_->SelectFile(
        ui::SelectFileDialog::SELECT_OPEN_FILE, u"Import bookmarks.html",
        base::FilePath(), &file_types, 1, FILE_PATH_LITERAL("html"),
        contents->GetTopLevelNativeWindow(), nullptr);
  }

  // ui::SelectFileDialog::Listener:
  void FileSelected(const ui::SelectedFileInfo& file, int index) override {
    CancelPendingFileDialog();
    if (!IsJavascriptAllowed()) {
      return;
    }
    if (IsOffTheRecord()) {
      SendBookmarksHtmlImportError(
          "off_the_record", "Switch to a regular window to import bookmarks.");
      return;
    }
    const base::FilePath selected_path = file.path();
    if (selected_path.empty()) {
      FileSelectionCanceled();
      return;
    }
    importing_bookmarks_html_ = true;
    // File reads and HTML parsing happen strictly off the UI thread.
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&WelcomeMessageHandler::ReadAndParseBookmarksHtmlFile,
                       selected_path),
        base::BindOnce(&WelcomeMessageHandler::OnBookmarksHtmlParsed,
                       weak_factory_.GetWeakPtr()));
  }

  void FileSelectionCanceled() override {
    CancelPendingFileDialog();
    importing_bookmarks_html_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::DictValue out;
    out.Set("ok", false);
    out.Set("canceled", true);
    web_ui()->CallJavascriptFunctionUnsafe("loadBookmarksHtmlImportResult",
                                           out);
  }

  void OnBookmarksHtmlParsed(BookmarksHtmlFileLoadResult load_result) {
    importing_bookmarks_html_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    if (IsOffTheRecord()) {
      SendBookmarksHtmlImportError(
          "off_the_record", "Switch to a regular window to import bookmarks.");
      return;
    }
    if (load_result.too_large) {
      SendBookmarksHtmlImportError(
          "too_large",
          "That file is larger than 8 MB. Export bookmarks in smaller "
          "batches.");
      return;
    }
    if (!load_result.read_ok) {
      SendBookmarksHtmlImportError("read_failed",
                                   "Could not read that HTML file.");
      return;
    }

    content::WebContents* contents = web_ui()->GetWebContents();
    content::BrowserContext* context =
        contents ? contents->GetBrowserContext() : nullptr;
    bookmarks::BookmarkModel* model =
        context ? BookmarkModelFactory::GetForBrowserContext(context) : nullptr;
    if (!model || !model->loaded()) {
      SendBookmarksHtmlImportError(
          "model_not_ready",
          "Bookmarks are still loading. Try again in a moment.");
      return;
    }

    const bookmarks::BookmarkNode* parent_root =
        model->other_node() ? model->other_node() : model->bookmark_bar_node();
    if (!parent_root) {
      SendBookmarksHtmlImportError("model_not_ready",
                                   "Bookmarks folder is not available yet.");
      return;
    }

    int imported_count = 0;
    int imported_reading_list_count = 0;
    int skipped_duplicates =
        static_cast<int>(load_result.parsed.skipped_duplicates);
    int skipped_invalid =
        static_cast<int>(load_result.parsed.skipped_invalid_scheme +
                         load_result.parsed.skipped_malformed_url);

    if (!load_result.parsed.bookmarks.empty()) {
      ScopedExtensiveBookmarkChanges extensive_changes(model);

      // Lazily indexed URL set per destination folder for O(1) duplicate checks
      // without quadratic scans on large imports.
      std::unordered_map<const bookmarks::BookmarkNode*,
                         std::unordered_set<std::string>>
          folder_urls;
      auto get_folder_urls =
          [&](const bookmarks::BookmarkNode* folder)
              -> std::unordered_set<std::string>& {
        auto it = folder_urls.find(folder);
        if (it == folder_urls.end()) {
          std::unordered_set<std::string> urls;
          if (folder) {
            urls.reserve(folder->children().size());
            for (const auto& child : folder->children()) {
              if (child->is_url()) {
                urls.insert(child->url().spec());
              }
            }
          }
          it = folder_urls.emplace(folder, std::move(urls)).first;
        }
        return it->second;
      };

      const bookmarks::BookmarkNode* imported_root = FindChildFolderByTitle(
          parent_root, std::u16string(kImportedBookmarksFolderTitle));

      for (const ImportedBookmark& entry : load_result.parsed.bookmarks) {
        const GURL gurl(entry.url);
        if (!gurl.is_valid() || !gurl.SchemeIsHTTPOrHTTPS()) {
          ++skipped_invalid;
          continue;
        }

        // Check existing folder chain first so we never create empty folders
        // when every entry in a folder is already present.
        const bookmarks::BookmarkNode* existing_target = imported_root;
        for (const std::string& folder_utf8 : entry.folder_path) {
          if (!existing_target) {
            break;
          }
          existing_target = FindChildFolderByTitle(
              existing_target, base::UTF8ToUTF16(folder_utf8));
        }
        if (existing_target &&
            get_folder_urls(existing_target).contains(gurl.spec())) {
          ++skipped_duplicates;
          continue;
        }

        if (!imported_root) {
          imported_root = model->AddFolder(
              parent_root, parent_root->children().size(),
              std::u16string(kImportedBookmarksFolderTitle));
          if (!imported_root) {
            break;
          }
          model->ResetDateFolderModified(imported_root);
        }

        const bookmarks::BookmarkNode* target_folder = imported_root;
        for (const std::string& folder_utf8 : entry.folder_path) {
          const std::u16string folder_title = base::UTF8ToUTF16(folder_utf8);
          const bookmarks::BookmarkNode* next =
              FindChildFolderByTitle(target_folder, folder_title);
          if (!next) {
            next = model->AddFolder(target_folder,
                                    target_folder->children().size(),
                                    folder_title);
            if (!next) {
              break;
            }
            model->ResetDateFolderModified(next);
          }
          target_folder = next;
        }
        if (!target_folder) {
          continue;
        }

        auto& urls = get_folder_urls(target_folder);
        if (!urls.insert(gurl.spec()).second) {
          ++skipped_duplicates;
          continue;
        }

        std::optional<base::Time> creation_time;
        if (entry.add_date > 0) {
          creation_time = base::Time::FromSecondsSinceUnixEpoch(
              static_cast<double>(entry.add_date));
        }
        model->AddURL(target_folder, target_folder->children().size(),
                      base::UTF8ToUTF16(entry.title), gurl,
                      /*meta_info=*/nullptr, creation_time,
                      /*uuid=*/std::nullopt, /*added_by_user=*/true);
        ++imported_count;
        if (entry.is_reading_list) {
          ++imported_reading_list_count;
        }
      }
    }

    base::DictValue out;
    out.Set("ok", true);
    out.Set("canceled", false);
    out.Set("imported", imported_count);
    out.Set("readingListCount", imported_reading_list_count);
    out.Set("skippedDuplicates", skipped_duplicates);
    out.Set("skippedInvalid", skipped_invalid);
    out.Set("truncatedDepth",
            static_cast<int>(load_result.parsed.truncated_depth_count));
    out.Set("bookmarkLimitReached", load_result.parsed.bookmark_limit_reached);
    web_ui()->CallJavascriptFunctionUnsafe("loadBookmarksHtmlImportResult",
                                           out);
  }

  void HandleGet(const base::ListValue& args) {
    AllowJavascript();
    Send();
    if (!IsOffTheRecord() && !checked_hygiene_undo_ && !checking_hygiene_undo_) {
      const std::string undo_path = GetBookmarkHygieneUndoPathUtf8();
      if (!undo_path.empty()) {
        checking_hygiene_undo_ = true;
        GetHygieneIoTaskRunner()->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&WelcomeMessageHandler::CheckHygieneUndoFileExists,
                           undo_path),
            base::BindOnce(&WelcomeMessageHandler::OnHygieneUndoChecked,
                           weak_factory_.GetWeakPtr()));
      }
    }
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

  void OnHygieneUndoChecked(bool exists) {
    checking_hygiene_undo_ = false;
    checked_hygiene_undo_ = true;
    has_bookmark_hygiene_undo_ = exists;
    if (IsJavascriptAllowed()) {
      Send();
    }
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
    out.Set("offTheRecord", IsOffTheRecord());
    out.Set("hasBookmarkHygieneUndo",
            !IsOffTheRecord() && has_bookmark_hygiene_undo_);
    web_ui()->CallJavascriptFunctionUnsafe("loadWelcome", out);
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
    CancelPendingFileDialog();
    weak_factory_.InvalidateWeakPtrs();
    detecting_ = false;
    scanning_extensions_ = false;
    importing_bookmarks_html_ = false;
    hygiene_busy_ = false;
    checking_hygiene_undo_ = false;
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
  bool importing_bookmarks_html_ = false;
  bool hygiene_busy_ = false;
  bool checked_hygiene_undo_ = false;
  bool checking_hygiene_undo_ = false;
  bool has_bookmark_hygiene_undo_ = false;
  scoped_refptr<base::SequencedTaskRunner> hygiene_io_task_runner_;
  scoped_refptr<ui::SelectFileDialog> select_file_dialog_;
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
