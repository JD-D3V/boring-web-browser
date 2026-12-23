// Copyright 2026 boring. BSD style license.

#include "components/boring/ai/ai_ui.h"

#include <memory>
#include <string>

#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/memory/ref_counted_memory.h"
#include "base/values.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "components/boring/ai/ai_prefs.h"
#include "components/boring/ai/ai_summary_service.h"
#include "components/boring/branding/brand_mark.h"
#include "components/boring/i18n/i18n.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/url_data_source.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_data_source.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/url_constants.h"

namespace boring {
namespace ai {

namespace {

constexpr char kPage[] = R"PAGE(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title data-i18n="ai.title">AI summaries</title>
<link rel="icon" type="image/svg+xml" href="brand.svg">
<link rel="stylesheet" href="chrome://theme/colors.css?sets=ui,chrome">
<style>
  :root { color-scheme: light dark;
    --surface: var(--color-new-tab-page-background, light-dark(#f8f7f4, #151514));
    --paper: var(--color-dialog-background, light-dark(#ffffff, #20201e));
    --ink: var(--color-dialog-foreground, light-dark(#1f1e1c, #ecebe7));
    --muted: var(--color-label-foreground-secondary, light-dark(#5d5a54, #a9a79f));
    /* Field edges need 3:1 against the panel; --line is too faint. */
    --field: color-mix(in srgb, var(--ink) 52%, var(--surface));
    --line: var(--color-bubble-border, light-dark(#e2dfd9, #2d2d2a));
    --accent: var(--color-sys-primary, light-dark(#4f46e5, #9b98ff));
    --on-accent: var(--color-sys-on-primary, light-dark(#ffffff, #111110));
    --soft: var(--color-sys-primary-container, light-dark(#f0eeea, #292927));
    --warning: light-dark(#9e3e24, #ffb69c);
    --warning-soft: light-dark(#fbebe4, #412f28);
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
    --glass-soft: color-mix(in srgb, var(--soft) 72%, transparent);
    --glass-warning-soft: color-mix(in srgb, var(--warning-soft) 78%, transparent);
    --glass-control: color-mix(in srgb, var(--paper) 68%, transparent);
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
  /* The page gets longer and shorter as a service is chosen. The scroll
     bar's room is kept on both sides, so the column never moves. */
  html { scrollbar-gutter: stable both-edges; }
  body { font: 14px/1.6 "Segoe UI", system-ui, sans-serif; margin: 0;
         min-height: 100vh;
         background-color: var(--surface); background-image: var(--glass-mesh);
         background-attachment: fixed; color: var(--ink);
         padding: 3em 1.5em; display: flex; justify-content: center;
         align-items: flex-start; }
  .page { width: 46em; max-width: 100%; }
  h1 { font-family: var(--boring-font-display, 'Boring Display',
         'Sitka Display', Georgia, serif);
       font-size: 2.75em; letter-spacing: -0.02em; font-weight: 400;
       line-height: 1.08; margin: 0 0 0.25em; }
  h2 { font-size: 1rem; letter-spacing: -0.01em; margin: 0 0 0.8em; }
  .muted { color: var(--muted); }
  .eyebrow { text-transform: uppercase; letter-spacing: 0.16em;
             font-size: 10px; font-weight: 650; color: var(--accent);
             margin-bottom: 22px; }
  .panel { border: 1px solid var(--glass-line);
           background-color: var(--glass-surface);
           background-image: var(--glass-sheen);
           backdrop-filter: var(--glass-blur);
           border-radius: 12px; padding: 1.3em 1.5em; margin: 0 0 1.2em;
           box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow); }
  .field-row { display: block; margin: 0.6em 0; font-size: 13px;
               font-weight: 600; }
  input[type=text], input[type=password] {
    border: 1px solid var(--field); background: var(--paper);
    color: var(--ink); border-radius: 6px; font: inherit; font-weight: normal;
    margin-top: 0.4em; padding: 0.6em 0.8em; width: 100%; height: 40px; }
  /* The same rows as .check-row on the Protection page. */
  .radio { align-items: center; display: flex; gap: 10px; margin: 12px 0;
           font-size: 13px; cursor: pointer; }
  .radio input { width: 18px; height: 18px; margin: 0; flex: none;
                 accent-color: var(--accent); cursor: pointer; }
  .why { color: var(--muted); font-size: 0.85em; }
  /* What ends a panel leaves the space under it to the panel's padding. */
  .panel > .radio:last-child, .panel > .field-row:last-child,
  .panel > .why { margin-bottom: 0; }
  #forget-key { margin-top: 12px; }
  .warn-text { color: var(--warning); font-size: 12px; margin: 0.6em 0 0; }
  .saved { color: var(--accent); font-weight: 600; font-size: 13px;
           margin-inline-start: 1em; }
  .primary, .secondary, .text-button {
    min-height: 40px; padding: 10px 18px; border-radius: 7px;
    font-weight: 600; font-size: 13px; border: none; cursor: pointer;
    font-family: inherit; }
  .primary { background: var(--accent); color: var(--on-accent); }
  .secondary { border: 1px solid var(--line); background: var(--glass-control);
               color: var(--ink); }
  .text-button { background: none; color: var(--accent); padding: 8px 0;
                 text-align: left; min-height: 0; }
  .actions { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 24px;
             align-items: center; }
  /* 22px: a panel's 21px (1.5em) and its 1px edge, so the words line up. */
  .information { padding: 16px 22px; background: var(--glass-soft);
                 border-radius: 8px; color: var(--ink); font-size: 13px;
                 line-height: 1.6; margin-top: 24px; }
  .warning-note { background: var(--glass-warning-soft); }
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
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden;
             clip-path: inset(50%); white-space: nowrap; }
  #ask h1 { font-size: 38px; }
  #ask .summary-source { border-bottom: 1px solid var(--line);
                          padding-bottom: 22px; margin-bottom: 26px; }
  #ask .summary-source p { font-size: 12px; color: var(--muted);
                            margin: 4px 0 0; }
  #ask .summary-destination { background: var(--glass-soft); padding: 20px;
                               border-radius: 9px; margin: 24px 0; }
  #ask .summary-destination p { margin: 8px 0 0; font-size: 13px; }
  #summary { white-space: pre-wrap; overflow-wrap: anywhere; margin-top: 16px; }
  /* The settings open under the buttons. */
  #ask { margin-bottom: 2em; }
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
      --glass-line: var(--line); --glass-soft: var(--soft);
      --glass-warning-soft: var(--warning-soft); --glass-control: var(--paper);
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @container style(--boring-glass: 0) {
    body {
      --glass-mesh: none; --glass-sheen: none; --glass-blur: none;
      --glass-soft: var(--soft);
      --glass-warning-soft: var(--warning-soft); --glass-control: var(--paper);
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @media (forced-colors: active) {
    .panel, button, input, select { border: 1px solid ButtonText; }
    .primary { background: Highlight; color: HighlightText; }
  }
</style>
</head>
<body>
<div class="page">
  <div id="ask" class="hidden"></div>
  <!-- Says what the summary is doing. Kept apart from #ask, which is
       rebuilt on every change and would repeat itself if it spoke. -->
  <div id="summary-status" class="sr-only" role="status"></div>
  <button class="secondary hidden" id="summary-settings" aria-expanded="false"
      aria-controls="settings-panel" data-i18n="ai.settings_button">Settings</button>
  <section id="settings-panel">
  <div class="eyebrow" data-i18n="ai.eyebrow">Only when you ask</div>
  <h1 id="settings-heading" tabindex="-1" data-i18n="ai.settings_heading">Page summaries</h1>
  <p class="muted" style="margin: 0 0 1.6em;" data-i18n="ai.settings_subtitle">Choose a service. Nothing is
  sent until you ask.</p>

  <div class="panel">
    <h2 data-i18n="ai.service_heading">Service</h2>
    <div class="radio">
      <input type="radio" name="provider" id="p-off" value="off">
      <label for="p-off" data-i18n="ai.provider_off">Off</label>
    </div>
    <div class="radio">
      <input type="radio" name="provider" id="p-ollama" value="ollama">
      <label for="p-ollama" data-i18n="ai.provider_ollama">Ollama on this computer</label>
    </div>
    <div class="radio">
      <input type="radio" name="provider" id="p-gemini" value="gemini">
      <label for="p-gemini">Google Gemini</label>
    </div>
    <div class="radio">
      <input type="radio" name="provider" id="p-openai" value="openai">
      <label for="p-openai">OpenAI</label>
    </div>
    <div class="radio">
      <input type="radio" name="provider" id="p-openrouter" value="openrouter">
      <label for="p-openrouter">OpenRouter</label>
    </div>
    <div class="radio">
      <input type="radio" name="provider" id="p-groq" value="groq">
      <label for="p-groq">Groq</label>
    </div>
  </div>

  <div class="panel" id="local-box">
    <h2 data-i18n="ai.ollama_heading">Ollama</h2>
    <label class="field-row"><span data-i18n="ai.address_label">Address</span>
      <input type="text" id="ollama-url" placeholder="http://localhost:11434">
    </label>
  </div>

  <div class="panel" id="key-box">
    <h2 data-i18n="ai.api_key_heading">API key</h2>
    <label class="field-row"><span data-i18n="ai.key_label">Key</span>
      <input type="password" id="api-key" placeholder="Paste your key"
          data-i18n-placeholder="ai.key_placeholder"
          aria-describedby="key-bad">
    </label>
    <p class="why" data-i18n="ai.key_stored_note">Stored encrypted on this device.</p>
    <p id="key-bad" class="warn-text hidden" data-i18n="ai.key_bad">Key not saved: it contains
    spaces or invalid characters.</p>
    <button class="secondary" id="forget-key" data-i18n="ai.forget_key">Remove key</button>
  </div>

  <div class="panel">
    <h2 data-i18n="ai.model_heading">Model</h2>
    <label class="field-row"><span data-i18n="ai.model_name_label">Name</span>
      <input type="text" id="model" placeholder="llama3.2">
    </label>
  </div>

  <div class="actions">
    <button class="primary" id="save" data-i18n="ai.save">Save</button>
    <span id="saved" class="saved" role="status"></span>
  </div>

  <div class="information" id="dest-note"></div>
  </section>
</div>
<script src="i18n.js"></script>
<script src="ai.js"></script>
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
  var placeholders = document.querySelectorAll('[data-i18n-placeholder]');
  for (var j = 0; j < placeholders.length; j++) {
    var pKey = placeholders[j].getAttribute('data-i18n-placeholder');
    if (pKey && typeof map[pKey] === 'string') {
      placeholders[j].setAttribute('placeholder', map[pKey]);
    }
  }
}

applyI18n();

function currentProvider() {
  var picked = document.querySelector('input[name=provider]:checked');
  return picked ? picked.value : 'off';
}

function refresh() {
  var provider = currentProvider();
  el('local-box').classList.toggle('hidden', provider !== 'ollama');
  el('key-box').classList.toggle('hidden',
                               provider === 'off' || provider === 'ollama');
  var note = el('dest-note');
  note.classList.toggle('hidden', provider === 'off');
  if (provider === 'ollama') {
    note.textContent = t('ai.dest_local_note',
                         'Summaries run on this computer.');
  } else if (provider !== 'off') {
    var names = {gemini: 'Google Gemini', openai: 'OpenAI',
                 openrouter: 'OpenRouter', groq: 'Groq'};
    note.textContent = tFmt(
        'ai.dest_remote_note',
        'Page text is sent to {0} when you ask for a summary.',
        [names[provider] || provider]);
  }
}

// What the last button press asked for, so the reply can say how it went.
// Saying "Saved" before the browser answers would contradict a rejected key.
var pendingNotice = null;
var noticeTimer = null;

function showNotice(text) {
  el('saved').textContent = text;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(function() { el('saved').textContent = ''; }, 4000);
}

function load(settings) {
  if (pendingNotice === 'save') {
    showNotice(settings.keyRejected
        ? t('ai.notice_saved_except_key', 'Saved, except the key')
        : t('ai.notice_saved', 'Saved'));
  } else if (pendingNotice === 'forget') {
    showNotice(t('ai.notice_key_removed', 'Key removed'));
  }
  pendingNotice = null;
  var id = 'p-' + (settings.provider || 'off');
  if (el(id)) { el(id).checked = true; } else { el('p-off').checked = true; }
  el('ollama-url').value = settings.ollamaUrl || '';
  el('model').value = settings.model || '';
  // The key never comes back from the browser. All we are told is
  // whether one is stored, so the box starts empty either way.
  var key = el('api-key');
  key.value = '';
  key.placeholder = settings.hasApiKey
      ? t('ai.key_saved_placeholder', 'Saved. Type to replace')
      : t('ai.key_placeholder', 'Paste your key');
  el('forget-key').classList.toggle('hidden', !settings.hasApiKey);
  el('key-bad').classList.toggle('hidden', !settings.keyRejected);
  key.setAttribute('aria-invalid', String(!!settings.keyRejected));
  refresh();
}

document.addEventListener('change', function(e) {
  if (e.target.name === 'provider') { refresh(); }
});

el('save').addEventListener('click', function() {
  var settings = {
    provider: currentProvider(),
    ollamaUrl: el('ollama-url').value,
    model: el('model').value
  };
  // Only send a key when one was actually typed, so saving the other
  // settings does not wipe the key already stored.
  if (el('api-key').value) { settings.apiKey = el('api-key').value; }
  pendingNotice = 'save';
  chrome.send('saveSettings', [settings]);
});

el('forget-key').addEventListener('click', function() {
  pendingNotice = 'forget';
  chrome.send('clearApiKey');
  // The button hides itself once the key is gone, so hand focus to the
  // box the key came from rather than dropping it on the page.
  el('api-key').focus();
});

// The summary side of the page. Asking for a summary only puts the page
// aside. Nothing is sent until the person reads where it is going and
// says send.
var PROVIDER_NAMES = {
  ollama: t('ai.provider_ollama_own', 'Ollama on your own computer'),
  gemini: 'Google Gemini',
  openai: 'OpenAI',
  openrouter: 'OpenRouter',
  groq: 'Groq'
};

// WebUI requires TrustedHTML. Build nodes directly instead of weakening
// that policy or treating page titles, model output, or errors as markup.
function summaryNode(tag, text, className) {
  var node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

var summaryState = 'nothing';
// The state last drawn. While an answer is on its way the page asks
// every second, and redrawing the same thing each time would throw away
// keyboard focus.
var lastDrawn = null;
// One button for every state, so it keeps whether the settings are open. It
// stands in the row with the state's own buttons.
var summarySettings = el('summary-settings');
summarySettings.addEventListener('click', function() {
  var hidden = el('settings-panel').classList.toggle('hidden');
  this.setAttribute('aria-expanded', String(!hidden));
  this.textContent = hidden
      ? t('ai.settings_button', 'Settings')
      : t('ai.hide_settings_button', 'Hide settings');
});

function showSummaryState(s) {
  var drawn = JSON.stringify(s || {state: 'nothing'});
  if (drawn === lastDrawn) {
    return;
  }
  lastDrawn = drawn;
  var box = el('ask');
  var previous = summaryState;
  if (!s || s.state === 'nothing') {
    box.classList.add('hidden');
    box.replaceChildren();
    summarySettings.classList.add('hidden');
    el('settings-panel').classList.remove('hidden');
    summaryState = 'nothing';
    if (previous !== 'nothing') {
      el('summary-status').textContent = t('ai.summary_closed', 'Summary closed');
      el('settings-heading').focus();
    }
    return;
  }
  if (previous === 'nothing') {
    el('settings-panel').classList.add('hidden');
    summarySettings.setAttribute('aria-expanded', 'false');
    summarySettings.textContent = t('ai.settings_button', 'Settings');
  }
  summaryState = s.state;
  summarySettings.classList.remove('hidden');
  box.classList.remove('hidden');
  var onSettings = document.activeElement === summarySettings;
  box.replaceChildren();
  // The browser tells us where this would really go. Ollama pointed at
  // another machine is named as such rather than called local.
  var name = s.destination || PROVIDER_NAMES[s.provider] ||
             t('ai.picked_service', 'the service you picked');
  box.append(summaryNode('div', t('ai.eyebrow', 'Only when you ask'), 'eyebrow'));
  var heading = summaryNode('h1', '');
  heading.id = 'summary-heading';
  heading.tabIndex = -1;
  box.append(heading);
  var source = summaryNode('div', '', 'summary-source');
  source.append(summaryNode('strong', s.title || t('ai.this_page', 'This page')));
  source.append(summaryNode('p', s.url || ''));
  box.append(source);
  var buttons = summaryNode('div', '', 'actions');
  function addButton(label, id, secondary, action) {
    var button = summaryNode('button', label, secondary ? 'secondary' : 'primary');
    button.type = 'button';
    button.id = id;
    button.addEventListener('click', action);
    buttons.append(button);
  }

  if (s.state === 'waiting') {
    heading.textContent = s.local
        ? t('ai.confirm_local_heading', 'Summarize this page?')
        : tFmt('ai.confirm_remote_heading', 'Send this page to {0}?', [name]);
    var dest = summaryNode('div', '', 'summary-destination');
    dest.append(summaryNode('strong',
        s.local
            ? t('ai.confirm_local_dest', 'Runs on this computer')
            : tFmt('ai.confirm_remote_dest', 'Destination: {0}', [name])));
    var pageLang = (document.documentElement && document.documentElement.lang) || 'en';
    var charCount = (s.textLength || 0).toLocaleString(pageLang);
    dest.append(summaryNode('p',
        s.local
            ? tFmt('ai.confirm_local_detail',
                   'Nothing leaves this computer. About {0} characters would be shared.',
                   [charCount])
            : tFmt('ai.confirm_remote_detail',
                   'The page text will leave your device and be sent to {0}. About {1} characters would be shared.',
                   [name, charCount])));
    box.append(dest);
    box.append(summaryNode('p',
        t('ai.confirm_nothing_sent',
          'Nothing has been sent. You can cancel and keep reading.'), 'muted'));
    addButton(t('ai.send_and_summarize', 'Send and summarize'), 'do-send', false, function() {
      chrome.send('sendSummary');
      chrome.send('getSummaryState');
    });
    addButton(t('ai.cancel', 'Cancel'), 'do-cancel', true, function() {
      chrome.send('forgetSummary');
    });
  } else if (s.state === 'working') {
    heading.textContent = t('ai.summarizing', 'Summarizing');
    box.append(summaryNode('p',
        t('ai.summarizing_wait', 'This can take a few seconds.'), 'muted'));
  } else if (s.state === 'done') {
    heading.textContent = t('ai.summary_heading', 'Summary');
    var result = summaryNode('div', s.summary || '');
    result.id = 'summary';
    box.append(result);
    addButton(t('ai.close', 'Close'), 'do-cancel', true, function() {
      chrome.send('forgetSummary');
    });
  } else if (s.state === 'failed') {
    heading.textContent = t('ai.summary_failed', 'Summary failed');
    var note = document.createElement('div');
    note.className = 'information warning-note';
    note.append(summaryNode('strong',
        t('ai.service_unreachable', 'The service could not be reached.')));
    note.append(document.createElement('br'));
    note.append(document.createTextNode(s.error ||
        t('ai.fallback_error',
          'Your article is still here. Check the service settings before ' +
          'trying again.')));
    box.append(note);
    addButton(t('ai.close', 'Close'), 'do-cancel', true, function() {
      chrome.send('forgetSummary');
    });
  }

  buttons.append(summarySettings);
  box.append(buttons);

  // Only a change of state is news. A new title on the same state is
  // redrawn without being announced or taking focus.
  if (s.state === previous && onSettings) summarySettings.focus();
  if (s.state !== previous) {
    var said = {
      waiting: heading.textContent,
      working: t('ai.summarizing', 'Summarizing'),
      done: t('ai.summary_ready', 'Summary ready'),
      failed: t('ai.summary_failed', 'Summary failed')
    };
    el('summary-status').textContent = said[s.state] || '';
    heading.focus();
  }
}

// Ask for the state once a second, but only while an answer is on its
// way. An idle settings page has no reason to keep talking.
var pollTimer = null;
function keepUpToDate(state) {
  var busy = state === 'working';
  if (busy && !pollTimer) {
    pollTimer = setInterval(function() {
      chrome.send('getSummaryState');
    }, 1000);
  } else if (!busy && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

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

window.loadSettings = load;
window.loadSummaryState = function(s) {
  showSummaryState(s);
  keepUpToDate(s ? s.state : 'nothing');
};
chrome.send('getSettings');
chrome.send('getSummaryState');
)SCRIPT";

// Reads and writes the AI settings for the page.
class AiMessageHandler : public content::WebUIMessageHandler,
                         public content::WebContentsObserver {
 public:
  AiMessageHandler() = default;
  ~AiMessageHandler() override = default;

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

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "getSettings", base::BindRepeating(&AiMessageHandler::HandleGet,
                                           base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveSettings", base::BindRepeating(&AiMessageHandler::HandleSave,
                                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "clearApiKey", base::BindRepeating(&AiMessageHandler::HandleClearApiKey,
                                           base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getSummaryState",
        base::BindRepeating(&AiMessageHandler::HandleSummaryState,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "sendSummary", base::BindRepeating(&AiMessageHandler::HandleSendSummary,
                                           base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "forgetSummary",
        base::BindRepeating(&AiMessageHandler::HandleForgetSummary,
                            base::Unretained(this)));
  }

 private:
  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  // The summary service belongs to this profile, so an incognito window
  // gets its own and never sees what an ordinary window put aside.
  AiSummaryService* GetService() {
    return AiSummaryService::GetForBrowserContext(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void SendSettings(bool key_rejected) {
    PrefService* prefs = GetPrefs();
    base::DictValue settings;
    if (prefs) {
      settings.Set("provider", prefs->GetString(prefs::kProvider));
      settings.Set("model", prefs->GetString(prefs::kModel));
      settings.Set("ollamaUrl", prefs->GetString(prefs::kOllamaUrl));
      // The key itself is never sent back to the page. The page only
      // needs to know whether one is stored, so that is all it gets.
      settings.Set("hasApiKey", HasApiKey(prefs));
      settings.Set("keyRejected", key_rejected);
    }
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadSettings", settings);
  }

  void HandleGet(const base::ListValue& args) {
    SendSettings(/*key_rejected=*/false);
  }

  void HandleSave(const base::ListValue& args) {
    if (args.empty() || !args[0].is_dict()) {
      return;
    }
    PrefService* prefs = GetPrefs();
    if (!prefs) {
      return;
    }
    const base::DictValue& in = args[0].GetDict();
    const std::string* provider = in.FindString("provider");
    if (provider) {
      prefs->SetString(prefs::kProvider, *provider);
    }
    if (const std::string* url = in.FindString("ollamaUrl")) {
      prefs->SetString(prefs::kOllamaUrl, *url);
    }
    if (const std::string* model = in.FindString("model")) {
      prefs->SetString(prefs::kModel, *model);
    }
    // The key arrives only when the person typed a new one, so saving
    // the other settings never wipes a key that is already stored.
    bool key_rejected = false;
    if (const std::string* key = in.FindString("apiKey")) {
      if (!key->empty()) {
        key_rejected = !SetApiKey(prefs, *key);
      }
    }
    SendSettings(key_rejected);
  }

  void HandleClearApiKey(const base::ListValue& args) {
    if (PrefService* prefs = GetPrefs()) {
      SetApiKey(prefs, std::string());
    }
    SendSettings(/*key_rejected=*/false);
  }

  void HandleSummaryState(const base::ListValue& args) {
    AllowJavascript();
    AiSummaryService* service = GetService();
    PrefService* prefs = GetPrefs();
    if (!service) {
      return;
    }

    base::DictValue out;
    switch (service->state()) {
      case AiSummaryService::State::kNothing:
        out.Set("state", "nothing");
        break;
      case AiSummaryService::State::kWaiting:
        out.Set("state", "waiting");
        break;
      case AiSummaryService::State::kWorking:
        out.Set("state", "working");
        break;
      case AiSummaryService::State::kDone:
        out.Set("state", "done");
        break;
      case AiSummaryService::State::kFailed:
        out.Set("state", "failed");
        break;
    }
    out.Set("title", service->title());
    out.Set("url", service->url());
    out.Set("summary", service->summary());
    out.Set("error", service->error());
    out.Set("textLength", static_cast<int>(service->text_length()));
    out.Set("provider",
            prefs ? prefs->GetString(prefs::kProvider) : std::string("off"));
    // Worked out in C++ so the confirm screen cannot claim a request
    // stays on this machine when the address points somewhere else.
    out.Set("local", prefs && prefs->GetString(prefs::kProvider) == "ollama" &&
                         OllamaStaysOnThisMachine(prefs));
    out.Set("destination", DestinationForDisplay(prefs));
    web_ui()->CallJavascriptFunctionUnsafe("loadSummaryState", out);
  }

  void HandleSendSummary(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    AiSummaryService* service = GetService();
    if (!service) {
      return;
    }
    // The prefs and the network stack both come from this same profile,
    // so an incognito summary can never go out under the ordinary
    // profile's key.
    service->Send(GetPrefs(),
                  context->GetDefaultStoragePartition()
                      ->GetURLLoaderFactoryForBrowserProcess(),
                  base::DoNothing());
  }

  void HandleForgetSummary(const base::ListValue& args) {
    if (AiSummaryService* service = GetService()) {
      service->Forget();
    }
    // Idle pages do not poll, so cancellation must update the visible UI.
    HandleSummaryState(args);
  }
};

bool ShouldHandle(const std::string& path) {
  // Only the page itself, its script, localized catalog, and tab icon.
  // Anything else is not ours.
  return path.empty() || path == "ai.js" || path == "i18n.js" ||
         path == "brand.svg";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  // The script is served as its own file. Serving it inline would break
  // the page's security rules, which we are not going to weaken.
  // brand.svg is the tab icon; its type comes from the .svg ending
  // (WebUIDataSourceImpl::GetMimeType).
  const boring::i18n::Locale locale = boring::i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
  std::string body;
  if (path == "ai.js") {
    body = kScript;
  } else if (path == "i18n.js") {
    body = "window.BORING_I18N = " +
           boring::i18n::SerializeWebUiStringsJson(locale, "ai.") + ";\n";
  } else if (path == "brand.svg") {
    body = branding::kBrandTileSvg;
  } else {
    body = boring::i18n::LocalizeHtmlLang(kPage, locale);
  }
  std::move(callback).Run(
      base::MakeRefCounted<base::RefCountedString>(std::move(body)));
}

}  // namespace

BoringAiUI::BoringAiUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::WebUIDataSource* source = content::WebUIDataSource::CreateAndAdd(
      web_ui->GetWebContents()->GetBrowserContext(), kBoringAiHost);
  source->SetRequestFilter(base::BindRepeating(&ShouldHandle),
                           base::BindRepeating(&Handle));
  web_ui->AddMessageHandler(std::make_unique<AiMessageHandler>());
}

BoringAiUI::~BoringAiUI() = default;

BoringAiUIConfig::BoringAiUIConfig()
    : content::DefaultWebUIConfig<BoringAiUI>(content::kChromeUIScheme,
                                              kBoringAiHost) {}

}  // namespace ai
}  // namespace boring
