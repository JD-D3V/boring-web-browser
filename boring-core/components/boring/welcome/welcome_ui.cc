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
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/importer/chromium_profiles.h"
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
<title>Welcome to Boring Browser</title>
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
  <h1>Welcome to Boring Browser</h1>

  <div class="panel links">
    <button class="secondary hidden" id="import-chromium">Import from Chrome
    or Edge</button>
    <a id="import-other" href="chrome://settings/importData">Import bookmarks
    and passwords</a>
    <a href="chrome://settings/defaultBrowser">Make Boring Browser your
    default browser</a>
  </div>

  <div class="panel">
    <div class="option">
      <div id="no-bypass-off" class="row">
        <div>
          <strong>No way past scam warnings</strong>
          <p class="why">Takes away the continue anyway link on a scam
          warning.</p>
        </div>
        <button class="secondary" id="no-bypass-on">Turn on</button>
      </div>
      <p id="no-bypass-done" class="done hidden" tabindex="-1">No way past
      scam warnings is on.</p>
    </div>
    <div class="option">
      <div id="earlier-off" class="row">
        <div>
          <strong>Tidy old tabs away</strong>
          <p class="why">Tabs you have not used for a day move to Earlier, at
          the end of the tab strip. You can turn this off in Settings.</p>
        </div>
        <button class="secondary" id="earlier-on">Turn on</button>
      </div>
      <p id="earlier-done" class="done hidden" tabindex="-1">Earlier tabs is
      on.</p>
    </div>
  </div>

  <div class="start">
    <button class="primary" id="start">Start browsing</button>
  </div>
</main>
<script src="welcome.js"></script>
</body>
</html>
)PAGE";

constexpr char kScript[] = R"SCRIPT(
function el(id) { return document.getElementById(id); }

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
  // Chrome or Edge is on this computer: offer it by name, in place of
  // the general link, which opens the same dialog.
  el('import-chromium').classList.toggle('hidden', !state.chromium);
  el('import-other').classList.toggle('hidden', state.chromium);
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
  }

 private:
  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void HandleGet(const base::ListValue& args) {
    AllowJavascript();
    Send();
    if (chromium_.has_value() || detecting_) {
      return;
    }
    // Looking for Chrome and Edge reads the disk, so it happens off the
    // UI thread and the page hears again when it is done.
    detecting_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&HasChromiumProfiles),
        base::BindOnce(&WelcomeMessageHandler::OnDetected,
                       weak_factory_.GetWeakPtr()));
  }

  void OnDetected(bool found) {
    detecting_ = false;
    chromium_ = found;
    if (IsJavascriptAllowed()) {
      Send();
    }
  }

  void Send() {
    base::DictValue out;
    PrefService* prefs = GetPrefs();
    out.Set("no-bypass", prefs && prefs->GetBoolean(prefs::kNoScamBypass));
    out.Set("earlier", prefs && prefs->GetBoolean(prefs::kEarlierEnabled));
    out.Set("chromium", chromium_.value_or(false));
    web_ui()->CallJavascriptFunctionUnsafe("loadWelcome", out);
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
    weak_factory_.InvalidateWeakPtrs();
    detecting_ = false;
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

  // Whether a Chrome or Edge profile was found, once it is known.
  std::optional<bool> chromium_;
  bool detecting_ = false;
  base::WeakPtrFactory<WelcomeMessageHandler> weak_factory_{this};
};

bool ShouldHandle(const std::string& path) {
  return path.empty() || path == "welcome.js" || path == "brand.svg";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  // brand.svg is the tab icon and the mark above the heading. Its type
  // comes from the .svg ending (WebUIDataSourceImpl::GetMimeType).
  std::string body;
  if (path == "welcome.js") {
    body = kScript;
  } else if (path == "brand.svg") {
    body = branding::kBrandTileSvg;
  } else {
    body = kPage;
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
