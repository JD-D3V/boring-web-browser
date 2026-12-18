// Copyright 2026 boring. BSD style license.

#include "components/boring/scam/takeover/takeover_ui.h"

#include <memory>
#include <string>

#include "base/functional/bind.h"
#include "base/memory/ref_counted_memory.h"
#include "base/values.h"
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_data_source.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/url_constants.h"

namespace boring {

namespace {

// Calm on purpose, big text, one button. The colours are the window's own,
// as on our other pages, with the design's as fallbacks.
constexpr char kPage[] = R"PAGE(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Your computer is fine</title>
<link rel="stylesheet" href="chrome://theme/colors.css?sets=ui,chrome">
<style>
  :root { color-scheme: light dark;
    --surface: var(--color-new-tab-page-background, light-dark(#f8f7f4, #151514));
    --paper: var(--color-toolbar, light-dark(#ffffff, #1c1c1a));
    --ink: var(--color-toolbar-text, light-dark(#1f1e1c, #ecebe7));
    --muted: var(--color-omnibox-text-dimmed, light-dark(#5d5a54, #a9a79f));
    --line: var(--color-toolbar-separator, light-dark(#e2dfd9, #2d2d2a));
    --accent: var(--color-sys-primary, light-dark(#4f46e5, #9b98ff));
    --on-accent: var(--color-sys-on-primary, light-dark(#ffffff, #111110));
    --glass-halo:
      radial-gradient(ellipse 68% 55% at 50% 42%,
        color-mix(in srgb, var(--accent) 5%, transparent), transparent 68%),
      radial-gradient(ellipse 55% 45% at 86% 12%,
        rgba(148, 163, 184, 0.08), transparent 60%);
    --glass-surface: var(--color-boring-glass-surface,
        light-dark(rgba(255, 255, 255, 0.74), rgba(28, 28, 26, 0.70)));
    --glass-specular: var(--color-boring-glass-specular,
        light-dark(rgba(255, 255, 255, 0.78), rgba(255, 255, 255, 0.12)));
    --glass-line: var(--color-boring-glass-line,
        light-dark(rgba(226, 223, 217, 0.85), rgba(255, 255, 255, 0.09)));
    --glass-blur-sm: var(--boring-glass-blur-sm, blur(14px) saturate(150%));
    --glass-shadow-a: light-dark(rgba(16, 24, 40, 0.04), rgba(0, 0, 0, 0.28));
    --glass-shadow-b: light-dark(rgba(16, 24, 40, 0.06), rgba(0, 0, 0, 0.36));
    --glass-shadow: 0 1px 2px var(--glass-shadow-a),
        0 6px 20px -4px var(--glass-shadow-b);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --glass-halo:
        radial-gradient(ellipse 68% 55% at 50% 42%,
          color-mix(in srgb, var(--accent) 9%, transparent), transparent 68%),
        radial-gradient(ellipse 55% 45% at 86% 12%,
          rgba(120, 140, 190, 0.09), transparent 60%);
    }
  }
  * { box-sizing: border-box; }
  body { background-color: var(--surface); background-image: var(--glass-halo);
         background-attachment: fixed; color: var(--ink);
         font: 16px/1.6 "Segoe UI", system-ui, sans-serif; margin: 0;
         display: flex; min-height: 100vh; align-items: center;
         justify-content: center; }
  main { max-width: 640px; width: 100%; padding: 30px; }
  h1 { font-family: var(--boring-font-display, 'Boring Display',
         'Sitka Display', Georgia, serif);
       font-size: 48px; letter-spacing: -0.02em; font-weight: 400;
       line-height: 1.08; margin: 0 0 0.42em; }
  p { color: var(--muted); font-size: 18px; margin: 0 0 1em; }
  p.strong { color: var(--ink); font-weight: 600; }
  .site { font-size: 14px; padding: 12px 16px; border: 1px solid var(--glass-line);
          border-radius: 8px; background-color: var(--glass-surface);
          backdrop-filter: var(--glass-blur-sm); color: var(--ink);
          box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow);
          overflow-wrap: anywhere; margin: 0 0 1.5em; }
  button { display: block; width: 100%; min-height: 72px; padding: 16px 24px;
           border: none; border-radius: 12px; cursor: pointer;
           font: inherit; font-size: 24px; font-weight: 650;
           background: var(--accent);
           color: var(--on-accent);
           transition: transform 150ms ease-out; }
  button:active { transform: scale(0.98); }
  :focus-visible { outline: 3px solid var(--ink); outline-offset: 3px; }
  @media (prefers-reduced-motion: reduce) {
    button { transition: none; } button:active { transform: none; } }
  @media (prefers-reduced-transparency: reduce),
         (prefers-contrast: more),
         (forced-colors: active) {
    :root {
      --glass-halo: none; --glass-blur-sm: none;
      --glass-surface: var(--paper); --glass-specular: transparent;
      --glass-line: var(--line); --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @container style(--boring-glass: 0) {
    body {
      --glass-halo: none;
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @media (forced-colors: active) {
    button, .site { border: 2px solid ButtonText; } }
</style>
</head>
<body>
<main>
<h1>Your computer is fine.</h1>
<p>The page you were on was trying to scare you. It is a scam. Nothing was
installed and nothing is broken.</p>
<p class="strong">Do not call any phone number it showed you.</p>
<div class="site" id="site" hidden></div>
<button type="button" id="close" autofocus>Close this tab</button>
</main>
<script src="takeover.js"></script>
</body>
</html>
)PAGE";

constexpr char kScript[] = R"SCRIPT(
var site = new URLSearchParams(location.search).get('site');
// Shown only when it is a host name or an address, so a typed-in address
// cannot put its own words under the heading.
var isHost = /^[a-z0-9.-]+$|^\[[0-9a-f:.]+\]$/i;
var isAddress = /^\d{1,3}(\.\d{1,3}){3}$|^\[[0-9a-f:.]+\]$/i;
// A name with a phone number's worth of digits reads as one under the heading.
var phoneLike = site && site.replace(/\D/g, '').length >= 7 && !isAddress.test(site);
if (site && site.length <= 253 && isHost.test(site) && !phoneLike) {
  var el = document.getElementById('site');
  el.textContent = 'The page was on ' + site;
  el.hidden = false;
}
document.getElementById('close').addEventListener('click', function() {
  chrome.send('closeTab');
});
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
if (typeof window !== 'undefined') {
  window.refreshThemeColors = refreshThemeColors;
}
chrome.send('ready');
)SCRIPT";

class TakeoverMessageHandler : public content::WebUIMessageHandler,
                               public content::WebContentsObserver {
 public:
  TakeoverMessageHandler() = default;
  ~TakeoverMessageHandler() override = default;

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "ready", base::BindRepeating(&TakeoverMessageHandler::HandleReady,
                                     base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "closeTab", base::BindRepeating(&TakeoverMessageHandler::HandleClose,
                                        base::Unretained(this)));
  }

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

 private:
  void HandleReady(const base::ListValue& args) { AllowJavascript(); }

  // The page is ours and has no leave-page prompt, so this closes the
  // tab at once.
  void HandleClose(const base::ListValue& args) {
    web_ui()->GetWebContents()->Close();
  }
};

// The data source hands the filter the path with its query still on, and
// the tab helper opens chrome://boring-takeover/?site=..., so cut it off.
std::string PathOnly(const std::string& path) {
  return path.substr(0, path.find_first_of("?#"));
}

bool ShouldHandle(const std::string& path) {
  std::string only = PathOnly(path);
  return only.empty() || only == "takeover.js";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  std::string body = PathOnly(path) == "takeover.js" ? kScript : kPage;
  std::move(callback).Run(
      base::MakeRefCounted<base::RefCountedString>(std::move(body)));
}

}  // namespace

BoringTakeoverUI::BoringTakeoverUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::WebUIDataSource* source = content::WebUIDataSource::CreateAndAdd(
      web_ui->GetWebContents()->GetBrowserContext(), kBoringTakeoverHost);
  source->SetRequestFilter(base::BindRepeating(&ShouldHandle),
                           base::BindRepeating(&Handle));
  web_ui->AddMessageHandler(std::make_unique<TakeoverMessageHandler>());
}

BoringTakeoverUI::~BoringTakeoverUI() = default;

BoringTakeoverUIConfig::BoringTakeoverUIConfig()
    : content::DefaultWebUIConfig<BoringTakeoverUI>(content::kChromeUIScheme,
                                                    kBoringTakeoverHost) {}

}  // namespace boring
