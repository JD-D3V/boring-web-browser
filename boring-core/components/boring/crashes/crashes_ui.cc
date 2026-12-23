// Copyright 2026 boring. BSD style license.

#include "components/boring/crashes/crashes_ui.h"

#include "build/build_config.h"

#if BUILDFLAG(IS_WIN)
#include <windows.h>

#include <shellapi.h>
#endif

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/memory/ref_counted_memory.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/system/sys_info.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "base/version_info/version_info.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/core/boring_release.h"
#include "components/boring/crashes/minidump_inspector.h"
#include "components/boring/i18n/i18n.h"
#include "components/prefs/pref_service.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_data_source.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/url_constants.h"
#include "services/network/public/mojom/content_security_policy.mojom.h"

namespace boring {

namespace {

constexpr char kPage[] = R"PAGE(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title data-i18n="crashes.title">Local Crashes - Boring Browser</title>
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
    --danger: light-dark(#9e3e24, #ffb69c);
    --danger-soft: light-dark(#fbebe4, #412f28);
    --ok: light-dark(#1a7f55, #7be0b0);
    --ok-soft: light-dark(#e6f6ee, #1d352a);
    --glass-surface: var(--color-boring-glass-surface,
        light-dark(rgba(255, 255, 255, 0.72), rgba(28, 28, 26, 0.68)));
    --glass-line: var(--color-boring-glass-line,
        light-dark(rgba(226, 223, 217, 0.9), rgba(255, 255, 255, 0.16)));
    --glass-shadow: 0 2px 10px light-dark(rgba(16, 24, 40, 0.06), rgba(0, 0, 0, 0.35));
  }
  * { box-sizing: border-box; }
  html { scrollbar-gutter: stable both-edges; }
  body { font: 14px/1.6 "Segoe UI", system-ui, sans-serif; margin: 0;
         min-height: 100vh; background-color: var(--surface); color: var(--ink);
         padding: 3em 1.5em; display: flex; justify-content: center;
         align-items: flex-start; }
  .page { width: 52em; max-width: 100%; }
  .header { display: flex; align-items: center; gap: 14px; margin-bottom: 1.4em; }
  .brand { width: 36px; height: 36px; flex: none; }
  h1 { font-size: 1.9em; font-weight: 600; letter-spacing: -0.015em; margin: 0; }
  .subtitle { margin: 0.2em 0 0; font-size: 13px; color: var(--muted); }
  .pill { display: inline-block; padding: 3px 10px; border-radius: 999px;
          font-size: 12px; font-weight: 600; background: var(--ok-soft);
          color: var(--ok); }
  .pill.warn { background: var(--danger-soft); color: var(--danger); }
  .panel { background: var(--glass-surface); border: 1px solid var(--glass-line);
           border-radius: 12px; padding: 1.2em 1.4em; margin: 0 0 1.1em;
           box-shadow: var(--glass-shadow); }
  .panel h2 { font-size: 15px; font-weight: 600; margin: 0 0 0.7em; }
  .actions { display: flex; flex-wrap: wrap; gap: 0.7em; align-items: center; }
  .primary, .secondary, .danger-btn {
    min-height: 36px; padding: 8px 14px; border-radius: 7px; font-weight: 600;
    font-size: 13px; cursor: pointer; font-family: inherit;
    transition: background-color 140ms ease-out, transform 140ms ease-out; }
  .primary { background: var(--accent); color: var(--on-accent); border: none; }
  .secondary { border: 1px solid var(--line); background: var(--paper); color: var(--ink); }
  .danger-btn { border: 1px solid var(--danger); background: var(--danger-soft);
                color: var(--danger); min-height: 30px; padding: 5px 10px; font-size: 12px; }
  .primary:active, .secondary:active, .danger-btn:active { transform: scale(0.98); }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .status { margin: 0.7em 0 0; font-size: 13px; color: var(--muted); min-height: 1.4em; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
               gap: 0.7em; font-size: 13px; }
  .meta-item { background: var(--paper); border: 1px solid var(--line);
               border-radius: 8px; padding: 0.65em 0.85em; }
  .meta-label { display: block; font-size: 11px; text-transform: uppercase;
                letter-spacing: 0.04em; color: var(--muted); }
  .meta-value { font-weight: 600; word-break: break-word; }
  .dump-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 0.7em; }
  .dump-row { display: flex; flex-wrap: wrap; justify-content: space-between;
              align-items: center; gap: 0.8em; background: var(--paper);
              border: 1px solid var(--line); border-radius: 8px;
              padding: 0.8em 1em; }
  .dump-title { font-weight: 600; font-family: Consolas, ui-monospace, monospace;
                font-size: 13px; }
  .dump-detail { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .empty { color: var(--muted); font-size: 13px; margin: 0; }
  pre.report { margin: 0.7em 0 0; padding: 0.9em; border-radius: 8px;
               border: 1px solid var(--line); background: var(--paper);
               font: 12px/1.5 Consolas, ui-monospace, monospace;
               white-space: pre-wrap; word-break: break-word;
               max-height: 22em; overflow: auto; }
  @media (prefers-reduced-motion: reduce) {
    .primary, .secondary, .danger-btn { transition: none; }
    .primary:active, .secondary:active, .danger-btn:active { transform: none; }
  }
  @media (forced-colors: active) {
    .panel, .meta-item, .dump-row, button { border: 1px solid ButtonText; }
    .primary { background: Highlight; color: HighlightText; }
  }
</style>
</head>
<body>
<main class="page">
  <div class="header">
    <img class="brand" src="brand.svg" width="36" height="36" alt="" aria-hidden="true">
    <div>
      <h1 data-i18n="crashes.heading">Local Crash Inspector</h1>
      <p class="subtitle" data-i18n="crashes.subtitle">
        Crash uploads are permanently off. This page inspects local minidump headers only and never sends data over the network.
      </p>
    </div>
  </div>

  <section class="panel" aria-label="Actions">
    <div class="actions">
      <button class="primary" id="copy-report" type="button" data-i18n="crashes.copy_report">Copy privacy-safe bug report</button>
      <button class="secondary" id="open-folder" type="button" data-i18n="crashes.open_folder">Open Crashpad folder</button>
      <button class="secondary" id="refresh" type="button" data-i18n="crashes.refresh">Refresh</button>
      <span class="pill" id="upload-pill" data-i18n="crashes.upload_pill">Local-only (uploads disabled)</span>
    </div>
    <p class="status" id="status" role="status" aria-live="polite"></p>
  </section>

  <section class="panel" aria-label="Session Crash-Loop History">
    <h2 data-i18n="crashes.session_heading">Session Recovery Crash-Loop History</h2>
    <div class="meta-grid" id="session-summary"></div>
  </section>

  <section class="panel" aria-label="Local Crash Dumps">
    <h2><span data-i18n="crashes.dumps_heading">Local Crashpad Minidumps</span> (<span id="dump-count">0</span>)</h2>
    <p class="empty" id="dump-empty" data-i18n="crashes.dumps_empty">No local crash minidumps found.</p>
    <ul class="dump-list" id="dump-list"></ul>
  </section>

  <section class="panel" aria-label="Privacy-Safe Bug Report Preview">
    <h2 data-i18n="crashes.preview_heading">Privacy-Safe Bug Report Preview</h2>
    <p class="subtitle" data-i18n="crashes.preview_subtitle">Contains only OS version, build version, architecture, sanitized timestamps, and exception codes. Zero URLs, zero usernames, zero memory dumps.</p>
    <pre class="report" id="report-preview"></pre>
  </section>
</main>
<script src="i18n.js"></script>
<script src="crashes.js"></script>
</body>
</html>
)PAGE";

constexpr char kScript[] = R"SCRIPT(
(function() {
  function el(id) { return document.getElementById(id); }

  function t(key, fallback) {
    var map = window.BORING_I18N;
    return (map && typeof map[key] === 'string') ? map[key] : fallback;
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

  var latestReport = '';

  function setStatus(msg) {
    el('status').textContent = msg || '';
  }

  function formatBytes(n) {
    if (typeof n !== 'number' || n < 0) return '0 B';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }

  function addMetaItem(parent, label, value) {
    var box = document.createElement('div');
    box.className = 'meta-item';
    var l = document.createElement('span');
    l.className = 'meta-label';
    l.textContent = label;
    var v = document.createElement('span');
    v.className = 'meta-value';
    v.textContent = value;
    box.appendChild(l);
    box.appendChild(v);
    parent.appendChild(box);
  }

  function renderSession(session) {
    var box = el('session-summary');
    box.textContent = '';
    if (!session || !session.available) {
      addMetaItem(box, t('crashes.guard_label', 'Crash-Loop Guard'),
                  t('crashes.no_unclean_history', 'No unclean startup history'));
      addMetaItem(box, t('crashes.status_label', 'Status'),
                  t('crashes.status_healthy', 'Healthy'));
      return;
    }
    addMetaItem(box, t('crashes.recent_unclean', 'Recent Unclean Startups'),
                String(session.recentCrashCount || 0));
    addMetaItem(box, t('crashes.loop_detected', 'Crash Loop Detected'),
                session.crashLoopDetected
                    ? t('crashes.loop_yes', 'Yes (Safe Restore Picker active)')
                    : t('crashes.loop_no', 'No'));
    addMetaItem(box, t('crashes.last_startup', 'Last Startup (UTC)'),
                session.lastStartupUtc || t('crashes.unknown', 'unknown'));
    addMetaItem(box,
                t('crashes.last_clean_shutdown', 'Last Clean Shutdown (UTC)'),
                session.lastCleanShutdownUtc || t('crashes.unknown', 'unknown'));
  }

  function renderDumps(dumps, isOffTheRecord) {
    var list = el('dump-list');
    var empty = el('dump-empty');
    list.textContent = '';
    var items = Array.isArray(dumps) ? dumps : [];
    el('dump-count').textContent = String(items.length);
    empty.style.display = items.length ? 'none' : 'block';

    items.forEach(function(item) {
      var li = document.createElement('li');
      li.className = 'dump-row';

      var info = document.createElement('div');
      var title = document.createElement('div');
      title.className = 'dump-title';
      title.textContent = item.id || item.fileName || 'unknown.dmp';

      var detail = document.createElement('div');
      detail.className = 'dump-detail';
      var parts = [
        'Time: ' + (item.timestampUtc || t('crashes.unknown', 'unknown')),
        'Size: ' + formatBytes(item.fileSizeBytes || 0),
        'Streams: ' + String(item.streamCount || 0)
      ];
      if (item.valid && item.hasException) {
        parts.push('Exception: ' + item.exceptionCodeHex + ' (' + item.exceptionName + ')');
        parts.push('Thread: ' + String(item.exceptionThreadId || 0));
      } else if (!item.valid) {
        parts.push('Header: ' + (item.error || 'unreadable'));
      } else {
        parts.push('Exception: none');
      }
      detail.textContent = parts.join(' | ');

      info.appendChild(title);
      info.appendChild(detail);

      li.appendChild(info);
      if (!isOffTheRecord) {
        var delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'danger-btn';
        delBtn.textContent = t('crashes.delete_dump', 'Delete local dump');
        delBtn.addEventListener('click', function() {
          setStatus(t('crashes.status_deleting', 'Deleting local dump...'));
          chrome.send('deleteCrashDump', [item.id]);
        });
        li.appendChild(delBtn);
      }
      list.appendChild(li);
    });
  }

  function copyText(text) {
    if (!text) {
      setStatus(t('crashes.status_report_empty', 'Bug report is empty.'));
      return;
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function() {
        setStatus(t('crashes.status_copied',
                    'Copied privacy-safe bug report to clipboard.'));
      }).catch(function() {
        fallbackCopy(text);
      });
      return;
    }
    fallbackCopy(text);
  }

  function fallbackCopy(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
      setStatus(t('crashes.status_copied',
                  'Copied privacy-safe bug report to clipboard.'));
    } catch (e) {
      setStatus(t(
          'crashes.status_copy_failed',
          'Unable to access clipboard; copy directly from the preview below.'));
    }
    document.body.removeChild(area);
  }

  el('copy-report').addEventListener('click', function() {
    copyText(latestReport);
  });

  el('open-folder').addEventListener('click', function() {
    chrome.send('openCrashpadFolder');
  });

  el('refresh').addEventListener('click', function() {
    setStatus(t('crashes.status_refreshing',
                'Refreshing local crash metadata...'));
    chrome.send('getCrashes');
  });

  window.loadCrashes = function(state) {
    if (!state) return;
    renderSession(state.sessionHistory);
    renderDumps(state.dumps, !!state.isOffTheRecord);
    latestReport = state.bugReport || '';
    el('report-preview').textContent = latestReport;
    if (state.statusMessage) {
      setStatus(state.statusMessage);
    }
  };

  window.onCrashActionStatus = function(message) {
    setStatus(message || '');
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

  chrome.send('getCrashes');
})();
)SCRIPT";

base::FilePath ResolveCrashpadDirectory(content::BrowserContext* context) {
  if (!context) {
    return base::FilePath();
  }
  const base::FilePath profile_path = context->GetPath();
  if (profile_path.empty()) {
    return base::FilePath();
  }
  return profile_path.DirName().Append(FILE_PATH_LITERAL("Crashpad"));
}

std::string ReadEnvUsernameForRedaction() {
#if BUILDFLAG(IS_WIN)
  wchar_t buf[256];
  const DWORD len = ::GetEnvironmentVariableW(L"USERNAME", buf, 256);
  if (len > 0 && len < 256) {
    return base::WideToUTF8(std::wstring_view(buf, len));
  }
  return std::string();
#else
  const char* user = std::getenv("USER");
  return user ? std::string(user) : std::string();
#endif
}

std::vector<std::string> CollectSafeEnabledSwitches(const PrefService* prefs) {
  std::vector<std::string> switches;
  if (!prefs) {
    return switches;
  }
  const auto check_bool = [&](const char* pref_name, const char* label) {
    if (prefs->FindPreference(pref_name) && prefs->GetBoolean(pref_name)) {
      switches.emplace_back(label);
    }
  };
  check_bool(prefs::kStopTakeovers, "stop_takeovers");
  check_bool(prefs::kWarnScamTricks, "warn_scam_tricks");
  check_bool(prefs::kNoScamBypass, "no_scam_bypass");
  check_bool(prefs::kListUpdates, "list_updates");
  check_bool(prefs::kBoringScriptletHotUpdates, "scriptlet_hot_updates");
  check_bool(prefs::kFingerprintNoise, "fingerprint_noise");
  check_bool(prefs::kStripTrackingParams, "strip_tracking_params");
  check_bool(prefs::kSkipRedirects, "skip_redirects");
  check_bool(prefs::kBoringBlockCookieBanners, "block_cookie_banners");
  check_bool(prefs::kBoringEphemeralGlobal, "ephemeral_global");
  if (prefs->FindPreference(prefs::kBoringBlockingLevel) &&
      prefs->GetInteger(prefs::kBoringBlockingLevel) == 1) {
    switches.emplace_back("adblock_aggressive");
  }
  return switches;
}

struct LoadedCrashesSnapshot {
  std::vector<crashes::CrashDumpRecord> dumps;
  crashes::SessionCrashHistory session_history;
  std::string bug_report;
  std::string status_message;
  bool is_off_the_record = false;
};

LoadedCrashesSnapshot LoadCrashesOnWorker(
    base::FilePath crashpad_dir,
    std::string profile_dir_utf8,
    bool is_off_the_record,
    std::vector<std::string> enabled_switches,
    std::string status_message) {
  LoadedCrashesSnapshot out;
  out.status_message = std::move(status_message);
  out.is_off_the_record = is_off_the_record;

  if (!crashpad_dir.empty()) {
    const std::filesystem::path fs_crashpad(crashpad_dir.value());
    out.dumps = crashes::ScanCrashpadDirectory(fs_crashpad);
  }

  const int64_t now_ms =
      (base::Time::Now() - base::Time::UnixEpoch()).InMilliseconds();
  if (!is_off_the_record && !profile_dir_utf8.empty()) {
    out.session_history =
        crashes::LoadSessionCrashHistory(profile_dir_utf8, now_ms);
  }

  crashes::BugReportContext ctx;
  const std::string chromium_ver(version_info::GetVersionNumber());
  ctx.chromium_version = chromium_ver;
  ctx.boring_version =
      chromium_ver + "." + base::NumberToString(kBoringRelease);
  ctx.os_version = base::SysInfo::OperatingSystemName() + " " +
                   base::SysInfo::OperatingSystemVersion();
  ctx.architecture = base::SysInfo::OperatingSystemArchitecture();
  ctx.enabled_switches = std::move(enabled_switches);
  ctx.dumps = out.dumps;
  ctx.session_history = out.session_history;
  ctx.redact_username = ReadEnvUsernameForRedaction();

  out.bug_report = crashes::FormatPrivacySafeBugReport(ctx);
  return out;
}

i18n::Locale CurrentCrashLocale() {
  return i18n::ResolveLocaleOrDefault(
      g_browser_process ? g_browser_process->GetApplicationLocale()
                        : std::string_view("en"));
}

std::string OpenCrashpadFolderOnWorker(base::FilePath crashpad_dir,
                                       i18n::Locale locale) {
  if (crashpad_dir.empty() || !base::DirectoryExists(crashpad_dir) ||
      base::IsLink(crashpad_dir)) {
    return std::string(
        i18n::GetString(i18n::StringId::kCrashesStatusFolderMissing, locale));
  }
#if BUILDFLAG(IS_WIN)
  const HINSTANCE res =
      ::ShellExecuteW(nullptr, L"explore", crashpad_dir.value().c_str(),
                      nullptr, nullptr, SW_SHOWNORMAL);
  if (reinterpret_cast<intptr_t>(res) <= 32) {
    return std::string(
        i18n::GetString(i18n::StringId::kCrashesStatusFolderFailed, locale));
  }
  return std::string(
      i18n::GetString(i18n::StringId::kCrashesStatusFolderOpened, locale));
#else
  return std::string(
      i18n::GetString(i18n::StringId::kCrashesStatusFolderWindowsOnly, locale));
#endif
}

bool DeleteDumpOnWorker(base::FilePath crashpad_dir, std::string dump_id) {
  if (crashpad_dir.empty() || !crashes::IsValidCrashDumpId(dump_id)) {
    return false;
  }
  return crashes::DeleteLocalCrashDump(
      std::filesystem::path(crashpad_dir.value()), dump_id);
}

class CrashesMessageHandler : public content::WebUIMessageHandler,
                              public content::WebContentsObserver {
 public:
  CrashesMessageHandler() = default;
  ~CrashesMessageHandler() override = default;

  void OnJavascriptAllowed() override {
    Observe(web_ui()->GetWebContents());
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
    weak_factory_.InvalidateWeakPtrs();
  }

  void OnColorProviderChanged() override {
    if (IsJavascriptAllowed()) {
      CallJavascriptFunction("refreshThemeColors");
    }
  }

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "getCrashes",
        base::BindRepeating(&CrashesMessageHandler::HandleGetCrashes,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "openCrashpadFolder",
        base::BindRepeating(&CrashesMessageHandler::HandleOpenCrashpadFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "deleteCrashDump",
        base::BindRepeating(&CrashesMessageHandler::HandleDeleteCrashDump,
                            base::Unretained(this)));
  }

 private:
  void RequestReload(std::string status_message) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath crashpad_dir = ResolveCrashpadDirectory(context);
    const std::string profile_dir_utf8 =
        context ? context->GetPath().AsUTF8Unsafe() : std::string();
    const bool is_otr = !context || context->IsOffTheRecord();
    const PrefService* prefs =
        (!is_otr && context) ? user_prefs::UserPrefs::Get(context) : nullptr;
    std::vector<std::string> enabled_switches =
        CollectSafeEnabledSwitches(prefs);

    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&LoadCrashesOnWorker, crashpad_dir, profile_dir_utf8,
                       is_otr, std::move(enabled_switches),
                       std::move(status_message)),
        base::BindOnce(&CrashesMessageHandler::OnCrashesLoaded,
                       weak_factory_.GetWeakPtr()));
  }

  void HandleGetCrashes(const base::ListValue& args) {
    AllowJavascript();
    RequestReload(std::string());
  }

  void HandleOpenCrashpadFolder(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath crashpad_dir = ResolveCrashpadDirectory(context);
#if BUILDFLAG(IS_WIN)
    base::ThreadPool::CreateCOMSTATaskRunner(
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE})
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&OpenCrashpadFolderOnWorker, crashpad_dir,
                           CurrentCrashLocale()),
            base::BindOnce(&CrashesMessageHandler::OnActionStatus,
                           weak_factory_.GetWeakPtr()));
#else
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&OpenCrashpadFolderOnWorker, crashpad_dir,
                       CurrentCrashLocale()),
        base::BindOnce(&CrashesMessageHandler::OnActionStatus,
                       weak_factory_.GetWeakPtr()));
#endif
  }

  void HandleDeleteCrashDump(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      OnActionStatus(
          "Deleting local crash dumps is disabled in private windows.");
      return;
    }
    const i18n::Locale locale = CurrentCrashLocale();
    if (args.empty() || !args[0].is_string()) {
      OnActionStatus(std::string(
          i18n::GetString(i18n::StringId::kCrashesStatusInvalidId, locale)));
      return;
    }
    const std::string& dump_id = args[0].GetString();
    if (!crashes::IsValidCrashDumpId(dump_id)) {
      OnActionStatus(std::string(
          i18n::GetString(i18n::StringId::kCrashesStatusRejectedId, locale)));
      return;
    }

    const base::FilePath crashpad_dir = ResolveCrashpadDirectory(context);
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&DeleteDumpOnWorker, crashpad_dir, dump_id),
        base::BindOnce(&CrashesMessageHandler::OnDumpDeleted,
                       weak_factory_.GetWeakPtr()));
  }

  void OnDumpDeleted(bool deleted) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    const i18n::Locale locale = CurrentCrashLocale();
    RequestReload(std::string(i18n::GetString(
        deleted ? i18n::StringId::kCrashesStatusDeleted
                : i18n::StringId::kCrashesStatusDeleteFailed,
        locale)));
  }

  void OnActionStatus(std::string message) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    CallJavascriptFunction("onCrashActionStatus", base::Value(message));
  }

  void OnCrashesLoaded(LoadedCrashesSnapshot snapshot) {
    if (!IsJavascriptAllowed()) {
      return;
    }

    base::ListValue dumps_list;
    for (const crashes::CrashDumpRecord& dump : snapshot.dumps) {
      base::DictValue item;
      item.Set("id", dump.id);
      item.Set("bucket", dump.bucket);
      item.Set("fileName", dump.file_name);
      item.Set("fileSizeBytes", static_cast<double>(dump.file_size_bytes));
      item.Set("valid", dump.metadata.valid);
      item.Set("error", dump.metadata.error);
      item.Set("formatVersion", static_cast<int>(dump.metadata.format_version));
      item.Set("streamCount", static_cast<int>(dump.metadata.stream_count));
      item.Set("timestampUtc", dump.metadata.timestamp_utc);
      item.Set("hasException", dump.metadata.has_exception);
      item.Set("exceptionCodeHex", dump.metadata.exception_code_hex);
      item.Set("exceptionName", dump.metadata.exception_name);
      item.Set("exceptionThreadId",
               static_cast<double>(dump.metadata.exception_thread_id));
      dumps_list.Append(std::move(item));
    }

    base::DictValue session_dict;
    session_dict.Set("available", snapshot.session_history.available);
    session_dict.Set("sessionActive", snapshot.session_history.session_active);
    session_dict.Set("crashLoopDetected",
                     snapshot.session_history.crash_loop_detected);
    session_dict.Set("recentCrashCount",
                     static_cast<int>(snapshot.session_history.recent_crash_count));
    session_dict.Set("lastStartupUtc",
                     snapshot.session_history.last_startup_utc);
    session_dict.Set("lastCleanShutdownUtc",
                     snapshot.session_history.last_clean_shutdown_utc);

    base::ListValue unclean_list;
    for (const std::string& ts :
         snapshot.session_history.recent_unclean_timestamps_utc) {
      unclean_list.Append(ts);
    }
    session_dict.Set("recentUncleanTimestampsUtc", std::move(unclean_list));

    base::DictValue out;
    out.Set("isOffTheRecord", snapshot.is_off_the_record);
    out.Set("dumps", std::move(dumps_list));
    out.Set("sessionHistory", std::move(session_dict));
    out.Set("bugReport", std::move(snapshot.bug_report));
    out.Set("statusMessage", std::move(snapshot.status_message));
    CallJavascriptFunction("loadCrashes", out);
  }

  base::WeakPtrFactory<CrashesMessageHandler> weak_factory_{this};
};

bool ShouldHandle(const std::string& path) {
  return path.empty() || path == "crashes.js" || path == "i18n.js" ||
         path == "brand.svg";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  const i18n::Locale locale = CurrentCrashLocale();
  std::string body;
  if (path == "crashes.js") {
    body = kScript;
  } else if (path == "i18n.js") {
    body = "window.BORING_I18N = " +
           i18n::SerializeWebUiStringsJson(locale, "crashes.") + ";\n";
  } else if (path == "brand.svg") {
    body = branding::kBrandTileSvg;
  } else {
    body = i18n::LocalizeHtmlLang(kPage, locale);
  }
  std::move(callback).Run(
      base::MakeRefCounted<base::RefCountedString>(std::move(body)));
}

}  // namespace

BoringCrashesUI::BoringCrashesUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::WebUIDataSource* source = content::WebUIDataSource::CreateAndAdd(
      web_ui->GetWebContents()->GetBrowserContext(), kBoringCrashesHost);
  source->OverrideContentSecurityPolicy(
      network::mojom::CSPDirectiveName::DefaultSrc, "default-src 'none';");
  source->OverrideContentSecurityPolicy(
      network::mojom::CSPDirectiveName::ConnectSrc, "connect-src 'none';");
  source->OverrideContentSecurityPolicy(
      network::mojom::CSPDirectiveName::ScriptSrc, "script-src 'self';");
  source->OverrideContentSecurityPolicy(
      network::mojom::CSPDirectiveName::StyleSrc,
      "style-src 'self' 'unsafe-inline' chrome://theme;");
  source->OverrideContentSecurityPolicy(
      network::mojom::CSPDirectiveName::ImgSrc, "img-src 'self' data:;");
  source->SetRequestFilter(base::BindRepeating(&ShouldHandle),
                           base::BindRepeating(&Handle));
  web_ui->AddMessageHandler(std::make_unique<CrashesMessageHandler>());
}

BoringCrashesUI::~BoringCrashesUI() = default;

BoringCrashesUIConfig::BoringCrashesUIConfig()
    : content::DefaultWebUIConfig<BoringCrashesUI>(content::kChromeUIScheme,
                                                   kBoringCrashesHost) {}

}  // namespace boring
