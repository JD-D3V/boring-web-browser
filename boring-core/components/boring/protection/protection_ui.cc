// Copyright 2026 boring. BSD style license.

#include "components/boring/protection/protection_ui.h"

#include <algorithm>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/json/json_reader.h"
#include "base/memory/ref_counted_memory.h"
#include "base/memory/weak_ptr.h"
#include "base/no_destructor.h"
#include "base/scoped_observation.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/browser/browser_process.h"  // nogncheck
#include "chrome/browser/extensions/extension_uninstall_dialog.h"
#include "chrome/browser/profiles/profile.h"
#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/adblock/adblock_service.h"
#include "components/boring/adblock/blocking_off_sites.h"
#include "components/boring/adblock/custom_rules.h"
#include "components/boring/ai/ai_prefs.h"
#include "components/boring/branding/brand_mark.h"
#include "components/boring/core/boring_capabilities.h"
#include "components/boring/core/boring_prefs.h"
#include "components/boring/folder_copy/folder_copy.h"
#include "components/boring/folder_copy/folder_picker.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_service.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/lists/list_paths.h"
#include "components/boring/lists/list_updater.h"
#include "components/boring/lists/scriptlet_updater.h"
#include "components/boring/performance/gpu_diagnostics.h"
#include "components/boring/performance/never_sleep_sites.h"
#include "components/boring/permissions/permissions_audit.h"
#include "components/boring/permissions/permissions_bridge.h"
#include "components/boring/privacy/doh_providers.h"
#include "components/boring/privacy/ephemeral_policy.h"
#include "components/boring/privacy/privacy_state.h"
#include "components/boring/protection/apps_data.h"
#include "components/boring/protection/connections_data.h"
#include "components/boring/protection/memory_saver.h"
#include "components/boring/protection/native_hosts.h"
#include "components/boring/protection/password_health_bridge.h"
#include "components/boring/protection/site_rules_handler.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/scam_service.h"
#include "components/boring/shortcuts/shortcut_registry.h"
#include "components/boring/storage/storage_bridge.h"
#include "components/boring/storage/storage_footprint.h"
#include "components/boring/sync/self_host_sync_client.h"
#include "components/boring/sync/self_host_sync_scheduler.h"
#include "components/boring/update/browser_updater.h"
#include "components/boring/webstore/extension_auditor.h"
#include "components/password_manager/core/common/password_manager_pref_names.h"
#include "components/prefs/pref_change_registrar.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_ui.h"
#include "content/public/browser/web_ui_data_source.h"
#include "content/public/browser/web_ui_message_handler.h"
#include "content/public/common/url_constants.h"
#include "extensions/browser/disable_reason.h"
#include "extensions/browser/extension_prefs.h"
#include "extensions/browser/extension_registrar.h"
#include "extensions/browser/extension_registry.h"
#include "extensions/browser/extension_registry_observer.h"
#include "extensions/browser/extension_system.h"
#include "extensions/browser/management_policy.h"
#include "extensions/browser/pref_names.h"
#include "extensions/browser/permissions_manager.h"
#include "extensions/browser/uninstall_reason.h"
#include "extensions/browser/unloaded_extension_reason.h"
#include "extensions/common/extension.h"
#include "extensions/common/manifest.h"
#include "extensions/common/mojom/manifest.mojom-shared.h"
#include "extensions/common/permissions/permission_message.h"
#include "extensions/common/permissions/permission_message_provider.h"
#include "extensions/common/permissions/permission_set.h"
#include "extensions/common/permissions/permissions_data.h"
#include "extensions/common/url_pattern.h"
#include "extensions/common/url_pattern_set.h"
#include "url/gurl.h"

namespace boring {

namespace {

constexpr char kPage[] = R"PAGE(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title data-i18n="protection.title">Protection</title>
<link rel="icon" type="image/svg+xml" href="brand.svg">
<link rel="stylesheet" href="chrome://theme/colors.css?sets=ui,chrome">
<style>
  :root { color-scheme: light dark;
    --surface: var(--color-new-tab-page-background, light-dark(#f8f7f4, #151514));
    --paper: var(--color-dialog-background, light-dark(#ffffff, #20201e));
    --ink: var(--color-dialog-foreground, light-dark(#1f1e1c, #ecebe7));
    --muted: var(--color-label-foreground-secondary, light-dark(#5d5a54, #a9a79f));
    --line: var(--color-bubble-border, light-dark(#e2dfd9, #2d2d2a));
    /* Control edges: 3:1 or more against the page in both themes. */
    --field: color-mix(in srgb, var(--ink) 52%, var(--surface));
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
  [hidden] { display: none !important; }
  body { font: 14px/1.6 "Segoe UI", system-ui, sans-serif; margin: 0;
         min-height: 100vh;
         background-color: var(--surface); background-image: var(--glass-mesh);
         background-attachment: fixed; color: var(--ink);
         padding: 3em 1.5em; display: flex; justify-content: center;
         align-items: flex-start; }
  .page { width: 46em; max-width: 100%; padding: 28px 32px; border-radius: 14px;
          background-color: var(--glass-surface);
          background-image: var(--glass-sheen);
          backdrop-filter: var(--glass-blur);
          border: 1px solid var(--glass-line);
          box-shadow: inset 0 1px 0 var(--glass-specular), var(--glass-shadow); }
  .page-head { display: flex; align-items: baseline;
               justify-content: space-between; gap: 16px; flex-wrap: wrap; }
  .settings-link { font-size: 13px; font-weight: 500; text-decoration: none;
                   white-space: nowrap; }
  h1 { font-family: var(--boring-font-display, 'Boring Display',
         'Sitka Display', Georgia, serif);
       font-size: 2.85em; letter-spacing: -0.02em; font-weight: 400;
       line-height: 1.08; margin: 0 0 0.18em; }
  .muted { color: var(--muted); margin: 0 0 1.6em; }
  .state-row { padding: 16px 0; border-top: 1px solid var(--line); }
  .state-row:first-of-type { border-top: none; }
  .state-line { display: flex; justify-content: space-between;
                align-items: center; gap: 14px; }
  .state-line strong { font-weight: 600; font-size: 14px; }
  .state-value { color: var(--accent); font-size: 12px; font-weight: 600;
                 white-space: nowrap; }
  .state-value.warn { color: var(--warning); }
  .state-value.loading { color: var(--muted); }
  /* 24px before a part, 10px between its words and the line of its first
     row, so a heading stands by what it names. */
  .conn-part > h3 { font-size: 14px; font-weight: 600; margin: 0 0 10px; }
  .conn-part > h4 { font-size: 12px; font-weight: 600; margin: 24px 0 10px;
                    color: var(--muted); }
  .conn-part > p.muted { margin: 4px 0 10px; }
  .conn-part > :has(+ p.muted) { margin-bottom: 0; }
  .conn-part > h4 + p.muted, #apps-empty { font-size: 12px; }
  #connections-lists .setting-row { cursor: auto; }
  #connections-lists .setting-row strong { overflow-wrap: anywhere; }
  .add-list { padding: 16px 0; border-top: 1px solid var(--line); }
  .add-list label strong { font-size: 14px; font-weight: 600; }
  .add-list p { font-size: 12px; margin: 5px 0 0; color: var(--muted);
                max-width: 430px; }
  .add-list .actions { margin-top: 10px; display: flex; gap: 10px; }
  .add-list input[type="text"] { flex: 1; min-width: 0; padding: 8px 12px;
                      border: 1px solid var(--field); border-radius: 8px;
                      background: var(--paper); color: var(--ink);
                      font: inherit; }
  #connections-apps { margin-top: 24px; }
  #connections-apps .setting-row, #connections-hosts .setting-row {
    cursor: auto; }
  #connections-apps .setting-row[hidden] { display: none; }
  #connections-apps .setting-row strong,
  #connections-hosts .setting-row strong { overflow-wrap: anywhere; }
  #connections-hosts .setting-row p { overflow-wrap: anywhere; }
  .app-controls { display: flex; align-items: center; gap: 12px; }
  .app-remove { font: inherit; min-height: 32px; padding: 4px 0;
                background: none; border: none; cursor: pointer; }
  .folder-preview { padding: 12px 0 16px; border-top: 1px solid var(--line); }
  .folder-preview p { margin: 0; font-size: 13px; }
  .folder-preview ul { margin: 8px 0 12px; padding-inline-start: 20px;
                       font-size: 13px; }
  .folder-preview .weakens { font-weight: 600; }
  .folder-preview .actions { display: flex; align-items: center; gap: 14px; }
  .sync-card { margin: 4px 0 16px; padding: 14px 16px; border-radius: 10px;
               border: 1px solid var(--line); background: var(--glass-soft); }
  .sync-card-head { display: flex; flex-wrap: wrap; align-items: center;
                    justify-content: space-between; gap: 10px; }
  .sync-card-head strong { font-size: 13px; font-weight: 600; }
  .sync-meta { margin: 6px 0 0; font-size: 12px; color: var(--muted);
               overflow-wrap: anywhere; }
  .sync-field { margin-top: 12px; }
  .sync-field label { display: block; font-size: 13px; font-weight: 600; }
  .sync-field p { margin: 4px 0 0; font-size: 12px; color: var(--muted); }
  .sync-input-row { display: flex; flex-wrap: wrap; gap: 10px;
                    align-items: center; margin-top: 8px; }
  .sync-input { flex: 1; min-width: 180px; padding: 8px 12px;
                border: 1px solid var(--field); border-radius: 8px;
                background: var(--paper); color: var(--ink);
                font: inherit; }
  .sync-error { margin: 6px 0 0; font-size: 12px; color: var(--warning); }
  .sync-error:empty, .sync-meta:empty { margin: 0; }
  .sync-rotate { margin-top: 12px; padding-top: 12px;
                 border-top: 1px solid var(--line); }
  .sync-actions { display: flex; flex-wrap: wrap; align-items: center;
                  gap: 12px; margin-top: 12px; }
  .sync-wipe { margin: 12px 0 0; }
  .sync-wipe p { margin: 0; color: var(--ink); font-size: 13px; }
  #folder-sync-line { overflow-wrap: anywhere; }
  .comfort-card { margin: 8px 0 16px; padding: 16px; border-radius: 10px;
                  border: 1px solid var(--line); background: var(--glass-soft); }
  .comfort-card-head { display: flex; flex-wrap: wrap; align-items: center;
                       justify-content: space-between; gap: 10px; }
  .comfort-card-head strong { font-size: 13px; font-weight: 600; }
  .comfort-meta { margin: 6px 0 0; font-size: 12px; color: var(--muted); }
  .comfort-meta:empty { margin: 0; }
  .comfort-presets { display: grid;
                     grid-template-columns: repeat(2, minmax(0, 1fr));
                     gap: 10px; margin-top: 12px; }
  .comfort-preset-btn { text-align: left; display: flex;
                        flex-direction: column; gap: 3px;
                        padding: 10px 12px; min-height: 44px;
                        border-radius: 8px; border: 1px solid var(--line);
                        background: var(--paper); color: var(--ink);
                        cursor: pointer; font-family: inherit;
                        transition: background-color 150ms ease-out,
                                    border-color 150ms ease-out,
                                    transform 150ms ease-out; }
  .comfort-preset-btn strong { font-size: 13px; font-weight: 600; }
  .comfort-preset-sub { font-size: 12px; color: var(--muted); line-height: 1.4; }
  .comfort-preset-btn[aria-pressed="true"] { border-color: var(--accent);
                                             background: var(--soft); }
  .comfort-preset-btn:active { transform: scale(0.98); }
  @media (hover: hover) {
    .comfort-preset-btn:hover { background: var(--soft); }
  }
  .comfort-actions { display: flex; flex-wrap: wrap; align-items: center;
                     justify-content: space-between; gap: 12px;
                     margin-top: 12px; }
  .comfort-range-wrap { display: flex; align-items: center; gap: 12px;
                        flex: none; }
  .comfort-range { width: 150px; accent-color: var(--accent); cursor: pointer; }
  .comfort-readout { min-width: 64px; text-align: right; font-size: 13px;
                     font-weight: 600; font-variant-numeric: tabular-nums; }
  #reading-comfort-box .setting-row { cursor: auto; }
  #reading-comfort-box label.setting-row { cursor: pointer; }
  .privacy-card { margin: 8px 0 16px; padding: 14px 16px; border-radius: 10px;
                  border: 1px solid var(--line); background: var(--glass-soft); }
  .privacy-card-head { display: flex; flex-wrap: wrap; align-items: center;
                       justify-content: space-between; gap: 10px; }
  .privacy-card-head strong { font-size: 13px; font-weight: 600; }
  .privacy-meta { margin: 6px 0 0; font-size: 12px; color: var(--muted);
                  line-height: 1.5; overflow-wrap: anywhere; }
  .privacy-meta:empty { margin: 0; }
  .privacy-input-row { display: flex; flex-wrap: wrap; gap: 10px;
                       align-items: center; margin-top: 10px; }
  .privacy-input { flex: 1; min-width: 180px; padding: 8px 12px;
                   border: 1px solid var(--field); border-radius: 8px;
                   background: var(--paper); color: var(--ink);
                   font: inherit; }
  .privacy-error { margin: 6px 0 0; font-size: 12px; color: var(--warning); }
  .privacy-error:empty { margin: 0; }
  .choice-option { display: flex; align-items: flex-start; gap: 10px;
                   padding: 6px 0; font-size: 13px; cursor: pointer; }
  .choice-option input[type="radio"] { width: 18px; height: 18px; margin: 2px 0 0;
                                       flex: none; accent-color: var(--accent);
                                       cursor: pointer; border-radius: 50%; }
  .choice-option-title { display: block; font-weight: 600; font-size: 13px; }
  .choice-option-sub { display: block; font-size: 12px; color: var(--muted);
                       margin-top: 2px; line-height: 1.45; }
  .choice:disabled .choice-option { opacity: 0.55; cursor: not-allowed; }
  .captive-tip { margin-top: 12px; padding: 12px 14px; border-radius: 8px;
                 background: var(--paper); border: 1px solid var(--line); }
  .captive-tip p { margin: 0; font-size: 12px; color: var(--ink); line-height: 1.55; }
  .captive-actions { display: flex; flex-wrap: wrap; align-items: center;
                     gap: 12px; margin-top: 10px; }
  .doh-picker { margin-top: 12px; padding-top: 12px;
                border-top: 1px solid var(--line); }
  .doh-picker label { display: block; font-size: 12px; font-weight: 600;
                      margin-bottom: 6px; }
  .privacy-select { width: 100%; max-width: 340px; padding: 8px 10px;
                    border: 1px solid var(--field); border-radius: 8px;
                    background: var(--paper); color: var(--ink);
                    font: inherit; }
  .ext-risk-badge { display: inline-flex; align-items: center;
                    margin-inline-start: 8px; padding: 1px 8px;
                    border-radius: 999px; font-size: 11px; font-weight: 600;
                    vertical-align: middle; border: 1px solid var(--line);
                    background: var(--paper); color: var(--muted); }
  .ext-risk-badge.risk-low { color: var(--accent); }
  .ext-risk-badge.risk-caution { color: var(--ink);
                                 border-color: var(--accent);
                                 background: var(--soft); }
  .ext-risk-badge.risk-high { color: var(--warning);
                              border-color: var(--warning);
                              background: var(--glass-warning-soft); }
  .ext-risk-reason { color: var(--ink); }
  .apps-audit-summary { margin: 0 0 12px; font-size: 12px;
                        color: var(--muted); }
  .recovery-card { margin: 10px 0 18px; padding: 16px; border-radius: 10px;
                   border: 1px solid var(--line); background: var(--glass-soft); }
  .recovery-card.warn-card { background: var(--glass-warning-soft); }
  .recovery-list { list-style: none; margin: 10px 0 0; padding: 0; }
  .recovery-list li { display: flex; align-items: flex-start; gap: 10px;
                      padding: 6px 0; border-top: 1px solid var(--line);
                      font-size: 13px; }
  .recovery-list li:first-child { border-top: none; }
  .recovery-list input[type="checkbox"] { width: 18px; height: 18px;
                                          margin: 2px 0 0; flex: none;
                                          accent-color: var(--accent);
                                          cursor: pointer; }
  .recovery-tab-meta { display: block; font-size: 12px; color: var(--muted);
                       overflow-wrap: anywhere; }
  .health-card { margin: 8px 0 16px; padding: 14px 16px; border-radius: 10px;
                 border: 1px solid var(--line); background: var(--glass-soft); }
  .health-card.warn-card { background: var(--glass-warning-soft); }
  .gpu-pills { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
  .gpu-pill { display: inline-flex; align-items: center; gap: 6px;
              padding: 4px 10px; border-radius: 999px; font-size: 12px;
              border: 1px solid var(--line); background: var(--paper);
              color: var(--ink); }
  .gpu-pill-state { font-weight: 600; color: var(--accent); }
  .gpu-pill-state.warn { color: var(--warning); }
  .gpu-pill-state.muted-state { color: var(--muted); }
  .gpu-restart-note { margin: 10px 0 0; padding: 10px 12px; border-radius: 8px;
                      background: var(--glass-warning-soft);
                      border: 1px solid var(--line); font-size: 12px;
                      color: var(--ink); }
  .health-metrics { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 10px;
                    font-size: 12px; color: var(--muted); }
  .health-metrics strong { color: var(--ink); font-size: 13px; }
  .health-list { list-style: none; margin: 10px 0 0; padding: 0; font-size: 12px; }
  .health-list li { padding: 6px 0; border-top: 1px solid var(--line);
                    overflow-wrap: anywhere; }
  .health-list li:first-child { border-top: none; }
  .health-note { margin: 6px 0 0; font-size: 12px; color: var(--muted);
                 line-height: 1.5; }
  .breach-panel { margin-top: 12px; padding-top: 12px;
                  border-top: 1px solid var(--line); }
  .timeout-card { margin: 8px 0 16px; padding: 14px 16px; border-radius: 10px;
                  border: 1px solid var(--line); background: var(--glass-soft); }
  .timeout-presets { display: flex; flex-wrap: wrap; gap: 8px;
                     margin-top: 10px; }
  .timeout-preset-btn { min-height: 34px; padding: 6px 12px; border-radius: 7px;
                        border: 1px solid var(--line); background: var(--paper);
                        color: var(--ink); font: 600 12px/1.2 inherit;
                        cursor: pointer;
                        transition: background-color 150ms ease-out,
                                    border-color 150ms ease-out,
                                    transform 150ms ease-out; }
  .timeout-preset-btn[aria-pressed="true"] { border-color: var(--accent);
                                             background: var(--soft);
                                             color: var(--accent); }
  .timeout-preset-btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .timeout-preset-btn:active { transform: scale(0.98); }
  .timeout-custom-row { display: flex; flex-wrap: wrap; align-items: center;
                        gap: 10px; margin-top: 10px; }
  .timeout-input { width: 110px; padding: 7px 10px; border-radius: 8px;
                   border: 1px solid var(--field); background: var(--paper);
                   color: var(--ink); font: inherit;
                   font-variant-numeric: tabular-nums; }
  .reader-select { min-width: 170px; padding: 7px 10px; border-radius: 8px;
                   border: 1px solid var(--field); background: var(--paper);
                   color: var(--ink); font: inherit; }
  .shortcut-list { list-style: none; margin: 10px 0 0; padding: 0; }
  .shortcut-row { display: flex; flex-wrap: wrap; align-items: center;
                  justify-content: space-between; gap: 10px;
                  padding: 10px 0; border-top: 1px solid var(--line); }
  .shortcut-row:first-child { border-top: none; }
  .shortcut-meta { min-width: 180px; flex: 1; }
  .shortcut-meta strong { font-size: 13px; font-weight: 600; display: block; }
  .shortcut-sub { font-size: 12px; color: var(--muted); margin: 2px 0 0; }
  .shortcut-controls { display: flex; flex-wrap: wrap; align-items: center;
                       gap: 8px; }
  .shortcut-input { width: 150px; padding: 6px 10px; border-radius: 8px;
                    border: 1px solid var(--field); background: var(--paper);
                    color: var(--ink);
                    font: 12px/1.4 Consolas, "Cascadia Mono", monospace; }
  .shortcut-status { margin: 8px 0 0; font-size: 12px; color: var(--muted); }
  .shortcut-status.warn { color: var(--warning); }
  .shortcut-status:empty { margin: 0; }
  .family-safe-list { list-style: none; margin: 10px 0 0; padding: 0; }
  .family-safe-row { display: flex; flex-wrap: wrap; align-items: baseline;
                     justify-content: space-between; gap: 8px;
                     padding: 6px 0; border-top: 1px solid var(--line);
                     font-size: 12px; }
  .family-safe-row:first-child { border-top: none; }
  .family-safe-row strong { font-size: 12px; font-weight: 600;
                            color: var(--ink); }
  .family-safe-pill { font-size: 11px; font-weight: 600; padding: 2px 8px;
                      border-radius: 999px; border: 1px solid var(--line);
                      background: var(--paper); color: var(--accent); }
  .family-safe-pill.off { color: var(--muted); }
  .family-safe-pill.managed { color: var(--warning);
                              border-color: var(--warning);
                              background: var(--glass-warning-soft); }
  .safety-log-list { list-style: none; margin: 10px 0 0; padding: 0;
                     max-height: 280px; overflow-y: auto; }
  .safety-log-row { display: flex; flex-wrap: wrap; align-items: center;
                    justify-content: space-between; gap: 8px; padding: 7px 0;
                    border-top: 1px solid var(--line); font-size: 12px; }
  .safety-log-row:first-child { border-top: none; }
  .safety-log-main { display: flex; flex-wrap: wrap; align-items: center;
                     gap: 8px; min-width: 0; flex: 1; }
  .safety-log-cat { font-size: 11px; font-weight: 600; padding: 2px 8px;
                    border-radius: 999px; border: 1px solid var(--line);
                    background: var(--soft); color: var(--ink); }
  .safety-log-host { font: 12px/1.4 Consolas, "Cascadia Mono", monospace;
                     color: var(--ink); overflow-wrap: anywhere; }
  .safety-log-action { color: var(--muted); font-size: 12px; }
  .safety-log-time { color: var(--muted); font-size: 11px;
                     font-variant-numeric: tabular-nums; }
  .safety-log-export-area { display: block; width: 100%; margin-top: 10px;
                            min-height: 8em; resize: vertical;
                            padding: 10px 12px; border-radius: 8px;
                            border: 1px solid var(--field);
                            background: var(--paper); color: var(--ink);
                            font: 12px/1.5 Consolas, "Cascadia Mono", monospace; }
  .perm-audit-filters { display: flex; flex-wrap: wrap; gap: 8px;
                        margin-top: 10px; }
  .perm-filter-btn { min-height: 30px; padding: 4px 12px; border-radius: 999px;
                     border: 1px solid var(--line); background: var(--paper);
                     color: var(--ink); font-size: 12px; font-weight: 500;
                     cursor: pointer; font-family: inherit; }
  .perm-filter-btn[aria-pressed="true"] { background: var(--accent);
                                          border-color: var(--accent);
                                          color: var(--on-accent); }
  .perm-site-list { list-style: none; margin: 12px 0 0; padding: 0; }
  .perm-site-item { padding: 10px 0; border-top: 1px solid var(--line); }
  .perm-site-item:first-child { border-top: none; }
  .perm-site-head { display: flex; flex-wrap: wrap; align-items: center;
                    justify-content: space-between; gap: 8px; }
  .perm-site-origin { font: 13px/1.4 Consolas, "Cascadia Mono", monospace;
                      font-weight: 600; color: var(--ink);
                      overflow-wrap: anywhere; }
  .perm-grant-list { list-style: none; margin: 8px 0 0; padding: 0; }
  .perm-grant-row { display: flex; flex-wrap: wrap; align-items: center;
                    justify-content: space-between; gap: 8px; padding: 5px 0;
                    font-size: 12px; }
  .perm-grant-meta { display: flex; flex-wrap: wrap; align-items: center;
                     gap: 6px; min-width: 0; flex: 1; }
  .perm-badge { font-size: 11px; font-weight: 600; padding: 2px 8px;
                border-radius: 999px; border: 1px solid var(--line);
                background: var(--paper); color: var(--ink); }
  .perm-badge-high { color: var(--warning); border-color: var(--warning);
                     background: var(--glass-warning-soft); }
  .perm-badge-medium { color: var(--accent); border-color: var(--accent); }
  .perm-badge-low { color: var(--muted); }
  .perm-badge-stale { color: var(--warning); border-color: var(--warning); }
  .perm-badge-policy { color: var(--muted); background: var(--soft); }
  .storage-subsection { margin-top: 14px; padding-top: 12px;
                        border-top: 1px solid var(--line); }
  .storage-subhead { display: flex; flex-wrap: wrap; align-items: center;
                     justify-content: space-between; gap: 8px;
                     margin-bottom: 6px; }
  .storage-health-list, .storage-cookie-list, .storage-site-list {
    list-style: none; margin: 8px 0 0; padding: 0; }
  .storage-health-row, .storage-cookie-row {
    display: flex; flex-wrap: wrap; align-items: center;
    justify-content: space-between; gap: 8px; padding: 5px 0;
    border-top: 1px solid var(--line); font-size: 12px; }
  .storage-health-row:first-child, .storage-cookie-row:first-child {
    border-top: none; }
  .storage-site-item { padding: 10px 0; border-top: 1px solid var(--line); }
  .storage-site-item:first-child { border-top: none; }
  .storage-site-head { display: flex; flex-wrap: wrap; align-items: center;
                       justify-content: space-between; gap: 8px; }
  .storage-site-host { font: 13px/1.4 Consolas, "Cascadia Mono", monospace;
                       font-weight: 600; color: var(--ink);
                       overflow-wrap: anywhere; }
  .storage-site-badges { display: flex; flex-wrap: wrap; align-items: center;
                         gap: 6px; margin-top: 6px; }
  .storage-site-actions { display: flex; flex-wrap: wrap; align-items: center;
                          gap: 8px; margin-top: 8px; }
  .storage-badge { font-size: 11px; font-weight: 600; padding: 2px 8px;
                   border-radius: 999px; border: 1px solid var(--line);
                   background: var(--paper); color: var(--ink); }
  .storage-badge-bloat { color: var(--accent); border-color: var(--accent); }
  .storage-badge-cookies { color: var(--ink); background: var(--soft); }
  .storage-badge-healthy { color: var(--ink); }
  .storage-badge-large { color: var(--accent); border-color: var(--accent); }
  .storage-badge-attention { color: var(--warning); border-color: var(--warning);
                             background: var(--glass-warning-soft); }
  .storage-confirm-row { display: flex; flex-wrap: wrap; align-items: center;
                         gap: 8px; margin-top: 8px; padding: 8px 10px;
                         border-radius: 8px; background: var(--glass-warning-soft);
                         font-size: 12px; }
  @media (max-width: 540px) {
    .comfort-presets { grid-template-columns: 1fr; }
  }
  .conn-host { font-weight: 400; color: var(--muted); font-size: 12px;
               margin-inline-start: 8px; overflow-wrap: anywhere; }
  .conn-note { font-weight: 550; }
  .state-row p { font-size: 12px; margin: 6px 0 0; color: var(--muted);
                 max-width: 430px; }
  .setting-row { display: flex; gap: 20px; justify-content: space-between;
                 align-items: center; border-top: 1px solid var(--line);
                 padding: 16px 0; cursor: pointer; }
  .setting-row strong { font-size: 14px; font-weight: 600; display: block; }
  .setting-row p { font-size: 12px; margin: 5px 0 0; color: var(--muted);
                   max-width: 430px; }
  /* A line with nothing to say yet takes no room, or the row's words would
     stand above the middle of its switch. It stays in the page, because a
     status line has to be there before it speaks. */
  .setting-row p:empty, .add-list p:empty, .filters p:empty { margin: 0; }
  /* A 40x24 switch, drawn from the real checkbox so its checked,
     disabled and keyboard behaviour stay the browser's own. */
  .switch { appearance: none; position: relative; flex: none; margin: 0;
            width: 40px; height: 24px; border-radius: 16px;
            border: 1px solid var(--field); background: var(--field);
            cursor: pointer; }
  /* 180 ms, eased: the knob settles rather than snaps. */
  .switch { transition: background-color 180ms ease,
                        border-color 180ms ease; }
  .switch::before { content: ""; position: absolute; left: 3px; top: 3px;
                    width: 16px; height: 16px; border-radius: 50%;
                    background: var(--paper);
                    transition: transform 180ms cubic-bezier(0.2, 0, 0, 1),
                                background-color 180ms ease; }
  .switch:checked { background: var(--accent); border-color: var(--accent); }
  .switch:checked::before { transform: translateX(16px);
                            background: var(--surface); }
  .switch:disabled { opacity: 0.55; cursor: not-allowed; }
  .switch:focus-visible { outline-offset: 3px; }
  .information { padding: 16px 18px; background: var(--glass-soft);
                 border-radius: 8px; color: var(--ink); font-size: 13px;
                 line-height: 1.6; margin-top: 16px; }
  .warning-note { background: var(--glass-warning-soft); }
  .actions { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 16px; }
  .primary, .secondary { min-height: 40px; padding: 10px 18px;
                          border-radius: 7px; font-weight: 600;
                          font-size: 13px; border: none; cursor: pointer;
                          font-family: inherit; }
  .primary { background: var(--accent); color: var(--on-accent); }
  .secondary { border: 1px solid var(--line); background: var(--paper);
               color: var(--ink); }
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
  /* Status text and list reloads fade in rather than swap. */
  @keyframes settle { from { opacity: 0; } }
  .state-value, .site-list li, .problem-list li { animation: settle 150ms ease-out; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .hidden { display: none; }
  .text-button { color: var(--accent); }
  .site-list { list-style: none; margin: 10px 0 0; padding: 0; }
  /* With no sites the empty list would still add its 10px, and this row
     would stand taller than the others. */
  .site-list:empty { margin: 0; }
  .site-list li { display: flex; justify-content: space-between;
                  align-items: center; gap: 14px; padding: 6px 0;
                  font-size: 13px; }
  .site-list .secondary { min-height: 32px; padding: 6px 14px; }
  .regional { border: none; border-top: 1px solid var(--line);
              margin: 0; padding: 16px 0; min-width: 0; }
  .regional legend { float: left; width: 100%; padding: 0;
                     font-size: 14px; font-weight: 600;
                     margin-bottom: 8px; }
  .regional > div { clear: both; }
  .check-row { display: flex; align-items: center; gap: 10px;
               padding: 6px 0; font-size: 13px; cursor: pointer; }
  /* Real checkboxes, sized up and drawn in the page's accent. */
  .check-row input { width: 18px; height: 18px; margin: 0; flex: none;
                     accent-color: var(--accent); cursor: pointer; }
  h2.section { font-size: 1.3em; font-weight: 550; letter-spacing: -0.02em;
               margin: 2em 0 0.2em; }
  h2.section + .setting-row { margin-top: 10px; }
  .choice { border: none; border-top: 1px solid var(--line); margin: 0;
            padding: 16px 0; min-width: 0; }
  .choice legend { float: left; width: 100%; padding: 0; font-size: 14px;
                   font-weight: 600; margin-bottom: 8px; }
  .choice > label { clear: both; }
  .check-row input[type="radio"] { border-radius: 50%; }
  .choice:disabled .check-row { opacity: 0.55; cursor: not-allowed; }
  /* The last .check-row ends with 6px of its own: 10 and 6 are the 16 every
     row has. */
  .regional, .choice { padding-bottom: 10px; }
  /* The question under No way past scam warnings: 16px from its row to it,
     16px from it to the next line, and 16px inside, above and below. */
  #confirm-off { margin: 0 0 16px; }
  #confirm-text { margin: 0; }
  .filters label strong { font-size: 14px; font-weight: 600; }
  .filters textarea { display: block; width: 100%; margin-top: 10px;
                      min-height: 8em; resize: vertical; padding: 10px 12px;
                      border: 1px solid var(--field); border-radius: 8px;
                      background: var(--paper); color: var(--ink);
                      font: 13px/1.5 Consolas, "Cascadia Mono", monospace; }
  .problem-list { margin: 8px 0 0; padding: 0; list-style: none;
                  font-size: 12px; }
  .problem-list li { padding: 4px 0; color: var(--warning); }
  .problem-list code { font: 12px Consolas, "Cascadia Mono", monospace;
                       color: var(--ink); overflow-wrap: anywhere; }
  .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden;
             clip-path: inset(50%); white-space: nowrap; }
  @media (prefers-reduced-motion: reduce) {
    .switch, .switch::before { transition: none; }
    .primary, .secondary, .text-button, .comfort-preset-btn,
    .timeout-preset-btn { transition: none; }
    .primary:active, .secondary:active, .text-button:active,
    .comfort-preset-btn:active, .timeout-preset-btn:active { transform: none; }
    .state-value, .site-list li, .problem-list li { animation: none; }
  }
  @media (prefers-reduced-transparency: reduce),
         (prefers-contrast: more),
         (forced-colors: active) {
    :root {
      --glass-mesh: none; --glass-sheen: none; --glass-blur: none;
      --glass-surface: var(--surface); --glass-specular: transparent;
      --glass-line: transparent; --glass-soft: var(--soft);
      --glass-warning-soft: var(--warning-soft);
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @container style(--boring-glass: 0) {
    body {
      --glass-mesh: none; --glass-sheen: none; --glass-blur: none;
      --glass-soft: var(--soft);
      --glass-warning-soft: var(--warning-soft);
      --glass-shadow: 0 0 0 0 transparent;
    }
  }
  @media (forced-colors: active) {
    .page, button, input, select, textarea { border: 1px solid ButtonText; }
    .primary, .comfort-preset-btn[aria-pressed="true"] {
      background: Highlight; color: HighlightText; }
    .switch { appearance: auto; width: auto; height: auto; }
    .switch::before { display: none; }
  }
</style>
</head>
<body>
<div class="page">
  <header class="page-head">
    <h1 data-i18n="protection.title">Protection</h1>
    <a class="text-button settings-link" data-i18n="protection.open_settings" href="chrome://settings/protection">Open Protection settings</a>
  </header>
  <p class="muted" data-i18n="protection.subtitle">Useful safeguards. Clear choices.</p>

  <div id="session-recovery-box" role="region"
      aria-label="Session recovery"></div>

  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.scam_sites">Scam &amp; phishing sites</strong>
      <span class="state-value loading" id="scam-state">Starting</span></div>
    <p id="scam-desc"></p>
  </div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.ads_trackers">Ads &amp; trackers</strong>
      <span class="state-value loading" id="ads-state">Starting</span></div>
    <p id="ads-desc"></p>
  </div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.sites_blocking_off">Sites with blocking off</strong>
      <span class="state-value loading" id="off-sites-state">Starting</span></div>
    <p id="off-sites-desc" data-i18n="protection.sites_blocking_off_desc">Turn blocking off for a site from the shield in
    the toolbar.</p>
    <ul class="site-list" id="off-sites" aria-label="Sites with blocking off"></ul>
  </div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.secure_connections">Secure connections</strong>
      <span class="state-value loading" id="https-state">Starting</span></div>
    <p id="https-desc"></p>
  </div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.webrtc_ip">Your IP address in calls</strong>
      <span class="state-value loading" id="webrtc-state">Starting</span></div>
    <p id="webrtc-desc"></p>
  </div>
  <div id="webrtc-policy-box" role="region" aria-label="WebRTC call policy"></div>
  <div id="doh-ech-box" role="region" aria-label="Encrypted DNS and ECH status"></div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.webstore">Chrome Web Store</strong>
      <span class="state-value loading" id="webstore-state">Starting</span></div>
    <p id="webstore-desc">Built in so you can add extensions from the Chrome
    Web Store. With store extensions installed, it asks Google for updates
    every 5 hours, when you add or remove one, and when you open its menu.
    It sends their IDs and the browser version. Turn off automatic checks
    in its options, or remove it in
    <a class="text-button" href="chrome://extensions">Extensions</a>.</p>
  </div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.blocking_lists">Blocking lists</strong>
      <span class="state-value loading" id="lists-state">Starting</span></div>
    <p id="lists-age"></p>
  </div>
  <label class="setting-row" for="scriptlet-updates">
    <span><strong data-i18n="protection.scriptlet_updates">Signed scriptlet updates</strong>
      <p id="scriptlet-updates-desc">Updates uBlock Origin site-fix scriptlets
      between browser releases using signed, reviewed bundles.</p></span>
    <input class="switch" type="checkbox" id="scriptlet-updates">
  </label>
  <div class="state-row" id="scriptlet-status-row">
    <div class="state-line"><strong data-i18n="protection.active_scriptlets">Active scriptlets</strong>
      <span class="state-value loading" id="scriptlet-state">Shipped</span></div>
    <p id="scriptlet-desc"></p>
  </div>

  <label class="setting-row" for="hide-cookies">
    <span><strong>Block cookie banners</strong>
      <p>Hides cookie banners, and says no on the ones that ask for an
      answer.</p></span>
    <input class="switch" type="checkbox" id="hide-cookies">
  </label>

  <fieldset class="regional" id="regional" hidden>
    <legend data-i18n="protection.regional_lists">Regional lists</legend>
    <div id="regional-lists"></div>
  </fieldset>

  <fieldset class="choice" id="level-choice">
    <legend data-i18n="protection.blocking_level">Blocking level</legend>
    <label class="check-row"><input type="radio" name="level" value="0"
        id="level-standard"> <span data-i18n="protection.level_standard">Standard</span></label>
    <label class="check-row"><input type="radio" name="level" value="1"
        id="level-aggressive"> <span data-i18n="protection.level_aggressive">Aggressive</span></label>
  </fieldset>

  <div class="state-row filters">
    <label for="my-filters"><strong data-i18n="protection.my_filters">My filters</strong></label>
    <p id="my-filters-desc" data-i18n="protection.my_filters_desc">One rule per line, as in uBlock Origin.</p>
    <textarea id="my-filters" rows="6" spellcheck="false"
        autocomplete="off" aria-describedby="my-filters-desc"></textarea>
    <div class="actions">
      <button class="secondary" id="save-filters" data-i18n="protection.save">Save</button>
    </div>
    <p id="my-filters-status" role="status"></p>
    <div id="filter-problems" hidden>
      <strong id="filter-problems-title">Not used</strong>
      <ul class="problem-list" id="filter-problems-list"
          aria-labelledby="filter-problems-title"></ul>
    </div>
  </div>

  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.browser_updates">Browser updates</strong>
      <span class="state-value loading" id="update-state">Starting</span></div>
    <p id="update-desc"></p>
  </div>

  <div class="setting-row" id="check-update-row" hidden>
    <span><strong data-i18n="protection.check_now">Check now</strong>
      <p id="check-update-desc">Look for a new version straight away.</p></span>
    <button class="secondary" id="check-update" data-i18n="protection.check_for_updates">Check for updates</button>
  </div>
  <div id="update-recovery-box" role="region"
      aria-label="Update policy and portable update status"></div>

  <label class="setting-row" for="strip-params">
    <span><strong data-i18n="protection.strip_tracking">Remove tracking from links</strong>
      <p>Takes identifiers such as fbclid and gclid out of an address
      when one site sends you to another, before the request is sent.
      Campaign labels like utm_source are left alone: they name an
      advert, not you.</p></span>
    <input class="switch" type="checkbox" id="strip-params">
  </label>

  <label class="setting-row" for="skip-redirects">
    <span><strong data-i18n="protection.skip_redirects">Skip tracking redirects</strong>
      <p>Opens the real page when a link goes through a redirect page
      first, such as the ones Facebook and Google use for outside links,
      or through an AMP copy.</p></span>
    <input class="switch" type="checkbox" id="skip-redirects">
  </label>

  <label class="setting-row" for="fingerprint">
    <span><strong data-i18n="protection.fingerprint_noise">Fingerprint noise</strong>
      <p>Adds a tiny random change to what pages read back from canvas
      drawing, text sizes, WebAudio output and element sizes, so those
      readings stop identifying this browser. Every page also reads the same
      graphics card name, core count, touch points and a common screen size.
      A few sites that draw charts or games may look very slightly
      different.</p></span>
    <input class="switch" type="checkbox" id="fingerprint">
  </label>
  <div id="fingerprint-allowlist-box" role="region"
      aria-label="Fingerprint shield site exceptions"></div>
  <div id="lna-allowlist-box" role="region"
      aria-label="Local network access exceptions"></div>
  <label class="setting-row" for="ephemeral-global">
    <span><strong data-i18n="protection.forget_when_closed">Forget sites when closed</strong>
      <p>Clears cookies, site storage, and cache 5 seconds after the last tab
      for a site closes. Sites in Keep signed in below are left alone.</p></span>
    <input class="switch" type="checkbox" id="ephemeral-global">
  </label>
  <div id="ephemeral-sites-box" role="region"
      aria-label="Sites forgotten when closed"></div>
  <div id="ephemeral-keep-sites-box" role="region"
      aria-label="Sites kept signed in"></div>

  <div id="family-safe-mode-box" role="region"
      aria-label="Extra Protection (Family Safe Mode)"></div>

  <label class="setting-row" for="stop-takeovers">
    <span><strong>Stop screen takeovers</strong>
      <p>Stops a page from locking your screen or keyboard with fake
      alerts.</p></span>
    <input class="switch" type="checkbox" id="stop-takeovers">
  </label>

  <label class="setting-row" for="warn-scam-tricks">
    <span><strong>Warn about scam tricks</strong>
      <p>Asks first before a download of a remote control tool such as
      AnyDesk, stops a page from copying a command for you to run, and
      warns when a site's name copies another site's.</p></span>
    <input class="switch" type="checkbox" id="warn-scam-tricks">
  </label>

  <label class="setting-row" for="no-bypass">
    <span><strong>No way past scam warnings</strong>
      <p>Takes away the continue anyway link on a scam warning.</p></span>
    <input class="switch" type="checkbox" id="no-bypass">
  </label>
  <div id="confirm-off" class="information warning-note hidden"
      role="alertdialog" aria-labelledby="confirm-text">
    <p id="confirm-text">Nobody from a bank or tech company will ever ask
    you to turn this off. If someone is asking, hang up.</p>
    <div class="actions">
      <button class="primary" id="keep-on" data-i18n="protection.keep_on">Keep it on</button>
      <button class="secondary" id="turn-off" data-i18n="protection.turn_off">Turn it off</button>
    </div>
  </div>

  <div id="safety-log-box" role="region"
      aria-label="Local safety log"></div>

  <label class="setting-row" for="hide-ads">
    <span><strong>Hide sponsored results</strong>
      <p>Removes paid results from Google and Bing searches.</p></span>
    <input class="switch" type="checkbox" id="hide-ads">
  </label>

  <h2 class="section" id="permissions-audit-title">Site permissions and privacy audit</h2>
  <p class="muted">Review camera, microphone, location, notifications,
  clipboard, USB, Bluetooth, serial, HID, MIDI, autoplay, pop-up, JavaScript,
  and local network access granted to websites.</p>
  <div id="permissions-audit-box" role="region"
      aria-labelledby="permissions-audit-title"></div>

  <h2 class="section" id="storage-footprint-title">Storage footprint and profile health</h2>
  <p class="muted">Review Boring profile stores, reclaim cached site bloat
  without signing out of accounts, and audit cookie counts by domain.</p>
  <div id="storage-footprint-box" role="region"
      aria-labelledby="storage-footprint-title"></div>

  <h2 class="section" data-i18n="protection.connections_heading" id="connections-title">What the browser connects to</h2>
  <p class="muted" data-i18n="protection.connections_subtitle">Everything this browser reaches on its own. Turn off
  what you do not want.</p>
  <div class="conn-part" id="connections-own" role="group"
      aria-label="On its own"></div>
  <div class="conn-part" id="connections-lists" role="group"
      aria-label="Filter lists you added">
    <div id="user-list-rows"></div>
    <div class="add-list">
      <label for="user-list-address"><strong data-i18n="protection.add_filter_list">Add a filter list</strong></label>
      <p id="user-list-desc">Paste its address. It must start with https://
      and be under 5 MB. Custom filter lists are refreshed about once a week.
      A list can hide or change parts of any site. Add lists only from
      people you trust.</p>
      <div class="actions">
        <input type="text" id="user-list-address" spellcheck="false"
            autocomplete="off" aria-describedby="user-list-desc">
        <button class="secondary" id="add-user-list" data-i18n="protection.add">Add</button>
      </div>
      <p id="user-list-status" role="status"></p>
    </div>
  </div>
  <div class="conn-part" id="connections-apps" role="group"
      aria-label="Apps you added"></div>
  <div class="conn-part" id="connections-hosts" role="group"
      aria-label="Apps on this computer"></div>

  <h2 class="section" data-i18n="protection.memory_heading">Memory</h2>
  <label class="setting-row" for="memory-saver" id="memory-saver-row">
    <span><strong data-i18n="protection.memory_saver">Memory Saver</strong>
      <p id="memory-saver-desc">Tabs you have not used for a while sleep
      to free memory.</p></span>
    <input class="switch" type="checkbox" id="memory-saver">
  </label>
  <fieldset class="choice" id="memory-level">
    <legend data-i18n="protection.memory_saver_level">Memory Saver level</legend>
    <label class="check-row"><input type="radio" name="memory-level"
        value="0" id="memory-moderate"> <span data-i18n="protection.memory_moderate">Moderate</span></label>
    <label class="check-row"><input type="radio" name="memory-level"
        value="1" id="memory-balanced"> <span data-i18n="protection.memory_balanced">Balanced</span></label>
    <label class="check-row"><input type="radio" name="memory-level"
        value="2" id="memory-maximum"> <span data-i18n="protection.memory_maximum">Maximum</span></label>
  </fieldset>
  <div id="memory-timeout-box" role="region"
      aria-label="Idle tab sleep timeout"></div>
  <div class="state-row">
    <div class="state-line"><strong data-i18n="protection.never_sleep">Never sleep</strong>
      <span class="state-value" id="never-sleep-state">None</span></div>
    <p>Add a site from the shield in the toolbar.</p>
    <ul class="site-list" id="never-sleep" aria-label="Sites that never sleep"></ul>
  </div>

  <h2 class="section" data-i18n="protection.graphics_heading" id="graphics-title">Graphics and hardware acceleration</h2>
  <p class="muted">Graphics card acceleration, WebGL resilience, and
  Skia backend status.</p>
  <div id="gpu-diagnostics-box" role="region"
      aria-labelledby="graphics-title"></div>

  <h2 class="section" data-i18n="protection.password_health_heading" id="password-health-title">Password and passkey health</h2>
  <p class="muted">Offline password checks and local Windows Hello diagnostics.
  Nothing leaves this device unless you click Check for breaches.</p>
  <div id="password-health-box" role="region"
      aria-label="Saved password audit"></div>
  <div id="passkey-health-box" role="region"
      aria-label="Passkey and password manager health"></div>

  <h2 class="section" data-i18n="protection.reading_comfort_heading" id="reading-comfort-title">Reading comfort</h2>
  <p class="muted">Adjust default text size, motion, and keyboard focus for
  easier reading. Pick a preset or tune individual settings below.</p>
  <div id="reading-comfort-box" role="region"
      aria-labelledby="reading-comfort-title"></div>

  <h2 class="section" data-i18n="protection.reader_appearance_heading" id="reader-appearance-title">Reader Mode appearance</h2>
  <p class="muted" data-i18n="protection.reader_appearance_subtitle">Typography, theme, width, and read-aloud speed saved locally for Reader Mode.</p>
  <div id="reader-appearance-box" role="region"
      aria-labelledby="reader-appearance-title"></div>

  <h2 class="section" data-i18n="protection.shortcuts_heading" id="shortcuts-title">Keyboard shortcuts</h2>
  <p class="muted" data-i18n="protection.shortcuts_subtitle">Customize Boring Browser shortcuts. Windows AltGr (Ctrl+Alt), bare keys, and reserved browser shortcuts are blocked for safety.</p>
  <div id="shortcuts-box" role="region"
      aria-labelledby="shortcuts-title"></div>

  <h2 class="section" id="backup-sync-title">Portable backup and self-hosted auto-sync</h2>
  <p class="muted">Create an encrypted .bbackup file (never cookies, passwords, or history), opt into scheduled self-hosted sync, or show an offline device-pairing QR code.</p>
  <div id="backup-sync-auto-box" role="region"
      aria-labelledby="backup-sync-title"></div>

  <div id="status" class="sr-only" role="status"></div>
</div>
<script src="i18n.js"></script>
<script src="protection.js"></script>
</body>
</html>
)PAGE";

constexpr char kScript[] = R"SCRIPT(
function el(id) { return document.getElementById(id); }

function t(key, fallback) {
  var map = window.BORING_I18N;
  return (map && typeof map[key] === 'string') ? map[key] : fallback;
}

function applyI18n() {
  var map = window.BORING_I18N;
  if (!map || !document.querySelectorAll) { return; }
  var nodes = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < nodes.length; i++) {
    var key = nodes[i].getAttribute('data-i18n');
    if (key && typeof map[key] === 'string') {
      nodes[i].textContent = map[key];
    }
  }
  if (document.querySelector) {
    var switchMap = [
      ['label[for="hide-cookies"] strong', 'protection.block_cookie_banners'],
      ['label[for="stop-takeovers"] strong', 'protection.stop_takeovers'],
      ['label[for="warn-scam-tricks"] strong', 'protection.warn_scam_tricks'],
      ['label[for="no-bypass"] strong', 'protection.no_bypass'],
      ['label[for="hide-ads"] strong', 'protection.hide_sponsored'],
    ];
    for (var j = 0; j < switchMap.length; j++) {
      var target = document.querySelector(switchMap[j][0]);
      var text = map[switchMap[j][1]];
      if (target && typeof text === 'string') {
        target.textContent = text;
      }
    }
  }
}

applyI18n();

// A failure is shown as a failure, with the reason, in the row's own
// description line rather than a separate element.
function showState(name, state, ready, problem) {
  var badge = el(name + '-state');
  var desc = el(name + '-desc');
  badge.className = 'state-value' + (state === 'ready' ? '' :
                                     state === 'failed' ? ' warn' :
                                     ' loading');
  badge.textContent = state === 'ready' ? 'On' :
                      state === 'failed' ? 'Unavailable' : 'Starting';
  if (state === 'off') {
    badge.className = 'state-value warn';
    badge.textContent = 'Off';
    desc.textContent = 'Turned off for this session.';
    return;
  }
  if (state === 'failed') {
    var reason = problem || 'unknown problem';
    desc.textContent = reason.charAt(0).toUpperCase() + reason.slice(1) + '.';
  } else {
    desc.textContent = ready;
  }
}

// Lists that stop being replaced stop recognising the scams people
// are being sent to now, so old lists are shown as a problem rather
// than as a detail.
function showLists(days, updating, available) {
  var badge = el('lists-state');
  var age = el('lists-age');
  var old = days < 0 || days > 14;
  badge.className = 'state-value' +
      (days < 0 ? ' loading' : old ? ' warn' : '');
  badge.textContent = days < 0 ? 'Unknown' : old ? 'Old' : 'Current';
  if (days < 0) {
    age.textContent = 'Cannot tell how old the lists are.';
  } else if (days < 1) {
    age.textContent = 'Updated today.';
  } else if (days === 1) {
    age.textContent = 'Updated yesterday.';
  } else {
    age.textContent = 'Updated ' + days + ' days ago.';
  }
  if (!available) {
    age.textContent += ' They update when you install a newer version.';
  } else if (old && !updating) {
    age.textContent += ' Updates are turned off.';
  }
}

// A copy that cannot update itself says why, and what to do instead,
// rather than showing a switch that would do nothing.
function isSafeHttpsUrl(url) {
  return typeof url === 'string' && /^https:\/\/[^\s]+$/i.test(url);
}

function showUpdates(state, automatic, version, recovery, portable) {
  var badge = el('update-state');
  var desc = el('update-desc');
  var ready = state === 'ready';
  var isPortable = state === 'portable';
  var held = !!(recovery && recovery.heldByPolicy);
  var portableHasUpdate = !!(isPortable && portable && portable.hasUpdate);
  badge.className = 'state-value' + (state === 'starting' ? ' loading' :
      (held || (recovery && recovery.phase && recovery.phase !== 'healthy')) ? ' warn' :
      ready ? '' : (portableHasUpdate ? ' warn' : (isPortable ? '' : ' warn')));
  badge.textContent = state === 'starting' ? 'Starting' :
      held ? 'Held' :
      ready ? (automatic ? 'On' : 'Off') :
      (portableHasUpdate ? 'Update available' : 'Manual');
  var why = {
    starting: '',
    ready: '',
    nokey: 'This preview does not update itself.',
    portable: 'This copy was unpacked from the zip, so it never overwrites ' +
        'portable files automatically. Checks only notify you of new releases.',
    missing: 'The updater is missing from this copy. Reinstall it to ' +
        'get updates.',
    off: 'Updates are turned off for this session.',
  };
  desc.textContent = 'Version ' + version + '. ' + (why[state] || '') +
      (ready || isPortable ? '' : ' Download new versions from the Boring Browser site.');
  el('check-update-row').hidden = !(ready || isPortable);
  var checkDesc = el('check-update-desc');
  if (checkDesc) {
    checkDesc.textContent = isPortable ?
        'Check the signed release feed without modifying portable files.' :
        'Look for a new version straight away.';
  }

  var box = el('update-recovery-box');
  if (!box) { return; }
  box.textContent = '';

  var showPolicyCard = !!(recovery && recovery.checked &&
      (recovery.heldByPolicy || (recovery.phase && recovery.phase !== 'healthy')));
  var showPortableCard = !!(isPortable && portable &&
      (portable.hasUpdate || portable.checked || portable.checking));

  if (showPolicyCard) {
    var card = document.createElement('div');
    card.id = 'update-policy-card';
    card.className = 'recovery-card warn-card';
    var head = document.createElement('div');
    head.className = 'privacy-card-head';
    var title = document.createElement('strong');
    title.textContent = recovery.heldByPolicy ?
        'Update held by security policy' : 'Update check status';
    var pill = document.createElement('span');
    pill.id = 'update-policy-phase';
    pill.className = 'state-value warn';
    pill.textContent = recovery.phase || 'warning';
    head.append(title, pill);
    var msg = document.createElement('p');
    msg.id = 'update-policy-message';
    msg.className = 'health-note';
    msg.textContent = recovery.message || '';
    var guide = document.createElement('p');
    guide.id = 'update-policy-guidance';
    guide.className = 'health-note';
    guide.textContent = recovery.guidance || '';
    card.append(head, msg, guide);
    box.append(card);
  }

  if (showPortableCard) {
    var pCard = document.createElement('div');
    pCard.id = 'portable-update-card';
    pCard.className = 'recovery-card' + (portable.hasUpdate ? ' warn-card' : '');
    var pHead = document.createElement('div');
    pHead.className = 'privacy-card-head';
    var pTitle = document.createElement('strong');
    pTitle.textContent = portable.hasUpdate ?
        ('New portable release available: ' + (portable.latestVersion || '')) :
        (portable.checking ? 'Checking portable release feed...' :
         'Portable copy checked');
    var pBadge = document.createElement('span');
    pBadge.id = 'portable-update-badge';
    pBadge.className = 'state-value' + (portable.hasUpdate ? ' warn' :
        (portable.checking ? ' loading' : ''));
    pBadge.textContent = portable.hasUpdate ? 'New version' :
        (portable.checking ? 'Checking' : 'Up to date');
    pHead.append(pTitle, pBadge);

    var pMsg = document.createElement('p');
    pMsg.id = 'portable-update-message';
    pMsg.className = 'health-note';
    pMsg.textContent = portable.hasUpdate ?
        ('Version ' + (portable.latestVersion || '') + ' is available. ' +
         'Download the new portable zip from the official release page; ' +
         'Boring Browser never overwrites portable files automatically.') :
        (portable.recoveryMessage || 'This portable copy is up to date.');
    pCard.append(pHead, pMsg);

    if (portable.hasUpdate && isSafeHttpsUrl(portable.releaseUrl)) {
      var pActions = document.createElement('div');
      pActions.className = 'actions';
      var link = document.createElement('a');
      link.id = 'portable-release-link';
      link.className = 'primary';
      link.style.textDecoration = 'none';
      link.href = portable.releaseUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'Open official release page';
      pActions.append(link);
      pCard.append(pActions);
    }
    box.append(pCard);
  }
}

function showSessionRecovery(sr) {
  var box = el('session-recovery-box');
  if (!box || !sr) { return; }
  var tabs = Array.isArray(sr.tabs) ? sr.tabs : [];
  var hashMatch = typeof location !== 'undefined' &&
      location.hash === '#session-recovery';
  var visible = !!(sr.available && (sr.pickerActive || (hashMatch && tabs.length > 0)));
  if (!visible) {
    box.textContent = '';
    return;
  }

  box.textContent = '';
  var card = document.createElement('div');
  card.id = 'session-recovery';
  card.className = 'recovery-card' + (sr.crashLoopDetected ? ' warn-card' : '');

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = sr.crashLoopDetected ?
      'Safe Restore Picker (crash loop paused)' :
      'Saved session tabs';
  var badge = document.createElement('span');
  badge.id = 'session-recovery-badge';
  badge.className = 'state-value' + (sr.crashLoopDetected ? ' warn' : '');
  badge.textContent = tabs.length === 1 ? '1 tab' : (tabs.length + ' tabs');
  head.append(title, badge);

  var info = document.createElement('p');
  info.id = 'session-recovery-desc';
  info.className = 'health-note';
  info.textContent = sr.crashLoopDetected ?
      ('Boring Browser detected ' + (sr.recentCrashCount || 3) +
       ' rapid crashes and paused automatic restore so a problem tab cannot ' +
       'keep crashing the browser. Pick the tabs you want to reopen.') :
      'Choose which tabs from your last rolling backup to reopen.';
  if (sr.usedPreviousBackup) {
    info.textContent += ' Loaded from the previous rolling backup file.';
  }

  var list = document.createElement('ul');
  list.id = 'session-recovery-list';
  list.className = 'recovery-list';
  list.setAttribute('aria-label', 'Recoverable tabs');

  tabs.forEach(function(tab, idx) {
    var li = document.createElement('li');
    var cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'session-recovery-cb';
    cb.id = 'session-tab-' + idx;
    cb.value = tab.url || '';
    cb.checked = !sr.crashLoopDetected;
    var label = document.createElement('label');
    label.htmlFor = cb.id;
    var tabTitle = document.createElement('strong');
    tabTitle.textContent = tab.title || tab.url || 'Untitled tab';
    var meta = document.createElement('span');
    meta.className = 'recovery-tab-meta';
    var metaParts = [tab.url || ''];
    if (tab.pinned) { metaParts.push('Pinned'); }
    if (tab.tabGroupId) { metaParts.push('Group ' + tab.tabGroupId.slice(0, 8)); }
    meta.textContent = metaParts.filter(Boolean).join(' | ');
    label.append(tabTitle, meta);
    li.append(cb, label);
    list.append(li);
  });

  var actions = document.createElement('div');
  actions.className = 'actions';
  var restoreBtn = document.createElement('button');
  restoreBtn.type = 'button';
  restoreBtn.id = 'session-restore-selected';
  restoreBtn.className = 'primary';
  restoreBtn.textContent = 'Restore selected tabs';
  restoreBtn.addEventListener('click', function() {
    var chosen = [];
    box.querySelectorAll('.session-recovery-cb').forEach(function(input) {
      if (input.checked && input.value) { chosen.push(input.value); }
    });
    if (!chosen.length) {
      el('session-recovery-status').textContent =
          'Select at least one tab to reopen, or choose Start fresh.';
      return;
    }
    chrome.send('restoreSessionTabs', [chosen]);
    say('Reopening ' + chosen.length +
        (chosen.length === 1 ? ' tab.' : ' tabs.'));
  });

  var selectAllBtn = document.createElement('button');
  selectAllBtn.type = 'button';
  selectAllBtn.id = 'session-select-all';
  selectAllBtn.className = 'secondary';
  selectAllBtn.textContent = 'Select all';
  selectAllBtn.addEventListener('click', function() {
    box.querySelectorAll('.session-recovery-cb').forEach(function(input) {
      input.checked = true;
    });
  });

  var selectNoneBtn = document.createElement('button');
  selectNoneBtn.type = 'button';
  selectNoneBtn.id = 'session-select-none';
  selectNoneBtn.className = 'secondary';
  selectNoneBtn.textContent = 'Select none';
  selectNoneBtn.addEventListener('click', function() {
    box.querySelectorAll('.session-recovery-cb').forEach(function(input) {
      input.checked = false;
    });
  });

  var dismissBtn = document.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.id = 'session-dismiss';
  dismissBtn.className = 'text-button app-remove';
  dismissBtn.textContent = 'Start fresh';
  dismissBtn.addEventListener('click', function() {
    chrome.send('dismissSessionRecovery', []);
    say('Safe restore picker dismissed.');
  });

  var statusLine = document.createElement('p');
  statusLine.id = 'session-recovery-status';
  statusLine.className = 'health-note';
  statusLine.setAttribute('role', 'status');

  actions.append(restoreBtn, selectAllBtn, selectNoneBtn, dismissBtn);
  card.append(head, info, list, actions, statusLine);
  box.append(card);

  if (hashMatch && typeof card.scrollIntoView === 'function') {
    card.scrollIntoView({block: 'start'});
  }
}

function showPasswordHealth(ph) {
  var box = el('password-health-box');
  if (!box || !ph) { return; }
  box.textContent = '';

  var card = document.createElement('div');
  card.id = 'password-health-card';
  card.className = 'health-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Saved password audit (offline)';
  var badge = document.createElement('span');
  badge.id = 'password-health-badge';
  var hasIssues = (ph.weakCount || 0) > 0 || (ph.reusedGroupCount || 0) > 0;
  badge.className = 'state-value' + (!ph.loaded ? ' loading' :
      (!ph.available || ph.error || hasIssues ? ' warn' : ''));
  badge.textContent = !ph.loaded ? 'Checking' :
      !ph.available ? 'Unavailable' :
      ph.error ? 'Error' :
      hasIssues ? 'Needs review' : 'Good';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'password-health-summary';
  summary.className = 'health-note';
  summary.textContent = ph.summary || 'Checking saved passwords offline.';
  card.append(head, summary);

  if (ph.available && ph.loaded && !ph.error) {
    var metrics = document.createElement('div');
    metrics.id = 'password-health-metrics';
    metrics.className = 'health-metrics';
    [
      ['Saved', ph.totalSaved || 0],
      ['Strong', ph.strongCount || 0],
      ['Fair', ph.fairCount || 0],
      ['Weak', ph.weakCount || 0],
      ['Reused groups', ph.reusedGroupCount || 0],
    ].forEach(function(pair) {
      var span = document.createElement('span');
      var strong = document.createElement('strong');
      strong.textContent = String(pair[1]);
      span.append(strong, ' ' + pair[0]);
      metrics.append(span);
    });
    card.append(metrics);

    var weakSites = Array.isArray(ph.weakSites) ? ph.weakSites : [];
    if (weakSites.length) {
      var weakList = document.createElement('ul');
      weakList.id = 'password-weak-list';
      weakList.className = 'health-list';
      weakList.setAttribute('aria-label', 'Sites with weak saved passwords');
      weakSites.forEach(function(entry) {
        var li = document.createElement('li');
        var siteStrong = document.createElement('strong');
        siteStrong.textContent = entry.site || 'saved site';
        var detail = document.createElement('span');
        var tips = Array.isArray(entry.tips) ? entry.tips.join(' ') : '';
        detail.textContent = ' (' + (entry.strength || 'weak') + ')' +
            (tips ? ': ' + tips : '');
        li.append(siteStrong, detail);
        weakList.append(li);
      });
      card.append(weakList);
    }

    var reusedGroups = Array.isArray(ph.reusedGroups) ? ph.reusedGroups : [];
    if (reusedGroups.length) {
      var reuseList = document.createElement('ul');
      reuseList.id = 'password-reuse-list';
      reuseList.className = 'health-list';
      reuseList.setAttribute('aria-label', 'Sites sharing a password');
      reusedGroups.forEach(function(group) {
        var li = document.createElement('li');
        var sites = Array.isArray(group.sites) ? group.sites.join(', ') : '';
        li.textContent = 'Reused password shared across: ' + sites;
        reuseList.append(li);
      });
      card.append(reuseList);
    }

    var auditActions = document.createElement('div');
    auditActions.className = 'actions';
    var refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.id = 'refresh-password-health';
    refreshBtn.className = 'secondary';
    refreshBtn.textContent = 'Refresh offline audit';
    refreshBtn.addEventListener('click', function() {
      chrome.send('refreshPasswordHealth', []);
      say('Refreshing offline password audit.');
    });
    auditActions.append(refreshBtn);
    card.append(auditActions);

    var breach = document.createElement('div');
    breach.id = 'hibp-breach-panel';
    breach.className = 'breach-panel';
    var bTitle = document.createElement('strong');
    bTitle.textContent = 'Optional breach check (Have I Been Pwned k-Anonymity)';
    var bDesc = document.createElement('p');
    bDesc.className = 'health-note';
    bDesc.textContent =
        'Off by default. Runs only when you click below: hashes each saved ' +
        'password locally with SHA-1 and sends only the first 5 characters ' +
        'with Add-Padding: true to api.pwnedpasswords.com. No password, ' +
        'username, cookie, or full hash ever leaves this device.';
    var bActions = document.createElement('div');
    bActions.className = 'actions';
    var bBtn = document.createElement('button');
    bBtn.type = 'button';
    bBtn.id = 'check-password-breaches';
    bBtn.className = 'secondary';
    bBtn.textContent = 'Check saved passwords against known breaches';
    bBtn.addEventListener('click', function() {
      bBtn.disabled = true;
      el('hibp-breach-status').textContent =
          'Checking saved passwords using 5-character k-Anonymity prefixes...';
      chrome.send('checkPasswordBreaches', [true]);
      say('Starting opt-in k-Anonymity password breach check.');
    });
    bActions.append(bBtn);
    var bStatus = document.createElement('p');
    bStatus.id = 'hibp-breach-status';
    bStatus.className = 'health-note';
    bStatus.setAttribute('role', 'status');
    var bList = document.createElement('ul');
    bList.id = 'hibp-breach-sites';
    bList.className = 'health-list';
    bList.setAttribute('aria-label', 'Sites with breached saved passwords');
    breach.append(bTitle, bDesc, bActions, bStatus, bList);
    card.append(breach);
  }

  box.append(card);
}

function showBreachCheck(bc) {
  if (!bc) { return; }
  var btn = el('check-password-breaches');
  if (btn) { btn.disabled = !!bc.inProgress; }
  var status = el('hibp-breach-status');
  if (status) { status.textContent = bc.statusMessage || ''; }
  var list = el('hibp-breach-sites');
  if (!list) { return; }
  list.textContent = '';
  var sites = Array.isArray(bc.breachedSites) ? bc.breachedSites : [];
  sites.forEach(function(site) {
    var li = document.createElement('li');
    li.textContent = 'Change saved password for: ' + site;
    list.append(li);
  });
}

function showPasskeyHealth(pk) {
  var box = el('passkey-health-box');
  if (!box || !pk) { return; }
  box.textContent = '';

  var card = document.createElement('div');
  card.id = 'passkey-health-card';
  card.className = 'health-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Passkeys (Windows Hello) and password managers';
  var badge = document.createElement('span');
  badge.id = 'passkey-health-badge';
  var overall = pk.overallStatus || 'healthy';
  var warn = overall === 'warning' || overall === 'action_required';
  badge.className = 'state-value' + (warn ? ' warn' : '');
  badge.textContent = overall === 'healthy' ? 'Ready' :
      overall === 'info' ? 'Info' :
      overall === 'warning' ? 'Warning' : 'Action needed';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'passkey-health-summary';
  summary.className = 'health-note';
  summary.textContent = pk.summary || '';
  card.append(head, summary);

  var checks = Array.isArray(pk.checks) ? pk.checks : [];
  if (checks.length) {
    var list = document.createElement('ul');
    list.id = 'passkey-health-checks';
    list.className = 'health-list';
    list.setAttribute('aria-label', 'Passkey and password manager checks');
    checks.forEach(function(item) {
      var li = document.createElement('li');
      var itemTitle = document.createElement('strong');
      itemTitle.textContent = item.title || '';
      var detail = document.createElement('span');
      detail.textContent = (item.detail ? ': ' + item.detail : '') +
          (item.action ? ' ' + item.action : '');
      li.append(itemTitle, detail);
      list.append(li);
    });
    card.append(list);
  }

  box.append(card);
}

function showConnections(s) {
  var https = el('https-state');
  https.className = 'state-value' + (s.httpsFirst ? '' : ' warn');
  https.textContent = !s.httpsFirst ? 'Off' :
      s.httpsBalanced ? 'On' : 'Strict';
  el('https-desc').textContent = !s.httpsFirst ?
      'Pages may load without encryption and without a warning.' :
      s.httpsBalanced ?
      'Pages load over HTTPS when the site offers it, with a warning ' +
          'before a public site loads without it.' :
      'Every page that is not encrypted is stopped with a warning first.';

  // Chromium's own names for the WebRTC IP handling policy.
  var strict = s.webrtc === 'disable_non_proxied_udp';
  var hidden = strict || s.webrtc === 'default_public_interface_only';
  var webrtc = el('webrtc-state');
  webrtc.className = 'state-value' + (hidden ? '' : ' warn');
  webrtc.textContent = hidden ? 'Hidden' : 'Visible';
  el('webrtc-desc').textContent = strict ?
      'Video and voice calls in the browser cannot reveal your ' +
          'addresses on this network, and use only a route your proxy ' +
          'would allow. Some calls may need a relay and be slower.' :
      hidden ? 'Calls cannot reveal your addresses on this network.' :
      'Calls in the browser can reveal your addresses on this network.';
}

// Each site gets a button to turn blocking back on. The list is
// rebuilt from the profile's own list every time, never kept here.
function showOffSites(sites) {
  var list = el('off-sites');
  var badge = el('off-sites-state');
  list.textContent = '';
  badge.className = 'state-value' + (sites.length ? ' warn' : '');
  badge.textContent = sites.length === 0 ? 'None' :
      sites.length === 1 ? '1 site' : sites.length + ' sites';
  sites.forEach(function(site) {
    var item = document.createElement('li');
    var name = document.createElement('span');
    name.textContent = site;
    var on = document.createElement('button');
    on.className = 'secondary';
    on.textContent = 'Turn back on';
    on.setAttribute('aria-label', 'Turn blocking back on for ' + site);
    on.dataset.site = site;
    on.addEventListener('click', function() {
      chrome.send('setSiteBlocking', [site, true]);
      say('Blocking is back on for ' + site + '.');
    });
    item.append(name, on);
    list.append(item);
  });
}

// The store extension's real state in this profile: installed and
// enabled, installed but turned off, or not there at all.
function showWebStore(state) {
  var badge = el('webstore-state');
  badge.className = 'state-value' + (state === 'on' ? '' : ' warn');
  badge.textContent = state === 'on' ? 'On' :
      state === 'off' ? 'Off' : 'Removed';
  var row = el('conn-web_store');
  if (row) {
    row.checked = state === 'on';
    row.disabled = state === 'removed';
    el('conn-detail-web_store').textContent =
        state === 'removed' ? 'The store is not installed.' : '';
  }
}

// "What the browser connects to", part "On its own": one row for each
// connection in connections.json, with its host, why, and a real switch.
// Rebuilt only when the set of rows changes, so a click keeps focus.
function showOwnConnections(rows) {
  var box = el('connections-own');
  var ids = rows.map(function(r) { return r.id; }).join();
  if (box.dataset.ids !== ids) {
    box.textContent = '';
    box.dataset.ids = ids;
    var title = document.createElement('h3');
    title.textContent = 'On its own';
    box.append(title);
    rows.forEach(function(row) {
      var label = document.createElement('label');
      label.className = 'setting-row';
      label.id = 'conn-row-' + row.id;
      label.htmlFor = 'conn-' + row.id;
      var text = document.createElement('span');
      var name = document.createElement('strong');
      name.append(row.label);
      var host = document.createElement('span');
      host.className = 'conn-host';
      host.textContent = row.hosts.join(', ');
      name.append(host);
      var why = document.createElement('p');
      why.textContent = row.why;
      text.append(name, why);
      if (row.off_note) {
        var note = document.createElement('p');
        note.className = 'conn-note';
        note.id = 'conn-note-' + row.id;
        note.textContent = row.off_note;
        text.append(note);
      }
      var detail = document.createElement('p');
      detail.id = 'conn-detail-' + row.id;
      text.append(detail);
      var check = document.createElement('input');
      check.type = 'checkbox';
      check.className = 'switch';
      check.id = 'conn-' + row.id;
      check.addEventListener('change', function(e) {
        chrome.send('setConnection', [row.id, e.target.checked]);
        say(row.label + (e.target.checked ? ' on.' : ' off.'));
      });
      label.append(text, check);
      box.append(label);
    });
  }
  rows.forEach(function(row) {
    var check = el('conn-' + row.id);
    check.checked = row.on;
    check.disabled = !row.canSwitch;
    el('conn-detail-' + row.id).textContent = row.unavailable || '';
  });
}

// The filter lists a person added by address, each with its host, when it
// was last downloaded, and Remove. Rebuilt only when a row changes.
function showUserLists(lists, isOtr) {
  var box = el('user-list-rows');
  var key = JSON.stringify({lists: lists, otr: !!isOtr});
  if (box.dataset.key === key) { return; }
  var focused = document.activeElement;
  var focusUrl = focused && box.contains(focused) ? focused.dataset.url : '';
  box.dataset.key = key;
  box.textContent = '';
  lists.forEach(function(list) {
    var lines = [];
    var when = list.updated ?
        new Date(list.updated).toLocaleString() : '';
    if (list.busy) {
      lines.push('Downloading.');
    } else if (list.error) {
      lines.push(list.error + (when ? ' Using the copy from ' + when + '.' :
                                      ' Not used.'));
    } else if (when) {
      lines.push('Updated ' + when + '.');
    }
    var built = appRow('user-list-' + list.id, 'Filter list', list.host,
        lines, false);
    built.row.dataset.url = list.url;
    var remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'text-button app-remove';
    remove.textContent = 'Remove';
    remove.dataset.url = list.url;
    remove.disabled = !!isOtr;
    remove.setAttribute('aria-label', 'Remove the list from ' + list.host);
    remove.addEventListener('click', function() {
      if (isOtr) { return; }
      chrome.send('removeUserList', [list.url]);
      say('List removed.');
    });
    built.controls.append(remove);
    box.append(built.row);
  });
  if (focusUrl) {
    var back = Array.prototype.find.call(box.querySelectorAll('button'),
        function(b) { return b.dataset.url === focusUrl; });
    if (back) { back.focus(); } else { el('user-list-address').focus(); }
  }
}

function showUserListStatus(text) {
  el('user-list-status').textContent = text;
  if (!text) { el('user-list-address').value = ''; }
}

// "What the browser connects to", part "Apps you added": one row per
// add-on with Chromium's own wording for what it can do.
// Rebuilt only when the rows change, so a click keeps focus.
function appRow(id, name, host, lines, withSwitch) {
  var row = document.createElement('div');
  row.className = 'setting-row';
  row.id = id + '-row';
  var text = document.createElement('span');
  var strong = document.createElement('strong');
  var label = document.createElement(withSwitch ? 'label' : 'span');
  if (withSwitch) { label.htmlFor = id; }
  label.textContent = name;
  strong.append(label);
  if (host) {
    var h = document.createElement('span');
    h.className = 'conn-host';
    h.textContent = host;
    strong.append(h);
  }
  text.append(strong);
  lines.forEach(function(line) {
    var p = document.createElement('p');
    p.textContent = line;
    text.append(p);
  });
  var controls = document.createElement('span');
  controls.className = 'app-controls';
  var check;
  if (withSwitch) {
    check = document.createElement('input');
    check.type = 'checkbox';
    check.className = 'switch';
    check.id = id;
    controls.append(check);
  }
  row.append(text, controls);
  return {row: row, check: check, controls: controls};
}

function appLink(href, name) {
  var link = document.createElement('a');
  link.className = 'text-button';
  link.href = href;
  link.textContent = name;
  return link;
}

// "Keep a copy in a folder", under Folders and cloud. Built once and
// updated in place, so a click keeps its focus.
var folderState = null;

function folderButton(id, text, message) {
  var button = document.createElement('button');
  button.type = 'button';
  button.className = 'text-button app-remove';
  button.id = id;
  button.textContent = text;
  button.addEventListener('click', function() { chrome.send(message, []); });
  return button;
}

function buildFolder(box) {
  var built = appRow('folder-copy', 'Keep a copy in a folder', '', ['', ''],
                     true);
  var lines = built.row.querySelectorAll('p');
  lines[0].id = 'folder-copy-line';
  lines[1].id = 'folder-copy-status';
  lines[1].setAttribute('role', 'status');
  built.check.addEventListener('change', function(e) {
    chrome.send(e.target.checked ? 'chooseFolder' : 'clearFolder', []);
  });
  built.controls.prepend(
      folderButton('folder-load', 'Load from folder', 'loadFromFolder'),
      folderButton('folder-save-over', 'Save over it', 'saveOverFolder'),
      folderButton('folder-change', 'Change folder', 'chooseFolder'));
  var preview = document.createElement('div');
  preview.id = 'folder-preview';
  preview.className = 'folder-preview';
  preview.hidden = true;
  box.append(built.row, preview);
}

function showFolderPreview(changes) {
  var preview = el('folder-preview');
  var key = JSON.stringify(changes);
  if (preview.dataset.key !== key) {
    preview.dataset.key = key;
    preview.textContent = '';
    if (changes.length) {
      var head = document.createElement('p');
      var strong = document.createElement('strong');
      strong.textContent = 'Change ' + changes.length +
          (changes.length === 1 ? ' setting' : ' settings') +
          ' to match the folder?';
      head.append(strong);
      var list = document.createElement('ul');
      changes.forEach(function(c) {
        var item = document.createElement('li');
        item.textContent = c.label + ': ' + c.from + ' to ' + c.to +
            (c.weakens ? ' (less protection)' : '');
        if (c.weakens) { item.className = 'weakens'; }
        list.append(item);
      });
      var actions = document.createElement('div');
      actions.className = 'actions';
      var apply = document.createElement('button');
      apply.type = 'button';
      apply.className = 'secondary';
      apply.id = 'folder-apply';
      apply.textContent = 'Change them';
      apply.addEventListener('click', function() {
        // The rest of the page follows what was just applied, filter
        // rules box included.
        filtersLoaded = false;
        chrome.send('applyFolderSettings', []);
      });
      actions.append(apply, folderButton('folder-skip', 'Leave them',
                                         'skipFolderSettings'));
      preview.append(head, list, actions);
      apply.focus();
    }
  }
  preview.hidden = !changes.length;
}

function showFolder(s) {
  folderState = s;
  var box = el('folder-copy-box');
  if (!box) { return; }
  if (!box.firstChild) { buildFolder(box); }
  var changes = s.changes || [];
  var check = el('folder-copy');
  check.checked = !!s.on;
  check.disabled = !s.available;
  var line = el('folder-copy-line');
  if (!s.available) {
    line.textContent = 'Not available in a private window.';
  } else if (!s.on) {
    line.textContent = 'Off. Saves your bookmarks and settings in a folder ' +
        'you choose. Your cloud app moves them. This browser sends nothing.';
  } else {
    line.textContent = s.dir;
  }
  var parts = [];
  if (s.error) {
    parts.push(s.error);
  } else {
    if (s.loading) { parts.push('Loading from the folder.'); }
    if (s.message) { parts.push(s.message); }
    if (s.waiting && !changes.length) {
      parts.push('This folder already has a copy. Load it, or save this ' +
                 'browser over it.');
    }
    if (s.on && s.savedAt) {
      parts.push('Last saved at ' + new Date(s.savedAt).toLocaleTimeString(
          [], {hour: '2-digit', minute: '2-digit'}) + '.');
    }
  }
  el('folder-copy-status').textContent = parts.join(' ');
  el('folder-load').hidden = !s.on;
  el('folder-load').disabled = !!s.loading;
  el('folder-change').hidden = !s.on;
  el('folder-save-over').hidden = !(s.waiting && !changes.length);
  showFolderPreview(changes);
}

// "Encrypted folder sync", right beside legacy Folder Copy under Folders
// and cloud. Built once and updated in place so typing a passphrase never
// loses focus or gets wiped by background status refreshes.
var folderSyncState = null;
var syncWipeDismissedKey = '';

function clearSyncUnlockInput() {
  var input = el('folder-sync-passphrase');
  if (input) { input.value = ''; }
}

function clearSyncRotateInputs() {
  ['folder-sync-new-passphrase', 'folder-sync-confirm-passphrase'].forEach(
      function(id) {
    var input = el(id);
    if (input) { input.value = ''; }
  });
}

function clearSyncPassphraseInputs() {
  clearSyncUnlockInput();
  clearSyncRotateInputs();
}

function syncBadgeClass(state, syncing, available) {
  if (!available) { return 'state-value warn'; }
  if (syncing) { return 'state-value loading'; }
  if (state === 'wrong_passphrase' || state === 'blocked_accidental_wipe' ||
      state === 'io_error') {
    return 'state-value warn';
  }
  if (state === 'synced' || state === 'merged_remote_changes' ||
      state === 'recovered_from_backup') {
    return 'state-value';
  }
  return 'state-value loading';
}

function submitSyncUnlock() {
  var input = el('folder-sync-passphrase');
  var err = el('folder-sync-passphrase-error');
  var pass = input ? input.value : '';
  if (input) { input.value = ''; }
  if (!pass) {
    if (err) { err.textContent = 'Enter your sync passphrase to unlock.'; }
    if (input) { input.focus(); }
    return;
  }
  if (err) { err.textContent = ''; }
  chrome.send('unlockFolderSync', [pass]);
  pass = '';
  say('Unlocking encrypted folder sync.');
}

function submitSyncRotate() {
  var nextInput = el('folder-sync-new-passphrase');
  var confirmInput = el('folder-sync-confirm-passphrase');
  var err = el('folder-sync-rotate-error');
  var nextPass = nextInput ? nextInput.value : '';
  var confirmPass = confirmInput ? confirmInput.value : '';
  clearSyncPassphraseInputs();
  if (!nextPass) {
    if (err) { err.textContent = 'Enter a new sync passphrase.'; }
    if (nextInput) { nextInput.focus(); }
    return;
  }
  if (nextPass !== confirmPass) {
    if (err) { err.textContent = 'The two new passphrases do not match.'; }
    if (nextInput) { nextInput.focus(); }
    return;
  }
  if (err) { err.textContent = ''; }
  el('folder-sync-rotate-panel').hidden = true;
  chrome.send('rotateFolderSyncPassphrase', [nextPass]);
  nextPass = '';
  confirmPass = '';
  say('Updating sync passphrase.');
}

function buildFolderSync(box) {
  var built = appRow('folder-sync', 'Encrypted folder sync', '', ['', ''],
                     true);
  var badge = document.createElement('span');
  badge.id = 'folder-sync-badge';
  badge.className = 'conn-host state-value loading';
  badge.textContent = 'Off';
  built.row.querySelector('strong').append(badge);
  var lines = built.row.querySelectorAll('p');
  lines[0].id = 'folder-sync-line';
  lines[1].id = 'folder-sync-status';
  lines[1].setAttribute('role', 'status');
  built.check.addEventListener('change', function(e) {
    clearSyncPassphraseInputs();
    if (e.target.checked) {
      chrome.send('chooseSyncFolder', []);
    } else {
      chrome.send('disableFolderSync', []);
      say('Encrypted folder sync turned off.');
    }
  });

  var pickBtn = folderButton('folder-sync-pick', 'Pick folder',
                             'chooseSyncFolder');
  var syncNowBtn = folderButton('folder-sync-now', 'Sync now', 'syncFolderNow');
  var lockBtn = document.createElement('button');
  lockBtn.type = 'button';
  lockBtn.className = 'text-button app-remove';
  lockBtn.id = 'folder-sync-lock';
  lockBtn.textContent = 'Lock';
  lockBtn.addEventListener('click', function() {
    clearSyncPassphraseInputs();
    el('folder-sync-rotate-panel').hidden = true;
    chrome.send('lockFolderSync', []);
    say('Encrypted folder sync locked.');
  });
  var changeBtn = folderButton('folder-sync-change', 'Change folder',
                               'chooseSyncFolder');
  built.controls.prepend(pickBtn, syncNowBtn, lockBtn, changeBtn);

  var card = document.createElement('div');
  card.id = 'folder-sync-card';
  card.className = 'sync-card';
  card.hidden = true;

  var head = document.createElement('div');
  head.className = 'sync-card-head';
  var title = document.createElement('strong');
  title.id = 'folder-sync-card-title';
  title.textContent = 'Encrypted vault status';
  var pill = document.createElement('span');
  pill.id = 'folder-sync-state-pill';
  pill.className = 'state-value loading';
  pill.textContent = 'Off';
  head.append(title, pill);

  var counts = document.createElement('p');
  counts.id = 'folder-sync-counts';
  counts.className = 'sync-meta';
  var device = document.createElement('p');
  device.id = 'folder-sync-device';
  device.className = 'sync-meta';

  var unlockPanel = document.createElement('div');
  unlockPanel.id = 'folder-sync-unlock-panel';
  unlockPanel.className = 'sync-field';
  unlockPanel.hidden = true;
  var passLabel = document.createElement('label');
  passLabel.htmlFor = 'folder-sync-passphrase';
  passLabel.textContent = 'Sync passphrase';
  var passHelp = document.createElement('p');
  passHelp.id = 'folder-sync-passphrase-help';
  passHelp.textContent = 'Stays in memory for this session only. Never saved ' +
      'to disk or settings.';
  var passRow = document.createElement('div');
  passRow.className = 'sync-input-row';
  var passInput = document.createElement('input');
  passInput.type = 'password';
  passInput.id = 'folder-sync-passphrase';
  passInput.className = 'sync-input';
  passInput.autocomplete = 'off';
  passInput.spellcheck = false;
  passInput.placeholder = 'Enter sync passphrase';
  passInput.setAttribute('aria-describedby', 'folder-sync-passphrase-help');
  passInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitSyncUnlock();
    }
  });
  var unlockBtn = document.createElement('button');
  unlockBtn.type = 'button';
  unlockBtn.id = 'folder-sync-unlock-btn';
  unlockBtn.className = 'primary';
  unlockBtn.textContent = 'Unlock and sync';
  unlockBtn.addEventListener('click', submitSyncUnlock);
  passRow.append(passInput, unlockBtn);
  var passErr = document.createElement('p');
  passErr.id = 'folder-sync-passphrase-error';
  passErr.className = 'sync-error';
  passErr.setAttribute('role', 'status');
  unlockPanel.append(passLabel, passHelp, passRow, passErr);

  var wipePanel = document.createElement('div');
  wipePanel.id = 'folder-sync-wipe-panel';
  wipePanel.className = 'information warning-note sync-wipe';
  wipePanel.setAttribute('role', 'alertdialog');
  wipePanel.setAttribute('aria-labelledby', 'folder-sync-wipe-text');
  wipePanel.hidden = true;
  var wipeText = document.createElement('p');
  wipeText.id = 'folder-sync-wipe-text';
  var wipeActions = document.createElement('div');
  wipeActions.className = 'actions';
  var wipeCancel = document.createElement('button');
  wipeCancel.type = 'button';
  wipeCancel.id = 'folder-sync-wipe-cancel';
  wipeCancel.className = 'primary';
  wipeCancel.textContent = 'Keep local data';
  wipeCancel.addEventListener('click', function() {
    if (folderSyncState) {
      syncWipeDismissedKey = String(folderSyncState.syncCount || 0) + ':' +
          String(folderSyncState.lastRemoteHash || '');
    }
    wipePanel.hidden = true;
    say('Remote wipe was not applied. Your local data was kept.');
  });
  var wipeConfirm = document.createElement('button');
  wipeConfirm.type = 'button';
  wipeConfirm.id = 'folder-sync-wipe-confirm';
  wipeConfirm.className = 'secondary';
  wipeConfirm.textContent = 'Apply remote changes';
  wipeConfirm.addEventListener('click', function() {
    chrome.send('confirmFolderSyncWipeOverride', [true]);
    say('Applying remote sync changes.');
  });
  wipeActions.append(wipeCancel, wipeConfirm);
  wipePanel.append(wipeText, wipeActions);

  var actions = document.createElement('div');
  actions.id = 'folder-sync-actions';
  actions.className = 'sync-actions';
  actions.hidden = true;
  var rotateOpen = document.createElement('button');
  rotateOpen.type = 'button';
  rotateOpen.id = 'folder-sync-rotate-open';
  rotateOpen.className = 'secondary';
  rotateOpen.textContent = 'Change passphrase';
  rotateOpen.addEventListener('click', function() {
    var panel = el('folder-sync-rotate-panel');
    panel.hidden = !panel.hidden;
    el('folder-sync-rotate-error').textContent = '';
    clearSyncPassphraseInputs();
    if (!panel.hidden) { el('folder-sync-new-passphrase').focus(); }
  });
  var disableBtn = document.createElement('button');
  disableBtn.type = 'button';
  disableBtn.id = 'folder-sync-disable-btn';
  disableBtn.className = 'text-button app-remove';
  disableBtn.textContent = 'Disable sync';
  disableBtn.addEventListener('click', function() {
    clearSyncPassphraseInputs();
    el('folder-sync-rotate-panel').hidden = true;
    chrome.send('disableFolderSync', []);
    say('Encrypted folder sync turned off.');
  });
  actions.append(rotateOpen, disableBtn);

  var rotatePanel = document.createElement('div');
  rotatePanel.id = 'folder-sync-rotate-panel';
  rotatePanel.className = 'sync-rotate';
  rotatePanel.hidden = true;
  var newField = document.createElement('div');
  newField.className = 'sync-field';
  var newLabel = document.createElement('label');
  newLabel.htmlFor = 'folder-sync-new-passphrase';
  newLabel.textContent = 'New passphrase';
  var newRow = document.createElement('div');
  newRow.className = 'sync-input-row';
  var newInput = document.createElement('input');
  newInput.type = 'password';
  newInput.id = 'folder-sync-new-passphrase';
  newInput.className = 'sync-input';
  newInput.autocomplete = 'off';
  newInput.spellcheck = false;
  newInput.placeholder = 'Enter new passphrase';
  newRow.append(newInput);
  newField.append(newLabel, newRow);

  var confirmField = document.createElement('div');
  confirmField.className = 'sync-field';
  var confirmLabel = document.createElement('label');
  confirmLabel.htmlFor = 'folder-sync-confirm-passphrase';
  confirmLabel.textContent = 'Confirm new passphrase';
  var confirmRow = document.createElement('div');
  confirmRow.className = 'sync-input-row';
  var confirmInput = document.createElement('input');
  confirmInput.type = 'password';
  confirmInput.id = 'folder-sync-confirm-passphrase';
  confirmInput.className = 'sync-input';
  confirmInput.autocomplete = 'off';
  confirmInput.spellcheck = false;
  confirmInput.placeholder = 'Re-enter new passphrase';
  confirmInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitSyncRotate();
    }
  });
  confirmRow.append(confirmInput);
  confirmField.append(confirmLabel, confirmRow);

  var rotateErr = document.createElement('p');
  rotateErr.id = 'folder-sync-rotate-error';
  rotateErr.className = 'sync-error';
  rotateErr.setAttribute('role', 'status');
  var rotateActions = document.createElement('div');
  rotateActions.className = 'sync-actions';
  var rotateSubmit = document.createElement('button');
  rotateSubmit.type = 'button';
  rotateSubmit.id = 'folder-sync-rotate-submit';
  rotateSubmit.className = 'primary';
  rotateSubmit.textContent = 'Update passphrase';
  rotateSubmit.addEventListener('click', submitSyncRotate);
  var rotateCancel = document.createElement('button');
  rotateCancel.type = 'button';
  rotateCancel.id = 'folder-sync-rotate-cancel';
  rotateCancel.className = 'secondary';
  rotateCancel.textContent = 'Cancel';
  rotateCancel.addEventListener('click', function() {
    clearSyncPassphraseInputs();
    el('folder-sync-rotate-error').textContent = '';
    rotatePanel.hidden = true;
  });
  rotateActions.append(rotateSubmit, rotateCancel);
  rotatePanel.append(newField, confirmField, rotateErr, rotateActions);

  card.append(head, counts, device, unlockPanel, wipePanel, actions,
              rotatePanel);

  var autoBuilt = appRow(
      'folder-sync-auto', 'Sync automatically while unlocked', '',
      ['Syncs changes after edits and checks the folder periodically. ' +
       'Turn off to sync only when you click Sync now.'],
      true);
  autoBuilt.row.hidden = true;
  autoBuilt.check.addEventListener('change', function(e) {
    chrome.send('setFolderSyncAutoSync', [e.target.checked]);
    say(e.target.checked ? 'Automatic folder sync on.'
                         : 'Automatic folder sync off.');
  });

  box.append(built.row, card, autoBuilt.row);
}

function showFolderSync(s) {
  if (!s) { return; }
  folderSyncState = s;
  var box = el('folder-sync-box');
  if (!box) { return; }
  if (!box.firstChild) { buildFolderSync(box); }

  var available = !!s.available;
  var enabled = available && !!s.enabled;
  var unlocked = enabled && !!s.unlocked;
  var syncing = enabled && !!s.syncing;
  var state = s.state || 'disabled';
  var wrongPass = state === 'wrong_passphrase';
  var wipeBlocked = enabled &&
      (!!s.wipeGuardTriggered || state === 'blocked_accidental_wipe');
  var statusLabel = s.statusLabel || (enabled ? state : 'Off');

  var check = el('folder-sync');
  check.checked = enabled;
  check.disabled = !available;

  var badgeClass = syncBadgeClass(state, syncing, available);
  var badge = el('folder-sync-badge');
  badge.className = 'conn-host ' + badgeClass;
  badge.textContent = available ? statusLabel : 'Unavailable';

  var pill = el('folder-sync-state-pill');
  pill.className = badgeClass;
  pill.textContent = available ? statusLabel : 'Unavailable';

  var line = el('folder-sync-line');
  if (!available) {
    line.textContent = s.message || 'Not available in a private window.';
  } else if (!enabled) {
    line.textContent = 'Off. Encrypts bookmarks, settings and filter rules ' +
        'in a folder you choose so your cloud app can sync devices. This ' +
        'browser sends nothing.';
  } else {
    line.textContent = s.dir || '';
  }

  el('folder-sync-status').textContent = enabled ? (s.message || '') : '';

  el('folder-sync-pick').hidden = !available || enabled;
  el('folder-sync-change').hidden = !enabled;
  el('folder-sync-now').hidden = !(unlocked && !wrongPass);
  el('folder-sync-now').disabled = syncing;
  el('folder-sync-lock').hidden = !unlocked;
  el('folder-sync-lock').disabled = syncing;

  el('folder-sync-card').hidden = !enabled;
  var autoRow = el('folder-sync-auto-row');
  autoRow.hidden = !enabled;
  var autoCheck = el('folder-sync-auto');
  autoCheck.checked = !!s.autoSync;
  autoCheck.disabled = !enabled;

  var countParts = [];
  if (enabled) {
    var bms = Number(s.bookmarksCount || 0);
    var sets = Number(s.settingsCount || 0);
    var rules = Number(s.rulesCount || 0);
    var syncs = Number(s.syncCount || 0);
    var conflicts = Number(s.totalConflictsResolved || 0);
    var tombstones = Number(s.totalTombstonesApplied || 0);
    if (syncs > 0 || unlocked) {
      countParts.push(bms + (bms === 1 ? ' bookmark' : ' bookmarks'));
      countParts.push(sets + (sets === 1 ? ' setting' : ' settings'));
      countParts.push(rules + (rules === 1 ? ' filter rule' : ' filter rules'));
      countParts.push(syncs + (syncs === 1 ? ' sync' : ' syncs'));
    }
    if (conflicts > 0) {
      countParts.push(conflicts + (conflicts === 1 ? ' conflict resolved'
                                                   : ' conflicts resolved'));
    }
    if (tombstones > 0) {
      countParts.push(tombstones + (tombstones === 1 ? ' deletion synced'
                                                     : ' deletions synced'));
    }
    if (s.recoveredFromBackup) {
      countParts.push('Recovered from rolling backup');
    }
  }
  el('folder-sync-counts').textContent = countParts.join(', ');

  var devParts = [];
  if (enabled && s.deviceId) {
    devParts.push('Device ID: ' + s.deviceId);
  }
  if (enabled && s.lastSyncTimeMs && s.lastSyncTimeMs > 0) {
    devParts.push('Last synced ' +
        new Date(s.lastSyncTimeMs).toLocaleTimeString(
            [], {hour: '2-digit', minute: '2-digit'}));
  }
  el('folder-sync-device').textContent = devParts.join('. ') +
      (devParts.length ? '.' : '');

  var showUnlock = enabled && (!unlocked || wrongPass);
  el('folder-sync-unlock-panel').hidden = !showUnlock;
  el('folder-sync-unlock-btn').disabled = syncing;
  if (!showUnlock) {
    el('folder-sync-passphrase-error').textContent = '';
    clearSyncUnlockInput();
  }

  var wipeKey = String(s.syncCount || 0) + ':' + String(s.lastRemoteHash || '');
  var showWipe = wipeBlocked && syncWipeDismissedKey !== wipeKey;
  el('folder-sync-wipe-panel').hidden = !showWipe;
  el('folder-sync-wipe-confirm').disabled = syncing;
  if (showWipe) {
    var localBm = Number(s.localBookmarksCount || 0);
    var mergedBm = Number(s.bookmarksCount || 0);
    el('folder-sync-wipe-text').textContent =
        'Sync paused to protect your data. Remote changes would reduce ' +
        'bookmarks from ' + localBm + ' to ' + mergedBm +
        '. Keep your local data, or apply the remote changes explicitly.';
  } else if (!wipeBlocked) {
    syncWipeDismissedKey = '';
  }

  var showUnlockedActions = unlocked && !wrongPass;
  el('folder-sync-actions').hidden = !showUnlockedActions;
  el('folder-sync-rotate-open').disabled = syncing;
  el('folder-sync-disable-btn').disabled = syncing;
  el('folder-sync-rotate-submit').disabled = syncing;
  if (!showUnlockedActions) {
    el('folder-sync-rotate-panel').hidden = true;
    clearSyncRotateInputs();
  }
}

function showApps(apps, ai, passwords) {
  var box = el('connections-apps');
  var key = JSON.stringify([apps.map(function(a) {
    return [a.id, a.name, a.group, a.line, a.perms, a.canRemove,
            a.riskLevel || '', a.riskLabel || '', a.riskReasons || [],
            !!a.isSideloaded, !!a.hasEscalation];
  }), ai.label, ai.host]);
  // A rebuild drops the focused control; the same one gets focus back.
  var focused = document.activeElement;
  var focusId = focused && box.contains(focused) ? focused.id : '';
  if (box.dataset.key !== key) {
    box.textContent = '';
    box.dataset.key = key;
    var title = document.createElement('h3');
    title.textContent = 'Apps you added';
    var intro = document.createElement('p');
    intro.className = 'muted';
    intro.textContent =
        'Any add-on can reach the internet. Turn off the ones you do not use.';
    box.append(title, intro);
    if (apps.length) {
      var highCount = 0;
      var cautionCount = 0;
      var lowCount = 0;
      apps.forEach(function(a) {
        if (a.riskLevel === 'high') { highCount++; }
        else if (a.riskLevel === 'caution') { cautionCount++; }
        else { lowCount++; }
      });
      var auditSummary = document.createElement('p');
      auditSummary.id = 'apps-audit-summary';
      auditSummary.className = 'apps-audit-summary';
      var parts = [];
      if (highCount) { parts.push(highCount + ' high access'); }
      if (cautionCount) { parts.push(cautionCount + ' caution'); }
      if (lowCount) { parts.push(lowCount + ' low'); }
      auditSummary.textContent =
          'Safety audit: ' + apps.length +
          (apps.length === 1 ? ' add-on' : ' add-ons') +
          ' reviewed (' + parts.join(', ') + ').';
      box.append(auditSummary);
    }
    var addGroup = function(heading, group) {
      var rows = apps.filter(function(a) { return a.group === group; });
      if (!rows.length && group !== 'password' && group !== 'ai' &&
          group !== 'cloud') {
        return;
      }
      var h = document.createElement('h4');
      h.textContent = heading;
      box.append(h);
      rows.forEach(function(app) {
        var lines = [];
        if (app.line) { lines.push(app.line); }
        var reasons = Array.isArray(app.riskReasons) ? app.riskReasons : [];
        reasons.forEach(function(r) { lines.push(r); });
        var perms = Array.isArray(app.perms) ? app.perms : [];
        perms.forEach(function(p) { lines.push(p); });
        var built = appRow('app-' + app.id, app.name, '', lines, true);
        if (app.riskLabel || app.riskLevel) {
          var level = app.riskLevel || 'low';
          var badge = document.createElement('span');
          badge.id = 'app-risk-' + app.id;
          badge.className = 'ext-risk-badge risk-' + level;
          badge.textContent = app.riskLabel ||
              (level === 'high' ? 'High' :
               level === 'caution' ? 'Caution' : 'Low');
          badge.setAttribute('aria-label', 'Safety level: ' + badge.textContent);
          var strongEl = built.row.querySelector('strong');
          if (strongEl) { strongEl.append(badge); }
        }
        if (reasons.length) {
          var pEls = built.row.querySelectorAll('p');
          var reasonOffset = app.line ? 1 : 0;
          for (var ri = 0; ri < reasons.length; ri++) {
            if (pEls[reasonOffset + ri]) {
              pEls[reasonOffset + ri].className = 'ext-risk-reason';
            }
          }
        }
        built.check.addEventListener('change', function(e) {
          chrome.send('setApp', [app.id, e.target.checked]);
        });
        if (app.canRemove) {
          var remove = document.createElement('button');
          remove.type = 'button';
          remove.className = 'text-button app-remove';
          remove.textContent = 'Remove';
          remove.setAttribute('aria-label', 'Remove ' + app.name);
          remove.addEventListener('click', function() {
            chrome.send('removeApp', [app.id]);
          });
          // Before the switch, so every switch ends its row.
          built.controls.prepend(remove);
        }
        box.append(built.row);
      });
    };
    addGroup('Password managers', 'password');
    var saved = appRow('saved-passwords', 'Saved passwords in this browser',
        '', ['Stays on this computer.'], false);
    saved.controls.append(appLink('chrome://password-manager/settings',
                                 'Export'));
    box.append(saved.row);
    var saving = appRow('stop-saving-passwords',
        'Stop this browser offering to save passwords', '', [], true);
    saving.check.addEventListener('change', function(e) {
      chrome.send('setStopSavingPasswords', [e.target.checked]);
    });
    box.append(saving.row);
    addGroup('Folders and cloud', 'cloud');
    var folderBox = document.createElement('div');
    folderBox.id = 'folder-copy-box';
    box.append(folderBox);
    var folderSyncBox = document.createElement('div');
    folderSyncBox.id = 'folder-sync-box';
    box.append(folderSyncBox);
    addGroup('AI', 'ai');
    var aiBuilt = appRow('ai-assistant', 'AI assistant', ai.host,
        [ai.label], true);
    aiBuilt.controls.prepend(appLink('chrome://boring-ai',
                                     ai.on ? 'Change' : 'Set up'));
    aiBuilt.check.addEventListener('change', function(e) {
      if (!e.target.checked) {
        chrome.send('setAiOff', []);
        say('AI assistant off.');
      }
    });
    box.append(aiBuilt.row);
    addGroup('Other add-ons', 'other');
    if (!apps.length) {
      var empty = document.createElement('p');
      empty.id = 'apps-empty';
      empty.className = 'muted';
      empty.append('No apps added. ');
      empty.append('To add one, install an add-on from the web store.');
      box.append(empty);
    }
  }
  if (folderState) { showFolder(folderState); }
  if (folderSyncState) { showFolderSync(folderSyncState); }
  apps.forEach(function(app) {
    var check = el('app-' + app.id);
    check.checked = app.on;
    check.disabled = !app.canSwitch;
  });
  el('stop-saving-passwords-row').hidden = !passwords.show;
  el('stop-saving-passwords').checked = passwords.stopped;
  el('stop-saving-passwords').disabled = !passwords.canChange;
  var aiCheck = el('ai-assistant');
  aiCheck.checked = ai.on;
  aiCheck.disabled = !ai.canTurnOff;
  if (focusId && !box.contains(document.activeElement)) {
    // The AI switch is unusable once it is off: go to Set up instead.
    var back = el(focusId);
    if (back && back.disabled && focusId === 'ai-assistant') {
      back = box.querySelector('#ai-assistant-row a');
    }
    if (back && !back.disabled) { back.focus(); }
  }
}

// "Apps on this computer": programs registered to talk to this browser's
// add-ons. Each is blocked until its switch is on. Rebuilt only when the
// rows change, so a click keeps focus.
function showHosts(hosts) {
  var box = el('connections-hosts');
  var key = JSON.stringify(hosts.map(function(h) {
    return [h.name, h.title, h.app, h.addons, h.managed];
  }));
  var focused = document.activeElement;
  var focusId = focused && box.contains(focused) ? focused.id : '';
  if (box.dataset.key !== key) {
    box.textContent = '';
    box.dataset.key = key;
    var title = document.createElement('h4');
    title.textContent = 'Apps on this computer';
    var intro = document.createElement('p');
    intro.className = 'muted';
    intro.textContent = hosts.length ?
        'Add-ons cannot talk to these until you switch them on.' :
        'No app on this computer is linked to the browser.';
    intro.id = 'hosts-intro';
    box.append(title, intro);
    hosts.forEach(function(host) {
      var lines = [
        host.addons.length ?
            'Add-ons that can use it: ' + host.addons.join(', ') + '.' :
            'No add-on you installed can use it.',
        'Runs ' + host.app, ''];
      var built = appRow('host-' + host.name, host.title,
          host.title === host.name ? '' : host.name, lines, true);
      built.row.querySelectorAll('p')[2].id = 'host-' + host.name + '-state';
      built.check.addEventListener('change', function(e) {
        chrome.send('setNativeHost', [host.name, e.target.checked]);
        say(host.title + (e.target.checked ? ' on.' : ' blocked.'));
      });
      box.append(built.row);
    });
  }
  hosts.forEach(function(host) {
    var check = el('host-' + host.name);
    check.checked = host.on;
    check.disabled = !host.canSwitch;
    el('host-' + host.name + '-state').textContent = host.managed ?
        (host.on ? 'Allowed by your organisation.' :
                   'Blocked by your organisation.') :
        (host.on ? 'On.' : 'Blocked until you switch it on.');
  });
  if (focusId && !box.contains(document.activeElement)) {
    var back = el(focusId);
    if (back) { back.focus(); }
  }
}

// One real checkbox per regional list this build ships. Rebuilt only
// when the set of lists changes, so a click does not lose focus.
function showRegional(lists, chosen) {
  var box = el('regional-lists');
  el('regional').hidden = lists.length === 0;
  var ids = lists.map(function(l) { return l.id; }).join();
  if (box.dataset.ids !== ids) {
    box.textContent = '';
    box.dataset.ids = ids;
    lists.forEach(function(list) {
      var row = document.createElement('label');
      row.className = 'check-row';
      var check = document.createElement('input');
      check.type = 'checkbox';
      check.id = 'regional-' + list.id;
      check.dataset.id = list.id;
      check.addEventListener('change', function(e) {
        chrome.send('setRegionalList', [list.id, e.target.checked]);
        say(list.title + (e.target.checked ? ' on.' : ' off.'));
      });
      var name = document.createElement('span');
      name.textContent = list.title;
      row.append(check, name);
      box.append(row);
    });
  }
  box.querySelectorAll('input').forEach(function(check) {
    check.checked = chosen.indexOf(check.dataset.id) !== -1;
  });
}

function showLevel(level, managed) {
  var std = el('level-standard');
  var agg = el('level-aggressive');
  var choice = el('level-choice');
  if (std) { std.checked = level !== 1; }
  if (agg) { agg.checked = level === 1; }
  if (typeof managed === 'boolean') {
    if (std) { std.disabled = managed; }
    if (agg) { agg.disabled = managed; }
    if (choice) { choice.disabled = managed; }
  }
}

// The box is filled from the profile once, and again after a save, so
// a refresh of the rest of the page never overwrites typing.
var filtersLoaded = false;

function showFilterProblems(problems) {
  var list = el('filter-problems-list');
  list.textContent = '';
  problems.forEach(function(problem) {
    var item = document.createElement('li');
    var rule = document.createElement('code');
    rule.textContent = problem.rule;
    item.append('Line ' + problem.line + ': ', rule,
                problem.error ? ' (' + problem.error + ')' : '');
    list.append(item);
  });
  el('filter-problems').hidden = problems.length === 0;
  el('my-filters-status').textContent = problems.length === 0 ? 'Saved.' :
      problems.length === 1 ? 'Saved. 1 line not used.' :
      'Saved. ' + problems.length + ' lines not used.';
}

var MEMORY_TIMEOUT_PRESETS = [15, 30, 60, 120, 240];

function clampTimeoutMinutes(val, minVal, maxVal) {
  var n = Math.round(Number(val));
  if (!isFinite(n)) { return 120; }
  if (n < minVal) { return minVal; }
  if (n > maxVal) { return maxVal; }
  return n;
}

function buildMemoryTimeout(box) {
  var card = document.createElement('div');
  card.id = 'memory-timeout-card';
  card.className = 'timeout-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var title = document.createElement('strong');
  title.id = 'memory-timeout-title';
  title.textContent = t('protection.memory_timeout_label',
                        'Idle tab sleep timeout (minutes)');
  var badge = document.createElement('span');
  badge.id = 'memory-timeout-value';
  badge.className = 'state-value';
  badge.textContent = '120 min';
  head.append(title, badge);

  var presets = document.createElement('div');
  presets.id = 'memory-timeout-presets';
  presets.className = 'timeout-presets';
  presets.setAttribute('role', 'group');
  presets.setAttribute('aria-label', 'Idle tab sleep presets');
  MEMORY_TIMEOUT_PRESETS.forEach(function(mins) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'memory-timeout-preset-' + mins;
    btn.className = 'timeout-preset-btn';
    btn.dataset.minutes = String(mins);
    btn.setAttribute('aria-pressed', 'false');
    btn.textContent = mins >= 60 ? (mins / 60) + ' h' : mins + ' min';
    btn.addEventListener('click', function() {
      chrome.send('setMemorySaverDiscardMinutes', [mins]);
      say('Idle tab sleep timeout set to ' + mins + ' minutes.');
    });
    presets.append(btn);
  });

  var customRow = document.createElement('div');
  customRow.className = 'timeout-custom-row';
  var label = document.createElement('label');
  label.htmlFor = 'memory-timeout-input';
  label.className = 'comfort-meta';
  label.textContent = 'Custom (5 to 720 min):';
  var input = document.createElement('input');
  input.type = 'number';
  input.id = 'memory-timeout-input';
  input.className = 'timeout-input';
  input.setAttribute('min', '5');
  input.setAttribute('max', '720');
  input.setAttribute('step', '5');
  input.value = '120';
  var applyBtn = document.createElement('button');
  applyBtn.type = 'button';
  applyBtn.id = 'memory-timeout-apply';
  applyBtn.className = 'secondary';
  applyBtn.textContent = t('protection.memory_timeout_apply', 'Apply');

  var submitTimeout = function() {
    var minVal = Number(input.getAttribute('min')) || 5;
    var maxVal = Number(input.getAttribute('max')) || 720;
    var clamped = clampTimeoutMinutes(input.value, minVal, maxVal);
    input.value = String(clamped);
    chrome.send('setMemorySaverDiscardMinutes', [clamped]);
    say('Idle tab sleep timeout set to ' + clamped + ' minutes.');
  };
  applyBtn.addEventListener('click', submitTimeout);
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitTimeout();
    }
  });
  customRow.append(label, input, applyBtn);

  var note = document.createElement('p');
  note.id = 'memory-timeout-note';
  note.className = 'comfort-meta';
  note.setAttribute('role', 'status');

  card.append(head, presets, customRow, note);
  box.append(card);
}

function showMemoryTimeout(m) {
  var box = el('memory-timeout-box');
  if (!box || !m) { return; }
  if (!box.firstChild) { buildMemoryTimeout(box); }

  var minVal = Number(m.minDiscardMinutes || 5);
  var maxVal = Number(m.maxDiscardMinutes || 720);
  var current = clampTimeoutMinutes(
      m.discardTimeoutMinutes !== undefined ? m.discardTimeoutMinutes : 120,
      minVal, maxVal);
  var disabled = !m.available || !!m.managed || !!m.discardTimeoutManaged ||
      !m.on || !!m.isOffTheRecord;

  el('memory-timeout-value').textContent = current + ' min';
  var input = el('memory-timeout-input');
  input.setAttribute('min', String(minVal));
  input.setAttribute('max', String(maxVal));
  input.value = String(current);
  input.disabled = disabled;
  el('memory-timeout-apply').disabled = disabled;

  MEMORY_TIMEOUT_PRESETS.forEach(function(mins) {
    var btn = el('memory-timeout-preset-' + mins);
    if (!btn) { return; }
    btn.disabled = disabled;
    btn.setAttribute('aria-pressed', mins === current ? 'true' : 'false');
  });

  var note = el('memory-timeout-note');
  if (m.managed || m.discardTimeoutManaged) {
    note.textContent = 'Set by your organisation.';
  } else if (m.isOffTheRecord) {
    note.textContent = 'Change this in a normal window.';
  } else if (!m.on) {
    note.textContent = 'Turn on Memory Saver above to adjust idle timeout.';
  } else {
    note.textContent =
        'Inactive background tabs sleep after ' + current + ' minutes.';
  }
}

function showMemory(m) {
  var on = el('memory-saver');
  on.checked = m.on;
  on.disabled = !m.available || m.managed;
  el('memory-saver-desc').textContent = m.managed ?
      'Set by your organisation.' :
      'Tabs you have not used for a while sleep to free memory.';
  var names = ['memory-moderate', 'memory-balanced', 'memory-maximum'];
  names.forEach(function(id, level) {
    el(id).checked = m.level === level;
  });
  el('memory-level').disabled = !m.available || m.managed || !m.on;
  showMemoryTimeout(m);
}

// Sites whose tabs never sleep, each with a Remove button. Rebuilt from
// the profile's own list every time.
function showNeverSleep(sites) {
  var list = el('never-sleep');
  list.textContent = '';
  el('never-sleep-state').textContent = sites.length === 0 ? 'None' :
      sites.length === 1 ? '1 site' : sites.length + ' sites';
  sites.forEach(function(site) {
    var item = document.createElement('li');
    var name = document.createElement('span');
    name.textContent = site;
    var remove = document.createElement('button');
    remove.className = 'secondary';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', 'Remove ' + site);
    remove.dataset.site = site;
    remove.addEventListener('click', function() {
      chrome.send('setNeverSleep', [site, false]);
      say(site + ' can sleep again.');
    });
    item.append(name, remove);
    list.append(item);
  });
}

function gpuPillStateClass(stateId, isGraphite) {
  if (stateId === 'enabled') { return 'gpu-pill-state'; }
  if (stateId === 'blocklisted' || stateId === 'unavailable') {
    return 'gpu-pill-state warn';
  }
  if (stateId === 'disabled') {
    return isGraphite ? 'gpu-pill-state muted-state' : 'gpu-pill-state warn';
  }
  if (stateId === 'software') { return 'gpu-pill-state warn'; }
  return 'gpu-pill-state muted-state';
}

function showGpuDiagnostics(gpu) {
  var box = el('gpu-diagnostics-box');
  if (!box || !gpu) { return; }
  box.textContent = '';

  var card = document.createElement('div');
  card.id = 'gpu-diagnostics-card';
  card.className = 'health-card' + (gpu.warning ? ' warn-card' : '');

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Graphics acceleration';
  var badge = document.createElement('span');
  badge.id = 'gpu-diagnostics-badge';
  badge.className = 'state-value' +
      (!gpu.available ? ' loading' : (gpu.warning ? ' warn' : ''));
  badge.textContent = gpu.badgeLabel || 'Unknown';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'gpu-diagnostics-summary';
  summary.className = 'health-note';
  summary.textContent = gpu.summary || '';

  var guidance = document.createElement('p');
  guidance.id = 'gpu-diagnostics-guidance';
  guidance.className = 'health-note';
  guidance.textContent = gpu.guidance || '';

  var meta = document.createElement('p');
  meta.id = 'gpu-diagnostics-meta';
  meta.className = 'health-note';
  var metaParts = [];
  if (gpu.adapterSummary) { metaParts.push('Adapter: ' + gpu.adapterSummary); }
  if (gpu.skiaBackend) { metaParts.push('Skia backend: ' + gpu.skiaBackend); }
  meta.textContent = metaParts.join(' | ');

  card.append(head, summary, guidance, meta);

  var features = gpu.features || {};
  var pillDefs = [
    ['canvas2d', 'Canvas 2D', features.canvas2d, false],
    ['webgl', 'WebGL', features.webgl, false],
    ['webgl2', 'WebGL 2', features.webgl2, false],
    ['video-decode', 'Video decode', features.videoDecode, false],
    ['raster', 'GPU raster', features.rasterization, false],
    ['skia-graphite', 'SkiaGraphite', features.skiaGraphite, true],
  ];
  var pills = document.createElement('div');
  pills.id = 'gpu-feature-pills';
  pills.className = 'gpu-pills';
  pills.setAttribute('role', 'list');
  pills.setAttribute('aria-label', 'Graphics feature status');
  pillDefs.forEach(function(def) {
    var entry = def[2] || {};
    var pill = document.createElement('span');
    pill.id = 'gpu-pill-' + def[0];
    pill.className = 'gpu-pill';
    pill.setAttribute('role', 'listitem');
    var nameSpan = document.createElement('span');
    nameSpan.textContent = def[1] + ':';
    var valSpan = document.createElement('span');
    valSpan.className = gpuPillStateClass(entry.state || 'unknown', def[3]);
    valSpan.textContent = entry.label || 'Unknown';
    pill.append(nameSpan, valSpan);
    pills.append(pill);
  });
  card.append(pills);

  var toggleRow = document.createElement('label');
  toggleRow.className = 'setting-row';
  toggleRow.id = 'gpu-hw-accel-row';
  toggleRow.htmlFor = 'gpu-hw-accel';
  var toggleText = document.createElement('span');
  var toggleTitle = document.createElement('strong');
  toggleTitle.textContent = 'Use graphics acceleration when available';
  var toggleDesc = document.createElement('p');
  toggleDesc.id = 'gpu-hw-accel-desc';
  if (gpu.hardwareAccelerationManaged) {
    toggleDesc.textContent = 'Set by your organisation.';
  } else if (gpu.isOffTheRecord) {
    toggleDesc.textContent = 'Change this in a normal window.';
  } else {
    toggleDesc.textContent =
        'Uses your graphics card for smoother scrolling, video decoding, ' +
        'and 3D WebGL. Turn off if you see flickering or blank pages.';
  }
  toggleText.append(toggleTitle, toggleDesc);

  var toggle = document.createElement('input');
  toggle.type = 'checkbox';
  toggle.className = 'switch';
  toggle.id = 'gpu-hw-accel';
  toggle.checked = !!gpu.hardwareAccelerationPrefEnabled;
  toggle.disabled = !gpu.canChange;
  toggle.addEventListener('change', function(e) {
    chrome.send('setHardwareAcceleration', [e.target.checked]);
    say(e.target.checked ?
        'Hardware acceleration will turn on after you restart Boring Browser.' :
        'Hardware acceleration will turn off after you restart Boring Browser.');
  });
  toggleRow.append(toggleText, toggle);
  card.append(toggleRow);

  if (gpu.restartRequired) {
    var restartNote = document.createElement('p');
    restartNote.id = 'gpu-restart-note';
    restartNote.className = 'gpu-restart-note';
    restartNote.setAttribute('role', 'status');
    restartNote.textContent =
        'Restart Boring Browser for this hardware acceleration change to ' +
        'take effect.';
    card.append(restartNote);
  }

  var actions = document.createElement('div');
  actions.className = 'actions';
  var refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.id = 'gpu-refresh-btn';
  refreshBtn.className = 'secondary';
  refreshBtn.textContent = 'Refresh graphics status';
  refreshBtn.addEventListener('click', function() {
    chrome.send('refreshGpuDiagnostics', []);
    say('Refreshing graphics status.');
  });
  actions.append(refreshBtn);
  card.append(actions);

  box.append(card);
}

// Reading comfort & accessibility presets and controls. Built once and updated
// in place so keyboard focus and pointer drag never reset on pref updates.
var DEFAULT_COMFORT_PRESETS = [
  {
    id: 'standard',
    label: 'Standard',
    description: 'Default zoom, font size, motion, and page styling.',
  },
  {
    id: 'large_print',
    label: 'Large Print',
    description: '125% zoom, 16px minimum text size, always-visible focus ' +
        'rings, and underlined links.',
  },
  {
    id: 'calm_motion',
    label: 'Calm Motion',
    description: 'Reduces page animations and keeps keyboard focus rings ' +
        'clearly visible.',
  },
  {
    id: 'high_contrast_focus',
    label: 'High-Contrast Focus',
    description: '125% zoom, high-visibility focus rings, underlined links, ' +
        'and reduced motion.',
  },
];

function clampComfortInt(value, minVal, maxVal, fallback) {
  var n = Math.round(Number(value));
  if (!isFinite(n)) { return fallback; }
  if (n < minVal) { return minVal; }
  if (n > maxVal) { return maxVal; }
  return n;
}

function formatMinFontSize(px) {
  return px <= 0 ? 'Off (0 px)' : px + ' px';
}

function buildComfortSwitchRow(id, titleText, descText, message, onSay, offSay) {
  var label = document.createElement('label');
  label.className = 'setting-row';
  label.id = id + '-row';
  label.htmlFor = id;
  var text = document.createElement('span');
  var strong = document.createElement('strong');
  strong.textContent = titleText;
  var p = document.createElement('p');
  p.textContent = descText;
  text.append(strong, p);
  var check = document.createElement('input');
  check.type = 'checkbox';
  check.className = 'switch';
  check.id = id;
  check.addEventListener('change', function(e) {
    chrome.send(message, [e.target.checked]);
    say(e.target.checked ? onSay : offSay);
  });
  label.append(text, check);
  return label;
}

function buildReadingComfort(box, presets) {
  var catalog = (presets && presets.length) ? presets : DEFAULT_COMFORT_PRESETS;

  var card = document.createElement('div');
  card.id = 'reading-comfort-card';
  card.className = 'comfort-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var cardTitle = document.createElement('strong');
  cardTitle.id = 'reading-comfort-card-title';
  cardTitle.textContent = 'Comfort preset';
  var badge = document.createElement('span');
  badge.id = 'reading-comfort-badge';
  badge.className = 'state-value';
  badge.textContent = 'Standard';
  head.append(cardTitle, badge);

  var desc = document.createElement('p');
  desc.id = 'reading-comfort-desc';
  desc.className = 'comfort-meta';

  var presetGrid = document.createElement('div');
  presetGrid.id = 'reading-comfort-presets';
  presetGrid.className = 'comfort-presets';
  presetGrid.setAttribute('role', 'group');
  presetGrid.setAttribute('aria-label', 'Reading comfort presets');

  catalog.forEach(function(item) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'comfort-preset-btn';
    btn.id = 'comfort-preset-' + item.id;
    btn.dataset.preset = item.id;
    btn.setAttribute('aria-pressed', 'false');
    var name = document.createElement('strong');
    name.id = 'comfort-preset-label-' + item.id;
    name.textContent = item.label;
    var sub = document.createElement('span');
    sub.id = 'comfort-preset-desc-' + item.id;
    sub.className = 'comfort-preset-sub';
    sub.textContent = item.description;
    btn.append(name, sub);
    btn.addEventListener('click', function() {
      chrome.send('applyReadingComfortPreset', [item.id]);
      say(item.label + ' reading comfort preset selected.');
    });
    presetGrid.append(btn);
  });

  var actions = document.createElement('div');
  actions.className = 'comfort-actions';
  var statusLine = document.createElement('p');
  statusLine.id = 'reading-comfort-status';
  statusLine.className = 'comfort-meta';
  statusLine.setAttribute('role', 'status');
  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'reading-comfort-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = 'Reset to standard';
  resetBtn.addEventListener('click', function() {
    chrome.send('resetReadingComfort', []);
    say('Reading comfort reset to Standard.');
  });
  actions.append(statusLine, resetBtn);

  card.append(head, desc, presetGrid, actions);

  var zoomRow = document.createElement('div');
  zoomRow.className = 'setting-row';
  zoomRow.id = 'reading-comfort-zoom-row';
  var zoomText = document.createElement('span');
  var zoomLabel = document.createElement('label');
  zoomLabel.htmlFor = 'reading-comfort-zoom';
  var zoomStrong = document.createElement('strong');
  zoomStrong.textContent = 'Default page zoom';
  zoomLabel.append(zoomStrong);
  var zoomHelp = document.createElement('p');
  zoomHelp.id = 'reading-comfort-zoom-desc';
  zoomHelp.textContent = 'Zoom applied to web pages without a site-specific ' +
      'override (50% to 300%).';
  zoomText.append(zoomLabel, zoomHelp);
  var zoomWrap = document.createElement('span');
  zoomWrap.className = 'comfort-range-wrap';
  var zoomInput = document.createElement('input');
  zoomInput.type = 'range';
  zoomInput.id = 'reading-comfort-zoom';
  zoomInput.className = 'comfort-range';
  zoomInput.setAttribute('min', '50');
  zoomInput.setAttribute('max', '300');
  zoomInput.setAttribute('step', '5');
  zoomInput.value = '100';
  zoomInput.setAttribute('aria-describedby', 'reading-comfort-zoom-desc');
  var zoomVal = document.createElement('span');
  zoomVal.id = 'reading-comfort-zoom-value';
  zoomVal.className = 'comfort-readout';
  zoomVal.textContent = '100%';
  zoomInput.addEventListener('input', function(e) {
    var clamped = clampComfortInt(e.target.value, 50, 300, 100);
    zoomVal.textContent = clamped + '%';
  });
  zoomInput.addEventListener('change', function(e) {
    var clamped = clampComfortInt(e.target.value, 50, 300, 100);
    e.target.value = String(clamped);
    zoomVal.textContent = clamped + '%';
    chrome.send('setReadingComfortZoom', [clamped]);
    say('Default page zoom set to ' + clamped + '%.');
  });
  zoomWrap.append(zoomInput, zoomVal);
  zoomRow.append(zoomText, zoomWrap);

  var fontRow = document.createElement('div');
  fontRow.className = 'setting-row';
  fontRow.id = 'reading-comfort-min-font-row';
  var fontText = document.createElement('span');
  var fontLabel = document.createElement('label');
  fontLabel.htmlFor = 'reading-comfort-min-font';
  var fontStrong = document.createElement('strong');
  fontStrong.textContent = 'Minimum font size';
  fontLabel.append(fontStrong);
  var fontHelp = document.createElement('p');
  fontHelp.id = 'reading-comfort-min-font-desc';
  fontHelp.textContent = 'Smallest body text size allowed on web pages ' +
      '(0 px to 24 px). Set to 0 px to keep each site as designed.';
  fontText.append(fontLabel, fontHelp);
  var fontWrap = document.createElement('span');
  fontWrap.className = 'comfort-range-wrap';
  var fontInput = document.createElement('input');
  fontInput.type = 'range';
  fontInput.id = 'reading-comfort-min-font';
  fontInput.className = 'comfort-range';
  fontInput.setAttribute('min', '0');
  fontInput.setAttribute('max', '24');
  fontInput.setAttribute('step', '1');
  fontInput.value = '0';
  fontInput.setAttribute('aria-describedby', 'reading-comfort-min-font-desc');
  var fontVal = document.createElement('span');
  fontVal.id = 'reading-comfort-min-font-value';
  fontVal.className = 'comfort-readout';
  fontVal.textContent = 'Off (0 px)';
  fontInput.addEventListener('input', function(e) {
    var clamped = clampComfortInt(e.target.value, 0, 24, 0);
    fontVal.textContent = formatMinFontSize(clamped);
  });
  fontInput.addEventListener('change', function(e) {
    var clamped = clampComfortInt(e.target.value, 0, 24, 0);
    e.target.value = String(clamped);
    fontVal.textContent = formatMinFontSize(clamped);
    chrome.send('setReadingComfortMinFontSize', [clamped]);
    say(clamped === 0 ? 'Minimum font size off.'
                      : 'Minimum font size set to ' + clamped + ' px.');
  });
  fontWrap.append(fontInput, fontVal);
  fontRow.append(fontText, fontWrap);

  var focusRow = buildComfortSwitchRow(
      'reading-comfort-focus-ring',
      'Always show focus ring',
      'Draws a clear high-visibility outline around the link, button, or ' +
          'field that has keyboard focus.',
      'setReadingComfortFocusRing',
      'Always show focus ring on.',
      'Always show focus ring off.');
  var motionRow = buildComfortSwitchRow(
      'reading-comfort-reduce-motion',
      'Reduce motion',
      'Turns down page animations, transitions, and smooth scrolling.',
      'setReadingComfortReduceMotion',
      'Reduce motion on.',
      'Reduce motion off.');
  var linksRow = buildComfortSwitchRow(
      'reading-comfort-underline-links',
      'Underline links',
      'Underlines links on pages so they stand out without relying on color ' +
          'alone.',
      'setReadingComfortUnderlineLinks',
      'Underline links on.',
      'Underline links off.');
  var fontLegibleRow = buildComfortSwitchRow(
      'reading-comfort-legible-font',
      'High-legibility font',
      'Uses an open sans-serif font stack with slightly wider spacing for ' +
          'body text.',
      'setReadingComfortLegibleFont',
      'High-legibility font on.',
      'High-legibility font off.');

  box.append(card, zoomRow, fontRow, focusRow, motionRow, linksRow,
             fontLegibleRow);
}

function showReadingComfort(c) {
  if (!c) { return; }
  var box = el('reading-comfort-box');
  if (!box) { return; }
  if (!box.firstChild) { buildReadingComfort(box, c.presets); }

  var activePreset = c.preset || 'standard';
  var minZoom = clampComfortInt(
      c.minZoomPct !== undefined ? c.minZoomPct : 50, 50, 300, 50);
  var maxZoom = clampComfortInt(
      c.maxZoomPct !== undefined ? c.maxZoomPct : 300, 50, 300, 300);
  var minFontLow = clampComfortInt(
      c.minFontSizePxMin !== undefined ? c.minFontSizePxMin : 0, 0, 24, 0);
  var minFontHigh = clampComfortInt(
      c.minFontSizePxMax !== undefined ? c.minFontSizePxMax : 24, 0, 24, 24);
  var zoom = clampComfortInt(c.defaultZoomPct, minZoom, maxZoom, 100);
  var minFont = clampComfortInt(c.minFontSizePx, minFontLow, minFontHigh, 0);

  el('reading-comfort-badge').textContent = c.presetLabel || 'Standard';
  el('reading-comfort-desc').textContent = c.presetDescription || '';

  var presets = (c.presets && c.presets.length) ? c.presets
                                                : DEFAULT_COMFORT_PRESETS;
  presets.forEach(function(item) {
    var btn = el('comfort-preset-' + item.id);
    if (!btn) { return; }
    var selected = item.id === activePreset;
    btn.setAttribute('aria-pressed', selected ? 'true' : 'false');
    var nameEl = el('comfort-preset-label-' + item.id);
    if (nameEl && item.label) { nameEl.textContent = item.label; }
    var subEl = el('comfort-preset-desc-' + item.id);
    if (subEl && item.description) { subEl.textContent = item.description; }
  });

  var zoomInput = el('reading-comfort-zoom');
  zoomInput.setAttribute('min', String(minZoom));
  zoomInput.setAttribute('max', String(maxZoom));
  zoomInput.value = String(zoom);
  el('reading-comfort-zoom-value').textContent = zoom + '%';

  var fontInput = el('reading-comfort-min-font');
  fontInput.setAttribute('min', String(minFontLow));
  fontInput.setAttribute('max', String(minFontHigh));
  fontInput.value = String(minFont);
  el('reading-comfort-min-font-value').textContent = formatMinFontSize(minFont);

  el('reading-comfort-focus-ring').checked = !!c.alwaysShowFocusRing;
  el('reading-comfort-reduce-motion').checked = !!c.forceReducedMotion;
  el('reading-comfort-underline-links').checked = !!c.underlineAllLinks;
  el('reading-comfort-legible-font').checked = !!c.highLegibilityFont;

  var resetBtn = el('reading-comfort-reset');
  resetBtn.disabled = activePreset === 'standard';
  el('reading-comfort-status').textContent =
      c.hasActiveStylesheet ? 'Page comfort stylesheet active.' : '';
}

function clampFloatRange(value, minVal, maxVal, fallback) {
  var n = Number(value);
  if (!isFinite(n)) { return fallback; }
  if (n < minVal) { return minVal; }
  if (n > maxVal) { return maxVal; }
  return Math.round(n * 100) / 100;
}

function buildReaderAppearance(box) {
  var card = document.createElement('div');
  card.id = 'reader-appearance-card';
  card.className = 'comfort-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Reader typography and palette';
  var badge = document.createElement('span');
  badge.id = 'reader-appearance-badge';
  badge.className = 'state-value';
  badge.textContent = 'Auto';
  head.append(title, badge);

  var status = document.createElement('p');
  status.id = 'reader-appearance-status';
  status.className = 'comfort-meta';
  status.setAttribute('role', 'status');

  var resetRow = document.createElement('div');
  resetRow.className = 'comfort-actions';
  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'reader-appearance-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = t('protection.reader_appearance_reset',
                           'Reset Reader defaults');
  resetBtn.addEventListener('click', function() {
    chrome.send('resetReaderAppearance', []);
    say('Resetting Reader Mode defaults.');
  });
  resetRow.append(status, resetBtn);
  card.append(head, resetRow);

  function buildSelectRow(id, labelText, descText, options, fieldKey) {
    var row = document.createElement('div');
    row.className = 'setting-row';
    row.id = id + '-row';
    var text = document.createElement('span');
    var label = document.createElement('label');
    label.htmlFor = id;
    var strong = document.createElement('strong');
    strong.textContent = labelText;
    label.append(strong);
    var p = document.createElement('p');
    p.textContent = descText;
    text.append(label, p);
    var select = document.createElement('select');
    select.id = id;
    select.className = 'reader-select';
    options.forEach(function(opt) {
      var o = document.createElement('option');
      o.value = opt[0];
      o.textContent = opt[1];
      select.append(o);
    });
    select.addEventListener('change', function(e) {
      var patch = {};
      patch[fieldKey] = e.target.value;
      chrome.send('saveReaderAppearance', [patch]);
      say('Updated Reader Mode ' + labelText.toLowerCase() + '.');
    });
    row.append(text, select);
    return row;
  }

  function buildRangeRow(id, labelText, descText, minV, maxV, stepV, formatFn,
                         fieldKey, isFloat) {
    var row = document.createElement('div');
    row.className = 'setting-row';
    row.id = id + '-row';
    var text = document.createElement('span');
    var label = document.createElement('label');
    label.htmlFor = id;
    var strong = document.createElement('strong');
    strong.textContent = labelText;
    label.append(strong);
    var p = document.createElement('p');
    p.textContent = descText;
    text.append(label, p);
    var wrap = document.createElement('span');
    wrap.className = 'comfort-range-wrap';
    var input = document.createElement('input');
    input.type = 'range';
    input.id = id;
    input.className = 'comfort-range';
    input.setAttribute('min', String(minV));
    input.setAttribute('max', String(maxV));
    input.setAttribute('step', String(stepV));
    var out = document.createElement('span');
    out.id = id + '-value';
    out.className = 'comfort-readout';
    input.addEventListener('input', function(e) {
      var v = isFloat ? clampFloatRange(e.target.value, minV, maxV, minV)
                      : clampComfortInt(e.target.value, minV, maxV, minV);
      out.textContent = formatFn(v);
    });
    input.addEventListener('change', function(e) {
      var v = isFloat ? clampFloatRange(e.target.value, minV, maxV, minV)
                      : clampComfortInt(e.target.value, minV, maxV, minV);
      e.target.value = String(v);
      out.textContent = formatFn(v);
      var patch = {};
      patch[fieldKey] = v;
      chrome.send('saveReaderAppearance', [patch]);
      say('Reader Mode ' + labelText.toLowerCase() + ' set to ' +
          formatFn(v) + '.');
    });
    wrap.append(input, out);
    row.append(text, wrap);
    return row;
  }

  var fontRow = buildSelectRow(
      'reader-font-family', 'Font family',
      'Local system font stack used inside Reader Mode.',
      [
        ['serif', 'Serif'],
        ['sans', 'Sans-serif'],
        ['mono', 'Monospace'],
        ['dyslexic_friendly', 'High-legibility sans'],
      ],
      'fontFamily');

  var themeRow = buildSelectRow(
      'reader-theme', 'Color theme',
      'Page surface and ink colors applied in Reader Mode.',
      [
        ['auto', 'Auto'],
        ['light', 'Light'],
        ['sepia', 'Sepia'],
        ['dark', 'Dark'],
        ['high_contrast', 'High contrast'],
      ],
      'theme');

  var sizeRow = buildRangeRow(
      'reader-font-size', 'Text size',
      'Article body font size (14 px to 32 px).',
      14, 32, 1, function(v) { return v + ' px'; }, 'fontSizePx', false);

  var lhRow = buildRangeRow(
      'reader-line-height', 'Line spacing',
      'Space between lines of text (1.3 to 2.2).',
      1.3, 2.2, 0.05, function(v) { return v.toFixed(2); }, 'lineHeight', true);

  var widthRow = buildRangeRow(
      'reader-column-width', 'Column width',
      'Maximum article column width (520 px to 920 px).',
      520, 920, 20, function(v) { return v + ' px'; }, 'columnWidthPx', false);

  var ttsRow = buildRangeRow(
      'reader-tts-rate', 'Read-aloud speed',
      'Local speech rate for Reader Mode (0.6x to 2.0x).',
      0.6, 2.0, 0.1, function(v) { return v.toFixed(1) + 'x'; },
      'ttsRate', true);

  box.append(card, fontRow, themeRow, sizeRow, lhRow, widthRow, ttsRow);
}

function showReaderAppearance(r) {
  var box = el('reader-appearance-box');
  if (!box || !r) { return; }
  if (!box.firstChild) { buildReaderAppearance(box); }

  var disabled = !r.canChange;
  el('reader-appearance-badge').textContent = r.themeLabel || 'Auto';

  var fontSel = el('reader-font-family');
  fontSel.value = r.fontFamily || 'serif';
  fontSel.disabled = disabled;

  var themeSel = el('reader-theme');
  themeSel.value = r.theme || 'auto';
  themeSel.disabled = disabled;

  var sizePx = clampComfortInt(r.fontSizePx, 14, 32, 19);
  var sizeIn = el('reader-font-size');
  sizeIn.value = String(sizePx);
  sizeIn.disabled = disabled;
  el('reader-font-size-value').textContent = sizePx + ' px';

  var lh = clampFloatRange(r.lineHeight, 1.3, 2.2, 1.65);
  var lhIn = el('reader-line-height');
  lhIn.value = String(lh);
  lhIn.disabled = disabled;
  el('reader-line-height-value').textContent = lh.toFixed(2);

  var widthPx = clampComfortInt(r.columnWidthPx, 520, 920, 680);
  var widthIn = el('reader-column-width');
  widthIn.value = String(widthPx);
  widthIn.disabled = disabled;
  el('reader-column-width-value').textContent = widthPx + ' px';

  var tts = clampFloatRange(r.ttsRate, 0.6, 2.0, 1.0);
  var ttsIn = el('reader-tts-rate');
  ttsIn.value = String(tts);
  ttsIn.disabled = disabled;
  el('reader-tts-rate-value').textContent = tts.toFixed(1) + 'x';

  var resetBtn = el('reader-appearance-reset');
  resetBtn.disabled = disabled || !!r.isDefault;

  var status = el('reader-appearance-status');
  if (r.isOffTheRecord) {
    status.textContent = 'Read-only in a private window.';
  } else if (r.newerSchemaVersion) {
    status.textContent =
        'Saved by a newer version of Boring Browser (read-only).';
  } else {
    status.textContent = '';
  }
}

function showReaderAppearanceSaveResult(reply) {
  if (!reply) { return; }
  if (reply.state) { showReaderAppearance(reply.state); }
  var status = el('reader-appearance-status');
  if (status) {
    status.textContent = reply.ok ? 'Saved locally for Reader Mode.'
                                  : (reply.error || 'Could not save.');
  }
}

function buildShortcuts(box) {
  var card = document.createElement('div');
  card.id = 'shortcuts-card';
  card.className = 'comfort-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Boring Browser shortcuts';
  var badge = document.createElement('span');
  badge.id = 'shortcuts-count-badge';
  badge.className = 'state-value';
  badge.textContent = 'Default';
  head.append(title, badge);

  var actions = document.createElement('div');
  actions.className = 'comfort-actions';
  var status = document.createElement('p');
  status.id = 'shortcuts-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');
  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'shortcuts-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = t('protection.shortcuts_reset', 'Reset to defaults');
  resetBtn.addEventListener('click', function() {
    chrome.send('resetShortcuts', []);
    say('Resetting keyboard shortcuts to defaults.');
  });
  actions.append(status, resetBtn);

  var list = document.createElement('ul');
  list.id = 'shortcuts-list';
  list.className = 'shortcut-list';
  list.setAttribute('aria-label', 'Remappable keyboard shortcuts');

  card.append(head, actions, list);
  box.append(card);
}

function showShortcuts(data) {
  var box = el('shortcuts-box');
  if (!box || !data) { return; }
  if (!box.firstChild) { buildShortcuts(box); }

  var isOtr = !!data.is_off_the_record;
  var actions = data.actions || [];
  var customCount = 0;
  actions.forEach(function(item) {
    if (item && item.customized) { customCount++; }
  });

  el('shortcuts-count-badge').textContent = isOtr ? 'Read-only' :
      (customCount === 0 ? 'Default' :
       customCount === 1 ? '1 custom' : customCount + ' custom');

  var resetBtn = el('shortcuts-reset');
  resetBtn.disabled = isOtr || customCount === 0;

  var status = el('shortcuts-status');
  if (isOtr && !status.textContent) {
    status.className = 'shortcut-status';
    status.textContent =
        'Keyboard shortcuts cannot be changed in a private window.';
  }

  var list = el('shortcuts-list');
  list.textContent = '';
  actions.forEach(function(item) {
    if (!item || !item.action_id) { return; }
    var row = document.createElement('li');
    row.className = 'shortcut-row';

    var meta = document.createElement('div');
    meta.className = 'shortcut-meta';
    var name = document.createElement('strong');
    name.textContent = item.label || item.action_id;
    var sub = document.createElement('p');
    sub.className = 'shortcut-sub';
    var defText = item.default_chord ? ('Default: ' + item.default_chord)
                                     : 'Default: Unbound';
    sub.textContent = (item.category ? (item.category + ' | ') : '') + defText;
    meta.append(name, sub);

    var controls = document.createElement('div');
    controls.className = 'shortcut-controls';

    var input = document.createElement('input');
    input.type = 'text';
    input.id = 'shortcut-input-' + item.action_id;
    input.className = 'shortcut-input';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.value = item.current_chord || '';
    input.placeholder = item.default_chord || 'e.g. Alt+Shift+K';
    input.disabled = isOtr;
    input.setAttribute('aria-label', 'Shortcut for ' +
                       (item.label || item.action_id));

    var saveAction = function() {
      chrome.send('saveShortcut', [item.action_id, (input.value || '').trim()]);
    };
    input.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        saveAction();
      }
    });

    var saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.id = 'shortcut-save-' + item.action_id;
    saveBtn.className = 'secondary';
    saveBtn.textContent = t('protection.shortcuts_save', 'Save');
    saveBtn.disabled = isOtr;
    saveBtn.addEventListener('click', saveAction);

    controls.append(input, saveBtn);

    if (item.customized) {
      var clearBtn = document.createElement('button');
      clearBtn.type = 'button';
      clearBtn.id = 'shortcut-clear-' + item.action_id;
      clearBtn.className = 'text-button app-remove';
      clearBtn.textContent = 'Default';
      clearBtn.disabled = isOtr;
      clearBtn.addEventListener('click', function() {
        chrome.send('saveShortcut', [item.action_id, '']);
      });
      controls.append(clearBtn);
    }

    row.append(meta, controls);
    list.append(row);
  });
}

function showShortcutSaveResult(reply) {
  if (!reply) { return; }
  if (reply.state) { showShortcuts(reply.state); }
  var status = el('shortcuts-status');
  if (!status) { return; }
  if (reply.ok) {
    status.className = 'shortcut-status';
    status.textContent =
        'Shortcut saved and applied immediately to open windows.';
    say('Keyboard shortcut saved.');
  } else {
    status.className = 'shortcut-status warn';
    status.textContent = reply.error || 'Shortcut could not be saved.';
    say(status.textContent);
  }
}

// WebRTC policy selector, Encrypted DNS (DoH) + ECH status with captive-portal
// Wi-Fi tip, Per-site Fingerprint Shield allowlist, and Local Network Access
// (LAN / router) allowlist. Each container is built once and updated in place,
// and guarded if absent so minimal test harnesses stay unaffected.
function buildWebRtcPolicy(box) {
  var fieldset = document.createElement('fieldset');
  fieldset.className = 'choice';
  fieldset.id = 'webrtc-policy-choice';
  var legend = document.createElement('legend');
  legend.textContent = 'WebRTC call privacy mode';
  fieldset.append(legend);

  var options = [
    {
      id: 'webrtc-policy-default',
      value: 'default_public_interface_only',
      title: 'Recommended (Calls compatible)',
      sub: 'Hides local network IP addresses while keeping Google Meet, Zoom, ' +
          'Microsoft Teams, and Discord calls working.',
      sayText: 'WebRTC set to Recommended (calls compatible).',
    },
    {
      id: 'webrtc-policy-strict',
      value: 'disable_non_proxied_udp',
      title: 'Strict (Proxy-only)',
      sub: 'Blocks non-proxied UDP routes and hides local IP addresses. Some ' +
          'calls may need a relay or fail behind strict networks.',
      sayText: 'WebRTC set to Strict (proxy-only).',
    },
  ];
  options.forEach(function(opt) {
    var row = document.createElement('label');
    row.className = 'choice-option';
    var radio = document.createElement('input');
    radio.type = 'radio';
    radio.name = 'webrtc-policy';
    radio.id = opt.id;
    radio.value = opt.value;
    radio.addEventListener('change', function(e) {
      if (e.target.checked) {
        chrome.send('setWebRtcPolicy', [opt.value]);
        say(opt.sayText);
      }
    });
    var text = document.createElement('span');
    var title = document.createElement('span');
    title.className = 'choice-option-title';
    title.textContent = opt.title;
    var sub = document.createElement('span');
    sub.className = 'choice-option-sub';
    sub.textContent = opt.sub;
    text.append(title, sub);
    row.append(radio, text);
    fieldset.append(row);
  });

  var note = document.createElement('p');
  note.id = 'webrtc-policy-note';
  note.className = 'privacy-meta';
  fieldset.append(note);
  box.append(fieldset);
}

function showWebRtcPolicy(pc) {
  var box = el('webrtc-policy-box');
  if (!box) { return; }
  if (!box.firstChild) { buildWebRtcPolicy(box); }
  var policy = pc.webrtcPolicy || 'default_public_interface_only';
  var strict = policy === 'disable_non_proxied_udp';
  var hidden = strict || policy === 'default_public_interface_only';
  el('webrtc-policy-default').checked = !strict && hidden;
  el('webrtc-policy-strict').checked = strict;
  el('webrtc-policy-choice').disabled = !!pc.webrtcManaged || !pc.webrtcCanChange;
  el('webrtc-policy-note').textContent = pc.webrtcManaged ?
      'Set by your organisation.' :
      (!hidden ? 'Currently set to a custom Chromium WebRTC policy.' : '');
}

var DEFAULT_DOH_PRESETS = [
  {id: 'quad9', label: 'Quad9 Filtered (Default)'},
  {id: 'cloudflare', label: 'Cloudflare (1.1.1.1)'},
  {id: 'mullvad', label: 'Mullvad DNS'},
];

function populateDohProviderSelect(select, presets) {
  if (!select) { return; }
  var list = (Array.isArray(presets) && presets.length) ? presets :
      DEFAULT_DOH_PRESETS;
  var sig = list.map(function(p) { return p.id + ':' + p.label; }).join('|');
  if (select.dataset.sig === sig) { return; }
  select.dataset.sig = sig;
  select.textContent = '';
  list.forEach(function(p) {
    var opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = p.isDefault && p.label.indexOf('Default') === -1 ?
        (p.label + ' (Default)') : p.label;
    select.append(opt);
  });
  var customOpt = document.createElement('option');
  customOpt.value = 'custom';
  customOpt.textContent = 'NextDNS / Custom HTTPS template';
  select.append(customOpt);
}

var dohSyncPending = false;

function dohRestoreProviderName(pc, resolvedId) {
  if (resolvedId === 'quad9' || (pc && pc.dohIsQuad9)) {
    return 'Quad9';
  }
  if (resolvedId === 'cloudflare') {
    return 'Cloudflare';
  }
  if (resolvedId === 'mullvad') {
    return 'Mullvad';
  }
  if (resolvedId === 'custom') {
    return 'Custom';
  }
  return '';
}

function showDohProviderStatus(text, ok) {
  if (!ok) {
    dohSyncPending = false;
  }
  var status = el('doh-provider-status');
  if (!status) { return; }
  status.className = ok ? 'privacy-meta' : 'privacy-error';
  status.textContent = text || '';
}

function buildDohEch(box) {
  var card = document.createElement('div');
  card.id = 'doh-ech-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Encrypted DNS (DoH) and Encrypted Client Hello (ECH)';
  var badge = document.createElement('span');
  badge.id = 'doh-ech-badge';
  badge.className = 'state-value';
  badge.textContent = 'Quad9 secure';
  head.append(title, badge);

  var server = document.createElement('p');
  server.id = 'doh-ech-server';
  server.className = 'privacy-meta';
  var echLine = document.createElement('p');
  echLine.id = 'doh-ech-status';
  echLine.className = 'privacy-meta';
  var echDetail = document.createElement('p');
  echDetail.id = 'doh-ech-detail';
  echDetail.className = 'privacy-meta';

  var picker = document.createElement('div');
  picker.id = 'doh-provider-picker';
  picker.className = 'doh-picker';

  var selectLabel = document.createElement('label');
  selectLabel.htmlFor = 'doh-provider-select';
  selectLabel.textContent = 'Secure DNS provider';

  var select = document.createElement('select');
  select.id = 'doh-provider-select';
  select.className = 'privacy-select';
  select.setAttribute('aria-label', 'Secure DNS provider');
  populateDohProviderSelect(select, DEFAULT_DOH_PRESETS);

  var customRow = document.createElement('div');
  customRow.id = 'doh-custom-row';
  customRow.className = 'privacy-input-row';
  customRow.hidden = true;

  var customInput = document.createElement('input');
  customInput.type = 'text';
  customInput.id = 'doh-custom-input';
  customInput.className = 'privacy-input';
  customInput.autocomplete = 'off';
  customInput.spellcheck = false;
  customInput.placeholder = 'Enter HTTPS DoH template (RFC 6570)';
  customInput.setAttribute('aria-label', 'Custom Secure DNS HTTPS template');
  customRow.append(customInput);

  var submitProvider = function() {
    if (select.disabled) { return; }
    var chosen = select.value || 'quad9';
    if (chosen === 'custom') {
      var raw = (customInput.value || '').trim();
      if (!raw || raw.toLowerCase().indexOf('https://') !== 0) {
        showDohProviderStatus(
            'Enter a valid https:// DNS-over-HTTPS template.', false);
        customInput.focus();
        return;
      }
      showDohProviderStatus('', true);
      dohSyncPending = true;
      chrome.send('setDohProvider', ['custom', raw]);
      say('Updating custom Secure DNS provider.');
      return;
    }
    showDohProviderStatus('', true);
    dohSyncPending = true;
    chrome.send('setDohProvider', [chosen, '']);
    say('Updating Secure DNS provider.');
  };

  select.addEventListener('change', function() {
    customRow.hidden = select.value !== 'custom';
    showDohProviderStatus('', true);
    if (select.value === 'custom') {
      customInput.focus();
    }
  });
  customInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitProvider();
    }
  });

  var pickerActions = document.createElement('div');
  pickerActions.className = 'captive-actions';
  var applyBtn = document.createElement('button');
  applyBtn.type = 'button';
  applyBtn.id = 'doh-provider-apply';
  applyBtn.className = 'secondary';
  applyBtn.textContent = 'Apply provider';
  applyBtn.addEventListener('click', submitProvider);

  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'doh-provider-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = 'Reset to default';
  resetBtn.addEventListener('click', function() {
    if (resetBtn.disabled) { return; }
    showDohProviderStatus('', true);
    dohSyncPending = true;
    chrome.send('resetDohProvider', []);
    say('Resetting Secure DNS to default.');
  });
  pickerActions.append(applyBtn, resetBtn);

  var pickerNote = document.createElement('p');
  pickerNote.id = 'doh-provider-note';
  pickerNote.className = 'privacy-meta';

  var pickerStatus = document.createElement('p');
  pickerStatus.id = 'doh-provider-status';
  pickerStatus.className = 'privacy-error';
  pickerStatus.setAttribute('role', 'status');

  picker.append(selectLabel, select, customRow, pickerActions, pickerNote,
                pickerStatus);

  var tip = document.createElement('div');
  tip.id = 'doh-captive-tip';
  tip.className = 'captive-tip';
  var tipText = document.createElement('p');
  tipText.id = 'doh-captive-text';
  tipText.textContent =
      'Hotel, airport, or cafe Wi-Fi login page not loading, or on a ' +
      'corporate split-DNS network? Secure DNS can block captive-portal ' +
      'sign-in screens. Pause Secure DNS briefly to sign in, then restore ' +
      'it. All other shields stay on.';
  var actions = document.createElement('div');
  actions.className = 'captive-actions';
  var toggleDns = document.createElement('button');
  toggleDns.type = 'button';
  toggleDns.id = 'doh-captive-toggle-dns';
  toggleDns.className = 'secondary';
  toggleDns.addEventListener('click', function() {
    var nextOn = toggleDns.dataset.nextOn === 'true';
    var providerName = toggleDns.dataset.providerName || '';
    chrome.send('setConnection', ['secure_dns', nextOn]);
    say(nextOn ?
        (providerName ? ('Restoring ' + providerName + ' Secure DNS.') :
                        'Restoring Secure DNS.') :
        'Secure DNS paused for Wi-Fi sign-in.');
  });
  var settingsLink = appLink('chrome://settings/security',
                             'Change DNS in Settings');
  var hideBtn = document.createElement('button');
  hideBtn.type = 'button';
  hideBtn.id = 'doh-captive-hide';
  hideBtn.className = 'text-button app-remove';
  hideBtn.textContent = 'Hide tip';
  hideBtn.addEventListener('click', function() {
    chrome.send('setDohCaptivePortalBanner', [false]);
    say('Wi-Fi sign-in tip hidden.');
  });
  actions.append(toggleDns, settingsLink, hideBtn);
  tip.append(tipText, actions);

  var showWrap = document.createElement('div');
  showWrap.id = 'doh-captive-show-wrap';
  showWrap.className = 'captive-actions';
  showWrap.hidden = true;
  var showBtn = document.createElement('button');
  showBtn.type = 'button';
  showBtn.id = 'doh-captive-show';
  showBtn.className = 'text-button app-remove';
  showBtn.textContent = 'Show captive-portal Wi-Fi tip';
  showBtn.addEventListener('click', function() {
    chrome.send('setDohCaptivePortalBanner', [true]);
    say('Wi-Fi sign-in tip shown.');
  });
  showWrap.append(showBtn);

  card.append(head, server, echLine, echDetail, picker, tip, showWrap);
  box.append(card);
}

function showDohEch(pc) {
  var box = el('doh-ech-box');
  if (!box) { return; }
  if (!box.firstChild) { buildDohEch(box); }

  var dohOff = !pc.dohMode || pc.dohMode === 'off';
  var badge = el('doh-ech-badge');
  badge.className = 'state-value' + (dohOff ? ' warn' : '');
  badge.textContent = pc.dohProviderLabel || (dohOff ? 'Off' : 'Secure');

  el('doh-ech-server').textContent = dohOff ?
      'Resolver: System DNS (unencrypted). Turn Secure DNS back on once signed in.' :
      (pc.dohServer ? 'Resolver: ' + pc.dohServer : 'Resolver: Automatic');

  el('doh-ech-status').textContent =
      'Encrypted Client Hello (ECH): ' +
      (pc.echStatusLabel || (pc.echActive ? 'Active (Opportunistic)' :
                                            'Limited (Secure DNS off)'));
  el('doh-ech-detail').textContent = pc.echActive ?
      'Encrypts the site name during TLS handshakes when a site publishes ' +
      'ECH keys over HTTPS DNS records.' :
      'Turn Secure DNS on so HTTPS DNS records can fetch ECH keys privately.';

  var select = el('doh-provider-select');
  var customRow = el('doh-custom-row');
  var customInput = el('doh-custom-input');
  var applyBtn = el('doh-provider-apply');
  var resetBtn = el('doh-provider-reset');
  var note = el('doh-provider-note');
  if (select) {
    populateDohProviderSelect(select, pc.dohPresets);
    var resolvedId = pc.dohProviderId || '';
    if (!resolvedId) {
      if (pc.dohIsQuad9) { resolvedId = 'quad9'; }
      else if (pc.dohServer === 'cloudflare-dns.com') { resolvedId = 'cloudflare'; }
      else if (pc.dohServer === 'dns.mullvad.net') { resolvedId = 'mullvad'; }
      else if (pc.dohServer) { resolvedId = 'custom'; }
      else { resolvedId = 'quad9'; }
    }
    var managed = !!(pc.dohManaged || pc.dohModeManaged || pc.dohTemplatesManaged);
    var isOtr = !!pc.dohIsOffTheRecord;
    var canChange = !!pc.dohCanChange && !managed && !isOtr;

    if (dohSyncPending ||
        (document.activeElement !== select &&
         document.activeElement !== customInput)) {
      dohSyncPending = false;
      select.value = resolvedId;
      if (customRow) { customRow.hidden = resolvedId !== 'custom'; }
      if (customInput) {
        if (resolvedId === 'custom' && typeof pc.dohTemplate === 'string') {
          customInput.value = pc.dohTemplate;
        } else if (document.activeElement === customInput &&
                   typeof customInput.blur === 'function') {
          customInput.blur();
        }
      }
    }
    select.disabled = !canChange;
    if (customInput) { customInput.disabled = !canChange; }
    if (applyBtn) { applyBtn.disabled = !canChange; }
    if (resetBtn) {
      resetBtn.disabled = !canChange || (resolvedId === 'quad9' && !dohOff);
    }
    if (note) {
      if (managed) {
        note.textContent =
            'Managed by your organization policy. Secure DNS provider cannot be changed here.';
      } else if (isOtr) {
        note.textContent = 'Change Secure DNS provider in a normal window.';
      } else if (!dohOff && resolvedId !== 'quad9') {
        note.textContent =
            'Note: Built-in DNS malware and phishing filtering only runs on Quad9 Filtered.';
      } else {
        note.textContent = '';
      }
    }
  }

  var showTip = pc.dohCaptivePortalBanner !== false;
  el('doh-captive-tip').hidden = !showTip;
  el('doh-captive-show-wrap').hidden = showTip;

  var toggleBtn = el('doh-captive-toggle-dns');
  var restoreProvider = dohRestoreProviderName(pc, resolvedId);
  toggleBtn.hidden = !pc.dohCanChange;
  toggleBtn.disabled = !pc.dohCanChange;
  toggleBtn.dataset.nextOn = dohOff ? 'true' : 'false';
  toggleBtn.dataset.providerName = restoreProvider;
  toggleBtn.textContent = dohOff ?
      (restoreProvider ? ('Restore ' + restoreProvider + ' Secure DNS') :
                         'Restore Secure DNS') :
      'Pause Secure DNS for Wi-Fi sign-in';
}

function buildAllowlistBox(box, cfg) {
  var card = document.createElement('div');
  card.id = cfg.prefix + '-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = cfg.title;
  var count = document.createElement('span');
  count.id = cfg.prefix + '-count';
  count.className = 'state-value';
  count.textContent = 'None';
  head.append(title, count);

  var desc = document.createElement('p');
  desc.id = cfg.prefix + '-desc';
  desc.className = 'privacy-meta';
  desc.textContent = cfg.desc;

  var row = document.createElement('div');
  row.className = 'privacy-input-row';
  var input = document.createElement('input');
  input.type = 'text';
  input.id = cfg.prefix + '-input';
  input.className = 'privacy-input';
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.placeholder = cfg.placeholder;
  input.setAttribute('aria-label', cfg.title);
  input.setAttribute('aria-describedby', cfg.prefix + '-desc');

  var submit = function() {
    var raw = (input.value || '').trim();
    if (!raw) {
      el(cfg.prefix + '-status').textContent = cfg.emptyMsg;
      input.focus();
      return;
    }
    el(cfg.prefix + '-status').textContent = '';
    chrome.send(cfg.addMessage, [raw]);
  };
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submit();
    }
  });

  var addBtn = document.createElement('button');
  addBtn.type = 'button';
  addBtn.id = cfg.prefix + '-add';
  addBtn.className = 'secondary';
  addBtn.textContent = cfg.buttonLabel;
  addBtn.addEventListener('click', submit);
  row.append(input, addBtn);

  var status = document.createElement('p');
  status.id = cfg.prefix + '-status';
  status.className = 'privacy-error';
  status.setAttribute('role', 'status');

  var list = document.createElement('ul');
  list.id = cfg.prefix + '-list';
  list.className = 'site-list';
  list.setAttribute('aria-label', cfg.title);

  card.append(head, desc, row, status, list);
  box.append(card);
}

function renderAllowlistEntries(prefix, entries, removeMessage, removeSayFn,
                                readOnly) {
  var list = el(prefix + '-list');
  var count = el(prefix + '-count');
  if (!list || !count) { return; }
  list.textContent = '';
  count.textContent = entries.length === 0 ? 'None' :
      entries.length === 1 ? '1 site' : entries.length + ' sites';
  entries.forEach(function(host) {
    var item = document.createElement('li');
    var name = document.createElement('span');
    name.textContent = host;
    var remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'secondary';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', 'Remove ' + host);
    remove.dataset.host = host;
    remove.disabled = !!readOnly;
    remove.addEventListener('click', function() {
      if (readOnly) { return; }
      chrome.send(removeMessage, [host]);
      say(removeSayFn(host));
    });
    item.append(name, remove);
    list.append(item);
  });
}

function showFingerprintAllowlistStatus(text, clearInput) {
  var status = el('fp-allowlist-status');
  if (status) { status.textContent = text || ''; }
  var input = el('fp-allowlist-input');
  if (clearInput && input) { input.value = ''; }
}

function showLnaAllowlistStatus(text, clearInput) {
  var status = el('lna-allowlist-status');
  if (status) { status.textContent = text || ''; }
  var input = el('lna-allowlist-input');
  if (clearInput && input) { input.value = ''; }
}

function showPrivacyControls(pc) {
  if (!pc) { return; }
  showWebRtcPolicy(pc);
  showDohEch(pc);

  var fpBox = el('fingerprint-allowlist-box');
  if (fpBox) {
    if (!fpBox.firstChild) {
      buildAllowlistBox(fpBox, {
        prefix: 'fp-allowlist',
        title: 'Fingerprint shield site exceptions',
        desc: 'Pause fingerprint noise on specific sites if a CAPTCHA, ' +
            'canvas app, or audio tool breaks, while keeping fingerprint ' +
            'protection on everywhere else. Reload open tabs to apply.',
        placeholder: 'example.com',
        buttonLabel: 'Add site',
        addMessage: 'addFingerprintAllowlist',
        emptyMsg: 'Enter a valid site name, such as example.com.',
      });
    }
    var fpManaged = !!pc.fingerprintManaged;
    var fpOtr = !!pc.isOffTheRecord;
    var fpReadOnly = fpManaged || fpOtr || pc.fingerprintCanChange === false;
    var fpInput = el('fp-allowlist-input');
    var fpAdd = el('fp-allowlist-add');
    if (fpInput) { fpInput.disabled = fpReadOnly; }
    if (fpAdd) { fpAdd.disabled = fpReadOnly; }
    var fpStatus = el('fp-allowlist-status');
    if (fpStatus) {
      if (fpManaged) {
        fpStatus.textContent =
            'Fingerprint protection is managed by your organization.';
      } else if (fpOtr) {
        fpStatus.textContent =
            'Site exceptions cannot be changed in a private window.';
      } else if (fpStatus.textContent ===
                 'Fingerprint protection is managed by your organization.' ||
                 fpStatus.textContent ===
                 'Site exceptions cannot be changed in a private window.') {
        fpStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'fp-allowlist', pc.fingerprintAllowlist || [],
        'removeFingerprintAllowlist',
        function(host) { return 'Fingerprint protection restored for ' + host + '.'; },
        fpReadOnly);
  }

  var lnaBox = el('lna-allowlist-box');
  if (lnaBox) {
    if (!lnaBox.firstChild) {
      buildAllowlistBox(lnaBox, {
        prefix: 'lna-allowlist',
        title: 'Local network access (LAN and router) exceptions',
        desc: 'Allow trusted local hostnames or private IP addresses ' +
            '(such as 192.168.1.1, localhost, or nas.local) to bypass ' +
            'local network access blocking.',
        placeholder: '192.168.1.1 or nas.local',
        buttonLabel: 'Add exception',
        addMessage: 'addLnaAllowlist',
        emptyMsg: 'Enter a valid hostname or local IP, such as 192.168.1.1 or nas.local.',
      });
    }
    var lnaReadOnly = !!pc.isOffTheRecord || pc.lnaCanChange === false;
    var lnaInput = el('lna-allowlist-input');
    var lnaAdd = el('lna-allowlist-add');
    if (lnaInput) { lnaInput.disabled = lnaReadOnly; }
    if (lnaAdd) { lnaAdd.disabled = lnaReadOnly; }
    var lnaStatus = el('lna-allowlist-status');
    if (lnaStatus) {
      if (lnaReadOnly) {
        lnaStatus.textContent =
            'Site exceptions cannot be changed in a private window.';
      } else if (lnaStatus.textContent ===
                 'Site exceptions cannot be changed in a private window.') {
        lnaStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'lna-allowlist', pc.lnaAllowlist || [],
        'removeLnaAllowlist',
        function(host) { return 'Removed local network exception for ' + host + '.'; },
        lnaReadOnly);
  }
}

function showScriptletStatus(st) {
  if (!st) { return; }
  var toggle = el('scriptlet-updates');
  if (toggle) {
    toggle.checked = !!st.enabled;
    toggle.disabled = !st.available || !!st.managed || !!st.isOffTheRecord;
  }
  var badge = el('scriptlet-state');
  var desc = el('scriptlet-desc');
  if (!badge || !desc) { return; }

  var tagText = st.activeTag ? ('uBlock Origin ' + st.activeTag) :
      'Built-in scriptlets';
  var verText = st.activeVersion > 0 ? (' (version ' + st.activeVersion + ')') : '';
  if (!st.available) {
    badge.className = 'state-value loading';
    badge.textContent = 'Shipped';
    desc.textContent = tagText + verText +
        '. Updates arrive when you install a newer browser version.';
    return;
  }
  if (st.usingHotUpdate) {
    badge.className = 'state-value';
    badge.textContent = 'Updated';
    desc.textContent = tagText + verText +
        ', signed hot-update active.';
  } else {
    badge.className = 'state-value' + (st.enabled ? '' : ' loading');
    badge.textContent = st.enabled ? 'Shipped' : 'Off';
    desc.textContent = tagText + verText + ', shipped with this browser.' +
        (st.enabled ? '' : ' Automatic scriptlet updates are turned off.');
  }
  if (st.outcome === 'signature' || st.outcome === 'content' ||
      st.outcome === 'manifest') {
    badge.className = 'state-value warn';
    desc.textContent += ' Last check was refused (' + st.outcome + ').';
  }
}

function showEphemeralSiteStatus(text, clearInput) {
  var status = el('ephemeral-sites-status');
  if (status) { status.textContent = text || ''; }
  var input = el('ephemeral-sites-input');
  if (clearInput && input) { input.value = ''; }
}

function showEphemeralKeepSiteStatus(text, clearInput) {
  var status = el('ephemeral-keep-sites-status');
  if (status) { status.textContent = text || ''; }
  var input = el('ephemeral-keep-sites-input');
  if (clearInput && input) { input.value = ''; }
}

function showEphemeralStorage(ep) {
  if (!ep) { return; }
  var epOtr = !!ep.isOffTheRecord;
  var epManaged = !!ep.globalManaged;
  var keepLocked = epOtr || epManaged || !!ep.keepSitesManaged;
  var toggle = el('ephemeral-global');
  if (toggle) {
    toggle.checked = !!ep.globalEnabled;
    toggle.disabled = epOtr || epManaged;
  }

  var forgetBox = el('ephemeral-sites-box');
  if (forgetBox) {
    if (!forgetBox.firstChild) {
      buildAllowlistBox(forgetBox, {
        prefix: 'ephemeral-sites',
        title: 'Forget these sites when closed',
        desc: 'Clear cookies, site storage, and cache 5 seconds after the ' +
            'last tab for these sites closes, even when Forget sites when ' +
            'closed is off.',
        placeholder: 'example.com',
        buttonLabel: 'Add site',
        addMessage: 'addEphemeralSite',
        emptyMsg: 'Enter a public website domain, such as example.com.',
      });
    }
    var forgetInput = el('ephemeral-sites-input');
    var forgetAdd = el('ephemeral-sites-add');
    if (forgetInput) { forgetInput.disabled = epOtr; }
    if (forgetAdd) { forgetAdd.disabled = epOtr; }
    var forgetStatus = el('ephemeral-sites-status');
    if (forgetStatus) {
      if (epOtr) {
        forgetStatus.textContent =
            'Site storage rules cannot be changed in a private window.';
      } else if (forgetStatus.textContent ===
                 'Site storage rules cannot be changed in a private window.') {
        forgetStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'ephemeral-sites', ep.ephemeralSites || [],
        'removeEphemeralSite',
        function(host) { return 'Stopped forgetting ' + host + ' on close.'; },
        epOtr);
  }

  var keepBox = el('ephemeral-keep-sites-box');
  if (keepBox) {
    if (!keepBox.firstChild) {
      buildAllowlistBox(keepBox, {
        prefix: 'ephemeral-keep-sites',
        title: 'Keep these sites signed in',
        desc: 'Never clear cookies or storage on close for these sites, ' +
            'even when Forget sites when closed is turned on.',
        placeholder: 'example.com',
        buttonLabel: 'Add site',
        addMessage: 'addEphemeralKeepSite',
        emptyMsg: 'Enter a public website domain, such as example.com.',
      });
    }
    var keepInput = el('ephemeral-keep-sites-input');
    var keepAdd = el('ephemeral-keep-sites-add');
    if (keepInput) { keepInput.disabled = keepLocked; }
    if (keepAdd) { keepAdd.disabled = keepLocked; }
    var keepStatus = el('ephemeral-keep-sites-status');
    if (keepStatus) {
      if (epManaged) {
        keepStatus.textContent =
            'Forget sites when closed is managed by your organization policy.';
      } else if (epOtr) {
        keepStatus.textContent =
            'Site storage rules cannot be changed in a private window.';
      } else if (keepStatus.textContent ===
                 'Forget sites when closed is managed by your organization policy.' ||
                 keepStatus.textContent ===
                 'Site storage rules cannot be changed in a private window.') {
        keepStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'ephemeral-keep-sites', ep.keepSites || [],
        'removeEphemeralKeepSite',
        function(host) { return 'Removed ' + host + ' from Keep signed in.'; },
        keepLocked);
  }
}

function buildFamilySafeMode(box) {
  var card = document.createElement('div');
  card.id = 'family-safe-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Extra Protection (Family Safe Mode)';
  var badge = document.createElement('span');
  badge.id = 'family-safe-badge';
  badge.className = 'state-value loading';
  badge.textContent = 'Off';
  head.append(title, badge);

  var desc = document.createElement('p');
  desc.id = 'family-safe-desc';
  desc.className = 'privacy-meta';
  desc.textContent =
      'One click turns on no-bypass scam warnings, screen takeover lock, ' +
      'remote access and clipboard/phone/fake-update/login scam guards, ' +
      'always HTTPS, sponsored ad hiding, and redirect skipping. Your ' +
      'previous settings are saved locally so you can revert cleanly.';

  var managedNote = document.createElement('p');
  managedNote.id = 'family-safe-managed-note';
  managedNote.className = 'health-note';
  managedNote.hidden = true;

  var otrNote = document.createElement('p');
  otrNote.id = 'family-safe-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var list = document.createElement('ul');
  list.id = 'family-safe-prefs-list';
  list.className = 'family-safe-list';
  list.setAttribute('aria-label', 'Extra Protection safeguards');

  var actions = document.createElement('div');
  actions.className = 'actions';

  var enableBtn = document.createElement('button');
  enableBtn.type = 'button';
  enableBtn.id = 'family-safe-enable';
  enableBtn.className = 'primary';
  enableBtn.textContent = 'Turn on Extra Protection';
  enableBtn.addEventListener('click', function() {
    var st = el('family-safe-status');
    if (st) { st.textContent = 'Applying Extra Protection...'; }
    chrome.send('enableFamilySafeMode');
  });

  var revertBtn = document.createElement('button');
  revertBtn.type = 'button';
  revertBtn.id = 'family-safe-revert';
  revertBtn.className = 'secondary';
  revertBtn.textContent = 'Revert to previous settings';
  revertBtn.hidden = true;
  revertBtn.addEventListener('click', function() {
    var st = el('family-safe-status');
    if (st) { st.textContent = 'Restoring previous settings...'; }
    chrome.send('revertFamilySafeMode');
  });

  actions.append(enableBtn, revertBtn);

  var status = document.createElement('p');
  status.id = 'family-safe-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  card.append(head, desc, managedNote, otrNote, list, actions, status);
  box.append(card);
}

function showFamilySafeMode(st) {
  var box = el('family-safe-mode-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildFamilySafeMode(box); }

  var badge = el('family-safe-badge');
  var managedNote = el('family-safe-managed-note');
  var otrNote = el('family-safe-otr-note');
  var list = el('family-safe-prefs-list');
  var enableBtn = el('family-safe-enable');
  var revertBtn = el('family-safe-revert');

  var isOtr = !!st.isOffTheRecord;
  var newer = !!st.newerSchemaVersion;
  var active = !!st.active;
  var drifted = !!st.drifted;
  var canChange = !!st.canChange && !isOtr && !newer;
  var managedCount = Number(st.managedPrefs) || 0;

  if (badge) {
    if (isOtr) {
      badge.className = 'state-value loading';
      badge.textContent = 'Read-only';
    } else if (active && drifted) {
      badge.className = 'state-value warn';
      badge.textContent = 'Active (modified)';
    } else if (active) {
      badge.className = 'state-value';
      badge.textContent = 'Active';
    } else {
      badge.className = 'state-value loading';
      badge.textContent = 'Off';
    }
  }

  if (managedNote) {
    if (managedCount > 0) {
      managedNote.hidden = false;
      managedNote.textContent =
          managedCount === 1 ?
              '1 setting is managed by your organization policy and will ' +
              'not be overridden.' :
              managedCount + ' settings are managed by your organization ' +
              'policy and will not be overridden.';
    } else {
      managedNote.hidden = true;
      managedNote.textContent = '';
    }
  }

  if (otrNote) {
    if (isOtr) {
      otrNote.hidden = false;
      otrNote.textContent =
          'Extra Protection is read-only in private windows. Open a normal ' +
          'window to enable or revert.';
    } else if (newer) {
      otrNote.hidden = false;
      otrNote.textContent =
          'Extra Protection snapshot was created by a newer version of ' +
          'Boring Browser and is read-only.';
    } else {
      otrNote.hidden = true;
      otrNote.textContent = '';
    }
  }

  if (list) {
    list.textContent = '';
    var prefs = Array.isArray(st.prefs) ? st.prefs : [];
    prefs.forEach(function(item) {
      var li = document.createElement('li');
      li.className = 'family-safe-row';
      var name = document.createElement('strong');
      name.textContent = item.label || item.prefName || '';
      var pill = document.createElement('span');
      if (item.managed) {
        pill.className = 'family-safe-pill managed';
        pill.textContent = item.currentValue ? 'Managed (On)' : 'Managed (Off)';
      } else if (item.hardened) {
        pill.className = 'family-safe-pill';
        pill.textContent = 'On';
      } else {
        pill.className = 'family-safe-pill off';
        pill.textContent = 'Off';
      }
      li.append(name, pill);
      list.append(li);
    });
  }

  if (enableBtn) {
    enableBtn.textContent = (active && drifted) ?
        'Re-apply Extra Protection' : 'Turn on Extra Protection';
    enableBtn.disabled = !canChange || (active && !drifted);
  }
  if (revertBtn) {
    revertBtn.hidden = !active;
    revertBtn.disabled = !st.canRevert || !canChange;
  }
}

function showFamilySafeModeResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showFamilySafeMode(reply.state);
  }
  var status = el('family-safe-status');
  if (!status) { return; }
  if (!reply.ok) {
    status.className = 'shortcut-status warn';
    status.textContent = reply.error || 'Could not update Extra Protection.';
    return;
  }
  status.className = 'shortcut-status';
  var skipped = Number(reply.skippedManagedPrefs) || 0;
  var managedSuffix = skipped > 0 ?
      ' (' + skipped + ' managed policy setting' + (skipped === 1 ? '' : 's') +
      ' left unchanged).' : '.';
  if (reply.action === 'revert') {
    status.textContent = 'Previous settings restored' + managedSuffix;
    say('Extra Protection reverted to previous settings.');
  } else {
    status.textContent = 'Extra Protection is active' + managedSuffix;
    say('Extra Protection is active.');
  }
}

var lastSafetyLogExport = null;

function buildSafetyLog(box) {
  var card = document.createElement('div');
  card.id = 'safety-log-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Local safety log';
  var count = document.createElement('span');
  count.id = 'safety-log-count';
  count.className = 'state-value loading';
  count.textContent = 'No events';
  head.append(title, count);

  var privacyNote = document.createElement('p');
  privacyNote.id = 'safety-log-privacy-note';
  privacyNote.className = 'privacy-meta';

  var otrNote = document.createElement('p');
  otrNote.id = 'safety-log-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var actions = document.createElement('div');
  actions.className = 'actions';

  var exportJsonBtn = document.createElement('button');
  exportJsonBtn.type = 'button';
  exportJsonBtn.id = 'safety-log-export-json';
  exportJsonBtn.className = 'secondary';
  exportJsonBtn.textContent = 'Export JSON';
  exportJsonBtn.addEventListener('click', function() {
    chrome.send('exportSafetyLog', ['json']);
  });

  var exportMdBtn = document.createElement('button');
  exportMdBtn.type = 'button';
  exportMdBtn.id = 'safety-log-export-md';
  exportMdBtn.className = 'secondary';
  exportMdBtn.textContent = 'Export Markdown';
  exportMdBtn.addEventListener('click', function() {
    chrome.send('exportSafetyLog', ['markdown']);
  });

  var clearBtn = document.createElement('button');
  clearBtn.type = 'button';
  clearBtn.id = 'safety-log-clear';
  clearBtn.className = 'secondary';
  clearBtn.textContent = 'Clear log';
  clearBtn.addEventListener('click', function() {
    chrome.send('clearSafetyLog');
  });

  actions.append(exportJsonBtn, exportMdBtn, clearBtn);

  var status = document.createElement('p');
  status.id = 'safety-log-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  var emptyNote = document.createElement('p');
  emptyNote.id = 'safety-log-empty';
  emptyNote.className = 'health-note';
  emptyNote.textContent = 'No blocked threats recorded yet.';

  var list = document.createElement('ul');
  list.id = 'safety-log-list';
  list.className = 'safety-log-list';
  list.setAttribute('aria-label', 'Recent blocked threats');

  var exportWrap = document.createElement('div');
  exportWrap.id = 'safety-log-export-wrap';
  exportWrap.hidden = true;

  var exportArea = document.createElement('textarea');
  exportArea.id = 'safety-log-export-text';
  exportArea.className = 'safety-log-export-area';
  exportArea.readOnly = true;
  exportArea.spellcheck = false;
  exportArea.setAttribute('aria-label', 'Sanitized safety log export');

  var exportActions = document.createElement('div');
  exportActions.className = 'actions';

  var copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.id = 'safety-log-copy';
  copyBtn.className = 'secondary';
  copyBtn.textContent = 'Copy report';
  copyBtn.addEventListener('click', function() {
    var area = el('safety-log-export-text');
    var text = area ? area.value : '';
    if (!text) { return; }
    if (typeof navigator !== 'undefined' && navigator.clipboard &&
        typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function() {
        var st = el('safety-log-status');
        if (st) {
          st.className = 'shortcut-status';
          st.textContent = 'Sanitized report copied to clipboard.';
        }
        say('Sanitized safety log copied.');
      }, function() {
        var st = el('safety-log-status');
        if (st) {
          st.className = 'shortcut-status warn';
          st.textContent = 'Select the report text above to copy manually.';
        }
      });
    } else {
      var st = el('safety-log-status');
      if (st) {
        st.className = 'shortcut-status';
        st.textContent = 'Report ready to copy.';
      }
    }
  });

  var downloadBtn = document.createElement('button');
  downloadBtn.type = 'button';
  downloadBtn.id = 'safety-log-download';
  downloadBtn.className = 'secondary';
  downloadBtn.textContent = 'Download file';
  downloadBtn.addEventListener('click', function() {
    if (!lastSafetyLogExport || !lastSafetyLogExport.content) { return; }
    if (typeof Blob !== 'function' || typeof URL === 'undefined' ||
        typeof URL.createObjectURL !== 'function') {
      return;
    }
    var blob = new Blob([lastSafetyLogExport.content], {
      type: lastSafetyLogExport.mimeType || 'text/plain;charset=utf-8',
    });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = lastSafetyLogExport.filename || 'boring-safety-log.json';
    a.click();
    if (typeof URL.revokeObjectURL === 'function') {
      if (typeof setTimeout === 'function') {
        setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
      } else {
        URL.revokeObjectURL(url);
      }
    }
    say('Safety log download started.');
  });

  exportActions.append(copyBtn, downloadBtn);
  exportWrap.append(exportArea, exportActions);

  card.append(head, privacyNote, otrNote, actions, status, emptyNote, list,
      exportWrap);
  box.append(card);
}

function showSafetyLog(st) {
  var box = el('safety-log-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildSafetyLog(box); }

  var isOtr = !!st.isOffTheRecord;
  var entries = Array.isArray(st.entries) ? st.entries : [];
  var count = el('safety-log-count');
  var privacyNote = el('safety-log-privacy-note');
  var otrNote = el('safety-log-otr-note');
  var exportJsonBtn = el('safety-log-export-json');
  var exportMdBtn = el('safety-log-export-md');
  var clearBtn = el('safety-log-clear');
  var emptyNote = el('safety-log-empty');
  var list = el('safety-log-list');

  if (count) {
    if (isOtr) {
      count.className = 'state-value loading';
      count.textContent = 'Private window';
    } else if (entries.length === 0) {
      count.className = 'state-value loading';
      count.textContent = 'No events';
    } else {
      count.className = 'state-value';
      count.textContent = entries.length === 1 ?
          '1 event' : entries.length + ' events';
    }
  }

  if (privacyNote) {
    privacyNote.textContent = st.privacyNote ||
        'Stores only sanitized hostnames, threat categories, actions, and ' +
        'UTC timestamps on this device.';
  }

  if (otrNote) {
    if (isOtr) {
      otrNote.hidden = false;
      otrNote.textContent =
          'Private windows never record or export safety log entries.';
    } else if (st.newerSchemaVersion) {
      otrNote.hidden = false;
      otrNote.textContent =
          'This safety log was written by a newer version of Boring Browser ' +
          'and is read-only.';
    } else {
      otrNote.hidden = true;
      otrNote.textContent = '';
    }
  }

  if (exportJsonBtn) { exportJsonBtn.disabled = isOtr || !st.canExport; }
  if (exportMdBtn) { exportMdBtn.disabled = isOtr || !st.canExport; }
  if (clearBtn) { clearBtn.disabled = isOtr || !st.canClear; }

  if (emptyNote) {
    emptyNote.hidden = isOtr || entries.length > 0;
  }

  if (list) {
    list.textContent = '';
    entries.forEach(function(item) {
      var li = document.createElement('li');
      li.className = 'safety-log-row';
      var main = document.createElement('div');
      main.className = 'safety-log-main';

      var cat = document.createElement('span');
      cat.className = 'safety-log-cat';
      cat.textContent = item.categoryLabel || item.category || '';

      var host = document.createElement('span');
      host.className = 'safety-log-host';
      host.textContent = item.originHost || '';

      var act = document.createElement('span');
      act.className = 'safety-log-action';
      act.textContent = item.action || '';

      main.append(cat, host, act);

      var ts = document.createElement('span');
      ts.className = 'safety-log-time';
      ts.textContent = item.timestampUtc || '';

      li.append(main, ts);
      list.append(li);
    });
  }
}

function showSafetyLogClearResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showSafetyLog(reply.state);
  }
  var wrap = el('safety-log-export-wrap');
  if (reply.ok && wrap) {
    wrap.hidden = true;
    lastSafetyLogExport = null;
  }
  var status = el('safety-log-status');
  if (!status) { return; }
  if (reply.ok) {
    status.className = 'shortcut-status';
    status.textContent = 'Local safety log cleared.';
    say('Local safety log cleared.');
  } else {
    status.className = 'shortcut-status warn';
    status.textContent = reply.error || 'Could not clear safety log.';
  }
}

function showSafetyLogExport(reply) {
  var box = el('safety-log-box');
  if (!box || !reply) { return; }
  if (!box.firstChild) { buildSafetyLog(box); }
  var status = el('safety-log-status');
  var wrap = el('safety-log-export-wrap');
  var area = el('safety-log-export-text');
  if (!reply.ok) {
    if (status) {
      status.className = 'shortcut-status warn';
      status.textContent = reply.error || 'Could not export safety log.';
    }
    return;
  }
  lastSafetyLogExport = reply;
  if (area) { area.value = reply.content || ''; }
  if (wrap) { wrap.hidden = false; }
  if (status) {
    status.className = 'shortcut-status';
    status.textContent = 'Sanitized ' +
        (reply.format === 'markdown' ? 'Markdown' : 'JSON') +
        ' report ready (' + (reply.entryCount || 0) + ' events).';
  }
  say('Sanitized safety log exported.');
}

function renderQrModulesSvg(container, size, bits) {
  if (!container) { return; }
  container.textContent = '';
  if (!size || typeof bits !== 'string' || bits.length !== size * size) {
    return;
  }
  var ns = 'http://www.w3.org/2000/svg';
  var px = 4;
  var qz = 4;
  var total = (size + 2 * qz) * px;
  var svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 ' + total + ' ' + total);
  svg.setAttribute('width', String(total));
  svg.setAttribute('height', String(total));
  svg.setAttribute('shape-rendering', 'crispEdges');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Offline device pairing QR code');
  var bg = document.createElementNS(ns, 'rect');
  bg.setAttribute('x', '0');
  bg.setAttribute('y', '0');
  bg.setAttribute('width', String(total));
  bg.setAttribute('height', String(total));
  bg.setAttribute('fill', '#ffffff');
  svg.appendChild(bg);
  for (var r = 0; r < size; r++) {
    var c = 0;
    while (c < size) {
      if (bits.charAt(r * size + c) !== '1') { c++; continue; }
      var start = c;
      while (c < size && bits.charAt(r * size + c) === '1') { c++; }
      var rect = document.createElementNS(ns, 'rect');
      rect.setAttribute('x', String((start + qz) * px));
      rect.setAttribute('y', String((r + qz) * px));
      rect.setAttribute('width', String((c - start) * px));
      rect.setAttribute('height', String(px));
      rect.setAttribute('fill', '#000000');
      svg.appendChild(rect);
    }
  }
  container.appendChild(svg);
}

var lastPermissionsAuditState = null;
var permissionsAuditFilter = 'all';

function buildPermissionsAudit(box) {
  var card = document.createElement('div');
  card.id = 'permissions-audit-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Granted site permissions';
  var badge = document.createElement('span');
  badge.id = 'permissions-audit-badge';
  badge.className = 'state-value loading';
  badge.textContent = '0 grants';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'permissions-audit-summary';
  summary.className = 'privacy-meta';

  var otrNote = document.createElement('p');
  otrNote.id = 'permissions-audit-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var filters = document.createElement('div');
  filters.className = 'perm-audit-filters';
  var filterSpecs = [
    ['all', 'permissions-filter-all', 'All grants'],
    ['high', 'permissions-filter-high', 'High risk'],
    ['stale', 'permissions-filter-stale', 'Stale (>60d)'],
  ];
  filterSpecs.forEach(function(spec) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = spec[1];
    btn.className = 'perm-filter-btn';
    btn.dataset.filter = spec[0];
    btn.setAttribute('aria-pressed', spec[0] === 'all' ? 'true' : 'false');
    btn.textContent = spec[2];
    btn.addEventListener('click', function() {
      permissionsAuditFilter = spec[0];
      if (lastPermissionsAuditState) {
        renderPermissionsAudit(lastPermissionsAuditState);
      }
    });
    filters.append(btn);
  });

  var actions = document.createElement('div');
  actions.className = 'actions';

  var revokeStaleBtn = document.createElement('button');
  revokeStaleBtn.type = 'button';
  revokeStaleBtn.id = 'permissions-revoke-stale';
  revokeStaleBtn.className = 'secondary';
  revokeStaleBtn.textContent = 'Revoke all stale (>60d)';
  revokeStaleBtn.addEventListener('click', function() {
    if (revokeStaleBtn.disabled) { return; }
    chrome.send('boringBulkRevokePermissions', ['stale', '']);
    say('Revoking stale site permissions.');
  });

  var revokeHighBtn = document.createElement('button');
  revokeHighBtn.type = 'button';
  revokeHighBtn.id = 'permissions-revoke-high';
  revokeHighBtn.className = 'secondary';
  revokeHighBtn.textContent = 'Revoke all high-risk';
  revokeHighBtn.addEventListener('click', function() {
    if (revokeHighBtn.disabled) { return; }
    chrome.send('boringBulkRevokePermissions', ['high_risk', '']);
    say('Revoking high-risk site permissions.');
  });

  var refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.id = 'permissions-refresh';
  refreshBtn.className = 'secondary';
  refreshBtn.textContent = 'Refresh';
  refreshBtn.addEventListener('click', function() {
    chrome.send('boringGetPermissionsAudit', []);
  });
  actions.append(revokeStaleBtn, revokeHighBtn, refreshBtn);

  var status = document.createElement('p');
  status.id = 'permissions-audit-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  var emptyNote = document.createElement('p');
  emptyNote.id = 'permissions-audit-empty';
  emptyNote.className = 'privacy-meta';
  emptyNote.hidden = true;

  var list = document.createElement('ul');
  list.id = 'permissions-audit-list';
  list.className = 'perm-site-list';
  list.setAttribute('aria-label', 'Websites with granted permissions');

  card.append(head, summary, otrNote, filters, actions, status, emptyNote, list);
  box.append(card);
}

function renderPermissionsAudit(st) {
  var box = el('permissions-audit-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildPermissionsAudit(box); }

  var isOtr = !!st.isOffTheRecord;
  var totalGrants = Number(st.totalGrants) || 0;
  var totalSites = Number(st.totalSites) || 0;
  var highCount = Number(st.highRiskCount) || 0;
  var staleCount = Number(st.staleCount) || 0;
  var revocableStale = Number(st.revocableStaleCount) || 0;
  var revocableHigh = Number(st.revocableHighRiskCount) || 0;
  var policyCount = Number(st.policyManagedCount) || 0;
  var thresholdDays = Number(st.staleThresholdDays) || 60;

  var badge = el('permissions-audit-badge');
  if (badge) {
    badge.className = 'state-value' +
        (totalGrants === 0 ? ' loading' :
         (highCount > 0 || staleCount > 0) ? ' warn' : '');
    badge.textContent = totalGrants === 0 ? 'None' :
        (totalGrants === 1 ? '1 grant' : totalGrants + ' grants');
  }

  var summary = el('permissions-audit-summary');
  if (summary) {
    if (totalGrants === 0) {
      summary.textContent =
          'No websites currently hold persistent camera, microphone, ' +
          'location, notification, clipboard, hardware, or local network grants.';
    } else {
      var parts = [
        totalSites === 1 ? '1 site' : totalSites + ' sites',
        highCount + ' high-risk',
        staleCount + ' stale (>' + thresholdDays + 'd)',
      ];
      if (policyCount > 0) {
        parts.push(policyCount + ' managed by policy');
      }
      summary.textContent = parts.join(' | ');
    }
  }

  var otrNote = el('permissions-audit-otr-note');
  if (otrNote) {
    otrNote.hidden = !isOtr;
    otrNote.textContent = isOtr ?
        'Site permissions are read-only in private windows. Open a normal ' +
        'window to revoke site permissions.' : '';
  }

  ['all', 'high', 'stale'].forEach(function(mode) {
    var btn = el('permissions-filter-' + mode);
    if (btn) {
      btn.setAttribute('aria-pressed',
                       permissionsAuditFilter === mode ? 'true' : 'false');
    }
  });

  var revokeStaleBtn = el('permissions-revoke-stale');
  if (revokeStaleBtn) {
    revokeStaleBtn.disabled = isOtr || revocableStale === 0;
    revokeStaleBtn.textContent = revocableStale > 0 ?
        'Revoke all stale (>' + thresholdDays + 'd) (' + revocableStale + ')' :
        'Revoke all stale (>' + thresholdDays + 'd)';
  }

  var revokeHighBtn = el('permissions-revoke-high');
  if (revokeHighBtn) {
    revokeHighBtn.disabled = isOtr || revocableHigh === 0;
    revokeHighBtn.textContent = revocableHigh > 0 ?
        'Revoke all high-risk (' + revocableHigh + ')' :
        'Revoke all high-risk';
  }

  var list = el('permissions-audit-list');
  var emptyNote = el('permissions-audit-empty');
  if (!list) { return; }
  list.textContent = '';

  var sites = Array.isArray(st.sites) ? st.sites : [];
  var shownSites = 0;
  sites.forEach(function(site) {
    var grants = Array.isArray(site.grants) ? site.grants : [];
    var filteredGrants = grants.filter(function(g) {
      if (permissionsAuditFilter === 'high') { return g.riskTier === 'high'; }
      if (permissionsAuditFilter === 'stale') { return !!g.isStale; }
      return true;
    });
    if (filteredGrants.length === 0) { return; }
    shownSites++;

    var li = document.createElement('li');
    li.className = 'perm-site-item';

    var siteHead = document.createElement('div');
    siteHead.className = 'perm-site-head';

    var originSpan = document.createElement('span');
    originSpan.className = 'perm-site-origin';
    originSpan.textContent = site.displayOrigin || site.primaryPattern || '';

    var siteRevokeBtn = document.createElement('button');
    siteRevokeBtn.type = 'button';
    siteRevokeBtn.className = 'secondary';
    siteRevokeBtn.textContent = 'Revoke site';
    siteRevokeBtn.disabled = isOtr || !(Number(site.revocableCount) > 0);
    siteRevokeBtn.setAttribute(
        'aria-label', 'Revoke all revocable permissions for ' +
        (site.displayOrigin || site.primaryPattern || 'site'));
    siteRevokeBtn.addEventListener('click', function() {
      if (siteRevokeBtn.disabled) { return; }
      chrome.send('boringBulkRevokePermissions',
                  ['single_site', site.primaryPattern || site.displayOrigin || '']);
      say('Revoking site permissions.');
    });
    siteHead.append(originSpan, siteRevokeBtn);

    var grantList = document.createElement('ul');
    grantList.className = 'perm-grant-list';
    filteredGrants.forEach(function(grant) {
      var row = document.createElement('li');
      row.className = 'perm-grant-row';

      var meta = document.createElement('span');
      meta.className = 'perm-grant-meta';

      var name = document.createElement('strong');
      name.textContent = grant.typeLabel || grant.typeId || '';
      meta.append(name);

      var risk = document.createElement('span');
      var tier = grant.riskTier || 'low';
      risk.className = 'perm-badge perm-badge-' + tier;
      risk.textContent = grant.riskLabel || tier;
      meta.append(risk);

      if (grant.isStale) {
        var staleBadge = document.createElement('span');
        staleBadge.className = 'perm-badge perm-badge-stale';
        var days = Number(grant.daysSinceActivity);
        staleBadge.textContent = days > 0 ?
            ('Stale (' + days + 'd)') : ('Stale (>' + thresholdDays + 'd)');
        meta.append(staleBadge);
      }

      if (grant.isPolicyManaged) {
        var polBadge = document.createElement('span');
        polBadge.className = 'perm-badge perm-badge-policy';
        polBadge.textContent = 'Managed by policy';
        meta.append(polBadge);
      }

      var revokeBtn = document.createElement('button');
      revokeBtn.type = 'button';
      revokeBtn.className = 'secondary';
      revokeBtn.textContent = grant.isPolicyManaged ? 'Policy locked' : 'Revoke';
      revokeBtn.disabled = isOtr || !!grant.isPolicyManaged || !grant.canRevoke;
      revokeBtn.setAttribute(
          'aria-label',
          'Revoke ' + (grant.typeLabel || grant.typeId || 'permission') +
          ' for ' + (grant.displayOrigin || grant.primaryPattern || 'site'));
      revokeBtn.addEventListener('click', function() {
        if (revokeBtn.disabled) { return; }
        chrome.send('boringRevokeSitePermission', [
          grant.primaryPattern || '',
          grant.secondaryPattern || '*',
          grant.typeId || '',
        ]);
        say('Revoking permission.');
      });

      row.append(meta, revokeBtn);
      grantList.append(row);
    });

    li.append(siteHead, grantList);
    list.append(li);
  });

  if (emptyNote) {
    emptyNote.hidden = shownSites > 0;
    if (shownSites === 0) {
      emptyNote.textContent = totalGrants === 0 ?
          'No active site permission grants found.' :
          'No permission grants match the current filter.';
    }
  }
}

function showPermissionsAudit(st) {
  if (!st) { return; }
  lastPermissionsAuditState = st;
  renderPermissionsAudit(st);
}

function showPermissionsRevokeResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showPermissionsAudit(reply.state);
  }
  var st = el('permissions-audit-status');
  if (!st) { return; }
  if (!reply.ok) {
    st.className = 'shortcut-status warn';
    st.textContent = reply.error || 'Could not revoke site permissions.';
    return;
  }
  st.className = 'shortcut-status';
  var revoked = Number(reply.revokedCount) || 0;
  var skipped = Number(reply.skippedPolicyManaged) || 0;
  if (revoked === 0 && skipped > 0) {
    st.textContent = reply.error ||
        (skipped + ' policy-managed permission' + (skipped === 1 ? '' : 's') +
         ' left unchanged.');
  } else if (revoked === 0) {
    st.textContent = 'No revocable permissions matched.';
  } else {
    var suffix = skipped > 0 ?
        (' (' + skipped + ' policy-managed kept).') : '.';
    st.textContent = 'Revoked ' + revoked + ' permission' +
        (revoked === 1 ? '' : 's') + suffix;
  }
}

var lastStorageFootprintState = null;

function formatStorageSiteBreakdown(site) {
  var parts = [];
  if (Number(site.cacheBytes) > 0) { parts.push('Cache'); }
  if (Number(site.indexedDbBytes) > 0) { parts.push('IndexedDB'); }
  if (Number(site.domStorageBytes) > 0) { parts.push('LocalStorage'); }
  if (Number(site.serviceWorkerBytes) > 0) { parts.push('ServiceWorkers'); }
  if (Number(site.cacheStorageBytes) > 0) { parts.push('CacheStorage'); }
  if (Number(site.fileSystemBytes) > 0) { parts.push('FileSystem'); }
  return parts.join(', ');
}

function buildStorageFootprint(box) {
  var card = document.createElement('div');
  card.id = 'storage-footprint-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Storage footprint and profile health';
  var badge = document.createElement('span');
  badge.id = 'storage-footprint-badge';
  badge.className = 'state-value loading';
  badge.textContent = 'Scanning';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'storage-footprint-summary';
  summary.className = 'privacy-meta';

  var otrNote = document.createElement('p');
  otrNote.id = 'storage-footprint-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var actions = document.createElement('div');
  actions.className = 'actions';

  var cleanAllBtn = document.createElement('button');
  cleanAllBtn.type = 'button';
  cleanAllBtn.id = 'storage-clean-bloat-all';
  cleanAllBtn.className = 'primary';
  cleanAllBtn.textContent = 'Clean bloat (keep logins)';
  cleanAllBtn.addEventListener('click', function() {
    if (cleanAllBtn.disabled) { return; }
    chrome.send('boringCleanStorageBloat', ['']);
    say('Cleaning site cache and storage bloat while keeping logins.');
  });

  var refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.id = 'storage-footprint-refresh';
  refreshBtn.className = 'secondary';
  refreshBtn.textContent = 'Refresh';
  refreshBtn.addEventListener('click', function() {
    chrome.send('boringGetStorageFootprint', []);
  });
  actions.append(cleanAllBtn, refreshBtn);

  var status = document.createElement('p');
  status.id = 'storage-footprint-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  // 1. Boring profile store health section.
  var healthSec = document.createElement('div');
  healthSec.className = 'storage-subsection';
  var healthHead = document.createElement('div');
  healthHead.className = 'storage-subhead';
  var healthTitle = document.createElement('strong');
  healthTitle.textContent = 'Profile health';
  var healthBadge = document.createElement('span');
  healthBadge.id = 'storage-profile-health-badge';
  healthBadge.className = 'storage-badge storage-badge-healthy';
  healthBadge.textContent = 'Healthy';
  healthHead.append(healthTitle, healthBadge);
  var healthMeta = document.createElement('p');
  healthMeta.id = 'storage-profile-health-meta';
  healthMeta.className = 'privacy-meta';
  var healthList = document.createElement('ul');
  healthList.id = 'storage-profile-health-list';
  healthList.className = 'storage-health-list';
  healthList.setAttribute('aria-label', 'Boring profile store sizes');
  healthSec.append(healthHead, healthMeta, healthList);

  // 2. Cookie-jar audit section (metadata-only; zero cookie values).
  var cookieSec = document.createElement('div');
  cookieSec.className = 'storage-subsection';
  var cookieHead = document.createElement('div');
  cookieHead.className = 'storage-subhead';
  var cookieTitle = document.createElement('strong');
  cookieTitle.textContent = 'Cookie-jar audit';
  var cookieBadge = document.createElement('span');
  cookieBadge.id = 'storage-cookie-jar-badge';
  cookieBadge.className = 'storage-badge storage-badge-cookies';
  cookieBadge.textContent = '0 cookies';
  cookieHead.append(cookieTitle, cookieBadge);
  var cookieSummary = document.createElement('p');
  cookieSummary.id = 'storage-cookie-jar-summary';
  cookieSummary.className = 'privacy-meta';
  var cookieList = document.createElement('ul');
  cookieList.id = 'storage-cookie-jar-list';
  cookieList.className = 'storage-cookie-list';
  cookieList.setAttribute('aria-label', 'Top cookie-heavy domains');
  cookieSec.append(cookieHead, cookieSummary, cookieList);

  // 3. Top storage sites section (bloat vs login cookies).
  var sitesSec = document.createElement('div');
  sitesSec.className = 'storage-subsection';
  var sitesHead = document.createElement('div');
  sitesHead.className = 'storage-subhead';
  var sitesTitle = document.createElement('strong');
  sitesTitle.textContent = 'Top storage sites';
  var sitesMeta = document.createElement('span');
  sitesMeta.id = 'storage-sites-meta';
  sitesMeta.className = 'privacy-meta';
  sitesHead.append(sitesTitle, sitesMeta);
  var sitesEmpty = document.createElement('p');
  sitesEmpty.id = 'storage-sites-empty';
  sitesEmpty.className = 'privacy-meta';
  sitesEmpty.hidden = true;
  var sitesList = document.createElement('ul');
  sitesList.id = 'storage-sites-list';
  sitesList.className = 'storage-site-list';
  sitesList.setAttribute('aria-label', 'Websites ranked by storage footprint');
  sitesSec.append(sitesHead, sitesEmpty, sitesList);

  card.append(head, summary, otrNote, actions, status, healthSec, cookieSec,
              sitesSec);
  box.append(card);
}

function renderStorageFootprint(st) {
  var box = el('storage-footprint-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildStorageFootprint(box); }

  var isOtr = !!st.isOffTheRecord;
  var totalBloatBytes = Number(st.totalReclaimableBloatBytes) || 0;
  var formattedBloat = st.formattedTotalBloatSize || '0 B';
  var totalSites = Number(st.totalSitesCount) || 0;
  var bloatSites = Number(st.sitesWithBloatCount) || 0;
  var truncatedSites = Number(st.truncatedSitesCount) || 0;
  var cookieJar = st.cookieJar || {};
  var totalCookies = Number(cookieJar.totalCookies) || 0;
  var persistentCookies = Number(cookieJar.persistentCookies) || 0;
  var sessionCookies = Number(cookieJar.sessionCookies) || 0;
  var longLivedCookies = Number(cookieJar.longLivedCookies) || 0;
  var staleCookies = Number(cookieJar.staleCookies) || 0;
  var cookieDomains = Number(cookieJar.totalDomains) || 0;
  var profileHealth = st.profileHealth || {};

  var badge = el('storage-footprint-badge');
  if (badge) {
    badge.className = 'state-value' +
        (isOtr ? ' loading' : (totalBloatBytes > 0 ? '' : ' loading'));
    badge.textContent = isOtr ? 'Private window' :
        (totalBloatBytes > 0 ? (formattedBloat + ' bloat') : 'Clean');
  }

  var summary = el('storage-footprint-summary');
  if (summary) {
    if (isOtr) {
      summary.textContent =
          'Private windows do not inspect or modify regular profile storage ' +
          'or cookies.';
    } else {
      summary.textContent =
          totalSites + (totalSites === 1 ? ' site' : ' sites') + ' | ' +
          formattedBloat + ' reclaimable bloat (' + bloatSites +
          (bloatSites === 1 ? ' site' : ' sites') + ') | ' +
          totalCookies + ' cookies across ' + cookieDomains +
          (cookieDomains === 1 ? ' domain' : ' domains') +
          ' (logins kept during bloat clean)';
    }
  }

  var otrNote = el('storage-footprint-otr-note');
  if (otrNote) {
    otrNote.hidden = !isOtr;
    otrNote.textContent = isOtr ?
        'Storage footprint inspection and cleanup are read-only in private ' +
        'windows. Open a normal window to reclaim site bloat or clear site ' +
        'cookies.' : '';
  }

  var cleanAllBtn = el('storage-clean-bloat-all');
  if (cleanAllBtn) {
    cleanAllBtn.disabled = isOtr || totalBloatBytes === 0;
    cleanAllBtn.textContent = totalBloatBytes > 0 ?
        ('Clean bloat (keep logins) (' + formattedBloat + ')') :
        'Clean bloat (keep logins)';
  }

  // Render profile health.
  var healthBadge = el('storage-profile-health-badge');
  var healthStatus = profileHealth.overallStatus || 'healthy';
  if (healthBadge) {
    healthBadge.className = 'storage-badge storage-badge-' + healthStatus;
    healthBadge.textContent =
        (profileHealth.overallStatusLabel || 'Healthy') + ' (' +
        (profileHealth.formattedTotalSize || '0 B') + ')';
  }
  var healthMeta = el('storage-profile-health-meta');
  if (healthMeta) {
    var existingStores = Number(profileHealth.existingStoreCount) || 0;
    healthMeta.textContent = isOtr ?
        'Regular profile files are not accessed in private windows.' :
        (existingStores + ' Boring profile stores present on disk (' +
         (profileHealth.formattedTotalSize || '0 B') + ' total).');
  }
  var healthList = el('storage-profile-health-list');
  if (healthList) {
    healthList.textContent = '';
    var stores = Array.isArray(profileHealth.stores) ? profileHealth.stores : [];
    stores.forEach(function(store) {
      var li = document.createElement('li');
      li.className = 'storage-health-row';

      var left = document.createElement('span');
      var label = document.createElement('strong');
      label.textContent = store.label || store.relativePath || '';
      var pathSpan = document.createElement('span');
      pathSpan.className = 'conn-host';
      pathSpan.textContent = store.relativePath || '';
      left.append(label, pathSpan);

      var right = document.createElement('span');
      var statusPill = document.createElement('span');
      var stCode = store.status || 'healthy';
      statusPill.className = 'storage-badge storage-badge-' + stCode;
      statusPill.textContent = (store.exists ? (store.formattedSize || '0 B') :
          'Not created') + ' | ' + (store.statusLabel || 'Healthy');
      right.append(statusPill);

      li.append(left, right);
      healthList.append(li);
    });
  }

  // Render cookie-jar audit summary.
  var cookieBadge = el('storage-cookie-jar-badge');
  if (cookieBadge) {
    cookieBadge.textContent = totalCookies === 1 ? '1 cookie' :
        (totalCookies + ' cookies');
  }
  var cookieSummary = el('storage-cookie-jar-summary');
  if (cookieSummary) {
    cookieSummary.textContent =
        'Persistent: ' + persistentCookies + ' | Session: ' + sessionCookies +
        ' | Long-lived (>90d): ' + longLivedCookies +
        ' | Stale (>90d unused): ' + staleCookies +
        ' (hostnames & counts only; cookie values are never read)';
  }
  var cookieList = el('storage-cookie-jar-list');
  if (cookieList) {
    cookieList.textContent = '';
    var topDomains = Array.isArray(cookieJar.topDomains) ?
        cookieJar.topDomains.slice(0, 8) : [];
    topDomains.forEach(function(dom) {
      var li = document.createElement('li');
      li.className = 'storage-cookie-row';
      var host = document.createElement('span');
      host.className = 'storage-site-host';
      host.textContent = dom.domain || '';
      var meta = document.createElement('span');
      meta.className = 'privacy-meta';
      meta.textContent =
          (Number(dom.totalCookies) || 0) + ' total (' +
          (Number(dom.persistentCookies) || 0) + ' persistent, ' +
          (Number(dom.longLivedCookies) || 0) + ' >90d)';
      li.append(host, meta);
      cookieList.append(li);
    });
  }

  // Render top storage sites with separate bloat vs cookie actions.
  var sitesMeta = el('storage-sites-meta');
  var sitesList = el('storage-sites-list');
  var sitesEmpty = el('storage-sites-empty');
  var sites = Array.isArray(st.sites) ? st.sites : [];
  if (sitesMeta) {
    sitesMeta.textContent = truncatedSites > 0 ?
        ('Showing top ' + sites.length + ' of ' + totalSites + ' sites') :
        (sites.length + (sites.length === 1 ? ' site' : ' sites'));
  }
  if (!sitesList) { return; }
  sitesList.textContent = '';

  sites.forEach(function(site) {
    var li = document.createElement('li');
    li.className = 'storage-site-item';

    var siteHead = document.createElement('div');
    siteHead.className = 'storage-site-head';
    var hostSpan = document.createElement('span');
    hostSpan.className = 'storage-site-host';
    hostSpan.textContent = site.site || '';
    siteHead.append(hostSpan);

    var badges = document.createElement('div');
    badges.className = 'storage-site-badges';

    var bloatBadge = document.createElement('span');
    bloatBadge.className = 'storage-badge storage-badge-bloat';
    var breakdown = formatStorageSiteBreakdown(site);
    bloatBadge.textContent = 'Bloat: ' + (site.formattedBloatSize || '0 B') +
        (breakdown ? (' (' + breakdown + ')') : '');
    badges.append(bloatBadge);

    var cCount = Number(site.cookieCount) || 0;
    var pCount = Number(site.persistentCookieCount) || 0;
    var llCount = Number(site.thirdPartyOrLongLivedCount) || 0;
    var cookieSiteBadge = document.createElement('span');
    cookieSiteBadge.className = 'storage-badge storage-badge-cookies';
    cookieSiteBadge.textContent = cCount > 0 ?
        ('Cookies: ' + cCount + ' (' + pCount + ' persistent, ' + llCount +
         ' 3P/>90d)') :
        'Cookies: 0';
    badges.append(cookieSiteBadge);

    var rowActions = document.createElement('div');
    rowActions.className = 'storage-site-actions';

    var cleanBtn = document.createElement('button');
    cleanBtn.type = 'button';
    cleanBtn.className = 'secondary storage-site-clean-btn';
    cleanBtn.textContent = 'Clear non-login bloat';
    cleanBtn.disabled = isOtr || !site.hasReclaimableBloat;
    cleanBtn.setAttribute(
        'aria-label',
        'Clear non-login cache and storage bloat for ' + (site.site || 'site'));
    cleanBtn.addEventListener('click', function() {
      if (cleanBtn.disabled) { return; }
      chrome.send('boringCleanStorageBloat', [site.site || '']);
      say('Clearing non-login storage bloat for ' + (site.site || 'site') + '.');
    });

    var cookieBtn = document.createElement('button');
    cookieBtn.type = 'button';
    cookieBtn.className = 'secondary storage-site-cookies-btn';
    cookieBtn.textContent = 'Clear cookies...';
    cookieBtn.disabled = isOtr || cCount === 0;
    cookieBtn.setAttribute(
        'aria-label',
        'Clear cookies for ' + (site.site || 'site') + ' (may sign you out)');

    var confirmRow = document.createElement('div');
    confirmRow.className = 'storage-confirm-row';
    confirmRow.hidden = true;

    var confirmNote = document.createElement('span');
    confirmNote.textContent =
        'Clearing cookies for ' + (site.site || '') +
        ' may sign you out of this site.';

    var confirmStaleBtn = document.createElement('button');
    confirmStaleBtn.type = 'button';
    confirmStaleBtn.className = 'secondary storage-site-cookies-stale-btn';
    var staleSiteCount = Number(site.staleCookieCount) || 0;
    confirmStaleBtn.textContent = 'Clear stale cookies (>90d)' +
        (staleSiteCount > 0 ? (' (' + staleSiteCount + ')') : '');
    confirmStaleBtn.disabled = isOtr || staleSiteCount === 0;
    confirmStaleBtn.addEventListener('click', function() {
      if (confirmStaleBtn.disabled) { return; }
      confirmRow.hidden = true;
      chrome.send('boringClearSiteCookies', [site.site || '', 'stale']);
      say('Clearing stale cookies for ' + (site.site || 'site') + '.');
    });

    var confirmAllBtn = document.createElement('button');
    confirmAllBtn.type = 'button';
    confirmAllBtn.className = 'secondary storage-site-cookies-confirm-btn';
    confirmAllBtn.textContent = 'Clear all cookies (signs out)';
    confirmAllBtn.disabled = isOtr || cCount === 0;
    confirmAllBtn.addEventListener('click', function() {
      if (confirmAllBtn.disabled) { return; }
      confirmRow.hidden = true;
      chrome.send('boringClearSiteCookies', [site.site || '', 'all']);
      say('Clearing all cookies for ' + (site.site || 'site') + '.');
    });

    var cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'secondary';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', function() {
      confirmRow.hidden = true;
    });

    confirmRow.append(confirmNote, confirmStaleBtn, confirmAllBtn, cancelBtn);
    cookieBtn.addEventListener('click', function() {
      if (cookieBtn.disabled) { return; }
      confirmRow.hidden = !confirmRow.hidden;
    });

    rowActions.append(cleanBtn, cookieBtn);
    li.append(siteHead, badges, rowActions, confirmRow);
    sitesList.append(li);
  });

  if (sitesEmpty) {
    sitesEmpty.hidden = sites.length > 0;
    if (sites.length === 0) {
      sitesEmpty.textContent = isOtr ?
          'Regular profile site storage is hidden in private windows.' :
          'No website storage or cookies found.';
    }
  }
}

function showStorageFootprint(st) {
  if (!st) { return; }
  lastStorageFootprintState = st;
  renderStorageFootprint(st);
}

function showStorageCleanResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showStorageFootprint(reply.state);
  }
  var st = el('storage-footprint-status');
  if (!st) { return; }
  if (!reply.ok) {
    st.className = 'shortcut-status warn';
    st.textContent = reply.error || 'Could not clear site storage.';
    return;
  }
  st.className = 'shortcut-status';
  if (reply.action === 'clear_cookies') {
    var deleted = Number(reply.cookiesDeleted) || 0;
    st.textContent = 'Cleared ' + deleted + ' cookie' +
        (deleted === 1 ? '' : 's') + ' for ' + (reply.scope || 'site') + '.';
  } else {
    var scopeMsg = (!reply.scope || reply.scope === 'all') ?
        'all sites' : reply.scope;
    st.textContent = 'Cleaned non-login bloat for ' + scopeMsg +
        ' (cookies and logins kept).';
  }
}

function buildBackupSyncAuto(box) {
  var card = document.createElement('div');
  card.id = 'backup-sync-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Encrypted .bbackup profile backup';
  var badge = document.createElement('span');
  badge.id = 'backup-auto-sync-badge';
  badge.className = 'state-value loading';
  badge.textContent = 'Auto-sync off';
  head.append(title, badge);

  var passRow = document.createElement('div');
  passRow.className = 'actions';
  var passInput = document.createElement('input');
  passInput.type = 'password';
  passInput.id = 'backup-passphrase';
  passInput.autocomplete = 'off';
  passInput.placeholder = 'Backup passphrase (10+ characters)';
  passInput.setAttribute('aria-label', 'Profile backup passphrase');
  passRow.append(passInput);

  var backupActions = document.createElement('div');
  backupActions.className = 'actions';
  var exportBtn = document.createElement('button');
  exportBtn.type = 'button';
  exportBtn.id = 'backup-export-btn';
  exportBtn.className = 'secondary';
  exportBtn.textContent = 'Export .bbackup';
  exportBtn.addEventListener('click', function() {
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('exportProfileBackup', [v]);
  });

  var previewBtn = document.createElement('button');
  previewBtn.type = 'button';
  previewBtn.id = 'backup-preview-btn';
  previewBtn.className = 'secondary';
  previewBtn.textContent = 'Preview .bbackup';
  previewBtn.addEventListener('click', function() {
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('previewProfileBackup', [v]);
  });

  var restoreBtn = document.createElement('button');
  restoreBtn.type = 'button';
  restoreBtn.id = 'backup-restore-btn';
  restoreBtn.className = 'secondary';
  restoreBtn.textContent = 'Restore .bbackup';
  restoreBtn.addEventListener('click', function() {
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('restoreProfileBackup', [v]);
  });
  backupActions.append(exportBtn, previewBtn, restoreBtn);

  var backupStatus = document.createElement('p');
  backupStatus.id = 'backup-status';
  backupStatus.className = 'shortcut-status';
  backupStatus.setAttribute('role', 'status');

  var autoRow = document.createElement('div');
  autoRow.className = 'actions';
  var autoToggle = document.createElement('input');
  autoToggle.type = 'checkbox';
  autoToggle.id = 'self-host-auto-enabled';
  autoToggle.setAttribute('aria-label', 'Enable background self-hosted auto-sync');
  var autoLabel = document.createElement('label');
  autoLabel.htmlFor = 'self-host-auto-enabled';
  autoLabel.textContent = 'Auto-sync interval (min):';
  var autoInterval = document.createElement('input');
  autoInterval.type = 'number';
  autoInterval.id = 'self-host-auto-interval';
  autoInterval.min = '5';
  autoInterval.max = '1440';
  autoInterval.value = '30';
  autoInterval.setAttribute('aria-label', 'Auto-sync interval in minutes');
  var autoSaveBtn = document.createElement('button');
  autoSaveBtn.type = 'button';
  autoSaveBtn.id = 'self-host-auto-save';
  autoSaveBtn.className = 'secondary';
  autoSaveBtn.textContent = 'Apply schedule';
  autoSaveBtn.addEventListener('click', function() {
    var en = el('self-host-auto-enabled');
    var iv = el('self-host-auto-interval');
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('configureSelfHostAutoSync',
        [!!(en && en.checked), parseInt(iv ? iv.value : '30', 10) || 30, v]);
  });
  var autoResumeBtn = document.createElement('button');
  autoResumeBtn.type = 'button';
  autoResumeBtn.id = 'self-host-auto-resume';
  autoResumeBtn.className = 'secondary';
  autoResumeBtn.textContent = 'Resume auto-sync';
  autoResumeBtn.hidden = true;
  autoResumeBtn.addEventListener('click', function() {
    chrome.send('resumeSelfHostAutoSync');
  });
  var qrBtn = document.createElement('button');
  qrBtn.type = 'button';
  qrBtn.id = 'pairing-qr-btn';
  qrBtn.className = 'secondary';
  qrBtn.textContent = 'Show pairing QR';
  qrBtn.addEventListener('click', function() {
    chrome.send('generatePairingQr', ['', '', '']);
  });
  autoRow.append(autoToggle, autoLabel, autoInterval, autoSaveBtn,
                 autoResumeBtn, qrBtn);

  var autoStatus = document.createElement('p');
  autoStatus.id = 'self-host-auto-status';
  autoStatus.className = 'shortcut-status';
  autoStatus.setAttribute('role', 'status');

  var qrWrap = document.createElement('div');
  qrWrap.id = 'pairing-qr-wrap';
  qrWrap.hidden = true;
  var qrCanvas = document.createElement('div');
  qrCanvas.id = 'pairing-qr-svg';
  var qrCodeText = document.createElement('p');
  qrCodeText.id = 'pairing-qr-bundle';
  qrCodeText.className = 'privacy-meta';
  qrWrap.append(qrCanvas, qrCodeText);

  card.append(head, passRow, backupActions, backupStatus, autoRow, autoStatus,
              qrWrap);
  box.append(card);
}

function showBackupSyncAutoState(st) {
  var box = el('backup-sync-auto-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildBackupSyncAuto(box); }
  var isOtr = !!st.isOffTheRecord;
  var managed = !!st.managedDisabled;
  var badge = el('backup-auto-sync-badge');
  var toggle = el('self-host-auto-enabled');
  var interval = el('self-host-auto-interval');
  var saveBtn = el('self-host-auto-save');
  var resumeBtn = el('self-host-auto-resume');
  var qrBtn = el('pairing-qr-btn');
  var exportBtn = el('backup-export-btn');
  var previewBtn = el('backup-preview-btn');
  var restoreBtn = el('backup-restore-btn');
  var status = el('self-host-auto-status');

  if (badge) {
    badge.className = 'state-value' +
        (st.state === 'paused' ? ' warn' :
         st.enabled ? '' : ' loading');
    badge.textContent = isOtr ? 'Private window' :
        managed ? 'Managed off' :
        st.state === 'paused' ? 'Paused' :
        st.enabled ? 'Auto-sync on' : 'Auto-sync off';
  }
  if (toggle) {
    toggle.checked = !!st.enabled;
    toggle.disabled = isOtr || managed;
  }
  if (interval) {
    interval.value = String(st.intervalMinutes || 30);
    interval.disabled = isOtr || managed;
  }
  if (saveBtn) { saveBtn.disabled = isOtr || managed; }
  if (resumeBtn) {
    resumeBtn.hidden = st.state !== 'paused' || isOtr || managed;
  }
  if (qrBtn) { qrBtn.disabled = isOtr || managed; }
  if (exportBtn) { exportBtn.disabled = isOtr; }
  if (previewBtn) { previewBtn.disabled = isOtr; }
  if (restoreBtn) { restoreBtn.disabled = isOtr; }
  if (status) { status.textContent = st.message || ''; }
}

function showProfileBackupResult(reply) {
  var st = el('backup-status');
  if (!st || !reply) { return; }
  st.className = reply.ok ? 'shortcut-status' : 'shortcut-status warn';
  var msg = reply.message || '';
  if (reply.ok && reply.counts) {
    msg += ' (' + (reply.counts.settings || 0) + ' settings, ' +
        (reply.counts.customRules || 0) + ' rules, ' +
        (reply.counts.perSiteEntries || 0) + ' site rules, ' +
        (reply.counts.localFiles || 0) + ' profile files)';
  }
  st.textContent = msg;
}

function showAutoSyncResult(reply) {
  if (!reply) { return; }
  if (reply.state) { showBackupSyncAutoState(reply.state); }
}

function showPairingQrResult(reply) {
  var st = el('self-host-auto-status');
  var wrap = el('pairing-qr-wrap');
  var svgBox = el('pairing-qr-svg');
  var bundle = el('pairing-qr-bundle');
  if (!reply) { return; }
  if (!reply.ok) {
    if (wrap) { wrap.hidden = true; }
    if (st) {
      st.className = 'shortcut-status warn';
      st.textContent = reply.error || 'Could not generate pairing QR code.';
    }
    return;
  }
  renderQrModulesSvg(svgBox, Number(reply.qrSize) || 0, reply.qrModules || '');
  if (bundle) { bundle.textContent = reply.bundleText || ''; }
  if (wrap) { wrap.hidden = false; }
  if (st) {
    st.className = 'shortcut-status';
    st.textContent = 'Offline pairing QR ready (no server auth token embedded).';
  }
}

var pollTimer = null;

function load(s) {
  showState('scam', s.scam,
      'Known listed sites are blocked before they open.', s.scamProblem);
  showState('ads', s.ads,
      'Known advertising and tracking requests are blocked.', s.adsProblem);
  showOffSites(s.offSites);
  showWebStore(s.webStore);
  showLists(s.listDays, s.listUpdates, s.listUpdatesAvailable);
  showConnections(s);
  showOwnConnections(s.connections);
  var isOtr = !!s.isOffTheRecord;
  showUserLists(s.userLists, isOtr);
  var addUserListBtn = el('add-user-list');
  var addUserListInput = el('user-list-address');
  if (addUserListBtn) { addUserListBtn.disabled = isOtr; }
  if (addUserListInput) { addUserListInput.disabled = isOtr; }
  showApps(s.apps, s.ai, s.passwords);
  showFolder(s.folder);
  showFolderSync(s.folderSync);
  var hideCookiesToggle = el('hide-cookies');
  if (hideCookiesToggle) {
    hideCookiesToggle.checked = s.hideCookies;
    hideCookiesToggle.disabled = !!s.hideCookiesManaged || isOtr;
  }
  var fpToggle = el('fingerprint');
  if (fpToggle) {
    fpToggle.checked = s.fingerprint;
    fpToggle.disabled = !!s.fingerprintManaged || isOtr;
  }
  var stripToggle = el('strip-params');
  if (stripToggle) {
    stripToggle.checked = s.stripParams;
    stripToggle.disabled = !!s.stripParamsManaged || isOtr;
  }
  var skipToggle = el('skip-redirects');
  if (skipToggle) {
    skipToggle.checked = s.skipRedirects;
    skipToggle.disabled = !!s.skipRedirectsManaged || isOtr;
  }
  showUpdates(s.update, s.updateAuto, s.version,
      s.updateRecovery, s.portableUpdate);
  if (s.sessionRecovery) {
    showSessionRecovery(s.sessionRecovery);
  }
  if (s.passwordHealth) {
    showPasswordHealth(s.passwordHealth);
  }
  if (s.passkeyHealth) {
    showPasskeyHealth(s.passkeyHealth);
  }
  showLevel(s.level, !!s.levelManaged || isOtr);
  if (!filtersLoaded) {
    el('my-filters').value = s.customRules;
    filtersLoaded = true;
  }
  var saveFiltersBtn = el('save-filters');
  if (saveFiltersBtn) { saveFiltersBtn.disabled = isOtr; }
  showMemory(s.memory);
  showNeverSleep(s.neverSleep);
  if (s.gpuDiagnostics) {
    showGpuDiagnostics(s.gpuDiagnostics);
  }
  if (s.readingComfort) {
    showReadingComfort(s.readingComfort);
  }
  if (s.privacyControls) {
    showPrivacyControls(s.privacyControls);
  }
  if (s.scriptletStatus) {
    showScriptletStatus(s.scriptletStatus);
  }
  if (s.ephemeralStorage) {
    showEphemeralStorage(s.ephemeralStorage);
  }
  if (s.readerAppearance) {
    showReaderAppearance(s.readerAppearance);
  }
  if (s.shortcuts) {
    showShortcuts(s.shortcuts);
  }
  if (s.familySafeMode) {
    showFamilySafeMode(s.familySafeMode);
  }
  if (s.safetyLog) {
    showSafetyLog(s.safetyLog);
  }
  if (s.permissionsAudit) {
    showPermissionsAudit(s.permissionsAudit);
  }
  if (s.storageFootprint) {
    showStorageFootprint(s.storageFootprint);
  }
  if (s.backupSyncAuto) {
    showBackupSyncAutoState(s.backupSyncAuto);
  }

  var stopToggle = el('stop-takeovers');
  if (stopToggle) {
    stopToggle.checked = s.stopTakeovers;
    stopToggle.disabled = !!s.stopTakeoversManaged || isOtr;
  }
  var warnToggle = el('warn-scam-tricks');
  if (warnToggle) {
    warnToggle.checked = s.warnScamTricks;
    warnToggle.disabled = !!s.warnScamTricksManaged || isOtr;
  }
  var noBypassToggle = el('no-bypass');
  if (noBypassToggle) {
    noBypassToggle.checked = s.noBypass;
    noBypassToggle.disabled = !!s.noBypassManaged || isOtr;
  }
  var hideAdsToggle = el('hide-ads');
  if (hideAdsToggle) {
    hideAdsToggle.checked = s.hideSponsored;
    hideAdsToggle.disabled = isOtr;
  }

  // Keep asking only while something is still starting up.
  var starting = s.scam === 'loading' || s.ads === 'loading' ||
      s.update === 'starting' || s.userLists.some(function(l) {
        return l.busy;
      });
  if (starting && !pollTimer) {
    pollTimer = setInterval(function() {
      chrome.send('getProtection');
    }, 2000);
  } else if (!starting && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function say(text) {
  el('status').textContent = text;
}

el('stop-takeovers').addEventListener('change', function(e) {
  chrome.send('setStopTakeovers', [e.target.checked]);
  say(e.target.checked ? 'Screen takeovers will be stopped.'
                       : 'Screen takeovers will not be stopped.');
});

el('warn-scam-tricks').addEventListener('change', function(e) {
  chrome.send('setWarnScamTricks', [e.target.checked]);
  say(e.target.checked ? 'Scam tricks will be warned about.'
                       : 'Scam tricks will not be warned about.');
});

el('no-bypass').addEventListener('change', function(e) {
  if (e.target.checked) {
    chrome.send('setNoScamBypass', [true]);
    say('Scam warnings have no way past them.');
    return;
  }
  // Turning it off is the one change a scammer asks for, so ask first.
  e.target.checked = true;
  el('confirm-off').classList.remove('hidden');
  el('keep-on').focus();
});

el('keep-on').addEventListener('click', function() {
  el('confirm-off').classList.add('hidden');
  el('no-bypass').focus();
});

el('turn-off').addEventListener('click', function() {
  el('confirm-off').classList.add('hidden');
  chrome.send('setNoScamBypass', [false]);
  el('no-bypass').focus();
  say('Scam warnings can be continued past.');
});

el('strip-params').addEventListener('change', function(e) {
  chrome.send('setStripParams', [e.target.checked]);
  say(e.target.checked ? 'Tracking will be removed from links.'
                       : 'Links will be opened as they are.');
});

el('skip-redirects').addEventListener('change', function(e) {
  chrome.send('setSkipRedirects', [e.target.checked]);
  say(e.target.checked ? 'Redirect pages will be skipped.'
                       : 'Redirect pages will be opened.');
});

el('fingerprint').addEventListener('change', function(e) {
  chrome.send('setFingerprintNoise', [e.target.checked]);
  say(e.target.checked ?
      'Fingerprint noise on for pages opened from now.' :
      'Fingerprint noise off for pages opened from now.');
});

el('hide-ads').addEventListener('change', function(e) {
  chrome.send('setHideSponsored', [e.target.checked]);
});

el('check-update').addEventListener('click', function() {
  chrome.send('checkUpdateNow');
});


el('hide-cookies').addEventListener('change', function(e) {
  chrome.send('setHideCookieNotices', [e.target.checked]);
  say(e.target.checked ? 'Cookie banners blocked.' : 'Cookie banners allowed.');
});

if (el('scriptlet-updates')) {
  el('scriptlet-updates').addEventListener('change', function(e) {
    chrome.send('setScriptletHotUpdates', [e.target.checked]);
    say(e.target.checked ? 'Signed scriptlet updates on.'
                         : 'Signed scriptlet updates off.');
  });
}

if (el('ephemeral-global')) {
  el('ephemeral-global').addEventListener('change', function(e) {
    chrome.send('setEphemeralGlobal', [e.target.checked]);
    say(e.target.checked ? 'Sites will be forgotten when closed.'
                         : 'Forget sites when closed turned off.');
  });
}

document.querySelectorAll('input[name="level"]').forEach(function(radio) {
  radio.addEventListener('change', function(e) {
    var aggressive = e.target.value === '1';
    chrome.send('setBlockingLevel', [aggressive ? 1 : 0]);
    say(aggressive ? 'Aggressive blocking on.' : 'Standard blocking on.');
  });
});

el('save-filters').addEventListener('click', function() {
  el('my-filters-status').textContent = 'Saving.';
  chrome.send('setCustomRules', [el('my-filters').value]);
});

el('add-user-list').addEventListener('click', function() {
  el('user-list-status').textContent = 'Adding.';
  chrome.send('addUserList', [el('user-list-address').value]);
});

el('memory-saver').addEventListener('change', function(e) {
  chrome.send('setMemorySaver', [e.target.checked]);
  say(e.target.checked ? 'Memory Saver on.' : 'Memory Saver off.');
});

document.querySelectorAll('input[name="memory-level"]').forEach(
    function(radio) {
  radio.addEventListener('change', function(e) {
    chrome.send('setMemorySaverLevel', [Number(e.target.value)]);
  });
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
window.refreshThemeColors = refreshThemeColors;

window.loadProtection = load;
window.showLevel = showLevel;
window.showFilterProblems = showFilterProblems;
window.showUserListStatus = showUserListStatus;
window.showNeverSleep = showNeverSleep;
window.showGpuDiagnostics = showGpuDiagnostics;
window.showRegional = showRegional;
window.showOffSites = showOffSites;
window.showWebStore = showWebStore;
window.showFolderSync = showFolderSync;
window.showReadingComfort = showReadingComfort;
window.showPrivacyControls = showPrivacyControls;
window.showDohProviderStatus = showDohProviderStatus;
window.showFingerprintAllowlistStatus = showFingerprintAllowlistStatus;
window.showLnaAllowlistStatus = showLnaAllowlistStatus;
window.showSessionRecovery = showSessionRecovery;
window.showPasswordHealth = showPasswordHealth;
window.showBreachCheck = showBreachCheck;
window.showPasskeyHealth = showPasskeyHealth;
window.showScriptletStatus = showScriptletStatus;
window.showEphemeralStorage = showEphemeralStorage;
window.showEphemeralSiteStatus = showEphemeralSiteStatus;
window.showEphemeralKeepSiteStatus = showEphemeralKeepSiteStatus;
window.showReaderAppearance = showReaderAppearance;
window.showReaderAppearanceSaveResult = showReaderAppearanceSaveResult;
window.showShortcuts = showShortcuts;
window.showShortcutSaveResult = showShortcutSaveResult;
window.showFamilySafeMode = showFamilySafeMode;
window.showFamilySafeModeResult = showFamilySafeModeResult;
window.showSafetyLog = showSafetyLog;
window.showSafetyLogClearResult = showSafetyLogClearResult;
window.showSafetyLogExport = showSafetyLogExport;
window.showPermissionsAudit = showPermissionsAudit;
window.showPermissionsRevokeResult = showPermissionsRevokeResult;
window.showStorageFootprint = showStorageFootprint;
window.showStorageCleanResult = showStorageCleanResult;
window.showBackupSyncAutoState = showBackupSyncAutoState;
window.showProfileBackupResult = showProfileBackupResult;
window.applyProtectionI18n = applyI18n;
chrome.send('getProtection');
)SCRIPT";

// My filters is a text box, not a file; far more than anyone types.
constexpr size_t kMaxCustomRulesLength = 256 * 1024;

i18n::Locale CurrentProtectionLocale() {
  const std::string locale =
      g_browser_process ? g_browser_process->GetApplicationLocale() : "en";
  return i18n::ResolveLocaleOrDefault(locale);
}

base::DictValue MemoryDict(bool is_off_the_record) {
  const MemorySaverState state = GetMemorySaverState();
  return base::DictValue()
      .Set("available", state.available)
      .Set("on", state.on)
      .Set("level", static_cast<int>(state.level))
      .Set("managed", state.managed)
      .Set("discardTimeoutMinutes", state.discard_timeout_minutes)
      .Set("discardTimeoutManaged", state.discard_timeout_managed)
      .Set("minDiscardMinutes", kMinDiscardTimeoutMinutes)
      .Set("maxDiscardMinutes", kMaxDiscardTimeoutMinutes)
      .Set("isOffTheRecord", is_off_the_record);
}

const char* UpdateStateName(BrowserUpdater::State state) {
  switch (state) {
    case BrowserUpdater::State::kStarting:
      return "starting";
    case BrowserUpdater::State::kReady:
      return "ready";
    case BrowserUpdater::State::kNoKey:
      return "nokey";
    case BrowserUpdater::State::kNotInstalled:
      return "portable";
    case BrowserUpdater::State::kNoLibrary:
      return "missing";
    case BrowserUpdater::State::kDisabled:
      return "off";
  }
  return "starting";
}

// Both services describe themselves with the same three states.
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

// The rows of "On its own": connections.json, compiled in as
// kConnectionsJson. Null only if the file is broken, which
// tools/check_connections.py stops at push time.
const base::ListValue* ConnectionList() {
  static const base::NoDestructor<std::optional<base::DictValue>> root(
      base::JSONReader::ReadDict(kConnectionsJson, base::JSON_PARSE_RFC));
  return root->has_value() ? (*root)->FindList("connections") : nullptr;
}

// The Chromium Web Store extension we bundle (NeverDecaf, pinned by
// tools/get_chromium_web_store.py). It asks Google about installed store
// extensions, so the page says whether it is there.
constexpr char kWebStoreExtensionId[] = "ocaahdebbfolfmndjeplogmgcagdmblk";

class ProtectionMessageHandler : public content::WebUIMessageHandler,
                                 public content::WebContentsObserver,
                                 public extensions::ExtensionRegistryObserver,
                                 public extensions::PermissionsManager::Observer,
                                 public extensions::ExtensionUninstallDialog::Delegate {
 public:
  ProtectionMessageHandler() = default;
  ~ProtectionMessageHandler() override = default;

  void RegisterMessages() override {
    web_ui()->RegisterMessageCallback(
        "getProtection",
        base::BindRepeating(&ProtectionMessageHandler::HandleGet,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setStopTakeovers",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetStopTakeovers,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setWarnScamTricks",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetWarnScamTricks,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setNoScamBypass",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetNoScamBypass,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setHideSponsored",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetHide,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setStripParams",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetStripParams,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setSkipRedirects",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetSkipRedirects,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setFingerprintNoise",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetFingerprint,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setAutoUpdate",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetAutoUpdate,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "checkUpdateNow",
        base::BindRepeating(&ProtectionMessageHandler::HandleCheckUpdateNow,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setListUpdates",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetListUpdates,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setConnection",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetConnection,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addUserList",
        base::BindRepeating(&ProtectionMessageHandler::HandleAddUserList,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeUserList",
        base::BindRepeating(&ProtectionMessageHandler::HandleRemoveUserList,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setApp",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetApp,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setNativeHost",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetNativeHost,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeApp",
        base::BindRepeating(&ProtectionMessageHandler::HandleRemoveApp,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setStopSavingPasswords",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetStopSavingPasswords,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setAiOff",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetAiOff,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setHideCookieNotices",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetHideCookies,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setRegionalList",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetRegionalList,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setSiteBlocking",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetSiteBlocking,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setBlockingLevel",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetBlockingLevel,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setCustomRules",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetCustomRules,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setMemorySaver",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetMemorySaver,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setMemorySaverLevel",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetMemorySaverLevel,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setMemorySaverDiscardMinutes",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetMemorySaverDiscardMinutes,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setNeverSleep",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetNeverSleep,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "refreshGpuDiagnostics",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRefreshGpuDiagnostics,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setHardwareAcceleration",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetHardwareAcceleration,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "chooseFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleChooseFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "clearFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleClearFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "loadFromFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleLoadFromFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveOverFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleSaveOverFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "applyFolderSettings",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleApplyFolderSettings,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "skipFolderSettings",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSkipFolderSettings,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getFolderSyncStatus",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetFolderSyncStatus,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "chooseSyncFolder",
        base::BindRepeating(&ProtectionMessageHandler::HandleChooseSyncFolder,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "unlockFolderSync",
        base::BindRepeating(&ProtectionMessageHandler::HandleUnlockFolderSync,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "syncFolderNow",
        base::BindRepeating(&ProtectionMessageHandler::HandleSyncFolderNow,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "rotateFolderSyncPassphrase",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRotateFolderSyncPassphrase,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "confirmFolderSyncWipeOverride",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleConfirmFolderSyncWipeOverride,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "lockFolderSync",
        base::BindRepeating(&ProtectionMessageHandler::HandleLockFolderSync,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "disableFolderSync",
        base::BindRepeating(&ProtectionMessageHandler::HandleDisableFolderSync,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setFolderSyncAutoSync",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetFolderSyncAutoSync,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getReadingComfort",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetReadingComfort,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "applyReadingComfortPreset",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleApplyReadingComfortPreset,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetReadingComfort",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleResetReadingComfort,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortZoom",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortZoom,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortMinFontSize",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortMinFontSize,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortFocusRing",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortFocusRing,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortReduceMotion",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortReduceMotion,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortLegibleFont",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortLegibleFont,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setReadingComfortUnderlineLinks",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetReadingComfortUnderlineLinks,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setWebRtcPolicy",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetWebRtcPolicy,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setDohCaptivePortalBanner",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetDohCaptivePortalBanner,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setDohProvider",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetDohProvider,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetDohProvider",
        base::BindRepeating(&ProtectionMessageHandler::HandleResetDohProvider,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addFingerprintAllowlist",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleAddFingerprintAllowlist,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeFingerprintAllowlist",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRemoveFingerprintAllowlist,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addLnaAllowlist",
        base::BindRepeating(&ProtectionMessageHandler::HandleAddLnaAllowlist,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeLnaAllowlist",
        base::BindRepeating(&ProtectionMessageHandler::HandleRemoveLnaAllowlist,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getSessionRecovery",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetSessionRecovery,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "restoreSessionTabs",
        base::BindRepeating(&ProtectionMessageHandler::HandleRestoreSessionTabs,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "dismissSessionRecovery",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleDismissSessionRecovery,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "refreshPasswordHealth",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRefreshPasswordHealth,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "refreshPasskeyHealth",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRefreshPasskeyHealth,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "checkPasswordBreaches",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleCheckPasswordBreaches,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setScriptletHotUpdates",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSetScriptletHotUpdates,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "setEphemeralGlobal",
        base::BindRepeating(&ProtectionMessageHandler::HandleSetEphemeralGlobal,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addEphemeralSite",
        base::BindRepeating(&ProtectionMessageHandler::HandleAddEphemeralSite,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeEphemeralSite",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRemoveEphemeralSite,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "addEphemeralKeepSite",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleAddEphemeralKeepSite,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "removeEphemeralKeepSite",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRemoveEphemeralKeepSite,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getShortcuts",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetShortcuts,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveShortcut",
        base::BindRepeating(&ProtectionMessageHandler::HandleSaveShortcut,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetShortcuts",
        base::BindRepeating(&ProtectionMessageHandler::HandleResetShortcuts,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getReaderAppearance",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetReaderAppearance,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "saveReaderAppearance",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleSaveReaderAppearance,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resetReaderAppearance",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleResetReaderAppearance,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getFamilySafeMode",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetFamilySafeMode,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "enableFamilySafeMode",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleEnableFamilySafeMode,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "revertFamilySafeMode",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRevertFamilySafeMode,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getSafetyLog",
        base::BindRepeating(&ProtectionMessageHandler::HandleGetSafetyLog,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "clearSafetyLog",
        base::BindRepeating(&ProtectionMessageHandler::HandleClearSafetyLog,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "exportSafetyLog",
        base::BindRepeating(&ProtectionMessageHandler::HandleExportSafetyLog,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "getBackupAndSyncAutoState",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetBackupAndSyncAutoState,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "exportProfileBackup",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleExportProfileBackup,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "previewProfileBackup",
        base::BindRepeating(
            &ProtectionMessageHandler::HandlePreviewProfileBackup,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "restoreProfileBackup",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRestoreProfileBackup,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "configureSelfHostAutoSync",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleConfigureSelfHostAutoSync,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "resumeSelfHostAutoSync",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleResumeSelfHostAutoSync,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "generatePairingQr",
        base::BindRepeating(&ProtectionMessageHandler::HandleGeneratePairingQr,
                            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringGetPermissionsAudit",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetPermissionsAudit,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringRevokeSitePermission",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleRevokeSitePermission,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringBulkRevokePermissions",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleBulkRevokePermissions,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringGetStorageFootprint",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleGetStorageFootprint,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringCleanStorageBloat",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleCleanStorageBloat,
            base::Unretained(this)));
    web_ui()->RegisterMessageCallback(
        "boringClearSiteCookies",
        base::BindRepeating(
            &ProtectionMessageHandler::HandleClearSiteCookies,
            base::Unretained(this)));
  }

  // The list of sites can change from the shield while this page is
  // open, in this window or another, so follow the pref while the page
  // can be told.
  void OnJavascriptAllowed() override {
    Observe(web_ui()->GetWebContents());
    PrefService* prefs = GetPrefs();
    if (!prefs) {
      return;
    }
    registrar_.Init(prefs);
    registrar_.Add(prefs::kBlockingOffSites,
                   base::BindRepeating(&ProtectionMessageHandler::SendOffSites,
                                       base::Unretained(this)));
    registrar_.Add(prefs::kBoringRegionalLists,
                   base::BindRepeating(&ProtectionMessageHandler::SendRegional,
                                       base::Unretained(this)));
    // Both also change from the shield in any window.
    registrar_.Add(prefs::kBoringBlockingLevel,
                   base::BindRepeating(&ProtectionMessageHandler::SendLevel,
                                       base::Unretained(this)));
    registrar_.Add(
        prefs::kBoringNeverSleepSites,
        base::BindRepeating(&ProtectionMessageHandler::SendNeverSleep,
                            base::Unretained(this)));
    for (const char* pref : {password_manager::prefs::kCredentialsEnableService,
                             ai::prefs::kProvider, ai::prefs::kOllamaUrl}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref, base::BindRepeating(&ProtectionMessageHandler::SendApps,
                                      base::Unretained(this)));
      }
    }
    registrar_.Add(prefs::kNativeHostsAllowed,
                   base::BindRepeating(&ProtectionMessageHandler::SendHosts,
                                       base::Unretained(this)));
    for (const char* pref : {prefs::kBoringFolderSyncEnabled,
                             prefs::kBoringFolderSyncDir,
                             prefs::kBoringFolderSyncAutoSync}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref, base::BindRepeating(&ProtectionMessageHandler::SendFolderSync,
                                      base::Unretained(this)));
      }
    }
    for (const char* pref : {prefs::kBoringA11yDefaultZoomPct,
                             prefs::kBoringA11yMinFontSizePx,
                             prefs::kBoringA11yAlwaysShowFocusRing,
                             prefs::kBoringA11yForceReducedMotion,
                             prefs::kBoringA11yHighLegibilityFont,
                             prefs::kBoringA11yUnderlineAllLinks}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref,
            base::BindRepeating(&ProtectionMessageHandler::SendReadingComfort,
                                base::Unretained(this)));
      }
    }
    for (const char* pref : {kWebRtcIpHandlingPolicyPref,
                             prefs::kFingerprintNoise,
                             prefs::kBoringFingerprintAllowlist,
                             prefs::kBoringLnaAllowlist,
                             prefs::kBoringDohCaptivePortalBanner}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref,
            base::BindRepeating(&ProtectionMessageHandler::SendPrivacyControls,
                                base::Unretained(this)));
      }
    }
    if (prefs->FindPreference(prefs::kBoringScriptletHotUpdates)) {
      registrar_.Add(
          prefs::kBoringScriptletHotUpdates,
          base::BindRepeating(
              &ProtectionMessageHandler::RequestScriptletStatus,
              base::Unretained(this)));
    }
    for (const char* pref : {prefs::kBoringEphemeralGlobal,
                             prefs::kBoringEphemeralSites,
                             prefs::kBoringEphemeralKeepSites}) {
      if (prefs->FindPreference(pref)) {
        registrar_.Add(
            pref,
            base::BindRepeating(&ProtectionMessageHandler::SendEphemeralStorage,
                                base::Unretained(this)));
      }
    }
    for (const FamilySafePrefSpec& spec : GetFamilySafePrefSpecs()) {
      if (prefs->FindPreference(spec.pref_name)) {
        registrar_.Add(
            std::string(spec.pref_name),
            base::BindRepeating(
                &ProtectionMessageHandler::RequestFamilySafeMode,
                base::Unretained(this)));
      }
    }
    if (extensions::ExtensionRegistry* registry = GetExtensionRegistry()) {
      extensions_observation_.Observe(registry);
    }
    if (extensions::PermissionsManager* permissions =
            extensions::PermissionsManager::Get(
                web_ui()->GetWebContents()->GetBrowserContext())) {
      permissions_observation_.Observe(permissions);
    }
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder_subscription_ = folder->Subscribe(base::BindRepeating(
          &ProtectionMessageHandler::SendFolder, base::Unretained(this)));
    }
    if (folder_copy::FolderSyncService* sync = FolderSync()) {
      sync_subscription_ = sync->Subscribe(base::BindRepeating(
          &ProtectionMessageHandler::OnFolderSyncChanged,
          base::Unretained(this)));
    }
    updater_subscription_ = BrowserUpdater::Subscribe(base::BindRepeating(
        &ProtectionMessageHandler::OnUpdaterChanged, base::Unretained(this)));
    if (PrefService* local_state =
            g_browser_process ? g_browser_process->local_state() : nullptr) {
      local_state_registrar_.Init(local_state);
      for (const char* pref :
           {"dns_over_https.mode", "dns_over_https.templates"}) {
        if (local_state->FindPreference(pref)) {
          local_state_registrar_.Add(
              pref,
              base::BindRepeating(
                  &ProtectionMessageHandler::SendPrivacyControls,
                  base::Unretained(this)));
        }
      }
    }
  }

  void OnJavascriptDisallowed() override {
    Observe(nullptr);
    folder_subscription_ = {};
    sync_subscription_ = {};
    updater_subscription_ = {};
    folder_picker_.reset();
    sync_folder_picker_.reset();
    registrar_.RemoveAll();
    local_state_registrar_.RemoveAll();
    extensions_observation_.Reset();
    permissions_observation_.Reset();
    family_safe_busy_ = false;
    if (self_host_sync_client_) {
      self_host_sync_client_->Cancel();
    }
    weak_factory_.InvalidateWeakPtrs();
  }

  void OnColorProviderChanged() override {
    if (IsJavascriptAllowed()) {
      CallJavascriptFunction("refreshThemeColors");
    }
  }

  // extensions::ExtensionRegistryObserver:
  // Turned on, off, added or removed on chrome://extensions while this
  // page is open: say so here too.
  void OnExtensionLoaded(content::BrowserContext* context,
                         const extensions::Extension* extension) override {
    SendWebStoreIfOurs(extension);
    SendApps();
  }
  void OnExtensionUnloaded(
      content::BrowserContext* context,
      const extensions::Extension* extension,
      extensions::UnloadedExtensionReason reason) override {
    SendWebStoreIfOurs(extension);
    SendApps();
  }
  void OnExtensionInstalled(content::BrowserContext* context,
                            const extensions::Extension* extension,
                            bool is_update) override {
    SendApps();
  }
  void OnExtensionUninstalled(content::BrowserContext* context,
                              const extensions::Extension* extension,
                              extensions::UninstallReason reason) override {
    SendWebStoreIfOurs(extension);
    SendApps();
  }
  void OnShutdown(extensions::ExtensionRegistry* registry) override {
    extensions_observation_.Reset();
  }

  // extensions::PermissionsManager::Observer:
  // Site access changed on chrome://extensions or by policy: the rows
  // quote Chromium's permission text, so repaint them.
  void OnExtensionPermissionsUpdated(
      const extensions::Extension& extension,
      const extensions::PermissionSet& permissions,
      extensions::PermissionsManager::UpdateReason reason) override {
    SendApps();
  }

 private:
  PrefService* GetPrefs() {
    return user_prefs::UserPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  // How many days old the oldest list in use is, or -1 when that
  // cannot be told. Both services answer for the copies they actually
  // loaded, so the page cannot claim the lists are fresher than they
  // are. A copy that shipped counts from the day it was made, which is
  // written beside it, and one that was downloaded from its file time:
  // see GetListMadeAt(). The scam list only counts when this build
  // ships one.
  static int ListAgeInDays(const AdblockService* ads, const ScamService* scam) {
    const base::Time ads_at = ads->list_time();
    if (ads_at.is_null()) {
      return -1;
    }
    base::Time oldest = ads_at;
    if (kScamBlockingAvailable) {
      const base::Time scam_at = scam->list_time();
      if (scam_at.is_null()) {
        return -1;
      }
      oldest = std::min(oldest, scam_at);
    }
    const base::TimeDelta age = base::Time::Now() - oldest;
    return std::max(0, age.InDays());
  }

  // The profile's own list, as it is right now.
  base::ListValue OffSites() {
    base::ListValue sites;
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& site : prefs->GetList(prefs::kBlockingOffSites)) {
        if (site.is_string()) {
          sites.Append(site.GetString());
        }
      }
    }
    return sites;
  }

  extensions::ExtensionRegistry* GetExtensionRegistry() {
    return extensions::ExtensionRegistry::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  // "on", "off" or "removed", read from the registry each time.
  const char* WebStoreState() {
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!registry) {
      return "removed";
    }
    if (registry->enabled_extensions().Contains(kWebStoreExtensionId)) {
      return "on";
    }
    return registry->GetInstalledExtension(kWebStoreExtensionId) ? "off"
                                                                 : "removed";
  }

  void SendWebStoreIfOurs(const extensions::Extension* extension) {
    if (extension && extension->id() == kWebStoreExtensionId &&
        IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showWebStore",
                                             base::Value(WebStoreState()));
    }
  }

  static bool IsListedAddon(const extensions::Extension& extension) {
    return extension.is_extension() && extension.id() != kWebStoreExtensionId &&
           !extensions::Manifest::IsComponentLocation(extension.location());
  }

  extensions::ManagementPolicy* AddonPolicy() {
    auto* context = web_ui()->GetWebContents()->GetBrowserContext();
    auto* system = extensions::ExtensionSystem::Get(context);
    return !context->IsOffTheRecord() && system ? system->management_policy()
                                               : nullptr;
  }

  bool CanSwitchAddon(const extensions::Extension& extension, bool on) {
    auto* policy = AddonPolicy();
    if (!policy || !policy->UserMayModifySettings(&extension, nullptr)) {
      return false;
    }
    if (on) {
      return !policy->MustRemainEnabled(&extension, nullptr);
    }
    // Anything Chromium disabled for a reason other than a user choosing
    // Off must go through Chromium's own review and recovery flow.
    auto* registry = GetExtensionRegistry();
    auto* prefs = extensions::ExtensionPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
    return !policy->MustRemainDisabled(&extension, nullptr) && prefs &&
           registry->disabled_extensions().Contains(extension.id()) &&
           prefs->HasOnlyDisableReason(
               extension.id(), extensions::disable_reason::DISABLE_USER_ACTION);
  }

  bool CanRemoveAddon(const extensions::Extension& extension) {
    auto* policy = AddonPolicy();
    return policy && policy->UserMayModifySettings(&extension, nullptr) &&
           !policy->MustRemainInstalled(&extension, nullptr);
  }

  static webstore::ExtensionInstallSource MapManifestLocation(
      extensions::mojom::ManifestLocation loc) {
    switch (loc) {
      case extensions::mojom::ManifestLocation::kInternal:
        return webstore::ExtensionInstallSource::kInternal;
      case extensions::mojom::ManifestLocation::kUnpacked:
        return webstore::ExtensionInstallSource::kUnpacked;
      case extensions::mojom::ManifestLocation::kExternalPref:
        return webstore::ExtensionInstallSource::kExternalPref;
      case extensions::mojom::ManifestLocation::kExternalRegistry:
        return webstore::ExtensionInstallSource::kExternalRegistry;
      case extensions::mojom::ManifestLocation::kExternalPrefDownload:
        return webstore::ExtensionInstallSource::kExternalPrefDownload;
      case extensions::mojom::ManifestLocation::kExternalPolicy:
        return webstore::ExtensionInstallSource::kExternalPolicy;
      case extensions::mojom::ManifestLocation::kExternalPolicyDownload:
        return webstore::ExtensionInstallSource::kExternalPolicyDownload;
      case extensions::mojom::ManifestLocation::kCommandLine:
        return webstore::ExtensionInstallSource::kCommandLine;
      case extensions::mojom::ManifestLocation::kComponent:
      case extensions::mojom::ManifestLocation::kExternalComponent:
        return webstore::ExtensionInstallSource::kComponent;
      case extensions::mojom::ManifestLocation::kInvalidLocation:
        return webstore::ExtensionInstallSource::kUnknown;
    }
    return webstore::ExtensionInstallSource::kUnknown;
  }

  base::ListValue AppRows() {
    base::ListValue rows;
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!registry) {
      return rows;
    }
    extensions::ExtensionPrefs* ext_prefs = extensions::ExtensionPrefs::Get(
        web_ui()->GetWebContents()->GetBrowserContext());
    std::vector<std::pair<std::string, base::DictValue>> found;
    const extensions::PermissionMessageProvider* provider =
        extensions::PermissionMessageProvider::Get();
    for (const auto& extension : registry->GenerateInstalledExtensionsSet()) {
      if (!IsListedAddon(*extension)) {
        continue;
      }
      base::ListValue perms;
      for (const extensions::PermissionMessage& message :
           provider->GetPermissionMessages(provider->GetAllPermissionIDs(
               extension->permissions_data()->active_permissions(),
               extension->GetType()))) {
        perms.Append(base::UTF16ToUTF8(message.message()));
        for (const auto& detail : message.submessages()) {
          perms.Append(base::UTF16ToUTF8(detail));
        }
      }
      const bool on = registry->enabled_extensions().Contains(extension->id());

      webstore::ExtensionAuditInput audit_input;
      audit_input.extension_id = extension->id();
      audit_input.extension_name = extension->name();
      audit_input.install_source = MapManifestLocation(extension->location());
      audit_input.from_webstore = extension->from_webstore();
      audit_input.enabled = on;
      if (const extensions::PermissionsData* perm_data =
              extension->permissions_data()) {
        const std::set<std::string> api_names =
            perm_data->active_permissions().GetAPIsAsStrings();
        audit_input.active_api_permissions.assign(api_names.begin(),
                                                  api_names.end());
        const extensions::URLPatternSet effective_hosts =
            perm_data->GetEffectiveHostPermissions();
        for (const URLPattern& pattern : effective_hosts) {
          audit_input.active_host_permissions.push_back(pattern.GetAsString());
        }
      }
      if (ext_prefs) {
        if (std::unique_ptr<extensions::PermissionSet> granted =
                ext_prefs->GetGrantedPermissions(extension->id())) {
          audit_input.has_granted_permissions = true;
          const std::set<std::string> granted_apis =
              granted->GetAPIsAsStrings();
          audit_input.granted_api_permissions.assign(granted_apis.begin(),
                                                     granted_apis.end());
          for (const URLPattern& pattern : granted->effective_hosts()) {
            audit_input.granted_host_permissions.push_back(
                pattern.GetAsString());
          }
        }
        audit_input.escalated_permissions_flag =
            ext_prefs->DidExtensionEscalatePermissions(extension->id());
        const extensions::DisableReasonSet disable_reasons =
            ext_prefs->GetDisableReasons(extension->id());
        audit_input.disabled_for_permission_increase = disable_reasons.contains(
            extensions::disable_reason::DISABLE_PERMISSIONS_INCREASE);
        audit_input.disabled_unverified_or_corrupted =
            disable_reasons.contains(
                extensions::disable_reason::DISABLE_CORRUPTED) ||
            disable_reasons.contains(
                extensions::disable_reason::DISABLE_NOT_VERIFIED) ||
            disable_reasons.contains(
                extensions::disable_reason::DISABLE_SIDELOAD_WIPEOUT);
      }
      const webstore::ExtensionAuditReport audit =
          webstore::AuditInstalledExtension(audit_input);
      base::ListValue risk_reasons;
      for (const std::string& reason : audit.plain_reasons) {
        risk_reasons.Append(reason);
      }

      const KnownAddon* known = FindKnownAddon(extension->id());
      base::DictValue row;
      row.Set("id", extension->id());
      row.Set("name", extension->name());
      row.Set("group", AddonGroupKey(GroupForAddon(extension->id())));
      row.Set("line", known ? known->line : "");
      row.Set("perms", std::move(perms));
      row.Set("riskLevel",
              webstore::ExtensionRiskLevelToString(audit.risk_level));
      row.Set("riskLabel", audit.badge_label);
      row.Set("riskScore", audit.risk_score);
      row.Set("riskSummary", audit.summary);
      row.Set("riskReasons", std::move(risk_reasons));
      row.Set("isSideloaded", audit.is_sideloaded);
      row.Set("hasEscalation", audit.has_permission_escalation);
      row.Set("installSource", webstore::ExtensionInstallSourceToString(
                                   audit_input.install_source));
      row.Set("on", on);
      row.Set("canSwitch", CanSwitchAddon(*extension, on));
      row.Set("canRemove", CanRemoveAddon(*extension));
      found.emplace_back(extension->name(), std::move(row));
    }
    std::sort(found.begin(), found.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    for (auto& entry : found) {
      rows.Append(std::move(entry.second));
    }
    return rows;
  }

  // The AI assistant row, read from what chrome://boring-ai saved.
  base::DictValue AiRowValue() {
    std::string provider;
    std::string host;
    bool on_this_computer = false;
    bool can_change = false;
    if (PrefService* prefs = GetPrefs()) {
      if (const auto* pref = prefs->FindPreference(ai::prefs::kProvider)) {
        provider = prefs->GetString(ai::prefs::kProvider);
        can_change = pref->IsUserModifiable();
      }
      if (prefs->FindPreference(ai::prefs::kOllamaUrl)) {
        const GURL url(prefs->GetString(ai::prefs::kOllamaUrl));
        if (url.SchemeIsHTTPOrHTTPS()) {
          host = url.host();
        }
        on_this_computer = ai::OllamaStaysOnThisMachine(prefs);
      }
    }
    const AiRow row = DescribeAiRow(provider, host, on_this_computer);
    base::DictValue out;
    out.Set("on", row.on);
    out.Set("label", row.label);
    out.Set("host", row.host);
    out.Set("canTurnOff", row.on && can_change);
    return out;
  }

  bool HasEnabledPasswordAddon() {
    if (auto* registry = GetExtensionRegistry()) {
      for (const auto& extension : registry->enabled_extensions()) {
        if (GroupForAddon(extension->id()) == AddonGroup::kPasswordManager) {
          return true;
        }
      }
    }
    return false;
  }

  base::DictValue PasswordRowValue() {
    PrefService* prefs = GetPrefs();
    const auto* pref = prefs ? prefs->FindPreference(
                                   password_manager::prefs::kCredentialsEnableService)
                             : nullptr;
    base::DictValue out;
    out.Set("show", pref && HasEnabledPasswordAddon());
    out.Set("stopped", pref && !pref->GetValue()->GetBool());
    out.Set("canChange", pref && pref->IsUserModifiable() &&
                             !web_ui()->GetWebContents()->GetBrowserContext()
                                  ->IsOffTheRecord());
    return out;
  }

  void SendApps() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showApps", AppRows(),
                                             AiRowValue(), PasswordRowValue());
    }
    SendHosts();
  }

  // Native messaging hosts. The registry and the manifests are read off
  // the UI thread each time the page opens; the rows are rebuilt from that
  // result whenever the list, the add-ons or a policy change.
  void ScanHosts() {
    hosts_scanning_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE,
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN},
        base::BindOnce(&ScanNativeHosts),
        base::BindOnce(&ProtectionMessageHandler::OnHostsScanned,
                       weak_factory_.GetWeakPtr()));
  }

  void OnHostsScanned(std::vector<NativeHost> hosts) {
    hosts_ = std::move(hosts);
    hosts_scanned_ = true;
    SendHosts();
  }

  // Enterprise policy decides for itself, see ChromeMessagingDelegate.
  bool HostsManaged() {
    PrefService* prefs = GetPrefs();
    return prefs && (prefs->IsManagedPreference(
                         extensions::pref_names::kNativeMessagingBlocklist) ||
                     prefs->IsManagedPreference(
                         extensions::pref_names::kNativeMessagingAllowlist));
  }

  bool HostBlockedByPolicy(const std::string& name) {
    PrefService* prefs = GetPrefs();
    if (!prefs || !prefs->IsManagedPreference(
                      extensions::pref_names::kNativeMessagingBlocklist)) {
      return false;
    }
    const base::ListValue& blocklist =
        prefs->GetList(extensions::pref_names::kNativeMessagingBlocklist);
    if (!blocklist.contains(name) && !blocklist.contains("*")) {
      return false;
    }
    return !(prefs->IsManagedPreference(
                 extensions::pref_names::kNativeMessagingAllowlist) &&
             prefs->GetList(extensions::pref_names::kNativeMessagingAllowlist)
                 .contains(name));
  }

  bool CanSwitchHosts() {
    PrefService* prefs = GetPrefs();
    const auto* pref =
        prefs ? prefs->FindPreference(prefs::kNativeHostsAllowed) : nullptr;
    return pref && pref->IsUserModifiable() && !HostsManaged();
  }

  base::ListValue HostRows() {
    base::ListValue rows;
    PrefService* prefs = GetPrefs();
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (!prefs) {
      return rows;
    }
    const bool managed = HostsManaged();
    const bool can_switch = CanSwitchHosts();
    const base::ListValue& allowed = prefs->GetList(prefs::kNativeHostsAllowed);
    for (const NativeHost& host : hosts_) {
      base::ListValue addons;
      for (const std::string& id : host.add_on_ids) {
        const extensions::Extension* extension =
            registry ? registry->GetInstalledExtension(id) : nullptr;
        if (extension) {
          addons.Append(extension->name());
        }
      }
      base::DictValue row;
      row.Set("name", host.name);
      row.Set("title", host.description);
      row.Set("app", host.app.AsUTF8Unsafe());
      row.Set("addons", std::move(addons));
      row.Set("on", managed ? !HostBlockedByPolicy(host.name)
                            : allowed.contains(host.name));
      row.Set("managed", managed);
      row.Set("canSwitch", can_switch);
      rows.Append(std::move(row));
    }
    return rows;
  }

  void SendHosts() {
    if (IsJavascriptAllowed() && hosts_scanned_) {
      web_ui()->CallJavascriptFunctionUnsafe("showHosts", HostRows());
    }
  }

  // The switch behind one host row. Only a host this page listed can be
  // switched on, never one the page names by guess.
  void HandleSetNativeHost(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && CanSwitchHosts() && args.size() == 2 && args[0].is_string() &&
        args[1].is_bool()) {
      const std::string& name = args[0].GetString();
      const bool on = args[1].GetBool();
      const bool listed =
          std::any_of(hosts_.begin(), hosts_.end(),
                      [&](const NativeHost& h) { return h.name == name; });
      const bool allowed =
          prefs->GetList(prefs::kNativeHostsAllowed).contains(name);
      if (on != allowed && (listed || !on)) {
        ScopedListPrefUpdate update(prefs, prefs::kNativeHostsAllowed);
        if (on) {
          update->Append(name);
        } else {
          update->EraseValue(base::Value(name));
        }
      }
    }
    SendHosts();
  }

  // The switch behind one add-on row. Only an add-on that has a row can be
  // switched from here, never one the page names by guess.
  void HandleSetApp(const base::ListValue& args) {
    extensions::ExtensionRegistry* registry = GetExtensionRegistry();
    if (registry && args.size() == 2 && args[0].is_string() &&
        args[1].is_bool()) {
      const std::string& id = args[0].GetString();
      const extensions::Extension* extension =
          registry->GetInstalledExtension(id);
      extensions::ExtensionRegistrar* registrar =
          extensions::ExtensionRegistrar::Get(
              web_ui()->GetWebContents()->GetBrowserContext());
      const bool on = registry->enabled_extensions().Contains(id);
      if (extension && registrar && IsListedAddon(*extension) &&
          on != args[1].GetBool() && CanSwitchAddon(*extension, on)) {
        if (args[1].GetBool()) {
          registrar->EnableExtension(id);
        } else {
          registrar->DisableExtension(
              id, {extensions::disable_reason::DISABLE_USER_ACTION});
        }
      }
    }
    SendApps();
  }

  void HandleRemoveApp(const base::ListValue& args) {
    auto* registry = GetExtensionRegistry();
    if (uninstall_dialog_open_ || !registry || args.size() != 1 ||
        !args[0].is_string()) {
      return;
    }
    const auto* extension = registry->GetInstalledExtension(args[0].GetString());
    if (!extension || !IsListedAddon(*extension) || !CanRemoveAddon(*extension)) {
      return;
    }
    auto* contents = web_ui()->GetWebContents();
    auto parent = contents->GetTopLevelNativeWindow();
    if (!parent) {
      return;
    }
    uninstall_dialog_ = extensions::ExtensionUninstallDialog::Create(
        Profile::FromBrowserContext(contents->GetBrowserContext()), parent, this);
    uninstall_dialog_open_ = true;
    uninstall_dialog_->ConfirmUninstall(
        base::WrapRefCounted(extension), extensions::UNINSTALL_REASON_USER_INITIATED,
        extensions::UNINSTALL_SOURCE_CHROME_EXTENSIONS_PAGE);
  }

  void OnExtensionUninstallDialogClosed(bool did_start_uninstall,
                                       const std::u16string& error) override {
    uninstall_dialog_open_ = false;
  }

  void HandleSetStopSavingPasswords(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    const auto settings = PasswordRowValue();
    if (args.size() == 1 && args[0].is_bool() &&
        settings.FindBool("show").value_or(false) &&
        settings.FindBool("canChange").value_or(false)) {
      prefs->SetBoolean(password_manager::prefs::kCredentialsEnableService,
                        !args[0].GetBool());
    }
    SendApps();
  }

  // The AI switch only turns the assistant off. Choosing a provider and
  // typing a key stay on chrome://boring-ai.
  void HandleSetAiOff(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (args.empty() && prefs &&
        AiRowValue().FindBool("canTurnOff").value_or(false)) {
      prefs->SetString(ai::prefs::kProvider, "off");
    }
    SendApps();
  }

  // "Keep a copy in a folder", see components/boring/folder_copy.
  folder_copy::FolderCopy* Folder() {
    return folder_copy::FolderCopy::Get(Profile::FromBrowserContext(
        web_ui()->GetWebContents()->GetBrowserContext()));
  }

  base::DictValue FolderValue() {
    if (folder_copy::FolderCopy* folder = Folder()) {
      return folder->UiState();
    }
    base::DictValue state;
    state.Set("available", false);
    return state;
  }

  void SendFolder() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showFolder", FolderValue());
    }
  }

  // Chromium's folder picker. Turning the row on and "Change folder" both
  // come here; closing the picker leaves things as they were.
  void HandleChooseFolder(const base::ListValue& args) {
    folder_copy::FolderCopy* folder = Folder();
    if (folder && !folder_picker_) {
      folder_picker_ = std::make_unique<folder_copy::FolderPicker>(
          web_ui()->GetWebContents(), folder->Dir(),
          base::BindOnce(&ProtectionMessageHandler::OnFolderChosen,
                         weak_factory_.GetWeakPtr()));
    }
  }

  void OnFolderChosen(const base::FilePath& dir) {
    folder_picker_.reset();
    folder_copy::FolderCopy* folder = Folder();
    if (folder && !dir.empty()) {
      folder->SetDir(dir);
    }
    SendFolder();
  }

  void HandleClearFolder(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->SetDir(base::FilePath());
    }
    SendFolder();
  }

  void HandleLoadFromFolder(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->Load();
    }
  }

  void HandleSaveOverFolder(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->SaveOver();
    }
  }

  void HandleApplyFolderSettings(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->ApplyPending();
    }
    // New filter rules get their engine now rather than at the next page.
    ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
    // The switches above changed too.
    HandleGet(args);
  }

  void HandleSkipFolderSettings(const base::ListValue& args) {
    if (folder_copy::FolderCopy* folder = Folder()) {
      folder->DropPending();
    }
  }

  // Encrypted bidirectional BYO-folder sync, see
  // components/boring/folder_copy/folder_sync_service.{h,cc}.
  folder_copy::FolderSyncService* FolderSync() {
    return EnsureFolderSyncService(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  base::DictValue FolderSyncValue() {
    return BuildFolderSyncStatusDict(
        web_ui()->GetWebContents()->GetBrowserContext(), GetPrefs(),
        FolderSync());
  }

  void SendFolderSync() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showFolderSync",
                                             FolderSyncValue());
    }
  }

  void OnFolderSyncChanged() {
    MirrorFolderSyncMetadataToPrefs(GetPrefs(), FolderSync());
    SendFolderSync();
  }

  void HandleGetFolderSyncStatus(const base::ListValue& args) {
    AllowJavascript();
    SendFolderSync();
  }

  void HandleChooseSyncFolder(const base::ListValue& args) {
    folder_copy::FolderSyncService* sync = FolderSync();
    if (sync && !sync_folder_picker_) {
      sync_folder_picker_ = std::make_unique<folder_copy::FolderPicker>(
          web_ui()->GetWebContents(), sync->SyncDir(),
          base::BindOnce(&ProtectionMessageHandler::OnSyncFolderChosen,
                         weak_factory_.GetWeakPtr()));
    } else {
      SendFolderSync();
    }
  }

  void OnSyncFolderChosen(const base::FilePath& dir) {
    sync_folder_picker_.reset();
    folder_copy::FolderSyncService* sync = FolderSync();
    PrefService* prefs = GetPrefs();
    if (sync && !dir.empty()) {
      if (!sync->SyncDir().empty() && sync->SyncDir() != dir) {
        sync->Lock();
      }
      sync->SetSyncDir(dir);
      if (prefs) {
        prefs->SetFilePath(prefs::kBoringFolderSyncDir, dir);
        prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, true);
      }
      MirrorFolderSyncMetadataToPrefs(prefs, sync);
    }
    SendFolderSync();
  }

  // [passphrase]. Held in memory only and scrubbed immediately after handoff.
  void HandleUnlockFolderSync(const base::ListValue& args) {
    if (args.size() != 1 || !args[0].is_string()) {
      SendFolderSync();
      return;
    }
    std::string secret = args[0].GetString();
    folder_copy::FolderSyncService* sync = FolderSync();
    PrefService* prefs = GetPrefs();
    if (!sync || sync->SyncDir().empty() || secret.empty() ||
        secret.size() > folder_copy::kMaxPassphraseBytes) {
      CleanseSecretBuffer(&secret);
      SendFolderSync();
      return;
    }
    if (prefs) {
      prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, true);
    }
    const bool accepted = sync->SetPassphrase(secret);
    CleanseSecretBuffer(&secret);
    if (!accepted) {
      SendFolderSync();
      return;
    }
    sync->SyncNow(
        /*force_allow_wipe=*/false,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
  }

  void HandleSyncFolderNow(const base::ListValue& args) {
    folder_copy::FolderSyncService* sync = FolderSync();
    if (!sync) {
      SendFolderSync();
      return;
    }
    sync->SyncNow(
        /*force_allow_wipe=*/false,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
  }

  // [new passphrase]. Scrubbed immediately after handoff to FolderSyncService.
  void HandleRotateFolderSyncPassphrase(const base::ListValue& args) {
    if (args.size() != 1 || !args[0].is_string()) {
      SendFolderSync();
      return;
    }
    std::string secret = args[0].GetString();
    folder_copy::FolderSyncService* sync = FolderSync();
    if (!sync || !sync->IsUnlocked() ||
        sync->last_status().state == folder_copy::SyncState::kWrongPassphrase ||
        secret.empty() || secret.size() > folder_copy::kMaxPassphraseBytes) {
      CleanseSecretBuffer(&secret);
      SendFolderSync();
      return;
    }
    sync->RotatePassphrase(
        secret,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
    CleanseSecretBuffer(&secret);
  }

  // [true]. Only honors an explicit confirmation while wipe guard is active.
  void HandleConfirmFolderSyncWipeOverride(const base::ListValue& args) {
    folder_copy::FolderSyncService* sync = FolderSync();
    const bool wipe_blocked =
        sync && (sync->last_status().wipe_guard_triggered ||
                 sync->last_status().state ==
                     folder_copy::SyncState::kBlockedAccidentalWipe);
    if (!sync || args.size() != 1 || !args[0].is_bool() || !args[0].GetBool() ||
        !sync->IsUnlocked() || !wipe_blocked) {
      SendFolderSync();
      return;
    }
    sync->SyncNow(
        /*force_allow_wipe=*/true,
        base::BindOnce(&ProtectionMessageHandler::OnFolderSyncActionDone,
                       weak_factory_.GetWeakPtr()));
  }

  void HandleLockFolderSync(const base::ListValue& args) {
    if (folder_copy::FolderSyncService* sync = FolderSync()) {
      sync->Lock();
      MirrorFolderSyncMetadataToPrefs(GetPrefs(), sync);
    }
    SendFolderSync();
  }

  void HandleDisableFolderSync(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs) {
      prefs->SetBoolean(prefs::kBoringFolderSyncEnabled, false);
      prefs->SetFilePath(prefs::kBoringFolderSyncDir, base::FilePath());
    }
    if (folder_copy::FolderSyncService* sync = FolderSync()) {
      sync->Lock();
      sync->SetSyncDir(base::FilePath());
      MirrorFolderSyncMetadataToPrefs(prefs, sync);
    }
    SendFolderSync();
  }

  void HandleSetFolderSyncAutoSync(const base::ListValue& args) {
    if (args.size() == 1 && args[0].is_bool()) {
      const bool enabled = args[0].GetBool();
      if (PrefService* prefs = GetPrefs()) {
        prefs->SetBoolean(prefs::kBoringFolderSyncAutoSync, enabled);
      }
      if (folder_copy::FolderSyncService* sync = FolderSync()) {
        sync->SetAutoSyncEnabled(enabled);
      }
    }
    SendFolderSync();
  }

  void OnFolderSyncActionDone(folder_copy::SyncStatus status) {
    MirrorFolderSyncMetadataToPrefs(GetPrefs(), FolderSync());
    if (status.ok() && status.remote_changed_local) {
      ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
    }
    SendFolderSync();
  }

  base::ListValue NeverSleepSites() {
    base::ListValue sites;
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& site :
           prefs->GetList(prefs::kBoringNeverSleepSites)) {
        if (site.is_string()) {
          sites.Append(site.GetString());
        }
      }
    }
    return sites;
  }

  void SendNeverSleep() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showNeverSleep",
                                             NeverSleepSites());
    }
  }

  void SendLevel() {
    PrefService* prefs = GetPrefs();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (prefs && IsJavascriptAllowed()) {
      const bool locked =
          prefs->IsManagedPreference(prefs::kBoringBlockingLevel) ||
          !context || context->IsOffTheRecord();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showLevel",
          base::Value(prefs->GetInteger(prefs::kBoringBlockingLevel)),
          base::Value(locked));
    }
  }

  void SendOffSites() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showOffSites", OffSites());
    }
  }

  // The shipped index is read once per page, off the UI thread.
  void LoadRegionalIndex() {
    if (regional_requested_) {
      SendRegional();
      return;
    }
    regional_requested_ = true;
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(&ReadRegionalIndex),
        base::BindOnce(&ProtectionMessageHandler::OnRegionalIndex,
                       weak_factory_.GetWeakPtr()));
  }

  void OnRegionalIndex(std::vector<RegionalListInfo> lists) {
    regional_ = std::move(lists);
    SendRegional();
  }

  bool ShipsRegionalList(const std::string& id) const {
    return std::ranges::any_of(
        regional_, [&id](const RegionalListInfo& l) { return l.id == id; });
  }

  // The lists this build ships, and which of them this profile chose.
  // An id left in the pref by an older build that no longer ships it is
  // not shown, and does nothing.
  void SendRegional() {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue lists;
    for (const RegionalListInfo& info : regional_) {
      lists.Append(
          base::DictValue().Set("id", info.id).Set("title", info.title));
    }
    base::ListValue chosen;
    if (PrefService* prefs = GetPrefs()) {
      for (const base::Value& id :
           prefs->GetList(prefs::kBoringRegionalLists)) {
        if (id.is_string() && ShipsRegionalList(id.GetString())) {
          chosen.Append(id.GetString());
        }
      }
    }
    web_ui()->CallJavascriptFunctionUnsafe("showRegional", lists, chosen);
  }

  // Switch kinds that change state shared by every profile.
  static bool IsBrowserWideKind(const std::string& kind) {
    return kind == "local_state" || kind == "updater";
  }

  // The switch behind one "On its own" row. The row's kind and pref come
  // from the compiled-in file, never from the page.
  void ApplyConnection(const std::string& id, bool on) {
    const base::ListValue* list = ConnectionList();
    if (!list) {
      return;
    }
    for (const base::Value& item : *list) {
      const base::DictValue* entry = item.GetIfDict();
      const std::string* entry_id = entry ? entry->FindString("id") : nullptr;
      const base::DictValue* sw = entry ? entry->FindDict("switch") : nullptr;
      const std::string* kind = sw ? sw->FindString("kind") : nullptr;
      if (!entry_id || *entry_id != id || !kind) {
        continue;
      }
      content::BrowserContext* context =
          web_ui()->GetWebContents()->GetBrowserContext();
      // Secure DNS and automatic updates are shared by every profile, so a
      // guest or incognito window may not change them.
      if (IsBrowserWideKind(*kind) && context->IsOffTheRecord()) {
        return;
      }
      if (*kind == "local_state") {
        SetSecureDnsEnabled(on);
      } else if (*kind == "profile") {
        const std::string* pref = sw->FindString("pref");
        PrefService* prefs = GetPrefs();
        if (pref && prefs && !context->IsOffTheRecord() &&
            !prefs->IsManagedPreference(*pref)) {
          prefs->SetBoolean(*pref, on);
        }
      } else if (*kind == "updater") {
        PrefService* local_state =
            g_browser_process ? g_browser_process->local_state() : nullptr;
        if (!(local_state &&
              local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled))) {
          BrowserUpdater::SetAutomatic(on);
        }
      } else if (*kind == "extension") {
        const std::string* ext = sw->FindString("extension_id");
        extensions::ExtensionRegistrar* registrar =
            extensions::ExtensionRegistrar::Get(context);
        if (ext && registrar && std::string(WebStoreState()) != "removed") {
          if (on) {
            registrar->EnableExtension(*ext);
          } else {
            registrar->DisableExtension(
                *ext, {extensions::disable_reason::DISABLE_USER_ACTION});
          }
        }
      }
      return;
    }
  }

  void HandleAddUserList(const base::ListValue& args) {
    std::string problem = "Could not add the list.";
    if (args.size() == 1 && args[0].is_string()) {
      problem = AddUserList(web_ui()->GetWebContents()->GetBrowserContext(),
                            args[0].GetString());
    }
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("showUserListStatus",
                                           base::Value(problem));
    HandleGet(args);
  }

  void HandleRemoveUserList(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showUserListStatus",
          base::Value("Change filter lists in a normal window."));
      HandleGet(args);
      return;
    }
    if (args.size() == 1 && args[0].is_string()) {
      RemoveUserList(context, args[0].GetString());
    }
    HandleGet(args);
  }

  // The lists added by address, as the page draws them.
  base::ListValue UserListRows() {
    base::ListValue rows;
    int id = 0;
    for (const UserListInfo& list : GetUserLists(
             web_ui()->GetWebContents()->GetBrowserContext())) {
      base::DictValue row;
      row.Set("id", id++);
      row.Set("url", list.url);
      row.Set("host", list.host);
      row.Set("updated",
              list.updated.is_null()
                  ? 0.0
                  : list.updated.InMillisecondsFSinceUnixEpochIgnoringNull());
      row.Set("error", list.error);
      row.Set("busy", list.busy);
      rows.Append(std::move(row));
    }
    return rows;
  }

  void HandleSetConnection(const base::ListValue& args) {
    if (args.size() >= 2 && args[0].is_string() && args[1].is_bool()) {
      ApplyConnection(args[0].GetString(), args[1].GetBool());
    }
    HandleGet(args);
  }

  // What each "On its own" row shows: its text from the file and the
  // real state of its switch, read fresh each time.
  base::ListValue OwnConnections() {
    base::ListValue rows;
    const base::ListValue* list = ConnectionList();
    if (!list) {
      return rows;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    for (const base::Value& item : *list) {
      const base::DictValue* entry = item.GetIfDict();
      const base::DictValue* sw = entry ? entry->FindDict("switch") : nullptr;
      const std::string* kind = sw ? sw->FindString("kind") : nullptr;
      if (!kind) {
        continue;
      }
      bool on = false;
      bool can_switch = true;
      std::string detail;
      if (*kind == "local_state") {
        const PrivacyState privacy = GetPrivacyState(context);
        on = !privacy.dns_mode.empty() && privacy.dns_mode != "off";
        can_switch = !privacy.dns_managed;
        if (privacy.dns_managed) {
          detail = "Set by your administrator.";
        } else if (privacy.dns_mode == "automatic") {
          // The switch shows on, but scam blocking and the check for
          // trackers hidden behind a site's own address run only in
          // secure mode.
          detail = "Secure DNS is set to automatic in Settings. Scam "
                   "blocking and the check for trackers hidden behind a "
                   "site's own address need secure mode.";
        }
      } else if (*kind == "profile") {
        const std::string* pref = sw->FindString("pref");
        on = pref && prefs && prefs->GetBoolean(*pref);
        if (pref && prefs && prefs->IsManagedPreference(*pref)) {
          can_switch = false;
          detail = "Set by your administrator.";
        } else if (context->IsOffTheRecord()) {
          can_switch = false;
          detail = "Change this in a normal window.";
        } else if (!ListUpdater::CanUpdate()) {
          detail = "This copy gets new lists when you install a newer version.";
        }
      } else if (*kind == "updater") {
        const BrowserUpdater::State state = BrowserUpdater::GetState();
        const bool ready = state == BrowserUpdater::State::kReady;
        PrefService* local_state =
            g_browser_process ? g_browser_process->local_state() : nullptr;
        const bool updates_managed =
            local_state &&
            local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled);
        on = ready && BrowserUpdater::IsAutomatic();
        can_switch = ready && !updates_managed;
        if (updates_managed) {
          detail = "Set by your administrator.";
        } else if (state == BrowserUpdater::State::kNoKey) {
          detail = "This preview does not update itself.";
        } else if (state == BrowserUpdater::State::kNotInstalled) {
          detail = "This copy was unpacked from a zip, so it does not "
                   "update itself.";
        } else if (state == BrowserUpdater::State::kNoLibrary) {
          detail = "The updater is missing from this copy.";
        } else if (state == BrowserUpdater::State::kDisabled) {
          detail = "Updates are turned off for this session.";
        }
      } else if (*kind == "extension") {
        const std::string state = WebStoreState();
        on = state == "on";
        can_switch = state != "removed";
        if (state == "removed") {
          detail = "The store is not installed.";
        }
      }
      if (can_switch && IsBrowserWideKind(*kind) &&
          context->IsOffTheRecord()) {
        can_switch = false;
        detail = "Change this in a normal window.";
      }
      base::DictValue row = entry->Clone();
      row.Remove("switch");
      row.Remove("code");
      row.Remove("scenario");
      row.Set("on", on);
      row.Set("canSwitch", can_switch);
      row.Set("unavailable", detail);
      rows.Append(std::move(row));
    }
    return rows;
  }

  void HandleGet(const base::ListValue& args) {
    // Opening this page is a good moment to make sure the lists are
    // loading, so the answer is about the lists and not about timing.
    ScamService* scam = ScamService::GetInstance();
    AdblockService* ads = AdblockService::GetInstance();
    // Only start the scam service when there is a list for it to
    // load; otherwise it would log a missing-list error on a build
    // that is not supposed to have one.
    if (kScamBlockingAvailable) {
      scam->EnsureLoading();
    }
    ads->EnsureLoading();
    if (!hosts_scanned_ && !hosts_scanning_) {
      ScanHosts();
    }

    PrefService* prefs = GetPrefs();

    // And a good moment to look for newer ones, unless this is an
    // incognito window, whose network session should not carry it.
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context->IsOffTheRecord()) {
      BrowserUpdater::AttachBrowserContext(context);
      ListUpdater::GetInstance()->MaybeCheck(
          prefs, context->GetDefaultStoragePartition()
                     ->GetURLLoaderFactoryForBrowserProcess());
      ScriptletUpdater::GetInstance()->MaybeCheck(
          prefs, context->GetDefaultStoragePartition()
                     ->GetURLLoaderFactoryForBrowserProcess());
    }
    base::DictValue out;
    out.Set("scam",
            kScamBlockingAvailable ? StatusName(scam->status()) : "off");
    out.Set("scamProblem", scam->status_message());
    // Turned off for this run by a switch: the engine may still load,
    // but no request is checked, so say off rather than on.
    out.Set("ads",
            AdblockService::IsDisabled() ? "off" : StatusName(ads->status()));
    out.Set("offSites", OffSites());
    out.Set("webStore", WebStoreState());
    out.Set("connections", OwnConnections());
    out.Set("userLists", UserListRows());
    out.Set("apps", AppRows());
    out.Set("ai", AiRowValue());
    out.Set("passwords", PasswordRowValue());
    out.Set("folder", FolderValue());
    out.Set("folderSync", FolderSyncValue());
    out.Set("adsProblem", ads->status_message());
    PrefService* local_state =
        g_browser_process ? g_browser_process->local_state() : nullptr;
    const bool is_otr = context->IsOffTheRecord();
    out.Set("isOffTheRecord", is_otr);
    out.Set("stopTakeovers",
            prefs && prefs->GetBoolean(prefs::kStopTakeovers));
    out.Set("stopTakeoversManaged",
            prefs && prefs->IsManagedPreference(prefs::kStopTakeovers));
    out.Set("warnScamTricks",
            prefs && prefs->GetBoolean(prefs::kWarnScamTricks));
    out.Set("warnScamTricksManaged",
            prefs && prefs->IsManagedPreference(prefs::kWarnScamTricks));
    out.Set("noBypass", prefs && prefs->GetBoolean(prefs::kNoScamBypass));
    out.Set("noBypassManaged",
            prefs && prefs->IsManagedPreference(prefs::kNoScamBypass));
    out.Set("hideSponsored",
            prefs && prefs->GetBoolean(prefs::kHideSponsoredResults));
    out.Set("listDays", ListAgeInDays(ads, scam));
    out.Set("listUpdates", ListUpdater::IsEnabled(prefs));
    out.Set("listUpdatesManaged",
            prefs && prefs->IsManagedPreference(prefs::kListUpdates));
    out.Set("listUpdatesAvailable", ListUpdater::CanUpdate());
    out.Set("scriptletHotUpdatesManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringScriptletHotUpdates));
    const PrivacyState privacy = GetPrivacyState(context);
    out.Set("httpsFirst", privacy.https_first);
    out.Set("httpsBalanced", privacy.https_balanced);
    out.Set("webrtc", privacy.webrtc_policy);
    out.Set("stripParams",
            prefs && prefs->GetBoolean(prefs::kStripTrackingParams));
    out.Set("stripParamsManaged",
            prefs && prefs->IsManagedPreference(prefs::kStripTrackingParams));
    out.Set("skipRedirects",
            prefs && prefs->GetBoolean(prefs::kSkipRedirects));
    out.Set("skipRedirectsManaged",
            prefs && prefs->IsManagedPreference(prefs::kSkipRedirects));
    out.Set("fingerprint",
            prefs && prefs->GetBoolean(prefs::kFingerprintNoise));
    out.Set("fingerprintManaged",
            prefs && prefs->IsManagedPreference(prefs::kFingerprintNoise));
    out.Set("hideCookies",
            prefs && prefs->GetBoolean(prefs::kBoringBlockCookieBanners));
    out.Set("hideCookiesManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringBlockCookieBanners));
    out.Set("ephemeralGlobalManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal));
    out.Set("selfHostSyncManaged",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringSelfHostSyncEnabled));
    out.Set("containerProxyManaged",
            prefs && prefs->IsManagedPreference(
                         prefs::kBoringContainerProxyAllowed));
    out.Set("webAppInstallApisManaged",
            local_state &&
                local_state->IsManagedPreference(
                    prefs::kBoringWebAppInstallApis));
    out.Set("updatesManaged",
            local_state &&
                local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled));
    out.Set("update", UpdateStateName(BrowserUpdater::GetState()));
    out.Set("updateAuto", BrowserUpdater::IsAutomatic());
    out.Set("version", BrowserUpdater::BuildVersion());
    out.Set("updateRecovery", UpdateRecoveryDict());
    out.Set("portableUpdate", PortableUpdateDict());
    out.Set("sessionRecovery", SessionRecoveryDict());
    out.Set("level",
            prefs ? prefs->GetInteger(prefs::kBoringBlockingLevel) : 0);
    out.Set("levelManaged",
            prefs && prefs->IsManagedPreference(prefs::kBoringBlockingLevel));
    out.Set("customRules", prefs ? prefs->GetString(prefs::kBoringCustomRules)
                                 : std::string());
    out.Set("memory", MemoryDict(is_otr));
    out.Set("neverSleep", NeverSleepSites());
    out.Set("gpuDiagnostics", GpuDiagnosticsDict());
    out.Set("readingComfort", ReadingComfortValue());
    out.Set("privacyControls", PrivacyControlsValue());
    out.Set("scriptletStatus", ScriptletStatusBaseValue(prefs));
    out.Set("ephemeralStorage", EphemeralStorageValue());
    out.Set("permissionsAudit", BuildPermissionsAuditDict(context));
    out.Set("backupSyncAuto",
            BuildAutoSyncStatusDict(context, prefs,
                                    self_host_sync_client_.get()));
    AllowJavascript();
    web_ui()->CallJavascriptFunctionUnsafe("loadProtection", out);
    LoadRegionalIndex();
    RequestScriptletStatus();
    RequestShortcuts();
    RequestReaderAppearance();
    RequestFamilySafeMode();
    RequestSafetyLog();
    RequestStorageFootprint();
    if (!password_health_requested_) {
      password_health_requested_ = true;
      RequestPasswordAuditInternal();
    }
    if (!passkey_health_requested_) {
      passkey_health_requested_ = true;
      RequestPasskeyDiagnosticsInternal();
    }
  }

  void HandleSetStopTakeovers(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kStopTakeovers)) {
      prefs->SetBoolean(prefs::kStopTakeovers, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetWarnScamTricks(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kWarnScamTricks)) {
      prefs->SetBoolean(prefs::kWarnScamTricks, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetNoScamBypass(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kNoScamBypass)) {
      prefs->SetBoolean(prefs::kNoScamBypass, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetHide(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool()) {
      prefs->SetBoolean(prefs::kHideSponsoredResults, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetStripParams(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kStripTrackingParams)) {
      prefs->SetBoolean(prefs::kStripTrackingParams, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetSkipRedirects(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kSkipRedirects)) {
      prefs->SetBoolean(prefs::kSkipRedirects, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetFingerprint(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kFingerprintNoise)) {
      prefs->SetBoolean(prefs::kFingerprintNoise, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetAutoUpdate(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* local_state =
        g_browser_process ? g_browser_process->local_state() : nullptr;
    if (context && !context->IsOffTheRecord() &&
        !(local_state &&
          local_state->IsManagedPreference(prefs::kBoringUpdatesEnabled)) &&
        !args.empty() && args[0].is_bool()) {
      BrowserUpdater::SetAutomatic(args[0].GetBool());
    }
    HandleGet(args);
  }

  // Runs update_policy appcast pre-flight first: installed copies only invoke
  // WinSparkle after ValidateUpdateOffer passes; portable copies refresh
  // read-only update availability without modifying files.
  void HandleCheckUpdateNow(const base::ListValue& args) {
    BrowserUpdater::CheckNowForContext(
        web_ui()->GetWebContents()->GetBrowserContext());
  }

  void OnUpdaterChanged() {
    if (IsJavascriptAllowed()) {
      HandleGet(base::ListValue());
    }
  }

  base::DictValue UpdateRecoveryDict() {
    const BrowserUpdater::RecoveryStatus status =
        BrowserUpdater::GetRecoveryStatus();
    return base::DictValue()
        .Set("checked", status.checked)
        .Set("checking", status.checking)
        .Set("heldByPolicy", status.held_by_policy)
        .Set("hasUpdate", status.has_update)
        .Set("phase", status.phase)
        .Set("lastFailure", status.last_failure)
        .Set("decision", status.decision)
        .Set("latestVersion", status.latest_version)
        .Set("message", status.message)
        .Set("guidance", status.guidance)
        .Set("consecutiveFailures",
             static_cast<int>(status.consecutive_failures));
  }

  base::DictValue PortableUpdateDict() {
    const BrowserUpdater::PortableUpdateStatus status =
        BrowserUpdater::GetPortableUpdateStatus();
    return base::DictValue()
        .Set("checked", status.checked)
        .Set("checking", status.checking)
        .Set("hasUpdate", status.has_update)
        .Set("latestVersion", status.latest_version)
        .Set("releaseUrl", status.release_url)
        .Set("recoveryPhase", status.recovery_phase)
        .Set("recoveryMessage", status.recovery_message)
        .Set("recoveryGuidance", status.recovery_guidance);
  }

  base::DictValue SessionRecoveryDict() {
    const SafeRestoreState state =
        GetSafeRestoreState(web_ui()->GetWebContents()->GetBrowserContext());
    base::ListValue tabs;
    for (const SafeRestoreTab& tab : state.tabs) {
      tabs.Append(base::DictValue()
                      .Set("url", tab.url)
                      .Set("title", tab.title)
                      .Set("pinned", tab.pinned)
                      .Set("tabGroupId", tab.tab_group_id)
                      .Set("windowId", static_cast<double>(tab.window_id)));
    }
    return base::DictValue()
        .Set("available", state.available)
        .Set("pickerActive", state.picker_active)
        .Set("crashLoopDetected", state.crash_loop_detected)
        .Set("usedPreviousBackup", state.used_previous_backup)
        .Set("recentCrashCount", static_cast<int>(state.recent_crash_count))
        .Set("capturedAtMs", static_cast<double>(state.captured_at_ms))
        .Set("tabs", std::move(tabs));
  }

  void SendSessionRecovery() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSessionRecovery",
                                             SessionRecoveryDict());
    }
  }

  void HandleGetSessionRecovery(const base::ListValue& args) {
    AllowJavascript();
    SendSessionRecovery();
  }

  void HandleRestoreSessionTabs(const base::ListValue& args) {
    AllowJavascript();
    std::vector<std::string> urls;
    if (args.size() == 1 && args[0].is_list()) {
      for (const base::Value& item : args[0].GetList()) {
        if (item.is_string()) {
          urls.push_back(item.GetString());
        }
      }
    }
    RestoreSelectedSessionTabs(web_ui()->GetWebContents()->GetBrowserContext(),
                               urls);
    SendSessionRecovery();
  }

  void HandleDismissSessionRecovery(const base::ListValue& args) {
    AllowJavascript();
    DismissSafeRestorePicker(web_ui()->GetWebContents()->GetBrowserContext());
    SendSessionRecovery();
  }

  void RequestPasswordAuditInternal() {
    RequestPasswordHealthAudit(
        web_ui()->GetWebContents()->GetBrowserContext(),
        base::BindOnce(&ProtectionMessageHandler::OnPasswordHealthReady,
                       weak_factory_.GetWeakPtr()));
  }

  void OnPasswordHealthReady(PasswordHealthSummary summary) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue weak_sites;
    for (const PasswordWeakSiteSummary& item : summary.weak_sites) {
      base::ListValue tips;
      for (const std::string& tip : item.tips) {
        tips.Append(tip);
      }
      weak_sites.Append(base::DictValue()
                            .Set("site", item.site)
                            .Set("strength", item.strength_label)
                            .Set("tips", std::move(tips)));
    }
    base::ListValue reused_groups;
    for (const PasswordReuseGroupSummary& group : summary.reused_groups) {
      base::ListValue sites;
      for (const std::string& site : group.sites) {
        sites.Append(site);
      }
      reused_groups.Append(base::DictValue().Set("sites", std::move(sites)));
    }
    base::DictValue out;
    out.Set("available", summary.available);
    out.Set("loaded", summary.loaded);
    out.Set("error", summary.error);
    out.Set("totalSaved", static_cast<int>(summary.total_saved));
    out.Set("weakCount", static_cast<int>(summary.weak_count));
    out.Set("fairCount", static_cast<int>(summary.fair_count));
    out.Set("strongCount", static_cast<int>(summary.strong_count));
    out.Set("reusedGroupCount", static_cast<int>(summary.reused_group_count));
    out.Set("reusedSiteCount", static_cast<int>(summary.reused_site_count));
    out.Set("weakSites", std::move(weak_sites));
    out.Set("reusedGroups", std::move(reused_groups));
    out.Set("summary", summary.summary);
    web_ui()->CallJavascriptFunctionUnsafe("showPasswordHealth", out);
  }

  void HandleRefreshPasswordHealth(const base::ListValue& args) {
    AllowJavascript();
    RequestPasswordAuditInternal();
  }

  void RequestPasskeyDiagnosticsInternal() {
    RequestPasskeyHealthDiagnostics(
        web_ui()->GetWebContents()->GetBrowserContext(),
        base::BindOnce(&ProtectionMessageHandler::OnPasskeyHealthReady,
                       weak_factory_.GetWeakPtr()));
  }

  void OnPasskeyHealthReady(PasskeyHealthSummary summary) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue managers;
    for (const PasskeyManagerEntrySummary& mgr : summary.managers) {
      managers.Append(base::DictValue()
                          .Set("displayName", mgr.display_name)
                          .Set("enabled", mgr.enabled)
                          .Set("ready", mgr.ready)
                          .Set("nativeHostState", mgr.native_host_state));
    }
    base::ListValue checks;
    for (const PasskeyHealthCheckSummary& check : summary.checks) {
      checks.Append(base::DictValue()
                        .Set("code", check.code)
                        .Set("severity", check.severity)
                        .Set("title", check.title)
                        .Set("detail", check.detail)
                        .Set("action", check.action));
    }
    base::DictValue out;
    out.Set("available", summary.available);
    out.Set("overallStatus", summary.overall_status);
    out.Set("passkeysReady", summary.passkeys_ready);
    out.Set("platformAuthenticatorReady", summary.platform_authenticator_ready);
    out.Set("hasActiveExternalManager", summary.has_active_external_manager);
    out.Set("hasConflictingManagers", summary.has_conflicting_managers);
    out.Set("hasNativeHostIssue", summary.has_native_host_issue);
    out.Set("webauthnApiVersion", static_cast<int>(summary.webauthn_api_version));
    out.Set("managers", std::move(managers));
    out.Set("checks", std::move(checks));
    out.Set("summary", summary.summary);
    web_ui()->CallJavascriptFunctionUnsafe("showPasskeyHealth", out);
  }

  void HandleRefreshPasskeyHealth(const base::ListValue& args) {
    AllowJavascript();
    RequestPasskeyDiagnosticsInternal();
  }

  // Strictly opt-in HIBP k-Anonymity check: requires explicit [true] click
  // payload from user button click; never invoked automatically on page load.
  void HandleCheckPasswordBreaches(const base::ListValue& args) {
    AllowJavascript();
    const bool explicit_click =
        args.size() == 1 && args[0].is_bool() && args[0].GetBool();
    RequestOptInBreachCheck(
        web_ui()->GetWebContents()->GetBrowserContext(), explicit_click,
        base::BindOnce(&ProtectionMessageHandler::OnBreachCheckReady,
                       weak_factory_.GetWeakPtr()));
  }

  void OnBreachCheckReady(BreachCheckSummary summary) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue breached_sites;
    for (const std::string& site : summary.breached_sites) {
      breached_sites.Append(site);
    }
    base::DictValue out;
    out.Set("available", summary.available);
    out.Set("ran", summary.ran);
    out.Set("inProgress", summary.in_progress);
    out.Set("error", summary.error);
    out.Set("checkedCount", static_cast<int>(summary.checked_count));
    out.Set("breachedCount", static_cast<int>(summary.breached_count));
    out.Set("prefixesQueried", static_cast<int>(summary.prefixes_queried));
    out.Set("breachedSites", std::move(breached_sites));
    out.Set("statusMessage", summary.status_message);
    web_ui()->CallJavascriptFunctionUnsafe("showBreachCheck", out);
  }

  void HandleSetListUpdates(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kListUpdates)) {
      prefs->SetBoolean(prefs::kListUpdates, args[0].GetBool());
    }
    HandleGet(args);
  }

  void HandleSetHideCookies(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && !args.empty() &&
        args[0].is_bool() &&
        !prefs->IsManagedPreference(prefs::kBoringBlockCookieBanners)) {
      prefs->SetBoolean(prefs::kBoringBlockCookieBanners, args[0].GetBool());
    }
    HandleGet(args);
  }

  // [id, on]. Only ids this build ships are written to the pref.
  void HandleSetRegionalList(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (!context || context->IsOffTheRecord() || !prefs || args.size() != 2 ||
        !args[0].is_string() || !args[1].is_bool() ||
        !ShipsRegionalList(args[0].GetString())) {
      SendRegional();
      return;
    }
    const std::string& id = args[0].GetString();
    const bool on = args[1].GetBool();
    if (prefs->GetList(prefs::kBoringRegionalLists).contains(id) != on) {
      ScopedListPrefUpdate update(prefs, prefs::kBoringRegionalLists);
      if (on) {
        update->Append(id);
      } else {
        update->EraseValue(base::Value(id));
      }
    }
    // The pref observer repaints; this covers a request that changed
    // nothing.
    SendRegional();
  }

  // [site, on]. Only turning blocking back on is offered here; a site is
  // added from the shield, on the site itself.
  void HandleSetSiteBlocking(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 2 &&
        args[0].is_string() && args[1].is_bool() && args[1].GetBool()) {
      SetBlockingOffForSite(prefs, args[0].GetString(), /*off=*/false);
      BlockingOffSites::ForContext(context);
    }
    // The pref observer repaints the list; this covers a request that
    // changed nothing.
    SendOffSites();
  }

  // [0 or 1]. The pref observer repaints.
  void HandleSetBlockingLevel(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_int() && (args[0].GetInt() == 0 || args[0].GetInt() == 1) &&
        !prefs->IsManagedPreference(prefs::kBoringBlockingLevel)) {
      prefs->SetInteger(prefs::kBoringBlockingLevel, args[0].GetInt());
    }
    SendLevel();
  }

  // [text]. Saved as typed, applied at once, then checked off the UI
  // thread so the page can list the lines the engine will not use.
  void HandleSetCustomRules(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (!context || context->IsOffTheRecord() || !prefs || args.size() != 1 ||
        !args[0].is_string() ||
        args[0].GetString().size() > kMaxCustomRulesLength) {
      return;
    }
    const std::string text = args[0].GetString();
    prefs->SetString(prefs::kBoringCustomRules, text);
    ApplyCustomRules(web_ui()->GetWebContents()->GetBrowserContext());
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::USER_VISIBLE},
        base::BindOnce(
            [](const std::string& rules) { return CheckCustomRules(rules); },
            text),
        base::BindOnce(&ProtectionMessageHandler::OnCustomRulesChecked,
                       weak_factory_.GetWeakPtr()));
  }

  void OnCustomRulesChecked(std::vector<CustomRuleProblem> problems) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    base::ListValue list;
    for (const CustomRuleProblem& problem : problems) {
      list.Append(base::DictValue()
                      .Set("line", static_cast<int>(problem.line))
                      .Set("rule", problem.rule)
                      .Set("error", problem.error));
    }
    web_ui()->CallJavascriptFunctionUnsafe("showFilterProblems", list);
  }

  void HandleSetMemorySaver(const base::ListValue& args) {
    if (args.size() == 1 && args[0].is_bool()) {
      SetMemorySaverOn(args[0].GetBool());
    }
    HandleGet(args);
  }

  // [0, 1 or 2]: Chromium's Moderate, Balanced and Maximum.
  void HandleSetMemorySaverLevel(const base::ListValue& args) {
    if (args.size() == 1 && args[0].is_int() && args[0].GetInt() >= 0 &&
        args[0].GetInt() <= static_cast<int>(MemorySaverLevel::kMaximum)) {
      SetMemorySaverLevel(static_cast<MemorySaverLevel>(args[0].GetInt()));
    }
    HandleGet(args);
  }

  // [minutes]: Clamped custom idle discard timeout in Local State.
  // Ignored when managed by enterprise policy or in Off-The-Record windows.
  void HandleSetMemorySaverDiscardMinutes(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (args.size() == 1 && args[0].is_int() && context) {
      SetMemorySaverDiscardMinutes(args[0].GetInt(),
                                   context->IsOffTheRecord());
    }
    HandleGet(args);
  }

  // [site, false]. Only taking a site off is offered here; a site is
  // added from the shield, on the site itself.
  void HandleSetNeverSleep(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (context && !context->IsOffTheRecord() && args.size() == 2 &&
        args[0].is_string() && args[1].is_bool() && !args[1].GetBool()) {
      const GURL site(args[0].GetString());
      if (site.is_valid() && site.SchemeIsHTTPOrHTTPS()) {
        performance::SetNeverSleep(context, site, false);
      }
    }
    // The pref observer repaints; this covers a request that changed
    // nothing.
    SendNeverSleep();
  }

  static base::DictValue GpuFeatureDict(performance::GpuFeatureState state) {
    return base::DictValue()
        .Set("state", std::string(performance::GpuFeatureStateToString(state)))
        .Set("label",
             std::string(performance::GpuFeatureStatePillLabel(state)));
  }

  base::DictValue GpuDiagnosticsDict() {
    const bool is_otr =
        web_ui()->GetWebContents()->GetBrowserContext()->IsOffTheRecord();
    const performance::GpuDiagnosticsReport report =
        performance::GetGpuDiagnosticsReport();
    base::DictValue features;
    features.Set("canvas2d", GpuFeatureDict(report.features.canvas_2d));
    features.Set("webgl", GpuFeatureDict(report.features.webgl));
    features.Set("webgl2", GpuFeatureDict(report.features.webgl2));
    features.Set("videoDecode", GpuFeatureDict(report.features.video_decode));
    features.Set("rasterization",
                 GpuFeatureDict(report.features.rasterization));
    features.Set("skiaGraphite", GpuFeatureDict(report.features.skia_graphite));

    base::DictValue out;
    out.Set("available", report.available);
    out.Set("mode", report.mode_id);
    out.Set("badgeLabel", report.badge_label);
    out.Set("warning", report.warning);
    out.Set("webglAvailable", report.webgl_available);
    out.Set("skiaGraphiteEnabled", report.skia_graphite_enabled);
    out.Set("virtualOrSoftwareAdapter", report.virtual_or_software_adapter);
    out.Set("hardwareAccelerationPrefEnabled",
            report.hardware_acceleration_pref_enabled);
    out.Set("hardwareAccelerationManaged",
            report.hardware_acceleration_managed);
    out.Set("hardwareAccelerationActive", report.hardware_acceleration_active);
    out.Set("gpuRasterizationForUi", report.gpu_rasterization_for_ui);
    out.Set("restartRequired", report.restart_required);
    out.Set("isOffTheRecord", is_otr);
    out.Set("canChange", !is_otr && !report.hardware_acceleration_managed);
    out.Set("adapterSummary", report.adapter_summary);
    out.Set("skiaBackend", report.skia_backend);
    out.Set("summary", report.summary);
    out.Set("guidance", report.guidance);
    out.Set("features", std::move(features));
    return out;
  }

  void SendGpuDiagnostics() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showGpuDiagnostics",
                                             GpuDiagnosticsDict());
    }
  }

  void HandleRefreshGpuDiagnostics(const base::ListValue& args) {
    AllowJavascript();
    SendGpuDiagnostics();
  }

  void HandleSetHardwareAcceleration(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context->IsOffTheRecord() && args.size() == 1 && args[0].is_bool()) {
      performance::SetHardwareAccelerationEnabled(args[0].GetBool());
    }
    SendGpuDiagnostics();
  }

  base::DictValue ReadingComfortValue() {
    return BuildReadingComfortDict(GetPrefs());
  }

  void SendReadingComfort() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showReadingComfort",
                                             ReadingComfortValue());
    }
  }

  void HandleGetReadingComfort(const base::ListValue& args) {
    AllowJavascript();
    SendReadingComfort();
  }

  void HandleApplyReadingComfortPreset(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_string()) {
      if (const std::optional<accessibility::ComfortPreset> preset =
              accessibility::PresetFromString(args[0].GetString())) {
        accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
        accessibility::ApplyPreset(&current, *preset);
        WriteAccessibilityPrefs(prefs, current);
      }
    }
    SendReadingComfort();
  }

  void HandleResetReadingComfort(const base::ListValue& args) {
    if (PrefService* prefs = GetPrefs()) {
      accessibility::A11yPrefs current = ReadAccessibilityPrefs(prefs);
      accessibility::ResetToStandard(&current);
      WriteAccessibilityPrefs(prefs, current);
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortZoom(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_int() &&
        prefs->FindPreference(prefs::kBoringA11yDefaultZoomPct)) {
      prefs->SetInteger(prefs::kBoringA11yDefaultZoomPct,
                        accessibility::ClampZoomPct(args[0].GetInt()));
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortMinFontSize(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_int() &&
        prefs->FindPreference(prefs::kBoringA11yMinFontSizePx)) {
      prefs->SetInteger(prefs::kBoringA11yMinFontSizePx,
                        accessibility::ClampMinFontSizePx(args[0].GetInt()));
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortFocusRing(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yAlwaysShowFocusRing)) {
      prefs->SetBoolean(prefs::kBoringA11yAlwaysShowFocusRing,
                        args[0].GetBool());
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortReduceMotion(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yForceReducedMotion)) {
      prefs->SetBoolean(prefs::kBoringA11yForceReducedMotion,
                        args[0].GetBool());
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortLegibleFont(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yHighLegibilityFont)) {
      prefs->SetBoolean(prefs::kBoringA11yHighLegibilityFont,
                        args[0].GetBool());
    }
    SendReadingComfort();
  }

  void HandleSetReadingComfortUnderlineLinks(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && args.size() == 1 && args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringA11yUnderlineAllLinks)) {
      prefs->SetBoolean(prefs::kBoringA11yUnderlineAllLinks, args[0].GetBool());
    }
    SendReadingComfort();
  }

  base::DictValue PrivacyControlsValue() {
    return BuildPrivacyControlsDict(
        web_ui()->GetWebContents()->GetBrowserContext(), GetPrefs());
  }

  void SendPrivacyControls() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showPrivacyControls",
                                             PrivacyControlsValue());
    }
  }

  void HandleSetWebRtcPolicy(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (context && !context->IsOffTheRecord() && args.size() == 1 &&
        args[0].is_string()) {
      WriteWebRtcPolicy(GetPrefs(), args[0].GetString());
    }
    HandleGet(args);
  }

  void HandleSetDohCaptivePortalBanner(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringDohCaptivePortalBanner)) {
      prefs->SetBoolean(prefs::kBoringDohCaptivePortalBanner,
                        args[0].GetBool());
    }
    SendPrivacyControls();
  }

  void HandleSetDohProvider(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    SetDohProviderResult res;
    if (args.size() >= 1 && args[0].is_string()) {
      const std::string custom_template =
          (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
      res = SetSecureDnsProvider(context, args[0].GetString(), custom_template);
    } else {
      res.error = "Choose a supported Secure DNS provider or custom URL.";
    }
    const std::string status_text =
        res.ok ? "Secure DNS provider updated." : res.error;
    web_ui()->CallJavascriptFunctionUnsafe(
        "showDohProviderStatus", base::Value(status_text), base::Value(res.ok));
    HandleGet(args);
  }

  void HandleResetDohProvider(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const SetDohProviderResult res = ResetSecureDnsProvider(context);
    const std::string status_text =
        res.ok ? "Secure DNS reset to default." : res.error;
    web_ui()->CallJavascriptFunctionUnsafe(
        "showDohProviderStatus", base::Value(status_text), base::Value(res.ok));
    HandleGet(args);
  }

  void HandleAddPrivacyAllowlist(const base::ListValue& args,
                                 const char* pref_name,
                                 bool allow_ip_literals,
                                 const char* status_js_fn,
                                 const char* invalid_msg) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      web_ui()->CallJavascriptFunctionUnsafe(
          status_js_fn,
          base::Value("Site exceptions cannot be changed in a private window."),
          base::Value(false));
      SendPrivacyControls();
      return;
    }
    PrefService* prefs = GetPrefs();
    std::string status_text = invalid_msg;
    bool clear_input = false;
    if (prefs && args.size() == 1 && args[0].is_string()) {
      const std::string normalized =
          NormalizePrivacyAllowlistHost(args[0].GetString(), allow_ip_literals);
      if (!normalized.empty()) {
        const bool already_present =
            prefs->FindPreference(pref_name) &&
            prefs->GetList(pref_name).contains(normalized);
        if (!already_present && prefs->FindPreference(pref_name) &&
            prefs->GetList(pref_name).size() >= kMaxPrivacyAllowlistEntries) {
          status_text =
              "The exception list is full (128 entries max). Remove one first.";
        } else if (AddPrivacyAllowlistHost(prefs, pref_name, normalized,
                                           allow_ip_literals)) {
          status_text = already_present ? (normalized + " is already listed.")
                                        : ("Added " + normalized + ".");
          clear_input = true;
        }
      }
    }
    web_ui()->CallJavascriptFunctionUnsafe(
        status_js_fn, base::Value(status_text), base::Value(clear_input));
    SendPrivacyControls();
  }

  void HandleAddFingerprintAllowlist(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showFingerprintAllowlistStatus",
          base::Value("Site exceptions cannot be changed in a private window."),
          base::Value(false));
      SendPrivacyControls();
      return;
    }
    PrefService* prefs = GetPrefs();
    if (prefs &&
        (prefs->IsManagedPreference(prefs::kFingerprintNoise) ||
         prefs->IsManagedPreference(prefs::kBoringFingerprintAllowlist))) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showFingerprintAllowlistStatus",
          base::Value(
              "Fingerprint protection is managed by your organization's "
              "policy."),
          base::Value(false));
      SendPrivacyControls();
      return;
    }
    HandleAddPrivacyAllowlist(args, prefs::kBoringFingerprintAllowlist,
                              /*allow_ip_literals=*/false,
                              "showFingerprintAllowlistStatus",
                              "Enter a valid site name, such as example.com.");
  }

  void HandleRemoveFingerprintAllowlist(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (!context || context->IsOffTheRecord() ||
        (prefs &&
         (prefs->IsManagedPreference(prefs::kFingerprintNoise) ||
          prefs->IsManagedPreference(prefs::kBoringFingerprintAllowlist)))) {
      SendPrivacyControls();
      return;
    }
    if (args.size() == 1 && args[0].is_string()) {
      RemovePrivacyAllowlistHost(prefs, prefs::kBoringFingerprintAllowlist,
                                 args[0].GetString(),
                                 /*allow_ip_literals=*/false);
    }
    SendPrivacyControls();
  }

  void HandleAddLnaAllowlist(const base::ListValue& args) {
    HandleAddPrivacyAllowlist(
        args, prefs::kBoringLnaAllowlist, /*allow_ip_literals=*/true,
        "showLnaAllowlistStatus",
        "Enter a valid hostname or local IP, such as 192.168.1.1 or "
        "nas.local.");
  }

  void HandleRemoveLnaAllowlist(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (context && !context->IsOffTheRecord() && args.size() == 1 &&
        args[0].is_string()) {
      RemovePrivacyAllowlistHost(GetPrefs(), prefs::kBoringLnaAllowlist,
                                 args[0].GetString(),
                                 /*allow_ip_literals=*/true);
    }
    SendPrivacyControls();
  }

  base::DictValue ScriptletStatusBaseValue(const PrefService* prefs) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    base::DictValue out;
    out.Set("enabled", ScriptletUpdater::IsEnabled(prefs));
    out.Set("available", ScriptletUpdater::CanUpdate());
    out.Set("managed",
            prefs &&
                prefs->IsManagedPreference(prefs::kBoringScriptletHotUpdates));
    out.Set("isOffTheRecord", !context || context->IsOffTheRecord());
    out.Set("usingHotUpdate", false);
    out.Set("activeVersion", 0);
    out.Set("activeTag", std::string());
    out.Set("shippedVersion", 0);
    out.Set("shippedTag", std::string());
    out.Set("outcome", std::string());
    return out;
  }

  void RequestScriptletStatus() {
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE, {base::MayBlock(), base::TaskPriority::BEST_EFFORT},
        base::BindOnce(&ScriptletUpdater::ReadStatus),
        base::BindOnce(&ProtectionMessageHandler::OnScriptletStatusLoaded,
                       weak_factory_.GetWeakPtr()));
  }

  void OnScriptletStatusLoaded(ScriptletUpdater::Status status) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    const PrefService* prefs = GetPrefs();
    base::DictValue out = ScriptletStatusBaseValue(prefs);
    out.Set("usingHotUpdate", status.using_hot_update);
    out.Set("activeVersion", status.active_version);
    out.Set("activeTag", status.active_tag);
    out.Set("shippedVersion", status.shipped_version);
    out.Set("shippedTag", status.shipped_tag);
    out.Set("downloadedVersion", status.downloaded_version);
    out.Set("downloadedTag", status.downloaded_tag);
    out.Set("outcome", status.outcome);
    web_ui()->CallJavascriptFunctionUnsafe("showScriptletStatus", out);
  }

  void HandleSetScriptletHotUpdates(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringScriptletHotUpdates) &&
        !prefs->IsManagedPreference(prefs::kBoringScriptletHotUpdates)) {
      prefs->SetBoolean(prefs::kBoringScriptletHotUpdates, args[0].GetBool());
    }
    if (context && !context->IsOffTheRecord() && prefs &&
        ScriptletUpdater::IsEnabled(prefs)) {
      ScriptletUpdater::GetInstance()->MaybeCheck(
          prefs, context->GetDefaultStoragePartition()
                     ->GetURLLoaderFactoryForBrowserProcess());
    }
    RequestScriptletStatus();
  }

  base::ListValue ReadNormalizedEphemeralList(const PrefService* prefs,
                                              const char* pref_name) {
    base::ListValue out;
    if (!prefs || !prefs->FindPreference(pref_name)) {
      return out;
    }
    std::vector<std::string> sorted;
    for (const base::Value& item : prefs->GetList(pref_name)) {
      if (!item.is_string()) {
        continue;
      }
      const std::string normalized =
          privacy::NormalizeEphemeralSite(item.GetString());
      if (!normalized.empty()) {
        sorted.push_back(normalized);
      }
    }
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
    for (const std::string& site : sorted) {
      out.Append(site);
    }
    return out;
  }

  base::DictValue EphemeralStorageValue() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const PrefService* prefs = GetPrefs();
    const bool is_otr = !context || context->IsOffTheRecord();
    const bool global_managed =
        prefs && prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal);
    base::DictValue out;
    out.Set("globalEnabled",
            prefs && prefs->FindPreference(prefs::kBoringEphemeralGlobal) &&
                prefs->GetBoolean(prefs::kBoringEphemeralGlobal));
    out.Set("globalManaged", global_managed);
    out.Set("keepSitesManaged", global_managed);
    out.Set("isOffTheRecord", is_otr);
    out.Set("canChange", !is_otr && !global_managed);
    out.Set("ephemeralSites",
            ReadNormalizedEphemeralList(prefs, prefs::kBoringEphemeralSites));
    out.Set("keepSites", ReadNormalizedEphemeralList(
                             prefs, prefs::kBoringEphemeralKeepSites));
    return out;
  }

  void SendEphemeralStorage() {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showEphemeralStorage",
                                             EphemeralStorageValue());
    }
  }

  void HandleSetEphemeralGlobal(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_bool() &&
        prefs->FindPreference(prefs::kBoringEphemeralGlobal) &&
        !prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal)) {
      prefs->SetBoolean(prefs::kBoringEphemeralGlobal, args[0].GetBool());
    }
    SendEphemeralStorage();
  }

  void HandleAddEphemeralSiteToPref(const base::ListValue& args,
                                    const char* target_pref,
                                    const char* opposite_pref,
                                    const char* status_js_fn) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      web_ui()->CallJavascriptFunctionUnsafe(
          status_js_fn,
          base::Value(
              "Site storage rules cannot be changed in a private window."),
          base::Value(false));
      SendEphemeralStorage();
      return;
    }
    PrefService* prefs = GetPrefs();
    std::string status_text =
        "Enter a public website domain, such as example.com.";
    bool clear_input = false;
    if (prefs && args.size() == 1 && args[0].is_string() &&
        prefs->FindPreference(target_pref)) {
      const std::string normalized =
          privacy::NormalizeEphemeralSite(args[0].GetString());
      if (!normalized.empty()) {
        const base::ListValue& current = prefs->GetList(target_pref);
        const bool already_present = current.contains(normalized);
        if (!already_present &&
            current.size() >= privacy::kMaxEphemeralSiteEntries) {
          status_text =
              "The site list is full (500 entries max). Remove one first.";
        } else {
          if (!already_present) {
            ScopedListPrefUpdate update(prefs, target_pref);
            update->Append(normalized);
          }
          if (opposite_pref && prefs->FindPreference(opposite_pref) &&
              prefs->GetList(opposite_pref).contains(normalized)) {
            ScopedListPrefUpdate opposite(prefs, opposite_pref);
            opposite->EraseValue(base::Value(normalized));
          }
          status_text = already_present ? (normalized + " is already listed.")
                                        : ("Added " + normalized + ".");
          clear_input = true;
        }
      }
    }
    web_ui()->CallJavascriptFunctionUnsafe(
        status_js_fn, base::Value(status_text), base::Value(clear_input));
    SendEphemeralStorage();
  }

  void HandleRemoveEphemeralSiteFromPref(const base::ListValue& args,
                                         const char* target_pref) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    if (context && !context->IsOffTheRecord() && prefs && args.size() == 1 &&
        args[0].is_string() && prefs->FindPreference(target_pref)) {
      const std::string normalized =
          privacy::NormalizeEphemeralSite(args[0].GetString());
      ScopedListPrefUpdate update(prefs, target_pref);
      update->EraseValue(base::Value(args[0].GetString()));
      if (!normalized.empty()) {
        update->EraseValue(base::Value(normalized));
      }
    }
    SendEphemeralStorage();
  }

  void HandleAddEphemeralSite(const base::ListValue& args) {
    HandleAddEphemeralSiteToPref(args, prefs::kBoringEphemeralSites,
                                 prefs::kBoringEphemeralKeepSites,
                                 "showEphemeralSiteStatus");
  }

  void HandleRemoveEphemeralSite(const base::ListValue& args) {
    HandleRemoveEphemeralSiteFromPref(args, prefs::kBoringEphemeralSites);
  }

  void HandleAddEphemeralKeepSite(const base::ListValue& args) {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (!context || context->IsOffTheRecord()) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showEphemeralKeepSiteStatus",
          base::Value(
              "Site storage rules cannot be changed in a private window."),
          base::Value(false));
      SendEphemeralStorage();
      return;
    }
    PrefService* prefs = GetPrefs();
    if (prefs && prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal)) {
      AllowJavascript();
      web_ui()->CallJavascriptFunctionUnsafe(
          "showEphemeralKeepSiteStatus",
          base::Value(
              "Forget sites when closed is managed by your organization's "
              "policy."),
          base::Value(false));
      SendEphemeralStorage();
      return;
    }
    HandleAddEphemeralSiteToPref(args, prefs::kBoringEphemeralKeepSites,
                                 prefs::kBoringEphemeralSites,
                                 "showEphemeralKeepSiteStatus");
  }

  void HandleRemoveEphemeralKeepSite(const base::ListValue& args) {
    PrefService* prefs = GetPrefs();
    if (prefs && prefs->IsManagedPreference(prefs::kBoringEphemeralGlobal)) {
      SendEphemeralStorage();
      return;
    }
    HandleRemoveEphemeralSiteFromPref(args, prefs::kBoringEphemeralKeepSites);
  }

  void RequestShortcuts() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetBoringShortcutsTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadShortcutsSummaryOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnShortcutsLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnShortcutsLoaded(base::DictValue summary) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showShortcuts", summary);
    }
  }

  void HandleGetShortcuts(const base::ListValue& args) {
    AllowJavascript();
    RequestShortcuts();
  }

  void HandleSaveShortcut(const base::ListValue& args) {
    AllowJavascript();
    if (args.size() != 2 || !args[0].is_string() || !args[1].is_string()) {
      RequestShortcuts();
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    auto on_saved = +[](base::WeakPtr<ProtectionMessageHandler> self,
                        base::FilePath path,
                        base::DictValue reply) {
      if (reply.FindBool("ok").value_or(false) && !path.empty()) {
        ReloadBoringAcceleratorsForProfile(path);
      }
      if (self) {
        self->OnShortcutSaved(std::move(reply));
      }
    };
    GetBoringShortcutsTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveShortcutOverrideOnWorker, profile_path, is_otr,
                           args[0].GetString(), args[1].GetString()),
            base::BindOnce(on_saved, weak_factory_.GetWeakPtr(), profile_path));
  }

  void HandleResetShortcuts(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    auto on_reset = +[](base::WeakPtr<ProtectionMessageHandler> self,
                        base::FilePath path,
                        base::DictValue reply) {
      if (reply.FindBool("ok").value_or(false) && !path.empty()) {
        ReloadBoringAcceleratorsForProfile(path);
      }
      if (self) {
        self->OnShortcutSaved(std::move(reply));
      }
    };
    GetBoringShortcutsTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&ResetShortcutsOnWorker, profile_path, is_otr),
            base::BindOnce(on_reset, weak_factory_.GetWeakPtr(), profile_path));
  }

  void OnShortcutSaved(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showShortcutSaveResult", reply);
    }
  }

  void RequestReaderAppearance() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetReaderAppearanceTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadReaderAppearanceOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnReaderAppearanceLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnReaderAppearanceLoaded(base::DictValue state) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showReaderAppearance", state);
    }
  }

  void HandleGetReaderAppearance(const base::ListValue& args) {
    AllowJavascript();
    RequestReaderAppearance();
  }

  void HandleSaveReaderAppearance(const base::ListValue& args) {
    AllowJavascript();
    if (args.size() != 1 || !args[0].is_dict()) {
      RequestReaderAppearance();
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetReaderAppearanceTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveReaderAppearanceOnWorker, profile_path, is_otr,
                           args[0].GetDict().Clone(),
                           /*reset_to_defaults=*/false),
            base::BindOnce(&ProtectionMessageHandler::OnReaderAppearanceSaved,
                           weak_factory_.GetWeakPtr()));
  }

  void HandleResetReaderAppearance(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetReaderAppearanceTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveReaderAppearanceOnWorker, profile_path, is_otr,
                           base::DictValue(), /*reset_to_defaults=*/true),
            base::BindOnce(&ProtectionMessageHandler::OnReaderAppearanceSaved,
                           weak_factory_.GetWeakPtr()));
  }

  void OnReaderAppearanceSaved(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showReaderAppearanceSaveResult",
                                             reply);
    }
  }

  void RequestFamilySafeMode() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                           is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeModeLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnFamilySafeModeLoaded(FamilySafeLoadResult loaded) {
    if (!IsJavascriptAllowed()) {
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const bool is_otr = !context || context->IsOffTheRecord();
    web_ui()->CallJavascriptFunctionUnsafe(
        "showFamilySafeMode",
        BuildFamilySafeModeDict(GetPrefs(), loaded, is_otr));
  }

  void HandleGetFamilySafeMode(const base::ListValue& args) {
    AllowJavascript();
    RequestFamilySafeMode();
  }

  void HandleEnableFamilySafeMode(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    if (is_otr) {
      FamilySafeLoadResult loaded;
      loaded.status = FamilySafeStoreStatus::kReadOnlyOtr;
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "enable");
      reply.Set("status", "read_only_otr");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection cannot be changed in a private window.");
      reply.Set("state",
                BuildFamilySafeModeDict(GetPrefs(), loaded,
                                        /*is_off_the_record=*/true));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    if (family_safe_busy_) {
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "enable");
      reply.Set("status", "busy");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error", "Another Extra Protection update is in progress.");
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    family_safe_busy_ = true;
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeEnableLoaded,
                           weak_factory_.GetWeakPtr(), profile_path));
  }

  void OnFamilySafeEnableLoaded(base::FilePath profile_path,
                                FamilySafeLoadResult loaded) {
    if (!IsJavascriptAllowed()) {
      family_safe_busy_ = false;
      return;
    }
    PrefService* prefs = GetPrefs();
    if (!loaded.can_safely_overwrite()) {
      family_safe_busy_ = false;
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "enable");
      reply.Set("status", "newer_schema_version");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection snapshot was created by a newer version of "
                "Boring Browser and is read-only.");
      reply.Set("state", BuildFamilySafeModeDict(prefs, loaded,
                                                 /*is_off_the_record=*/false));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    FamilySafeModeSnapshot next =
        BuildEnableFamilySafeSnapshotOnUi(prefs, loaded);
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false, next),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeEnableSaved,
                           weak_factory_.GetWeakPtr(), std::move(next)));
  }

  void OnFamilySafeEnableSaved(FamilySafeModeSnapshot snapshot,
                               FamilySafeStoreStatus saved_status) {
    family_safe_busy_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    PrefService* prefs = GetPrefs();
    size_t changed = 0;
    size_t skipped = 0;
    FamilySafeLoadResult live_loaded;
    live_loaded.status = saved_status;
    if (saved_status == FamilySafeStoreStatus::kOk) {
      changed = ApplyFamilySafeHardeningOnUi(prefs, /*is_off_the_record=*/false,
                                             &skipped);
      live_loaded.snapshot = std::move(snapshot);
    }
    base::DictValue reply;
    reply.Set("ok", saved_status == FamilySafeStoreStatus::kOk);
    reply.Set("action", "enable");
    reply.Set("status", FamilySafeStoreStatusToString(saved_status));
    reply.Set("changedPrefs", static_cast<int>(changed));
    reply.Set("skippedManagedPrefs", static_cast<int>(skipped));
    reply.Set("error",
              saved_status == FamilySafeStoreStatus::kOk
                  ? std::string()
                  : std::string("Could not save Extra Protection snapshot."));
    reply.Set("state", BuildFamilySafeModeDict(prefs, live_loaded,
                                               /*is_off_the_record=*/false));
    if (saved_status == FamilySafeStoreStatus::kOk) {
      HandleGet(base::ListValue());
    }
    web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
  }

  void HandleRevertFamilySafeMode(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    if (is_otr) {
      FamilySafeLoadResult loaded;
      loaded.status = FamilySafeStoreStatus::kReadOnlyOtr;
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "revert");
      reply.Set("status", "read_only_otr");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection cannot be changed in a private window.");
      reply.Set("state",
                BuildFamilySafeModeDict(GetPrefs(), loaded,
                                        /*is_off_the_record=*/true));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    if (family_safe_busy_) {
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "revert");
      reply.Set("status", "busy");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error", "Another Extra Protection update is in progress.");
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    family_safe_busy_ = true;
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeRevertLoaded,
                           weak_factory_.GetWeakPtr(), profile_path));
  }

  void OnFamilySafeRevertLoaded(base::FilePath profile_path,
                                FamilySafeLoadResult loaded) {
    if (!IsJavascriptAllowed()) {
      family_safe_busy_ = false;
      return;
    }
    PrefService* prefs = GetPrefs();
    if (!loaded.can_safely_overwrite()) {
      family_safe_busy_ = false;
      base::DictValue reply;
      reply.Set("ok", false);
      reply.Set("action", "revert");
      reply.Set("status", "newer_schema_version");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error",
                "Extra Protection snapshot was created by a newer version of "
                "Boring Browser and is read-only.");
      reply.Set("state", BuildFamilySafeModeDict(prefs, loaded,
                                                 /*is_off_the_record=*/false));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }
    if (!loaded.snapshot.active) {
      family_safe_busy_ = false;
      base::DictValue reply;
      reply.Set("ok", true);
      reply.Set("action", "revert");
      reply.Set("status", "ok");
      reply.Set("changedPrefs", 0);
      reply.Set("skippedManagedPrefs", 0);
      reply.Set("error", "");
      reply.Set("state", BuildFamilySafeModeDict(prefs, loaded,
                                                 /*is_off_the_record=*/false));
      web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
      return;
    }

    size_t skipped = 0;
    const size_t changed = ApplyFamilySafeRevertOnUi(
        prefs, loaded.snapshot, /*is_off_the_record=*/false, &skipped);
    FamilySafeModeSnapshot cleared;
    cleared.schema_version = kFamilySafeModeSchemaVersion;
    cleared.active = false;
    cleared.enabled_at_epoch_sec = 0;
    GetFamilySafeModeTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&SaveFamilySafeSnapshotOnWorker, profile_path,
                           /*is_off_the_record=*/false, cleared),
            base::BindOnce(&ProtectionMessageHandler::OnFamilySafeRevertSaved,
                           weak_factory_.GetWeakPtr(), changed, skipped,
                           std::move(cleared)));
  }

  void OnFamilySafeRevertSaved(size_t changed_prefs,
                               size_t skipped_managed,
                               FamilySafeModeSnapshot cleared_snapshot,
                               FamilySafeStoreStatus saved_status) {
    family_safe_busy_ = false;
    if (!IsJavascriptAllowed()) {
      return;
    }
    FamilySafeLoadResult live_loaded;
    live_loaded.status = saved_status;
    live_loaded.snapshot = std::move(cleared_snapshot);
    base::DictValue reply;
    reply.Set("ok", saved_status == FamilySafeStoreStatus::kOk);
    reply.Set("action", "revert");
    reply.Set("status", FamilySafeStoreStatusToString(saved_status));
    reply.Set("changedPrefs", static_cast<int>(changed_prefs));
    reply.Set("skippedManagedPrefs", static_cast<int>(skipped_managed));
    reply.Set("error",
              saved_status == FamilySafeStoreStatus::kOk
                  ? std::string()
                  : std::string("Could not clear Extra Protection snapshot."));
    reply.Set("state", BuildFamilySafeModeDict(GetPrefs(), live_loaded,
                                               /*is_off_the_record=*/false));
    if (saved_status == FamilySafeStoreStatus::kOk) {
      HandleGet(base::ListValue());
    }
    web_ui()->CallJavascriptFunctionUnsafe("showFamilySafeModeResult", reply);
  }

  void RequestSafetyLog() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetSafetyLogTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&LoadSafetyLogOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnSafetyLogLoaded,
                           weak_factory_.GetWeakPtr()));
  }

  void OnSafetyLogLoaded(base::DictValue state) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSafetyLog", state);
    }
  }

  void HandleGetSafetyLog(const base::ListValue& args) {
    AllowJavascript();
    RequestSafetyLog();
  }

  void HandleClearSafetyLog(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetSafetyLogTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&ClearSafetyLogOnWorker, profile_path, is_otr),
            base::BindOnce(&ProtectionMessageHandler::OnSafetyLogCleared,
                           weak_factory_.GetWeakPtr()));
  }

  void OnSafetyLogCleared(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSafetyLogClearResult", reply);
    }
  }

  void HandleExportSafetyLog(const base::ListValue& args) {
    AllowJavascript();
    const std::string format =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "json";
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetSafetyLogTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&ExportSafetyLogOnWorker, profile_path, is_otr,
                           format),
            base::BindOnce(&ProtectionMessageHandler::OnSafetyLogExported,
                           weak_factory_.GetWeakPtr()));
  }

  void OnSafetyLogExported(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showSafetyLogExport", reply);
    }
  }

  sync::SelfHostSyncClient* GetSelfHostSyncClient() {
    if (!self_host_sync_client_) {
      self_host_sync_client_ = std::make_unique<sync::SelfHostSyncClient>();
    }
    return self_host_sync_client_.get();
  }

  void SendBackupAndSyncAutoState() {
    if (!IsJavascriptAllowed()) {
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    web_ui()->CallJavascriptFunctionUnsafe(
        "showBackupSyncAutoState",
        BuildAutoSyncStatusDict(context, GetPrefs(),
                                self_host_sync_client_.get()));
  }

  void HandleGetBackupAndSyncAutoState(const base::ListValue& args) {
    AllowJavascript();
    SendBackupAndSyncAutoState();
  }

  void HandleExportProfileBackup(const base::ListValue& args) {
    AllowJavascript();
    std::string secret =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
    sync::ScopedSyncSecret scoped_pass(secret);
    CleanseSecretBuffer(&secret);

    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    folder_copy::ProfileBackupManifest manifest =
        BuildProfileBackupManifestOnUi(GetPrefs());
    GetProfileBackupTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&ExportProfileBackupOnWorker, profile_path, is_otr,
                           std::move(manifest), std::move(scoped_pass)),
            base::BindOnce(&ProtectionMessageHandler::OnProfileBackupDone,
                           weak_factory_.GetWeakPtr()));
  }

  void HandlePreviewProfileBackup(const base::ListValue& args) {
    AllowJavascript();
    std::string secret =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
    sync::ScopedSyncSecret scoped_pass(secret);
    CleanseSecretBuffer(&secret);

    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetProfileBackupTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&PreviewProfileBackupOnWorker, profile_path, is_otr,
                           std::move(scoped_pass)),
            base::BindOnce(&ProtectionMessageHandler::OnProfileBackupDone,
                           weak_factory_.GetWeakPtr()));
  }

  void HandleRestoreProfileBackup(const base::ListValue& args) {
    AllowJavascript();
    std::string secret =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
    sync::ScopedSyncSecret scoped_pass(secret);
    CleanseSecretBuffer(&secret);

    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const base::FilePath profile_path =
        context ? context->GetPath() : base::FilePath();
    const bool is_otr = !context || context->IsOffTheRecord();
    GetProfileBackupTaskRunner(profile_path)
        ->PostTaskAndReplyWithResult(
            FROM_HERE,
            base::BindOnce(&RestoreProfileBackupOnWorker, profile_path, is_otr,
                           std::move(scoped_pass)),
            base::BindOnce(&ProtectionMessageHandler::OnProfileBackupDone,
                           weak_factory_.GetWeakPtr()));
  }

  void OnProfileBackupDone(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showProfileBackupResult", reply);
    }
  }

  void HandleConfigureSelfHostAutoSync(const base::ListValue& args) {
    AllowJavascript();
    if (args.size() < 2 || !args[0].is_bool() || !args[1].is_int()) {
      SendBackupAndSyncAutoState();
      return;
    }
    std::string secret =
        (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
    sync::ScopedSyncSecret scoped_pass(secret);
    CleanseSecretBuffer(&secret);

    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    PrefService* prefs = GetPrefs();
    sync::AutoSyncScheduleConfig cfg;
    cfg.enabled = args[0].GetBool();
    cfg.interval_minutes = args[1].GetInt();
    const std::string endpoint =
        (prefs && prefs->FindPreference(prefs::kBoringSelfHostSyncUrl))
            ? prefs->GetString(prefs::kBoringSelfHostSyncUrl)
            : std::string();
    GetSelfHostSyncClient()->ConfigureAutoSync(
        context, cfg, endpoint, std::move(scoped_pass),
        /*explicit_user_click=*/true);

    base::DictValue reply;
    reply.Set("ok", !cfg.enabled || GetSelfHostSyncClient()->IsAutoSyncEnabled());
    reply.Set("state",
              BuildAutoSyncStatusDict(context, prefs, GetSelfHostSyncClient()));
    web_ui()->CallJavascriptFunctionUnsafe("showAutoSyncResult", reply);
  }

  void HandleResumeSelfHostAutoSync(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const bool resumed = GetSelfHostSyncClient()->ResumeAutoSync(
        context, /*explicit_user_click=*/true);
    base::DictValue reply;
    reply.Set("ok", resumed);
    reply.Set("state", BuildAutoSyncStatusDict(context, GetPrefs(),
                                               GetSelfHostSyncClient()));
    web_ui()->CallJavascriptFunctionUnsafe("showAutoSyncResult", reply);
  }

  void HandleGeneratePairingQr(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const std::string url =
        (args.size() >= 1 && args[0].is_string()) ? args[0].GetString() : "";
    const std::string vid =
        (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
    const std::string fp =
        (args.size() >= 3 && args[2].is_string()) ? args[2].GetString() : "";
    web_ui()->CallJavascriptFunctionUnsafe(
        "showPairingQrResult",
        BuildPairingQrDict(context, GetPrefs(), url, vid, fp));
  }

  void SendPermissionsAudit() {
    if (!IsJavascriptAllowed()) {
      return;
    }
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    web_ui()->CallJavascriptFunctionUnsafe("showPermissionsAudit",
                                           BuildPermissionsAuditDict(context));
  }

  void HandleGetPermissionsAudit(const base::ListValue& args) {
    AllowJavascript();
    SendPermissionsAudit();
  }

  void HandleRevokeSitePermission(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (args.size() != 3 || !args[0].is_string() || !args[1].is_string() ||
        !args[2].is_string()) {
      SendPermissionsAudit();
      return;
    }
    web_ui()->CallJavascriptFunctionUnsafe(
        "showPermissionsRevokeResult",
        RevokeSitePermissionToDict(context, args[0].GetString(),
                                   args[1].GetString(), args[2].GetString()));
  }

  void HandleBulkRevokePermissions(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    if (args.size() < 1 || !args[0].is_string()) {
      SendPermissionsAudit();
      return;
    }
    const std::string site_filter =
        (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "";
    web_ui()->CallJavascriptFunctionUnsafe(
        "showPermissionsRevokeResult",
        BulkRevokePermissionsToDict(context, args[0].GetString(), site_filter));
  }

  void RequestStorageFootprint() {
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    storage::GetStorageFootprintAsync(
        context, [weak = weak_factory_.GetWeakPtr()](
                     storage::StorageFootprintReport report) {
          if (weak) {
            weak->OnStorageFootprintLoaded(
                StorageFootprintReportToDict(report));
          }
        });
  }

  void OnStorageFootprintLoaded(base::DictValue state) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showStorageFootprint", state);
    }
  }

  void OnStorageCleanDone(base::DictValue reply) {
    if (IsJavascriptAllowed()) {
      web_ui()->CallJavascriptFunctionUnsafe("showStorageCleanResult", reply);
    }
  }

  void HandleGetStorageFootprint(const base::ListValue& args) {
    AllowJavascript();
    RequestStorageFootprint();
  }

  void HandleCleanStorageBloat(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const std::string site_or_all =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
    if (!context || context->IsOffTheRecord()) {
      storage::StorageCleanResult refused;
      refused.ok = false;
      refused.refused_off_the_record = true;
      refused.preserved_logins = true;
      refused.scope = site_or_all.empty() ? "all" : site_or_all;
      refused.action = "clean_bloat";
      refused.error = "Storage cleanup is not available in private windows.";
      refused.has_updated_report = true;
      refused.updated_report = storage::BuildStorageFootprintReport(
          {}, {},
          storage::ScanBoringProfileStoreHealth("", /*is_off_the_record=*/true),
          0, /*is_off_the_record=*/true);
      OnStorageCleanDone(StorageCleanResultToDict(refused));
      return;
    }
    storage::CleanStorageBloatKeepLoginsAsync(
        context, site_or_all,
        [weak = weak_factory_.GetWeakPtr()](
            storage::StorageCleanResult result) {
          if (weak) {
            weak->OnStorageCleanDone(StorageCleanResultToDict(result));
          }
        });
  }

  void HandleClearSiteCookies(const base::ListValue& args) {
    AllowJavascript();
    content::BrowserContext* context =
        web_ui()->GetWebContents()->GetBrowserContext();
    const std::string site =
        (!args.empty() && args[0].is_string()) ? args[0].GetString() : "";
    const std::string mode_str =
        (args.size() >= 2 && args[1].is_string()) ? args[1].GetString() : "all";
    if (!context || context->IsOffTheRecord()) {
      storage::StorageCleanResult refused;
      refused.ok = false;
      refused.refused_off_the_record = true;
      refused.preserved_logins = true;
      refused.scope = site;
      refused.action = "clear_cookies";
      refused.error = "Site cookies cannot be cleared here in private windows.";
      refused.has_updated_report = true;
      refused.updated_report = storage::BuildStorageFootprintReport(
          {}, {},
          storage::ScanBoringProfileStoreHealth("", /*is_off_the_record=*/true),
          0, /*is_off_the_record=*/true);
      OnStorageCleanDone(StorageCleanResultToDict(refused));
      return;
    }
    const std::optional<storage::ClearCookiesMode> parsed_mode =
        storage::ClearCookiesModeFromString(mode_str);
    if (!parsed_mode.has_value()) {
      storage::StorageCleanResult invalid;
      invalid.ok = false;
      invalid.preserved_logins = true;
      invalid.scope = site;
      invalid.action = "clear_cookies";
      invalid.error = "Unsupported cookie removal mode.";
      OnStorageCleanDone(StorageCleanResultToDict(invalid));
      return;
    }
    storage::ClearSiteCookiesAsync(
        context, site, *parsed_mode,
        [weak = weak_factory_.GetWeakPtr()](
            storage::StorageCleanResult result) {
          if (weak) {
            weak->OnStorageCleanDone(StorageCleanResultToDict(result));
          }
        });
  }

  PrefChangeRegistrar registrar_;
  PrefChangeRegistrar local_state_registrar_;
  base::ScopedObservation<extensions::ExtensionRegistry,
                          extensions::ExtensionRegistryObserver>
      extensions_observation_{this};
  base::ScopedObservation<extensions::PermissionsManager,
                          extensions::PermissionsManager::Observer>
      permissions_observation_{this};
  // The regional lists this build ships, once read.
  std::vector<RegionalListInfo> regional_;
  bool regional_requested_ = false;
  bool uninstall_dialog_open_ = false;
  std::unique_ptr<folder_copy::FolderPicker> folder_picker_;
  base::CallbackListSubscription folder_subscription_;
  std::unique_ptr<folder_copy::FolderPicker> sync_folder_picker_;
  base::CallbackListSubscription sync_subscription_;
  base::CallbackListSubscription updater_subscription_;
  bool password_health_requested_ = false;
  bool passkey_health_requested_ = false;
  std::unique_ptr<extensions::ExtensionUninstallDialog> uninstall_dialog_;
  std::vector<NativeHost> hosts_;
  bool hosts_scanning_ = false;
  bool hosts_scanned_ = false;
  bool family_safe_busy_ = false;
  std::unique_ptr<sync::SelfHostSyncClient> self_host_sync_client_;
  base::WeakPtrFactory<ProtectionMessageHandler> weak_factory_{this};
};

bool ShouldHandle(const std::string& path) {
  return path.empty() || path == "protection.js" || path == "i18n.js" ||
         path == "brand.svg";
}

void Handle(const std::string& path,
            content::WebUIDataSource::GotDataCallback callback) {
  // The script is its own file so the page's security rules can stay
  // strict about inline script.
  // brand.svg is the tab icon; its type comes from the .svg ending
  // (WebUIDataSourceImpl::GetMimeType).
  const i18n::Locale locale = CurrentProtectionLocale();
  std::string body;
  if (path == "protection.js") {
    body = kScript;
  } else if (path == "i18n.js") {
    body = "window.BORING_I18N = " +
           i18n::SerializeWebUiStringsJson(locale, "protection.") + ";\n";
  } else if (path == "brand.svg") {
    body = branding::kBrandTileSvg;
  } else {
    body = i18n::LocalizeHtmlLang(kPage, locale);
  }
  std::move(callback).Run(
      base::MakeRefCounted<base::RefCountedString>(std::move(body)));
}

}  // namespace

BoringProtectionUI::BoringProtectionUI(content::WebUI* web_ui)
    : content::WebUIController(web_ui) {
  content::WebUIDataSource* source = content::WebUIDataSource::CreateAndAdd(
      web_ui->GetWebContents()->GetBrowserContext(), kBoringProtectionHost);
  source->SetRequestFilter(base::BindRepeating(&ShouldHandle),
                           base::BindRepeating(&Handle));
  web_ui->AddMessageHandler(std::make_unique<ProtectionMessageHandler>());
}

BoringProtectionUI::~BoringProtectionUI() = default;

BoringProtectionUIConfig::BoringProtectionUIConfig()
    : content::DefaultWebUIConfig<BoringProtectionUI>(content::kChromeUIScheme,
                                                      kBoringProtectionHost) {}

}  // namespace boring
