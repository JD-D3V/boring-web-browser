#!/usr/bin/env python3
"""Offline verification for Wave 12 daily-driver Views UI mounting and Reader Mode.

Verifies:
  1. BoringWorkspaceStrip mounted cleanly in BoringShelfView with persistent
     root layout, empty-list visibility sync, OTR/non-normal guards, and safe
     TabStripModelDestroyed teardown.
  2. BoringCommandPalettePopup live browser actions (zero remaining no-op
     DispatchFallbackAction stubs), Ctrl+Shift+P accelerator (zero collision),
     More tools App Menu entry, and Boring App Menu vector icon styling.
  3. ScreenshotService embedded region_selector.js via embed_scripts.py,
     interactive region capture flow, and context-menu + App Menu + Command
     Palette triggers.
  4. BoringMediaButton live TabStripModelObserver / WebContentsObserver bridge,
     BoringMediaPopup PiP trigger, embedded pip_controls.js via embed_scripts.py,
     and ToolbarView mounting.
  5. Live web_distiller Reader Mode heading outline TOC, strictly local-only
     speechSynthesis Read Aloud (voice.localService === true), XSS-safe DOM
     rendering (verified in Node.js), and dark-safe @media print CSS.
  6. Patch budget (99/110, zero new patch files), zero em dashes, LF endings,
     and strict Chromium 159 clang-cl /Zs /WX checks with generated embedded
     script headers enabled.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave12_views_wiring.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"
CHROMIUM_SRC_OVERLAY = CORE / "chromium_src"
COMPONENTS = CORE / "components" / "boring"

SHELF_DIR = (
    CHROMIUM_SRC_OVERLAY
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "side_panel"
    / "boring_shelf"
)
VIEWS_BORING = CHROMIUM_SRC_OVERLAY / "chrome" / "browser" / "ui" / "views" / "boring"
VIEWS_TOOLBAR = CHROMIUM_SRC_OVERLAY / "chrome" / "browser" / "ui" / "views" / "toolbar"
DISTILLER_DIR = CHROMIUM_SRC_OVERLAY / "components" / "web_distiller" / "core"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
EMBED_SCRIPTS_PY = COMPONENTS / "assistance" / "embed_scripts.py"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_compile  # noqa: E402
import patch_budget  # noqa: E402


def make_temp_dir(prefix: str = "w12-views-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


class WorkspaceStripMountingTest(unittest.TestCase):
    def test_boring_workspace_strip_mounted_in_shelf_with_safe_lifetime(self) -> None:
        h = (SHELF_DIR / "boring_shelf_view.h").read_text(encoding="utf-8")
        cc = (SHELF_DIR / "boring_shelf_view.cc").read_text(encoding="utf-8")
        cui_patch = (PATCHES_159 / "cui-look-3.patch").read_text(encoding="utf-8")

        for needle in (
            "public views::ViewObserver",
            "void OnViewVisibilityChanged(",
            "void OnViewIsDeleting(",
            "raw_ptr<BoringWorkspaceStrip> workspace_strip_ = nullptr;",
            "base::ScopedObservation<views::View, views::ViewObserver>",
            "workspace_strip_observation_{this};",
        ):
            self.assertIn(needle, h, needle)

        for needle in (
            '#include "chrome/browser/ui/views/boring/boring_workspace_strip.h"',
            '#include "components/boring/workspaces/workspace_controller.h"',
            "BrowserWindowInterface::TYPE_NORMAL",
            "WorkspaceController::GetForProfile(profile)",
            "std::make_unique<BoringWorkspaceStrip>(browser_)",
            'ShelfSectionHeading>(u"Workspaces"',
            "workspace_strip_observation_.Observe(workspace_strip_.get());",
            "SyncWorkspaceSectionVisibility();",
            "DetachWorkspaceSection();",
            "sections_container_->RemoveAllChildViews();",
        ):
            self.assertIn(needle, cc, needle)

        # DetachWorkspaceSection MUST run inside OnTabStripModelDestroyed before
        # tabs_->RemoveObserver so BoringWorkspaceStrip never holds a dangling
        # TabStripModel pointer during window teardown.
        destroyed_idx = cc.index("void BoringShelfView::OnTabStripModelDestroyed(")
        destroyed_end = cc.index("void BoringShelfView::ReadingListModelLoaded(")
        destroyed_body = cc[destroyed_idx:destroyed_end]
        self.assertLess(
            destroyed_body.index("DetachWorkspaceSection();"),
            destroyed_body.index("tabs_->RemoveObserver(this);"),
        )

        # Side panel BUILD.gn must depend on //components/boring/workspaces.
        self.assertIn("+++ b/chrome/browser/ui/views/side_panel/BUILD.gn", cui_patch)
        self.assertIn(
            '+"//components/boring/workspaces"'.replace('+"', '+    "'), cui_patch
        )


class CommandPaletteAndTriggersTest(unittest.TestCase):
    def test_zero_noop_dispatch_fallback_action_stubs_remain(self) -> None:
        h = (VIEWS_BORING / "boring_command_palette_popup.h").read_text(
            encoding="utf-8"
        )
        cc = (VIEWS_BORING / "boring_command_palette_popup.cc").read_text(
            encoding="utf-8"
        )

        self.assertIn("static void ShowForBrowser(", h)
        self.assertIn("static void ToggleForBrowser(", h)

        start = cc.index("void BoringCommandPalettePopup::DispatchFallbackAction(")
        end = cc.index("void BoringCommandPalettePopup::DetachChildReferences(")
        body = cc[start:end]

        # None of the 11 previously-empty branches may fall through straight to return.
        self.assertNotRegex(
            body,
            r"case cp::BuiltinActionId::kCaptureScreenshotFullPage:\s+case cp::BuiltinActionId::kTranslatePage:",
        )
        self.assertNotRegex(
            body,
            r"case cp::ItemKind::kBookmark:\s+case cp::ItemKind::kWorkspaceMoveTab:",
        )

        # Verify every single real browser invocation is present and guarded.
        for needle in (
            "LaunchScreenshotForContents",
            "StartInteractiveRegionCapture(",
            "TranslateTabHelper::CreateForWebContents(wc);",
            "RequestTranslate(",
            "DownloadTrigger::kExplicitUserRequest",
            "LaunchReaderModeForContents(",
            "DistillCurrentPageAndViewIfSuccessful(",
            "ReaderScrollKeeper::Remember(",
            "FolderSyncService::Get(profile)",
            "sync->IsUnlocked()",
            "sync->SyncNow(",
            'GURL("chrome://boring-protection#folder-sync")',
            "IDC_TOGGLE_VERTICAL_TABS",
            "strip->GetActiveTab()",
            "IDC_NEW_SPLIT_TAB",
            "bookmarks::GetBookmarkNodeByID(bm, node_id)",
            "ws_ctrl->MoveActiveTabToWorkspace(item.target_id, active_tid);",
            "CreateContainerPartitionConfig(profile,",
            "SiteInstance::CreateForFixedStoragePartition(",
            "ClearContainerStorageData(profile, item.target_id,",
        ):
            self.assertIn(needle, cc, needle)

    def test_ctrl_shift_p_accelerator_and_app_menu_triggers(self) -> None:
        prot_patch = (PATCHES_159 / "protection-menu.patch").read_text(encoding="utf-8")
        cui_patch = (PATCHES_159 / "cui-look-3.patch").read_text(encoding="utf-8")
        app_menu_cc = (VIEWS_BORING / "boring_app_menu.cc").read_text(encoding="utf-8")

        # Ctrl+Shift+P remapped cleanly without duplicate collision on IDC_BASIC_PRINT.
        self.assertIn("+++ b/chrome/browser/ui/accelerator_table.cc", prot_patch)
        self.assertIn(
            "-    {ui::VKEY_P, ui::EF_SHIFT_DOWN | ui::EF_CONTROL_DOWN, IDC_BASIC_PRINT},",
            prot_patch,
        )
        self.assertIn(
            "+    {ui::VKEY_P, ui::EF_SHIFT_DOWN | ui::EF_CONTROL_DOWN,\n"
            "+     IDC_BORING_COMMAND_PALETTE},",
            prot_patch,
        )

        # Command IDs defined cleanly in 40323..40325 block (+-only in cui-look-3.patch).
        for cid in (
            "#define IDC_BORING_COMMAND_PALETTE 40323",
            "#define IDC_BORING_SCREENSHOT 40324",
            "#define IDC_BORING_MEDIA_HUB 40325",
        ):
            self.assertIn(f"+{cid}", cui_patch)

        # More tools App Menu entries + BrowserCommandController handling.
        for needle in (
            'AddItemWithIcon(IDC_BORING_COMMAND_PALETTE, u"Command palette",',
            'AddItemWithIcon(IDC_BORING_SCREENSHOT, u"Take screenshot",',
            'AddItemWithIcon(IDC_BORING_MEDIA_HUB, u"Media controls",',
            "case IDC_BORING_COMMAND_PALETTE:",
            'BoringCommandPalettePopup::ToggleForBrowser(browser_, "> ");',
            "case IDC_BORING_SCREENSHOT:",
            "case IDC_BORING_MEDIA_HUB:",
            "BoringMediaButton::TogglePopupFor(browser_);",
            "command_updater->UpdateCommandEnabled(IDC_BORING_COMMAND_PALETTE, true);",
            "command_updater->UpdateCommandEnabled(IDC_BORING_SCREENSHOT, true);",
            "command_updater->UpdateCommandEnabled(IDC_BORING_MEDIA_HUB, true);",
        ):
            self.assertIn(needle, prot_patch, needle)

        # Boring App Menu styles custom vector icons on submenu items.
        for needle in (
            "IDC_BORING_COMMAND_PALETTE",
            "IDC_BORING_SCREENSHOT",
            "IDC_BORING_MEDIA_HUB",
            "kBoringFindIcon",
            "kBoringSaveIcon",
            "kBoringSlidersIcon",
        ):
            self.assertIn(needle, app_menu_cc, needle)

    def test_command_palette_default_container_and_browser_close_safety(self) -> None:
        h = (VIEWS_BORING / "boring_command_palette_popup.h").read_text(
            encoding="utf-8"
        )
        cc = (VIEWS_BORING / "boring_command_palette_popup.cc").read_text(
            encoding="utf-8"
        )

        # 1. Default ("Personal") container MUST NOT call
        # SiteInstance::CreateForFixedStoragePartition (which CHECKs
        # !partition_config.is_default()).
        dispatch_start = cc.index(
            "void BoringCommandPalettePopup::DispatchFallbackAction("
        )
        c_start = cc.index("case cp::ItemKind::kContainerOpen:", dispatch_start)
        c_end = cc.index("case cp::ItemKind::kContainerClearCookies:", c_start)
        container_body = cc[c_start:c_end]
        self.assertIn("if (config.is_default())", container_body)
        fixed_partition_call = "content::SiteInstance::CreateForFixedStoragePartition("
        self.assertLess(
            container_body.index("if (config.is_default())"),
            container_body.index(fixed_partition_call),
        )
        default_branch = container_body[
            container_body.index("if (config.is_default())") : container_body.index(
                fixed_partition_call
            )
        ]
        for needle in (
            "NavigateParams nav_params(browser_.get(), target_url,",
            "ui::PAGE_TRANSITION_LINK",
            "WindowOpenDisposition::kNewForegroundTab",
            "Navigate(&nav_params);",
            "return;",
        ):
            self.assertIn(needle, default_branch, needle)

        # 2. BrowserDidClose subscription + non-const browser_ + close_pending_.
        for needle in (
            '#include "base/callback_list.h"',
            "void OnBrowserDidClose(BrowserWindowInterface* browser);",
            "raw_ptr<BrowserWindowInterface> browser_;",
            "base::CallbackListSubscription browser_did_close_subscription_;",
            "bool close_pending_ = false;",
        ):
            self.assertIn(needle, h, needle)
        self.assertNotIn("const raw_ptr<BrowserWindowInterface> browser_;", h)

        self.assertIn("browser_->RegisterBrowserDidClose(", cc)
        self.assertIn("!close_pending_ && widget_", cc)

        close_cb_start = cc.index("void BoringCommandPalettePopup::OnBrowserDidClose(")
        close_cb_end = cc.index(
            "void BoringCommandPalettePopup::OnCloseRequested(", close_cb_start
        )
        close_cb_body = cc[close_cb_start:close_cb_end]
        for needle in (
            "browser_did_close_subscription_ = {};",
            "browser_ = nullptr;",
            "close_pending_ = true;",
            "closed_.Reset();",
            "palettes.erase(it);",
        ):
            self.assertIn(needle, close_cb_body, needle)

        on_close_body = cc[close_cb_end:]
        self.assertIn("close_pending_ = true;", on_close_body)

        # 3. ShowForBrowser replaces a closing popup cleanly instead of reusing
        # it and refreshes UpdateResults() after PopulateModelFromBrowser() even
        # when initial_query is empty.
        show_start = cc.index("void BoringCommandPalettePopup::ShowForBrowser(")
        show_end = cc.index(
            "void BoringCommandPalettePopup::ToggleForBrowser(", show_start
        )
        show_body = cc[show_start:show_end]
        self.assertIn("browser->IsDeleteScheduled()", show_body)
        self.assertIn("existing->second->close_pending_", show_body)
        self.assertIn("palettes.erase(existing);", show_body)
        self.assertLess(
            show_body.index("existing->second->PopulateModelFromBrowser();"),
            show_body.index("existing->second->UpdateResults("),
        )
        self.assertIn("if (initial_query.empty())", show_body)


class ScreenshotAndContextMenuWiringTest(unittest.TestCase):
    def test_region_selector_embedded_and_context_menu_wired(self) -> None:
        gn = (COMPONENTS / "screenshot" / "BUILD.gn").read_text(encoding="utf-8")
        svc_h = (COMPONENTS / "screenshot" / "screenshot_service.h").read_text(
            encoding="utf-8"
        )
        svc_cc = (COMPONENTS / "screenshot" / "screenshot_service.cc").read_text(
            encoding="utf-8"
        )
        prot_patch = (PATCHES_159 / "protection-menu.patch").read_text(encoding="utf-8")

        for needle in (
            'action("scripts")',
            "../assistance/embed_scripts.py",
            "region_selector.js",
            "screenshot_scripts.h",
            "kScreenshotRegionSelectorScript=",
            '":scripts"',
        ):
            self.assertIn(needle, gn, needle)

        for needle in (
            "void StartInteractiveRegionCapture(",
            "base::RepeatingTimer interactive_region_poll_timer_;",
        ):
            self.assertIn(needle, svc_h, needle)

        for needle in (
            "boring::kScreenshotRegionSelectorScript",
            "createRegionSelector({confirmOnDragEnd: false})",
            "OnInteractiveRegionInjected",
            "PollInteractiveRegionResult",
            "OnInteractiveRegionPolled",
            "OnInteractiveRegionOverlayCleared",
            "DestroyInteractiveRegionOverlay",
        ):
            self.assertIn(needle, svc_cc, needle)

        # Page context menu wiring in protection-menu.patch.
        for needle in (
            "+#define IDC_CONTENT_CONTEXT_BORING_SCREENSHOT 50198",
            "+  void BoringTakeScreenshot();",
            "menu_model_.AddItem(IDC_CONTENT_CONTEXT_BORING_SCREENSHOT,\n"
            '+                        u"Take screenshot");',
            "+    case IDC_CONTENT_CONTEXT_BORING_SCREENSHOT:",
            "+      BoringTakeScreenshot();",
            '+      "//components/boring/screenshot",',
        ):
            self.assertIn(needle, prot_patch, needle)


class MediaHubToolbarObserverWiringTest(unittest.TestCase):
    def test_media_button_observer_pip_embedding_and_toolbar_mount(self) -> None:
        gn = (COMPONENTS / "media" / "BUILD.gn").read_text(encoding="utf-8")
        ctrl_h = (COMPONENTS / "media" / "media_hub_controller.h").read_text(
            encoding="utf-8"
        )
        ctrl_cc = (COMPONENTS / "media" / "media_hub_controller.cc").read_text(
            encoding="utf-8"
        )
        btn_h = (VIEWS_TOOLBAR / "boring_media_button.h").read_text(encoding="utf-8")
        btn_cc = (VIEWS_TOOLBAR / "boring_media_button.cc").read_text(encoding="utf-8")
        popup_cc = (VIEWS_BORING / "boring_media_popup.cc").read_text(encoding="utf-8")
        tb_patch = (PATCHES_159 / "toolbar-buttons.patch").read_text(encoding="utf-8")
        cui_patch = (PATCHES_159 / "cui-look-3.patch").read_text(encoding="utf-8")

        for needle in (
            'action("scripts")',
            "../assistance/embed_scripts.py",
            "pip_controls.js",
            "media_scripts.h",
            "kMediaPipControlsScript=",
            '":scripts"',
            '"//content/public/common"',
        ):
            self.assertIn(needle, gn, needle)

        self.assertIn("BuildInjectPipControlsScript(", ctrl_h)
        self.assertIn("InjectPipControlsIntoWebContents(", ctrl_h)
        self.assertIn("boring::kMediaPipControlsScript", ctrl_cc)
        self.assertIn("attachPipControls(", ctrl_cc)
        self.assertIn("ExecuteJavaScriptInIsolatedWorld(", ctrl_cc)

        # Regression: use ISOLATED_WORLD_ID_CHROME_INTERNAL (+3, never +4
        # Autofill) and notify Blink transient user activation on toggle_pip.
        self.assertIn("content::ISOLATED_WORLD_ID_CONTENT_END + 3", ctrl_cc)
        self.assertNotIn("content::ISOLATED_WORLD_ID_CONTENT_END + 4", ctrl_cc)
        self.assertIn(
            '#include "third_party/blink/public/mojom/frame/user_activation_notification_type.mojom-shared.h"',
            ctrl_cc,
        )
        inject_start = ctrl_cc.index(
            "bool MediaHubController::InjectPipControlsIntoWebContents("
        )
        inject_end = ctrl_cc.index(
            "MediaHubController* MediaHubController::GetForProfile(", inject_start
        )
        inject_body = ctrl_cc[inject_start:inject_end]
        self.assertIn("if (toggle_pip)", inject_body)
        self.assertIn("rfh->NotifyUserActivation(", inject_body)
        self.assertIn(
            "blink::mojom::UserActivationNotificationType::kInteraction",
            inject_body,
        )
        self.assertLess(
            inject_body.index("if (toggle_pip)"),
            inject_body.index("rfh->NotifyUserActivation("),
        )
        self.assertLess(
            inject_body.index("rfh->NotifyUserActivation("),
            inject_body.index("rfh->ExecuteJavaScriptInIsolatedWorld("),
        )

        for needle in (
            "METADATA_HEADER(BoringMediaButton, ToolbarButton)",
            "public TabStripModelObserver",
            "public boring::media::MediaHubController::Observer",
            "static bool TogglePopupFor(BrowserWindowInterface* browser);",
            "void OnTabStripModelChanged(",
            "void OnTabStripModelDestroyed(",
        ):
            self.assertIn(needle, btn_h, needle)

        for needle in (
            "class BoringMediaButton::TabMediaWatcher : public content::WebContentsObserver",
            "void OnAudioStateChanged(bool audible) override",
            "void MediaPictureInPictureChanged(bool is_picture_in_picture) override",
            "void PrimaryPageChanged(content::Page&",
            "void WebContentsDestroyed() override",
            "controller_->UpsertMediaTab(",
            "controller_->RemoveMediaTab(",
            "InjectPipControlsIntoWebContents(",
            "std::make_unique<BoringMediaPopup>(",
            "SetVisible(false);",
        ):
            self.assertIn(needle, btn_cc, needle)

        self.assertIn("OnTogglePipPressed(", popup_cc)
        self.assertIn("InjectPipControlsIntoWebContents(", popup_cc)

        self.assertIn("std::make_unique<BoringMediaButton>(browser_)", tb_patch)
        self.assertIn('+"boring_media_button.h"'.replace('+"', '+    "'), cui_patch)
        self.assertIn('+"boring_media_button.cc"'.replace('+"', '+    "'), cui_patch)
        self.assertIn('+"//components/boring/media"'.replace('+"', '+    "'), cui_patch)


class ReaderModeLiveDistillerTest(unittest.TestCase):
    def test_distiller_html_js_css_toc_local_tts_and_dark_safe_print(self) -> None:
        html = (DISTILLER_DIR / "html" / "web_distiller_viewer.html").read_text(
            encoding="utf-8"
        )
        js = (DISTILLER_DIR / "javascript" / "web_distiller_viewer_main.js").read_text(
            encoding="utf-8"
        )
        css = (DISTILLER_DIR / "css" / "distilledpage_desktop.css").read_text(
            encoding="utf-8"
        )

        # Preserve every Chromium web_distiller placeholder.
        for placeholder in ("$1", "$2", "$3", "$4", "$5", "$i18n{title}"):
            self.assertIn(placeholder, html, placeholder)
        for token in (
            'id="boring-toc-toggle"',
            'id="boring-tts-toggle"',
            'id="boring-reader-toc"',
            'data-boring-reader-toc="true"',
            'id="boring-reader-tts-bar"',
            'data-boring-reader-tts="true"',
            'id="boring-print-header"',
            'data-boring-reader-print-header="true"',
        ):
            self.assertIn(token, html, token)

        # Ergonomics JS invariants: strictly local voices, zero innerHTML XSS,
        # zero network calls, clean unload cancellation.
        ergo_start = js.index("boring: Reader Mode Ergonomics")
        ergo_js = js[ergo_start:]
        self.assertNotIn("innerHTML", ergo_js)
        for forbidden in (
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "http://",
            "https://",
        ):
            if forbidden in ("http://", "https://"):
                # Only prefix checks for sanitizing location URL are allowed.
                for line in ergo_js.splitlines():
                    if forbidden in line:
                        self.assertIn("startsWith(", line)
            else:
                self.assertNotIn(forbidden, ergo_js)

        for needle in (
            "voice.localService === true",
            "No local OS voice available",
            "window.speechSynthesis",
            "boringRefreshOutline()",
            "boringUpdatePrintHeader()",
            "window.addEventListener('pagehide', stop)",
            "window.addEventListener('beforeunload', stop)",
            "window.addEventListener('unload', stop)",
        ):
            self.assertIn(needle, ergo_js, needle)

        # TOC click handler MUST scroll node.element directly (never via
        # document.getElementById(node.id) where viewer chrome IDs could collide).
        outline_start = ergo_js.index("function boringRenderOutlineList(")
        outline_end = ergo_js.index("function boringRefreshOutline(", outline_start)
        outline_body = ergo_js[outline_start:outline_end]
        self.assertIn("node.element.scrollIntoView(", outline_body)
        self.assertNotIn("document.getElementById(node.id)", outline_body)

        # Dark-safe @media print CSS.
        self.assertIn("@media print", css)
        print_block = css[css.index("@media print") :]
        for needle in (
            "background: #ffffff !important;",
            "color: #111111 !important;",
            "color-scheme: light !important;",
            "[data-boring-reader-toc]",
            "[data-boring-reader-tts]",
            "[data-boring-reader-print-header]",
            "break-after: avoid;",
        ):
            self.assertIn(needle, print_block, needle)

    def test_distiller_js_xss_safe_toc_and_strict_local_tts_in_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")

        js_path = DISTILLER_DIR / "javascript" / "web_distiller_viewer_main.js"
        harness = r"""
const fs = require('fs');
const vm = require('vm');

const code = fs.readFileSync(process.argv[1], 'utf8');
const spoken = [];
const listeners = {};
let statusText = '';
const tocLinks = [];

function makeEl(tag) {
  return {
    tagName: tag.toUpperCase(),
    nodeType: 1,
    id: '',
    hidden: false,
    textContent: '',
    attrs: {},
    children: [],
    classList: {
      set: new Set(),
      add(c) { this.set.add(c); },
      remove(c) { this.set.delete(c); },
      toggle(c, v) { v ? this.set.add(c) : this.set.delete(c); },
    },
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    hasAttribute(k) { return k in this.attrs; },
    removeAttribute(k) { delete this.attrs[k]; },
    addEventListener(ev, fn) { (this._ev = this._ev || {})[ev] = fn; },
    scrollIntoView() {},
  };
}

const xssHeading = makeEl('h2');
xssHeading.textContent = '<img src=x onerror=alert(1)> Overview';
const collidingHeading = makeEl('h2');
collidingHeading.id = 'boring-reader-toc';
collidingHeading.textContent = 'Section With Chrome ID';
let collidingHeadingScrolled = 0;
collidingHeading.scrollIntoView = () => { collidingHeadingScrolled++; };
const bodyPara = makeEl('p');
bodyPara.textContent = 'First local paragraph for TTS.';

const contentEl = makeEl('div');
contentEl.querySelectorAll = (sel) => {
  if (sel.includes('h1, h2')) return [xssHeading, collidingHeading];
  return [xssHeading, collidingHeading, bodyPara];
};

const els = {
  'content': contentEl,
  'boring-reader-toc': makeEl('aside'),
  'boring-toc-nav': makeEl('nav'),
  'boring-toc-toggle': makeEl('button'),
  'boring-reader-tts-bar': makeEl('div'),
  'boring-tts-toggle': makeEl('button'),
  'boring-tts-play': makeEl('button'),
  'boring-tts-prev': makeEl('button'),
  'boring-tts-next': makeEl('button'),
  'boring-tts-stop': makeEl('button'),
  'boring-tts-rate': makeEl('select'),
  'boring-tts-voice': makeEl('select'),
  'boring-tts-status': makeEl('span'),
  'boring-print-header': makeEl('div'),
  'title-holder': makeEl('h1'),
  'boring-read-time': makeEl('div'),
};
els['title-holder'].textContent = 'Test Article';
let tocChromeScrolled = 0;
els['boring-reader-toc'].scrollIntoView = () => { tocChromeScrolled++; };

// Only a remote/cloud voice is available: playback MUST be refused!
let voices = [{ name: 'Cloud Voice', voiceURI: 'cloud', lang: 'en-US', localService: false }];
function FakeUtterance(text) { this.text = text; }

const sandbox = {
  document: {
    getElementById: (id) => els[id] || null,
    querySelectorAll: () => [],
    createElement: makeEl,
    documentElement: { lang: 'en-US' },
    body: makeEl('body'),
    title: 'Test Article',
  },
  navigator: { language: 'en-US', userAgent: 'Windows' },
  URL,
  console,
  setTimeout,
  clearTimeout,
};
sandbox.window = {
  location: { href: 'https://user:pass@example.com/article#frag' },
  speechSynthesis: {
    getVoices: () => voices,
    speak: (u) => spoken.push(u),
    cancel: () => {},
    addEventListener: () => {},
  },
  SpeechSynthesisUtterance: FakeUtterance,
  addEventListener: (ev, fn) => { listeners[ev] = fn; },
  setTimeout,
  matchMedia: () => ({ matches: false }),
};
sandbox.SpeechSynthesisUtterance = FakeUtterance;

vm.runInNewContext(code, sandbox);
sandbox.boringInitReaderErgonomics();

// 1. Verify TOC rendered XSS payload strictly via textContent and assigned slug ID.
const navOl = els['boring-toc-nav'].children[0];
const link = navOl.children[0].children[0];
if (link.textContent !== '<img src=x onerror=alert(1)> Overview') {
  throw new Error('Unexpected TOC link text: ' + link.textContent);
}
if (!xssHeading.id.startsWith('boring-heading-')) {
  throw new Error('Missing generated heading id: ' + xssHeading.id);
}
const collidingLink = navOl.children[1].children[0];
collidingLink._ev.click({ preventDefault() {} });
if (collidingHeadingScrolled !== 1 || tocChromeScrolled !== 0) {
  throw new Error(
      'TOC click hijacked by viewer chrome ID: heading=' +
      collidingHeadingScrolled + ' chrome=' + tocChromeScrolled);
}

// 2. Verify cloud-only voice refuses playback (0 spoken utterances).
els['boring-tts-play']._ev.click();
if (spoken.length !== 0) {
  throw new Error('Cloud voice was spoken!');
}
if (els['boring-tts-status'].textContent !== 'No local OS voice available') {
  throw new Error('Unexpected refusal status: ' + els['boring-tts-status'].textContent);
}

// 3. Add a strictly local OS voice and verify playback succeeds using ONLY it.
voices.push({ name: 'OS Local Voice', voiceURI: 'local-en', lang: 'en-US', localService: true });
els['boring-tts-play']._ev.click();
if (spoken.length !== 1 || spoken[0].voice.localService !== true || spoken[0].voice.name !== 'OS Local Voice') {
  throw new Error('Local voice playback failed: ' + JSON.stringify(spoken));
}

// 4. Verify print header strips credentials and fragment from URL.
const metaText = els['boring-print-header'].children[1].textContent;
if (metaText.includes('user:pass') || metaText.includes('#frag')) {
  throw new Error('Print header leaked credentials or fragment: ' + metaText);
}

console.log(JSON.stringify({ ok: true, headingId: xssHeading.id, metaText }));
"""
        done = subprocess.run(
            [node, "-e", harness, str(js_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"Node distiller harness failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )
        payload = json.loads(done.stdout.strip())
        self.assertTrue(payload["ok"])


class Wave12BudgetHygieneAndCompileTest(unittest.TestCase):
    def test_patch_budget_zero_new_patches_and_no_em_dashes(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 99)

        touched = (
            SHELF_DIR / "boring_shelf_view.h",
            SHELF_DIR / "boring_shelf_view.cc",
            VIEWS_BORING / "boring_command_palette_popup.h",
            VIEWS_BORING / "boring_command_palette_popup.cc",
            VIEWS_BORING / "boring_media_popup.h",
            VIEWS_BORING / "boring_media_popup.cc",
            VIEWS_BORING / "boring_app_menu.cc",
            VIEWS_TOOLBAR / "boring_media_button.h",
            VIEWS_TOOLBAR / "boring_media_button.cc",
            COMPONENTS / "screenshot" / "screenshot_service.h",
            COMPONENTS / "screenshot" / "screenshot_service.cc",
            COMPONENTS / "screenshot" / "BUILD.gn",
            COMPONENTS / "media" / "media_hub_controller.h",
            COMPONENTS / "media" / "media_hub_controller.cc",
            COMPONENTS / "media" / "BUILD.gn",
            DISTILLER_DIR / "html" / "web_distiller_viewer.html",
            DISTILLER_DIR / "javascript" / "web_distiller_viewer_main.js",
            DISTILLER_DIR / "css" / "distilledpage_desktop.css",
            PATCHES_159 / "protection-menu.patch",
            PATCHES_159 / "toolbar-buttons.patch",
            PATCHES_159 / "cui-look-3.patch",
        )
        for path in touched:
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"0-byte file: {path}")
            text = raw.decode("utf-8")
            self.assertNotIn("\u2014", text, f"em dash in {path.name}")
            if path.suffix == ".patch":
                self.assertNotIn(b"\r\n", raw, f"CRLF in {path.name}")

    def test_embedded_scripts_generate_and_compile_strictly(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found at {CHROMIUM_159_OUT}")

        with make_temp_dir("w12-embed-") as tmp:
            gen_root = Path(tmp)
            ss_h = (
                gen_root
                / "components"
                / "boring"
                / "screenshot"
                / "screenshot_scripts.h"
            )
            ss_h.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(ss_h),
                    f"kScreenshotRegionSelectorScript={COMPONENTS / 'screenshot' / 'region_selector.js'}",
                ],
                check=True,
            )
            media_h = gen_root / "components" / "boring" / "media" / "media_scripts.h"
            media_h.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS_PY),
                    str(media_h),
                    f"kMediaPipControlsScript={COMPONENTS / 'media' / 'pip_controls.js'}",
                ],
                check=True,
            )

            targets = (
                (
                    COMPONENTS / "screenshot" / "screenshot_service.cc",
                    "obj/components/boring/translate/translate/translate_tab_helper.obj",
                    ["/DBORING_REQUIRE_EMBEDDED_SCRIPTS"],
                ),
                (
                    COMPONENTS / "media" / "media_hub_controller.cc",
                    "obj/components/boring/workspaces/workspaces/workspace_controller.obj",
                    ["/DBORING_REQUIRE_EMBEDDED_SCRIPTS"],
                ),
                (
                    SHELF_DIR / "boring_shelf_view.cc",
                    "obj/chrome/browser/ui/views/side_panel/side_panel/boring_shelf_view.obj",
                    [],
                ),
                (
                    VIEWS_BORING / "boring_command_palette_popup.cc",
                    "obj/chrome/browser/ui/views/frame/horizontal_tab_strip_region_view/boring_earlier_popup.obj",
                    [],
                ),
                (
                    VIEWS_TOOLBAR / "boring_media_button.cc",
                    "obj/chrome/browser/ui/views/toolbar/impl/boring_accounts_button.obj",
                    [],
                ),
            )
            extra_inc = [
                f"-I{CHROMIUM_SRC_OVERLAY.as_posix()}",
                f"-I{CORE.as_posix()}",
                f"-I{gen_root.as_posix()}",
            ]
            for src, like_obj, flags in targets:
                with self.subTest(source=src.name):
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                    if "/" in cmd[0] or "\\" in cmd[0]:
                        cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                    out_cmd = [cmd[0]]
                    injected = False
                    for arg in cmd[1:]:
                        if not injected and arg in (
                            "-I../..",
                            "/I../..",
                            "-Igen",
                            "/Igen",
                        ):
                            out_cmd.extend(extra_inc)
                            injected = True
                        out_cmd.append(arg)
                    if not injected:
                        out_cmd.extend(extra_inc)
                    out_cmd.extend(
                        [
                            "/WX",
                            "/clang:-Wall",
                            "/clang:-Wextra",
                            "/clang:-Wno-unused-parameter",
                            "/clang:-Wno-missing-field-initializers",
                            "/clang:-Wexit-time-destructors",
                            "/clang:-Werror",
                            *flags,
                        ]
                    )
                    done = subprocess.run(
                        out_cmd,
                        cwd=CHROMIUM_159_OUT,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=180,
                    )
                    self.assertEqual(
                        done.returncode,
                        0,
                        f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
