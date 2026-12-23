#!/usr/bin/env python3
"""Offline verification for Wave 13 Track 13A: True Cookie Containers
(StoragePartition routing + BoringContainerBadge in LocationBarView + Open link
in container) and Live Notification Permission / Push Payload Guard Hooks.

Verifies without launching browser windows or modifying E:\\ung-159-112:
  1. Patch budget (`99/110`, `<= 1,100` hunks, 0 new patch files, LF-only,
     0 em dashes, 0 forbidden branding tokens, 0 zero-byte files, valid
     unified diff hunk counts).
  2. Strict architectural & security guardrails across all 6 patched files:
     - `chrome-browser-client.patch`: `GetStoragePartitionConfigForSite` wired
       strictly AFTER extension & IWA checks, HTTP(S)-only, cached
       `ContainerService` (zero hot-path disk I/O), OTR `in_memory=true`.
     - `chrome-browser-build-gn.patch`: `//components/boring/containers` dep.
     - `protection-menu.patch`: "Open link in container" submenu (HTTP/HTTPS
       only, hidden/disabled in OTR & captive portal), `is_default()` guarded
       before `SiteInstance::CreateForFixedStoragePartition`, `opener_suppressed`
       and stripped cross-container referrer.
     - `cui-look-3.patch` + `bar.patch`: `boring_container_{badge,menu}.{h,cc}`
       moved cleanly out of `frame/BUILD.gn` into `location_bar/BUILD.gn` (zero
       GN cycle, zero duplicate build entries), mounted in `LocationBarView`,
       live partition refresh, OTR site-rule edit lock.
     - `takeover-keyboard-lock.patch`: `NotificationPermissionContext`
       (`kBlockRequest` immediate deny, `kQuietPrompt` non-persistent resolve)
       and `PlatformNotificationServiceImpl` (non-persistent & background SW
       persistent push payload filtering before `Display(...)`), zero
       `kPassportKnownSites` reads.
  3. Real C++20 behavioral execution of production `container_service.cc` +
     `container_partition_router.cc` + `container_model.cc` + `container_store.cc`
     proving hot-path caching (zero disk I/O after attach), OTR read-only +
     `in_memory=true` + zero `.corrupt.bak` writes, regular persistence, and
     non-HTTP(S) non-hijack.
  4. Strict Chromium 159 `clang-cl /Zs /WX` (`-Wall -Wextra
     -Wexit-time-destructors -Werror`) verification on `container_service.cc`,
     `boring_container_badge.cc`, and `boring_container_menu.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave13_containers_notif.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"
CONTAINERS_DIR = CORE / "components" / "boring" / "containers"
GUARDS_DIR = CORE / "components" / "boring" / "guards"
VIEWS_BORING = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import patch_budget  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

TOUCHED_PATCHES = (
    "chrome-browser-client.patch",
    "chrome-browser-build-gn.patch",
    "bar.patch",
    "cui-look-3.patch",
    "protection-menu.patch",
    "takeover-keyboard-lock.patch",
)

SERVICE_H = CONTAINERS_DIR / "container_service.h"
SERVICE_CC = CONTAINERS_DIR / "container_service.cc"
PROXY_CC = CONTAINERS_DIR / "container_proxy.cc"
ROUTER_CC = CONTAINERS_DIR / "container_partition_router.cc"
MODEL_CC = CONTAINERS_DIR / "container_model.cc"
STORE_CC = CONTAINERS_DIR / "container_store.cc"
CONTAINERS_GN = CONTAINERS_DIR / "BUILD.gn"
BADGE_H = VIEWS_BORING / "boring_container_badge.h"
BADGE_CC = VIEWS_BORING / "boring_container_badge.cc"
MENU_H = VIEWS_BORING / "boring_container_menu.h"
MENU_CC = VIEWS_BORING / "boring_container_menu.cc"


def extract_file_diff(patch_text: str, relpath: str) -> str:
    marker = f"+++ b/{relpath}\n"
    if marker not in patch_text:
        return ""
    body = patch_text.split(marker, 1)[1]
    return body.split("\ndiff --git ", 1)[0]


def verify_hunk_counts(patch_text: str, label: str) -> int:
    hunks: list[tuple[str, list[str]]] = []
    in_hunk = False
    for line in patch_text.splitlines():
        if line.startswith(("diff --git ", "--- ", "+++ ")):
            in_hunk = False
            continue
        if line.startswith("@@ "):
            hunks.append((line, []))
            in_hunk = True
            continue
        if in_hunk and not line.startswith("\\"):
            hunks[-1][1].append(line)
    if not hunks:
        raise AssertionError(f"{label}: zero hunks")
    for header, lines in hunks:
        m = HUNK_HEAD_RE.match(header)
        if not m:
            raise AssertionError(f"{label}: invalid hunk header {header!r}")
        exp_old = 1 if m.group(2) is None else int(m.group(2))
        exp_new = 1 if m.group(4) is None else int(m.group(4))
        got_old = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
        got_new = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
        if (got_old, got_new) != (exp_old, exp_new):
            raise AssertionError(
                f"{label}: hunk count mismatch for {header!r}: "
                f"expected ({exp_old}, {exp_new}), got ({got_old}, {got_new})"
            )
    return len(hunks)


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


class Wave13AContractAndBudgetTest(unittest.TestCase):
    def test_patch_budget_zero_new_patches_and_hygiene(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 99)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )
        for key in (
            "missing_patches",
            "orphan_patches",
            "duplicate_series",
            "unsafe_series",
        ):
            self.assertEqual(report["integrity"][key], [], key)

        # Zero new patch files for containers or notification-guard.
        for p in PATCHES.rglob("*.patch"):
            low = p.name.lower()
            self.assertNotIn("container", low, str(p))
            self.assertNotIn("notification-guard", low, str(p))
            self.assertNotIn("notification_guard", low, str(p))

        # Every modified/new file is non-empty, em-dash-free, and patches are LF-only.
        checked_files = [
            SERVICE_H,
            SERVICE_CC,
            CONTAINERS_GN,
            BADGE_H,
            BADGE_CC,
            MENU_H,
            MENU_CC,
            *(patch_file(name) for name in TOUCHED_PATCHES),
        ]
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)
        for path in checked_files:
            with self.subTest(path=path.name):
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"0-byte file: {path}")
                text = raw.decode("utf-8")
                self.assertNotIn("\u2014", text, f"em dash in {path}")
                self.assertNotIn("&mdash;", text.lower(), f"&mdash; in {path}")
                self.assertIsNone(
                    forbidden_word_re.search(text), f"forbidden word in {path}"
                )
                if path.suffix == ".patch":
                    self.assertNotIn(b"\r", raw, f"CR/CRLF in {path}")
                    verify_hunk_counts(text, path.name)

    def test_containers_core_stays_pure_and_no_passport_leakage(self) -> None:
        gn = CONTAINERS_GN.read_text(encoding="utf-8")
        core_block = gn.split('source_set("containers_core")', 1)[1].split(
            'source_set("containers")', 1
        )[0]
        self.assertNotIn("//content/", core_block)
        self.assertNotIn("//chrome/", core_block)
        self.assertNotIn("container_service", core_block)

        containers_block = gn.split('source_set("containers")', 1)[1]
        self.assertIn('"container_service.cc"', containers_block)
        self.assertIn('"container_service.h"', containers_block)

        # Never read kPassportKnownSites in containers, guards, or our patches.
        for directory in (CONTAINERS_DIR, GUARDS_DIR):
            for f in directory.glob("*"):
                if f.is_file():
                    self.assertNotIn(
                        "kPassportKnownSites",
                        f.read_text(encoding="utf-8", errors="replace"),
                        str(f),
                    )
        for name in TOUCHED_PATCHES:
            self.assertNotIn(
                "kPassportKnownSites",
                patch_file(name).read_text(encoding="utf-8"),
                name,
            )

    def test_zero_network_calls_in_container_service_and_badge_ui(self) -> None:
        # ContainerService configures Chromium ProxyConfigWithAnnotation /
        # ProxyConfigClient isolation in Wave 17B, so it may include net/ and
        # services/network/ proxy config headers, but must NEVER initiate
        # outbound network fetches. Badge and menu views remain free of net/
        # and services/network/ headers altogether.
        forbidden_fetchers = (
            "SimpleURLLoader",
            "URLLoaderFactory",
            "ResourceRequest",
            "winhttp",
            "wininet",
        )
        for path in (SERVICE_H, SERVICE_CC, BADGE_H, BADGE_CC, MENU_H, MENU_CC):
            text = path.read_text(encoding="utf-8")
            for tok in forbidden_fetchers:
                self.assertNotIn(tok, text, f"{tok} in {path.name}")
        for path in (BADGE_H, BADGE_CC, MENU_H, MENU_CC):
            text = path.read_text(encoding="utf-8")
            for tok in ('#include "net/', '#include "services/network/'):
                self.assertNotIn(tok, text, f"{tok} in {path.name}")


class Wave13AWiringAndGuardrailsTest(unittest.TestCase):
    def test_site_auto_open_routing_hook_after_extensions_and_iwas(self) -> None:
        client_patch = patch_file("chrome-browser-client.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            '+#include "components/boring/containers/container_service.h"',
            client_patch,
        )
        self.assertIn(
            '+#include "components/boring/containers/container_partition_router.h"',
            client_patch,
        )
        self.assertIn("GetStoragePartitionConfigForSite(", client_patch)
        self.assertIn(
            "iwa_url_info.storage_partition_config(browser_context)", client_patch
        )
        self.assertLess(
            client_patch.index(
                "iwa_url_info.storage_partition_config(browser_context)"
            ),
            client_patch.index("ContainerService::GetForBrowserContext("),
        )
        self.assertLess(
            client_patch.index("ResolveStoragePartitionConfigForUrl("),
            client_patch.index("return default_storage_partition_config;"),
        )
        self.assertIn("site.is_valid() && site.SchemeIsHTTPOrHTTPS()", client_patch)
        self.assertIn("/*in_memory=*/browser_context->IsOffTheRecord()", client_patch)

        gn_patch = patch_file("chrome-browser-build-gn.patch").read_text(
            encoding="utf-8"
        )
        self.assertIn('+    "//components/boring/containers",', gn_patch)

    def test_open_link_in_container_context_menu_guardrails(self) -> None:
        rcm_patch = patch_file("protection-menu.patch").read_text(encoding="utf-8")
        cc_diff = extract_file_diff(
            rcm_patch,
            "chrome/browser/renderer_context_menu/render_view_context_menu.cc",
        )
        h_diff = extract_file_diff(
            rcm_patch, "chrome/browser/renderer_context_menu/render_view_context_menu.h"
        )
        gn_diff = extract_file_diff(
            rcm_patch, "chrome/browser/renderer_context_menu/BUILD.gn"
        )
        for needle in (
            "BoringAppendContainerLinkItems();",
            'u"Open link in container"',
            "params_.link_url.SchemeIsHTTPOrHTTPS()",
            "boring_profile->IsOffTheRecord()",
            "IsCaptivePortalProfile(boring_profile)",
            "if (partition_config.is_default()) {",
            "SiteInstance::CreateForFixedStoragePartition(",
            "create_params.opener_suppressed = true;",
            "NavigateParams nav_params(browser, std::move(contents));",
            "LoadURLWithParams(load_params);",
            "load_params.referrer = content::Referrer();",
            "kBoringOpenLinkInContainerSubmenuId",
            "BoringOpenLinkInContainer(boring_container_ids_[idx]);",
        ):
            self.assertIn(needle, cc_diff, needle)
        self.assertLess(
            cc_diff.index("if (partition_config.is_default()) {"),
            cc_diff.index("SiteInstance::CreateForFixedStoragePartition("),
        )
        self.assertIn("boring_container_submenu_model_", h_diff)
        self.assertIn("boring_container_ids_", h_diff)
        self.assertIn('+      "//components/boring/containers",', gn_diff)

    def test_location_bar_container_badge_gn_cycle_free_and_live_refresh(self) -> None:
        look3 = patch_file("cui-look-3.patch").read_text(encoding="utf-8")
        frame_gn = extract_file_diff(look3, "chrome/browser/ui/views/frame/BUILD.gn")
        bar = patch_file("bar.patch").read_text(encoding="utf-8")
        loc_gn = extract_file_diff(bar, "chrome/browser/ui/views/location_bar/BUILD.gn")
        lb_h = extract_file_diff(
            bar, "chrome/browser/ui/views/location_bar/location_bar_view.h"
        )
        lb_cc = extract_file_diff(
            bar, "chrome/browser/ui/views/location_bar/location_bar_view.cc"
        )

        # Moved cleanly out of frame/BUILD.gn into location_bar/BUILD.gn (zero duplicates).
        for fname in (
            "boring_container_badge.cc",
            "boring_container_badge.h",
            "boring_container_menu.cc",
            "boring_container_menu.h",
        ):
            self.assertNotIn(
                fname, frame_gn, f"Duplicate entry left in frame/BUILD.gn: {fname}"
            )
            self.assertIn(f'"../boring/{fname}"', loc_gn)
        self.assertIn('"//components/boring/containers"', loc_gn)
        self.assertIn('"//chrome/browser/ui/navigator"', loc_gn)

        # Mounted in LocationBarView with live StoragePartition refresh & safe delegate.
        self.assertIn(
            "raw_ptr<BoringContainerBadge> boring_container_badge_ = nullptr;", lb_h
        )
        self.assertIn(
            "void RefreshBoringContainerBadge(content::WebContents* contents);", lb_h
        )
        for needle in (
            "boring_container_badge_ = AddChildView(std::make_unique<BoringContainerBadge>(",
            "boring_container_badge_->LayoutWidth() > 0",
            "RefreshBoringContainerBadge(contents ? contents : GetWebContents());",
            "rfh->GetStoragePartition()",
            "ContainerIdForStoragePartitionConfig(partition->GetConfig())",
            "if (config.is_default()) {",
            "SiteInstance::CreateForFixedStoragePartition(",
            "if (!profile_ || profile_->IsOffTheRecord()) {",
            "ClearContainerStorageData(",
            "SetAllowSiteRuleEdits(!profile_->IsOffTheRecord())",
        ):
            self.assertIn(needle, lb_cc, needle)
        self.assertLess(
            lb_cc.index("if (config.is_default()) {"),
            lb_cc.index("SiteInstance::CreateForFixedStoragePartition("),
        )

    def test_notification_permission_and_payload_guard_hooks(self) -> None:
        tkl = patch_file("takeover-keyboard-lock.patch").read_text(encoding="utf-8")
        notif_gn = extract_file_diff(tkl, "chrome/browser/notifications/BUILD.gn")
        perm_cc = extract_file_diff(
            tkl, "chrome/browser/notifications/notification_permission_context.cc"
        )
        plat_cc = extract_file_diff(
            tkl, "chrome/browser/notifications/platform_notification_service_impl.cc"
        )

        self.assertIn('+    "//components/boring/guards",', notif_gn)

        # Permission prompt gate: DecidePermission after OTR check, handles kBlockRequest & kQuietPrompt.
        for needle in (
            '+#include "components/boring/guards/notification_guard.h"',
            '+#include "components/boring/guards/notification_guard_tab_helper.h"',
            "ShouldSuppressNotificationPrompt(",
            "request_data->requesting_origin",
            "request_data->user_gesture",
            "NotificationPermissionDecision::kBlockRequest",
            "blink::mojom::PermissionStatus::DENIED",
            "NotificationPermissionDecision::kQuietPrompt",
            "/*persist=*/false",
            "PermissionDecision::kNone",
        ):
            self.assertIn(needle, perm_cc, needle)

        # Payload gate: DisplayNotification & DisplayPersistentNotification, UTF-16 -> UTF-8,
        # tab helper + background SW fallback gated by IsEnabled(profile).
        for needle in (
            '+#include "components/boring/guards/guards_policy.h"',
            '+#include "components/boring/guards/notification_guard.h"',
            '+#include "components/boring/guards/notification_guard_tab_helper.h"',
            "base::UTF16ToUTF8(notification_data.title)",
            "base::UTF16ToUTF8(notification_data.body)",
            "boring::guards::IsEnabled(profile)",
            "NotificationGuardTabHelper::FromWebContents(",
            "helper->ShouldBlockNotificationPayload(title, body, origin_host)",
            "boring::guards::ClassifyNotificationPayload(title, body, origin_host)",
            "DisplayNotification(",
            "DisplayPersistentNotification(",
        ):
            self.assertIn(needle, plat_cc, needle)
        self.assertEqual(
            plat_cc.count("ShouldBlockBoringNotificationPayload(profile_, origin,"), 2
        )


def _write_container_service_stubs(root: Path) -> None:
    """Write minimal interface-exact Chromium 159 stubs for executing real container_service.cc."""
    files: dict[str, str] = {
        "base/check.h": "#pragma once\n#include <cassert>\n#define CHECK(x) assert(x)\n",
        "base/files/file_path.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace base {
            class FilePath {
             public:
              FilePath() = default;
              explicit FilePath(std::string utf8) : path_(std::move(utf8)) {}
              bool empty() const { return path_.empty(); }
              std::string AsUTF8Unsafe() const { return path_; }
             private:
              std::string path_;
            };
            }  // namespace base
            """
        ),
        "base/functional/callback_forward.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            namespace base {
            template <typename Sig> class OnceCallback;
            using OnceClosure = OnceCallback<void()>;
            }  // namespace base
            """
        ),
        "base/functional/callback.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include <utility>
            #include "base/functional/callback_forward.h"
            namespace base {
            template <typename R, typename... Args>
            class OnceCallback<R(Args...)> {
             public:
              OnceCallback() = default;
              explicit OnceCallback(std::function<R(Args...)> fn) : fn_(std::move(fn)) {}
              explicit operator bool() const { return static_cast<bool>(fn_); }
              R Run(Args... args) && {
                auto fn = std::move(fn_);
                fn_ = nullptr;
                return fn(std::forward<Args>(args)...);
              }
             private:
              std::function<R(Args...)> fn_;
            };
            }  // namespace base
            """
        ),
        "base/functional/callback_helpers.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/functional/callback.h"
            namespace base {
            inline OnceClosure DoNothing() { return OnceClosure([]() {}); }
            }  // namespace base
            """
        ),
        "base/functional/bind.h": textwrap.dedent(
            """\
            #pragma once
            #include <tuple>
            #include <utility>
            #include "base/functional/callback.h"
            namespace base {
            template <typename T>
            T* Unretained(T* ptr) { return ptr; }
            template <typename Fn, typename... Args>
            OnceClosure BindOnce(Fn fn, Args&&... args) {
              auto bound = std::make_tuple(std::forward<Args>(args)...);
              return OnceClosure([fn, bound = std::move(bound)]() mutable {
                std::apply(fn, std::move(bound));
              });
            }
            template <typename Obj, typename... Args>
            OnceClosure BindOnce(void (Obj::*method)(Args...), Obj* obj, Args... args) {
              return OnceClosure([method, obj, args...]() mutable {
                (obj->*method)(std::move(args)...);
              });
            }
            }  // namespace base
            """
        ),
        "base/memory/raw_ptr.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstddef>
            template <typename T>
            class raw_ptr {
             public:
              raw_ptr() = default;
              raw_ptr(std::nullptr_t) : ptr_(nullptr) {}
              raw_ptr(T* p) : ptr_(p) {}
              raw_ptr& operator=(T* p) { ptr_ = p; return *this; }
              raw_ptr& operator=(std::nullptr_t) { ptr_ = nullptr; return *this; }
              T* get() const { return ptr_; }
              T* operator->() const { return ptr_; }
              T& operator*() const { return *ptr_; }
              explicit operator bool() const { return ptr_ != nullptr; }
             private:
              T* ptr_ = nullptr;
            };
            """
        ),
        "base/memory/ptr_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            namespace base {
            template <typename T>
            std::unique_ptr<T> WrapUnique(T* ptr) {
              return std::unique_ptr<T>(ptr);
            }
            }  // namespace base
            """
        ),
        "base/memory/scoped_refptr.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            template <typename T>
            class scoped_refptr {
             public:
              scoped_refptr() = default;
              explicit scoped_refptr(std::shared_ptr<T> p) : ptr_(std::move(p)) {}
              explicit operator bool() const { return static_cast<bool>(ptr_); }
              T* operator->() const { return ptr_.get(); }
              T* get() const { return ptr_.get(); }
             private:
              std::shared_ptr<T> ptr_;
            };
            """
        ),
        "base/supports_user_data.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <memory>
            namespace base {
            class SupportsUserData {
             public:
              class Data {
               public:
                virtual ~Data() = default;
              };
              virtual ~SupportsUserData() = default;
              Data* GetUserData(const void* key) const {
                auto it = data_.find(key);
                return it == data_.end() ? nullptr : it->second.get();
              }
              void SetUserData(const void* key, std::unique_ptr<Data> d) {
                data_[key] = std::move(d);
              }
             private:
              std::map<const void*, std::unique_ptr<Data>> data_;
            };
            }  // namespace base
            """
        ),
        "base/time/time.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            namespace base {
            class Time {
             public:
              Time() = default;
              static Time Now() { return Time(1700000000000LL); }
              static Time Max() { return Time(9999999999999LL); }
              int64_t InMillisecondsSinceUnixEpoch() const { return ms_; }
             private:
              explicit Time(int64_t ms) : ms_(ms) {}
              int64_t ms_ = 0;
            };
            }  // namespace base
            """
        ),
        "base/task/task_traits.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            struct MayBlock {};
            enum class TaskPriority { BEST_EFFORT };
            enum class TaskShutdownBehavior { BLOCK_SHUTDOWN };
            struct TaskTraits {
              TaskTraits(MayBlock, TaskPriority, TaskShutdownBehavior) {}
            };
            }  // namespace base
            """
        ),
        "base/task/sequenced_task_runner.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/functional/callback.h"
            #define FROM_HERE 0
            namespace base {
            class SequencedTaskRunner {
             public:
              bool PostTask(int, OnceClosure task) {
                if (task) std::move(task).Run();
                return true;
              }
            };
            }  // namespace base
            """
        ),
        "base/task/thread_pool/thread_pool_instance.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            class ThreadPoolInstance {
             public:
              static ThreadPoolInstance* Get() {
                static ThreadPoolInstance inst;
                return &inst;
              }
            };
            }  // namespace base
            """
        ),
        "base/task/thread_pool.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "base/memory/scoped_refptr.h"
            #include "base/task/sequenced_task_runner.h"
            #include "base/task/task_traits.h"
            namespace base {
            class ThreadPool {
             public:
              static scoped_refptr<SequencedTaskRunner> CreateSequencedTaskRunner(
                  const TaskTraits&) {
                return scoped_refptr<SequencedTaskRunner>(
                    std::make_shared<SequencedTaskRunner>());
              }
            };
            }  // namespace base
            """
        ),
        "url/gurl.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <string_view>
            class GURL {
             public:
              GURL() = default;
              explicit GURL(std::string spec) : spec_(std::move(spec)) { Parse(); }
              bool is_valid() const { return valid_; }
              bool SchemeIsHTTPOrHTTPS() const {
                return valid_ && (scheme_ == "http" || scheme_ == "https");
              }
              bool has_host() const { return valid_ && !host_.empty(); }
              std::string_view HostNoBracketsPiece() const { return host_; }
              std::string HostNoBrackets() const { return host_; }
             private:
              void Parse() {
                auto pos = spec_.find("://");
                if (pos == std::string::npos || pos == 0) { valid_ = false; return; }
                scheme_ = spec_.substr(0, pos);
                auto start = pos + 3;
                auto end = spec_.find_first_of("/?#", start);
                auto auth = end == std::string::npos ? spec_.substr(start) : spec_.substr(start, end - start);
                auto at = auth.rfind('@');
                if (at != std::string::npos) auth = auth.substr(at + 1);
                auto colon = auth.rfind(':');
                host_ = colon == std::string::npos ? auth : auth.substr(0, colon);
                valid_ = !scheme_.empty();
              }
              std::string spec_, scheme_, host_;
              bool valid_ = false;
            };
            """
        ),
        "third_party/blink/public/common/storage_key/storage_key.h": textwrap.dedent(
            """\
            #pragma once
            namespace blink {
            struct StorageKey {};
            }  // namespace blink
            """
        ),
        "content/public/browser/storage_partition_config.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace content {
            class BrowserContext;
            class StoragePartitionConfig {
             public:
              static StoragePartitionConfig CreateDefault(BrowserContext* ctx);
              static StoragePartitionConfig Create(BrowserContext*,
                                                   std::string domain,
                                                   std::string name,
                                                   bool in_memory) {
                StoragePartitionConfig c;
                c.is_default_ = false;
                c.domain_ = std::move(domain);
                c.name_ = std::move(name);
                c.in_memory_ = in_memory;
                return c;
              }
              bool is_default() const { return is_default_; }
              const std::string& partition_domain() const { return domain_; }
              const std::string& partition_name() const { return name_; }
              bool in_memory() const { return in_memory_; }
             private:
              bool is_default_ = true;
              std::string domain_;
              std::string name_;
              bool in_memory_ = false;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/storage_partition.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include "base/functional/callback.h"
            #include "base/time/time.h"
            #include "third_party/blink/public/common/storage_key/storage_key.h"
            namespace content {
            class StoragePartition {
             public:
              static constexpr uint32_t REMOVE_DATA_MASK_SHADER_CACHE = 1u << 10;
              void ClearData(uint32_t mask,
                             const blink::StorageKey&,
                             base::Time,
                             base::Time,
                             base::OnceClosure cb) {
                last_clear_mask_ = mask;
                ++clear_count_;
                if (cb) std::move(cb).Run();
              }
              uint32_t last_clear_mask_ = 0;
              int clear_count_ = 0;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/browser_context.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/files/file_path.h"
            #include "base/supports_user_data.h"
            #include "content/public/browser/storage_partition.h"
            #include "content/public/browser/storage_partition_config.h"
            namespace content {
            class BrowserContext : public base::SupportsUserData {
             public:
              BrowserContext(std::string path, bool otr)
                  : path_(std::move(path)), otr_(otr) {}
              bool IsOffTheRecord() const { return otr_; }
              base::FilePath GetPath() const { return path_; }
              StoragePartition* GetStoragePartition(
                  const StoragePartitionConfig& cfg,
                  bool /*can_create*/) {
                last_partition_cfg_ = cfg;
                return &partition_;
              }
              base::FilePath path_;
              bool otr_ = false;
              StoragePartition partition_;
              StoragePartitionConfig last_partition_cfg_;
            };
            inline StoragePartitionConfig StoragePartitionConfig::CreateDefault(
                BrowserContext* ctx) {
              StoragePartitionConfig c;
              c.is_default_ = true;
              c.in_memory_ = ctx && ctx->IsOffTheRecord();
              return c;
            }
            }  // namespace content
            """
        ),
        "net/traffic_annotation/network_traffic_annotation.h": textwrap.dedent(
            """\
            #pragma once
            namespace net {
            struct NetworkTrafficAnnotationTag {
              const char* unique_id = "";
            };
            inline NetworkTrafficAnnotationTag DefineNetworkTrafficAnnotation(
                const char* unique_id,
                const char* /*proto*/) {
              return NetworkTrafficAnnotationTag{unique_id};
            }
            }  // namespace net
            """
        ),
        "net/proxy_resolution/proxy_config.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <string_view>
            namespace net {
            struct ProxyBypassRules {
              std::string raw;
              void ParseFromString(const std::string& s) { raw = s; }
            };
            struct ProxyConfig {
              struct ProxyRules {
                std::string rules_str;
                ProxyBypassRules bypass_rules;
                void ParseFromString(std::string_view s) { rules_str = std::string(s); }
              };
              static ProxyConfig CreateDirect() { return ProxyConfig{}; }
              void set_from_system(bool v) { from_system_ = v; }
              void ClearAutomaticSettings() { auto_detect_ = false; }
              ProxyRules& proxy_rules() { return proxy_rules_; }
              const ProxyRules& proxy_rules() const { return proxy_rules_; }
              bool from_system_ = false;
              bool auto_detect_ = false;
              ProxyRules proxy_rules_;
            };
            }  // namespace net
            """
        ),
        "net/proxy_resolution/proxy_config_with_annotation.h": textwrap.dedent(
            """\
            #pragma once
            #include "net/proxy_resolution/proxy_config.h"
            #include "net/traffic_annotation/network_traffic_annotation.h"
            namespace net {
            class ProxyConfigWithAnnotation {
             public:
              ProxyConfigWithAnnotation() = default;
              ProxyConfigWithAnnotation(const ProxyConfig& cfg,
                                        const NetworkTrafficAnnotationTag& tag)
                  : value_(cfg), tag_(tag) {}
              static ProxyConfigWithAnnotation CreateDirect() {
                return ProxyConfigWithAnnotation();
              }
              const ProxyConfig& value() const { return value_; }
              NetworkTrafficAnnotationTag traffic_annotation() const { return tag_; }
             private:
              ProxyConfig value_;
              NetworkTrafficAnnotationTag tag_;
            };
            }  // namespace net
            """
        ),
        "components/prefs/pref_service.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <set>
            #include <string>
            class PrefService {
             public:
              struct Preference {};
              const Preference* FindPreference(const std::string& path) const {
                return bool_prefs_.contains(path) ? &dummy_pref_ : nullptr;
              }
              bool GetBoolean(const std::string& path) const {
                auto it = bool_prefs_.find(path);
                return it == bool_prefs_.end() ? false : it->second;
              }
              bool IsManagedPreference(const std::string& path) const {
                return managed_prefs_.contains(path);
              }
             private:
              Preference dummy_pref_;
              std::map<std::string, bool> bool_prefs_;
              std::set<std::string> managed_prefs_;
            };
            """
        ),
        "components/proxy_config/proxy_config_pref_names.h": textwrap.dedent(
            """\
            #pragma once
            namespace proxy_config::prefs {
            inline constexpr char kProxy[] = "proxy";
            }  // namespace proxy_config::prefs
            """
        ),
        "components/user_prefs/user_prefs.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/supports_user_data.h"
            class PrefService;
            namespace user_prefs {
            class UserPrefs {
             public:
              static bool IsInitialized(base::SupportsUserData*) { return false; }
              static PrefService* Get(base::SupportsUserData*) { return nullptr; }
            };
            }  // namespace user_prefs
            """
        ),
        "mojo/public/cpp/bindings/pending_receiver.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            namespace mojo {
            template <typename T>
            struct PipeState {
              T* impl = nullptr;
              std::shared_ptr<T> owned_sink;
            };
            template <typename T>
            class PendingReceiver {
             public:
              bool is_valid() const { return static_cast<bool>(pipe_); }
              void reset() { pipe_.reset(); }
              std::shared_ptr<PipeState<T>> pipe_;
            };
            }  // namespace mojo
            """
        ),
        "mojo/public/cpp/bindings/pending_remote.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "mojo/public/cpp/bindings/pending_receiver.h"
            namespace mojo {
            template <typename T>
            class PendingRemote {
             public:
              bool is_valid() const { return static_cast<bool>(pipe_); }
              void reset() { pipe_.reset(); }
              PendingReceiver<T> InitWithNewPipeAndPassReceiver() {
                pipe_ = std::make_shared<PipeState<T>>();
                pipe_->owned_sink = std::make_shared<T>();
                pipe_->impl = pipe_->owned_sink.get();
                PendingReceiver<T> r;
                r.pipe_ = pipe_;
                return r;
              }
              std::shared_ptr<PipeState<T>> pipe_;
            };
            }  // namespace mojo
            """
        ),
        "mojo/public/cpp/bindings/receiver.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include <utility>
            #include "base/functional/callback.h"
            #include "mojo/public/cpp/bindings/pending_receiver.h"
            namespace mojo {
            template <typename T>
            class Receiver {
             public:
              explicit Receiver(T* impl) : impl_(impl) {}
              ~Receiver() { reset(); }
              void Bind(PendingReceiver<T> pending) {
                pipe_ = std::move(pending.pipe_);
                if (pipe_) {
                  pipe_->impl = impl_;
                }
              }
              void set_disconnect_handler(base::OnceClosure cb) {
                disconnect_cb_ = std::move(cb);
              }
              void reset() {
                if (pipe_ && pipe_->impl == impl_) {
                  pipe_->impl = nullptr;
                }
                pipe_.reset();
              }
              bool is_bound() const { return static_cast<bool>(pipe_); }
             private:
              T* impl_ = nullptr;
              std::shared_ptr<PipeState<T>> pipe_;
              base::OnceClosure disconnect_cb_;
            };
            }  // namespace mojo
            """
        ),
        "mojo/public/cpp/bindings/remote.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include <utility>
            #include "base/functional/callback.h"
            #include "mojo/public/cpp/bindings/pending_remote.h"
            namespace mojo {
            template <typename T>
            class Remote {
             public:
              Remote() = default;
              void Bind(PendingRemote<T> pending) { pipe_ = std::move(pending.pipe_); }
              void set_disconnect_handler(base::OnceClosure cb) {
                disconnect_cb_ = std::move(cb);
              }
              bool is_bound() const { return static_cast<bool>(pipe_); }
              void reset() { pipe_.reset(); }
              T* operator->() const { return pipe_ ? pipe_->impl : nullptr; }
             private:
              std::shared_ptr<PipeState<T>> pipe_;
              base::OnceClosure disconnect_cb_;
            };
            }  // namespace mojo
            """
        ),
        "services/network/public/mojom/proxy_config_with_annotation.mojom.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/functional/callback.h"
            #include "net/proxy_resolution/proxy_config_with_annotation.h"
            namespace network::mojom {
            class ProxyConfigClient {
             public:
              using FlushProxyConfigCallback = base::OnceClosure;
              virtual ~ProxyConfigClient() = default;
              virtual void OnProxyConfigUpdated(
                  const net::ProxyConfigWithAnnotation& /*proxy_config*/) {}
              virtual void FlushProxyConfig(FlushProxyConfigCallback callback) {
                if (callback) std::move(callback).Run();
              }
            };
            class ProxyConfigPollerClient {
             public:
              virtual ~ProxyConfigPollerClient() = default;
            };
            }  // namespace network::mojom
            """
        ),
        "services/network/public/mojom/network_context.mojom-forward.h": textwrap.dedent(
            """\
            #pragma once
            namespace network::mojom {
            struct NetworkContextParams;
            }  // namespace network::mojom
            """
        ),
        "services/network/public/mojom/network_context.mojom.h": textwrap.dedent(
            """\
            #pragma once
            #include <optional>
            #include "mojo/public/cpp/bindings/pending_remote.h"
            #include "net/proxy_resolution/proxy_config_with_annotation.h"
            #include "services/network/public/mojom/proxy_config_with_annotation.mojom.h"
            namespace network::mojom {
            struct NetworkContextParams {
              std::optional<net::ProxyConfigWithAnnotation> initial_proxy_config;
              mojo::PendingReceiver<ProxyConfigClient> proxy_config_client_receiver;
              mojo::PendingRemote<ProxyConfigPollerClient> proxy_config_poller_client;
            };
            }  // namespace network::mojom
            """
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class Wave13AContainerServiceProbeTest(unittest.TestCase):
    def test_container_service_hot_path_cache_and_otr_invariants(self) -> None:
        with make_temp_dir("w13a-svc-probe-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_container_service_stubs(stub_inc)
            probe_cc = root / "service_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <filesystem>
                    #include <fstream>
                    #include <iostream>
                    #include <string>

                    #include "base/functional/callback_helpers.h"
                    #include "components/boring/containers/container_partition_router.h"
                    #include "components/boring/containers/container_service.h"
                    #include "components/boring/containers/container_store.h"
                    #include "content/public/browser/browser_context.h"
                    #include "url/gurl.h"

                    using namespace boring::containers;

                    int main(int argc, char** argv) {
                      assert(argc == 3);
                      const std::string reg_dir = argv[1];
                      const std::string corrupt_dir = argv[2];

                      // 1. Seed persisted boring_containers.json in reg_dir with bank.example -> banking.
                      {
                        ContainerModel seed = ContainerModel::CreateWithDefaultPresets(1000);
                        assert(seed.SetSiteRule("bank.example", "banking", true, 1001) ==
                               ContainerStatus::kOk);
                        assert(SaveContainerStoreFile(ProfileStorePathUtf8(reg_dir), seed, true) ==
                               StoreIoStatus::kOk);
                      }

                      // 2. Attach ContainerService to regular BrowserContext; delete file on disk to
                      //    prove subsequent hot-path resolutions perform ZERO disk I/O.
                      content::BrowserContext reg_ctx(reg_dir, /*otr=*/false);
                      ContainerService* reg_svc = ContainerService::GetForBrowserContext(&reg_ctx);
                      assert(reg_svc != nullptr);
                      assert(!reg_svc->is_off_the_record());
                      assert(ContainerService::GetForBrowserContext(&reg_ctx) == reg_svc);

                      std::filesystem::remove(ProfileStorePathUtf8(reg_dir));
                      assert(!std::filesystem::exists(ProfileStorePathUtf8(reg_dir)));

                      const auto bank_cfg = reg_svc->ResolvePartitionConfigForSite(
                          &reg_ctx, GURL("https://portal.bank.example/accounts"));
                      assert(!bank_cfg.is_default());
                      assert(bank_cfg.partition_domain() == kContainerPartitionDomain);
                      assert(bank_cfg.partition_name() == "banking");
                      assert(!bank_cfg.in_memory());
                      assert(ContainerService::ContainerIdForStoragePartitionConfig(bank_cfg) ==
                             "banking");

                      // Non-HTTP(S) schemes must NEVER be hijacked.
                      for (const char* non_http : {
                               "chrome://settings",
                               "chrome-extension://abcdefghijklmnopabcdefghijklmnop/bg.html",
                               "isolated-app://abc123/",
                               "about:blank",
                               "file:///C:/bank.example",
                           }) {
                        const auto cfg =
                            reg_svc->ResolvePartitionConfigForSite(&reg_ctx, GURL(non_http));
                        assert(cfg.is_default());
                        assert(ContainerService::ContainerIdForStoragePartitionConfig(cfg) ==
                               kDefaultContainerId);
                      }

                      // 3. Regular SetSiteRule persists atomically to disk and immediately updates cache.
                      assert(reg_svc->SetSiteRule("shop.example", "shopping", true));
                      assert(std::filesystem::exists(ProfileStorePathUtf8(reg_dir)));
                      const auto shop_cfg = reg_svc->ResolvePartitionConfigForSite(
                          &reg_ctx, GURL("https://shop.example/cart"));
                      assert(!shop_cfg.is_default());
                      assert(shop_cfg.partition_name() == "shopping");
                      assert(!shop_cfg.in_memory());

                      // 4. OTR BrowserContext: read-only snapshot, forces in_memory=true, refuses mutations
                      //    and NEVER writes boring_containers.json.
                      content::BrowserContext otr_ctx(reg_dir, /*otr=*/true);
                      ContainerService* otr_svc = ContainerService::GetForBrowserContext(&otr_ctx);
                      assert(otr_svc != nullptr);
                      assert(otr_svc->is_off_the_record());
                      assert(!otr_svc->can_safely_overwrite());

                      const auto otr_shop = otr_svc->ResolvePartitionConfigForSite(
                          &otr_ctx, GURL("https://shop.example/cart"));
                      assert(!otr_shop.is_default());
                      assert(otr_shop.partition_name() == "shopping");
                      assert(otr_shop.in_memory());

                      const auto otr_explicit =
                          otr_svc->BuildPartitionConfigForContainer(&otr_ctx, "work");
                      assert(!otr_explicit.is_default());
                      assert(otr_explicit.partition_name() == "work");
                      assert(otr_explicit.in_memory());

                      const auto otr_default =
                          otr_svc->BuildPartitionConfigForContainer(&otr_ctx, "default");
                      assert(otr_default.is_default());

                      // Remove disk file and prove OTR SetSiteRule/RemoveSiteRule cannot mutate or write.
                      std::filesystem::remove(ProfileStorePathUtf8(reg_dir));
                      assert(!otr_svc->SetSiteRule("work.example", "work", true));
                      assert(!otr_svc->RemoveSiteRule("shop.example"));
                      assert(!std::filesystem::exists(ProfileStorePathUtf8(reg_dir)));

                      // 5. OTR loading a corrupt store file MUST NOT write `.corrupt.bak`!
                      const std::string corrupt_path = ProfileStorePathUtf8(corrupt_dir);
                      {
                        std::ofstream out(corrupt_path, std::ios::binary);
                        out << "{corrupt json";
                      }
                      content::BrowserContext corrupt_otr(corrupt_dir, /*otr=*/true);
                      ContainerService* corrupt_svc =
                          ContainerService::GetForBrowserContext(&corrupt_otr);
                      assert(corrupt_svc != nullptr);
                      assert(!std::filesystem::exists(corrupt_path + ".corrupt.bak"));

                      // 6. ClearContainerData refuses default and clears isolated partitions.
                      assert(!reg_svc->ClearContainerData(&reg_ctx, "default", base::DoNothing()));
                      assert(reg_ctx.partition_.clear_count_ == 0);
                      assert(reg_svc->ClearContainerData(&reg_ctx, "banking", base::DoNothing()));
                      assert(reg_ctx.partition_.clear_count_ == 1);
                      assert(reg_ctx.last_partition_cfg_.partition_name() == "banking");

                      std::cout << "CONTAINER_SERVICE_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w13a_container_service_probe",
                [probe_cc, SERVICE_CC, ROUTER_CC, PROXY_CC, MODEL_CC, STORE_CC],
                include_dirs=[stub_inc, CORE],
            )
            reg_dir = root / "profile_reg"
            corrupt_dir = root / "profile_corrupt"
            reg_dir.mkdir()
            corrupt_dir.mkdir()
            done = subprocess.run(
                [exe, str(reg_dir), str(corrupt_dir)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"container_service probe failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
            )
            self.assertIn("CONTAINER_SERVICE_PROBE_OK", done.stdout)


class Wave13AClangClSyntaxTest(unittest.TestCase):
    def test_chromium_159_clang_cl_syntax_check(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja not found in {CHROMIUM_159_OUT}")
        gen_include = find_chromium_159_gen_dir()
        if (
            gen_include is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers not present")

        targets = (
            (
                SERVICE_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                BADGE_CC,
                "obj/chrome/browser/ui/views/location_bar/impl/boring_passport_chip.obj",
            ),
            (
                MENU_CC,
                "obj/chrome/browser/ui/views/location_bar/impl/boring_passport_chip.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if gen_include is not None:
                    cmd = [
                        f"-I{gen_include.as_posix()}"
                        if a in ("-Igen", "/Igen")
                        else (
                            f"-I{(gen_include / a[6:]).as_posix()}"
                            if a.startswith(("-Igen/", "/Igen/"))
                            else a
                        )
                        for a in cmd
                    ]
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wno-missing-field-initializers",
                        "/clang:-Wexit-time-destructors",
                        "/clang:-Werror",
                    ]
                )
                done = subprocess.run(
                    cmd,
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
