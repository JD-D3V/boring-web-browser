#!/usr/bin/env python3
"""Offline unit, compiled C++20 runtime probes, ADMX parity, patch budget, and
Chromium 159 clang-cl /Zs /WX verification for Wave 19B:
  1. delta_patch live updater wiring in browser_updater.{h,cc} +
     BoringUpdatesEnabled managed GPO enforcement.
  2. ContainerService live forwarding ContainerProxyBridge (including default
     kInherit containers & live OS/VPN proxy updates), Enterprise Proxy GPO
     enforcement (proxy_config::prefs::kProxy + BoringContainerProxyAllowed),
     and off-UI-thread deferred corrupt-store quarantine.
  3. TranslateRuntimeBinder / SpellcheckPackInstaller Profile-teardown UAF
     elimination (ProfileObserver::OnProfileWillBeDestroyed, zero
     base::Unretained(prefs)) + NoDestructor catalog cache in
     boring_translate_bubble.cc.
  4. SelfHostSyncClient <-> FolderSyncService boring-sync-state.json
     serialization onto FolderSyncService::io_task_runner() (with dedicated
     MayBlock SequencedTaskRunner fallback) + in-memory engine refresh after
     external pull merge.

100% offline: never mutates E:\\ung-159-112, never launches browser windows,
and never makes external network calls.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave19_critical_runtime_fixes.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
PATCHES_DIR = CORE / "patches"
PATCHES_159 = PATCHES_DIR / "159"

UPDATER_H = BORING / "update" / "browser_updater.h"
UPDATER_CC = BORING / "update" / "browser_updater.cc"
UPDATE_GN = BORING / "update" / "BUILD.gn"
DELTA_CC = BORING / "update" / "delta_patch.cc"
POLICY_UPDATE_CC = BORING / "update" / "update_policy.cc"

CONTAINERS_DIR = BORING / "containers"
SERVICE_H = CONTAINERS_DIR / "container_service.h"
SERVICE_CC = CONTAINERS_DIR / "container_service.cc"
STORE_H = CONTAINERS_DIR / "container_store.h"
STORE_CC = CONTAINERS_DIR / "container_store.cc"
ROUTER_CC = CONTAINERS_DIR / "container_partition_router.cc"
PROXY_CC = CONTAINERS_DIR / "container_proxy.cc"
MODEL_CC = CONTAINERS_DIR / "container_model.cc"
CONTAINERS_GN = CONTAINERS_DIR / "BUILD.gn"

CORE_PREFS_H = BORING / "core" / "boring_prefs.h"
CORE_PREFS_CC = BORING / "core" / "boring_prefs.cc"
POLICY_MAP_H = BORING / "policy" / "policy_mapping.h"
POLICY_MAP_CC = BORING / "policy" / "policy_mapping.cc"
POLICY_STORE_H = BORING / "policy" / "boring_policy_pref_store.h"
POLICY_STORE_CC = BORING / "policy" / "boring_policy_pref_store.cc"
ADMX_PATH = REPO / "packaging" / "enterprise" / "boring-browser.admx"
ADML_PATH = REPO / "packaging" / "enterprise" / "en-US" / "boring-browser.adml"
CLIENT_PATCH = PATCHES_159 / "chrome-browser-client.patch"

TRANSLATE_DIR = BORING / "translate"
WORKER_HOST_H = TRANSLATE_DIR / "bergamot_worker_host.h"
WORKER_HOST_CC = TRANSLATE_DIR / "bergamot_worker_host.cc"
SPELLCHECK_H = TRANSLATE_DIR / "spellcheck_pack_installer.h"
SPELLCHECK_CC = TRANSLATE_DIR / "spellcheck_pack_installer.cc"
TRANSLATE_GN = TRANSLATE_DIR / "BUILD.gn"
TRANSLATE_BUBBLE_CC = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "ui"
    / "views"
    / "boring"
    / "boring_translate_bubble.cc"
)

SYNC_H = BORING / "sync" / "self_host_sync_client.h"
SYNC_CC = BORING / "sync" / "self_host_sync_client.cc"
FOLDER_SYNC_H = BORING / "folder_copy" / "folder_sync_service.h"
FOLDER_SYNC_CC = BORING / "folder_copy" / "folder_sync_service.cc"
FOLDER_CRYPTO_CC = BORING / "folder_copy" / "folder_sync_crypto.cc"
FOLDER_MERGE_CC = BORING / "folder_copy" / "folder_sync_merge.cc"

OWNED_FILES = (
    UPDATER_H,
    UPDATER_CC,
    UPDATE_GN,
    SERVICE_H,
    SERVICE_CC,
    STORE_H,
    STORE_CC,
    CONTAINERS_GN,
    CORE_PREFS_H,
    POLICY_MAP_H,
    POLICY_MAP_CC,
    POLICY_STORE_H,
    POLICY_STORE_CC,
    ADMX_PATH,
    ADML_PATH,
    CLIENT_PATCH,
    WORKER_HOST_H,
    WORKER_HOST_CC,
    SPELLCHECK_H,
    SPELLCHECK_CC,
    TRANSLATE_GN,
    TRANSLATE_BUBBLE_CC,
    SYNC_H,
    SYNC_CC,
    FOLDER_SYNC_H,
    FOLDER_SYNC_CC,
)

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_PRISTINE = Path(r"E:\ung-159-112\.pristine")
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import validate_admx  # noqa: E402

EM_DASH_RE = re.compile(
    "(?:"
    + "\u2014"
    + "|"
    + "&"
    + "mdash;"
    + "|"
    + "&#"
    + "8212;"
    + "|"
    + "&#x"
    + "2014;)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior\b", re.IGNORECASE)
HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def make_temp_dir(prefix: str = "w19b-") -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def extract_cpp_function(source: str, signature_prefix: str) -> str:
    start = source.index(signature_prefix)
    brace_open = source.index("{", start)
    depth = 0
    for idx in range(brace_open, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : idx + 1]
    raise AssertionError(f"Unclosed brace for {signature_prefix}")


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


def compile_with_chromium_159(
    src: Path, like_obj: str
) -> subprocess.CompletedProcess[str]:
    if not (CHROMIUM_159_OUT / "build.ninja").is_file():
        raise unittest.SkipTest("Read-only Chromium 159 build tree not present")
    if not CHROMIUM_159_CLANG_CL.is_file():
        raise unittest.SkipTest("Chromium 159 clang-cl.exe not present")

    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)

    if CHROMIUM_159_FALLBACK_GEN.is_dir():
        chained: list[str] = []
        for a in cmd:
            chained.append(a)
            if a in ("-Igen", "/Igen"):
                chained.append(f"-I{CHROMIUM_159_FALLBACK_GEN.as_posix()}")
            elif a.startswith(("-Igen/", "/Igen/")):
                chained.append(f"-I{(CHROMIUM_159_FALLBACK_GEN / a[6:]).as_posix()}")
        cmd = chained

    cmd.insert(1, f"-I{(CORE / 'chromium_src').resolve().as_posix()}")
    cmd.insert(2, f"-I{CORE.resolve().as_posix()}")
    cmd.extend(["/Zs", "/WX"])
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )


class Wave19BHygieneAdmxAndPatchBudgetTest(unittest.TestCase):
    def test_hygiene_lf_patch_budget_connections_and_admx_parity(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM: {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                self.assertIsNone(
                    FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                )
                if path.suffix == ".patch":
                    self.assertNotIn(b"\r", raw, f"CR byte in {path}")
                    hunk_count = verify_hunk_counts(text, path.name)
                    # Wave 22A folded chrome-browser-receiver-bindings.patch (3 hunks)
                    # into chrome-browser-client.patch (8 + 3 = 11 hunks total).
                    self.assertEqual(hunk_count, 11, "Zero new hunks allowed")

        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )

        admx_res = validate_admx.validate_all()
        self.assertTrue(admx_res["ok"], admx_res["errors"])
        self.assertEqual(len(admx_res["boring_policies"]), 15)
        self.assertIn("BoringContainerProxyAllowed", admx_res["boring_policies"])
        self.assertIn("BoringUpdatesEnabled", admx_res["boring_policies"])

        self.assertEqual(check_connections.check(CORE), [])

        if CHROMIUM_159_GN.is_file():
            for gn_path in (UPDATE_GN, CONTAINERS_GN, TRANSLATE_GN):
                with self.subTest(gn=gn_path.relative_to(CORE).as_posix()):
                    norm = gn_path.read_bytes().replace(b"\r\n", b"\n")
                    res = subprocess.run(
                        [str(CHROMIUM_159_GN), "format", "--stdin"],
                        input=norm,
                        capture_output=True,
                        timeout=30,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8"))
                    self.assertEqual(res.stdout, norm, f"{gn_path} needs gn format")


class Wave19BFix1DeltaPatchLiveWiringAndUpdatesGpoTest(unittest.TestCase):
    def test_browser_updater_wires_delta_patch_and_updates_gpo(self) -> None:
        h_text = UPDATER_H.read_text(encoding="utf-8")
        cc_text = UPDATER_CC.read_text(encoding="utf-8")

        self.assertIn('#include "components/boring/update/delta_patch.h"', cc_text)
        self.assertIn(
            '#include "components/boring/policy/boring_policy_pref_store.h"', cc_text
        )
        self.assertNotIn("https://github.com", cc_text)

        for sym in (
            "struct StagedDeltaUpdate",
            "static StagedDeltaUpdate GetStagedDeltaUpdate();",
            "static bool IsDisabledByPolicy();",
            "static base::FilePath ResolveCachedBaseInstallerPath(",
            "static base::FilePath ResolveStagedInstallerPath(",
        ):
            self.assertIn(sym, h_text, sym)

        preflight_body = extract_cpp_function(cc_text, "void OnPreflightComplete(")
        self.assertIn("BrowserUpdater::SelectDeltaOfferForVersion(", preflight_body)
        self.assertIn("BrowserUpdater::ResolveCachedBaseInstallerPath(", preflight_body)
        self.assertIn("base::ThreadPool::PostTaskAndReplyWithResult(", preflight_body)
        self.assertIn("CheckCachedBaseInstallerOnWorker", preflight_body)
        # Never perform blocking disk existence checks directly on UI thread.
        self.assertNotIn("base::PathExists(", preflight_body)
        self.assertIn("IsUpdatesDisabledByPolicy()", preflight_body)

        checked_body = extract_cpp_function(cc_text, "void OnBaseInstallerChecked(")
        self.assertIn("update::ValidateDeltaOffer(", checked_body)
        self.assertIn("kMaxDeltaCompressedBytes", checked_body)
        self.assertIn("SetOnRedirectCallback(", checked_body)
        self.assertIn("DownloadToFile(", checked_body)
        self.assertIn("FallbackToWinSparkleFullUpdate(", checked_body)

        downloaded_body = extract_cpp_function(cc_text, "void OnDeltaDownloaded(")
        self.assertIn("updater.delta_loader.reset();", downloaded_body)
        self.assertIn("updater.delta_url_loader_factory.reset();", downloaded_body)
        self.assertIn("ApplyVerifiedDeltaOnWorker", downloaded_body)
        self.assertIn("ScheduleTempFileCleanup(", downloaded_body)
        self.assertIn("FallbackToWinSparkleFullUpdate(", downloaded_body)

        worker_body = extract_cpp_function(
            cc_text, "update::DeltaApplyResult ApplyVerifiedDeltaOnWorker("
        )
        self.assertIn("update::ApplyVerifiedDelta(req)", worker_body)
        self.assertIn("base::DeleteFile(input.delta_part_path)", worker_body)
        self.assertIn("base::DeleteFile(input.staged_output_path)", worker_body)

        cleanup_body = extract_cpp_function(cc_text, "void RegisterLoaderCleanupOnce(")
        self.assertIn("u.delta_loader.reset();", cleanup_body)
        self.assertIn("u.delta_url_loader_factory.reset();", cleanup_body)

        for fn_sig in (
            "void StartPreflight(",
            "void Configure(",
            "void Start(",
            "void BrowserUpdater::AttachBrowserContext(",
            "BrowserUpdater::State BrowserUpdater::GetState(",
            "bool BrowserUpdater::IsAutomatic(",
            "void BrowserUpdater::SetAutomatic(",
            "void BrowserUpdater::CheckNow(",
            "void BrowserUpdater::CheckNowForContext(",
        ):
            self.assertIn(
                "IsUpdatesDisabledByPolicy()",
                extract_cpp_function(cc_text, fn_sig),
                f"Missing GPO check in {fn_sig}",
            )

    def test_cpp20_policy_mapping_covers_updates_and_container_proxy_gpo(self) -> None:
        with make_temp_dir("w19b-pol-") as tmp:
            probe_cc = Path(tmp) / "w19b_policy_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <iostream>
                    #include <vector>

                    #include "components/boring/policy/policy_mapping.h"

                    using namespace boring::policy;

                    int main() {
                      auto specs = GetBoringPolicySpecs();
                      assert(specs.size() == 15u);

                      const BoringPolicySpec* cproxy =
                          FindBoringPolicyByName(kPolicyNameContainerProxyAllowed);
                      assert(cproxy != nullptr);
                      assert(cproxy->pref_path == "boring.containers.proxy_allowed");
                      assert(cproxy->type == PolicyValueType::kBoolean);
                      assert(cproxy->scope == PolicyScope::kProfile);
                      assert(cproxy->min_value == 0 && cproxy->max_value == 1);

                      const BoringPolicySpec* upd =
                          FindBoringPolicyByName(kPolicyNameUpdatesEnabled);
                      assert(upd != nullptr);
                      assert(upd->pref_path == "boring.updates.enabled");
                      assert(upd->type == PolicyValueType::kBoolean);
                      assert(upd->scope == PolicyScope::kLocalState);
                      assert(upd->min_value == 0 && upd->max_value == 1);

                      // HKLM=0 overrides HKCU=1 for both new policies; invalid DWORD rejected.
                      std::vector<RawRegistryDwordEntry> hklm = {
                          {"BoringContainerProxyAllowed", 0u, true},
                          {"BoringUpdatesEnabled", 0u, true},
                      };
                      std::vector<RawRegistryDwordEntry> hkcu = {
                          {"BoringContainerProxyAllowed", 1u, true},
                          {"BoringUpdatesEnabled", 1u, true},
                      };
                      auto merged = MergeMachineAndUserPolicies(hklm, hkcu);
                      assert(merged.size() == 2u);
                      for (const auto& entry : merged) {
                        assert(entry.bool_value == false);
                        assert(entry.from_machine == true);
                      }
                      assert(!ValidatePolicyDword(*cproxy, 2u, true).has_value());
                      assert(!ValidatePolicyDword(*upd, 2u, true).has_value());

                      std::cout << "W19B_POLICY_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w19b_policy_probe",
                [probe_cc, POLICY_MAP_CC],
                include_dirs=[CORE],
            )
            done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W19B_POLICY_PROBE_OK", done.stdout)


def _write_container_service_w19_stubs(root: Path) -> None:
    """Chromium 159 interface-exact stubs with a controllable deferred
    SequencedTaskRunner queue so tests prove off-UI-thread quarantine, live
    forwarding ContainerProxyBridge, and Enterprise Proxy GPO enforcement."""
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
        "base/memory/ptr_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            namespace base {
            template <typename T>
            std::unique_ptr<T> WrapUnique(T* ptr) { return std::unique_ptr<T>(ptr); }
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
            #include <deque>
            #include "base/functional/callback.h"
            #define FROM_HERE 0
            namespace base {
            class SequencedTaskRunner {
             public:
              static inline bool defer_tasks = false;
              static inline std::deque<OnceClosure> pending_tasks;
              bool PostTask(int, OnceClosure task) {
                if (defer_tasks) {
                  pending_tasks.push_back(std::move(task));
                } else if (task) {
                  std::move(task).Run();
                }
                return true;
              }
              static size_t FlushAll() {
                size_t ran = 0;
                while (!pending_tasks.empty()) {
                  OnceClosure t = std::move(pending_tasks.front());
                  pending_tasks.pop_front();
                  if (t) std::move(t).Run();
                  ++ran;
                }
                return ran;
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
              explicit GURL(std::string spec) : spec_(std::move(spec)) {}
              bool is_valid() const { return !spec_.empty(); }
              bool SchemeIsHTTPOrHTTPS() const {
                return spec_.starts_with("http://") || spec_.starts_with("https://");
              }
              bool has_host() const { return !spec_.empty(); }
              std::string_view HostNoBracketsPiece() const { return spec_; }
             private:
              std::string spec_;
            };
            """
        ),
        "third_party/blink/public/common/storage_key/storage_key.h": (
            "#pragma once\nnamespace blink { struct StorageKey {}; }\n"
        ),
        "content/public/browser/storage_partition_config.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace content {
            class BrowserContext;
            class StoragePartitionConfig {
             public:
              static StoragePartitionConfig CreateDefault(BrowserContext*) { return {}; }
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
              void ClearData(uint32_t, const blink::StorageKey&, base::Time,
                             base::Time, base::OnceClosure cb) {
                if (cb) std::move(cb).Run();
              }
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
              StoragePartition* GetStoragePartition(const StoragePartitionConfig&, bool) {
                return &partition_;
              }
              base::FilePath path_;
              bool otr_ = false;
              StoragePartition partition_;
            };
            }  // namespace content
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
              void SetBooleanPref(const std::string& path, bool value) {
                bool_prefs_[path] = value;
              }
              void SetManagedPref(const std::string& path, bool managed) {
                if (managed) managed_prefs_.insert(path);
                else managed_prefs_.erase(path);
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
            #include <map>
            #include "base/supports_user_data.h"
            class PrefService;
            namespace user_prefs {
            class UserPrefs {
             public:
              static inline std::map<base::SupportsUserData*, PrefService*> attached;
              static void Set(base::SupportsUserData* ctx, PrefService* prefs) {
                attached[ctx] = prefs;
              }
              static bool IsInitialized(base::SupportsUserData* ctx) {
                return attached.contains(ctx) && attached[ctx] != nullptr;
              }
              static PrefService* Get(base::SupportsUserData* ctx) {
                auto it = attached.find(ctx);
                return it == attached.end() ? nullptr : it->second;
              }
            };
            }  // namespace user_prefs
            """
        ),
        "net/traffic_annotation/network_traffic_annotation.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace net {
            struct NetworkTrafficAnnotationTag {
              std::string unique_id;
            };
            inline NetworkTrafficAnnotationTag DefineNetworkTrafficAnnotation(
                const char* unique_id, const char*) {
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
              static ProxyConfig CreateDirect() {
                ProxyConfig c;
                c.is_direct_ = true;
                return c;
              }
              void set_from_system(bool v) { from_system_ = v; }
              void ClearAutomaticSettings() { auto_detect_ = false; }
              ProxyRules& proxy_rules() { return proxy_rules_; }
              const ProxyRules& proxy_rules() const { return proxy_rules_; }
              bool is_direct_ = false;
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
              ProxyConfigWithAnnotation() : value_(ProxyConfig::CreateDirect()) {}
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
              std::shared_ptr<T> sink() const { return pipe_ ? pipe_->owned_sink : nullptr; }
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
              T* operator->() const { return pipe_ ? pipe_->impl : nullptr; }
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
                if (pipe_) pipe_->impl = impl_;
              }
              void set_disconnect_handler(base::OnceClosure cb) {
                disconnect_cb_ = std::move(cb);
              }
              void reset() {
                if (pipe_ && pipe_->impl == impl_) pipe_->impl = nullptr;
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
            #include <vector>
            #include "base/functional/callback.h"
            #include "net/proxy_resolution/proxy_config_with_annotation.h"
            namespace network::mojom {
            class ProxyConfigClient {
             public:
              using FlushProxyConfigCallback = base::OnceClosure;
              virtual ~ProxyConfigClient() = default;
              virtual void OnProxyConfigUpdated(
                  const net::ProxyConfigWithAnnotation& proxy_config) {
                updates_.push_back(proxy_config);
              }
              virtual void FlushProxyConfig(FlushProxyConfigCallback callback) {
                ++flush_count_;
                if (callback) std::move(callback).Run();
              }
              std::vector<net::ProxyConfigWithAnnotation> updates_;
              int flush_count_ = 0;
            };
            class ProxyConfigPollerClient {
             public:
              virtual ~ProxyConfigPollerClient() = default;
            };
            }  // namespace network::mojom
            """
        ),
        "services/network/public/mojom/network_context.mojom-forward.h": (
            "#pragma once\nnamespace network::mojom { struct NetworkContextParams; }\n"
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


class Wave19BFix2ContainerProxyBridgeGpoAndAsyncQuarantineTest(unittest.TestCase):
    def test_cpp20_forwarding_bridge_enterprise_gpo_and_deferred_quarantine(
        self,
    ) -> None:
        with make_temp_dir("w19b-proxy-probe-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_container_service_w19_stubs(stub_inc)
            probe_cc = root / "w19b_container_proxy_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <filesystem>
                    #include <fstream>
                    #include <iostream>
                    #include <string>

                    #include "base/files/file_path.h"
                    #include "base/task/sequenced_task_runner.h"
                    #include "components/boring/containers/container_proxy.h"
                    #include "components/boring/containers/container_service.h"
                    #include "components/boring/containers/container_store.h"
                    #include "components/boring/core/boring_prefs.h"
                    #include "components/prefs/pref_service.h"
                    #include "components/proxy_config/proxy_config_pref_names.h"
                    #include "components/user_prefs/user_prefs.h"
                    #include "content/public/browser/browser_context.h"
                    #include "services/network/public/mojom/network_context.mojom.h"

                    using namespace boring::containers;

                    net::ProxyConfigWithAnnotation MakeNamedProxy(const char* rule,
                                                                  const char* tag) {
                      net::ProxyConfig cfg;
                      cfg.proxy_rules().ParseFromString(rule);
                      return net::ProxyConfigWithAnnotation(
                          cfg, net::DefineNetworkTrafficAnnotation(tag, ""));
                    }

                    int main(int argc, char** argv) {
                      assert(argc == 2);
                      const std::filesystem::path base_dir(argv[1]);

                      // --- Test A: Off-UI-thread deferred quarantine in ContainerService() ---
                      const std::filesystem::path corrupt_profile = base_dir / "corrupt_profile";
                      std::filesystem::create_directories(corrupt_profile);
                      const std::string corrupt_store =
                          ProfileStorePathUtf8(corrupt_profile.string());
                      // Partial-corrupt JSON (valid work container + bad proxy field) triggers
                      // kRecoveredPartial quarantine while preserving the "work" container.
                      const std::string corrupt_payload =
                          "{\\"schema_version\\":2,\\"containers\\":["
                          "{\\"id\\":\\"default\\",\\"name\\":\\"Personal\\",\\"icon_id\\":\\"home\\","
                          "\\"accent_id\\":\\"indigo\\",\\"is_default\\":true},"
                          "{\\"id\\":\\"work\\",\\"name\\":\\"Work\\",\\"icon_id\\":\\"briefcase\\","
                          "\\"accent_id\\":\\"teal\\",\\"is_default\\":false,"
                          "\\"proxy\\":{\\"mode\\":\\"fixed_server\\",\\"password\\":\\"bad\\"}}"
                          "],\\"site_rules\\":[]}";
                      {
                        std::ofstream out(corrupt_store, std::ios::binary);
                        out << corrupt_payload;
                      }
                      const std::string backup_file = corrupt_store + ".corrupt.bak";

                      base::SequencedTaskRunner::defer_tasks = true;
                      content::BrowserContext corrupt_ctx(corrupt_profile.string(), /*otr=*/false);
                      ContainerService* corrupt_svc =
                          ContainerService::GetForBrowserContext(&corrupt_ctx);
                      assert(corrupt_svc != nullptr);
                      // MUST NOT have copied synchronously on UI thread during ctor!
                      assert(!std::filesystem::exists(backup_file));
                      assert(base::SequencedTaskRunner::pending_tasks.size() == 1u);

                      // Pre-load write is buffered until async load + quarantine finishes on
                      // io_task_runner_, so quarantine ALWAYS runs FIRST and no unmerged write
                      // can race or overwrite disk before load completes!
                      assert(corrupt_svc->SetSiteRule("example.com", "work", true));
                      assert(base::SequencedTaskRunner::pending_tasks.size() == 1u);
                      assert(!std::filesystem::exists(backup_file));

                      assert(base::SequencedTaskRunner::FlushAll() == 2u);
                      assert(std::filesystem::exists(backup_file));
                      {
                        std::ifstream in(backup_file, std::ios::binary);
                        std::string saved((std::istreambuf_iterator<char>(in)),
                                          std::istreambuf_iterator<char>());
                        assert(saved == corrupt_payload);
                      }
                      base::SequencedTaskRunner::defer_tasks = false;

                      // --- Test B: Live kInherit -> kFixedServer -> kInherit + OS/VPN forwarding ---
                      const std::filesystem::path live_profile = base_dir / "live_profile";
                      std::filesystem::create_directories(live_profile);
                      content::BrowserContext ctx(live_profile.string(), /*otr=*/false);
                      PrefService prefs;
                      prefs.SetBooleanPref(boring::prefs::kBoringContainerProxyAllowed, true);
                      user_prefs::UserPrefs::Set(&ctx, &prefs);
                      ContainerService* svc = ContainerService::GetForBrowserContext(&ctx);
                      assert(svc != nullptr);

                      const base::FilePath work_path(
                          "Storage\\\\ext\\\\boring_container\\\\" +
                          ComputeContainerPartitionPathHex("work"));

                      // Start in default kInherit with initial_proxy_config = std::nullopt
                      // (exactly matching Windows default OS proxy CONFIG_PENDING!).
                      mojo::PendingRemote<network::mojom::ProxyConfigClient> os_monitor;
                      mojo::PendingRemote<network::mojom::ProxyConfigPollerClient> poller;
                      (void)poller.InitWithNewPipeAndPassReceiver();
                      network::mojom::NetworkContextParams params;
                      params.proxy_config_client_receiver =
                          os_monitor.InitWithNewPipeAndPassReceiver();
                      params.proxy_config_poller_client = std::move(poller);

                      assert(!svc->MaybeApplyContainerProxyToNetworkContextParams(
                          work_path, &params, &prefs));
                      assert(svc->ActiveProxyClientCount("work") == 1u);
                      assert(params.proxy_config_poller_client.is_valid());
                      assert(!params.initial_proxy_config.has_value());
                      auto downstream = params.proxy_config_client_receiver.sink();

                      // 1. OS proxy arrives asynchronously from ProxyConfigMonitor -> forwarded live!
                      os_monitor->OnProxyConfigUpdated(
                          MakeNamedProxy("http://10.0.0.1:8080", "os_init"));
                      assert(downstream->updates_.size() == 1u);
                      assert(downstream->updates_.back().value().proxy_rules().rules_str ==
                             "http://10.0.0.1:8080");

                      // 2. FlushProxyConfig forwards cleanly.
                      bool flushed = false;
                      os_monitor->FlushProxyConfig(
                          base::OnceClosure([&flushed]() { flushed = true; }));
                      assert(flushed && downstream->flush_count_ == 1);

                      // 3. Switch already-open kInherit container to SOCKS5 live!
                      auto s5 = ParseContainerProxySpec("socks5://127.0.0.1:1080");
                      assert(s5.ok());
                      assert(svc->SetContainerProxy("work", s5.config));
                      assert(downstream->updates_.size() == 2u);
                      assert(downstream->updates_.back().value().proxy_rules().rules_str ==
                             "socks5://127.0.0.1:1080");

                      // 4. VPN changes OS proxy while container is in SOCKS5 -> absorbed (cached, not leaked!).
                      os_monitor->OnProxyConfigUpdated(
                          MakeNamedProxy("http://vpn.corp:3128", "os_vpn"));
                      assert(downstream->updates_.size() == 2u);

                      // 5. Switch back to kInherit -> immediately pushes LIVE VPN proxy (NOT DIRECT!).
                      assert(svc->SetContainerProxy("work", MakeInheritProxyConfig()));
                      assert(downstream->updates_.size() == 3u);
                      assert(!downstream->updates_.back().value().is_direct_);
                      assert(downstream->updates_.back().value().proxy_rules().rules_str ==
                             "http://vpn.corp:3128");

                      // 6. Further OS updates continue forwarding live!
                      os_monitor->OnProxyConfigUpdated(
                          MakeNamedProxy("http://vpn2.corp:3128", "os_vpn2"));
                      assert(downstream->updates_.size() == 4u);
                      assert(downstream->updates_.back().value().proxy_rules().rules_str ==
                             "http://vpn2.corp:3128");

                      // --- Test C: Enterprise Proxy GPO (kProxy managed + BoringContainerProxyAllowed=false) ---
                      // Save a SOCKS5 override first while allowed.
                      assert(svc->SetContainerProxy("work", s5.config));
                      assert(downstream->updates_.size() == 5u);

                      // Now corporate IT locks Chromium kProxy via GPO!
                      prefs.SetManagedPref(proxy_config::prefs::kProxy, true);
                      assert(svc->IsContainerProxyDisallowedByPolicy());
                      // SetContainerProxy refuses both FixedServer and Direct overrides!
                      assert(!svc->SetContainerProxy("work", MakeDirectProxyConfig()));
                      assert(!svc->SetContainerProxy("work", s5.config));
                      // Incoming corporate ProxyConfigMonitor update immediately overrides active container!
                      os_monitor->OnProxyConfigUpdated(
                          MakeNamedProxy("http://corp-gpo.proxy:8080", "corp_gpo"));
                      assert(downstream->updates_.size() == 6u);
                      assert(downstream->updates_.back().value().proxy_rules().rules_str ==
                             "http://corp-gpo.proxy:8080");

                      // New NetworkContext for container with saved SOCKS5 MUST refuse override under kProxy GPO!
                      network::mojom::NetworkContextParams gpo_params;
                      gpo_params.initial_proxy_config =
                          MakeNamedProxy("http://corp-gpo.proxy:8080", "corp_gpo");
                      assert(!svc->MaybeApplyContainerProxyToNetworkContextParams(
                          work_path, &gpo_params, &prefs));
                      assert(gpo_params.initial_proxy_config->value().proxy_rules().rules_str ==
                             "http://corp-gpo.proxy:8080");

                      // Unmanage kProxy, instead disable BoringContainerProxyAllowed=false!
                      prefs.SetManagedPref(proxy_config::prefs::kProxy, false);
                      prefs.SetBooleanPref(boring::prefs::kBoringContainerProxyAllowed, false);
                      assert(svc->IsContainerProxyDisallowedByPolicy());
                      assert(!svc->SetContainerProxy("work", MakeDirectProxyConfig()));
                      assert(!svc->SetContainerProxy("work", s5.config));
                      network::mojom::NetworkContextParams gpo2_params;
                      gpo2_params.initial_proxy_config =
                          MakeNamedProxy("http://system.proxy:8080", "sys");
                      assert(!svc->MaybeApplyContainerProxyToNetworkContextParams(
                          work_path, &gpo2_params, &prefs));
                      assert(gpo2_params.initial_proxy_config->value().proxy_rules().rules_str ==
                             "http://system.proxy:8080");

                      std::cout << "W19B_CONTAINER_PROXY_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w19b_container_proxy_probe",
                [probe_cc, SERVICE_CC, ROUTER_CC, PROXY_CC, MODEL_CC, STORE_CC],
                include_dirs=[stub_inc, CORE],
            )
            run_dir = root / "run"
            run_dir.mkdir()
            done = subprocess.run(
                [exe, str(run_dir)], capture_output=True, text=True, timeout=60
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W19B_CONTAINER_PROXY_PROBE_OK", done.stdout)


def _write_spellcheck_teardown_stubs(root: Path) -> None:
    """Minimal Chromium stubs proving SpellcheckPackInstaller never captures
    base::Unretained(prefs) and safely survives Profile teardown mid-install."""
    files: dict[str, str] = {
        "base/containers/span.h": textwrap.dedent(
            """\
            #pragma once
            #include <span>
            #include <string>
            namespace base {
            template <typename T>
            using span = std::span<T>;
            inline std::span<const uint8_t> as_byte_span(const std::string& s) {
              return std::span<const uint8_t>(
                  reinterpret_cast<const uint8_t*>(s.data()), s.size());
            }
            }  // namespace base
            """
        ),
        "base/files/file_path.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #define FILE_PATH_LITERAL(x) x
            namespace base {
            class FilePath {
             public:
              using CharType = char;
              FilePath() = default;
              explicit FilePath(std::string p) : path_(std::move(p)) {}
              bool empty() const { return path_.empty(); }
              FilePath Append(const char* sub) const { return FilePath(path_ + "/" + sub); }
              FilePath AppendASCII(std::string_view sub) const {
                return FilePath(path_ + "/" + std::string(sub));
              }
              FilePath AddExtensionASCII(std::string_view ext) const {
                return FilePath(path_ + std::string(ext));
              }
              const std::string& value() const { return path_; }
             private:
              std::string path_;
            };
            }  // namespace base
            """
        ),
        "base/files/file_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <span>
            #include <string>
            #include "base/files/file_path.h"
            namespace base {
            inline bool CreateDirectory(const FilePath&) { return true; }
            inline bool WriteFile(const FilePath&, std::span<const uint8_t>) { return true; }
            inline bool DeleteFile(const FilePath&) { return true; }
            inline bool ReplaceFile(const FilePath&, const FilePath&, void*) { return true; }
            inline bool PathExists(const FilePath&) { return false; }
            inline bool ReadFileToStringWithMaxSize(const FilePath&, std::string*, size_t) {
              return false;
            }
            }  // namespace base
            """
        ),
        "base/location.h": "#pragma once\n#define FROM_HERE 0\n",
        "base/sequence_checker.h": (
            "#pragma once\n#define SEQUENCE_CHECKER(x)\n"
            "#define DCHECK_CALLED_ON_VALID_SEQUENCE(x)\n"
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
              explicit operator bool() const { return ptr_ != nullptr; }
             private:
              T* ptr_ = nullptr;
            };
            """
        ),
        "base/memory/weak_ptr.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            namespace base {
            template <typename T>
            class WeakPtr {
             public:
              WeakPtr() = default;
              WeakPtr(T* ptr, std::shared_ptr<bool> alive)
                  : ptr_(ptr), alive_(std::move(alive)) {}
              explicit operator bool() const { return alive_ && *alive_; }
              T* get() const { return (*this) ? ptr_ : nullptr; }
             private:
              T* ptr_ = nullptr;
              std::shared_ptr<bool> alive_;
            };
            template <typename T>
            class WeakPtrFactory {
             public:
              explicit WeakPtrFactory(T* ptr)
                  : ptr_(ptr), alive_(std::make_shared<bool>(true)) {}
              ~WeakPtrFactory() { InvalidateWeakPtrs(); }
              WeakPtr<T> GetWeakPtr() { return WeakPtr<T>(ptr_, alive_); }
              void InvalidateWeakPtrs() {
                if (alive_) *alive_ = false;
                alive_ = std::make_shared<bool>(true);
              }
             private:
              T* ptr_;
              std::shared_ptr<bool> alive_;
            };
            }  // namespace base
            """
        ),
        "base/functional/callback.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include <utility>
            namespace base {
            template <typename Sig> class OnceCallback;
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
        "base/functional/bind.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include <tuple>
            #include <utility>
            #include "base/functional/callback.h"
            #include "base/memory/weak_ptr.h"
            namespace base {
            template <typename Fn, typename... BoundArgs>
            auto BindOnce(Fn fn, BoundArgs&&... bound) {
              return [fn = std::move(fn),
                      tup = std::make_tuple(std::forward<BoundArgs>(bound)...)](
                         auto&&... rest) mutable {
                return std::apply(
                    [&](auto&&... b) {
                      return fn(std::forward<decltype(b)>(b)...,
                                std::forward<decltype(rest)>(rest)...);
                    },
                    std::move(tup));
              };
            }
            template <typename Obj, typename... MArgs, typename... BoundArgs>
            auto BindOnce(void (Obj::*method)(MArgs...),
                          WeakPtr<Obj> weak,
                          BoundArgs&&... bound) {
              return [method, weak = std::move(weak),
                      tup = std::make_tuple(std::forward<BoundArgs>(bound)...)](
                         auto&&... rest) mutable {
                if (!weak) return;
                Obj* obj = weak.get();
                std::apply(
                    [&](auto&&... b) {
                      (obj->*method)(std::forward<decltype(b)>(b)...,
                                     std::forward<decltype(rest)>(rest)...);
                    },
                    std::move(tup));
              };
            }
            }  // namespace base
            """
        ),
        "base/strings/string_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <algorithm>
            #include <cctype>
            #include <string_view>
            namespace base {
            inline bool EqualsCaseInsensitiveASCII(std::string_view a, std::string_view b) {
              if (a.size() != b.size()) return false;
              for (size_t i = 0; i < a.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(a[i])) !=
                    std::tolower(static_cast<unsigned char>(b[i]))) return false;
              }
              return true;
            }
            }  // namespace base
            """
        ),
        "base/task/task_traits.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            struct MayBlock {};
            enum class TaskPriority { USER_VISIBLE };
            struct TaskTraits { TaskTraits(MayBlock, TaskPriority) {} };
            }  // namespace base
            """
        ),
        "base/task/thread_pool.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include <utility>
            #include "base/task/task_traits.h"
            namespace base {
            class ThreadPool {
             public:
              static inline std::function<void()> pending_reply;
              template <typename Task, typename Reply>
              static void PostTaskAndReplyWithResult(int, TaskTraits, Task task, Reply reply) {
                auto result = task();
                pending_reply = [reply = std::move(reply), result = std::move(result)]() mutable {
                  reply(std::move(result));
                };
              }
            };
            }  // namespace base
            """
        ),
        "base/values.h": textwrap.dedent(
            """\
            #pragma once
            #include <algorithm>
            #include <string>
            #include <vector>
            namespace base {
            class Value {
             public:
              explicit Value(std::string s) : s_(std::move(s)) {}
              bool is_string() const { return true; }
              const std::string& GetString() const { return s_; }
             private:
              std::string s_;
            };
            class ListValue {
             public:
              void Append(std::string s) { items_.emplace_back(std::move(s)); }
              size_t size() const { return items_.size(); }
              auto begin() const { return items_.begin(); }
              auto end() const { return items_.end(); }
              template <typename Pred>
              void EraseIf(Pred pred) { std::erase_if(items_, pred); }
             private:
              std::vector<Value> items_;
            };
            }  // namespace base
            """
        ),
        "components/spellcheck/browser/pref_names.h": textwrap.dedent(
            """\
            #pragma once
            namespace spellcheck::prefs {
            inline constexpr char kSpellCheckDictionaries[] = "spellcheck.dictionaries";
            inline constexpr char kSpellCheckEnable[] = "browser.enable_spellchecking";
            }  // namespace spellcheck::prefs
            """
        ),
        "components/prefs/pref_service.h": textwrap.dedent(
            """\
            #pragma once
            #include <cassert>
            #include <string>
            #include "base/values.h"
            class PrefService {
             public:
              struct Preference {};
              ~PrefService() { destroyed_ = true; }
              bool is_destroyed() const { return destroyed_; }
              const Preference* FindPreference(const char*) const {
                assert(!destroyed_ && "UAF: PrefService accessed after destruction!");
                ++access_count_;
                return &pref_;
              }
              const base::ListValue& GetList(const char*) const {
                assert(!destroyed_ && "UAF: PrefService accessed after destruction!");
                ++access_count_;
                return list_;
              }
              base::ListValue& MutableList() {
                assert(!destroyed_ && "UAF: PrefService accessed after destruction!");
                ++access_count_;
                return list_;
              }
              bool GetBoolean(const char*) const {
                assert(!destroyed_ && "UAF: PrefService accessed after destruction!");
                ++access_count_;
                return enabled_;
              }
              void SetBoolean(const char*, bool v) {
                assert(!destroyed_ && "UAF: PrefService accessed after destruction!");
                ++access_count_;
                enabled_ = v;
              }
              mutable int access_count_ = 0;
              bool destroyed_ = false;
              bool enabled_ = false;
              Preference pref_;
              base::ListValue list_;
            };
            """
        ),
        "components/prefs/scoped_user_pref_update.h": textwrap.dedent(
            """\
            #pragma once
            #include "components/prefs/pref_service.h"
            class ScopedListPrefUpdate {
             public:
              ScopedListPrefUpdate(PrefService* prefs, const char*) : prefs_(prefs) {}
              base::ListValue* operator->() { return &prefs_->MutableList(); }
              base::ListValue& Get() { return prefs_->MutableList(); }
             private:
              PrefService* prefs_;
            };
            """
        ),
        "third_party/hunspell/google/bdict.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <span>
            namespace hunspell {
            struct BDict {
              struct Header { uint32_t magic; uint32_t ver; };
              static bool Verify(std::span<const uint8_t>) { return true; }
            };
            }  // namespace hunspell
            """
        ),
        "components/boring/translate/model_store.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <span>
            #include <string>
            #include <string_view>
            namespace boring::translate {
            enum class StoreError {
              kOk = 0,
              kDownloadFailed,
              kDownloadRequiresExplicitUserRequest,
              kInvalidConfig,
              kPathTraversal,
              kSizeMismatch,
              kChecksumInvalid,
              kChecksumMismatch,
              kInvalidManifest,
              kIoError,
            };
            enum class DownloadTrigger { kAutomatic = 0, kExplicitUserRequest = 1 };
            struct DownloadRequest {
              std::string pair_id;
              DownloadTrigger trigger = DownloadTrigger::kAutomatic;
              bool user_gesture_confirmed = false;
            };
            inline bool IsSafeModelRelativePath(std::string_view) { return true; }
            inline bool IsValidSha256Hex(std::string_view s) { return s.size() == 64; }
            inline bool VerifySha256Hex(std::span<const uint8_t>, std::string_view) {
              return true;
            }
            }  // namespace boring::translate
            """
        ),
        "components/boring/translate/pack_downloader.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <functional>
            #include <string>
            #include <string_view>
            #include <vector>
            #include "components/boring/translate/model_store.h"
            namespace boring::translate {
            struct SpellcheckPackSpec {
              std::string locale;
              std::string file_name;
              uint64_t size_bytes = 0;
              std::string sha256_hex;
            };
            class PackDownloader {
             public:
              std::function<void(StoreError, SpellcheckPackSpec, std::vector<uint8_t>)>
                  pending_download_cb;
              template <typename Cb>
              void DownloadSpellcheckPack(std::string_view,
                                          const DownloadRequest&,
                                          Cb cb) {
                pending_download_cb = std::move(cb);
              }
            };
            }  // namespace boring::translate
            """
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class Wave19BFix3TranslateProfileTeardownUafAndCatalogCacheTest(unittest.TestCase):
    def test_profile_observer_zero_unretained_prefs_and_bubble_catalog_cache(
        self,
    ) -> None:
        host_h = WORKER_HOST_H.read_text(encoding="utf-8")
        host_cc = WORKER_HOST_CC.read_text(encoding="utf-8")
        sp_h = SPELLCHECK_H.read_text(encoding="utf-8")
        sp_cc = SPELLCHECK_CC.read_text(encoding="utf-8")
        bubble_cc = TRANSLATE_BUBBLE_CC.read_text(encoding="utf-8")

        # Zero base::Unretained(prefs) across translate runtime & spellcheck installer.
        for label, txt in (
            ("spellcheck_pack_installer.h", sp_h),
            ("spellcheck_pack_installer.cc", sp_cc),
            ("bergamot_worker_host.h", host_h),
            ("bergamot_worker_host.cc", host_cc),
        ):
            self.assertNotIn("base::Unretained(prefs", txt, label)

        # TranslateRuntimeBinder observes ProfileObserver::OnProfileWillBeDestroyed.
        self.assertIn("public ProfileObserver", host_h)
        self.assertIn(
            "base::ScopedObservation<Profile, ProfileObserver> profile_observation_{this};",
            host_h,
        )
        self.assertIn(
            "void OnProfileWillBeDestroyed(Profile* profile) override;", host_h
        )
        self.assertIn("profile_observation_.Observe(profile);", host_cc)
        self.assertIn("void TranslateRuntimeBinder::OnProfileWillBeDestroyed(", host_cc)
        shutdown_body = extract_cpp_function(
            host_cc, "void TranslateRuntimeBinder::ShutdownForProfileTeardown("
        )
        self.assertIn("profile_observation_.Reset();", shutdown_body)
        self.assertIn("prefs_ = nullptr;", shutdown_body)
        self.assertIn("spellcheck_installer_->DetachPrefService();", shutdown_body)

        # BoringTranslateBubble caches parsed kDefaultPackCatalogJson via NoDestructor.
        self.assertIn("CachedBakedInSpellcheckPacks()", bubble_cc)
        self.assertIn("base::NoDestructor<", bubble_cc)
        ctor_body = extract_cpp_function(
            bubble_cc, "BoringTranslateBubble::BoringTranslateBubble("
        )
        self.assertIn("CachedBakedInSpellcheckPacks()", ctor_body)
        self.assertNotIn("LoadBakedInCatalog()", ctor_body)

    def test_cpp20_spellcheck_installer_survives_profile_teardown_mid_install(
        self,
    ) -> None:
        with make_temp_dir("w19b-uaf-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_spellcheck_teardown_stubs(stub_inc)
            probe_cc = root / "w19b_spellcheck_uaf_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <iostream>
                    #include <memory>
                    #include <string>
                    #include <vector>

                    #include "base/task/thread_pool.h"
                    #include "components/boring/translate/spellcheck_pack_installer.h"
                    #include "components/prefs/pref_service.h"

                    using namespace boring::translate;

                    int main() {
                      PackDownloader downloader;
                      auto prefs = std::make_unique<PrefService>();
                      SpellcheckPackInstaller installer(&downloader, prefs.get());
                      assert(installer.has_valid_prefs());

                      DownloadRequest req;
                      req.pair_id = "fr-FR";
                      req.trigger = DownloadTrigger::kExplicitUserRequest;
                      req.user_gesture_confirmed = true;

                      bool done_called = false;
                      installer.InstallPack(
                          "fr-FR", req, base::FilePath("C:/tmp/Dictionaries"),
                          prefs.get(),
                          base::OnceCallback<void(StoreError, std::string)>(
                              [&](StoreError, std::string) { done_called = true; }));
                      assert(static_cast<bool>(downloader.pending_download_cb));

                      // Phase 1: ProfileImpl::~ProfileImpl() fires OnProfileWillBeDestroyed
                      // BEFORE freeing PrefService -> installer detaches prefs & cancels pending!
                      installer.DetachPrefService();
                      assert(!installer.has_valid_prefs());
                      assert(installer.is_shutting_down());

                      // Simulate ProfileImpl freeing prefs_ BEFORE late download callback arrives.
                      PrefService sentinel_copy_state;
                      prefs.reset();

                      SpellcheckPackSpec spec;
                      spec.locale = "fr-FR";
                      spec.file_name = "fr-FR-3-0.bdic";
                      spec.size_bytes = 16;
                      spec.sha256_hex = std::string(64, 'a');
                      std::vector<uint8_t> bdic(16, 0);
                      bdic[0] = 'B'; bdic[1] = 'D'; bdic[2] = 'i'; bdic[3] = 'c';

                      // Fire late download reply: WeakPtr was invalidated -> zero UAF!
                      downloader.pending_download_cb(StoreError::kOk, spec, bdic);
                      assert(!done_called);
                      assert(!base::ThreadPool::pending_reply);

                      // Phase 2: Teardown mid-ThreadPool disk install (after download succeeded).
                      auto prefs2 = std::make_unique<PrefService>();
                      PackDownloader dl2;
                      SpellcheckPackInstaller inst2(&dl2, prefs2.get());
                      bool done2 = false;
                      inst2.InstallPack(
                          "de-DE", req, base::FilePath("C:/tmp/Dictionaries"),
                          prefs2.get(),
                          base::OnceCallback<void(StoreError, std::string)>(
                              [&](StoreError, std::string) { done2 = true; }));
                      spec.locale = "de-DE";
                      spec.file_name = "de-DE-3-0.bdic";
                      dl2.pending_download_cb(StoreError::kOk, spec, bdic);
                      assert(static_cast<bool>(base::ThreadPool::pending_reply));

                      // Profile tears down while ThreadPool reply is queued!
                      inst2.DetachPrefService();
                      prefs2.reset();
                      base::ThreadPool::pending_reply();
                      assert(!done2);

                      // Phase 3: New InstallPack after teardown rejects cleanly.
                      StoreError post_err = StoreError::kOk;
                      inst2.InstallPack(
                          "es-ES", req, base::FilePath("C:/tmp/Dictionaries"),
                          &sentinel_copy_state,
                          base::OnceCallback<void(StoreError, std::string)>(
                              [&](StoreError e, std::string) { post_err = e; }));
                      assert(post_err == StoreError::kDownloadFailed);
                      assert(sentinel_copy_state.access_count_ == 0);

                      std::cout << "W19B_SPELLCHECK_UAF_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w19b_spellcheck_uaf_probe",
                [probe_cc, SPELLCHECK_CC],
                include_dirs=[stub_inc, CORE],
            )
            done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W19B_SPELLCHECK_UAF_PROBE_OK", done.stdout)


class Wave19BFix4SyncStateSerializationAndEngineRefreshTest(unittest.TestCase):
    def test_self_host_sync_serializes_on_folder_sync_io_runner_and_refreshes(
        self,
    ) -> None:
        fs_h = FOLDER_SYNC_H.read_text(encoding="utf-8")
        fs_cc = FOLDER_SYNC_CC.read_text(encoding="utf-8")
        sh_h = SYNC_H.read_text(encoding="utf-8")
        sh_cc = SYNC_CC.read_text(encoding="utf-8")

        # FolderSyncService exposes io_task_runner() + ReloadStateFromDiskAfterExternalMerge().
        self.assertIn("scoped_refptr<base::SequencedTaskRunner> io_task_runner()", fs_h)
        self.assertIn("void ReloadStateFromDiskAfterExternalMerge();", fs_h)
        reload_body = extract_cpp_function(
            fs_cc, "void FolderSyncService::ReloadStateFromDiskAfterExternalMerge("
        )
        self.assertIn("io_task_runner_->PostTaskAndReplyWithResult(", reload_body)
        self.assertIn("engine->LoadLocalState(path);", reload_body)
        self.assertIn("OnExternalStateReloaded", reload_body)

        # SelfHostSyncClient has ZERO unsequenced ThreadPool::PostTask* calls!
        self.assertNotIn("base::ThreadPool::PostTaskAndReplyWithResult(", sh_cc)
        self.assertNotIn("base::ThreadPool::PostTask(", sh_cc)

        self.assertIn("fallback_io_task_runner_", sh_h)
        resolve_body = extract_cpp_function(
            sh_cc,
            "scoped_refptr<base::SequencedTaskRunner>\n"
            "SelfHostSyncClient::ResolveStateTaskRunner(",
        )
        self.assertIn("FolderSyncService::GetForBrowserContext(context)", resolve_body)
        self.assertIn("folder_sync->io_task_runner()", resolve_body)
        self.assertIn("CreateSequencedTaskRunner(", resolve_body)

        for fn_sig in (
            "void SelfHostSyncClient::PushEncryptedVault(",
            "void SelfHostSyncClient::PullEncryptedVault(",
            "void SelfHostSyncClient::OnPullResponse(",
        ):
            body = extract_cpp_function(sh_cc, fn_sig)
            self.assertIn("ResolveStateTaskRunner(context)", body, fn_sig)
            self.assertIn("state_runner->PostTaskAndReplyWithResult(", body, fn_sig)

        pull_done = extract_cpp_function(
            sh_cc, "void SelfHostSyncClient::OnPullVerified("
        )
        self.assertIn("ReloadStateFromDiskAfterExternalMerge()", pull_done)

    def test_cpp20_external_pull_reload_keeps_folder_sync_engine_coherent(self) -> None:
        with make_temp_dir("w19b-sync-reload-") as tmp:
            root = Path(tmp)
            probe_cc = root / "w19b_sync_reload_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <filesystem>
                    #include <iostream>
                    #include <string>

                    #include "components/boring/folder_copy/folder_sync_service.h"

                    using namespace boring::folder_copy;

                    int main(int argc, char** argv) {
                      assert(argc == 2);
                      const std::filesystem::path dir(argv[1]);
                      const std::string state_path =
                          (dir / "boring-sync-state.json").string();
                      const std::string vault_dir = (dir / "vault").string();
                      std::filesystem::create_directories(vault_dir);

                      // 1. FolderSyncService engine initializes and saves initial local bookmark.
                      int64_t now_ms = 1766500000000LL;
                      FolderSyncOptions opts;
                      opts.local_state_path_utf8 = state_path;
                      opts.clock_ms = [&]() { return now_ms; };
                      FolderSyncEngine folder_engine(opts);
                      folder_engine.SetDeviceIdForTesting("dev-local");
                      folder_engine.SetSyncFolder(vault_dir);
                      assert(folder_engine.SetPassphrase("sync-passphrase-w19b"));
                      assert(folder_engine.UpsertBookmark(
                          "bm-local", "https://local.example/", "Local", "bar", 0));
                      assert(folder_engine.SyncNow().ok());

                      // 2. External SelfHostSyncClient pull merges a remote bookmark into the
                      //    EXACT same boring-sync-state.json on the serialized io_task_runner_.
                      {
                        FolderSyncEngine ext_engine;
                        ext_engine.SetLocalStatePath(state_path);
                        assert(ext_engine.LoadLocalState(state_path));
                        SyncDocument remote = ext_engine.local_document();
                        SyncBookmark pulled;
                        pulled.id = "bm-pulled";
                        pulled.url = "https://remote.example/";
                        pulled.title = "Pulled From SelfHost";
                        pulled.folder_path = "bar";
                        pulled.position = 1;
                        pulled.rev = {now_ms + 5000, 1, "dev-remote"};
                        remote.bookmarks[pulled.id] = pulled;

                        MergeResult merged = MergeSnapshots(
                            ext_engine.local_document(), remote, MergeOptions{});
                        assert(merged.ok());
                        ext_engine.SetLocalDocument(merged.merged);
                        assert(ext_engine.SaveLocalState(state_path));
                      }

                      // 3. ReloadStateFromDiskAfterExternalMerge refreshes folder_engine!
                      assert(folder_engine.LoadLocalState(state_path));
                      assert(CountLiveBookmarks(folder_engine.local_document()) == 2u);
                      assert(folder_engine.local_document().bookmarks.contains("bm-pulled"));

                      // 4. Subsequent FolderSyncEngine::SyncNow() preserves the pulled CRDT entry!
                      now_ms += 10000;
                      assert(folder_engine.SyncNow().ok());
                      FolderSyncEngine verify_engine;
                      assert(verify_engine.LoadLocalState(state_path));
                      assert(CountLiveBookmarks(verify_engine.local_document()) == 2u);
                      assert(verify_engine.local_document().bookmarks.at("bm-pulled").title ==
                             "Pulled From SelfHost");

                      std::cout << "W19B_SYNC_RELOAD_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w19b_sync_reload_probe",
                [probe_cc, FOLDER_CRYPTO_CC, FOLDER_MERGE_CC, FOLDER_SYNC_CC],
                include_dirs=[CORE],
                extra_flags=("/DBORING_FOLDER_SYNC_STANDALONE",),
            )
            work = root / "work"
            work.mkdir()
            done = subprocess.run(
                [exe, str(work)], capture_output=True, text=True, timeout=60
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W19B_SYNC_RELOAD_PROBE_OK", done.stdout)


class Wave19BChromium159SyntaxCheckTest(unittest.TestCase):
    def test_all_modified_units_and_patched_browser_client_compile_clean(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest("Read-only Chromium 159 build tree not present")

        targets = (
            (UPDATER_CC, "obj/components/boring/update/update/browser_updater.obj"),
            (
                SERVICE_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                POLICY_MAP_CC,
                "obj/components/boring/core/core/boring_prefs.obj",
            ),
            (
                POLICY_STORE_CC,
                "obj/components/boring/core/core/boring_prefs.obj",
            ),
            (
                WORKER_HOST_CC,
                "obj/components/boring/folder_copy/folder_copy/folder_sync_service.obj",
            ),
            (
                SPELLCHECK_CC,
                "obj/components/boring/folder_copy/folder_copy/folder_sync_service.obj",
            ),
            (
                TRANSLATE_BUBBLE_CC,
                "obj/chrome/browser/ui/views/location_bar/impl/boring_passport_chip.obj",
            ),
            (
                SYNC_CC,
                "obj/components/boring/folder_copy/folder_copy/folder_sync_service.obj",
            ),
            (
                FOLDER_SYNC_CC,
                "obj/components/boring/folder_copy/folder_copy/folder_sync_service.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                res = compile_with_chromium_159(src, like_obj)
                self.assertEqual(
                    res.returncode,
                    0,
                    f"clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )

        # Verify patched chrome_content_browser_client.cc in a temp copy.
        with make_temp_dir("w19b-cbc-") as td:
            tdp = Path(td)
            rel = Path("chrome/browser/chrome_content_browser_client.cc")
            dst = tdp / rel
            dst.parent.mkdir(parents=True)
            orig = (
                CHROMIUM_159_PRISTINE / rel
                if (CHROMIUM_159_PRISTINE / rel).is_file()
                else CHROMIUM_159_SRC / rel
            )
            shutil.copyfile(orig, dst)
            # If the read-only 159 tree already has phase0/prep-112 applied,
            # reverse that baseline patch in our temp copy to reconstruct the
            # pristine upstream file before forward-applying our updated patch.
            chk = subprocess.run(
                ["git", "apply", "--check", str(CLIENT_PATCH.resolve())],
                cwd=tdp,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if chk.returncode != 0:
                prep_series = subprocess.check_output(
                    ["git", "show", "phase0/prep-112:boring-core/patches/series"],
                    cwd=REPO,
                    text=True,
                    timeout=30,
                )
                prep_names = [
                    ln.strip()
                    for ln in prep_series.splitlines()
                    if ln.strip() and not ln.startswith("#")
                ]
                cbc_prep_patches: list[bytes] = []
                for pname in prep_names:
                    for cand in (
                        f"boring-core/patches/159/{pname}",
                        f"boring-core/patches/{pname}",
                    ):
                        show = subprocess.run(
                            ["git", "show", f"phase0/prep-112:{cand}"],
                            cwd=REPO,
                            capture_output=True,
                            timeout=30,
                        )
                        if show.returncode == 0:
                            if b"chrome_content_browser_client.cc" in show.stdout:
                                cbc_prep_patches.append(show.stdout)
                            break
                for raw_patch in reversed(cbc_prep_patches):
                    rev = subprocess.run(
                        [
                            "git",
                            "apply",
                            "-R",
                            "--include=chrome/browser/chrome_content_browser_client.cc",
                        ],
                        input=raw_patch,
                        cwd=tdp,
                        capture_output=True,
                        timeout=30,
                    )
                    self.assertEqual(
                        rev.returncode,
                        0,
                        f"Baseline reverse-apply failed:\n{rev.stderr.decode('utf-8', errors='replace')}",
                    )
            ap = subprocess.run(
                [
                    "git",
                    "apply",
                    "--include=chrome/browser/chrome_content_browser_client.cc",
                    str(CLIENT_PATCH.resolve()),
                ],
                cwd=tdp,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                ap.returncode,
                0,
                f"chrome-browser-client.patch failed to apply:\n{ap.stdout}\n{ap.stderr}",
            )
            res = compile_with_chromium_159(
                dst,
                "obj/chrome/browser/core/chrome_content_browser_client.obj",
            )
            self.assertEqual(
                res.returncode,
                0,
                f"clang-cl /Zs /WX failed on patched chrome_content_browser_client.cc:\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
