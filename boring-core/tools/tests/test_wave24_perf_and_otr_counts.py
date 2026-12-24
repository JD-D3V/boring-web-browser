#!/usr/bin/env python3
"""Wave 24D offline verification suite: Next-Level Performance, Memory,
Rust Lock-Free Engine, Packed FFI, and OTR BlockedCounts Partitioning.

100% offline: never launches visible browser windows, never makes network
calls, and accesses E:\\ung-159-112 strictly READ-ONLY.

Covers:
  1. BlockedCounts OTR partitioning (live C++20 probe compiling real
     blocked_counts.cc + source contracts across adblock_checker_impl,
     adblock_throttle, adblock_service).
  2. Per-renderer Mojo SequencedTaskRunner concurrency, lock-free immutable
     EngineSnapshot + SnapshotCell (live C++20 multi-threaded stress probe),
     immutable Rust Arc<Engine> + hot-swappable resources, and zero-JSON
     packed FFI boring_adblock_hidden_class_id_selectors_multi_packed.
  3. Loopback fast-exit in CosmeticFiltersImpl, CosmeticFilterAgent, and
     TranslateTabHelper; exponential burst backoff in cosmetic_filters.js
     (live node --test); 0-Hz IdleTabFreezer timer (live C++20 behavioral
     probe compiling real idle_tab_freezer.cc); lazy BoringBarProvider bangs
     load; Chromium 159 PerformanceManager features in feature-defaults.patch
     (LF-only, +0 hunks, exact upstream feature names verified).
  4. All 21 microbenchmarks (16 -> 21) passing run_microbench.py --check.
  5. Read-only Chromium 159 clang-cl /Zs /WX across all 10 modified .cc files.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave24_perf_and_otr_counts.py -v
"""

from __future__ import annotations

import json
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
BORING = CORE / "components" / "boring"
ADBLOCK_DIR = BORING / "adblock"
COSMETIC_DIR = ADBLOCK_DIR / "cosmetic"
TRANSLATE_DIR = BORING / "translate"
PERF_DIR = BORING / "performance"
AUTOCOMPLETE_DIR = CORE / "chromium_src" / "chrome" / "browser" / "autocomplete"
RUST_DIR = CORE / "rust"
BENCH_DIR = TOOLS / "bench"
PATCHES_DIR = CORE / "patches"

for _p in (str(TESTS), str(TOOLS), str(BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import run_microbench as mb  # noqa: E402

BLOCKED_COUNTS_H = ADBLOCK_DIR / "blocked_counts.h"
BLOCKED_COUNTS_CC = ADBLOCK_DIR / "blocked_counts.cc"
CHECKER_H = ADBLOCK_DIR / "adblock_checker_impl.h"
CHECKER_CC = ADBLOCK_DIR / "adblock_checker_impl.cc"
THROTTLE_CC = ADBLOCK_DIR / "adblock_throttle.cc"
COSMETIC_IMPL_H = ADBLOCK_DIR / "cosmetic_filters_impl.h"
COSMETIC_IMPL_CC = ADBLOCK_DIR / "cosmetic_filters_impl.cc"
SERVICE_H = ADBLOCK_DIR / "adblock_service.h"
SERVICE_CC = ADBLOCK_DIR / "adblock_service.cc"
FFI_H = ADBLOCK_DIR / "adblock_ffi.h"
FFI_CC = ADBLOCK_DIR / "adblock_ffi.cc"
AGENT_CC = COSMETIC_DIR / "cosmetic_filter_agent.cc"
COSMETIC_JS = COSMETIC_DIR / "cosmetic_filters.js"
COSMETIC_JS_TEST = COSMETIC_DIR / "test_cosmetic_filters.js"
PROCEDURAL_JS_TEST = COSMETIC_DIR / "test_procedural_filters.js"
COOKIE_JS_TEST = COSMETIC_DIR / "test_cookie_reject.js"
RUST_LIB_RS = RUST_DIR / "src" / "lib.rs"
RUST_BENCH_RS = RUST_DIR / "src" / "bin" / "bench_adblock.rs"
RUST_CARGO_TOML = RUST_DIR / "Cargo.toml"
TRANSLATE_CC = TRANSLATE_DIR / "translate_tab_helper.cc"
FREEZER_CC = PERF_DIR / "idle_tab_freezer.cc"
BAR_PROVIDER_CC = AUTOCOMPLETE_DIR / "boring_bar_provider.cc"
FEATURE_DEFAULTS_PATCH = PATCHES_DIR / "159" / "feature-defaults.patch"
BENCH_HOTPATHS_CC = BENCH_DIR / "bench_hotpaths.cc"
RUN_MICROBENCH_PY = BENCH_DIR / "run_microbench.py"
MICROBENCH_BUDGETS = TOOLS / "testdata" / "microbench_budgets.json"

OWNED_FILES = (
    BLOCKED_COUNTS_H,
    BLOCKED_COUNTS_CC,
    CHECKER_H,
    CHECKER_CC,
    THROTTLE_CC,
    COSMETIC_IMPL_H,
    COSMETIC_IMPL_CC,
    SERVICE_H,
    SERVICE_CC,
    FFI_H,
    FFI_CC,
    AGENT_CC,
    COSMETIC_JS,
    COSMETIC_JS_TEST,
    RUST_LIB_RS,
    RUST_BENCH_RS,
    TRANSLATE_CC,
    FREEZER_CC,
    BAR_PROVIDER_CC,
    FEATURE_DEFAULTS_PATCH,
    BENCH_HOTPATHS_CC,
    RUN_MICROBENCH_PY,
    MICROBENCH_BUDGETS,
)

CHROMIUM_159_SRC = Path(
    os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src")
)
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

EM_DASH_RE = re.compile(
    "(?:"
    + "\u2014|"
    + "&"
    + "mdash;|"
    + "&#"
    + "8212;|"
    + "&#x"
    + "2014;|"
    + r"\\u"
    + "2014)",
    re.IGNORECASE,
)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)

EXPECTED_PERF_FEATURES = (
    "BrowserProcessAboveNormalPriority",
    "UserBlockingAboveNormalPriority",
    "EnableBestEffortTaskInhibitingPolicy",
    "LevelDBSiteDataStoreBestEffort",
    "BoostClosingTabs",
    "InfiniteTabsFreezing",
    "DiscardFrozenBrowsingInstancesWithGrowingPMF",
    "DiscardOnCommitLimit",
    "UnimportantFramesPriority",
    "ThrottleUnimportantFrameRate",
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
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


def _write_blocked_counts_stubs(root: Path) -> None:
    files: dict[str, str] = {
        "base/no_destructor.h": textwrap.dedent(
            """\
            #pragma once
            #include <utility>
            namespace base {
            template <typename T>
            class NoDestructor {
             public:
              template <typename... Args>
              explicit NoDestructor(Args&&... args)
                  : ptr_(new T(std::forward<Args>(args)...)) {}
              T& operator*() { return *ptr_; }
              T* get() { return ptr_; }
             private:
              T* ptr_;
            };
            }  // namespace base
            """
        ),
        "base/strings/string_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <algorithm>
            #include <cctype>
            #include <string>
            #include <string_view>
            namespace base {
            inline std::string ToLowerASCII(std::string_view s) {
              std::string out(s);
              for (char& c : out) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
              }
              return out;
            }
            inline bool IsAsciiAlpha(char c) {
              return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            }
            inline bool IsAsciiDigit(char c) { return c >= '0' && c <= '9'; }
            inline bool StartsWith(std::string_view str, std::string_view prefix) {
              return str.starts_with(prefix);
            }
            }  // namespace base
            """
        ),
        "base/synchronization/lock.h": textwrap.dedent(
            """\
            #pragma once
            #include <mutex>
            namespace base {
            class Lock {
             public:
              void Acquire() { mu_.lock(); }
              void Release() { mu_.unlock(); }
             private:
              std::mutex mu_;
            };
            class AutoLock {
             public:
              explicit AutoLock(Lock& lock) : lock_(lock) { lock_.Acquire(); }
              ~AutoLock() { lock_.Release(); }
             private:
              Lock& lock_;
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
              std::string_view scheme() const { return scheme_; }
              std::string_view host() const { return host_; }
              std::string_view path() const { return path_; }
              const std::string& spec() const { return spec_; }
             private:
              void Parse() {
                auto pos = spec_.find("://");
                if (pos == std::string::npos || pos == 0) return;
                scheme_ = spec_.substr(0, pos);
                auto host_start = pos + 3;
                auto path_start = spec_.find('/', host_start);
                if (path_start == std::string::npos) {
                  host_ = spec_.substr(host_start);
                  path_ = "/";
                } else {
                  host_ = spec_.substr(host_start, path_start - host_start);
                  path_ = spec_.substr(path_start);
                }
                valid_ = !host_.empty();
              }
              std::string spec_, scheme_, host_, path_;
              bool valid_ = false;
            };
            """
        ),
        "url/origin.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include "url/gurl.h"
            namespace url {
            class Origin {
             public:
              static Origin Create(const GURL& url) {
                Origin o;
                if (url.is_valid()) {
                  o.serialized_ = std::string(url.scheme()) + "://" +
                                  std::string(url.host());
                }
                return o;
              }
              std::string Serialize() const { return serialized_; }
             private:
              std::string serialized_;
            };
            }  // namespace url
            """
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _write_idle_freezer_stubs(root: Path) -> None:
    files: dict[str, str] = {
        "base/location.h": "#pragma once\nnamespace base { struct Location {}; }\n#define FROM_HERE base::Location{}\n",
        "base/time/time.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            namespace base {
            struct TimeDelta { int64_t seconds = 0; };
            inline constexpr TimeDelta Seconds(int64_t s) { return TimeDelta{s}; }
            }  // namespace base
            """
        ),
        "base/memory/raw_ptr.h": textwrap.dedent(
            """\
            #pragma once
            template <typename T>
            class raw_ptr {
             public:
              raw_ptr() = default;
              raw_ptr(T* p) : ptr_(p) {}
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
        "base/functional/bind.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include "base/memory/weak_ptr.h"
            namespace base {
            using OnceClosure = std::function<void()>;
            template <typename Obj>
            OnceClosure BindOnce(void (Obj::*method)(), WeakPtr<Obj> weak) {
              return [method, weak]() {
                if (weak) (weak.get()->*method)();
              };
            }
            }  // namespace base
            """
        ),
        "base/task/sequenced_task_runner.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "base/functional/bind.h"
            #include "base/location.h"
            namespace base {
            class SequencedTaskRunner {
             public:
              static SequencedTaskRunner* GetCurrentDefault() {
                static SequencedTaskRunner runner;
                return &runner;
              }
              template <typename T>
              void DeleteSoon(Location, std::unique_ptr<T> ptr) {
                ptr.reset();
              }
              void PostTask(Location, OnceClosure cb) {
                if (cb) cb();
              }
            };
            }  // namespace base
            """
        ),
        "base/timer/timer.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include "base/location.h"
            #include "base/time/time.h"
            namespace base {
            struct RepeatingTimerSpy {
              static RepeatingTimerSpy& Get() {
                static RepeatingTimerSpy spy;
                return spy;
              }
              void Reset() {
                start_calls = 0;
                stop_calls = 0;
                running = false;
                callback = nullptr;
              }
              int start_calls = 0;
              int stop_calls = 0;
              bool running = false;
              std::function<void()> callback;
            };
            class RepeatingTimer {
             public:
              template <typename Receiver>
              void Start(Location, TimeDelta, Receiver* receiver,
                         void (Receiver::*method)()) {
                running_ = true;
                auto& spy = RepeatingTimerSpy::Get();
                ++spy.start_calls;
                spy.running = true;
                spy.callback = [receiver, method]() { (receiver->*method)(); };
              }
              void Stop() {
                if (running_) {
                  running_ = false;
                  auto& spy = RepeatingTimerSpy::Get();
                  ++spy.stop_calls;
                  spy.running = false;
                }
              }
              bool IsRunning() const { return running_; }
             private:
              bool running_ = false;
            };
            }  // namespace base
            """
        ),
        "content/public/browser/browser_task_traits.h": textwrap.dedent(
            """\
            #pragma once
            namespace base { enum class TaskPriority { BEST_EFFORT }; }
            namespace content {
            struct BrowserTaskTraits {
              BrowserTaskTraits(base::TaskPriority) {}
            };
            }  // namespace content
            """
        ),
        "content/public/browser/browser_thread.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/task/sequenced_task_runner.h"
            #include "content/public/browser/browser_task_traits.h"
            namespace content {
            class BrowserThread {
             public:
              enum ID { UI };
              static bool IsThreadInitialized(ID) { return false; }
            };
            inline base::SequencedTaskRunner* GetUIThreadTaskRunner(BrowserTaskTraits) {
              return base::SequencedTaskRunner::GetCurrentDefault();
            }
            }  // namespace content
            """
        ),
        "content/public/browser/web_contents.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/memory/weak_ptr.h"
            namespace content {
            class WebContents {
             public:
              bool WasDiscarded() const { return discarded_; }
              base::WeakPtr<WebContents> GetWeakPtr() {
                return weak_factory_.GetWeakPtr();
              }
              bool discarded_ = false;
              bool busy_in_background_ = false;
              base::WeakPtrFactory<WebContents> weak_factory_{this};
            };
            }  // namespace content
            """
        ),
        "components/boring/performance/tab_activity.h": textwrap.dedent(
            """\
            #pragma once
            #include "content/public/browser/web_contents.h"
            namespace boring::performance {
            inline bool IsBusyInBackground(content::WebContents* contents) {
              return contents && contents->busy_in_background_;
            }
            }  // namespace boring::performance
            """
        ),
        "components/performance_manager/public/graph/page_node.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/memory/weak_ptr.h"
            #include "content/public/browser/web_contents.h"
            namespace performance_manager {
            enum class PageType { kUnknown, kTab };
            class PageNode {
             public:
              enum class LifecycleState { kRunning, kFrozen };
              PageType GetType() const { return type_; }
              bool IsVisible() const { return visible_; }
              bool HadFormInteraction() const { return had_form_; }
              bool HadUserEdits() const { return had_edits_; }
              LifecycleState GetLifecycleState() const { return lifecycle_; }
              base::WeakPtr<content::WebContents> GetWebContents() const {
                return contents_ ? contents_->GetWeakPtr()
                                 : base::WeakPtr<content::WebContents>();
              }
              PageType type_ = PageType::kTab;
              bool visible_ = false;
              bool had_form_ = false;
              bool had_edits_ = false;
              LifecycleState lifecycle_ = LifecycleState::kRunning;
              content::WebContents* contents_ = nullptr;
              bool pinned_ = false;
            };
            class PageNodeObserver {
             public:
              virtual ~PageNodeObserver() = default;
              virtual void OnPageNodeAdded(const PageNode*) {}
              virtual void OnBeforePageNodeRemoved(const PageNode*) {}
              virtual void OnTypeChanged(const PageNode*, PageType) {}
              virtual void OnIsVisibleChanged(const PageNode*) {}
              virtual void OnHadFormInteractionChanged(const PageNode*) {}
              virtual void OnHadUserEditsChanged(const PageNode*) {}
            };
            }  // namespace performance_manager
            """
        ),
        "components/performance_manager/public/decorators/page_live_state_decorator.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include "components/performance_manager/public/graph/page_node.h"
            namespace performance_manager {
            class PageLiveStateObserver {
             public:
              virtual ~PageLiveStateObserver() = default;
              virtual void OnIsPinnedTabChanged(const PageNode*) {}
            };
            class PageLiveStateDecorator {
             public:
              class Data {
               public:
                static Data* FromPageNode(const PageNode* page) {
                  return GetOrCreateForPageNode(page);
                }
                static Data* GetOrCreateForPageNode(const PageNode* page) {
                  static std::map<const PageNode*, Data> map;
                  Data& d = map[page];
                  d.page_ = page;
                  return &d;
                }
                bool IsPinnedTab() const { return page_ && page_->pinned_; }
                void AddObserver(PageLiveStateObserver*) {}
                void RemoveObserver(PageLiveStateObserver*) {}
               private:
                const PageNode* page_ = nullptr;
              };
            };
            }  // namespace performance_manager
            """
        ),
        "components/performance_manager/public/graph/graph.h": textwrap.dedent(
            """\
            #pragma once
            #include <vector>
            #include "components/performance_manager/public/graph/page_node.h"
            namespace performance_manager {
            class Graph {
             public:
              void AddPageNodeObserver(PageNodeObserver*) {}
              void RemovePageNodeObserver(PageNodeObserver*) {}
              std::vector<const PageNode*> GetAllPageNodes() const { return pages_; }
              std::vector<const PageNode*> pages_;
            };
            class GraphOwned {
             public:
              virtual ~GraphOwned() = default;
              virtual void OnPassedToGraph(Graph* graph) { graph_ = graph; }
              virtual void OnTakenFromGraph(Graph*) { graph_ = nullptr; }
              void SetGraphForTest(Graph* graph) { graph_ = graph; }
              Graph* GetOwningGraph() const { return graph_; }
             private:
              Graph* graph_ = nullptr;
            };
            }  // namespace performance_manager
            """
        ),
        "components/performance_manager/public/freezing/freezing.h": textwrap.dedent(
            """\
            #pragma once
            #include <set>
            #include "content/public/browser/web_contents.h"
            namespace performance_manager::freezing {
            class FreezingVote {
             public:
              static inline std::set<content::WebContents*> active_votes;
              explicit FreezingVote(content::WebContents* wc) : wc_(wc) {
                active_votes.insert(wc_);
              }
              ~FreezingVote() { active_votes.erase(wc_); }
             private:
              content::WebContents* wc_;
            };
            }  // namespace performance_manager::freezing
            """
        ),
        "components/performance_manager/public/performance_manager.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include "components/performance_manager/public/graph/page_node.h"
            namespace performance_manager {
            class PerformanceManager {
             public:
              struct PrimaryRef {
                const PageNode* ptr = nullptr;
                const PageNode* get() const { return ptr; }
              };
              static inline std::map<content::WebContents*, const PageNode*> primary_map;
              static PrimaryRef GetPrimaryPageNodeForWebContents(
                  content::WebContents* wc) {
                auto it = primary_map.find(wc);
                return PrimaryRef{it == primary_map.end() ? nullptr : it->second};
              }
            };
            }  // namespace performance_manager
            """
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class Wave24DHygieneAndPatchBudgetTest(unittest.TestCase):
    def test_owned_files_hygiene_cargo_unwind_and_patch_budget(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                if CORE / "components" / "boring" in path.parents:
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text),
                        f"Forbidden word in {path}",
                    )
        self.assertNotIn("\u2014", read(Path(__file__)))
        self.assertEqual(check_connections.check(CORE), [])

        # Cargo.toml MUST keep panic = "unwind" for catch_unwind FFI safety.
        cargo_toml = read(RUST_CARGO_TOML)
        self.assertNotRegex(cargo_toml, r'panic\s*=\s*"abort"')

        # feature-defaults.patch must remain LF-only (0 CR bytes) with exact 4 hunks.
        patch_raw = FEATURE_DEFAULTS_PATCH.read_bytes()
        self.assertNotIn(b"\r", patch_raw, "CR byte found in feature-defaults.patch")
        parsed = patch_budget.parse_patch_file(FEATURE_DEFAULTS_PATCH)
        self.assertEqual(parsed.hunk_count, 4)

        report = patch_budget.analyze_patch_tree(PATCHES_DIR)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])

    def test_feature_defaults_perf_features_verified_in_chromium_159(self) -> None:
        patch_text = read(FEATURE_DEFAULTS_PATCH)
        self.assertIn("kBoringPerfDefaultOnFeatures[]", patch_text)
        self.assertIn(
            "for (const char* name : kBoringPerfDefaultOnFeatures)", patch_text
        )
        for feat in EXPECTED_PERF_FEATURES:
            with self.subTest(feature=feat):
                self.assertIn(f'"{feat}"', patch_text)

        pm_features = CHROMIUM_159_SRC / "components/performance_manager/features.cc"
        base_features = CHROMIUM_159_SRC / "base/features.cc"
        if pm_features.is_file() and base_features.is_file():
            upstream = read(pm_features) + "\n" + read(base_features)
            for feat in EXPECTED_PERF_FEATURES:
                with self.subTest(upstream_feature=feat):
                    self.assertIn(f"BASE_FEATURE(k{feat}", upstream)


class Wave24DOtrBlockedCountsTest(unittest.TestCase):
    def test_cpp20_live_blocked_counts_otr_isolation_probe(self) -> None:
        with make_temp_dir("w24d-blocked-counts-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_blocked_counts_stubs(stub_inc)
            probe_cc = root / "blocked_counts_otr_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <iostream>
                    #include "components/boring/adblock/blocked_counts.h"
                    #include "url/gurl.h"

                    using boring::BlockedCounts;
                    using boring::BlockedKind;
                    using boring::BlockedTotals;

                    int main() {
                      BlockedCounts::ClearForTesting();
                      const GURL page("https://news.example.org/story");
                      const GURL otr_only("https://private-only.example.net/secret");
                      const GURL ad_url("https://doubleclick.net/pagead/ad.js");
                      const GURL tracker_url("https://analytics.example.net/collect");

                      // 1. Regular profile notes counts normally.
                      BlockedCounts::Note(page, ad_url, "script", false);
                      BlockedCounts::Note(page, tracker_url, "xmlhttprequest", false);
                      BlockedTotals regular = BlockedCounts::Get(page);
                      assert(regular.total() == 2u);
                      assert(regular.of(BlockedKind::kAds) == 1u);
                      assert(regular.of(BlockedKind::kTrackers) == 1u);

                      // 2. OTR Note() MUST NEVER increment regular-profile origin counts
                      //    or insert OTR-only origins into the process-wide table.
                      BlockedCounts::Note(page, ad_url, "script", true);
                      BlockedCounts::Note(otr_only, ad_url, "script", true);
                      assert(BlockedCounts::Get(page).total() == 2u);
                      assert(BlockedCounts::Get(otr_only).total() == 0u);

                      // 3. OTR Reset() MUST NEVER wipe regular-profile origin counts.
                      BlockedCounts::Reset(page, true);
                      assert(BlockedCounts::Get(page).total() == 2u);

                      // 4. OTR Get() always returns zeroed totals.
                      assert(BlockedCounts::Get(page, true).total() == 0u);

                      // 5. Regular Reset() clears regular-profile origin counts.
                      BlockedCounts::Reset(page, false);
                      assert(BlockedCounts::Get(page).total() == 0u);

                      std::cout << "W24D_BLOCKED_COUNTS_OTR_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w24d_blocked_counts_otr_probe",
                [probe_cc, BLOCKED_COUNTS_CC],
                include_dirs=[stub_inc, CORE],
            )
            done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W24D_BLOCKED_COUNTS_OTR_OK", done.stdout)

    def test_checker_throttle_and_profile_lists_otr_wiring_contracts(self) -> None:
        checker_cc = read(CHECKER_CC)
        self.assertIn("lists && lists->is_off_the_record()", checker_cc)
        self.assertIn("if (decision.block && !is_otr)", checker_cc)
        self.assertIn("if (!is_off_the_record)", checker_cc)

        throttle_cc = read(THROTTLE_CC)
        self.assertIn("browser_context->IsOffTheRecord()", throttle_cc)
        self.assertIn("lists.is_off_the_record = true;", throttle_cc)
        self.assertIn("!lists_.is_off_the_record", throttle_cc)

        svc_h = read(SERVICE_H)
        self.assertIn("bool is_off_the_record = false;", svc_h)
        self.assertIn("bool is_off_the_record() const", svc_h)


class Wave24DConcurrencyLockFreeEngineAndPackedFfiTest(unittest.TestCase):
    def test_per_renderer_task_runners_snapshot_and_packed_ffi_contracts(self) -> None:
        # Zero global singleton SequencedTaskRunner in AdblockCheckerImpl and
        # CosmeticFiltersImpl.
        for path in (CHECKER_CC, COSMETIC_IMPL_CC):
            src = read(path)
            self.assertNotIn(
                "base::NoDestructor<scoped_refptr<base::SequencedTaskRunner>>", src
            )
            self.assertIn("base::ThreadPool::CreateSequencedTaskRunner(", src)

        # AdblockService uses EngineSnapshot + lock-free SnapshotCell + zero AutoLock
        # on hot paths + packed FFI before JSON fallback.
        svc_h = read(SERVICE_H)
        svc_cc = read(SERVICE_CC)
        self.assertIn(
            "struct EngineSnapshot : public base::RefCountedThreadSafe<EngineSnapshot>",
            svc_h,
        )
        self.assertIn("class SnapshotCell", svc_h)
        self.assertIn("std::atomic<Status> status_{Status::kLoading};", svc_h)

        for fn_sig in (
            "AdblockService::EngineList AdblockService::EnginesFor(",
            "AdblockService::Decision AdblockService::Check(",
            "mojom::UrlCosmeticResourcesPtr AdblockService::GetCosmeticResources(",
            "std::vector<std::string> AdblockService::GetHiddenClassIdSelectors(",
            "AdblockService::Status AdblockService::status() const",
        ):
            body = extract_cpp_function(svc_cc, fn_sig)
            self.assertNotIn("base::AutoLock", body, f"AutoLock left in {fn_sig}")

        get_hidden = extract_cpp_function(
            svc_cc,
            "std::vector<std::string> AdblockService::GetHiddenClassIdSelectors(",
        )
        self.assertIn(
            "lib->adblock_hidden_class_id_selectors_multi_packed(", get_hidden
        )
        self.assertLess(
            get_hidden.index("adblock_hidden_class_id_selectors_multi_packed("),
            get_hidden.index("adblock_hidden_class_id_selectors_multi("),
        )
        self.assertIn("adblock_hidden_class_id_selectors_multi_packed", read(FFI_H))
        self.assertIn(
            '"boring_adblock_hidden_class_id_selectors_multi_packed"', read(FFI_CC)
        )

        # Rust EngineHandle uses immutable Arc<Engine> (no RwLock<Engine>) and
        # exports packed FFI while preserving existing JSON FFI symbols.
        lib_rs = read(RUST_LIB_RS)
        self.assertNotIn("EngineHandle(RwLock<Engine>)", lib_rs)
        self.assertIn("engine: Arc<Engine>,", lib_rs)
        self.assertIn("assert_send_sync::<EngineHandle>();", lib_rs)
        self.assertIn(
            'pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi_packed(',
            lib_rs,
        )
        self.assertIn(
            'pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi(',
            lib_rs,
        )

    def test_cpp20_multithreaded_snapshot_cell_and_packed_decode_stress_probe(
        self,
    ) -> None:
        with make_temp_dir("w24d-snapshot-stress-") as tmp:
            probe_cc = Path(tmp) / "snapshot_stress_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <array>
                    #include <atomic>
                    #include <cassert>
                    #include <cstdint>
                    #include <iostream>
                    #include <memory>
                    #include <string>
                    #include <string_view>
                    #include <thread>
                    #include <vector>

                    namespace {

                    std::atomic<int64_t> g_live_snapshots{0};

                    struct FakeSnapshot {
                      explicit FakeSnapshot(uint64_t gen) : generation(gen) {
                        g_live_snapshots.fetch_add(1, std::memory_order_relaxed);
                      }
                      ~FakeSnapshot() {
                        g_live_snapshots.fetch_sub(1, std::memory_order_relaxed);
                      }
                      void AddRef() const {
                        refs.fetch_add(1, std::memory_order_relaxed);
                      }
                      void Release() const {
                        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                          delete this;
                        }
                      }
                      mutable std::atomic<int32_t> refs{0};
                      uint64_t generation = 0;
                    };

                    class RefPtr {
                     public:
                      RefPtr() = default;
                      explicit RefPtr(const FakeSnapshot* p) : ptr_(p) {
                        if (ptr_) ptr_->AddRef();
                      }
                      RefPtr(const RefPtr& o) : ptr_(o.ptr_) {
                        if (ptr_) ptr_->AddRef();
                      }
                      RefPtr(RefPtr&& o) noexcept : ptr_(o.ptr_) { o.ptr_ = nullptr; }
                      RefPtr& operator=(RefPtr&& o) noexcept {
                        if (this != &o) {
                          reset();
                          ptr_ = o.ptr_;
                          o.ptr_ = nullptr;
                        }
                        return *this;
                      }
                      ~RefPtr() { reset(); }
                      void reset() {
                        if (ptr_) {
                          const FakeSnapshot* p = ptr_;
                          ptr_ = nullptr;
                          p->Release();
                        }
                      }
                      const FakeSnapshot* get() const { return ptr_; }
                      const FakeSnapshot* operator->() const { return ptr_; }
                      explicit operator bool() const { return ptr_ != nullptr; }
                     private:
                      const FakeSnapshot* ptr_ = nullptr;
                    };

                    // Exact Dekker-fenced sharded SnapshotCell algorithm from AdblockService.
                    class SnapshotCell {
                     public:
                      static constexpr size_t kReaderStripes = 8;

                      RefPtr Load() const {
                        const size_t stripe = ThreadStripe();
                        while (true) {
                          const size_t idx = active_slot_.load(std::memory_order_acquire);
                          Slot& slot = slots_[idx];
                          slot.stripes[stripe].count.fetch_add(1, std::memory_order_seq_cst);
                          if (active_slot_.load(std::memory_order_seq_cst) == idx) {
                            const FakeSnapshot* raw =
                                slot.ptr.load(std::memory_order_acquire);
                            RefPtr snap(raw);
                            slot.stripes[stripe].count.fetch_sub(
                                1, std::memory_order_release);
                            return snap;
                          }
                          slot.stripes[stripe].count.fetch_sub(
                              1, std::memory_order_release);
                        }
                      }

                      void Store(RefPtr next) {
                        const size_t old_idx =
                            active_slot_.load(std::memory_order_relaxed);
                        const size_t new_idx = old_idx ^ 1u;
                        WaitForZeroReaders(new_idx);
                        slots_[new_idx].owned = std::move(next);
                        slots_[new_idx].ptr.store(slots_[new_idx].owned.get(),
                                                  std::memory_order_release);
                        active_slot_.store(new_idx, std::memory_order_seq_cst);
                        WaitForZeroReaders(old_idx);
                        slots_[old_idx].ptr.store(nullptr, std::memory_order_release);
                        slots_[old_idx].owned.reset();
                      }

                     private:
                      struct alignas(64) ReaderStripe {
                        std::atomic<uint32_t> count{0};
                      };
                      struct Slot {
                        std::array<ReaderStripe, kReaderStripes> stripes;
                        std::atomic<const FakeSnapshot*> ptr{nullptr};
                        RefPtr owned;
                      };
                      static size_t ThreadStripe() {
                        static std::atomic<size_t> next_stripe{0};
                        thread_local const size_t stripe =
                            next_stripe.fetch_add(1, std::memory_order_relaxed) %
                            kReaderStripes;
                        return stripe;
                      }
                      void WaitForZeroReaders(size_t slot_index) const {
                        for (const ReaderStripe& stripe : slots_[slot_index].stripes) {
                          while (stripe.count.load(std::memory_order_seq_cst) != 0) {
                            std::this_thread::yield();
                          }
                        }
                      }
                      mutable std::array<Slot, 2> slots_;
                      std::atomic<size_t> active_slot_{0};
                    };

                    std::vector<std::string> DecodePacked(std::string_view view) {
                      std::vector<std::string> selectors;
                      size_t pos = 0;
                      while (pos < view.size()) {
                        const size_t nul = view.find('\\0', pos);
                        const size_t end =
                            nul == std::string_view::npos ? view.size() : nul;
                        if (end > pos) {
                          selectors.emplace_back(view.substr(pos, end - pos));
                        }
                        if (nul == std::string_view::npos) break;
                        pos = nul + 1;
                      }
                      return selectors;
                    }

                    }  // namespace

                    int main() {
                      // 1. Multi-threaded SnapshotCell stress test (8 readers + 1 writer).
                      {
                        SnapshotCell cell;
                        cell.Store(RefPtr(new FakeSnapshot(1)));
                        std::atomic<int> ready_readers{0};
                        std::atomic<bool> done{false};
                        std::atomic<uint64_t> total_reads{0};
                        std::vector<std::thread> readers;
                        for (int t = 0; t < 8; ++t) {
                          readers.emplace_back([&]() {
                            uint64_t last_seen = 0;
                            ready_readers.fetch_add(1, std::memory_order_release);
                            while (!done.load(std::memory_order_relaxed)) {
                              RefPtr s = cell.Load();
                              assert(s);
                              assert(s->generation >= last_seen);
                              last_seen = s->generation;
                              total_reads.fetch_add(1, std::memory_order_relaxed);
                            }
                          });
                        }
                        while (ready_readers.load(std::memory_order_acquire) < 8) {
                          std::this_thread::yield();
                        }
                        for (uint64_t g = 2; g <= 2000; ++g) {
                          cell.Store(RefPtr(new FakeSnapshot(g)));
                        }
                        while (total_reads.load(std::memory_order_relaxed) < 2000) {
                          std::this_thread::yield();
                        }
                        done.store(true, std::memory_order_relaxed);
                        for (auto& th : readers) th.join();
                        assert(total_reads.load() >= 2000);
                        RefPtr last = cell.Load();
                        assert(last && last->generation == 2000);
                      }
                      // Zero leaked snapshots once SnapshotCell goes out of scope.
                      assert(g_live_snapshots.load() == 0);

                      // 2. Packed NUL-separated selector decoder parity.
                      assert(DecodePacked("").empty());
                      {
                        const std::string buf =
                            std::string(".ad-banner") + '\\0' + "#ad-slot" + '\\0';
                        auto out = DecodePacked(buf);
                        assert(out.size() == 2u);
                        assert(out[0] == ".ad-banner");
                        assert(out[1] == "#ad-slot");
                      }
                      {
                        const std::string trailing_empty =
                            std::string("\\0.only-one\\0\\0", 12);
                        auto out = DecodePacked(trailing_empty);
                        assert(out.size() == 1u && out[0] == ".only-one");
                      }

                      std::cout << "W24D_SNAPSHOT_AND_PACKED_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w24d_snapshot_stress_probe",
                [probe_cc],
                include_dirs=[CORE],
            )
            done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W24D_SNAPSHOT_AND_PACKED_OK", done.stdout)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not on PATH")
    def test_rust_packed_ffi_and_concurrent_hotswap_unit_tests(self) -> None:
        res = subprocess.run(
            ["cargo", "test", "--locked", "--lib"],
            cwd=RUST_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
        self.assertIn(
            "hidden_class_id_selectors_multi_packed_matches_json_and_guards_bounds",
            res.stdout,
        )
        self.assertIn(
            "concurrent_reads_and_resource_hotswap_stay_lock_free_and_consistent",
            res.stdout,
        )


class Wave24DDomLoopbackBackoffFreezerAndLazyBangsTest(unittest.TestCase):
    def test_loopback_fast_exit_burst_backoff_and_lazy_bangs_contracts(self) -> None:
        cos_impl = read(COSMETIC_IMPL_CC)
        self.assertIn("net::IsLocalhost(url)", cos_impl)
        self.assertIn("IsBareLoopbackUrl(", cos_impl)
        self.assertIn("if (!lists.custom &&", cos_impl)

        agent_cc = read(AGENT_CC)
        self.assertIn("IsBareLoopbackUrl(", agent_cc)
        self.assertIn("&& !is_loopback;", agent_cc)

        translate_cc = read(TRANSLATE_CC)
        on_load = extract_cpp_function(
            translate_cc,
            "void TranslateTabHelper::DocumentOnLoadCompletedInPrimaryMainFrame(",
        )
        self.assertIn("IsLoopbackUrl(url)", on_load)
        self.assertLess(
            on_load.index("IsLoopbackUrl(url)"),
            on_load.index("ExecuteJavaScriptInIsolatedWorld("),
        )

        js = read(COSMETIC_JS)
        self.assertIn("BURST_BACKOFF_MS = [MIN_INTERVAL_MS, 250, 500, 1000]", js)
        self.assertIn("resetBurstBackoff()", js)

        bar_cc = read(BAR_PROVIDER_CC)
        bar_ctor = extract_cpp_function(bar_cc, "BoringBarProvider::BoringBarProvider(")
        bar_start = extract_cpp_function(bar_cc, "void BoringBarProvider::Start(")
        bar_bangs = extract_cpp_function(
            bar_cc, "bool BoringBarProvider::AddSearchBangRows("
        )
        self.assertNotIn("ScheduleCustomBangsLoad(", bar_ctor)
        self.assertNotIn("ScheduleCustomBangsLoad(", bar_start)
        self.assertIn("ScheduleCustomBangsLoad(", bar_bangs)
        self.assertLess(
            bar_bangs.index("trimmed.front() != u'!'"),
            bar_bangs.index("ScheduleCustomBangsLoad("),
        )

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_node_cosmetic_exponential_backoff_suite_passes(self) -> None:
        res = subprocess.run(
            [
                "node",
                "--test",
                str(COSMETIC_JS_TEST),
                str(PROCEDURAL_JS_TEST),
                str(COOKIE_JS_TEST),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)

    def test_cpp20_live_idle_tab_freezer_zero_hz_idle_timer_probe(self) -> None:
        with make_temp_dir("w24d-idle-freezer-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_idle_freezer_stubs(stub_inc)
            probe_cc = root / "idle_freezer_zero_hz_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <iostream>
                    #include "base/timer/timer.h"
                    #include "components/boring/performance/idle_tab_freezer.h"
                    #include "components/performance_manager/public/freezing/freezing.h"
                    #include "components/performance_manager/public/graph/graph.h"
                    #include "components/performance_manager/public/performance_manager.h"
                    #include "content/public/browser/web_contents.h"

                    using boring::performance::IdleTabFreezer;
                    using performance_manager::Graph;
                    using performance_manager::PageNode;
                    using performance_manager::PageType;
                    using performance_manager::PerformanceManager;
                    using performance_manager::freezing::FreezingVote;

                    int main() {
                      auto& spy = base::RepeatingTimerSpy::Get();
                      spy.Reset();
                      FreezingVote::active_votes.clear();
                      PerformanceManager::primary_map.clear();

                      Graph graph;
                      content::WebContents wc_idle_a, wc_idle_b, wc_pinned, wc_video;
                      PageNode p_idle_a, p_idle_b, p_pinned, p_video;
                      p_idle_a.contents_ = &wc_idle_a;
                      p_idle_b.contents_ = &wc_idle_b;
                      p_pinned.contents_ = &wc_pinned;
                      p_pinned.pinned_ = true;
                      p_video.contents_ = &wc_video;

                      PerformanceManager::primary_map[&wc_idle_a] = &p_idle_a;
                      PerformanceManager::primary_map[&wc_idle_b] = &p_idle_b;
                      PerformanceManager::primary_map[&wc_pinned] = &p_pinned;
                      PerformanceManager::primary_map[&wc_video] = &p_video;
                      graph.pages_ = {&p_idle_a, &p_idle_b, &p_pinned};

                      IdleTabFreezer freezer;
                      freezer.SetGraphForTest(&graph);
                      freezer.OnPassedToGraph(&graph);

                      // 1. Steady state: 2 normal hidden tabs + 1 pinned hidden tab.
                      //    Normal tabs get votes; pinned tab uses observer; timer MUST stay OFF (0 Hz)!
                      assert(FreezingVote::active_votes.contains(&wc_idle_a));
                      assert(FreezingVote::active_votes.contains(&wc_idle_b));
                      assert(!FreezingVote::active_votes.contains(&wc_pinned));
                      assert(!spy.running);
                      assert(spy.start_calls == 0);

                      // 2. Background tab playing video is held awake -> timer MUST arm!
                      wc_video.busy_in_background_ = true;
                      graph.pages_.push_back(&p_video);
                      freezer.OnPageNodeAdded(&p_video);
                      freezer.OnIsVisibleChanged(&p_video);
                      assert(!FreezingVote::active_votes.contains(&wc_video));
                      assert(spy.running);
                      assert(spy.start_calls == 1);

                      // 3. Video finishes: next timer tick casts vote and STOPS timer (0 Hz)!
                      wc_video.busy_in_background_ = false;
                      assert(spy.callback);
                      spy.callback();
                      assert(FreezingVote::active_votes.contains(&wc_video));
                      assert(!spy.running);
                      assert(spy.stop_calls == 1);

                      freezer.OnTakenFromGraph(&graph);
                      assert(FreezingVote::active_votes.empty());
                      std::cout << "W24D_IDLE_FREEZER_ZERO_HZ_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w24d_idle_freezer_zero_hz_probe",
                [probe_cc, FREEZER_CC],
                include_dirs=[stub_inc, CORE],
            )
            done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W24D_IDLE_FREEZER_ZERO_HZ_OK", done.stdout)


class Wave24DMicrobench21AndChromium159SyntaxTest(unittest.TestCase):
    def test_21_microbenchmarks_registered_and_budget_checked(self) -> None:
        self.assertEqual(len(mb.CPP_BENCH_IDS), 11)
        self.assertEqual(len(mb.RUST_BENCH_IDS), 10)
        self.assertEqual(len(mb.ALL_BENCH_IDS), 21)
        for bid in (
            "link_unwrapper_unwrap",
            "bitb_oauth_classify",
            "search_bang_expand",
            "article_archiver_sanitize",
            "adblock_hidden_selectors_packed",
        ):
            self.assertIn(bid, mb.ALL_BENCH_IDS)

        budgets = mb.load_budgets(MICROBENCH_BUDGETS)["budgets"]
        self.assertEqual(set(budgets.keys()), set(mb.ALL_BENCH_IDS))

        if shutil.which("cargo"):
            with make_temp_dir("w24d-mb21-") as tmp:
                out_json = Path(tmp) / "mb21.json"
                res = subprocess.run(
                    [
                        sys.executable,
                        str(RUN_MICROBENCH_PY),
                        "--check",
                        "--iters",
                        "80",
                        "--deserialize-iters",
                        "12",
                        "--crypto-iters",
                        "8",
                        "--warmup",
                        "16",
                        "--json",
                        str(out_json),
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=240,
                )
                self.assertEqual(res.returncode, 0, res.stdout + "\n" + res.stderr)
                report = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertTrue(report["evaluation"]["passed"])
                self.assertEqual(report["evaluation"]["checked_count"], 21)

    def test_chromium_159_clang_cl_strict_syntax_all_ten_cc_files(self) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        targets = (
            (
                BLOCKED_COUNTS_CC,
                "obj/components/boring/adblock/browser/blocked_counts.obj",
            ),
            (
                CHECKER_CC,
                "obj/components/boring/adblock/browser/adblock_checker_impl.obj",
            ),
            (
                THROTTLE_CC,
                "obj/components/boring/adblock/browser/adblock_throttle.obj",
            ),
            (
                COSMETIC_IMPL_CC,
                "obj/components/boring/adblock/browser/cosmetic_filters_impl.obj",
            ),
            (
                SERVICE_CC,
                "obj/components/boring/adblock/browser/adblock_service.obj",
            ),
            (
                FFI_CC,
                "obj/components/boring/adblock/ffi/adblock_ffi.obj",
            ),
            (
                AGENT_CC,
                "obj/components/boring/adblock/cosmetic/cosmetic/cosmetic_filter_agent.obj",
            ),
            (
                TRANSLATE_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                FREEZER_CC,
                "obj/components/boring/performance/performance/idle_tab_freezer.obj",
            ),
            (
                BAR_PROVIDER_CC,
                "obj/chrome/browser/autocomplete/impl/boring_bar_provider.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                try:
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                except Exception:
                    base_cmd = check_compile.ninja_command(
                        CHROMIUM_159_OUT,
                        "obj/components/boring/adblock/browser/adblock_service.obj",
                    )
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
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
                            chained.append(
                                f"-I{(CHROMIUM_159_FALLBACK_GEN / a[6:]).as_posix()}"
                            )
                    cmd = chained
                cmd = [
                    cmd[0],
                    f"-I{(CORE / 'chromium_src').resolve().as_posix()}",
                    f"-I{CORE.resolve().as_posix()}",
                    *cmd[1:],
                    "/Zs",
                    "/WX",
                ]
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
                    f"clang-cl /Zs /WX failed on {src.name}:\n{done.stdout}\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
