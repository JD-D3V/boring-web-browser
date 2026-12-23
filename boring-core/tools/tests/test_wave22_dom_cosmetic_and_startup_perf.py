#!/usr/bin/env python3
"""Wave 22B offline verification suite: Chrome DOM Parity (cosmetic_filters.js
Burst Disconnect), Rust Multi-Engine Cosmetic FFI, OTR Adblock Disk-Leak Guards,
and Lazy Startup (ContainerService async load, FolderCopy/FolderSyncService
gating, BoringPolicyPrefStore shared RegistryWatcherHub).

100% offline: never launches visible browser windows, never makes network
calls, and accesses E:\\ung-159-112 strictly READ-ONLY.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave22_dom_cosmetic_and_startup_perf.py -v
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
REPO = CORE.parent
BORING = CORE / "components" / "boring"
ADBLOCK_DIR = BORING / "adblock"
COSMETIC_DIR = ADBLOCK_DIR / "cosmetic"
CONTAINERS_DIR = BORING / "containers"
FOLDER_COPY_DIR = BORING / "folder_copy"
POLICY_DIR = BORING / "policy"
RUST_DIR = CORE / "rust"
BENCH_DIR = TOOLS / "bench"

for _p in (str(TESTS), str(TOOLS), str(BENCH_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402
import run_microbench as mb  # noqa: E402

COSMETIC_JS = COSMETIC_DIR / "cosmetic_filters.js"
COSMETIC_JS_TEST = COSMETIC_DIR / "test_cosmetic_filters.js"
PROCEDURAL_JS_TEST = COSMETIC_DIR / "test_procedural_filters.js"
COOKIE_JS_TEST = COSMETIC_DIR / "test_cookie_reject.js"

RUST_LIB_RS = RUST_DIR / "src" / "lib.rs"
RUST_BENCH_RS = RUST_DIR / "src" / "bin" / "bench_adblock.rs"
RUST_CARGO_TOML = RUST_DIR / "Cargo.toml"
MICROBENCH_PY = BENCH_DIR / "run_microbench.py"
MICROBENCH_BUDGETS = TOOLS / "testdata" / "microbench_budgets.json"

ADBLOCK_FFI_H = ADBLOCK_DIR / "adblock_ffi.h"
ADBLOCK_FFI_CC = ADBLOCK_DIR / "adblock_ffi.cc"
ADBLOCK_SVC_H = ADBLOCK_DIR / "adblock_service.h"
ADBLOCK_SVC_CC = ADBLOCK_DIR / "adblock_service.cc"
ELEMENT_PICKER_CC = ADBLOCK_DIR / "element_picker.cc"
CUSTOM_RULES_CC = ADBLOCK_DIR / "custom_rules.cc"

CONTAINER_SVC_H = CONTAINERS_DIR / "container_service.h"
CONTAINER_SVC_CC = CONTAINERS_DIR / "container_service.cc"
CONTAINER_ROUTER_CC = CONTAINERS_DIR / "container_partition_router.cc"
CONTAINER_PROXY_CC = CONTAINERS_DIR / "container_proxy.cc"
CONTAINER_MODEL_CC = CONTAINERS_DIR / "container_model.cc"
CONTAINER_STORE_CC = CONTAINERS_DIR / "container_store.cc"

FOLDER_COPY_CC = FOLDER_COPY_DIR / "folder_copy.cc"
FOLDER_SYNC_CC = FOLDER_COPY_DIR / "folder_sync_service.cc"

POLICY_MAP_CC = POLICY_DIR / "policy_mapping.cc"
POLICY_STORE_H = POLICY_DIR / "boring_policy_pref_store.h"
POLICY_STORE_CC = POLICY_DIR / "boring_policy_pref_store.cc"

OWNED_FILES = (
    COSMETIC_JS,
    COSMETIC_JS_TEST,
    PROCEDURAL_JS_TEST,
    RUST_LIB_RS,
    RUST_BENCH_RS,
    ADBLOCK_FFI_H,
    ADBLOCK_FFI_CC,
    ADBLOCK_SVC_H,
    ADBLOCK_SVC_CC,
    ELEMENT_PICKER_CC,
    CUSTOM_RULES_CC,
    CONTAINER_SVC_H,
    CONTAINER_SVC_CC,
    FOLDER_COPY_CC,
    FOLDER_SYNC_CC,
    POLICY_STORE_H,
    POLICY_STORE_CC,
    MICROBENCH_PY,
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

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)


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


def _write_async_container_stubs(root: Path) -> None:
    """Chromium 159 interface-exact stubs with separate UI and IO task queues
    to verify true asynchronous ContainerService startup, ready callbacks,
    pre-load mutation preservation, teardown safety, and ContainerProxyBridge
    re-push once boring_containers.json finishes loading."""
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
            #include <functional>
            #include <tuple>
            #include <type_traits>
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
            #include <memory>
            #include "base/functional/callback.h"
            #include "base/memory/scoped_refptr.h"
            #define FROM_HERE 0
            namespace base {
            class SequencedTaskRunner {
             public:
              static inline std::shared_ptr<SequencedTaskRunner> ui_runner;
              static inline std::shared_ptr<SequencedTaskRunner> io_runner;

              static bool HasCurrentDefault() { return static_cast<bool>(ui_runner); }
              static scoped_refptr<SequencedTaskRunner> GetCurrentDefault() {
                return scoped_refptr<SequencedTaskRunner>(ui_runner);
              }
              bool PostTask(int, OnceClosure task) {
                tasks.push_back(std::move(task));
                return true;
              }
              size_t RunAll() {
                size_t count = 0;
                while (!tasks.empty()) {
                  OnceClosure t = std::move(tasks.front());
                  tasks.pop_front();
                  if (t) std::move(t).Run();
                  ++count;
                }
                return count;
              }
              std::deque<OnceClosure> tasks;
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
                if (!SequencedTaskRunner::io_runner) {
                  SequencedTaskRunner::io_runner =
                      std::make_shared<SequencedTaskRunner>();
                }
                return scoped_refptr<SequencedTaskRunner>(
                    SequencedTaskRunner::io_runner);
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
             private:
              void Parse() {
                auto pos = spec_.find("://");
                if (pos == std::string::npos || pos == 0) { valid_ = false; return; }
                scheme_ = spec_.substr(0, pos);
                auto start = pos + 3;
                auto end = spec_.find_first_of("/?#", start);
                host_ = end == std::string::npos ? spec_.substr(start)
                                                 : spec_.substr(start, end - start);
                valid_ = !scheme_.empty();
              }
              std::string spec_, scheme_, host_;
              bool valid_ = false;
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
             private:
              Preference dummy_pref_;
              std::map<std::string, bool> bool_prefs_;
              std::set<std::string> managed_prefs_;
            };
            """
        ),
        "components/proxy_config/proxy_config_pref_names.h": (
            '#pragma once\nnamespace proxy_config::prefs { inline constexpr char kProxy[] = "proxy"; }\n'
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
        "net/traffic_annotation/network_traffic_annotation.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace net {
            struct NetworkTrafficAnnotationTag { std::string unique_id; };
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
            struct PipeState { T* impl = nullptr; std::shared_ptr<T> owned_sink; };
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
                if (callback) std::move(callback).Run();
              }
              std::vector<net::ProxyConfigWithAnnotation> updates_;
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


def _write_policy_hub_stubs(root: Path) -> None:
    """Minimal Chromium 159 stubs for live-testing BoringPolicyPrefStore's
    shared process-wide RegistryWatcherHub deduplication."""
    files: dict[str, str] = {
        "build/build_config.h": textwrap.dedent(
            """\
            #pragma once
            #define BUILDFLAG_INTERNAL_IS_WIN() (1)
            #define BUILDFLAG(flag) BUILDFLAG_INTERNAL_##flag()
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
              T* get() const { return ptr_; }
              T* operator->() const { return ptr_; }
              operator T*() const { return ptr_; }
             private:
              T* ptr_ = nullptr;
            };
            """
        ),
        "base/memory/scoped_refptr.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstddef>
            template <typename T>
            class scoped_refptr {
             public:
              scoped_refptr() = default;
              scoped_refptr(std::nullptr_t) : ptr_(nullptr) {}
              explicit scoped_refptr(T* p) : ptr_(p) {
                if (ptr_) ptr_->AddRef();
              }
              scoped_refptr(const scoped_refptr& o) : ptr_(o.ptr_) {
                if (ptr_) ptr_->AddRef();
              }
              scoped_refptr(scoped_refptr&& o) noexcept : ptr_(o.ptr_) {
                o.ptr_ = nullptr;
              }
              scoped_refptr& operator=(const scoped_refptr& o) {
                if (this != &o) {
                  reset();
                  ptr_ = o.ptr_;
                  if (ptr_) ptr_->AddRef();
                }
                return *this;
              }
              ~scoped_refptr() { reset(); }
              void reset() {
                if (ptr_) {
                  T* p = ptr_;
                  ptr_ = nullptr;
                  p->Release();
                }
              }
              T* get() const { return ptr_; }
              T* operator->() const { return ptr_; }
              explicit operator bool() const { return ptr_ != nullptr; }
             private:
              T* ptr_ = nullptr;
            };
            namespace base {
            template <typename T>
            scoped_refptr<T> WrapRefCounted(T* p) { return scoped_refptr<T>(p); }
            }  // namespace base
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
              T* get() { return ptr_; }
             private:
              T* ptr_;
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
            using OnceClosure = std::function<void()>;
            }  // namespace base
            """
        ),
        "base/functional/bind.h": textwrap.dedent(
            """\
            #pragma once
            #include <tuple>
            #include <utility>
            #include "base/functional/callback.h"
            #include "base/memory/weak_ptr.h"
            namespace base {
            template <typename Obj, typename... MArgs, typename... Bound>
            OnceClosure BindOnce(void (Obj::*method)(MArgs...),
                                 WeakPtr<Obj> weak,
                                 Bound... bound) {
              return [method, weak = std::move(weak),
                      tup = std::make_tuple(std::move(bound)...)]() mutable {
                if (!weak) return;
                Obj* obj = weak.get();
                std::apply(
                    [&](auto&&... b) { (obj->*method)(std::forward<decltype(b)>(b)...); },
                    std::move(tup));
              };
            }
            }  // namespace base
            """
        ),
        "base/observer_list.h": textwrap.dedent(
            """\
            #pragma once
            #include <algorithm>
            #include <vector>
            namespace base {
            template <typename T, bool check_empty = false>
            class ObserverList {
             public:
              void AddObserver(T* obs) { list_.push_back(obs); }
              void RemoveObserver(T* obs) { std::erase(list_, obs); }
              bool empty() const { return list_.empty(); }
              struct Iter {
                typename std::vector<T*>::const_iterator it;
                T& operator*() const { return **it; }
                Iter& operator++() { ++it; return *this; }
                bool operator!=(const Iter& o) const { return it != o.it; }
              };
              Iter begin() const { return {list_.begin()}; }
              Iter end() const { return {list_.end()}; }
             private:
              std::vector<T*> list_;
            };
            }  // namespace base
            """
        ),
        "base/scoped_observation.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            template <typename Source, typename Observer>
            class ScopedObservation {
             public:
              explicit ScopedObservation(Observer* obs) : obs_(obs) {}
              ~ScopedObservation() { Reset(); }
              void Observe(Source* src) {
                Reset();
                src_ = src;
                if (src_) src_->AddObserver(obs_);
              }
              void Reset() {
                if (src_) {
                  src_->RemoveObserver(obs_);
                  src_ = nullptr;
                }
              }
             private:
              Observer* obs_;
              Source* src_ = nullptr;
            };
            }  // namespace base
            """
        ),
        "base/strings/utf_string_conversions.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <string_view>
            namespace base {
            inline std::wstring UTF8ToWide(std::string_view utf8) {
              return std::wstring(utf8.begin(), utf8.end());
            }
            }  // namespace base
            """
        ),
        "base/task/sequenced_task_runner.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            class SequencedTaskRunner {
             public:
              static inline bool has_default = true;
              static bool HasCurrentDefault() { return has_default; }
            };
            }  // namespace base
            """
        ),
        "base/values.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <string>
            #include <variant>
            namespace base {
            class Value {
             public:
              Value() : data_(false) {}
              explicit Value(bool b) : data_(b) {}
              explicit Value(int i) : data_(i) {}
              bool is_bool() const { return std::holds_alternative<bool>(data_); }
              bool GetBool() const { return std::get<bool>(data_); }
              bool is_int() const { return std::holds_alternative<int>(data_); }
              int GetInt() const { return std::get<int>(data_); }
              bool operator==(const Value& o) const = default;
             private:
              std::variant<bool, int> data_;
            };
            class DictValue {
             public:
              void Merge(DictValue other) {
                for (auto& [k, v] : other.map_) map_[k] = std::move(v);
              }
              std::map<std::string, Value> map_;
            };
            }  // namespace base
            """
        ),
        "components/prefs/pref_value_map.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <string>
            #include <string_view>
            #include <vector>
            #include "base/values.h"
            class PrefValueMap {
             public:
              void SetBoolean(std::string_view key, bool val) {
                vals_[std::string(key)] = base::Value(val);
              }
              void SetInteger(std::string_view key, int val) {
                vals_[std::string(key)] = base::Value(val);
              }
              bool GetValue(std::string_view key, const base::Value** result) const {
                auto it = vals_.find(std::string(key));
                if (it == vals_.end()) return false;
                if (result) *result = &it->second;
                return true;
              }
              void GetDifferingKeys(const PrefValueMap* other,
                                    std::vector<std::string>* out) const {
                for (const auto& [k, v] : vals_) {
                  auto it = other->vals_.find(k);
                  if (it == other->vals_.end() || !(it->second == v)) {
                    out->push_back(k);
                  }
                }
                for (const auto& [k, _] : other->vals_) {
                  if (!vals_.contains(k)) out->push_back(k);
                }
              }
              void Swap(PrefValueMap* other) { vals_.swap(other->vals_); }
              base::DictValue AsDict() const {
                base::DictValue d;
                d.map_ = vals_;
                return d;
              }
             private:
              std::map<std::string, base::Value> vals_;
            };
            """
        ),
        "components/prefs/pref_store.h": textwrap.dedent(
            """\
            #pragma once
            #include <atomic>
            #include <string_view>
            #include "base/values.h"
            class PrefStore {
             public:
              class Observer {
               public:
                virtual ~Observer() = default;
                virtual void OnPrefValueChanged(std::string_view key) = 0;
                virtual void OnInitializationCompleted(bool succeeded) = 0;
              };
              void AddRef() { ++refs_; }
              void Release() {
                if (--refs_ == 0) delete this;
              }
              virtual void AddObserver(Observer*) = 0;
              virtual void RemoveObserver(Observer*) = 0;
              virtual bool HasObservers() const = 0;
              virtual bool IsInitializationComplete() const = 0;
              virtual bool GetValue(std::string_view key,
                                    const base::Value** result) const = 0;
              virtual base::DictValue GetValues() const = 0;
             protected:
              virtual ~PrefStore() = default;
             private:
              std::atomic<int> refs_{0};
            };
            """
        ),
        "base/win/registry.h": textwrap.dedent(
            """\
            #pragma once
            #include <windows.h>
            #include <map>
            #include <string>
            #include "base/functional/callback.h"
            namespace base::win {
            struct FakeRegistrySpy {
              static FakeRegistrySpy& Get() {
                static FakeRegistrySpy spy;
                return spy;
              }
              void Reset() {
                watch_open_calls = 0;
                start_watching_calls = 0;
                live_watch_handles = 0;
                hklm_cb = nullptr;
                hkcu_cb = nullptr;
                hklm_dwords.clear();
                hkcu_dwords.clear();
              }
              int watch_open_calls = 0;
              int start_watching_calls = 0;
              int live_watch_handles = 0;
              OnceClosure hklm_cb;
              OnceClosure hkcu_cb;
              std::map<std::wstring, DWORD> hklm_dwords;
              std::map<std::wstring, DWORD> hkcu_dwords;
            };
            class RegKey {
             public:
              RegKey() = default;
              ~RegKey() { Close(); }
              LONG Open(HKEY root, const wchar_t* subkey, REGSAM access) {
                Close();
                root_ = root;
                is_watch_ = (access & KEY_NOTIFY) != 0;
                valid_ = true;
                if (is_watch_) {
                  ++FakeRegistrySpy::Get().watch_open_calls;
                  ++FakeRegistrySpy::Get().live_watch_handles;
                }
                (void)subkey;
                return ERROR_SUCCESS;
              }
              void Close() {
                if (valid_ && is_watch_) {
                  --FakeRegistrySpy::Get().live_watch_handles;
                }
                valid_ = false;
                is_watch_ = false;
              }
              bool Valid() const { return valid_; }
              LONG ReadValueDW(const wchar_t* name, DWORD* out) const {
                const auto& m = (root_ == HKEY_LOCAL_MACHINE)
                                    ? FakeRegistrySpy::Get().hklm_dwords
                                    : FakeRegistrySpy::Get().hkcu_dwords;
                auto it = m.find(name);
                if (it == m.end()) return ERROR_FILE_NOT_FOUND;
                *out = it->second;
                return ERROR_SUCCESS;
              }
              bool StartWatching(OnceClosure cb) {
                ++FakeRegistrySpy::Get().start_watching_calls;
                if (root_ == HKEY_LOCAL_MACHINE) {
                  FakeRegistrySpy::Get().hklm_cb = std::move(cb);
                } else {
                  FakeRegistrySpy::Get().hkcu_cb = std::move(cb);
                }
                return true;
              }
             private:
              HKEY root_ = nullptr;
              bool valid_ = false;
              bool is_watch_ = false;
            };
            }  // namespace base::win
            """
        ),
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class Wave22BHygieneAndPatchBudgetTest(unittest.TestCase):
    def test_owned_files_hygiene_and_wave22a_compatible_patch_budget(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM: {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                if CORE / "components" / "boring" in path.parents:
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text),
                        f"Forbidden word in {path}",
                    )
        self.assertNotIn("\u2014", read(Path(__file__)))
        self.assertEqual(check_connections.check(CORE), [])

        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 74)

        cargo_toml = read(RUST_CARGO_TOML)
        self.assertNotRegex(cargo_toml, r'panic\s*=\s*"abort"')


class Wave22BCosmeticJsBurstDisconnectTest(unittest.TestCase):
    def test_cosmetic_filters_js_burst_disconnect_and_leaf_guard_contracts(
        self,
    ) -> None:
        js = read(COSMETIC_JS)
        self.assertIn("BURST_RECORD_THRESHOLD = 16", js)
        self.assertIn("BURST_PENDING_THRESHOLD = 64", js)
        self.assertIn("if (root.childElementCount > 0)", js)
        self.assertIn("observer.disconnect()", js)
        self.assertIn("observer.observe(doc, OBSERVER_OPTIONS)", js)
        self.assertIn(
            "seenClasses.size + seenIds.size > MAX_SEEN_NAMES &&",
            js,
        )
        self.assertIn("filters.length === 0", js)
        self.assertIn("if (scanAll)", js)

    @unittest.skipUnless(shutil.which("node"), "node is not on PATH")
    def test_node_cosmetic_burst_and_regression_suites_pass(self) -> None:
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


class Wave22BRustMultiEngineCosmeticFfiTest(unittest.TestCase):
    def test_rust_and_cpp_multi_engine_cosmetic_contracts(self) -> None:
        lib_rs = read(RUST_LIB_RS)
        for sym in (
            'pub unsafe extern "C" fn boring_adblock_url_cosmetic_resources_multi(',
            'pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi(',
            'pub unsafe extern "C" fn boring_adblock_url_cosmetic_resources(',
            'pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors(',
        ):
            self.assertIn(sym, lib_rs, sym)

        url_multi = lib_rs.split(
            'pub unsafe extern "C" fn boring_adblock_url_cosmetic_resources_multi(', 1
        )[1].split(
            'pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi(',
            1,
        )[0]
        self.assertIn("BORING_ADBLOCK_MAX_MULTI_ENGINES", url_multi)
        self.assertIn("catch_unwind", url_multi)
        self.assertIn("FastHostBuildHasher", url_multi)
        self.assertIn("hide_selectors.remove(exception)", url_multi)

        hid_multi = lib_rs.split(
            'pub unsafe extern "C" fn boring_adblock_hidden_class_id_selectors_multi(',
            1,
        )[1].split('pub unsafe extern "C" fn boring_adblock_string_free(', 1)[0]
        self.assertIn("BORING_ADBLOCK_MAX_MULTI_ENGINES", hid_multi)
        self.assertIn("catch_unwind", hid_multi)
        self.assertIn("FastHostBuildHasher", hid_multi)

        ffi_h = read(ADBLOCK_FFI_H)
        ffi_cc = read(ADBLOCK_FFI_CC)
        svc_cc = read(ADBLOCK_SVC_CC)
        self.assertIn("adblock_url_cosmetic_resources_multi", ffi_h)
        self.assertIn("adblock_hidden_class_id_selectors_multi", ffi_h)
        self.assertIn('"boring_adblock_url_cosmetic_resources_multi"', ffi_cc)
        self.assertIn('"boring_adblock_hidden_class_id_selectors_multi"', ffi_cc)

        get_cosmetic = extract_cpp_function(
            svc_cc,
            "mojom::UrlCosmeticResourcesPtr AdblockService::GetCosmeticResources(",
        )
        self.assertIn("lib->adblock_url_cosmetic_resources_multi(", get_cosmetic)
        self.assertIn("MoveStrings(*dict,", get_cosmetic)
        self.assertLess(
            get_cosmetic.index("EnginesFor(lists)"),
            get_cosmetic.index("const BoringLibrary* lib = GetBoringLibrary();"),
        )

        get_hidden = extract_cpp_function(
            svc_cc,
            "std::vector<std::string> AdblockService::GetHiddenClassIdSelectors(",
        )
        self.assertIn("lib->adblock_hidden_class_id_selectors_multi(", get_hidden)
        self.assertLess(
            get_hidden.index("EnginesFor(lists)"),
            get_hidden.index("const BoringLibrary* lib = GetBoringLibrary();"),
        )

        # Microbench registration covers all 4 new Wave 22B benchmarks.
        budgets_doc = json.loads(read(MICROBENCH_BUDGETS))
        for bid in (
            "boring_adblock_url_cosmetic_resources_multi_2",
            "boring_adblock_hidden_class_id_selectors",
            "boring_adblock_hidden_class_id_selectors_multi_2",
            "boring_adblock_check_rules",
        ):
            self.assertIn(bid, mb.RUST_BENCH_IDS)
            self.assertIn(bid, budgets_doc["budgets"])

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not on PATH")
    def test_rust_multi_engine_cosmetic_parity_and_speedup(self) -> None:
        unit = subprocess.run(
            ["cargo", "test", "--locked", "--lib", "_multi"],
            cwd=RUST_DIR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(unit.returncode, 0, unit.stdout + "\n" + unit.stderr)

        res = mb.run_rust_benchmarks(iters=200, deserialize_iters=20, warmup=32)
        benches = res["benchmarks"]
        for bid in (
            "boring_adblock_url_cosmetic_resources",
            "boring_adblock_url_cosmetic_resources_multi_2",
            "boring_adblock_hidden_class_id_selectors",
            "boring_adblock_hidden_class_id_selectors_multi_2",
            "boring_adblock_check_rules",
        ):
            self.assertIn(bid, benches, bid)
            self.assertGreater(float(benches[bid]["ops_per_sec"]), 0.0, bid)

        # Multi-engine hidden class/id FFI (1 conversion of 200 classes / 50 ids / 20 exc)
        # must beat 2x single-engine FFI calls.
        hid_single = float(
            benches["boring_adblock_hidden_class_id_selectors"]["p50_us"]
        )
        hid_multi2 = float(
            benches["boring_adblock_hidden_class_id_selectors_multi_2"]["p50_us"]
        )
        self.assertLess(
            hid_multi2,
            hid_single * 1.9,
            f"hidden multi_2 ({hid_multi2} us) did not beat 2x single ({2 * hid_single} us)",
        )


class Wave22BOtrAdblockDiskLeakGuardsTest(unittest.TestCase):
    def test_element_picker_and_custom_rules_block_otr_disk_writes(self) -> None:
        picker_cc = read(ELEMENT_PICKER_CC)
        on_picked = extract_cpp_function(picker_cc, "void OnPicked(")
        self.assertIn("context->IsOffTheRecord()", on_picked)
        self.assertLess(
            on_picked.index("IsOffTheRecord()"),
            on_picked.index("AddCustomRule("),
        )
        start_picker = extract_cpp_function(picker_cc, "void StartElementPicker(")
        self.assertIn("context->IsOffTheRecord()", start_picker)

        custom_cc = read(CUSTOM_RULES_CC)
        add_rule = extract_cpp_function(custom_cc, "bool AddCustomRule(")
        self.assertIn("context->IsOffTheRecord()", add_rule)
        self.assertLess(
            add_rule.index("IsOffTheRecord()"),
            add_rule.index("prefs->SetString("),
        )

        remove_list = extract_cpp_function(custom_cc, "void RemoveUserList(")
        self.assertIn("context->IsOffTheRecord()", remove_list)
        self.assertLess(
            remove_list.index("IsOffTheRecord()"),
            remove_list.index("ScopedListPrefUpdate"),
        )

        refresh_lists = extract_cpp_function(custom_cc, "void MaybeRefreshUserLists(")
        self.assertIn("context->IsOffTheRecord()", refresh_lists)


class Wave22BLazyStartupProbesAndContractsTest(unittest.TestCase):
    def test_folder_copy_and_folder_sync_start_gate_and_post_best_effort(self) -> None:
        fc_cc = read(FOLDER_COPY_CC)
        fc_start = extract_cpp_function(fc_cc, "void FolderCopy::Start(")
        self.assertIn("IsFolderCopyConfigured(", fc_start)
        self.assertIn("base::TaskPriority::BEST_EFFORT", fc_start)
        self.assertIn("content::GetUIThreadTaskRunner(", fc_start)
        self.assertNotIn("BookmarkModelFactory::GetForBrowserContext(", fc_start)
        self.assertIn("kBoringFolderCopyDir", fc_cc)
        self.assertIn("kFolderCopyDirSwitch", fc_cc)
        # FolderCopy::Get still lazily initializes when user visits Protection UI.
        fc_get = extract_cpp_function(fc_cc, "FolderCopy* FolderCopy::Get(")
        self.assertIn("raw->Init();", fc_get)

        fs_cc = read(FOLDER_SYNC_CC)
        fs_start = extract_cpp_function(fs_cc, "void FolderSyncService::Start(")
        self.assertIn("IsFolderSyncEnabledInPrefs(", fs_start)
        self.assertIn("base::TaskPriority::BEST_EFFORT", fs_start)
        self.assertIn("content::GetUIThreadTaskRunner(", fs_start)
        self.assertNotIn("BookmarkModelFactory::GetForBrowserContext(", fs_start)
        self.assertIn("kBoringFolderSyncEnabled", fs_cc)
        fs_get = extract_cpp_function(
            fs_cc, "FolderSyncService* FolderSyncService::Get("
        )
        self.assertIn("raw->Init();", fs_get)

    def test_cpp20_container_service_async_load_ready_callback_and_proxy_repush(
        self,
    ) -> None:
        # Verify ContainerService constructor performs zero synchronous disk loads.
        ctor_body = extract_cpp_function(
            read(CONTAINER_SVC_CC),
            "ContainerService::ContainerService(",
        )
        self.assertNotIn("LoadContainerStoreFile(", ctor_body)
        self.assertIn("StartAsyncLoad(", ctor_body)

        with make_temp_dir("w22b-container-async-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_async_container_stubs(stub_inc)
            probe_cc = root / "w22b_container_async_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <filesystem>
                    #include <iostream>
                    #include <memory>
                    #include <string>

                    #include "base/files/file_path.h"
                    #include "base/task/sequenced_task_runner.h"
                    #include "components/boring/containers/container_proxy.h"
                    #include "components/boring/containers/container_service.h"
                    #include "components/boring/containers/container_store.h"
                    #include "content/public/browser/browser_context.h"
                    #include "services/network/public/mojom/network_context.mojom.h"
                    #include "url/gurl.h"

                    using namespace boring::containers;

                    int main(int argc, char** argv) {
                      assert(argc == 2);
                      const std::filesystem::path base_dir(argv[1]);
                      const std::filesystem::path profile_dir = base_dir / "profile";
                      std::filesystem::create_directories(profile_dir);

                      // Seed boring_containers.json with a saved SOCKS5 proxy on "work" and
                      // a site rule "corp.example -> work".
                      {
                        ContainerModel seed = ContainerModel::CreateWithDefaultPresets(1000);
                        auto s5 = ParseContainerProxySpec("socks5://127.0.0.1:1080");
                        assert(s5.ok());
                        assert(seed.SetContainerProxy("work", s5.config, 1001) ==
                               ContainerStatus::kOk);
                        assert(seed.SetSiteRule("corp.example", "work", true, 1002) ==
                               ContainerStatus::kOk);
                        assert(SaveContainerStoreFile(ProfileStorePathUtf8(profile_dir.string()),
                                                      seed, true) == StoreIoStatus::kOk);
                      }

                      auto ui_runner = std::make_shared<base::SequencedTaskRunner>();
                      auto io_runner = std::make_shared<base::SequencedTaskRunner>();
                      base::SequencedTaskRunner::ui_runner = ui_runner;
                      base::SequencedTaskRunner::io_runner = io_runner;

                      // 1. Construct ContainerService: ZERO sync disk I/O on UI thread!
                      content::BrowserContext ctx(profile_dir.string(), /*otr=*/false);
                      ContainerService* svc = ContainerService::GetForBrowserContext(&ctx);
                      assert(svc != nullptr);
                      assert(!svc->is_loaded());
                      assert(io_runner->tasks.size() == 1u);
                      assert(ui_runner->tasks.empty());

                      // Default Personal container is immediately usable before async load completes.
                      const auto default_cfg =
                          svc->BuildPartitionConfigForContainer(&ctx, kDefaultContainerId);
                      assert(default_cfg.is_default());

                      // Attach a ContainerProxyBridge for "work" BEFORE async load finishes.
                      const base::FilePath work_path(
                          "Storage/ext/boring_container/" +
                          ComputeContainerPartitionPathHex("work"));
                      network::mojom::NetworkContextParams params;
                      mojo::PendingRemote<network::mojom::ProxyConfigClient> os_monitor;
                      params.proxy_config_client_receiver =
                          os_monitor.InitWithNewPipeAndPassReceiver();
                      assert(!svc->MaybeApplyContainerProxyToNetworkContextParams(
                          work_path, &params));
                      auto downstream = params.proxy_config_client_receiver.sink();
                      assert(downstream->updates_.empty());

                      // Register ready callback and make a pre-load site rule mutation.
                      int ready_count = 0;
                      svc->AddReadyCallback(base::OnceClosure([&ready_count]() {
                        ++ready_count;
                      }));
                      assert(ready_count == 0);
                      assert(svc->SetSiteRule("shop.example", "shopping", true));
                      // Pre-load mutation must NOT enqueue a premature persist before load!
                      assert(io_runner->tasks.size() == 1u);

                      // 2. Run IO sequence -> loads boring_containers.json off UI thread and posts reply.
                      //    Disk MUST still hold the seeded corp.example + work SOCKS5 proxy untouched!
                      assert(io_runner->RunAll() == 1u);
                      assert(!svc->is_loaded());
                      assert(ui_runner->tasks.size() == 1u);
                      {
                        const StoreLoadResult disk_mid =
                            LoadContainerStoreFile(ProfileStorePathUtf8(profile_dir.string()));
                        assert(disk_mid.ok());
                        assert(disk_mid.model.FindContainer("work")->proxy.mode ==
                               ContainerProxyMode::kFixedServer);
                        assert(disk_mid.model.FindContainer("work")->proxy.port == 1080);
                        assert(disk_mid.model.MatchSiteRule("corp.example").matched_rule);
                        assert(!disk_mid.model.MatchSiteRule("shop.example").matched_rule);
                      }

                      // 3. Run UI reply -> marks loaded, re-pushes saved SOCKS5 proxy to bridge,
                      //    merges loaded + pre-load rules, queues merged persist, and fires ready callback!
                      assert(ui_runner->RunAll() == 1u);
                      assert(svc->is_loaded());
                      assert(ready_count == 1);
                      assert(downstream->updates_.size() == 1u);
                      assert(downstream->updates_.back().value().proxy_rules().rules_str ==
                             "socks5://127.0.0.1:1080");

                      // Drain post-load persist on IO runner and verify disk has BOTH seeded and pre-load rules!
                      assert(io_runner->RunAll() == 1u);
                      {
                        const StoreLoadResult disk_after =
                            LoadContainerStoreFile(ProfileStorePathUtf8(profile_dir.string()));
                        assert(disk_after.ok());
                        assert(disk_after.model.FindContainer("work")->proxy.mode ==
                               ContainerProxyMode::kFixedServer);
                        assert(disk_after.model.MatchSiteRule("corp.example").matched_rule);
                        assert(disk_after.model.MatchSiteRule("shop.example").matched_rule);
                      }

                      // Loaded rule AND pre-load rule both resolve cleanly!
                      assert(svc->ResolvePartitionConfigForSite(
                                 &ctx, GURL("https://corp.example/app"))
                                 .partition_name() == "work");
                      assert(svc->ResolvePartitionConfigForSite(
                                 &ctx, GURL("https://shop.example/cart"))
                                 .partition_name() == "shopping");

                      // Ready callback added AFTER load fires immediately.
                      svc->AddReadyCallback(base::OnceClosure([&ready_count]() {
                        ++ready_count;
                      }));
                      assert(ready_count == 2);

                      // 4. Destroying ContainerService after a pre-load mutation while load is
                      //    in-flight is UAF-safe AND leaves boring_containers.json intact on disk!
                      {
                        content::BrowserContext short_lived(profile_dir.string(), /*otr=*/false);
                        ContainerService* tmp_svc =
                            ContainerService::GetForBrowserContext(&short_lived);
                        assert(tmp_svc != nullptr && !tmp_svc->is_loaded());
                        assert(tmp_svc->SetSiteRule("ephemeral.example", "banking", true));
                        assert(io_runner->tasks.size() == 1u);
                        assert(io_runner->RunAll() == 1u);
                        assert(ui_runner->tasks.size() == 1u);
                      }  // Destroys ContainerService while reply is still queued on ui_runner!
                      assert(ui_runner->RunAll() == 1u);
                      assert(io_runner->tasks.empty());
                      {
                        const StoreLoadResult disk_intact =
                            LoadContainerStoreFile(ProfileStorePathUtf8(profile_dir.string()));
                        assert(disk_intact.ok());
                        assert(disk_intact.model.FindContainer("work")->proxy.mode ==
                               ContainerProxyMode::kFixedServer);
                        assert(disk_intact.model.MatchSiteRule("corp.example").matched_rule);
                        assert(disk_intact.model.MatchSiteRule("shop.example").matched_rule);
                        assert(!disk_intact.model.MatchSiteRule("ephemeral.example").matched_rule);
                      }

                      // 5. Null UI reply_runner falls back cleanly to synchronous load on caller thread
                      //    instead of dispatching raw `this` back from a background worker thread!
                      base::SequencedTaskRunner::ui_runner.reset();
                      {
                        content::BrowserContext no_ui_ctx(profile_dir.string(), /*otr=*/false);
                        ContainerService* sync_svc =
                            ContainerService::GetForBrowserContext(&no_ui_ctx);
                        assert(sync_svc != nullptr);
                        assert(sync_svc->is_loaded());
                        assert(io_runner->tasks.empty());
                        assert(sync_svc->ResolvePartitionConfigForSite(
                                   &no_ui_ctx, GURL("https://corp.example/app"))
                                   .partition_name() == "work");
                      }

                      std::cout << "W22B_CONTAINER_ASYNC_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w22b_container_async_probe",
                [
                    probe_cc,
                    CONTAINER_SVC_CC,
                    CONTAINER_ROUTER_CC,
                    CONTAINER_PROXY_CC,
                    CONTAINER_MODEL_CC,
                    CONTAINER_STORE_CC,
                ],
                include_dirs=[stub_inc, CORE],
            )
            run_dir = root / "run"
            run_dir.mkdir()
            done = subprocess.run(
                [exe, str(run_dir)], capture_output=True, text=True, timeout=60
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W22B_CONTAINER_ASYNC_PROBE_OK", done.stdout)

    def test_cpp20_policy_pref_store_shared_registry_watcher_hub(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows registry watcher hub probe requires Windows headers")

        with make_temp_dir("w22b-policy-hub-") as tmp:
            root = Path(tmp)
            stub_inc = root / "stubs"
            _write_policy_hub_stubs(stub_inc)
            probe_cc = root / "w22b_policy_hub_probe.cc"
            probe_cc.write_text(
                textwrap.dedent(
                    """\
                    #include <cassert>
                    #include <iostream>
                    #include <string>
                    #include <vector>

                    #include "base/win/registry.h"
                    #include "components/boring/policy/boring_policy_pref_store.h"

                    using boring::policy::BoringPolicyPrefStore;
                    using boring::policy::PolicyScope;

                    class RecordingObserver : public PrefStore::Observer {
                     public:
                      void OnPrefValueChanged(std::string_view key) override {
                        changed.emplace_back(key);
                      }
                      void OnInitializationCompleted(bool) override {}
                      std::vector<std::string> changed;
                    };

                    int main() {
                      auto& spy = base::win::FakeRegistrySpy::Get();
                      spy.Reset();

                      assert(BoringPolicyPrefStore::ActiveRegistryWatcherHubSubscriberCountForTesting() == 0u);
                      assert(BoringPolicyPrefStore::ActiveRegistryWatcherHandleCountForTesting() == 0u);

                      {
                        // Create kLocalState + TWO kProfile stores simultaneously.
                        scoped_refptr<BoringPolicyPrefStore> local_store(
                            new BoringPolicyPrefStore(nullptr, PolicyScope::kLocalState));
                        scoped_refptr<BoringPolicyPrefStore> profile_a(
                            new BoringPolicyPrefStore(nullptr, PolicyScope::kProfile));
                        scoped_refptr<BoringPolicyPrefStore> profile_b(
                            new BoringPolicyPrefStore(nullptr, PolicyScope::kProfile));

                        // Process-wide hub shares ONE HKLM + ONE HKCU handle across all 3 stores!
                        assert(BoringPolicyPrefStore::ActiveRegistryWatcherHubSubscriberCountForTesting() == 3u);
                        assert(BoringPolicyPrefStore::ActiveRegistryWatcherHandleCountForTesting() == 2u);
                        assert(spy.watch_open_calls == 2);
                        assert(spy.start_watching_calls == 2);
                        assert(spy.live_watch_handles == 2);

                        // CreateForTesting stores never touch the hub or open handles.
                        auto test_store = BoringPolicyPrefStore::CreateForTesting(
                            nullptr, {}, PolicyScope::kProfile);
                        assert(BoringPolicyPrefStore::ActiveRegistryWatcherHubSubscriberCountForTesting() == 3u);
                        assert(spy.watch_open_calls == 2);

                        RecordingObserver local_obs;
                        RecordingObserver prof_a_obs;
                        RecordingObserver prof_b_obs;
                        local_store->AddObserver(&local_obs);
                        profile_a->AddObserver(&prof_a_obs);
                        profile_b->AddObserver(&prof_b_obs);

                        // Simulate gpupdate writing both a LocalState and Profile GPO under HKLM.
                        spy.hklm_dwords[L"BoringUpdatesEnabled"] = 0u;
                        spy.hklm_dwords[L"BoringStopTakeovers"] = 1u;
                        assert(spy.hklm_cb);
                        auto cb = std::move(spy.hklm_cb);
                        cb();

                        // Single watch callback re-armed HKLM ONCE (+1) and refreshed ALL 3 stores!
                        assert(spy.watch_open_calls == 3);
                        assert(spy.start_watching_calls == 3);
                        assert(spy.live_watch_handles == 2);
                        assert(local_obs.changed.size() == 1u);
                        assert(prof_a_obs.changed.size() == 1u);
                        assert(prof_b_obs.changed.size() == 1u);
                        assert(BoringPolicyPrefStore::GetActiveLocalStateBooleanPolicy(
                                   "BoringUpdatesEnabled") == false);

                        local_store->RemoveObserver(&local_obs);
                        profile_a->RemoveObserver(&prof_a_obs);
                        profile_b->RemoveObserver(&prof_b_obs);
                      }

                      // Destroying last subscriber releases both OS registry handles cleanly!
                      assert(BoringPolicyPrefStore::ActiveRegistryWatcherHubSubscriberCountForTesting() == 0u);
                      assert(BoringPolicyPrefStore::ActiveRegistryWatcherHandleCountForTesting() == 0u);
                      assert(spy.live_watch_handles == 0);
                      BoringPolicyPrefStore::ResetActiveLocalStatePolicyCacheForTesting();

                      std::cout << "W22B_POLICY_HUB_PROBE_OK\\n";
                      return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            exe = _probe_cache.build_probe(
                "w22b_policy_hub_probe",
                [probe_cc, POLICY_STORE_CC, POLICY_MAP_CC],
                include_dirs=[stub_inc, CORE],
            )
            done = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("W22B_POLICY_HUB_PROBE_OK", done.stdout)


class Wave22BChromium159SyntaxCheckTest(unittest.TestCase):
    def test_chromium_159_clang_cl_strict_syntax_all_eight_cc_files(self) -> None:
        if (
            not (CHROMIUM_159_OUT / "build.ninja").is_file()
            or not CHROMIUM_159_CLANG_CL.is_file()
        ):
            self.skipTest("Read-only Chromium 159 build tree not present")

        targets = (
            (ADBLOCK_FFI_CC, "obj/components/boring/adblock/ffi/adblock_ffi.obj"),
            (
                ADBLOCK_SVC_CC,
                "obj/components/boring/adblock/browser/adblock_service.obj",
            ),
            (
                ELEMENT_PICKER_CC,
                "obj/components/boring/adblock/browser/element_picker.obj",
            ),
            (CUSTOM_RULES_CC, "obj/components/boring/adblock/browser/custom_rules.obj"),
            (
                CONTAINER_SVC_CC,
                "obj/components/boring/translate/translate/translate_tab_helper.obj",
            ),
            (
                FOLDER_COPY_CC,
                "obj/components/boring/folder_copy/folder_copy/folder_copy.obj",
            ),
            (
                FOLDER_SYNC_CC,
                "obj/components/boring/folder_copy/folder_copy/folder_copy.obj",
            ),
            (POLICY_STORE_CC, "obj/components/boring/core/core/boring_prefs.obj"),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                try:
                    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                except Exception:
                    base_cmd = check_compile.ninja_command(
                        CHROMIUM_159_OUT,
                        "obj/components/boring/translate/translate/translate_tab_helper.obj",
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
