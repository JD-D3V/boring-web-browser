#!/usr/bin/env python3
"""Offline verification for Wave 5 DRM handoff and Notification Guard hooks.

Verifies without launching browser windows or running ninja/gn:
  1. Chromium 159 header and method signature contracts (read-only against
     E:/ung-159-112/build/src when present).
  2. BUILD.gn source completeness and dependency hygiene for drm_handoff and
     guards (zero new Chromium patches, zero network deps in drm_handoff).
  3. Explicit-gesture-only launch invariant: ShellExecuteExW appears ONLY
     inside DrmHandoffInfoBarDelegate::Accept(), after
     PrepareExplicitUserLaunch(), with SEE_MASK_FLAG_NO_UI and zero shell
     command concatenation.
  4. Incognito, non-HTTPS, private-IP, and zero-automatic-network invariants,
     plus zero em dashes across all DRM handoff and guard files.
  5. clang-cl /Zs /std:c++20 /W4 /WX warning-free compilation of standalone
     helpers AND Chromium hook translation units (against real Windows SDK
     headers).
  6. End-to-end behavioral execution of the real drm_handoff_infobar.cc,
     drm_handoff_tab_helper.cc, and notification_guard_tab_helper.cc via a
     mocked Chromium + ShellExecuteExW spy harness.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_drm_and_notif_hooks.py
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
CORE = TESTS.parents[1]
DRM_DIR = CORE / "components" / "boring" / "drm_handoff"
GUARDS_DIR = CORE / "components" / "boring" / "guards"
PATCHES_DIR = CORE / "patches"

CHROMIUM_SRC = Path(os.environ.get("BORING_CHROMIUM_SRC", r"E:\ung-159-112\build\src"))
CLANG_CL = (
    CHROMIUM_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402


def _strip_cpp_comments(source: str) -> str:
    """Remove // and /* */ comments while preserving string literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str = False
    in_char = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch == '"':
            in_str = True
        elif ch == "'":
            in_char = True
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_function_body(code: str, signature_prefix: str) -> tuple[int, int, str]:
    """Return (start, end, body) for a brace-delimited C++ function definition."""
    idx = code.find(signature_prefix)
    if idx < 0:
        raise AssertionError(f"Function signature not found: {signature_prefix}")
    brace_open = code.find("{", idx)
    if brace_open < 0:
        raise AssertionError(f"Opening brace not found for: {signature_prefix}")
    depth = 0
    i = brace_open
    while i < len(code):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return brace_open, i + 1, code[brace_open : i + 1]
        i += 1
    raise AssertionError(f"Unbalanced braces for: {signature_prefix}")


def _parse_gn_list(gn_text: str, field: str) -> list[str]:
    match = re.search(rf"\b{re.escape(field)}\s*=\s*\[(.*?)\]", gn_text, re.DOTALL)
    if not match:
        return []
    return re.findall(r'"([^"]+)"', match.group(1))


def _include_to_gn_dep(inc: str) -> str | None:
    """Map a Chromium or boring #include path to the GN dep that provides it."""
    if inc.startswith("base/"):
        return "//base"
    if inc.startswith("build/"):
        return "//base"
    if inc.startswith("components/boring/core/"):
        return "//components/boring/core"
    if inc.startswith("components/boring/scam/takeover/"):
        return "//components/boring/scam/takeover"
    if inc.startswith("components/download/public/common/"):
        return "//components/download/public/common:public"
    if inc.startswith("components/infobars/content/"):
        return "//components/infobars/content"
    if inc.startswith("components/infobars/core/"):
        return "//components/infobars/core"
    if inc.startswith("components/prefs/"):
        return "//components/prefs"
    if inc.startswith("components/user_prefs/"):
        return "//components/user_prefs"
    if inc.startswith("components/vector_icons/"):
        return "//components/vector_icons"
    if inc.startswith("content/public/browser/"):
        return "//content/public/browser"
    if inc.startswith("net/"):
        return "//net"
    if inc.startswith("ui/base/"):
        return "//ui/base"
    if inc.startswith("ui/display/types/"):
        return "//ui/display/types"
    if inc.startswith("url/"):
        return "//url"
    return None


def _make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def _find_clang_cl() -> str | None:
    if CLANG_CL.is_file():
        return str(CLANG_CL)
    return shutil.which("clang-cl")


def _write_chromium_stubs(root: Path, *, mock_win_shell: bool) -> None:
    """Write minimal Chromium 159 interface-exact stub headers into `root`."""
    files: dict[str, str] = {
        "build/build_config.h": textwrap.dedent(
            """\
            #pragma once
            #define BUILDFLAG_INTERNAL_IS_WIN() 1
            #define BUILDFLAG(flag) BUILDFLAG_INTERNAL_##flag()
            """
        ),
        "base/functional/callback.h": textwrap.dedent(
            """\
            #pragma once
            #include <functional>
            #include <utility>
            namespace base {
            template <typename Signature>
            class OnceCallback;
            template <typename R, typename... Args>
            class OnceCallback<R(Args...)> {
             public:
              OnceCallback() = default;
              explicit OnceCallback(std::function<R(Args...)> fn) : fn_(std::move(fn)) {}
              explicit operator bool() const { return static_cast<bool>(fn_); }
              void Reset() { fn_ = nullptr; }
              R Run(Args... args) && {
                auto fn = std::move(fn_);
                fn_ = nullptr;
                return fn(std::forward<Args>(args)...);
              }
             private:
              std::function<R(Args...)> fn_;
            };
            using OnceClosure = OnceCallback<void()>;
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
            template <typename T, typename... MethodArgs, typename... BoundArgs>
            auto BindOnce(void (T::*method)(MethodArgs...),
                          WeakPtr<T> weak,
                          BoundArgs&&... bound) {
              auto captured = std::make_tuple(std::forward<BoundArgs>(bound)...);
              if constexpr (sizeof...(MethodArgs) == sizeof...(BoundArgs)) {
                return OnceCallback<void()>(
                    [method, weak, cap = std::move(captured)]() mutable {
                      if (T* ptr = weak.get()) {
                        std::apply(
                            [ptr, method](auto&&... args) {
                              (ptr->*method)(std::forward<decltype(args)>(args)...);
                            },
                            std::move(cap));
                      }
                    });
              } else {
                using TailTuple = std::tuple<MethodArgs...>;
                using Unbound = std::tuple_element_t<sizeof...(BoundArgs), TailTuple>;
                return OnceCallback<void(Unbound)>(
                    [method, weak, cap = std::move(captured)](Unbound u) mutable {
                      if (T* ptr = weak.get()) {
                        std::apply(
                            [ptr, method, &u](auto&&... args) {
                              (ptr->*method)(std::forward<decltype(args)>(args)...,
                                             std::move(u));
                            },
                            std::move(cap));
                      }
                    });
              }
            }
            }  // namespace base
            """
        ),
        "base/location.h": textwrap.dedent(
            """\
            #pragma once
            namespace base {
            struct Location {};
            }  // namespace base
            #define FROM_HERE ::base::Location{}
            """
        ),
        "base/strings/strcat.h": textwrap.dedent(
            """\
            #pragma once
            #include <initializer_list>
            #include <string>
            #include <string_view>
            namespace base {
            inline std::string StrCat(std::initializer_list<std::string_view> pieces) {
              std::string out;
              for (std::string_view p : pieces) {
                out.append(p);
              }
              return out;
            }
            }  // namespace base
            """
        ),
        "base/time/time.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            namespace base {
            class TimeDelta {
             public:
              constexpr TimeDelta() = default;
              explicit constexpr TimeDelta(int64_t ms) : ms_(ms) {}
              constexpr int64_t InMilliseconds() const { return ms_; }
             private:
              int64_t ms_ = 0;
            };
            constexpr TimeDelta Milliseconds(int64_t ms) { return TimeDelta(ms); }
            constexpr TimeDelta Seconds(int64_t s) { return TimeDelta(s * 1000); }
            }  // namespace base
            """
        ),
        "base/task/single_thread_task_runner.h": textwrap.dedent(
            """\
            #pragma once
            #include "base/functional/callback.h"
            #include "base/location.h"
            #include "base/time/time.h"
            namespace base {
            class SingleThreadTaskRunner {
             public:
              static SingleThreadTaskRunner* GetCurrentDefault() {
                static SingleThreadTaskRunner runner;
                return &runner;
              }
              bool PostDelayedTask(const Location&, OnceClosure, TimeDelta) {
                return true;
              }
            };
            }  // namespace base
            """
        ),
        "content/public/common/isolated_world_ids.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            namespace content {
            inline constexpr int32_t ISOLATED_WORLD_ID_CONTENT_END = 1;
            }  // namespace content
            """
        ),
        "net/base/url_util.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include "url/gurl.h"
            namespace net {
            inline bool IsLocalhost(const GURL& url) {
              const std::string h = url.HostNoBrackets();
              return h == "localhost" || h == "127.0.0.1" || h == "::1";
            }
            }  // namespace net
            """
        ),
        "components/boring/guards/notification_trap_scripts.h": textwrap.dedent(
            """\
            #pragma once
            namespace boring {
            inline constexpr char kNotificationTrapDetectScript[] =
                "({extractTrapText:function(){return {text:'',headline:'',hasOverlay:false,isCompactPage:false};}})";
            }  // namespace boring
            """
        ),
        "base/functional/callback_helpers.h": textwrap.dedent(
            """\
            #pragma once
            #include <utility>
            #include "base/functional/callback.h"
            namespace base {
            class ScopedClosureRunner {
             public:
              ScopedClosureRunner() = default;
              explicit ScopedClosureRunner(OnceClosure closure)
                  : closure_(std::move(closure)) {}
              ScopedClosureRunner(ScopedClosureRunner&& other) noexcept
                  : closure_(std::move(other.closure_)) {}
              ScopedClosureRunner& operator=(ScopedClosureRunner&& other) noexcept {
                if (this != &other) {
                  RunAndReset();
                  closure_ = std::move(other.closure_);
                }
                return *this;
              }
              ~ScopedClosureRunner() { RunAndReset(); }
             private:
              void RunAndReset() {
                if (closure_) {
                  std::move(closure_).Run();
                }
              }
              OnceClosure closure_;
            };
            }  // namespace base
            """
        ),
        "base/logging.h": textwrap.dedent(
            """\
            #pragma once
            #include <sstream>
            namespace boring_stub_log {
            struct NullStream {
              template <typename T>
              NullStream& operator<<(const T&) {
                return *this;
              }
            };
            }  // namespace boring_stub_log
            #define LOG(severity) ::boring_stub_log::NullStream()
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
              WeakPtr(std::nullptr_t) {}
              WeakPtr(T* ptr, std::shared_ptr<bool> alive)
                  : ptr_(ptr), alive_(std::move(alive)) {}
              T* get() const { return (alive_ && *alive_) ? ptr_ : nullptr; }
              T* operator->() const { return get(); }
              explicit operator bool() const { return get() != nullptr; }
              void reset() {
                ptr_ = nullptr;
                alive_.reset();
              }
             private:
              T* ptr_ = nullptr;
              std::shared_ptr<bool> alive_;
            };

            template <typename T>
            class WeakPtrFactory {
             public:
              explicit WeakPtrFactory(T* ptr)
                  : ptr_(ptr), alive_(std::make_shared<bool>(true)) {}
              ~WeakPtrFactory() { *alive_ = false; }
              WeakPtr<T> GetWeakPtr() { return WeakPtr<T>(ptr_, alive_); }
             private:
              T* ptr_;
              std::shared_ptr<bool> alive_;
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
              std::wstring out;
              out.reserve(utf8.size());
              for (unsigned char c : utf8) {
                out.push_back(static_cast<wchar_t>(c));
              }
              return out;
            }
            inline std::u16string UTF8ToUTF16(std::string_view utf8) {
              std::u16string out;
              out.reserve(utf8.size());
              for (unsigned char c : utf8) {
                out.push_back(static_cast<char16_t>(c));
              }
              return out;
            }
            inline std::string UTF16ToUTF8(std::u16string_view utf16) {
              std::string out;
              out.reserve(utf16.size());
              for (char16_t c : utf16) {
                out.push_back(static_cast<char>(c & 0xFF));
              }
              return out;
            }
            }  // namespace base
            """
        ),
        "base/values.h": textwrap.dedent(
            """\
            #pragma once
            #include <algorithm>
            #include <map>
            #include <optional>
            #include <string>
            #include <string_view>
            #include <vector>
            namespace base {
            class DictValue {
             public:
              void Set(std::string key, std::string value) {
                strings_[std::move(key)] = std::move(value);
              }
              void Set(std::string key, const char* value) {
                strings_[std::move(key)] = value ? std::string(value) : std::string();
              }
              void Set(std::string key, bool value) {
                bools_[std::move(key)] = value;
              }
              const std::string* FindString(std::string_view key) const {
                auto it = strings_.find(std::string(key));
                return it != strings_.end() ? &it->second : nullptr;
              }
              std::optional<bool> FindBool(std::string_view key) const {
                auto it = bools_.find(std::string(key));
                return it != bools_.end() ? std::optional<bool>(it->second)
                                          : std::nullopt;
              }
             private:
              std::map<std::string, std::string> strings_;
              std::map<std::string, bool> bools_;
            };
            class Value {
             public:
              Value() = default;
              explicit Value(std::string s) : str_(std::move(s)), is_str_(true) {}
              explicit Value(DictValue d) : dict_(std::move(d)), is_dict_(true) {}
              const std::string* GetIfString() const {
                return is_str_ ? &str_ : nullptr;
              }
              const DictValue* GetIfDict() const {
                return is_dict_ ? &dict_ : nullptr;
              }
             private:
              std::string str_;
              DictValue dict_;
              bool is_str_ = false;
              bool is_dict_ = false;
            };
            class ListValue {
             public:
              void Append(std::string_view v) { items_.emplace_back(std::string(v)); }
              bool contains(std::string_view v) const {
                return std::any_of(items_.begin(), items_.end(), [&](const Value& item) {
                  return item.GetIfString() && *item.GetIfString() == v;
                });
              }
              auto begin() const { return items_.begin(); }
              auto end() const { return items_.end(); }
              size_t size() const { return items_.size(); }
             private:
              std::vector<Value> items_;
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
              const std::string& spec() const { return spec_; }
              bool SchemeIs(std::string_view s) const { return valid_ && scheme_ == s; }
              bool SchemeIsHTTPOrHTTPS() const {
                return valid_ && (scheme_ == "http" || scheme_ == "https");
              }
              bool has_host() const { return valid_ && !host_.empty(); }
              std::string GetScheme() const { return scheme_; }
              std::string_view scheme() const { return scheme_; }
              std::string GetHost() const { return host_; }
              std::string_view host() const { return host_; }
              std::string HostNoBrackets() const {
                if (host_.size() >= 2 && host_.front() == '[' && host_.back() == ']') {
                  return host_.substr(1, host_.size() - 2);
                }
                return host_;
              }
              bool operator==(const GURL& other) const { return spec_ == other.spec_; }
              bool operator!=(const GURL& other) const { return spec_ != other.spec_; }
             private:
              void Parse() {
                const size_t colon = spec_.find("://");
                if (colon == std::string::npos || colon == 0) {
                  valid_ = false;
                  return;
                }
                scheme_ = spec_.substr(0, colon);
                for (char& c : scheme_) {
                  if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                }
                const size_t auth_start = colon + 3;
                const size_t auth_end = spec_.find_first_of("/?#", auth_start);
                std::string auth = auth_end == std::string::npos
                                       ? spec_.substr(auth_start)
                                       : spec_.substr(auth_start, auth_end - auth_start);
                const size_t at = auth.rfind('@');
                if (at != std::string::npos) {
                  auth = auth.substr(at + 1);
                }
                if (!auth.empty() && auth.front() == '[') {
                  const size_t close = auth.find(']');
                  host_ = close == std::string::npos ? auth : auth.substr(0, close + 1);
                } else {
                  const size_t port = auth.rfind(':');
                  host_ = port == std::string::npos ? auth : auth.substr(0, port);
                }
                for (char& c : host_) {
                  if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                }
                valid_ = !scheme_.empty();
              }
              std::string spec_;
              std::string scheme_;
              std::string host_;
              bool valid_ = false;
            };
            """
        ),
        "ui/display/types/display_constants.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            namespace display {
            inline constexpr int64_t kInvalidDisplayId = -1;
            }
            """
        ),
        "components/vector_icons/vector_icons.h": textwrap.dedent(
            """\
            #pragma once
            namespace gfx {
            struct VectorIcon {
              int id = 0;
            };
            }  // namespace gfx
            namespace vector_icons {
            inline constexpr gfx::VectorIcon kPlayArrowIcon{1};
            inline constexpr gfx::VectorIcon kErrorFilledIcon{2};
            }  // namespace vector_icons
            """
        ),
        "components/infobars/core/infobar_delegate.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            namespace gfx {
            struct VectorIcon;
            }
            namespace infobars {
            class InfoBar;
            class InfoBarDelegate {
             public:
              enum class InfobarPriority {
                kLow = 0,
                kDefault = 1,
                kCriticalSecurity = 2,
              };
              enum InfoBarIdentifier {
                INVALID = -1,
                TEST_INFOBAR = 0,
              };
              struct NavigationDetails {
                int entry_id = 0;
                bool is_navigation_to_different_page = true;
                bool did_replace_entry = false;
                bool is_reload = false;
                bool is_redirect = false;
              };
              virtual ~InfoBarDelegate() = default;
              virtual InfoBarIdentifier GetIdentifier() const = 0;
              virtual InfobarPriority GetPriority() const {
                return InfobarPriority::kDefault;
              }
              virtual const gfx::VectorIcon& GetVectorIcon() const = 0;
              virtual bool EqualsDelegate(InfoBarDelegate*) const {
                return false;
              }
              virtual bool ShouldExpire(const NavigationDetails& details) const {
                return details.is_navigation_to_different_page && !details.is_reload;
              }
              virtual bool IsCloseable() const { return true; }
              virtual void InfoBarDismissed() {}
              void set_infobar(InfoBar* bar) { infobar_ = bar; }
             protected:
              InfoBar* infobar() { return infobar_; }
             private:
              InfoBar* infobar_ = nullptr;
            };
            }  // namespace infobars
            """
        ),
        "components/infobars/core/confirm_infobar_delegate.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include "components/infobars/core/infobar_delegate.h"
            class ConfirmInfoBarDelegate : public infobars::InfoBarDelegate {
             public:
              enum InfoBarButton {
                BUTTON_NONE = 0,
                BUTTON_OK = 1 << 0,
                BUTTON_CANCEL = 1 << 1,
                BUTTON_EXTRA = 1 << 2,
              };
              ~ConfirmInfoBarDelegate() override = default;
              bool EqualsDelegate(infobars::InfoBarDelegate* delegate) const override {
                auto* other = dynamic_cast<ConfirmInfoBarDelegate*>(delegate);
                return other && other->GetMessageText() == GetMessageText();
              }
              void InfoBarDismissed() override {}
              virtual std::u16string GetMessageText() const = 0;
              virtual int GetButtons() const { return BUTTON_OK | BUTTON_CANCEL; }
              virtual std::u16string GetButtonLabel(InfoBarButton) const { return {}; }
              virtual bool Accept() { return true; }
              virtual bool Cancel() { return true; }
            };
            """
        ),
        "components/infobars/core/infobar.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "components/infobars/core/infobar_delegate.h"
            namespace infobars {
            class InfoBarManager;
            class InfoBar {
             public:
              explicit InfoBar(std::unique_ptr<InfoBarDelegate> delegate)
                  : delegate_(std::move(delegate)) {
                if (delegate_) {
                  delegate_->set_infobar(this);
                }
              }
              virtual ~InfoBar() = default;
              InfoBarDelegate* delegate() { return delegate_.get(); }
              void SetOwner(InfoBarManager* owner) { owner_ = owner; }
              void RemoveSelf();
             private:
              InfoBarManager* owner_ = nullptr;
              std::unique_ptr<InfoBarDelegate> delegate_;
            };
            }  // namespace infobars
            """
        ),
        "chrome/browser/infobars/confirm_infobar_creator.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include "components/infobars/core/confirm_infobar_delegate.h"
            #include "components/infobars/core/infobar.h"
            class ConfirmInfoBarCreationAllowlist {
             public:
              struct PassKey {};
              static PassKey GetPassKeyForTesting() { return PassKey{}; }
            };
            inline std::unique_ptr<infobars::InfoBar> CreateConfirmInfoBar(
                ConfirmInfoBarCreationAllowlist::PassKey,
                std::unique_ptr<ConfirmInfoBarDelegate> delegate) {
              return std::make_unique<infobars::InfoBar>(std::move(delegate));
            }
            """
        ),
        "components/prefs/pref_registry_simple.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <string>
            #include <string_view>
            #include "base/values.h"
            class PrefRegistrySimple {
             public:
              void RegisterBooleanPref(std::string_view path, bool default_value) {
                bools_[std::string(path)] = default_value;
              }
              void RegisterListPref(std::string_view path) {
                lists_[std::string(path)] = base::ListValue();
              }
              std::map<std::string, bool> bools_;
              std::map<std::string, base::ListValue> lists_;
            };
            """
        ),
        "components/prefs/pref_service.h": textwrap.dedent(
            """\
            #pragma once
            #include <map>
            #include <string>
            #include <string_view>
            #include "base/values.h"
            #include "components/prefs/pref_registry_simple.h"
            class PrefService {
             public:
              struct Preference {};
              explicit PrefService(const PrefRegistrySimple& reg = {})
                  : bools_(reg.bools_), lists_(reg.lists_) {}
              const Preference* FindPreference(std::string_view path) const {
                const std::string key(path);
                if (bools_.count(key) || lists_.count(key)) {
                  return &dummy_;
                }
                return nullptr;
              }
              bool GetBoolean(std::string_view path) const {
                auto it = bools_.find(std::string(path));
                return it != bools_.end() ? it->second : false;
              }
              void SetBoolean(std::string_view path, bool value) {
                bools_[std::string(path)] = value;
              }
              const base::ListValue& GetList(std::string_view path) const {
                auto it = lists_.find(std::string(path));
                return it != lists_.end() ? it->second : empty_list_;
              }
              base::ListValue& MutableList(std::string_view path) {
                return lists_[std::string(path)];
              }
             private:
              Preference dummy_;
              base::ListValue empty_list_;
              std::map<std::string, bool> bools_;
              std::map<std::string, base::ListValue> lists_;
            };
            """
        ),
        "components/prefs/scoped_user_pref_update.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <string_view>
            #include "components/prefs/pref_service.h"
            class ScopedListPrefUpdate {
             public:
              ScopedListPrefUpdate(PrefService* service, std::string_view path)
                  : service_(service), path_(path) {}
              base::ListValue* operator->() { return &service_->MutableList(path_); }
             private:
              PrefService* service_;
              std::string path_;
            };
            """
        ),
        "content/public/browser/browser_context.h": textwrap.dedent(
            """\
            #pragma once
            class PrefService;
            namespace content {
            class BrowserContext {
             public:
              virtual ~BrowserContext() = default;
              virtual bool IsOffTheRecord() { return off_the_record_; }
              bool off_the_record_ = false;
              PrefService* prefs_ = nullptr;
            };
            }  // namespace content
            """
        ),
        "components/user_prefs/user_prefs.h": textwrap.dedent(
            """\
            #pragma once
            #include "content/public/browser/browser_context.h"
            class PrefService;
            namespace user_prefs {
            class UserPrefs {
             public:
              static PrefService* Get(content::BrowserContext* context) {
                return context ? context->prefs_ : nullptr;
              }
            };
            }  // namespace user_prefs
            """
        ),
        "content/public/browser/render_frame_host.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <string>
            #include <string_view>
            #include "base/functional/callback.h"
            #include "base/values.h"
            namespace content {
            class RenderFrameHost {
             public:
              using JavaScriptResultCallback = base::OnceCallback<void(base::Value)>;
              virtual ~RenderFrameHost() = default;
              virtual bool IsErrorDocument() const { return is_error_; }
              virtual bool IsRenderFrameLive() const { return live_; }
              virtual RenderFrameHost* GetOutermostMainFrame() {
                return outermost_ ? outermost_ : this;
              }
              virtual void ExecuteJavaScriptInIsolatedWorld(
                  std::u16string_view,
                  JavaScriptResultCallback callback,
                  int32_t world_id) {
                last_world_id_ = world_id;
                ++js_calls_;
                last_js_callback_ = std::move(callback);
              }
              bool is_error_ = false;
              bool live_ = true;
              RenderFrameHost* outermost_ = nullptr;
              int32_t last_world_id_ = 0;
              int js_calls_ = 0;
              JavaScriptResultCallback last_js_callback_;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/navigation_handle.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <vector>
            #include "url/gurl.h"
            namespace content {
            class NavigationHandle {
             public:
              virtual ~NavigationHandle() = default;
              virtual int64_t GetNavigationId() const { return navigation_id_; }
              virtual const GURL& GetURL() { return url_; }
              virtual const std::vector<GURL>& GetRedirectChain() {
                return redirect_chain_;
              }
              virtual bool IsInPrimaryMainFrame() const { return primary_; }
              virtual bool HasCommitted() const { return committed_; }
              virtual bool IsSameDocument() const { return same_doc_; }
              virtual bool IsErrorPage() const { return error_page_; }
              int64_t navigation_id_ = 0;
              GURL url_;
              std::vector<GURL> redirect_chain_;
              bool primary_ = true;
              bool committed_ = true;
              bool same_doc_ = false;
              bool error_page_ = false;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/web_contents.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <map>
            #include <memory>
            #include <optional>
            #include "base/functional/callback_helpers.h"
            #include "content/public/browser/browser_context.h"
            #include "content/public/browser/render_frame_host.h"
            #include "url/gurl.h"
            namespace content {
            class WebContents {
             public:
              struct UserData {
                virtual ~UserData() = default;
              };
              virtual ~WebContents() = default;
              virtual BrowserContext* GetBrowserContext() { return context_; }
              virtual const GURL& GetLastCommittedURL() const { return url_; }
              virtual RenderFrameHost* GetPrimaryMainFrame() { return &frame_; }
              virtual bool IsFullscreen() { return fullscreen_; }
              virtual base::ScopedClosureRunner ForSecurityDropFullscreen(int64_t) {
                fullscreen_ = false;
                ++fullscreen_drops_;
                return base::ScopedClosureRunner();
              }
              void SetUserData(const void* key, std::unique_ptr<UserData> data) {
                user_data_[key] = std::move(data);
              }
              UserData* GetUserData(const void* key) const {
                auto it = user_data_.find(key);
                return it != user_data_.end() ? it->second.get() : nullptr;
              }
              BrowserContext* context_ = nullptr;
              GURL url_;
              RenderFrameHost frame_;
              bool fullscreen_ = false;
              int fullscreen_drops_ = 0;
              std::map<const void*, std::unique_ptr<UserData>> user_data_;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/web_contents_observer.h": textwrap.dedent(
            """\
            #pragma once
            #include <cstdint>
            #include <optional>
            #include <string>
            #include "content/public/browser/render_frame_host.h"
            #include "content/public/browser/web_contents.h"
            namespace blink::mojom {
            enum class ConsoleMessageLevel { kVerbose, kInfo, kWarning, kError };
            }
            namespace content {
            class NavigationHandle;
            class WebContentsObserver {
             public:
              virtual ~WebContentsObserver() = default;
              virtual void DidStartNavigation(NavigationHandle*) {}
              virtual void DidFinishNavigation(NavigationHandle*) {}
              virtual void DocumentOnLoadCompletedInPrimaryMainFrame() {}
              virtual void OnDidAddMessageToConsole(
                  RenderFrameHost*,
                  blink::mojom::ConsoleMessageLevel,
                  const std::u16string&,
                  int32_t,
                  const std::u16string&,
                  const std::optional<std::u16string>&) {}
              WebContents* web_contents() const { return web_contents_; }
             protected:
              explicit WebContentsObserver(WebContents* wc) : web_contents_(wc) {}
             private:
              WebContents* web_contents_ = nullptr;
            };
            }  // namespace content
            """
        ),
        "content/public/browser/web_contents_user_data.h": textwrap.dedent(
            """\
            #pragma once
            #include <memory>
            #include <utility>
            #include "content/public/browser/web_contents.h"
            namespace content {
            template <typename T>
            class WebContentsUserData : public WebContents::UserData {
             public:
              explicit WebContentsUserData(WebContents& wc) : web_contents_(&wc) {}
              template <typename... Args>
              static void CreateForWebContents(WebContents* contents, Args&&... args) {
                if (!FromWebContents(contents)) {
                  contents->SetUserData(
                      UserDataKey(),
                      std::unique_ptr<T>(new T(contents, std::forward<Args>(args)...)));
                }
              }
              static T* FromWebContents(WebContents* contents) {
                return static_cast<T*>(contents->GetUserData(UserDataKey()));
              }
              static const void* UserDataKey() { return &T::kUserDataKey; }
              WebContents& GetWebContents() { return *web_contents_; }
             private:
              WebContents* web_contents_ = nullptr;
            };
            #define WEB_CONTENTS_USER_DATA_KEY_DECL() static const int kUserDataKey = 0
            #define WEB_CONTENTS_USER_DATA_KEY_IMPL(Type) const int Type::kUserDataKey
            }  // namespace content
            """
        ),
        "components/infobars/content/content_infobar_manager.h": textwrap.dedent(
            """\
            #pragma once
            #include <algorithm>
            #include <memory>
            #include <vector>
            #include "components/infobars/core/infobar.h"
            #include "content/public/browser/web_contents_user_data.h"
            namespace infobars {
            class InfoBarManager {
             public:
              virtual ~InfoBarManager() = default;
              template <typename T>
              T* AddInfoBar(std::unique_ptr<T> bar, bool replace_existing = false) {
                if (!bar) return nullptr;
                for (auto& existing : bars_) {
                  if (existing->delegate()->EqualsDelegate(bar->delegate())) {
                    if (!replace_existing) {
                      return nullptr;
                    }
                  }
                }
                T* raw = bar.get();
                raw->SetOwner(this);
                bars_.push_back(std::move(bar));
                return raw;
              }
              void RemoveInfoBar(InfoBar* bar) {
                bars_.erase(
                    std::remove_if(bars_.begin(), bars_.end(),
                                   [&](const std::unique_ptr<InfoBar>& item) {
                                     return item.get() == bar;
                                   }),
                    bars_.end());
              }
              const std::vector<std::unique_ptr<InfoBar>>& bars() const {
                return bars_;
              }
             private:
              std::vector<std::unique_ptr<InfoBar>> bars_;
            };
            inline void InfoBar::RemoveSelf() {
              if (owner_) {
                owner_->RemoveInfoBar(this);
              }
            }
            class ContentInfoBarManager
                : public InfoBarManager,
                  public content::WebContentsUserData<ContentInfoBarManager> {
             public:
              explicit ContentInfoBarManager(content::WebContents* wc)
                  : content::WebContentsUserData<ContentInfoBarManager>(*wc) {}
             private:
              friend class content::WebContentsUserData<ContentInfoBarManager>;
              inline static const int kUserDataKey = 0;
            };
            }  // namespace infobars
            """
        ),
        "components/boring/core/boring_prefs.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include "url/gurl.h"
            namespace boring {
            namespace prefs {
            inline constexpr char kWarnScamTricks[] = "boring.protection.warn_scam_tricks";
            inline constexpr char kPassportKnownSites[] = "boring.passport.known_sites";
            }  // namespace prefs
            inline std::string GetBlockingSite(const GURL& url) {
              if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS() || !url.has_host()) {
                return {};
              }
              std::string host = url.HostNoBrackets();
              if (host.starts_with("www.")) {
                host.erase(0, 4);
              }
              return host;
            }
            }  // namespace boring
            """
        ),
        "components/boring/guards/guards_policy.h": textwrap.dedent(
            """\
            #pragma once
            #include "components/boring/core/boring_prefs.h"
            #include "components/prefs/pref_service.h"
            #include "components/user_prefs/user_prefs.h"
            #include "content/public/browser/browser_context.h"
            namespace boring::guards {
            inline bool IsEnabled(content::BrowserContext* context) {
              if (!context) return true;
              PrefService* prefs = user_prefs::UserPrefs::Get(context);
              return !prefs || !prefs->FindPreference(prefs::kWarnScamTricks) ||
                     prefs->GetBoolean(prefs::kWarnScamTricks);
            }
            }  // namespace boring::guards
            """
        ),
        "components/boring/guards/guard_infobar.h": textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <utility>
            #include "base/functional/callback.h"
            #include "base/memory/weak_ptr.h"
            #include "chrome/browser/infobars/confirm_infobar_creator.h"
            #include "components/infobars/content/content_infobar_manager.h"
            #include "components/infobars/core/confirm_infobar_delegate.h"
            #include "components/vector_icons/vector_icons.h"
            namespace content {
            class WebContents;
            }
            namespace boring::guards {
            enum class BarAnswer { kSafe, kRisk, kDismissed };
            class GuardInfoBarDelegate : public ConfirmInfoBarDelegate {
             public:
              using Answered = base::OnceCallback<void(BarAnswer)>;
              struct Text {
                std::u16string message;
                std::u16string safe_label;
                std::u16string risk_label;
              };
              static base::WeakPtr<GuardInfoBarDelegate> Show(
                  content::WebContents* web_contents,
                  Text text,
                  Answered answered) {
                auto* mgr = web_contents
                                ? infobars::ContentInfoBarManager::FromWebContents(
                                      web_contents)
                                : nullptr;
                if (!mgr) return nullptr;
                std::unique_ptr<GuardInfoBarDelegate> del(
                    new GuardInfoBarDelegate(std::move(text), std::move(answered)));
                auto weak = del->weak_factory_.GetWeakPtr();
                mgr->AddInfoBar(CreateConfirmInfoBar(
                    ConfirmInfoBarCreationAllowlist::GetPassKeyForTesting(),
                    std::move(del)));
                return weak;
              }
              void Close() {
                if (infobars::InfoBar* bar = infobar()) bar->RemoveSelf();
              }
              InfoBarIdentifier GetIdentifier() const override { return TEST_INFOBAR; }
              InfobarPriority GetPriority() const override {
                return InfobarPriority::kCriticalSecurity;
              }
              const gfx::VectorIcon& GetVectorIcon() const override {
                return vector_icons::kErrorFilledIcon;
              }
              std::u16string GetMessageText() const override { return text_.message; }
             private:
              GuardInfoBarDelegate(Text text, Answered answered)
                  : text_(std::move(text)), answered_(std::move(answered)) {}
              Text text_;
              Answered answered_;
              base::WeakPtrFactory<GuardInfoBarDelegate> weak_factory_{this};
            };
            }  // namespace boring::guards
            """
        ),
        "components/boring/scam/takeover/takeover_tab_helper.h": textwrap.dedent(
            """\
            #pragma once
            #include <set>
            #include "content/public/browser/web_contents.h"
            namespace boring {
            class TakeoverTabHelper {
             public:
              static bool LooksLikeScam(content::WebContents* wc) {
                return wc && ScamTabs().count(wc) > 0;
              }
              static void MarkLooksLikeScam(content::WebContents* wc) {
                if (wc) ScamTabs().insert(wc);
              }
              static void ResetForTest(content::WebContents* wc) {
                if (wc) ScamTabs().erase(wc);
              }
             private:
              static std::set<content::WebContents*>& ScamTabs() {
                static std::set<content::WebContents*> tabs;
                return tabs;
              }
            };
            }  // namespace boring
            """
        ),
        "components/boring/scam/takeover/takeover_policy.h": textwrap.dedent(
            """\
            #pragma once
            #include "components/boring/scam/takeover/takeover_tab_helper.h"
            #include "content/public/browser/web_contents.h"
            namespace boring {
            inline bool ShouldBlockNotificationsForTakeover(content::WebContents* wc) {
              return wc && (wc->IsFullscreen() || TakeoverTabHelper::LooksLikeScam(wc));
            }
            }  // namespace boring
            """
        ),
    }

    if mock_win_shell:
        files["windows.h"] = textwrap.dedent(
            """\
            #pragma once
            using BOOL = int;
            using DWORD = unsigned long;
            inline constexpr int SW_SHOWNORMAL = 1;
            """
        )
        files["shellapi.h"] = textwrap.dedent(
            """\
            #pragma once
            #include <string>
            #include <vector>
            #include "windows.h"
            inline constexpr DWORD SEE_MASK_FLAG_NO_UI = 0x00000400;
            struct SHELLEXECUTEINFOW {
              DWORD cbSize = 0;
              DWORD fMask = 0;
              const wchar_t* lpVerb = nullptr;
              const wchar_t* lpFile = nullptr;
              const wchar_t* lpParameters = nullptr;
              const wchar_t* lpDirectory = nullptr;
              int nShow = 0;
            };
            struct ShellLaunchRecord {
              DWORD cb_size = 0;
              DWORD mask = 0;
              std::wstring verb;
              std::wstring file;
              bool has_params = false;
              bool has_dir = false;
              int show = 0;
            };
            inline std::vector<ShellLaunchRecord>& ShellSpyRecords() {
              static std::vector<ShellLaunchRecord> records;
              return records;
            }
            inline BOOL ShellExecuteExW(SHELLEXECUTEINFOW* sei) {
              ShellLaunchRecord rec;
              rec.cb_size = sei->cbSize;
              rec.mask = sei->fMask;
              rec.verb = sei->lpVerb ? sei->lpVerb : L"";
              rec.file = sei->lpFile ? sei->lpFile : L"";
              rec.has_params = (sei->lpParameters != nullptr);
              rec.has_dir = (sei->lpDirectory != nullptr);
              rec.show = sei->nShow;
              ShellSpyRecords().push_back(rec);
              return 1;
            }
            """
        )

    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


BEHAVIORAL_PROBE_CC = textwrap.dedent(
    r"""
    #include <cassert>
    #include <iostream>
    #include <string>

    #include "components/boring/core/boring_prefs.h"
    #include "components/boring/drm_handoff/drm_handoff.h"
    #include "components/boring/drm_handoff/drm_handoff_infobar.h"
    #include "components/boring/drm_handoff/drm_handoff_tab_helper.h"
    #include "components/boring/guards/notification_guard.h"
    #include "components/boring/guards/notification_guard_tab_helper.h"
    #include "components/boring/guards/qr_url_guard.h"
    #include "components/boring/scam/takeover/takeover_tab_helper.h"
    #include "components/infobars/content/content_infobar_manager.h"
    #include "components/infobars/core/confirm_infobar_delegate.h"
    #include "components/prefs/pref_registry_simple.h"
    #include "components/prefs/pref_service.h"
    #include "content/public/browser/browser_context.h"
    #include "content/public/browser/navigation_handle.h"
    #include "content/public/browser/web_contents.h"
    #include "shellapi.h"
    #include "url/gurl.h"

    using boring::drm_handoff::DrmHandoffInfoBarDelegate;
    using boring::drm_handoff::DrmHandoffTabHelper;
    using boring::drm_handoff::kDrmInfoBarMessage;
    using boring::drm_handoff::kDrmNeverAskSiteLabel;
    using boring::drm_handoff::kDrmOpenInEdgeLabel;
    using boring::drm_handoff::kPrefDismissedSites;
    using boring::drm_handoff::kPrefNeverAsk;
    using boring::guards::DestinationRiskFlag;
    using boring::guards::DestinationRiskLevel;
    using boring::guards::DestinationRiskReport;
    using boring::guards::HasRiskFlag;
    using boring::guards::NotificationGuardTabHelper;
    using boring::guards::NotificationPermissionDecision;
    using boring::guards::NotificationPermissionVerdict;

    namespace {

    void Navigate(content::WebContents& wc,
                  const std::string& url,
                  bool error_page = false) {
      wc.url_ = GURL(url);
      wc.frame_.is_error_ = error_page;
      content::NavigationHandle nav;
      nav.url_ = wc.url_;
      nav.error_page_ = error_page;
      if (auto* drm = DrmHandoffTabHelper::FromWebContents(&wc)) {
        drm->DidFinishNavigation(&nav);
      }
      if (auto* notif = NotificationGuardTabHelper::FromWebContents(&wc)) {
        notif->DidFinishNavigation(&nav);
      }
    }

    ConfirmInfoBarDelegate* LastConfirmBar(content::WebContents& wc) {
      auto* mgr = infobars::ContentInfoBarManager::FromWebContents(&wc);
      if (!mgr || mgr->bars().empty()) return nullptr;
      return dynamic_cast<ConfirmInfoBarDelegate*>(mgr->bars().back()->delegate());
    }

    size_t BarCount(content::WebContents& wc) {
      auto* mgr = infobars::ContentInfoBarManager::FromWebContents(&wc);
      return mgr ? mgr->bars().size() : 0;
    }

    void TestDrmHooks() {
      ShellSpyRecords().clear();

      PrefRegistrySimple reg;
      DrmHandoffTabHelper::RegisterProfilePrefs(&reg);
      PrefService prefs(reg);

      content::BrowserContext ctx;
      ctx.prefs_ = &prefs;

      content::WebContents wc;
      wc.context_ = &ctx;
      infobars::ContentInfoBarManager::CreateForWebContents(&wc);
      DrmHandoffTabHelper::CreateForWebContents(&wc);

      // 1. Known DRM site triggers calm infobar with exact copy, ZERO auto-launch.
      Navigate(wc, "https://www.netflix.com/watch/80057281");
      assert(BarCount(wc) == 1);
      assert(ShellSpyRecords().empty());
      ConfirmInfoBarDelegate* bar = LastConfirmBar(wc);
      assert(bar != nullptr);
      assert(bar->GetMessageText() == kDrmInfoBarMessage);
      assert(bar->GetButtons() == (ConfirmInfoBarDelegate::BUTTON_OK |
                                   ConfirmInfoBarDelegate::BUTTON_CANCEL));
      assert(bar->GetButtonLabel(ConfirmInfoBarDelegate::BUTTON_OK) ==
             kDrmOpenInEdgeLabel);
      assert(bar->GetButtonLabel(ConfirmInfoBarDelegate::BUTTON_CANCEL) ==
             kDrmNeverAskSiteLabel);
      assert(bar->IsCloseable());

      // 2. Explicit click on Accept() launches microsoft-edge:https://... once.
      assert(bar->Accept());
      assert(ShellSpyRecords().size() == 1);
      const ShellLaunchRecord& rec = ShellSpyRecords().front();
      assert(rec.mask == SEE_MASK_FLAG_NO_UI);
      assert(rec.verb == L"open");
      assert(!rec.has_params);
      assert(!rec.has_dir);
      assert(rec.show == SW_SHOWNORMAL);
      assert(rec.file == L"microsoft-edge:https://www.netflix.com/watch/80057281");
      // Second Accept() is a safe no-op (re-entrancy guard).
      assert(bar->Accept());
      assert(ShellSpyRecords().size() == 1);

      // 3. Incognito tab NEVER shows DRM infobar.
      content::BrowserContext incog_ctx;
      incog_ctx.off_the_record_ = true;
      incog_ctx.prefs_ = &prefs;
      content::WebContents incog_wc;
      incog_wc.context_ = &incog_ctx;
      infobars::ContentInfoBarManager::CreateForWebContents(&incog_wc);
      DrmHandoffTabHelper::CreateForWebContents(&incog_wc);
      Navigate(incog_wc, "https://www.netflix.com/watch/1");
      assert(BarCount(incog_wc) == 0);
      DrmHandoffTabHelper::NotifyEmeKeySystemUnavailable(&incog_wc,
                                                         "com.widevine.alpha");
      assert(BarCount(incog_wc) == 0);

      // 4. Non-HTTPS, private IP, and error pages NEVER show DRM infobar.
      Navigate(wc, "http://www.netflix.com/watch/1");
      assert(BarCount(wc) == 0);
      Navigate(wc, "https://127.0.0.1/watch/1");
      assert(BarCount(wc) == 0);
      Navigate(wc, "https://192.168.1.50/watch/1");
      assert(BarCount(wc) == 0);
      Navigate(wc, "https://www.netflix.com/watch/1", /*error_page=*/true);
      assert(BarCount(wc) == 0);

      // 5. Unknown HTTPS site: silent on load and ClearKey, prompts on Widevine.
      Navigate(wc, "https://indie-cinema.example.org/film/42");
      assert(BarCount(wc) == 0);
      auto* drm = DrmHandoffTabHelper::FromWebContents(&wc);
      drm->OnDidAddMessageToConsole(
          nullptr, blink::mojom::ConsoleMessageLevel::kError,
          u"requestMediaKeySystemAccess failed for org.w3.clearkey", 1, u"",
          std::nullopt);
      assert(BarCount(wc) == 0);
      drm->OnDidAddMessageToConsole(
          nullptr, blink::mojom::ConsoleMessageLevel::kError,
          u"requestMediaKeySystemAccess: Unsupported keySystem com.widevine.alpha",
          1, u"", std::nullopt);
      assert(BarCount(wc) == 1);
      assert(ShellSpyRecords().size() == 1);  // Still no auto-launch!

      // 6. Clicking Cancel ("Don't ask on this site") persists dismissal.
      Navigate(wc, "https://www.hulu.com/watch/abc");
      assert(BarCount(wc) == 1);
      auto* mgr = infobars::ContentInfoBarManager::FromWebContents(&wc);
      infobars::InfoBar* hulu_bar = mgr->bars().back().get();
      bar = LastConfirmBar(wc);
      assert(bar->Cancel());
      mgr->RemoveInfoBar(hulu_bar);  // Mirrors ConfirmInfoBar::CancelButtonPressed.
      assert(BarCount(wc) == 0);
      assert(ShellSpyRecords().size() == 1);  // Cancel never launches.
      assert(prefs.GetList(kPrefDismissedSites).contains("hulu.com"));
      Navigate(wc, "https://play.hulu.com/watch/xyz");
      assert(BarCount(wc) == 0);

      // 7. Global never-ask pref suppresses all prompts.
      prefs.SetBoolean(kPrefNeverAsk, true);
      Navigate(wc, "https://www.disneyplus.com/video/1");
      assert(BarCount(wc) == 0);
      DrmHandoffTabHelper::NotifyEmeKeySystemUnavailable(&wc, "com.widevine.alpha");
      assert(BarCount(wc) == 0);
    }

    void TestNotificationGuardHooks() {
      PrefRegistrySimple reg;
      reg.RegisterBooleanPref(boring::prefs::kWarnScamTricks, true);
      reg.RegisterListPref(boring::prefs::kPassportKnownSites);
      PrefService prefs(reg);

      content::BrowserContext ctx;
      ctx.prefs_ = &prefs;

      content::WebContents wc;
      wc.context_ = &ctx;
      infobars::ContentInfoBarManager::CreateForWebContents(&wc);
      NotificationGuardTabHelper::CreateForWebContents(&wc);

      // 1. Legitimate communication site allowed without suppression or infobar.
      Navigate(wc, "https://mail.google.com/mail/u/0/");
      NotificationPermissionVerdict verdict;
      assert(!NotificationGuardTabHelper::ShouldSuppressNotificationPrompt(
          &wc, GURL("https://mail.google.com/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(verdict.decision == NotificationPermissionDecision::kAllowPrompt);
      assert(BarCount(wc) == 0);

      // 2. Unfamiliar ordinary site is quiet-gated (suppressed, NO infobar).
      Navigate(wc, "https://random-deals.shop/");
      assert(NotificationGuardTabHelper::ShouldSuppressNotificationPrompt(
          &wc, GURL("https://random-deals.shop/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(verdict.decision == NotificationPermissionDecision::kQuietPrompt);
      assert(BarCount(wc) == 0);

      // 3. Clean educational text has zero false positives.
      assert(!NotificationGuardTabHelper::OnSuspiciousPageText(
          &wc, "Never click Allow to verify you are human."));
      assert(BarCount(wc) == 0);

      // 4. Deceptive Allow-trap drops fullscreen, marks scam, shows calm infobar.
      wc.fullscreen_ = true;
      assert(NotificationGuardTabHelper::OnSuspiciousPageText(
          &wc, "Click Allow to verify you are human."));
      assert(!wc.fullscreen_);
      assert(wc.fullscreen_drops_ == 1);
      assert(boring::TakeoverTabHelper::LooksLikeScam(&wc));
      assert(BarCount(wc) == 1);
      // Permission request on same tab is blocked and does not stack duplicate bar.
      assert(NotificationGuardTabHelper::ShouldSuppressNotificationPrompt(
          &wc, GURL("https://random-deals.shop/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(verdict.decision == NotificationPermissionDecision::kBlockRequest);
      assert(BarCount(wc) == 1);

      // 5. Fake antivirus lure on an unfamiliar tab triggers calm guard infobar.
      boring::TakeoverTabHelper::ResetForTest(&wc);
      Navigate(wc, "https://news-push-24.xyz/alert");
      assert(BarCount(wc) == 0);
      assert(NotificationGuardTabHelper::OnSuspiciousPageText(
          &wc,
          "Your McAfee subscription has expired! Renew now to protect your PC.",
          "McAfee Expired"));
      assert(BarCount(wc) == 1);

      // 6. InspectDestinationUrl: dangerous link shows guard infobar, safe does not.
      boring::TakeoverTabHelper::ResetForTest(&wc);
      Navigate(wc, "https://example.org/");
      const DestinationRiskReport safe_rep =
          NotificationGuardTabHelper::InspectDestinationUrl(
              &wc, "https://github.com/JD-D3V/boring-web-browser");
      assert(safe_rep.level == DestinationRiskLevel::kSafe);
      assert(BarCount(wc) == 0);

      const DestinationRiskReport bad_rep =
          NotificationGuardTabHelper::InspectDestinationUrl(
              &wc, "https://paypal.com@evil.example/verify");
      assert(bad_rep.level == DestinationRiskLevel::kDanger);
      assert(HasRiskFlag(bad_rep, DestinationRiskFlag::kCredentialInUrl));
      assert(BarCount(wc) == 1);

      // 7. Respects "Warn about scam tricks" preference when turned off.
      boring::TakeoverTabHelper::ResetForTest(&wc);
      prefs.SetBoolean(boring::prefs::kWarnScamTricks, false);
      Navigate(wc, "https://trap.example.xyz/");
      assert(!NotificationGuardTabHelper::OnSuspiciousPageText(
          &wc, "Click Allow to verify you are human."));
      assert(!NotificationGuardTabHelper::ShouldSuppressNotificationPrompt(
          &wc, GURL("https://trap.example.xyz/"), /*has_user_gesture=*/true,
          /*is_popunder_or_unsolicited=*/false, &verdict));
      assert(BarCount(wc) == 0);
    }

    }  // namespace

    int main() {
      TestDrmHooks();
      TestNotificationGuardHooks();
      std::cout << "OK\n";
      return 0;
    }
    """
)


class DrmAndNotifSourceContractTest(unittest.TestCase):
    def test_no_em_dashes_in_drm_and_guard_files(self) -> None:
        files = [
            *sorted(DRM_DIR.glob("*.h")),
            *sorted(DRM_DIR.glob("*.cc")),
            DRM_DIR / "BUILD.gn",
            *sorted(GUARDS_DIR.glob("*.h")),
            *sorted(GUARDS_DIR.glob("*.cc")),
            GUARDS_DIR / "BUILD.gn",
        ]
        for path in files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(file=path.relative_to(CORE).as_posix()):
                self.assertNotIn("\u2014", text)
                self.assertNotIn("&mdash;", text.lower())
                self.assertNotIn("&#8212;", text)
                self.assertNotIn("&#x2014;", text.lower())

    def test_calm_infobar_wording_contract(self) -> None:
        hdr = (DRM_DIR / "drm_handoff_infobar.h").read_text(encoding="utf-8")
        self.assertIn(
            'u"This site needs Google Widevine DRM to play protected video."', hdr
        )
        self.assertIn('u"Open in Edge"', hdr)
        self.assertIn('u"Don\'t ask on this site"', hdr)

    def test_explicit_gesture_only_launch_invariant(self) -> None:
        # 1. No ShellExecute anywhere outside drm_handoff_infobar.cc.
        forbidden_launch = (
            r"\bShellExecute\w*",
            r"\bCreateProcess\w*",
            r"\bWinExec\b",
            r"\b_?w?system\s*\(",
        )
        for directory in (DRM_DIR, GUARDS_DIR):
            for path in (*directory.glob("*.h"), *directory.glob("*.cc")):
                code = _strip_cpp_comments(path.read_text(encoding="utf-8"))
                if path == DRM_DIR / "drm_handoff_infobar.cc":
                    continue
                with self.subTest(file=path.relative_to(CORE).as_posix()):
                    for pattern in forbidden_launch:
                        self.assertIsNone(re.search(pattern, code), pattern)

        # 2. Inside drm_handoff_infobar.cc, ShellExecuteExW MUST appear ONLY
        #    inside DrmHandoffInfoBarDelegate::Accept(), after
        #    PrepareExplicitUserLaunch(), with SEE_MASK_FLAG_NO_UI and zero
        #    shell command concatenation.
        infobar_code = _strip_cpp_comments(
            (DRM_DIR / "drm_handoff_infobar.cc").read_text(encoding="utf-8")
        )
        accept_start, accept_end, accept_body = _extract_function_body(
            infobar_code, "bool DrmHandoffInfoBarDelegate::Accept()"
        )
        matches = list(re.finditer(r"ShellExecute\w*", infobar_code))
        self.assertEqual(
            len(matches),
            1,
            "Expected exactly one ShellExecuteExW call inside Accept()",
        )
        m = matches[0]
        self.assertEqual(m.group(0), "ShellExecuteExW")
        self.assertGreaterEqual(m.start(), accept_start)
        self.assertLessEqual(m.end(), accept_end)

        prep_pos = accept_body.find("PrepareExplicitUserLaunch(")
        exec_pos = accept_body.find("ShellExecuteExW(&sei)")
        self.assertGreater(prep_pos, -1)
        self.assertGreater(exec_pos, prep_pos)
        self.assertIn("SEE_MASK_FLAG_NO_UI", accept_body)
        self.assertIn("sei.lpParameters = nullptr;", accept_body)
        self.assertIn('sei.lpVerb = L"open";', accept_body)
        self.assertIn("launch.uri.starts_with(kEdgeUriPrefix)", accept_body)
        for bad in ("cmd.exe", "powershell", "/c ", "CreateProcess", "WinExec"):
            self.assertNotIn(bad, infobar_code.lower())

    def test_incognito_https_private_ip_guards_present(self) -> None:
        infobar_cc = (DRM_DIR / "drm_handoff_infobar.cc").read_text(encoding="utf-8")
        helper_cc = (DRM_DIR / "drm_handoff_tab_helper.cc").read_text(encoding="utf-8")
        for text, name in (
            (infobar_cc, "drm_handoff_infobar.cc"),
            (helper_cc, "drm_handoff_tab_helper.cc"),
        ):
            with self.subTest(file=name):
                self.assertIn("IsOffTheRecord()", text)
                self.assertIn("kDrmPlaybackAvailable", text)
                self.assertIn("auto_launch_allowed", text)
        self.assertIn("BuildEdgeHandoffUri(", infobar_cc)
        self.assertIn('SchemeIs("https")', helper_cc)
        self.assertIn("EvaluateHandoffPolicy(", helper_cc)

    def test_zero_automatic_network_calls(self) -> None:
        checked = [
            DRM_DIR / "drm_handoff.h",
            DRM_DIR / "drm_handoff.cc",
            DRM_DIR / "drm_handoff_infobar.h",
            DRM_DIR / "drm_handoff_infobar.cc",
            DRM_DIR / "drm_handoff_tab_helper.h",
            DRM_DIR / "drm_handoff_tab_helper.cc",
            GUARDS_DIR / "notification_guard.h",
            GUARDS_DIR / "notification_guard.cc",
            GUARDS_DIR / "qr_url_guard.h",
            GUARDS_DIR / "qr_url_guard.cc",
            GUARDS_DIR / "notification_guard_tab_helper.h",
            GUARDS_DIR / "notification_guard_tab_helper.cc",
        ]
        forbidden_net = (
            "services/network",
            "SimpleURLLoader",
            "URLLoaderFactory",
            "URLRequest",
            "NetworkContext",
            "traffic_annotation",
            "WinHttp",
            "InternetOpen",
            "HttpSendRequest",
            "URLDownloadToFile",
            "socket(",
        )
        for path in checked:
            code = _strip_cpp_comments(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(CORE).as_posix()):
                for token in forbidden_net:
                    self.assertNotIn(token, code)

    def test_notification_guard_tab_helper_entrypoints_and_guard_reuse(self) -> None:
        hdr = (GUARDS_DIR / "notification_guard_tab_helper.h").read_text(
            encoding="utf-8"
        )
        cc = (GUARDS_DIR / "notification_guard_tab_helper.cc").read_text(
            encoding="utf-8"
        )
        for sym in (
            "public content::WebContentsObserver",
            "public content::WebContentsUserData<NotificationGuardTabHelper>",
            "WEB_CONTENTS_USER_DATA_KEY_DECL()",
            "ShouldSuppressNotificationPrompt(",
            "OnSuspiciousPageText(",
            "InspectDestinationUrl(",
        ):
            self.assertIn(sym, hdr)
        for sym in (
            "WEB_CONTENTS_USER_DATA_KEY_IMPL(NotificationGuardTabHelper)",
            "GuardInfoBarDelegate::Show(",
            "ClassifyNotificationPermissionTrap(",
            "ClassifyNotificationPayload(",
            "EvaluateNotificationPermission(",
            "AnalyzeDestinationUrl(",
            "AnalyzeQrPayload(",
            "ShouldBlockNotificationsForTakeover(",
            "ForSecurityDropFullscreen(",
            "IsEnabled(",
        ):
            self.assertIn(sym, cc)

        # Existing guard files remain present and intact.
        for existing in (
            "guard_infobar.h",
            "guard_infobar.cc",
            "clipboard_guard.h",
            "clipboard_guard.cc",
            "download_guard.h",
            "download_guard.cc",
            "notification_guard.h",
            "notification_guard.cc",
            "qr_url_guard.h",
            "qr_url_guard.cc",
        ):
            self.assertTrue((GUARDS_DIR / existing).is_file(), existing)


def _extract_gn_target_blocks(gn_text: str) -> list[tuple[str, str, str]]:
    """Extract (rule_type, target_name, body) for static_library/source_set."""
    blocks: list[tuple[str, str, str]] = []
    for m in re.finditer(
        r'\b(static_library|source_set)\s*\(\s*"([^"]+)"\s*\)\s*\{',
        gn_text,
    ):
        depth = 1
        idx = m.end()
        while idx < len(gn_text) and depth > 0:
            ch = gn_text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        blocks.append((m.group(1), m.group(2), gn_text[m.end() : idx - 1]))
    return blocks


class BuildGnDepHygieneTest(unittest.TestCase):
    def _assert_target_hygiene(self, comp_dir: Path, target_name: str) -> list[str]:
        gn_text = (comp_dir / "BUILD.gn").read_text(encoding="utf-8")
        self.assertIn(f'static_library("{target_name}")', gn_text)
        blocks = _extract_gn_target_blocks(gn_text)
        self.assertGreaterEqual(len(blocks), 1)

        all_sources: list[str] = []
        all_deps: set[str] = set()
        for _rule, blk_name, body in blocks:
            blk_sources = _parse_gn_list(body, "sources")
            blk_deps = set(_parse_gn_list(body, "deps"))
            all_sources.extend(blk_sources)
            all_deps.update(blk_deps)

            for name in blk_sources:
                src_text = (comp_dir / name).read_text(encoding="utf-8")
                for line in src_text.splitlines():
                    if "// nogncheck" in line:
                        continue
                    m = re.match(r'^\s*#\s*include\s+"([^"]+)"', line)
                    if not m:
                        continue
                    inc = m.group(1)
                    dep = _include_to_gn_dep(inc)
                    if dep is not None:
                        self.assertIn(
                            dep,
                            blk_deps,
                            f"{blk_name}/{name} includes {inc} but BUILD.gn lacks {dep}",
                        )

        on_disk = sorted(
            p.name for p in (*comp_dir.glob("*.cc"), *comp_dir.glob("*.h"))
        )
        self.assertEqual(sorted(all_sources), on_disk)
        return sorted(all_deps)

    def test_drm_handoff_build_gn_hygiene(self) -> None:
        deps = self._assert_target_hygiene(DRM_DIR, "drm_handoff")
        gn_text = (DRM_DIR / "BUILD.gn").read_text(encoding="utf-8")
        self.assertIn('"shell32.lib"', gn_text)
        self.assertIn("if (is_win)", gn_text)
        # Zero network or //chrome dependencies in drm_handoff.
        for dep in deps:
            self.assertFalse(dep.startswith("//net"), dep)
            self.assertFalse(dep.startswith("//services/network"), dep)
            self.assertFalse(dep.startswith("//chrome/"), dep)

    def test_guards_build_gn_hygiene(self) -> None:
        deps = self._assert_target_hygiene(GUARDS_DIR, "guards")
        # Avoid circular dep on //components/boring/scam and direct //chrome deps.
        self.assertNotIn("//components/boring/scam", deps)
        for dep in deps:
            self.assertFalse(dep.startswith("//chrome/"), dep)

    def test_zero_new_chromium_patches(self) -> None:
        patch_names = [p.name.lower() for p in PATCHES_DIR.rglob("*.patch")]
        for forbidden in ("drm", "handoff", "notif-guard", "notification-guard"):
            hits = [p for p in patch_names if forbidden in p]
            self.assertEqual(hits, [], f"Unexpected Chromium patch(es): {hits}")


@unittest.skipUnless(
    CHROMIUM_SRC.is_dir(),
    f"Chromium 159 source tree not present at {CHROMIUM_SRC}",
)
class Chromium159HeaderContractTest(unittest.TestCase):
    def _read_cr(self, rel: str) -> str:
        path = CHROMIUM_SRC / rel
        self.assertTrue(path.is_file(), f"Missing Chromium 159 header: {rel}")
        return path.read_text(encoding="utf-8", errors="replace")

    def test_all_chromium_includes_exist_in_159_tree(self) -> None:
        new_files = (
            DRM_DIR / "drm_handoff_infobar.h",
            DRM_DIR / "drm_handoff_infobar.cc",
            DRM_DIR / "drm_handoff_tab_helper.h",
            DRM_DIR / "drm_handoff_tab_helper.cc",
            GUARDS_DIR / "notification_guard_tab_helper.h",
            GUARDS_DIR / "notification_guard_tab_helper.cc",
        )
        # Generated headers verified via their generator BUILD.gn instead.
        generated_headers = {
            "components/vector_icons/vector_icons.h",
            "components/boring/guards/notification_trap_scripts.h",
        }
        for path in new_files:
            text = path.read_text(encoding="utf-8")
            for m in re.finditer(r'^\s*#\s*include\s+"([^"]+)"', text, re.MULTILINE):
                inc = m.group(1)
                if inc in generated_headers:
                    if inc == "components/vector_icons/vector_icons.h":
                        gn = self._read_cr("components/vector_icons/BUILD.gn")
                        self.assertIn('"play_arrow.icon"', gn)
                        self.assertIn('"error_filled.icon"', gn)
                    elif inc == "components/boring/guards/notification_trap_scripts.h":
                        gn = (GUARDS_DIR / "BUILD.gn").read_text(encoding="utf-8")
                        self.assertIn("notification_trap_scripts.h", gn)
                        self.assertIn("kNotificationTrapDetectScript=", gn)
                elif inc.startswith("components/boring/"):
                    self.assertTrue((CORE / inc).is_file(), f"{path.name}: {inc}")
                else:
                    self.assertTrue(
                        (CHROMIUM_SRC / inc).is_file(),
                        f"{path.name} includes missing Chromium 159 header: {inc}",
                    )

    def test_infobar_and_passkey_signatures_match_chromium_159(self) -> None:
        confirm = self._read_cr("components/infobars/core/confirm_infobar_delegate.h")
        for sig in (
            "class ConfirmInfoBarDelegate : public infobars::InfoBarDelegate",
            "BUTTON_NONE = 0",
            "BUTTON_OK = 1 << 0",
            "BUTTON_CANCEL = 1 << 1",
            "BUTTON_EXTRA = 1 << 2",
            "virtual std::u16string GetMessageText() const = 0;",
            "virtual int GetButtons() const;",
            "virtual std::u16string GetButtonLabel(InfoBarButton button) const;",
            "virtual bool Accept();",
            "virtual bool Cancel();",
            "bool EqualsDelegate(infobars::InfoBarDelegate* delegate) const override;",
            "void InfoBarDismissed() override;",
        ):
            self.assertIn(sig, confirm)

        base_del = self._read_cr("components/infobars/core/infobar_delegate.h")
        for sig in (
            "TEST_INFOBAR = 0",
            "kDefault = 1",
            "kCriticalSecurity = 2",
            "virtual InfoBarIdentifier GetIdentifier() const = 0;",
            "virtual InfobarPriority GetPriority() const;",
            "virtual const gfx::VectorIcon& GetVectorIcon() const;",
            "virtual bool ShouldExpire(const NavigationDetails& details) const;",
            "virtual bool IsCloseable() const;",
        ):
            self.assertIn(sig, base_del)

        mgr = self._read_cr("components/infobars/content/content_infobar_manager.h")
        self.assertIn("class ContentInfoBarManager", mgr)
        self.assertIn("public content::WebContentsUserData<ContentInfoBarManager>", mgr)

        creator = self._read_cr("chrome/browser/infobars/confirm_infobar_creator.h")
        self.assertIn("CreateConfirmInfoBar(", creator)
        allowlist = self._read_cr(
            "chrome/browser/infobars/confirm_infobar_creation_allowlist.h"
        )
        self.assertIn("static PassKey GetPassKeyForTesting()", allowlist)

    def test_web_contents_observer_userdata_and_prefs_match_chromium_159(self) -> None:
        wco = self._read_cr("content/public/browser/web_contents_observer.h")
        self.assertIn(
            "virtual void DidFinishNavigation(NavigationHandle* navigation_handle)",
            wco,
        )
        self.assertIn("virtual void OnDidAddMessageToConsole(", wco)
        self.assertIn("blink::mojom::ConsoleMessageLevel log_level,", wco)
        self.assertIn("const std::optional<std::u16string>& untrusted_stack_trace", wco)

        wcud = self._read_cr("content/public/browser/web_contents_user_data.h")
        self.assertIn("#define WEB_CONTENTS_USER_DATA_KEY_DECL()", wcud)
        self.assertIn("#define WEB_CONTENTS_USER_DATA_KEY_IMPL(Type)", wcud)

        wc = self._read_cr("content/public/browser/web_contents.h")
        for sig in (
            "virtual content::BrowserContext* GetBrowserContext() = 0;",
            "virtual const GURL& GetLastCommittedURL() const = 0;",
            "virtual RenderFrameHost* GetPrimaryMainFrame() = 0;",
            "virtual bool IsFullscreen() = 0;",
            "ForSecurityDropFullscreen(int64_t display_id) = 0;",
        ):
            self.assertIn(sig, wc)

        bc = self._read_cr("content/public/browser/browser_context.h")
        self.assertIn("virtual bool IsOffTheRecord() = 0;", bc)

        rfh = self._read_cr("content/public/browser/render_frame_host.h")
        self.assertIn("virtual bool IsErrorDocument() const = 0;", rfh)
        self.assertIn("virtual RenderFrameHost* GetOutermostMainFrame() = 0;", rfh)

        nav = self._read_cr("content/public/browser/navigation_handle.h")
        for sig in (
            "virtual const GURL& GetURL() = 0;",
            "virtual bool IsInPrimaryMainFrame() const = 0;",
            "virtual bool HasCommitted() const = 0;",
            "virtual bool IsSameDocument() const = 0;",
            "virtual bool IsErrorPage() const = 0;",
        ):
            self.assertIn(sig, nav)

        ps = self._read_cr("components/prefs/pref_service.h")
        self.assertIn("FindPreference(std::string_view path) const;", ps)
        self.assertIn("bool GetBoolean(std::string_view path) const;", ps)
        self.assertIn(
            "const base::ListValue& GetList(std::string_view path) const;", ps
        )

        reg = self._read_cr("components/prefs/pref_registry_simple.h")
        self.assertIn("void RegisterBooleanPref(std::string_view path,", reg)
        self.assertIn("void RegisterListPref(std::string_view path,", reg)

        upd = self._read_cr("components/prefs/scoped_user_pref_update.h")
        self.assertIn("class COMPONENTS_PREFS_EXPORT ScopedListPrefUpdate", upd)

        up = self._read_cr("components/user_prefs/user_prefs.h")
        self.assertIn("static PrefService* Get(base::SupportsUserData* context);", up)

        gurl = self._read_cr("url/gurl.h")
        for sig in (
            "std::string GetScheme() const",
            "std::string HostNoBrackets() const;",
            "bool SchemeIs(std::string_view lower_ascii_scheme) const;",
            "bool SchemeIsHTTPOrHTTPS() const;",
        ):
            self.assertIn(sig, gurl)


class ClangClSyntaxAndBehavioralTest(unittest.TestCase):
    def _vcvars_env(self) -> tuple[dict[str, str], str]:
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("Visual Studio 2022 is not installed here")
        return _probe_cache._vcvars_env(vcvars)

    def test_clang_cl_zs_warning_free_on_standalone_helpers(self) -> None:
        clang_cl = _find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not available")
        env, _ = self._vcvars_env()

        standalone_sources = [
            DRM_DIR / "drm_handoff.cc",
            GUARDS_DIR / "notification_guard.cc",
            GUARDS_DIR / "qr_url_guard.cc",
            GUARDS_DIR / "remote_access_tools.cc",
            GUARDS_DIR / "shell_command.cc",
        ]
        cmd = [
            clang_cl,
            "/nologo",
            "/Zs",
            "/std:c++20",
            "/W4",
            "/WX",
            f"/I{CORE}",
            *[str(p) for p in standalone_sources],
        ]
        done = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(done.stderr.strip(), "", done.stderr)

    def test_clang_cl_zs_warning_free_on_chromium_hooks_with_real_win_sdk(
        self,
    ) -> None:
        clang_cl = _find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl is not available")
        env, _ = self._vcvars_env()

        with _make_temp_dir("boring-drm-notif-zs-") as tmp:
            stub_dir = Path(tmp) / "stubs"
            _write_chromium_stubs(stub_dir, mock_win_shell=False)

            hook_sources = [
                DRM_DIR / "drm_handoff_infobar.cc",
                DRM_DIR / "drm_handoff_tab_helper.cc",
                GUARDS_DIR / "notification_guard_tab_helper.cc",
            ]
            # Stub dir comes BEFORE CORE so mocked Chromium/guard_infobar
            # headers resolve while real Windows SDK <windows.h>/<shellapi.h>
            # come from %INCLUDE%.
            cmd = [
                clang_cl,
                "/nologo",
                "/Zs",
                "/std:c++20",
                "/W4",
                "/WX",
                "-DWIN32_LEAN_AND_MEAN",
                "-DNOMINMAX",
                f"/I{stub_dir}",
                f"/I{CORE}",
                *[str(p) for p in hook_sources],
            ]
            done = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(done.stderr.strip(), "", done.stderr)

    def test_live_tab_helpers_and_infobar_behavior_with_mock_shell_spy(self) -> None:
        env, cl_exe = self._vcvars_env()

        with _make_temp_dir("boring-drm-notif-run-") as tmp:
            workdir = Path(tmp)
            stub_dir = workdir / "stubs"
            _write_chromium_stubs(stub_dir, mock_win_shell=True)
            probe_cc = workdir / "hooks_behavioral_probe.cc"
            probe_cc.write_text(BEHAVIORAL_PROBE_CC, encoding="utf-8")
            exe_path = workdir / "hooks_behavioral_probe.exe"

            sources = [
                probe_cc,
                DRM_DIR / "drm_handoff.cc",
                DRM_DIR / "drm_handoff_infobar.cc",
                DRM_DIR / "drm_handoff_tab_helper.cc",
                GUARDS_DIR / "notification_guard.cc",
                GUARDS_DIR / "qr_url_guard.cc",
                GUARDS_DIR / "notification_guard_tab_helper.cc",
            ]
            cmd = [
                cl_exe,
                "/nologo",
                "/EHsc",
                "/std:c++20",
                "/W4",
                "/WX",
                "/O1",
                f"/I{stub_dir}",
                f"/I{CORE}",
                f"/Fo{workdir}{os.sep}",
                f"/Fe{exe_path}",
                *[str(s) for s in sources],
            ]
            build = subprocess.run(
                cmd,
                cwd=str(workdir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=180,
            )
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            self.assertTrue(exe_path.is_file())

            run = subprocess.run(
                [str(exe_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
            )
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(run.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
