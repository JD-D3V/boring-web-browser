#!/usr/bin/env python3
"""Offline unit, security-invariant, DOM, and Chromium-159 compile tests for
Wave 13 Track 13C:
  - Enforced update_policy appcast pre-flight + Portable zip update notifier
  - Live SessionRecoveryStore wiring + Safe Restore Picker UI
  - Offline Password & Passkey Health + strictly opt-in HIBP k-Anonymity UI

100% offline: never opens visible browser windows or makes external network
calls, and accesses E:\\ung-159-112 strictly read-only when present.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
BORING = CORE / "components" / "boring"
CHROMIUM_SRC = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
PATCHES_159 = CORE / "patches" / "159"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import check_compile  # noqa: E402
import check_connections  # noqa: E402
import patch_budget  # noqa: E402

UPDATER_H = BORING / "update" / "browser_updater.h"
UPDATER_CC = BORING / "update" / "browser_updater.cc"
UPDATE_GN = BORING / "update" / "BUILD.gn"

HIBP_CLIENT_H = BORING / "password_hygiene" / "hibp_client.h"
HIBP_CLIENT_CC = BORING / "password_hygiene" / "hibp_client.cc"
PW_HYGIENE_GN = BORING / "password_hygiene" / "BUILD.gn"

PW_BRIDGE_H = BORING / "protection" / "password_health_bridge.h"
PROTECTION_H = BORING / "protection" / "protection_ui.h"
PROTECTION_CC = BORING / "protection" / "protection_ui.cc"
PROTECTION_GN = BORING / "protection" / "BUILD.gn"

SESSION_BRIDGE_H = CHROMIUM_SRC / "boring_session_recovery_bridge.h"
SESSION_BRIDGE_CC = CHROMIUM_SRC / "boring_session_recovery_bridge.cc"
PW_BRIDGE_CC = CHROMIUM_SRC / "boring_password_health_bridge.cc"
FORGET_CC = CHROMIUM_SRC / "boring_forget.cc"

FORGET_PATCH = PATCHES_159 / "forget-session.patch"
SESSION_GUARD_DIR = BORING / "session_guard"

OWNED_SOURCE_FILES = (
    UPDATER_H,
    UPDATER_CC,
    UPDATE_GN,
    HIBP_CLIENT_H,
    HIBP_CLIENT_CC,
    PW_HYGIENE_GN,
    PW_BRIDGE_H,
    PROTECTION_H,
    PROTECTION_CC,
    PROTECTION_GN,
    SESSION_BRIDGE_H,
    SESSION_BRIDGE_CC,
    PW_BRIDGE_CC,
    FORGET_CC,
    FORGET_PATCH,
)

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

EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
SENIOR_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_cpp_comments(text: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith(("//", "/*", "*"))
    )


def extract_protection_script() -> str:
    src = read(PROTECTION_CC)
    return src.split('constexpr char kScript[] = R"SCRIPT(', 1)[1].split(
        ')SCRIPT";', 1
    )[0]


def extract_protection_html() -> str:
    src = read(PROTECTION_CC)
    return src.split('constexpr char kPage[] = R"PAGE(', 1)[1].split(')PAGE";', 1)[0]


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def _compile_with_chromium_159(src: Path, like_obj: str) -> subprocess.CompletedProcess:
    ninja_file = CHROMIUM_159_OUT / "build.ninja"
    if not ninja_file.is_file() or not CHROMIUM_159_CLANG_CL.is_file():
        raise unittest.SkipTest("Read-only Chromium 159 build tree not present")

    base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
    cmd = check_compile.retarget(base_cmd, src.resolve(), None)
    if (
        cmd[0].lower().endswith(("ninja", "ninja.exe")) or cmd[1:3] == ["-t", "msvc"]
    ) and "--" in cmd:
        cmd = cmd[cmd.index("--") + 1 :]
    cmd[0] = str(CHROMIUM_159_CLANG_CL)

    gen_dir = find_chromium_159_gen_dir()
    if gen_dir is not None:
        remapped: list[str] = []
        for arg in cmd:
            if arg in ("-Igen", "/Igen"):
                remapped.append(f"-I{gen_dir.as_posix()}")
            elif arg.startswith(("-Igen/", "/Igen/")):
                remapped.append(f"-I{(gen_dir / arg[6:]).as_posix()}")
            else:
                remapped.append(arg)
        cmd = remapped

    # Prepend our worktree's chromium_src and boring-core roots so clang-cl
    # resolves our modified/new headers ahead of the read-only Chromium 159 tree.
    overlay_flags = [
        f"-I{(CORE / 'chromium_src').as_posix()}",
        f"-I{CORE.as_posix()}",
        "/Zs",
        "/WX",
    ]
    cmd = [cmd[0], *overlay_flags, *cmd[1:]]
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


class Wave13CHygieneAndBoundariesTest(unittest.TestCase):
    def test_no_em_dashes_or_zero_byte_files(self) -> None:
        for path in OWNED_SOURCE_FILES:
            self.assertTrue(path.is_file(), f"Missing owned file: {path}")
            self.assertGreater(path.stat().st_size, 0, f"Zero-byte file: {path}")
            text = read(path)
            self.assertIsNone(EM_DASH_RE.search(text), f"Em dash found in {path.name}")

    def test_no_forbidden_word_in_components_or_patch(self) -> None:
        for path in (
            UPDATER_H,
            UPDATER_CC,
            UPDATE_GN,
            HIBP_CLIENT_H,
            HIBP_CLIENT_CC,
            PW_HYGIENE_GN,
            PW_BRIDGE_H,
            PROTECTION_H,
            PROTECTION_CC,
            PROTECTION_GN,
            FORGET_PATCH,
        ):
            self.assertIsNone(
                SENIOR_WORD_RE.search(read(path)),
                f"Forbidden word found in {path}",
            )

    def test_session_guard_remains_pure_cpp20_without_content_includes(self) -> None:
        for path in sorted(SESSION_GUARD_DIR.glob("*")):
            if path.suffix in (".h", ".cc"):
                text = read(path)
                self.assertNotIn("content/", text, f"content/ include in {path.name}")
                self.assertNotIn("chrome/", text, f"chrome/ include in {path.name}")

    def test_protection_ui_load_function_never_mentions_quad9(self) -> None:
        script = extract_protection_script()
        load_body = script.split("function load(s) {", 1)[1].split(
            "\nfunction say(", 1
        )[0]
        self.assertNotIn("Quad9", load_body)

    def test_forget_patch_lf_only_and_patch_budget_within_limits(self) -> None:
        raw = FORGET_PATCH.read_bytes()
        self.assertNotIn(b"\r", raw, "forget-session.patch must be LF-only")
        report = patch_budget.analyze_patch_tree(
            patch_budget.DEFAULT_PATCHES_DIR,
            max_patches=patch_budget.DEFAULT_MAX_PATCHES,
            max_total_hunks=patch_budget.DEFAULT_MAX_TOTAL_HUNKS,
        )
        self.assertTrue(report["check"]["passed"], report["check"])
        self.assertLessEqual(
            report["summary"]["active_patches"],
            99,
            "Wave 13C must add 0 new patch files",
        )
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )

    def test_connections_manifest_valid_and_updater_has_no_unallowlisted_host_literal(
        self,
    ) -> None:
        self.assertEqual(check_connections.check(), [])
        updater_src = read(UPDATER_CC)
        self.assertNotIn("https://github.com", updater_src)
        self.assertNotIn("http://github.com", updater_src)

    def test_gn_targets_and_dependency_boundaries(self) -> None:
        pw_gn = read(PW_HYGIENE_GN)
        self.assertIn('source_set("password_hygiene")', pw_gn)
        self.assertIn('source_set("hibp_client")', pw_gn)
        self.assertIn('"hibp_client.cc"', pw_gn)
        self.assertIn('"hibp_client.h"', pw_gn)
        pure_target = pw_gn.split('source_set("password_hygiene")', 1)[1].split(
            "\n}\n", 1
        )[0]
        for forbidden in ("//content/", "//chrome/", "//net", "//base"):
            self.assertNotIn(forbidden, pure_target)
        for forbidden_all in ("//content/", "//chrome/"):
            self.assertNotIn(forbidden_all, pw_gn)

        prot_gn = read(PROTECTION_GN)
        self.assertIn('"password_health_bridge.h"', prot_gn)

        upd_gn = read(UPDATE_GN)
        for dep in (
            '":update_policy"',
            '"//content/public/browser"',
            '"//net"',
            '"//services/network/public/cpp"',
            '"//services/network/public/mojom"',
            '"//url"',
        ):
            self.assertIn(dep, upd_gn)

        if CHROMIUM_159_SRC.is_dir():
            for gn_path in (PW_HYGIENE_GN, PROTECTION_GN, UPDATE_GN):
                for dep in re.findall(r'"(//[^"]+)"', read(gn_path)):
                    rel = dep[2:].split(":", 1)[0]
                    if rel.startswith("components/boring/"):
                        self.assertTrue(
                            (CORE / rel / "BUILD.gn").is_file(),
                            f"Missing Boring GN dep {dep} in {gn_path.name}",
                        )
                    else:
                        self.assertTrue(
                            (CHROMIUM_159_SRC / rel / "BUILD.gn").is_file(),
                            f"Missing Chromium 159 GN dep {dep} in {gn_path.name}",
                        )


class UpdatePolicyAndPortableNotifierContractTest(unittest.TestCase):
    def test_preflight_network_hardening_and_policy_enforcement(self) -> None:
        h_text = re.sub(r"\(\s+", "(", re.sub(r"\s+", " ", read(UPDATER_H)))
        cc_text = read(UPDATER_CC)

        for sym in (
            "struct PortableUpdateStatus",
            "struct RecoveryStatus",
            "struct ParsedAppcastItem",
            "AttachBrowserContext(content::BrowserContext* context)",
            "CheckNowForContext(content::BrowserContext* context)",
            "GetPortableUpdateStatus()",
            "GetRecoveryStatus()",
            "Subscribe(base::RepeatingClosure callback)",
            "ParseAppcastXml(std::string_view xml_body)",
        ):
            self.assertIn(sym, h_text)

        for token in (
            "kMaxAppcastBytes = 64 * 1024",
            "CredentialsMode::kOmit",
            "net::ReferrerPolicy::NO_REFERRER",
            "net::LOAD_DISABLE_CACHE",
            "RedirectMode::kError",
            "update::ValidateUpdateOffer(offer, cfg)",
            "update::IsFeedStale(",
            "update::RecordUpdateFailure(",
            "update::RecordUpdateSuccess(",
            "update::CanAutoRetryNow(",
            "update::FormatRecoveryStatusMessage(",
            "update::FormatRecoveryGuidance(",
            "StripXmlCommentsAndCdata(",
            'name == "boring:sha256"',
            'name == "sparkle:edSignature"',
            'name == "sparkle:version"',
            "ReadRegistryAutomaticToggle()",
            "context->IsOffTheRecord()",
            "kDisableSwitch",
            "RegisterLoaderCleanupOnce(updater);",
            "updater.url_loader_factory.reset();",
        ):
            self.assertIn(token, cc_text)

        attach_fn = cc_text.split("void BrowserUpdater::AttachBrowserContext(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("if (updater.preflight_in_flight)", attach_fn)
        self.assertNotIn("if (!updater.url_loader_factory)", attach_fn)

        check_now_fn = cc_text.split("void BrowserUpdater::CheckNowForContext(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("if (!updater.preflight_in_flight)", check_now_fn)
        self.assertIn("RegisterLoaderCleanupOnce(updater);", check_now_fn)

        complete_fn = cc_text.split("void OnPreflightComplete(", 1)[1].split(
            "\nvoid StartPreflight(", 1
        )[0]
        self.assertIn("updater.preflight_loader.reset();", complete_fn)
        self.assertIn("updater.url_loader_factory.reset();", complete_fn)

    def test_winsparkle_never_initialized_before_validate_update_offer(self) -> None:
        cc_text = read(UPDATER_CC)
        configure_fn = strip_cpp_comments(
            cc_text.split("void Configure(Loaded loaded) {", 1)[1].split("\n}\n", 1)[0]
        )
        self.assertNotIn("api.init()", configure_fn)
        self.assertNotIn("EnsureWinSparkleInitialized(", configure_fn)
        self.assertIn("StartPreflight(/*user_initiated=*/false);", configure_fn)

        complete_fn = cc_text.split("void OnPreflightComplete(", 1)[1].split(
            "\nvoid StartPreflight(", 1
        )[0]
        val_pos = complete_fn.index("update::ValidateUpdateOffer(offer, cfg)")
        init_pos = complete_fn.rindex("EnsureWinSparkleInitialized(updater)")
        self.assertGreater(init_pos, val_pos)

        # Portable branch must stay read-only and never call WinSparkle.
        portable_branch = complete_fn.split(
            "else if (updater.state == BrowserUpdater::State::kNotInstalled)", 1
        )[1]
        self.assertNotIn("EnsureWinSparkleInitialized", portable_branch)
        self.assertNotIn("check_update_with_ui", portable_branch)
        self.assertIn("DeriveReleasePageUrl(", portable_branch)


class SessionRecoveryAndSafeRestoreContractTest(unittest.TestCase):
    def test_bridge_lifecycle_otr_safety_and_off_ui_io(self) -> None:
        h_text = read(SESSION_BRIDGE_H)
        cc_text = read(SESSION_BRIDGE_CC)

        for sym in (
            "class BoringSessionRecoveryBridge",
            "OnProfileStartup(Profile* profile, bool is_process_startup)",
            "CancelPendingWritesForForgetSession(Profile* profile)",
            "FromProfile(Profile* profile)",
            "base::OneShotTimer snapshot_debounce_timer_",
            "base::OneShotTimer stability_timer_",
        ):
            self.assertIn(sym, h_text)

        for token in (
            "profile->IsOffTheRecord()",
            "!profile->IsRegularProfile()",
            "BrowserUpdater::AttachBrowserContext(profile);",
            "kSnapshotDebounceDelay = base::Seconds(5)",
            "kSessionStableDelay = base::Seconds(60)",
            "store_->BeginSession(now_ms)",
            "RecoveryAction::kOfferSafeRestorePicker",
            "store->MarkSessionStable(now_ms)",
            "store->RecordCleanShutdown(now_ms)",
            "store->SaveSnapshot(clean)",
            "base::ThreadPool::CreateSequencedTaskRunner",
            "base::MayBlock()",
            "base::TaskPriority::BEST_EFFORT",
            "browser_shutdown::AddAppTerminatingCallback",
            "OnProfileWillBeDestroyed(Profile* profile)",
            "TabStripModelObserver::StopObservingAll(this)",
            "raw_url.SchemeIsHTTPOrHTTPS()",
            "session_guard::SanitizeSessionUrl(raw_url)",
            "write_generation_->fetch_add(1, std::memory_order_acq_rel)",
            "profile_ = nullptr;",
        ):
            self.assertIn(token, cc_text)

    def test_forget_session_cancels_pending_writes_before_purge(self) -> None:
        forget_src = read(FORGET_CC)
        worker_fn = forget_src.split("bool PurgeSessionRecoveryBackupsOnWorker(", 1)[
            1
        ].split("\n}\n", 1)[0]
        self.assertIn("store.PurgeForForgetSession()", worker_fn)

        purge_fn = forget_src.split("void PurgeSessionRecoveryBackups(", 1)[1].split(
            "\n}\n", 1
        )[0]
        cancel_pos = purge_fn.index(
            "BoringSessionRecoveryBridge::CancelPendingWritesForForgetSession(profile);"
        )
        sequenced_pos = purge_fn.index("io_task_runner->PostTaskAndReplyWithResult(")
        post_pos = purge_fn.index("&PurgeSessionRecoveryBackupsOnWorker")
        self.assertLess(cancel_pos, sequenced_pos)
        self.assertLess(sequenced_pos, post_pos)

    def test_forget_session_patch_hooks_startup_and_avoids_gn_cycles(self) -> None:
        patch_text = read(FORGET_PATCH)
        for token in (
            'source_set("boring_session_recovery_headers")',
            '"../boring/boring_session_recovery_bridge.h"',
            '"../boring/boring_session_recovery_bridge.cc"',
            '"../boring/boring_password_health_bridge.cc"',
            '"//chrome/browser/ui/views/toolbar:boring_session_recovery_headers"',
            '"//components/boring/password_hygiene:hibp_client"',
            "BoringSessionRecoveryBridge::OnProfileStartup(",
            "chrome://boring-protection#session-recovery",
            "OpenURLsInBrowser(/*browser=*/nullptr, process_startup,",
        ):
            self.assertIn(token, patch_text)
        # Single-target GN header ownership: bridge header must appear once only
        # (in boring_session_recovery_headers, never duplicated in impl).
        self.assertEqual(
            patch_text.count('"../boring/boring_session_recovery_bridge.h"'), 1
        )
        # Crash-loop early return must precede DetermineURLsAndLaunch.
        hook_pos = patch_text.index("BoringSessionRecoveryBridge::OnProfileStartup(")
        launch_pos = patch_text.index("DetermineURLsAndLaunch(process_startup")
        self.assertLess(hook_pos, launch_pos)


class PasswordPasskeyHibpSecurityContractTest(unittest.TestCase):
    def test_zero_plaintext_or_raw_hash_fields_in_bridge_header_and_webui(self) -> None:
        header_code = strip_cpp_comments(read(PW_BRIDGE_H))
        for forbidden in (
            "password_value",
            "plaintext",
            "username",
            "sha1",
            "raw_hash",
            "suffix_hex",
            "group_id",
        ):
            self.assertNotIn(
                forbidden,
                header_code.lower(),
                f"Sensitive field name {forbidden!r} must never appear in bridge header",
            )

        prot_src = read(PROTECTION_CC)
        for fn_name in (
            "void OnPasswordHealthReady(",
            "void OnBreachCheckReady(",
            "void OnPasskeyHealthReady(",
        ):
            fn_body = prot_src.split(fn_name, 1)[1].split("\n  }\n", 1)[0]
            for forbidden in (
                '"password"',
                '"username"',
                '"email"',
                '"hash"',
                '"suffix"',
                '"prefix"',
                '"groupId"',
            ):
                self.assertNotIn(
                    forbidden,
                    fn_body,
                    f"WebUI payload in {fn_name} must not expose {forbidden}",
                )

    def test_password_health_bridge_cleanses_all_buffers_and_skips_otr(self) -> None:
        src = read(PW_BRIDGE_CC)
        for token in (
            "ProfilePasswordStoreFactory::GetForProfile(",
            "ServiceAccessType::EXPLICIT_ACCESS",
            "store->GetAllLogins(",
            "struct ScopedCleansedString",
            "password_hygiene::CleanseString(&value);",
            "crypto::SecureU16String",
            "cred.password_value.secure_value()",
            "password_hygiene::AuditPasswordStrength(",
            "password_hygiene::PasswordReuseAuditor",
            "reuse_auditor.Reset();",
            "password_hygiene::ProbePlatformAuthenticator()",
            "ScanNativeHosts()",
            "password_hygiene::EvaluatePasskeyAndManagerHealth(input)",
            "base::ThreadPool::PostTaskAndReplyWithResult",
            "base::MayBlock()",
            "context->IsOffTheRecord()",
            "password_hygiene::BreachCheckTrigger::kExplicitUserClick",
            "password_hygiene::IsExplicitBreachCheckAllowed(consent)",
            "hibp_client_.CancelAndScrub();",
        ):
            self.assertIn(token, src)

    def test_hibp_client_enforces_explicit_click_k_anon_and_single_concurrency(
        self,
    ) -> None:
        h_text = read(HIBP_CLIENT_H)
        cc_text = read(HIBP_CLIENT_CC)

        self.assertIn("class HibpClient", h_text)
        self.assertIn("bool CheckPassword(", h_text)
        self.assertIn("bool CheckPreparedBatch(", h_text)
        self.assertIn("void CancelAndScrub();", h_text)

        for token in (
            "IsExplicitBreachCheckAllowed(consent)",
            "HibpError::kAutomaticChecksForbidden",
            "HibpError::kExplicitUserClickRequired",
            "ValidateRangeRequest(",
            "IsValidHibpRangeUrl(req.url)",
            "kHibpPaddingHeaderName",
            "kHibpPaddingHeaderValue",
            "CredentialsMode::kOmit",
            "net::ReferrerPolicy::NO_REFERRER",
            "net::LOAD_DISABLE_CACHE",
            "RedirectMode::kError",
            "kMaxRangeResponseBytes",
            "if (in_flight_ || !url_loader_factory)",
            "seen_prefixes.insert(group.request.prefix_hex)",
            "CleanseString(&*response_body);",
            "single_session_.Scrub();",
            "item.session.Scrub();",
        ):
            self.assertIn(token, cc_text)

    def test_hibp_never_triggered_automatically_on_protection_page_load(self) -> None:
        prot_src = read(PROTECTION_CC)
        handle_get = prot_src.split("void HandleGet(", 1)[1].split("\n  }\n", 1)[0]
        self.assertNotIn("RequestOptInBreachCheck", handle_get)
        self.assertNotIn("HandleCheckPasswordBreaches", handle_get)

        handle_breach = prot_src.split("void HandleCheckPasswordBreaches(", 1)[1].split(
            "\n  }\n", 1
        )[0]
        self.assertIn(
            "args.size() == 1 && args[0].is_bool() && args[0].GetBool()",
            handle_breach,
        )


class ProtectionUiWave13CNodeTest(unittest.TestCase):
    def test_html_has_wave13c_containers_and_no_inline_handlers(self) -> None:
        html = extract_protection_html()
        for elem_id in (
            "update-recovery-box",
            "session-recovery-box",
            "password-health-box",
            "passkey-health-box",
        ):
            self.assertIn(f'id="{elem_id}"', html)
        self.assertNotIn("onclick=", html.lower())
        self.assertNotIn("onerror=", html.lower())

    def test_node_exercises_updates_safe_restore_password_hibp_and_passkey_ui(
        self,
    ) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")

        script = extract_protection_script()
        harness = r"""
const byId = new Map();
const sent = [];

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(c) { this.set.add(c); }
  remove(c) { this.set.delete(c); }
  contains(c) { return this.set.has(c); }
}

class FakeElement {
  constructor(tag) {
    this.tagName = String(tag || 'div').toUpperCase();
    this._id = '';
    this.className = '';
    this.classList = new FakeClassList();
    this.children = [];
    this.parentNode = null;
    this.dataset = {};
    this.attrs = {};
    this.listeners = {};
    this.style = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = '';
    this.type = '';
    this.href = '';
    this.target = '';
    this.rel = '';
    this.htmlFor = '';
    this._text = '';
  }
  get id() { return this._id; }
  set id(v) {
    if (this._id) byId.delete(this._id);
    this._id = String(v);
    if (this._id) byId.set(this._id, this);
  }
  get textContent() {
    if (!this.children.length) return this._text;
    return this._text + this.children.map(c => typeof c === 'string' ? c : c.textContent).join('');
  }
  set textContent(v) {
    this._text = String(v);
    this.children = [];
  }
  get firstChild() { return this.children[0] || null; }
  append(...nodes) {
    for (const n of nodes) {
      if (typeof n === 'string') {
        this.children.push(n);
      } else if (n) {
        n.parentNode = this;
        this.children.push(n);
      }
    }
  }
  prepend(...nodes) {
    for (const n of nodes.reverse()) {
      if (typeof n === 'string') {
        this.children.unshift(n);
      } else if (n) {
        n.parentNode = this;
        this.children.unshift(n);
      }
    }
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] || null; }
  addEventListener(ev, fn) {
    if (!this.listeners[ev]) this.listeners[ev] = [];
    this.listeners[ev].push(fn);
  }
  click() {
    if (this.disabled) return;
    for (const fn of (this.listeners.click || [])) fn({ target: this });
  }
  focus() { document.activeElement = this; }
  contains(node) {
    if (node === this) return true;
    for (const c of this.children) {
      if (c && typeof c !== 'string' && c.contains(node)) return true;
    }
    return false;
  }
  querySelectorAll(sel) {
    const out = [];
    const wantClass = sel.startsWith('.') ? sel.slice(1) : null;
    const walk = (el) => {
      for (const c of el.children) {
        if (!c || typeof c === 'string') continue;
        const classes = (c.className || '').split(/\s+/).filter(Boolean);
        if ((wantClass && classes.includes(wantClass)) ||
            (!wantClass && c.tagName === sel.toUpperCase())) {
          out.push(c);
        }
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  scrollIntoView() {}
}

global.document = {
  activeElement: null,
  getElementById(id) {
    if (!byId.has(id)) {
      const stub = new FakeElement('div');
      stub.id = id;
    }
    return byId.get(id);
  },
  createElement(tag) { return new FakeElement(tag); },
  querySelectorAll() { return []; },
};
global.window = global;
global.location = { hash: '#session-recovery' };
global.chrome = { send(msg, args) { sent.push([msg, args]); } };

// Pre-seed required page containers.
for (const id of [
  'update-state', 'update-desc', 'check-update-row', 'check-update-desc',
  'update-recovery-box', 'session-recovery-box', 'password-health-box',
  'passkey-health-box', 'live',
]) {
  const e = new FakeElement('div');
  e.id = id;
}

__SCRIPT__

const assert = (cond, msg) => {
  if (!cond) throw new Error('ASSERT FAILED: ' + msg);
};

// 1. Update policy hold on installed copy.
showUpdates('ready', true, '159.0.8154.112.1', {
  checked: true,
  checking: false,
  heldByPolicy: true,
  phase: 'quarantined',
  message: 'Update blocked: older version rejected.',
  guidance: 'Wait for a newer signed release.',
}, null);
assert(byId.get('update-state').textContent === 'Held', 'installed hold badge');
assert(byId.get('update-policy-card') !== undefined, 'policy card rendered');
assert(
  byId.get('update-policy-message').textContent.includes('older version rejected'),
  'policy message rendered'
);
assert(
  byId.get('update-policy-guidance').textContent.includes('Wait for a newer'),
  'policy guidance rendered'
);

// 2. Portable copy with valid HTTPS update available.
showUpdates('portable', false, '159.0.8154.112.1', {
  checked: true,
  checking: false,
  heldByPolicy: false,
  phase: 'healthy',
}, {
  checked: true,
  checking: false,
  hasUpdate: true,
  latestVersion: '159.0.8154.120.2',
  releaseUrl: 'https://github.com/JD-D3V/boring-web-browser/releases/tag/v159.0.8154.120.2',
  recoveryMessage: 'Updates are healthy.',
});
assert(byId.get('update-state').textContent === 'Update available', 'portable badge');
assert(byId.get('check-update-row').hidden === false, 'portable check row visible');
assert(byId.get('portable-update-card') !== undefined, 'portable card rendered');
const link = byId.get('portable-release-link');
assert(link && link.href.startsWith('https://github.com/'), 'portable release link');
assert(link.target === '_blank' && link.rel === 'noopener noreferrer', 'portable link rel');

// 3. Portable copy must reject javascript: releaseUrl.
byId.delete('portable-release-link');
showUpdates('portable', false, '159.0.8154.112.1', {
  checked: true,
  heldByPolicy: false,
  phase: 'healthy',
}, {
  checked: true,
  hasUpdate: true,
  latestVersion: '159.0.8154.120.2',
  releaseUrl: 'javascript:alert(1)',
});
assert(!byId.has('portable-release-link'), 'unsafe javascript: link rejected');

// 4. Safe Restore Picker (crash loop -> unchecked by default, select/restore/dismiss).
sent.length = 0;
showSessionRecovery({
  available: true,
  pickerActive: true,
  crashLoopDetected: true,
  usedPreviousBackup: true,
  recentCrashCount: 3,
  tabs: [
    { url: 'https://example.com/a', title: '<img onerror=alert(1)> Docs', pinned: true, tabGroupId: 'grp12345678' },
    { url: 'https://example.org/b', title: 'Notes', pinned: false, tabGroupId: '' },
  ],
});
assert(byId.get('session-recovery') !== undefined, 'picker rendered');
const cbs = byId.get('session-recovery-box').querySelectorAll('.session-recovery-cb');
assert(cbs.length === 2, 'two checkboxes');
assert(!cbs[0].checked && !cbs[1].checked, 'crash loop defaults unchecked');
assert(
  byId.get('session-recovery-desc').textContent.includes('previous rolling backup'),
  'previous backup note shown'
);
// Clicking restore with nothing selected should warn and not send IPC.
byId.get('session-restore-selected').click();
assert(sent.length === 0, 'empty selection sends no IPC');
assert(byId.get('session-recovery-status').textContent.includes('Select at least one'), 'empty warn');
// Select all -> Select none -> check only first tab -> restore.
byId.get('session-select-all').click();
assert(cbs[0].checked && cbs[1].checked, 'select all works');
byId.get('session-select-none').click();
assert(!cbs[0].checked && !cbs[1].checked, 'select none works');
cbs[0].checked = true;
byId.get('session-restore-selected').click();
assert(sent.length === 1 && sent[0][0] === 'restoreSessionTabs', 'restore IPC sent');
assert(JSON.stringify(sent[0][1]) === JSON.stringify([['https://example.com/a']]), 'restore payload');
byId.get('session-dismiss').click();
assert(sent.length === 2 && sent[1][0] === 'dismissSessionRecovery', 'dismiss IPC sent');

// 5. Offline password audit + strictly opt-in HIBP button.
sent.length = 0;
showPasswordHealth({
  available: true,
  loaded: true,
  error: false,
  totalSaved: 4,
  strongCount: 2,
  fairCount: 1,
  weakCount: 1,
  reusedGroupCount: 1,
  reusedSiteCount: 2,
  summary: 'Checked 4 saved passwords offline: 1 weak, 1 reused group.',
  weakSites: [{ site: 'bank.example', strength: 'weak', tips: ['Use at least 12 characters.'] }],
  reusedGroups: [{ sites: ['shop.example', 'forum.example'] }],
});
assert(byId.get('password-health-badge').textContent === 'Needs review', 'pw badge');
assert(byId.get('password-weak-list').textContent.includes('bank.example'), 'weak site shown');
assert(byId.get('password-reuse-list').textContent.includes('shop.example, forum.example'), 'reuse shown');
assert(sent.length === 0, 'HIBP never auto-sent on render');

byId.get('check-password-breaches').click();
assert(byId.get('check-password-breaches').disabled === true, 'HIBP button disabled while running');
assert(
  sent.length === 1 && sent[0][0] === 'checkPasswordBreaches' &&
  JSON.stringify(sent[0][1]) === JSON.stringify([true]),
  'explicit click sends [true]'
);

showBreachCheck({
  available: true,
  ran: true,
  inProgress: false,
  error: false,
  checkedCount: 4,
  breachedCount: 1,
  prefixesQueried: 3,
  breachedSites: ['bank.example'],
  statusMessage: 'Found 1 saved password in known data breaches across 1 site.',
});
assert(byId.get('check-password-breaches').disabled === false, 'HIBP button re-enabled');
assert(byId.get('hibp-breach-sites').textContent.includes('bank.example'), 'breached site rendered');

// 6. Local passkey / Windows Hello diagnostics card.
showPasskeyHealth({
  available: true,
  overallStatus: 'healthy',
  passkeysReady: true,
  platformAuthenticatorReady: true,
  summary: 'Passkeys (Windows Hello) are ready.',
  checks: [
    { code: 'platform_auth', severity: 'healthy', title: 'Windows Hello ready', detail: 'Platform WebAuthn API v7 available.', action: '' },
  ],
});
assert(byId.get('passkey-health-badge').textContent === 'Ready', 'passkey badge');
assert(byId.get('passkey-health-checks').textContent.includes('Windows Hello ready'), 'passkey check item');

console.log('WAVE13C_NODE_OK');
""".replace("__SCRIPT__", script)

        proc = subprocess.run(
            [node, "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node DOM harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("WAVE13C_NODE_OK", proc.stdout)


class Chromium159CompileCheckTest(unittest.TestCase):
    def _assert_compiles(self, src: Path, like_obj: str) -> None:
        proc = _compile_with_chromium_159(src, like_obj)
        self.assertEqual(
            proc.returncode,
            0,
            f"clang-cl /Zs /WX failed for {src.name}:\n{proc.stdout}\n{proc.stderr}",
        )

    def test_clang_cl_browser_updater(self) -> None:
        self._assert_compiles(
            UPDATER_CC, "obj/components/boring/update/update/browser_updater.obj"
        )

    def test_clang_cl_hibp_client(self) -> None:
        self._assert_compiles(
            HIBP_CLIENT_CC,
            "obj/components/boring/update/update/browser_updater.obj",
        )

    def test_clang_cl_protection_ui(self) -> None:
        self._assert_compiles(
            PROTECTION_CC,
            "obj/components/boring/protection/protection/protection_ui.obj",
        )

    def test_clang_cl_session_recovery_bridge(self) -> None:
        self._assert_compiles(
            SESSION_BRIDGE_CC,
            "obj/chrome/browser/ui/views/toolbar/impl/boring_forget.obj",
        )

    def test_clang_cl_password_health_bridge(self) -> None:
        self._assert_compiles(
            PW_BRIDGE_CC,
            "obj/chrome/browser/ui/views/toolbar/impl/boring_forget.obj",
        )

    def test_clang_cl_boring_forget(self) -> None:
        self._assert_compiles(
            FORGET_CC,
            "obj/chrome/browser/ui/views/toolbar/impl/boring_forget.obj",
        )


if __name__ == "__main__":
    unittest.main()
