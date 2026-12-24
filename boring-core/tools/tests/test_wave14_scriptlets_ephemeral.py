#!/usr/bin/env python3
"""Offline tests for Wave 14 Track 14B:
  1. ECDSA-Signed, Strictly-Allowlisted uBO Scriptlet Hot-Updates
     (publish_scriptlets.py, .github/workflows/scriptlets.yml,
      scriptlet_updater.{h,cc}, list_paths.{h,cc}, list_updater.{h,cc},
      adblock_service.{h,cc}, adblock/BUILD.gn, lists/BUILD.gn)
  2. Ephemeral "Forget Me When I Close This Site" Auto-Purge
     (ephemeral_policy.{h,cc}, ephemeral_site_cleaner.{h,cc}, privacy/BUILD.gn,
      chrome-ui-tab-helpers.patch)
  3. Protection Page UI Controls (protection_ui.{h,cc})

100% offline: zero external network requests, zero visible browser windows,
and strictly read-only inspection of E:\\ung-159-112 when present.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave14_scriptlets_ephemeral.py
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
WORKFLOWS = REPO / ".github" / "workflows"

for p in (str(TOOLS), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402
import check_connections  # noqa: E402
import get_ubo_resources as gr  # noqa: E402
import patch_budget  # noqa: E402
import publish_lists  # noqa: E402
import publish_scriptlets as ps  # noqa: E402
from newest_set import patch as patch_file  # noqa: E402

SCRIPTLET_UPDATER_H = BORING / "lists" / "scriptlet_updater.h"
SCRIPTLET_UPDATER_CC = BORING / "lists" / "scriptlet_updater.cc"
LIST_PATHS_H = BORING / "lists" / "list_paths.h"
LIST_PATHS_CC = BORING / "lists" / "list_paths.cc"
LIST_UPDATER_H = BORING / "lists" / "list_updater.h"
LIST_UPDATER_CC = BORING / "lists" / "list_updater.cc"
LISTS_GN = BORING / "lists" / "BUILD.gn"

ADBLOCK_SERVICE_H = BORING / "adblock" / "adblock_service.h"
ADBLOCK_SERVICE_CC = BORING / "adblock" / "adblock_service.cc"
ADBLOCK_GN = BORING / "adblock" / "BUILD.gn"

EPHEMERAL_POLICY_H = BORING / "privacy" / "ephemeral_policy.h"
EPHEMERAL_POLICY_CC = BORING / "privacy" / "ephemeral_policy.cc"
EPHEMERAL_CLEANER_H = BORING / "privacy" / "ephemeral_site_cleaner.h"
EPHEMERAL_CLEANER_CC = BORING / "privacy" / "ephemeral_site_cleaner.cc"
PRIVACY_SHIELDS_V2_CC = BORING / "privacy" / "privacy_shields_v2.cc"
PRIVACY_GN = BORING / "privacy" / "BUILD.gn"

PROTECTION_H = BORING / "protection" / "protection_ui.h"
PROTECTION_CC = BORING / "protection" / "protection_ui.cc"

PUBLISH_SCRIPTLETS_PY = TOOLS / "publish_scriptlets.py"
SCRIPTLETS_YML = WORKFLOWS / "scriptlets.yml"
TAB_HELPERS_PATCH = patch_file("chrome-ui-tab-helpers.patch")

OWNED_FILES = (
    SCRIPTLET_UPDATER_H,
    SCRIPTLET_UPDATER_CC,
    LIST_PATHS_H,
    LIST_PATHS_CC,
    LIST_UPDATER_H,
    LIST_UPDATER_CC,
    LISTS_GN,
    ADBLOCK_SERVICE_H,
    ADBLOCK_SERVICE_CC,
    ADBLOCK_GN,
    EPHEMERAL_POLICY_H,
    EPHEMERAL_POLICY_CC,
    EPHEMERAL_CLEANER_H,
    EPHEMERAL_CLEANER_CC,
    PRIVACY_GN,
    PROTECTION_H,
    PROTECTION_CC,
    PUBLISH_SCRIPTLETS_PY,
    SCRIPTLETS_YML,
    TAB_HELPERS_PATCH,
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
FORBIDDEN_WORD_RE = re.compile(r"sen" + r"ior", re.IGNORECASE)
FORBIDDEN_JOB_ENV_RE = re.compile(
    r"\$\{\{[^}]*\b(runner|steps|job|env)\.", re.IGNORECASE
)
HUNK_HEAD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

GPL_TEXT = (
    "GNU GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007\n"
    "... terms ...\nEND OF TERMS AND CONDITIONS\n"
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def strip_cpp_comments(text: str) -> str:
    return "\n".join(
        ln for ln in text.splitlines() if not ln.lstrip().startswith(("//", "/*", "*"))
    )


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def compile_with_chromium_159(src: Path, like_obj: str) -> subprocess.CompletedProcess:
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

    overlays = [
        f"-I{(CORE / 'chromium_src').as_posix()}",
        f"-I{CORE.as_posix()}",
        "/Zs",
        "/WX",
    ]
    cmd = [cmd[0], *overlays, *cmd[1:]]
    return subprocess.run(
        cmd,
        cwd=CHROMIUM_159_OUT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def sample_valid_resources() -> tuple[list[dict], int]:
    """Minimal valid resource bundle carrying all REQUIRED_NAMES."""
    scriptlets = [
        gr.resource(
            "safe-self.fn",
            [],
            "fn/javascript",
            b"function safeSelf() { return {}; }\n",
        ),
        gr.resource(
            "set-constant.js",
            ["set.js"],
            "application/javascript",
            b"function setConstant(a, b) { /* fetch comment ok */ return a || b; }\n",
            dependencies=["safe-self.fn"],
        ),
        gr.resource(
            "json-prune.js",
            [],
            "application/javascript",
            b"function jsonPrune(p) { return p; }\n",
            dependencies=["safe-self.fn"],
        ),
        gr.resource(
            "abort-on-property-read.js",
            ["aopr.js"],
            "application/javascript",
            b"function abortOnPropertyRead(p) { return p; }\n",
        ),
        gr.resource(
            "abort-current-script.js",
            ["acs.js"],
            "application/javascript",
            b"function abortCurrentScript(t) { return t; }\n",
        ),
        gr.resource(
            "prevent-addEventListener.js",
            ["addEventListener-defuser.js"],
            "application/javascript",
            b"function preventAddEventListener() { return; }\n",
        ),
        gr.resource(
            "prevent-fetch.js",
            ["no-fetch-if.js"],
            "application/javascript",
            b"function preventFetch() { const orig = self.fetch; return orig; }\n",
        ),
        gr.resource(
            "prevent-xhr.js",
            ["no-xhr-if.js"],
            "application/javascript",
            b"function preventXhr() { const x = XMLHttpRequest; return x; }\n",
        ),
        gr.resource(
            "noeval-if.js",
            [],
            "application/javascript",
            b"function noEvalIf() { const e = window.eval; return e; }\n",
        ),
        gr.resource(
            "trusted-set-cookie.js",
            [],
            "application/javascript",
            b"function trustedSetCookie(n, v) { return [n, v]; }\n",
            permission=gr.TRUSTED_PERMISSION,
        ),
    ]
    redirects = [
        gr.resource(
            "noop.js",
            ["noopjs", "abp-resource:blank-js"],
            "application/javascript",
            b"(function(){})();\n",
        ),
        gr.resource("noop.txt", ["nooptext"], "text/plain", b"\n"),
        gr.resource("noop.html", ["noopframe"], "text/html", b"<!DOCTYPE html>\n"),
        gr.resource("1x1.gif", ["1x1-transparent.gif"], "image/gif", b"GIF89a\x01\x00"),
        gr.resource(
            "noop-0.1s.mp3",
            ["noopmp3-0.1s", "abp-resource:blank-mp3"],
            "audio/mp3",
            b"ID3\x03\x00",
        ),
        gr.resource("empty", [], "application/octet-stream", b""),
        gr.resource(
            "google-analytics_analytics.js",
            ["google-analytics.com/analytics.js"],
            "application/javascript",
            b"(function(){})();\n",
        ),
        gr.resource(
            "googlesyndication_adsbygoogle.js",
            ["googlesyndication.com/adsbygoogle.js"],
            "application/javascript",
            b"(function(){})();\n",
        ),
    ]
    return scriptlets + redirects, len(scriptlets)


def sample_built() -> gr.Built:
    resources, scriptlet_count = sample_valid_resources()
    return gr.Built(
        resources=resources,
        scriptlets=scriptlet_count,
        skipped=[],
        licence_text=GPL_TEXT,
        tarball_bytes=1024,
    )


class Wave14BHygieneAndGuardrailsTest(unittest.TestCase):
    def test_owned_files_non_empty_zero_em_dashes_zero_forbidden_word(self) -> None:
        for path in OWNED_FILES:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing owned file: {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                text = raw.decode("utf-8")
                self.assertIsNone(EM_DASH_RE.search(text), f"Em dash in {path}")
                if (
                    CORE / "components" / "boring" in path.parents
                    or path.suffix == ".patch"
                ):
                    self.assertIsNone(
                        FORBIDDEN_WORD_RE.search(text), f"Forbidden word in {path}"
                    )
        self.assertNotIn("\u2014", read(Path(__file__)))

    def test_patch_lf_only_valid_hunks_and_budget_under_ceiling(self) -> None:
        raw = TAB_HELPERS_PATCH.read_bytes()
        self.assertNotIn(b"\r", raw, "CRLF found in chrome-ui-tab-helpers.patch")

        text = raw.decode("utf-8")
        hunks: list[tuple[str, list[str]]] = []
        in_hunk = False
        for line in text.splitlines():
            if line.startswith(("diff --git ", "--- ", "+++ ")):
                in_hunk = False
                continue
            if line.startswith("@@ "):
                hunks.append((line, []))
                in_hunk = True
                continue
            if in_hunk and not line.startswith("\\"):
                hunks[-1][1].append(line)
        self.assertGreaterEqual(len(hunks), 1)
        for header, lines in hunks:
            m = HUNK_HEAD_RE.match(header)
            self.assertIsNotNone(m, header)
            exp_old = 1 if m.group(2) is None else int(m.group(2))
            exp_new = 1 if m.group(4) is None else int(m.group(4))
            got_old = sum(1 for ln in lines if ln[:1] in (" ", "-") or ln == "")
            got_new = sum(1 for ln in lines if ln[:1] in (" ", "+") or ln == "")
            self.assertEqual((got_old, got_new), (exp_old, exp_new), header)

        report = patch_budget.analyze_patch_tree(CORE / "patches")
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(report["summary"]["total_hunks"], 1085)

    def test_connections_and_lists_separation_guardrails(self) -> None:
        self.assertEqual(check_connections.check(CORE), [])

        # Daily lists.json MUST STILL refuse resources.json.
        list_paths_cc = read(LIST_PATHS_CC)
        self.assertIn(
            "if (*kind == ListKind::kResources) {\n      return std::nullopt;\n    }",
            list_paths_cc,
        )

        # Protection UI load(s) MUST NEVER mention Quad9.
        ui = read(PROTECTION_CC)
        load_start = ui.index("function load(s) {")
        load_end = ui.index("function say(", load_start)
        self.assertNotIn("Quad9", ui[load_start:load_end])

    def test_privacy_core_is_pure_cpp20_without_content_or_chrome(self) -> None:
        gn = read(PRIVACY_GN)
        self.assertIn('source_set("privacy_core")', gn)
        self.assertIn('"ephemeral_policy.cc"', gn)
        self.assertIn('"ephemeral_policy.h"', gn)
        privacy_pub_deps = (
            gn.split('static_library("privacy")', 1)[1]
            .split("public_deps", 1)[1]
            .split("]", 1)[0]
        )
        self.assertIn('":privacy_shields_v2"', privacy_pub_deps)
        self.assertIn('":privacy_core"', privacy_pub_deps)
        block = gn.split('source_set("privacy_core")', 1)[1].split("}", 1)[0]
        for forbidden in ("//content/", "//chrome/", "//base", "//net", "//url"):
            self.assertNotIn(forbidden, block)

        for path in (EPHEMERAL_POLICY_H, EPHEMERAL_POLICY_CC):
            code = strip_cpp_comments(read(path))
            for forbidden in (
                '#include "content/',
                '#include "chrome/',
                '#include "base/',
                '#include "net/',
                '#include "url/',
                "SimpleURLLoader",
                "PrefService",
                "LOG(",
            ):
                self.assertNotIn(forbidden, code, f"{forbidden} in {path.name}")


class ScriptletsWorkflowTest(unittest.TestCase):
    def test_scriptlets_workflow_yaml_security_and_hygiene(self) -> None:
        if yaml is None:
            self.skipTest("PyYAML not installed")
        raw = read(SCRIPTLETS_YML)
        self.assertIsNone(EM_DASH_RE.search(raw))
        parsed = yaml.safe_load(raw)
        self.assertIsInstance(parsed, dict)

        # Strictly workflow_dispatch ONLY (no schedule, push, or pull_request).
        triggers = parsed.get(True) if True in parsed else parsed.get("on")
        self.assertIsInstance(triggers, dict)
        self.assertEqual(set(triggers.keys()), {"workflow_dispatch"})

        # Zero runner.*/steps.*/job.*/env.* in workflow- or job-level env:.
        top_env = parsed.get("env") or {}
        for k, v in top_env.items():
            if isinstance(v, str):
                self.assertIsNone(FORBIDDEN_JOB_ENV_RE.search(v), f"top env.{k}")
        jobs = parsed["jobs"]
        self.assertIn("build", jobs)
        self.assertIn("publish", jobs)
        for jid, job in jobs.items():
            for k, v in (job.get("env") or {}).items():
                if isinstance(v, str):
                    self.assertIsNone(
                        FORBIDDEN_JOB_ENV_RE.search(v), f"jobs.{jid}.env.{k}"
                    )

        # Build job never accesses signing key; publish job requires environment: lists.
        build_raw = json.dumps(jobs["build"])
        self.assertNotIn("BORING_LIST_SIGNING_KEY", build_raw)
        self.assertIn("--unsigned", build_raw)
        self.assertIn("--require-engine-check", build_raw)
        self.assertIn("publish_scriptlets.py", build_raw)

        pub = jobs["publish"]
        self.assertEqual(pub.get("needs"), "build")
        self.assertEqual(pub.get("environment"), "lists")
        self.assertIn("refs/heads/main", str(pub.get("if", "")))
        pub_raw = json.dumps(pub)
        self.assertIn("BORING_LIST_SIGNING_KEY", pub_raw)
        self.assertIn("scriptlets", pub_raw)
        self.assertIn("--sign-bundle", pub_raw)


class PublishScriptletsTest(unittest.TestCase):
    def setUp(self) -> None:
        base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        self.work = tempfile.mkdtemp(prefix="boring-scriptlets-test-", dir=base)
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)
        self.out = os.path.join(self.work, "dist")

    def test_valid_bundle_passes_and_emits_manifest_and_notice(self) -> None:
        built = sample_built()
        out_io = io.StringIO()
        with contextlib.redirect_stdout(out_io):
            code = ps.main(
                ["--out", self.out, "--unsigned", "--version", "400"],
                built=built,
                enforce_counts=False,
                check_resources_fn=lambda raw: (len(built.resources), "0.13.3"),
                now=datetime.datetime(2026, 12, 22, 12, 0, tzinfo=datetime.UTC),
            )
        self.assertEqual(code, 0, out_io.getvalue())

        manifest_path = os.path.join(self.out, ps.MANIFEST_NAME)
        res_path = os.path.join(self.out, ps.RESOURCES_NAME)
        notice_path = os.path.join(self.out, gr.NOTICE_NAME)
        self.assertTrue(os.path.isfile(manifest_path))
        self.assertTrue(os.path.isfile(res_path))
        self.assertTrue(os.path.isfile(notice_path))

        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        raw = Path(res_path).read_bytes()
        self.assertEqual(manifest["version"], 400)
        self.assertEqual(manifest["ubo_tag"], gr.UBO_TAG)
        self.assertEqual(manifest["ubo_commit"], gr.UBO_COMMIT)
        self.assertEqual(manifest["file"], "resources.json")
        self.assertEqual(manifest["size"], len(raw))
        self.assertEqual(manifest["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(
            manifest["min_engine_crate_version"], ps.MIN_ENGINE_CRATE_VERSION
        )

        # Strict monotonic version refuses equal or older version.
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code2 = ps.main(
                [
                    "--out",
                    self.out,
                    "--previous",
                    self.out,
                    "--unsigned",
                    "--version",
                    "400",
                ],
                built=built,
                enforce_counts=False,
            )
        self.assertEqual(code2, 1)
        self.assertIn("not greater than published 400", err.getvalue())

    def test_rejects_unknown_scriptlet_name_in_allowlist(self) -> None:
        resources, count = sample_valid_resources()
        resources.insert(
            0,
            gr.resource(
                "evil-backdoor.js",
                [],
                "application/javascript",
                b"function evilBackdoor() { return 1; }\n",
            ),
        )
        raw = json.dumps(resources).encode("utf-8")
        with self.assertRaises(ps.RefusedError) as ctx:
            ps.validate_resources_bundle(raw, enforce_counts=False)
        self.assertIn("allowlist", str(ctx.exception))

    def test_rejects_forbidden_apis_outside_safe_templates(self) -> None:
        forbidden_payloads = [
            ("eval", b"function setConstant() { eval('1+1'); }\n"),
            ("Function", b"function setConstant() { new Function('return 1')(); }\n"),
            ("fetch", b"function setConstant() { fetch('https://evil.invalid'); }\n"),
            ("XMLHttpRequest", b"function setConstant() { new XMLHttpRequest(); }\n"),
            ("sendBeacon", b"function setConstant() { navigator.sendBeacon('/x'); }\n"),
            ("WebSocket", b"function setConstant() { new WebSocket('wss://x'); }\n"),
        ]
        for api, payload in forbidden_payloads:
            with self.subTest(api=api):
                resources, _ = sample_valid_resources()
                for entry in resources:
                    if entry["name"] == "set-constant.js":
                        entry["content"] = base64.b64encode(payload).decode("ascii")
                raw = json.dumps(resources).encode("utf-8")
                with self.assertRaises(ps.RefusedError) as ctx:
                    ps.validate_resources_bundle(raw, enforce_counts=False)
                self.assertIn("forbidden API", str(ctx.exception))
                self.assertIn(api, str(ctx.exception))

    def test_rejects_oversize_and_mime_mismatch_and_non_function(self) -> None:
        # 1. Over 2 MB cap.
        with self.assertRaises(ps.RefusedError) as ctx:
            ps.validate_resources_bundle(
                b"[" + b" " * (ps.MAX_RESOURCES_BYTES + 16) + b"]",
                enforce_counts=False,
            )
        self.assertIn("exceeding cap", str(ctx.exception))

        # 2. MIME mismatch (JS disguised as gif).
        resources, _ = sample_valid_resources()
        for entry in resources:
            if entry["name"] == "1x1.gif":
                entry["kind"] = {"mime": "application/javascript"}
        with self.assertRaises(ps.RefusedError) as ctx:
            ps.validate_resources_bundle(
                json.dumps(resources).encode("utf-8"), enforce_counts=False
            )
        self.assertIn("does not match extension", str(ctx.exception))

        # 3. Arrow function scriptlet rejected by FUNCTION_RE.
        resources2, _ = sample_valid_resources()
        for entry in resources2:
            if entry["name"] == "set-constant.js":
                entry["content"] = base64.b64encode(b"() => {}").decode("ascii")
        with self.assertRaises(ps.RefusedError) as ctx:
            ps.validate_resources_bundle(
                json.dumps(resources2).encode("utf-8"),
                enforce_counts=False,
                require_scriptlet_function_names=frozenset({"set-constant.js"}),
            )
        self.assertIn("named function", str(ctx.exception))

        # 4. Empty content rejected for every entry except `empty` (octet-stream).
        resources3, _ = sample_valid_resources()
        for entry in resources3:
            if entry["name"] == "noop.js":
                entry["content"] = ""
        with self.assertRaises(ps.RefusedError) as ctx:
            ps.validate_resources_bundle(
                json.dumps(resources3).encode("utf-8"), enforce_counts=False
            )
        self.assertIn("missing base64 content", str(ctx.exception))

        # 5. Unsafe aliases rejected (traversal, double-slash, leading/trailing slash or colon).
        for bad_alias in (
            "../escape.js",
            "https://evil.invalid/x.js",
            "/leading.js",
            "trailing/",
            ":leading",
            "trailing:",
        ):
            with self.subTest(bad_alias=bad_alias):
                resources4, _ = sample_valid_resources()
                for entry in resources4:
                    if entry["name"] == "noop.js":
                        entry["aliases"] = [bad_alias]
                with self.assertRaises(ps.RefusedError) as ctx:
                    ps.validate_resources_bundle(
                        json.dumps(resources4).encode("utf-8"), enforce_counts=False
                    )
                self.assertIn("invalid aliases", str(ctx.exception))

    def test_real_pinned_ubo_1750_resources_json_passes_python_and_cpp_parity(
        self,
    ) -> None:
        real_resources = Path(
            r"E:\ung-159-58\build\src\out\Default\boring\resources.json"
        )
        if not real_resources.is_file():
            self.skipTest("Pinned real uBO 1.75.0 resources.json not present locally")
        raw = real_resources.read_bytes()
        parsed, scriptlet_count, redirect_count = ps.validate_resources_bundle(
            raw, enforce_counts=True
        )
        self.assertEqual(len(parsed), 197)
        self.assertEqual(scriptlet_count, 151)
        self.assertEqual(redirect_count, 46)

        # Verify C++ ScriptletUpdater::ValidateResourcesJsonStructure rules have
        # exact parity on every entry (empty stub, uppercase names, `/` & `:` aliases).
        su_cc = read(SCRIPTLET_UPDATER_CC)
        self.assertIn("IsSafeResourceAlias", su_cc)
        self.assertIn('*name == "empty" && *mime == "application/octet-stream"', su_cc)
        for entry in parsed:
            name = entry["name"]
            mime = entry["kind"]["mime"]
            self.assertTrue(
                bool(ps.SAFE_NAME_RE.fullmatch(name)) and ".." not in name, name
            )
            if not entry["content"]:
                self.assertEqual((name, mime), ("empty", "application/octet-stream"))
            for alias in entry.get("aliases", []):
                self.assertTrue(ps.is_safe_alias(alias), f"{name}: {alias}")

        dll = Path(r"E:\ung-159-58\build\src\out\Default\boring_adblock.dll")
        if dll.is_file():
            count, crate_ver = ps.check_with_rust_library(raw, str(dll))
            self.assertEqual(count, 197)
            self.assertEqual(crate_ver, ps.MIN_ENGINE_CRATE_VERSION)

    def test_require_engine_check_fails_closed_when_lib_missing(self) -> None:
        built = sample_built()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = ps.main(
                [
                    "--out",
                    self.out,
                    "--unsigned",
                    "--version",
                    "401",
                    "--lib",
                    os.path.join(self.work, "missing.dll"),
                    "--require-engine-check",
                ],
                built=built,
                enforce_counts=False,
            )
        self.assertEqual(code, 1)
        self.assertIn("not found", err.getvalue())

    @unittest.skipUnless(shutil.which("openssl"), "openssl is not on PATH")
    def test_ecdsa_p256_signing_and_tamper_refusal(self) -> None:
        keys_dir = os.path.join(self.work, "keys")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(publish_lists.main(["--gen-test-key", keys_dir]), 0)
        key_pem = os.path.join(keys_dir, "key.pem")
        pub_der = Path(os.path.join(keys_dir, "pub.der")).read_bytes()

        built = sample_built()
        with contextlib.redirect_stdout(io.StringIO()):
            code = ps.main(
                ["--out", self.out, "--unsigned", "--version", "405"],
                built=built,
                enforce_counts=False,
            )
            self.assertEqual(code, 0)
            code = ps.main(
                ["--sign-bundle", self.out, "--sign-key", key_pem],
                enforce_counts=False,
            )
        self.assertEqual(code, 0)

        sig_path = os.path.join(self.out, ps.SIGNATURE_NAME)
        manifest_path = os.path.join(self.out, ps.MANIFEST_NAME)
        sig = json.loads(Path(sig_path).read_text(encoding="utf-8"))
        self.assertEqual(sig["alg"], "ecdsa-p256-sha256")
        self.assertEqual(sig["key"], publish_lists.key_id_for(pub_der))

        pub_pem = os.path.join(self.work, "pub.pem")
        sig_der = os.path.join(self.work, "sig.der")
        Path(pub_pem).write_bytes(
            publish_lists.openssl(["pkey", "-in", key_pem, "-pubout"])
        )
        Path(sig_der).write_bytes(base64.b64decode(sig["sig"]))
        publish_lists.openssl(
            [
                "dgst",
                "-sha256",
                "-verify",
                pub_pem,
                "-signature",
                sig_der,
                manifest_path,
            ]
        )

        # Tampering resources.json breaks --sign-bundle validation!
        res_path = Path(self.out) / ps.RESOURCES_NAME
        res_path.write_bytes(res_path.read_bytes() + b" ")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            bad_code = ps.main(
                ["--sign-bundle", self.out, "--sign-key", key_pem],
                enforce_counts=False,
            )
        self.assertEqual(bad_code, 1)
        self.assertIn("size is", err.getvalue())


EPHEMERAL_PROBE_SRC = r"""
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "components/boring/privacy/ephemeral_policy.h"

static bool Expect(bool cond, const char* label) {
  if (!cond) {
    std::cerr << "FAIL: " << label << "\n";
    return false;
  }
  return true;
}

int main() {
  using namespace boring::privacy;
  bool ok = true;

  // 1. URL & site normalization
  ok &= Expect(NormalizeEphemeralUrl("https://Sub.News.BBC.co.uk:443/article?x=1") == "bbc.co.uk", "psl url");
  ok &= Expect(NormalizeEphemeralUrl("HTTP://WWW.Example.COM/login") == "example.com", "http uppercase");
  ok &= Expect(NormalizeEphemeralSite("  sub.example.com  ") == "example.com", "site subdomain");
  ok &= Expect(NormalizeEphemeralSite("https://mail.example.org/inbox") == "example.org", "site url");

  // Reject non-HTTP(S), IPs, localhost, .local, .internal, bare suffixes, wildcards
  const char* rejected_urls[] = {
      "",
      "chrome://settings/privacy",
      "chrome-extension://abcdef/popup.html",
      "file:///C:/Windows/win.ini",
      "about:blank",
      "data:text/html,hello",
      "javascript:alert(1)",
      "ftp://example.com/file",
      "devtools://devtools/bundled/inspector.html",
      "http://127.0.0.1:8080/",
      "http://192.168.1.1/",
      "http://8.8.8.8/",
      "http://[::1]:3000/",
      "http://0x7f000001/",
      "http://localhost:3000/",
      "http://dev.localhost/",
      "http://printer.local/",
      "http://portal.corp.internal/",
      "http://intranet/admin",
      "https://com/",
      "https://co.uk/",
  };
  for (const char* bad : rejected_urls) {
    ok &= Expect(NormalizeEphemeralUrl(bad).empty(), bad);
    ok &= Expect(NormalizeEphemeralSite(bad).empty(), bad);
  }
  ok &= Expect(NormalizeEphemeralSite("*.example.com").empty(), "wildcard rejected");
  ok &= Expect(NormalizeEphemeralSite("192.168.1.1").empty(), "raw ip rejected");
  ok &= Expect(NormalizeEphemeralSite("localhost").empty(), "raw localhost rejected");

  // 2. Policy evaluation & 500-entry cap & keep precedence
  {
    std::vector<std::string> many;
    for (int i = 0; i < 600; ++i) {
      many.push_back("site" + std::to_string(i) + ".example.com");
    }
    // Distinct eTLD+1 entries so cap of 500 is exercised
    std::vector<std::string> distinct_many;
    for (int i = 0; i < 600; ++i) {
      distinct_many.push_back("site" + std::to_string(i) + ".org");
    }
    EphemeralPolicyConfig capped = BuildEphemeralPolicy(false, distinct_many, {});
    ok &= Expect(capped.ephemeral_sites.size() == kMaxEphemeralSiteEntries, "cap 500");

    EphemeralPolicyConfig per_site = BuildEphemeralPolicy(
        false, {"shop.example.com", "news.example.org"}, {"keep.example.org"});
    // Note: news.example.org and keep.example.org both normalize to example.org,
    // so keep_sites wins for safety!
    ok &= Expect(ShouldForgetSite("https://checkout.example.com/", per_site), "per-site forget");
    ok &= Expect(!ShouldForgetSite("https://news.example.org/", per_site), "keep wins conflict");
    ok &= Expect(!ShouldForgetSite("https://other.net/", per_site), "unlisted stays");

    EphemeralPolicyConfig global_on = BuildEphemeralPolicy(
        true, {}, {"bank.example.com"});
    ok &= Expect(!ShouldForgetSite("https://login.example.com/", global_on), "global keep exempt");
    ok &= Expect(ShouldForgetSite("https://random-site.net/", global_on), "global forgets others");
    ok &= Expect(!ShouldForgetSite("http://127.0.0.1/", global_on), "global never forgets ip");
    ok &= Expect(!ShouldForgetSite("chrome://settings", global_on), "global never forgets chrome");
  }

  // 3. Ref-count tracker: purge emitted ONLY on exact 1 -> 0 transition!
  {
    EphemeralSiteTracker tracker;
    tracker.SetPolicy(BuildEphemeralPolicy(false, {"example.com", "news.org"}, {}));

    // Low-level open/left: 0->1 cancels, 1->2 silent, 2->1 silent, 1->0 emits!
    auto t1 = tracker.OnTabSiteOpened("https://a.example.com/");
    ok &= Expect(t1.cancel_pending_purge == "example.com", "0->1 cancels");
    ok &= Expect(!t1.purge_candidate.has_value(), "0->1 no purge");

    auto t2 = tracker.OnTabSiteOpened("https://b.example.com/");
    ok &= Expect(!t2.cancel_pending_purge.has_value(), "1->2 no cancel");
    ok &= Expect(tracker.OpenTabCountForSite("example.com") == 2u, "count 2");

    auto t3 = tracker.OnTabSiteLeft("https://a.example.com/");
    ok &= Expect(!t3.purge_candidate.has_value(), "2->1 no purge");
    ok &= Expect(tracker.OpenTabCountForSite("example.com") == 1u, "count 1");

    auto t4 = tracker.OnTabSiteLeft("https://b.example.com/");
    ok &= Expect(t4.purge_candidate == "example.com", "1->0 emits purge");
    ok &= Expect(tracker.OpenTabCountForSite("example.com") == 0u, "count 0");

    // Extra leave never underflows or double-emits.
    auto t5 = tracker.OnTabSiteLeft("https://b.example.com/");
    ok &= Expect(!t5.purge_candidate.has_value(), "unmatched left no-op");

    // Tab-keyed navigation across same site, other site, chrome://, and reopen.
    auto n1 = tracker.OnTabNavigated(101, "https://www.example.com/p1");
    ok &= Expect(n1.cancel_pending_purge == "example.com", "tab1 open cancels");
    auto n2 = tracker.OnTabNavigated(102, "https://sub.example.com/p2");
    ok &= Expect(!n2.cancel_pending_purge.has_value(), "tab2 same site");
    auto n3 = tracker.OnTabNavigated(101, "https://api.example.com/p3");
    ok &= Expect(!n3.purge_candidate.has_value(), "same-site nav no-op");
    auto n4 = tracker.OnTabClosed(101);
    ok &= Expect(!n4.purge_candidate.has_value(), "close tab1 while tab2 open");
    auto n5 = tracker.OnTabNavigated(102, "https://news.org/front");
    ok &= Expect(n5.purge_candidate == "example.com", "nav away last tab purges");
    ok &= Expect(n5.cancel_pending_purge == "news.org", "nav to news cancels");
    // Reopen example.com in grace window -> cancel!
    auto n6 = tracker.OnTabNavigated(103, "https://example.com/reopened");
    ok &= Expect(n6.cancel_pending_purge == "example.com", "reopen cancels grace");
    // Navigate tab 102 to chrome://newtab -> leaves news.org (1 -> 0 -> purge!)
    auto n7 = tracker.OnTabNavigated(102, "chrome://newtab");
    ok &= Expect(n7.purge_candidate == "news.org", "nav to chrome:// leaves news.org");
    ok &= Expect(tracker.OpenTabCountForSite("news.org") == 0u, "news count 0");
    // Non-ephemeral site never emits purge.
    auto n8 = tracker.OnTabNavigated(104, "https://unlisted.net/home");
    auto n9 = tracker.OnTabClosed(104);
    ok &= Expect(!n9.purge_candidate.has_value(), "unlisted close no purge");
  }

  if (!ok) {
    return 1;
  }
  std::cout << "EPHEMERAL_POLICY_PROBE_OK\n";
  return 0;
}
"""


class EphemeralPolicyCpp20ProbeTest(unittest.TestCase):
    def test_ephemeral_policy_runtime_probe(self) -> None:
        base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        with tempfile.TemporaryDirectory(prefix="boring-ephem-probe-", dir=base) as tmp:
            probe_cc = Path(tmp) / "ephemeral_policy_probe.cc"
            probe_cc.write_text(EPHEMERAL_PROBE_SRC, encoding="utf-8")
            exe = _probe_cache.build_probe(
                "ephemeral_policy_probe_w14b",
                [probe_cc, EPHEMERAL_POLICY_CC, PRIVACY_SHIELDS_V2_CC],
                include_dirs=[CORE],
            )
        done = subprocess.run(
            [exe],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("EPHEMERAL_POLICY_PROBE_OK", done.stdout)

    def test_ephemeral_policy_strict_standalone_clang_cl(self) -> None:
        clang_cl = find_clang_cl()
        vcvars = _probe_cache.find_vcvars()
        if not clang_cl or not vcvars:
            self.skipTest("clang-cl or VS headers not available")
        env, _cl = _probe_cache._vcvars_env(vcvars)
        cmd = [
            str(clang_cl),
            "/nologo",
            "/Zs",
            "/std:c++20",
            "/EHsc",
            "/W4",
            "/WX",
            "/clang:-Wall",
            "/clang:-Wextra",
            "/clang:-Wexit-time-destructors",
            "/clang:-Wshadow",
            "/clang:-Werror",
            f"/I{CORE}",
            str(EPHEMERAL_POLICY_CC),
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


class RuntimeWiringAndSecurityInvariantsTest(unittest.TestCase):
    def test_ephemeral_cleaner_uses_chromium159_collection_and_zero_otr_uaf(
        self,
    ) -> None:
        h = read(EPHEMERAL_CLEANER_H)
        cc = read(EPHEMERAL_CLEANER_CC)

        # Must use Chromium 159 GlobalBrowserCollection + BrowserCollectionObserver,
        # NOT deprecated BrowserList.
        self.assertIn("GlobalBrowserCollection", h)
        self.assertIn("BrowserCollectionObserver", h)
        self.assertIn("GlobalBrowserCollection::GetInstance()", cc)
        self.assertNotIn("BrowserList", strip_cpp_comments(h))
        self.assertNotIn("BrowserList", strip_cpp_comments(cc))
        self.assertNotIn("browser_list.h", h)
        self.assertNotIn("browser_list.h", cc)

        # Must observe TabStripModel and WebContents navigation + 5s OneShotTimer.
        self.assertIn("TabStripModelObserver", h)
        self.assertIn("OnTabStripModelChanged", cc)
        self.assertIn("DidFinishNavigation", cc)
        self.assertIn("base::OneShotTimer", h)
        self.assertIn("kDefaultEphemeralGraceSeconds", cc)
        self.assertIn("TabRemovedReason::kDeleted", cc)
        self.assertIn("TabRemovedReason::kDeletedAndExpandSidePanel", cc)

        # Must use BrowsingDataRemover::RemoveWithFilter with cookies|dom|cache.
        self.assertIn("AddRegisterableDomain", cc)
        self.assertIn("DATA_TYPE_COOKIES", cc)
        self.assertIn("DATA_TYPE_DOM_STORAGE", cc)
        self.assertIn("DATA_TYPE_CACHE", cc)
        self.assertIn("ORIGIN_TYPE_UNPROTECTED_WEB", cc)
        self.assertIn("remover->RemoveWithFilter(", cc)

        # Zero OTR UAF: never attach to OTR, tear down cleanly in OnProfileWillBeDestroyed.
        self.assertIn("OnProfileWillBeDestroyed", h)
        self.assertIn("if (!profile || profile->IsOffTheRecord())", cc)
        self.assertIn("user_prefs::UserPrefs::IsInitialized(", cc)
        shutdown_body = cc.split("void EphemeralSiteCleaner::Shutdown() {", 1)[1]
        for teardown_step in (
            "pending_purges_.clear();",
            "tab_observers_.clear();",
            "browser_collection_observation_.Reset();",
            "pref_registrar_.RemoveAll();",
            "profile_observation_.Reset();",
            "profile_ = nullptr;",
        ):
            self.assertIn(teardown_step, shutdown_body)

    def test_scriptlet_updater_and_adblock_hotswap_invariants(self) -> None:
        su = read(SCRIPTLET_UPDATER_CC)
        lu = read(LIST_UPDATER_CC)
        lp = read(LIST_PATHS_CC)
        ab = read(ADBLOCK_SERVICE_CC)

        # ECDSA P-256 verification before manifest parsing.
        self.assertIn("VerifySignedManifest(manifest_, *body, GetFeedUrl())", su)
        self.assertLess(su.index("VerifySignedManifest("), su.index("ApplyManifest();"))
        self.assertIn("crypto::sign::Verify(", lu)
        self.assertIn("9ae7a55e96128e93", lu)

        # Monotonic floor, 2 MB cap, SHA-256, JSON check, boring_resources_new, atomic ReplaceFile.
        self.assertIn("*version <= local_.downloaded_version", su)
        self.assertIn("*version <= local_.shipped_version", su)
        self.assertIn("kMaxScriptletBytes", su)
        self.assertIn("HashOfString(body) != offer.sha256", su)
        self.assertIn("ValidateResourcesJsonStructure(body)", su)
        self.assertIn("lib->resources_new(", su)
        self.assertIn("base::ReplaceFile(", su)
        self.assertIn("DETACH_FROM_SEQUENCE(sequence_checker_);", su)
        self.assertIn("kBoringScriptletHotUpdates", su)
        self.assertIn("disable-boring-list-updates", su)

        # Verified path checks marker + version > shipped + SHA-256.
        self.assertIn("GetVerifiedScriptletPath()", lp)
        self.assertIn("version <= GetShippedScriptletVersion()", lp)
        self.assertIn("actual_sha256 != expected_sha256", lp)

        # AdblockService checks GetVerifiedScriptletPath, falls back to shipped, hot-swaps.
        self.assertIn("GetVerifiedScriptletPath()", ab)
        self.assertIn("GetShippedListPath(ListKind::kResources)", ab)
        self.assertIn("lib->adblock_use_resources(engine->handle(), resources_)", ab)
        self.assertIn("ScriptletUpdater::GetInstance()->AddUpdateCallback(", ab)

    def test_tab_helpers_patch_starts_ephemeral_and_scriptlets_non_otr_only(
        self,
    ) -> None:
        patch = read(TAB_HELPERS_PATCH)
        otr_start = patch.index("+  if (!profile->IsOffTheRecord()) {")
        otr_end = patch.index("+  }", otr_start)
        for call in (
            "boring::EphemeralSiteCleaner::StartForProfile(profile);",
            "boring::EphemeralSiteCleaner::TrackTabForProfile(profile, web_contents);",
            "boring::ScriptletUpdater::GetInstance()->MaybeCheck(",
        ):
            pos = patch.index(call)
            self.assertGreater(pos, otr_start, call)
            self.assertLess(pos, otr_end, call)

    def test_protection_ui_wires_scriptlet_and_ephemeral_prefs_directly(self) -> None:
        ui = read(PROTECTION_CC)
        self.assertRegex(ui, r"SetBoolean\(prefs::kBoringScriptletHotUpdates,")
        self.assertRegex(ui, r"SetBoolean\(prefs::kBoringEphemeralGlobal,")
        for msg in (
            "setScriptletHotUpdates",
            "setEphemeralGlobal",
            "addEphemeralSite",
            "removeEphemeralSite",
            "addEphemeralKeepSite",
            "removeEphemeralKeepSite",
        ):
            self.assertIn(f'"{msg}"', ui)


@unittest.skipUnless(shutil.which("node"), "node is not on PATH")
class ProtectionUiNodeHarnessTest(unittest.TestCase):
    def test_scriptlet_and_ephemeral_controls_in_real_protection_js(self) -> None:
        src = read(PROTECTION_CC)
        script = src.split('constexpr char kScript[] = R"SCRIPT(', 1)[1].split(
            ')SCRIPT";', 1
        )[0]
        html = src.split('constexpr char kPage[] = R"PAGE(', 1)[1].split(')PAGE";', 1)[
            0
        ]
        for elem_id in (
            "scriptlet-updates",
            "scriptlet-state",
            "scriptlet-desc",
            "ephemeral-global",
            "ephemeral-sites-box",
            "ephemeral-keep-sites-box",
        ):
            self.assertIn(f'id="{elem_id}"', html)

        harness = r"""
const assert = (c, m) => { if (!c) throw new Error('ASSERT FAILED: ' + m); };
const sent = [];
const byId = new Map();

class FakeElement {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this._id = id;
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.type = '';
    this.placeholder = '';
    this.dataset = {};
    this.attributes = {};
    this.children = [];
    this.listeners = {};
    this.classList = {
      add: () => {},
      remove: () => {},
      toggle: () => {},
    };
    if (id) byId.set(id, this);
  }
  get id() { return this._id; }
  set id(v) { this._id = v; if (v) byId.set(v, this); }
  get firstChild() { return this.children[0] || null; }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  append(...nodes) { for (const n of nodes) this.children.push(n); }
  appendChild(n) { this.children.push(n); return n; }
  addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
  dispatch(ev, extra = {}) {
    for (const fn of (this.listeners[ev] || [])) fn({ target: this, preventDefault(){}, ...extra });
  }
  click() { this.dispatch('click'); }
  focus() {}
}

global.chrome = { send: (name, args) => sent.push([name, args || []]) };
global.window = global;
global.document = {
  getElementById: (id) => {
    if (!byId.has(id)) new FakeElement('div', id);
    return byId.get(id);
  },
  createElement: (tag) => new FakeElement(tag),
  querySelectorAll: () => [],
  querySelector: () => null,
};

__SCRIPT__

sent.length = 0;

// 1. Scriptlet status readout (shipped -> updated -> refused) + toggle IPC.
showScriptletStatus({
  enabled: true,
  available: true,
  usingHotUpdate: false,
  activeVersion: 350,
  activeTag: '1.75.0',
  outcome: 'stale',
});
assert(byId.get('scriptlet-updates').checked === true, 'scriptlet toggle checked');
assert(byId.get('scriptlet-state').textContent === 'Shipped', 'shipped badge');
assert(byId.get('scriptlet-desc').textContent.includes('1.75.0'), 'shows uBO tag');

showScriptletStatus({
  enabled: true,
  available: true,
  usingHotUpdate: true,
  activeVersion: 360,
  activeTag: '1.76.0',
  outcome: 'ok',
});
assert(byId.get('scriptlet-state').textContent === 'Updated', 'updated badge');
assert(byId.get('scriptlet-desc').textContent.includes('signed hot-update'), 'hot-update text');

byId.get('scriptlet-updates').checked = false;
byId.get('scriptlet-updates').dispatch('change');
assert(
  sent.length === 1 && sent[0][0] === 'setScriptletHotUpdates' && sent[0][1][0] === false,
  'setScriptletHotUpdates IPC sent'
);

// 2. Ephemeral global toggle + per-site lists.
sent.length = 0;
showEphemeralStorage({
  globalEnabled: true,
  ephemeralSites: ['shop.example'],
  keepSites: ['bank.example'],
});
assert(byId.get('ephemeral-global').checked === true, 'ephemeral global checked');
assert(byId.get('ephemeral-sites-count').textContent === '1 site', 'forget count');
assert(byId.get('ephemeral-keep-sites-count').textContent === '1 site', 'keep count');

byId.get('ephemeral-global').checked = false;
byId.get('ephemeral-global').dispatch('change');
assert(
  sent.some(x => x[0] === 'setEphemeralGlobal' && x[1][0] === false),
  'setEphemeralGlobal IPC sent'
);

byId.get('ephemeral-sites-input').value = 'news.example.com';
byId.get('ephemeral-sites-add').click();
assert(
  sent.some(x => x[0] === 'addEphemeralSite' && x[1][0] === 'news.example.com'),
  'addEphemeralSite IPC sent'
);

byId.get('ephemeral-keep-sites-input').value = 'mail.example.com';
byId.get('ephemeral-keep-sites-add').click();
assert(
  sent.some(x => x[0] === 'addEphemeralKeepSite' && x[1][0] === 'mail.example.com'),
  'addEphemeralKeepSite IPC sent'
);

console.log('WAVE14B_NODE_OK');
""".replace("__SCRIPT__", script)

        proc = subprocess.run(
            ["node", "-"],
            input=harness,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("WAVE14B_NODE_OK", proc.stdout)


class Chromium159CompileCheckTest(unittest.TestCase):
    def _assert_compiles(self, src: Path, like_obj: str) -> None:
        proc = compile_with_chromium_159(src, like_obj)
        self.assertEqual(
            proc.returncode,
            0,
            f"clang-cl /Zs /WX failed on {src.name}:\n{proc.stdout}\n{proc.stderr}",
        )

    def test_clang_cl_scriptlet_updater(self) -> None:
        self._assert_compiles(
            SCRIPTLET_UPDATER_CC,
            "obj/components/boring/lists/lists/list_updater.obj",
        )

    def test_clang_cl_list_paths(self) -> None:
        self._assert_compiles(
            LIST_PATHS_CC,
            "obj/components/boring/lists/lists/list_paths.obj",
        )

    def test_clang_cl_list_updater(self) -> None:
        self._assert_compiles(
            LIST_UPDATER_CC,
            "obj/components/boring/lists/lists/list_updater.obj",
        )

    def test_clang_cl_adblock_service(self) -> None:
        self._assert_compiles(
            ADBLOCK_SERVICE_CC,
            "obj/components/boring/adblock/browser/adblock_service.obj",
        )

    def test_clang_cl_ephemeral_policy(self) -> None:
        self._assert_compiles(
            EPHEMERAL_POLICY_CC,
            "obj/components/boring/privacy/privacy/tracking_params.obj",
        )

    def test_clang_cl_ephemeral_site_cleaner(self) -> None:
        self._assert_compiles(
            EPHEMERAL_CLEANER_CC,
            "obj/chrome/browser/ui/tabs/impl/tab_features.obj",
        )

    def test_clang_cl_protection_ui(self) -> None:
        self._assert_compiles(
            PROTECTION_CC,
            "obj/components/boring/protection/protection/protection_ui.obj",
        )


if __name__ == "__main__":
    unittest.main()
