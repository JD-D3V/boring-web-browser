#!/usr/bin/env python3
"""Offline unit, static GN graph, C++20/Chromium-159 compile, apply.py overlay
restore, release_gate.py ARM64/unit, and CI workflow tests for Wave 16A.

100% offline: never opens visible windows, never makes external network calls,
and reads E:\\ung-159-112 strictly read-only when present.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import yaml  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - bare environment without PyYAML
    yaml = None

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
PATCHES = CORE / "patches"
PATCHES_159 = PATCHES / "159"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import apply  # noqa: E402
import check_compile  # noqa: E402
import patch_budget  # noqa: E402
import release_gate  # noqa: E402
import validate_admx  # noqa: E402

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
CHROMIUM_159_GN = CHROMIUM_159_OUT / "gn.exe"

GN_TARGET_DEF_RE = re.compile(
    r"^\s*(?:static_library|source_set|executable|action|action_foreach|group|"
    r"copy|shared_library|loadable_module|component|test|mojom|buildflag_header|"
    r"bundle_data|generated_file|config|rust_static_library|rust_library|"
    r'proto_library)\s*\(\s*"([^"]+)"\s*\)',
    re.MULTILINE,
)
GN_DEPS_BLOCK_RE = re.compile(
    r"\b(?:public_deps|deps|data_deps)\s*\+?=\s*\[([^\]]*)\]",
    re.DOTALL,
)
GN_SOURCES_BLOCK_RE = re.compile(
    r"\b(?:sources|public)\s*\+?=\s*\[([^\]]*)\]",
    re.DOTALL,
)
GN_QUOTED_STR_RE = re.compile(r'"([^"]+)"')
EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _strip_gn_comments(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        in_str = False
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_str:
                escaped = True
            elif ch == '"':
                in_str = not in_str
            elif ch == "#" and not in_str:
                cut = idx
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _extract_gn_targets(gn_path: Path) -> set[str]:
    clean = _strip_gn_comments(_read(gn_path))
    return set(GN_TARGET_DEF_RE.findall(clean))


def _extract_gn_deps(gn_path: Path) -> list[str]:
    clean = _strip_gn_comments(_read(gn_path))
    deps: list[str] = []
    for block in GN_DEPS_BLOCK_RE.findall(clean):
        deps.extend(GN_QUOTED_STR_RE.findall(block))
    return deps


def _extract_gn_sources(gn_path: Path) -> set[str]:
    clean = _strip_gn_comments(_read(gn_path))
    srcs: set[str] = set()
    for block in GN_SOURCES_BLOCK_RE.findall(clean):
        srcs.update(GN_QUOTED_STR_RE.findall(block))
    return srcs


def _canonical_boring_label(gn_dir_rel: str, dep: str) -> str | None:
    if dep.startswith(":"):
        return f"//{gn_dir_rel}:{dep[1:]}"
    if dep.startswith("//components/boring"):
        if ":" in dep:
            return dep
        path_part = dep[2:]
        default_name = path_part.rsplit("/", 1)[-1]
        return f"//{path_part}:{default_name}"
    return None


def _parse_gn_target_blocks(gn_path: Path) -> dict[str, str]:
    """Return mapping of target_name -> body text for top-level GN targets."""
    clean = _strip_gn_comments(_read(gn_path))
    blocks: dict[str, str] = {}
    for match in GN_TARGET_DEF_RE.finditer(clean):
        name = match.group(1)
        brace_open = clean.find("{", match.end())
        if brace_open == -1:
            continue
        depth = 0
        end = brace_open
        for i in range(brace_open, len(clean)):
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        blocks[name] = clean[brace_open + 1 : end]
    return blocks


def _find_chromium_159_gen_dir() -> Path | None:
    primary = CHROMIUM_159_OUT / "gen"
    if (primary / "base" / "debug" / "debugging_buildflags.h").is_file():
        return None
    if (
        CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
    ).is_file():
        return CHROMIUM_159_FALLBACK_GEN
    return None


def _compile_with_chromium_159(
    src: Path, like_obj: str
) -> subprocess.CompletedProcess[str]:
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

    gen_dir = _find_chromium_159_gen_dir()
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


class StaticGnGraphValidatorTest(unittest.TestCase):
    """Validates every BUILD.gn under components/boring/ and all Wave 16A GN fixes."""

    def test_zero_nonexistent_build_buildflags_references(self) -> None:
        for gn_path in sorted(BORING.rglob("BUILD.gn")):
            self.assertNotIn(
                '"//build:buildflags"',
                _read(gn_path),
                f"Nonexistent //build:buildflags found in {gn_path}",
            )
        policy_gn = _read(BORING / "policy" / "BUILD.gn")
        self.assertIn('"//build:buildflag_header_h"', policy_gn)
        if CHROMIUM_159_SRC.is_dir():
            build_gn = CHROMIUM_159_SRC / "build" / "BUILD.gn"
            self.assertIn("buildflag_header_h", _extract_gn_targets(build_gn))
            self.assertNotIn("buildflags", _extract_gn_targets(build_gn))

    def test_all_boring_and_build_gn_deps_resolve_to_real_targets(self) -> None:
        all_gn_files = sorted(BORING.rglob("BUILD.gn"))
        self.assertGreater(len(all_gn_files), 25)

        chromium_present = CHROMIUM_159_SRC.is_dir()
        target_cache: dict[Path, set[str]] = {}

        def targets_for(bf: Path) -> set[str]:
            if bf not in target_cache:
                target_cache[bf] = _extract_gn_targets(bf)
            return target_cache[bf]

        missing: list[str] = []
        for gn_path in all_gn_files:
            gn_rel = gn_path.relative_to(CORE).as_posix()
            for dep in _extract_gn_deps(gn_path):
                if dep.startswith(":"):
                    local_target = dep[1:]
                    if local_target not in targets_for(gn_path):
                        missing.append(f"{gn_rel} -> local target {dep} not defined")
                    continue
                if not dep.startswith("//"):
                    continue
                path_part, _, explicit_target = dep[2:].partition(":")
                target_name = explicit_target or path_part.rsplit("/", 1)[-1]
                if path_part.startswith("components/boring"):
                    target_gn = CORE / path_part / "BUILD.gn"
                    if not target_gn.is_file():
                        missing.append(f"{gn_rel} -> missing {target_gn}")
                    elif target_name not in targets_for(target_gn):
                        missing.append(
                            f"{gn_rel} -> target '{target_name}' missing in {path_part}/BUILD.gn"
                        )
                elif chromium_present and path_part == "build":
                    target_gn = CHROMIUM_159_SRC / "build" / "BUILD.gn"
                    if target_name not in targets_for(target_gn):
                        missing.append(
                            f"{gn_rel} -> //build target '{target_name}' missing in Chromium build/BUILD.gn"
                        )
                elif chromium_present:
                    target_gn = CHROMIUM_159_SRC / path_part / "BUILD.gn"
                    if not target_gn.is_file():
                        missing.append(
                            f"{gn_rel} -> missing Chromium BUILD.gn for {dep}"
                        )

        self.assertEqual(
            missing,
            [],
            "Broken GN target references found:\n" + "\n".join(missing),
        )

    def test_zero_gn_dependency_cycles_across_boring_components(self) -> None:
        graph: dict[str, list[str]] = {}
        for gn_path in sorted(BORING.rglob("BUILD.gn")):
            dir_rel = gn_path.parent.relative_to(CORE).as_posix()
            for tname, body in _parse_gn_target_blocks(gn_path).items():
                node = f"//{dir_rel}:{tname}"
                edges: list[str] = []
                for block in GN_DEPS_BLOCK_RE.findall(body):
                    for dep in GN_QUOTED_STR_RE.findall(block):
                        target = _canonical_boring_label(dir_rel, dep)
                        if target is not None:
                            edges.append(target)
                graph[node] = edges

        # Standard 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=done).
        color: dict[str, int] = {}
        stack: list[str] = []

        def dfs(u: str) -> list[str] | None:
            color[u] = 1
            stack.append(u)
            for v in graph.get(u, ()):
                state = color.get(v, 0)
                if state == 1:
                    idx = stack.index(v)
                    return [*stack[idx:], v]
                if state == 0 and v in graph:
                    cyc = dfs(v)
                    if cyc is not None:
                        return cyc
            stack.pop()
            color[u] = 2
            return None

        for node in sorted(graph):
            if color.get(node, 0) == 0:
                cycle = dfs(node)
                self.assertIsNone(cycle, f"GN dependency cycle detected: {cycle}")

    def test_headers_owned_in_core_newtab_and_policy_build_gn(self) -> None:
        for sub in ("core", "newtab", "policy"):
            subdir = BORING / sub
            listed = _extract_gn_sources(subdir / "BUILD.gn")
            headers = sorted(p.name for p in subdir.glob("*.h"))
            self.assertGreater(len(headers), 0, f"Expected headers in {sub}")
            for hdr in headers:
                with self.subTest(component=sub, header=hdr):
                    self.assertIn(
                        hdr,
                        listed,
                        f"Header {sub}/{hdr} is not listed in {sub}/BUILD.gn sources",
                    )

    def test_all_wave16a_gn_deps_and_header_ownership_fixes_present(self) -> None:
        # 1. components/boring/*/BUILD.gn direct deps & sources
        self.assertIn('"boring_release.h"', _read(BORING / "core" / "BUILD.gn"))

        newtab_gn = _read(BORING / "newtab" / "BUILD.gn")
        self.assertIn('"newtab_wallpapers.h"', newtab_gn)
        self.assertIn('"//services/network/public/mojom"', newtab_gn)

        self.assertIn('"//ui/base"', _read(BORING / "accounts" / "BUILD.gn"))

        hibp_blocks = _parse_gn_target_blocks(BORING / "password_hygiene" / "BUILD.gn")
        hibp_deps = set()
        for blk in GN_DEPS_BLOCK_RE.findall(hibp_blocks["hibp_client"]):
            hibp_deps.update(GN_QUOTED_STR_RE.findall(blk))
        self.assertIn("//base", hibp_deps)
        self.assertIn("//net", hibp_deps)

        # 2. Chromium patches direct deps & unlisted header ownership
        tab_patch = _read(PATCHES_159 / "chrome-ui-tab-helpers.patch")
        self.assertIn(
            '+"//components/boring/scam/phone",'.replace("+", "+      "), tab_patch
        )

        forget_patch = _read(PATCHES_159 / "forget-session.patch")
        for dep in (
            '"//chrome/browser/lifetime:termination_notification"',
            '"//crypto"',
            '"//extensions/browser"',
            '"//components/keyed_service/core"',
            '"//components/boring/containers"',
        ):
            self.assertIn(dep, forget_patch, f"Missing {dep} in forget-session.patch")

        look3_patch = _read(PATCHES_159 / "cui-look-3.patch")
        self.assertEqual(look3_patch.count('"../boring/boring_glass.h"'), 1)

        prefs_patch = _read(PATCHES_159 / "chrome-browser-prefs.patch")
        for dep in (
            '"//components/boring/accounts"',
            '"//components/boring/ai"',
            '"//components/boring/core"',
            '"//components/boring/newtab"',
            '"//components/boring/webstore"',
        ):
            self.assertIn(
                dep, prefs_patch, f"Missing {dep} in chrome-browser-prefs.patch"
            )

        dl_patch = _read(PATCHES / "scam-guards-download.patch")
        self.assertIn("+++ b/chrome/browser/download/BUILD.gn", dl_patch)
        self.assertIn('"//components/boring/guards"', dl_patch)

    def test_modified_boring_build_gn_files_match_gn_format(self) -> None:
        if not CHROMIUM_159_GN.is_file():
            self.skipTest("Chromium 159 gn.exe not present")
        for sub in ("policy", "core", "newtab", "accounts", "password_hygiene"):
            gn_path = BORING / sub / "BUILD.gn"
            normalized = gn_path.read_bytes().replace(b"\r\n", b"\n")
            self.assertNotIn(b"\r", normalized, f"Stray CR found in {gn_path}")
            res = subprocess.run(
                [str(CHROMIUM_159_GN), "format", "--stdin"],
                input=normalized,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(
                res.returncode, 0, res.stderr.decode("utf-8", errors="replace")
            )
            self.assertEqual(
                res.stdout,
                normalized,
                f"{sub}/BUILD.gn is not cleanly gn-formatted",
            )


class BoringPolicyPrefStoreScopeAndRefreshTest(unittest.TestCase):
    """Verifies PolicyScope isolation, live Windows registry watching, and compile."""

    def test_scope_filtering_and_live_refresh_contracts(self) -> None:
        hdr = _read(BORING / "policy" / "boring_policy_pref_store.h")
        cc = _read(BORING / "policy" / "boring_policy_pref_store.cc")
        prefs_patch = _read(PATCHES_159 / "chrome-browser-prefs.patch")

        # Scope parameter + accessor + testing refresh helper present.
        self.assertIn("PolicyScope scope = PolicyScope::kProfile", hdr)
        self.assertIn("PolicyScope scope() const", hdr)
        self.assertIn("ApplyResolvedPoliciesForTesting(", hdr)

        # Scope filtering enforced in BOTH registry reader and ApplyResolvedPolicies.
        self.assertIn("if (spec.scope != scope)", cc)
        self.assertIn("if (policy.scope != scope_)", cc)

        # Live Windows registry watcher uses RegKey::StartWatching with safe teardown.
        self.assertIn("StartRegistryWatchers()", cc)
        self.assertIn("SequencedTaskRunner::HasCurrentDefault()", cc)
        self.assertIn("StartWatching(", cc)
        self.assertIn("weak_ptr_factory_.GetWeakPtr()", cc)
        self.assertIn("weak_ptr_factory_.InvalidateWeakPtrs()", cc)
        self.assertIn("hklm_watch_key_.reset()", cc)
        self.assertIn("hkcu_watch_key_.reset()", cc)
        self.assertIn("scoped_refptr<BoringPolicyPrefStore> keep_alive(this)", cc)
        self.assertIn("RefreshFromPlatform()", cc)

        # Re-arms watch key BEFORE calling RefreshFromPlatform() to avoid missed writes.
        on_changed_raw = cc.split(
            "void BoringPolicyPrefStore::OnRegistryKeyChanged(", 1
        )[1].split("}", 1)[0]
        on_changed_code = "\n".join(
            ln for ln in on_changed_raw.splitlines() if not ln.lstrip().startswith("//")
        )
        self.assertLess(
            on_changed_code.index("WatchRegistryHive("),
            on_changed_code.index("RefreshFromPlatform()"),
        )

        # Local State vs Profile scopes passed cleanly in chrome_pref_service_factory.cc.
        self.assertIn("PolicyScope::kLocalState", prefs_patch)
        self.assertIn("PolicyScope::kProfile", prefs_patch)

    def test_clang_cl_boring_policy_pref_store_and_scope_probe(self) -> None:
        # 1. Production boring_policy_pref_store.cc compiles clean under /Zs /WX.
        res = _compile_with_chromium_159(
            BORING / "policy" / "boring_policy_pref_store.cc",
            "obj/components/boring/core/core/boring_prefs.obj",
        )
        self.assertEqual(
            res.returncode,
            0,
            f"clang-cl failed on boring_policy_pref_store.cc:\n{res.stdout}\n{res.stderr}",
        )

        # 2. Type-check a probe exercising both PolicyScope::kLocalState and
        #    PolicyScope::kProfile constructors, ApplyResolvedPoliciesForTesting,
        #    and RefreshFromPlatform under Chromium 159 headers with /Zs /WX.
        probe_code = """
#include <vector>
#include "components/boring/policy/boring_policy_pref_store.h"

void VerifyBoringWave16PolicyStoreApi() {
  std::vector<boring::policy::ResolvedPolicyValue> policies;
  boring::policy::ResolvedPolicyValue local_policy;
  local_policy.policy_name = "BoringWebAppInstallApis";
  local_policy.pref_path = "boring.features.web_app_install_apis";
  local_policy.type = boring::policy::PolicyValueType::kBoolean;
  local_policy.scope = boring::policy::PolicyScope::kLocalState;
  local_policy.bool_value = false;
  policies.push_back(local_policy);

  boring::policy::ResolvedPolicyValue profile_policy;
  profile_policy.policy_name = "BoringStopTakeovers";
  profile_policy.pref_path = "boring.protection.stop_takeovers";
  profile_policy.type = boring::policy::PolicyValueType::kBoolean;
  profile_policy.scope = boring::policy::PolicyScope::kProfile;
  profile_policy.bool_value = true;
  policies.push_back(profile_policy);

  auto local_store = boring::policy::BoringPolicyPrefStore::CreateForTesting(
      nullptr, policies, boring::policy::PolicyScope::kLocalState);
  auto profile_store = boring::policy::BoringPolicyPrefStore::CreateForTesting(
      nullptr, policies, boring::policy::PolicyScope::kProfile);
  (void)local_store->scope();
  (void)profile_store->scope();
  local_store->ApplyResolvedPoliciesForTesting(policies);
  profile_store->RefreshFromPlatform();
}
"""
        base_dir = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        with tempfile.TemporaryDirectory(prefix="w16a-pol-probe-", dir=base_dir) as tmp:
            probe_path = Path(tmp) / "policy_scope_probe.cc"
            probe_path.write_text(probe_code, encoding="utf-8")
            probe_res = _compile_with_chromium_159(
                probe_path, "obj/components/boring/core/core/boring_prefs.obj"
            )
            self.assertEqual(
                probe_res.returncode,
                0,
                f"policy_scope_probe failed:\n{probe_res.stdout}\n{probe_res.stderr}",
            )


class ApplyOverlayManifestRestoreTest(unittest.TestCase):
    """Tests <pristine>/.overlay-created.json tracking, stale cleanup, and --restore."""

    def setUp(self) -> None:
        base_dir = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        self._tmp = tempfile.TemporaryDirectory(prefix="w16a-apply-", dir=base_dir)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.src = self.root / "src"
        self.core = self.root / "core"
        self.store = self.root / "pristine"
        (self.src / "chrome" / "browser").mkdir(parents=True)
        (self.core / "chromium_src" / "chrome" / "browser" / "boring").mkdir(
            parents=True
        )

    def test_overlay_records_created_files_cleans_renamed_and_restores_safely(
        self,
    ) -> None:
        upstream_rel = Path("chrome") / "browser" / "existing.cc"
        upstream_src = self.src / upstream_rel
        upstream_src.write_text("// chromium upstream\n", encoding="utf-8")

        overlay_existing = self.core / "chromium_src" / upstream_rel
        overlay_existing.write_text("// boring replacement\n", encoding="utf-8")

        new_a = (
            self.core
            / "chromium_src"
            / "chrome"
            / "browser"
            / "boring"
            / "feature_a.cc"
        )
        new_a.write_text("// feature a v1\n", encoding="utf-8")

        with (
            mock.patch.object(apply, "CORE", str(self.core)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            # 1. First apply: snapshots existing.cc, records feature_a.cc in manifest.
            apply.overlay_chromium_src(str(self.src), str(self.store))

            manifest_path = self.store / apply.OVERLAY_CREATED_MANIFEST
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(
                manifest["created"], ["chrome/browser/boring/feature_a.cc"]
            )
            self.assertTrue((self.store / upstream_rel).is_file())
            self.assertFalse(
                (self.store / "chrome" / "browser" / "boring" / "feature_a.cc").exists()
            )
            self.assertTrue(
                (self.src / "chrome" / "browser" / "boring" / "feature_a.cc").is_file()
            )

            # 2. Updating feature_a.cc must NOT snapshot our v1 into pristine.
            new_a.write_text("// feature a v2\n", encoding="utf-8")
            apply.overlay_chromium_src(str(self.src), str(self.store))
            self.assertFalse(
                (self.store / "chrome" / "browser" / "boring" / "feature_a.cc").exists()
            )
            self.assertEqual(
                (self.src / "chrome" / "browser" / "boring" / "feature_a.cc").read_text(
                    encoding="utf-8"
                ),
                "// feature a v2\n",
            )

            # 3. Renaming feature_a.cc -> feature_b.cc cleans orphaned feature_a.cc!
            new_a.unlink()
            new_b = (
                self.core
                / "chromium_src"
                / "chrome"
                / "browser"
                / "boring"
                / "feature_b.cc"
            )
            new_b.write_text("// feature b\n", encoding="utf-8")
            apply.overlay_chromium_src(str(self.src), str(self.store))

            self.assertFalse(
                (self.src / "chrome" / "browser" / "boring" / "feature_a.cc").exists()
            )
            self.assertTrue(
                (self.src / "chrome" / "browser" / "boring" / "feature_b.cc").is_file()
            )
            manifest2 = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(
                manifest2["created"], ["chrome/browser/boring/feature_b.cc"]
            )

            # 4. Inject a poisoned manifest entry naming upstream existing.cc and a
            #    traversal path: restore MUST still restore existing.cc and never
            #    escape src or copy .overlay-created.json into src.
            outside = self.root / "outside.txt"
            outside.write_text("keep me", encoding="utf-8")
            manifest2["created"].extend(
                [
                    "chrome/browser/existing.cc",
                    "../outside.txt",
                ]
            )
            manifest_path.write_text(json.dumps(manifest2), encoding="utf-8")

            with mock.patch.object(apply, "series_names", return_value=[]):
                apply.restore(str(self.src), None, str(self.store))

        # feature_b.cc and its now-empty boring/ subdir are cleanly removed.
        self.assertFalse(
            (self.src / "chrome" / "browser" / "boring" / "feature_b.cc").exists()
        )
        self.assertFalse((self.src / "chrome" / "browser" / "boring").exists())
        # Upstream file is restored to Chromium original (never deleted).
        self.assertEqual(
            upstream_src.read_text(encoding="utf-8"), "// chromium upstream\n"
        )
        # Manifest itself is removed and never copied into build/src/.
        self.assertFalse(manifest_path.exists())
        self.assertFalse((self.src / apply.OVERLAY_CREATED_MANIFEST).exists())
        # Traversal target outside src is completely untouched.
        self.assertTrue(outside.is_file())


class ReleaseGateAndTestsWorkflowWave16Test(unittest.TestCase):
    """Tests release_gate.py ARM64 package awareness, --full-unit, and tests.yml."""

    def setUp(self) -> None:
        base_dir = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        self._tmp = tempfile.TemporaryDirectory(prefix="w16a-rg-", dir=base_dir)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.tree = self.root / "ung-159-112"
        self.src = self.tree / "build" / "src"
        self.out = self.src / "out" / "Default"
        self.out.mkdir(parents=True)
        (self.src / "chrome").mkdir(parents=True)
        (self.src / "chrome" / "VERSION").write_text(
            "MAJOR=159\nMINOR=0\nBUILD=8154\nPATCH=112\n", encoding="utf-8"
        )
        for name in ("chrome.exe", "chrome.dll", "boring_adblock.dll"):
            (self.out / name).write_bytes(b"bin")
        self.logs_dir = self.root / "logs"

    def test_release_gate_package_stage_is_arch_aware_and_sets_temp_env(self) -> None:
        # Auto-detect arm64 from out/Default/args.gn.
        (self.out / "args.gn").write_text(
            '# comment target_cpu="x64"\ntarget_cpu = "arm64"\n', encoding="utf-8"
        )
        self.assertEqual(release_gate.detect_out_arch(self.out), "arm64")
        self.assertEqual(release_gate.detect_out_arch(self.out, "x64"), "x64")

        # Seed ARM64 artifacts (and decoy x64 artifacts) to prove arm64 is selected.
        (self.tree / "build" / "boring_windows_x64.zip").write_bytes(b"x64zip")
        (self.tree / "build" / "boring_installer_x64.exe").write_bytes(b"x64exe")
        arm_zip = self.tree / "build" / "boring_windows_arm64.zip"
        arm_exe = self.tree / "build" / "boring_installer_arm64.exe"
        arm_zip.write_bytes(b"arm64zip")
        arm_exe.write_bytes(b"arm64exe")

        recorded: list[release_gate.CommandSpec] = []

        def fake_runner(spec: release_gate.CommandSpec, _log: Path) -> int:
            recorded.append(spec)
            return 0

        plans = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, arch="arm64"
        )
        code, _elapsed, _log = release_gate.run_stage(
            plans["package"], self.tree, self.out, self.logs_dir, runner=fake_runner
        )
        self.assertEqual(code, 0)

        check_specs = [s for s in recorded if s.label == "check_package"]
        self.assertEqual(len(check_specs), 1)
        chk = check_specs[0]
        self.assertIn(str(arm_zip), chk.argv)
        self.assertIn(str(arm_exe), chk.argv)
        self.assertIn("--arch", chk.argv)
        self.assertEqual(chk.argv[chk.argv.index("--arch") + 1], "arm64")
        self.assertEqual(chk.env_overrides.get("PYTHONUTF8"), "1")
        self.assertTrue(chk.env_overrides.get("TMP"))
        self.assertTrue(chk.env_overrides.get("TEMP"))

    def test_release_gate_full_unit_adds_admx_js_and_cargo_while_default_stays_compat(
        self,
    ) -> None:
        # Default preserves exact test_release_gate.py 4-command contract.
        default_plans = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir
        )
        self.assertEqual(
            [c.label for c in default_plans["unit"].commands],
            ["check_connections", "patch_budget", "security_audit", "pytest"],
        )

        # --full-unit adds validate_admx, js_tests (node --test), and cargo_test.
        full_plans = release_gate.build_stage_plans(
            self.tree, self.out, self.logs_dir, with_full_unit=True
        )
        by_label = {c.label: c for c in full_plans["unit"].commands}
        self.assertIn("validate_admx", by_label)
        self.assertEqual(
            Path(by_label["validate_admx"].argv[1]).name, "validate_admx.py"
        )

        self.assertIn("js_tests", by_label)
        self.assertEqual(by_label["js_tests"].argv[:2], ["node", "--test"])
        js_joined = " ".join(by_label["js_tests"].argv)
        self.assertIn("test_login_impersonation_detect.js", js_joined)
        self.assertIn("test_notification_trap_detect.js", js_joined)

        self.assertIn("cargo_test", by_label)
        self.assertEqual(by_label["cargo_test"].argv, ["cargo", "test", "--locked"])
        self.assertEqual(by_label["cargo_test"].cwd, CORE / "rust")

    def test_tests_yml_guards_wave15_js_suites_and_admx_passes(self) -> None:
        wf_path = REPO / ".github" / "workflows" / "tests.yml"
        raw = _read(wf_path)
        self.assertIsNone(EM_DASH_RE.search(raw))
        if yaml is not None:
            doc = yaml.safe_load(raw)
            js_steps = "\n".join(
                s["run"]
                for s in doc["jobs"]["js"]["steps"]
                if isinstance(s, dict) and isinstance(s.get("run"), str)
            )
        else:
            js_steps = raw

        for required_suite in (
            "boring-core/components/boring/scam/test_login_impersonation_detect.js",
            "boring-core/components/boring/guards/test_notification_trap_detect.js",
        ):
            self.assertIn(required_suite, js_steps)
            self.assertTrue((REPO / required_suite).is_file(), required_suite)

        admx_res = validate_admx.validate_all()
        self.assertTrue(admx_res["ok"], admx_res["errors"])

    def test_patch_budget_and_hygiene_within_wave16_limits(self) -> None:
        report = patch_budget.analyze_patch_tree(PATCHES)
        self.assertTrue(report["check"]["passed"], report["check"]["violations"])
        self.assertLessEqual(report["summary"]["active_patches"], 87)
        self.assertLessEqual(
            report["summary"]["total_hunks"], patch_budget.DEFAULT_MAX_TOTAL_HUNKS
        )

        for p in (
            PATCHES_159 / "chrome-browser-prefs.patch",
            PATCHES_159 / "chrome-ui-tab-helpers.patch",
            PATCHES_159 / "forget-session.patch",
            PATCHES_159 / "cui-look-3.patch",
            PATCHES / "scam-guards-download.patch",
        ):
            self.assertNotIn(b"\r", p.read_bytes(), f"CRLF in {p}")
            txt = _read(p)
            self.assertIsNone(FORBIDDEN_WORD_RE.search(txt), f"Forbidden word in {p}")


if __name__ == "__main__":
    unittest.main()
