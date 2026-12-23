#!/usr/bin/env python3
"""Wave 13B offline tests: ECDSA-signed packs pipeline, zero-network Bergamot
local worker bridge, Hunspell .bdic opt-in installer, and omnibox Translate UI.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave13_translate_packs.py
"""

from __future__ import annotations

import base64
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

TRANSLATE_DIR = CORE / "components" / "boring" / "translate"
VIEWS_BORING_DIR = (
    CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "boring"
)
CUI_TOOLBAR_PATCH = CORE / "patches" / "159" / "cui-toolbar.patch"
PACKS_WORKFLOW = REPO / ".github" / "workflows" / "packs.yml"

if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402
import check_connections  # noqa: E402
import publish_packs  # noqa: E402

EM_DASH_RE = re.compile(r"\u2014|&mdash;|&#8212;|&#x2014;", re.IGNORECASE)
FORBIDDEN_JOB_ENV_RE = re.compile(
    r"\$\{\{[^}]*\b(runner|steps|job|env)\.",
    re.IGNORECASE,
)


def _make_temp_dir(prefix: str) -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix=prefix, dir=base)


def _populate_synthetic_assets(assets_dir: Path, *, all_pairs: bool = False) -> None:
    assets_dir.mkdir(parents=True, exist_ok=True)
    # Valid WASM v1 magic + minimal section bytes + local worker JS
    (assets_dir / "bergamot-translator-worker.wasm").write_bytes(
        publish_packs.WASM_MAGIC + b"\x00\x01\x02\x03bergamot-wasm-payload"
    )
    (assets_dir / "bergamot-translator-worker.js").write_text(
        "self.onmessage = function(e) { self.postMessage({ id: e.data.id, ok: true, result: [] }); };\n",
        encoding="utf-8",
        newline="\n",
    )

    pairs = (
        publish_packs.CURATED_TRANSLATE_PAIRS
        if all_pairs
        else publish_packs.CURATED_TRANSLATE_PAIRS[:2]
    )
    for pair in pairs:
        for fname, role, _approx in pair.file_names():
            (assets_dir / fname).write_bytes(
                f"synthetic-{pair.pair_id}-{role}-weights".encode("ascii")
            )

    for sp in publish_packs.CURATED_SPELLCHECK_PACKS:
        (assets_dir / sp.file_name).write_bytes(
            publish_packs.build_minimal_valid_bdic_for_test(sp.locale.encode("ascii"))
        )


class PublishPacksPipelineTest(unittest.TestCase):
    def test_baked_in_catalog_header_matches_generator_and_has_20_pairs_and_8_bdics(
        self,
    ) -> None:
        header_path = TRANSLATE_DIR / "pack_catalog_data.h"
        self.assertTrue(header_path.is_file(), "pack_catalog_data.h missing")

        catalog = publish_packs.build_baked_in_catalog()
        self.assertEqual(catalog["schema_version"], 1)
        self.assertEqual(len(catalog["models"]), 20)
        self.assertEqual(len(catalog["spellcheck_packs"]), 8)

        pair_ids = {m["pair_id"] for m in catalog["models"]}
        for expected_pair in (
            "es-en",
            "en-es",
            "fr-en",
            "en-fr",
            "de-en",
            "en-de",
            "pt-en",
            "en-pt",
            "it-en",
            "en-it",
            "nl-en",
            "en-nl",
            "pl-en",
            "en-pl",
            "ru-en",
            "en-ru",
            "ja-en",
            "en-ja",
            "zh-en",
            "en-zh",
        ):
            self.assertIn(expected_pair, pair_ids)

        # Verify exact Chromium 159 versioned .bdic filenames.
        sp_map = {sp["locale"]: sp["file_name"] for sp in catalog["spellcheck_packs"]}
        self.assertEqual(
            sp_map,
            {
                "es-ES": "es-ES-3-0.bdic",
                "fr-FR": "fr-FR-3-1.bdic",
                "de-DE": "de-DE-3-1.bdic",
                "pt-BR": "pt-BR-3-1.bdic",
                "it-IT": "it-IT-3-0.bdic",
                "nl-NL": "nl-NL-3-1.bdic",
                "pl-PL": "pl-PL-3-0.bdic",
                "uk-UA": "uk-UA-5-0.bdic",
            },
        )

        expected_header = publish_packs.render_catalog_header(catalog)
        actual_header = header_path.read_text(encoding="utf-8")
        self.assertEqual(
            actual_header,
            expected_header,
            "pack_catalog_data.h drifted from publish_packs.py --write-header",
        )

    def test_ecdsa_p256_sign_verify_and_tamper_rejection(self) -> None:
        if not shutil.which("openssl"):
            self.skipTest("openssl is not on PATH")

        with _make_temp_dir("boring-packs-test-") as td:
            root = Path(td)
            key_dir = root / "keys"
            assets_dir = root / "assets"
            out_dir = root / "bundle"
            _populate_synthetic_assets(assets_dir, all_pairs=False)

            rc = publish_packs.gen_test_key(str(key_dir))
            self.assertEqual(rc, 0)
            key_pem = key_dir / "key.pem"
            pub_der = (key_dir / "pub.der").read_bytes()
            expected_kid = publish_packs.key_id_for(pub_der)

            # Build unsigned first (simulating CI build job without signing key).
            catalog = publish_packs.build_bundle_from_assets(
                assets_dir,
                out_dir,
                version=10,
                unsigned=True,
                allow_partial=True,
            )
            self.assertEqual(catalog["version"], 10)
            self.assertTrue((out_dir / "packs.json").is_file())
            self.assertFalse((out_dir / "packs.json.sig").exists())

            # Sign in-place (simulating CI publish job).
            sig = publish_packs.sign_existing_bundle(out_dir, sign_key=str(key_pem))
            self.assertEqual(sig["alg"], "ecdsa-p256-sha256")
            self.assertEqual(sig["key"], expected_kid)
            self.assertGreater(len(base64.b64decode(sig["sig"])), 40)

            # Verify valid bundle passes.
            verified = publish_packs.verify_bundle(out_dir, pub_der)
            self.assertEqual(verified["version"], 10)
            self.assertEqual(len(verified["models"]), 2)
            self.assertEqual(len(verified["spellcheck_packs"]), 8)

            # Monotonic version check rejects equal/older version.
            with self.assertRaises(publish_packs.PackRefusedError):
                publish_packs.build_bundle_from_assets(
                    assets_dir,
                    root / "bundle_old",
                    version=10,
                    previous_dir=out_dir,
                    unsigned=True,
                    allow_partial=True,
                )

            # Tampering 1 byte of packs.json breaks ECDSA signature verification.
            tampered_dir = root / "tampered_manifest"
            shutil.copytree(out_dir, tampered_dir)
            mpath = tampered_dir / "packs.json"
            mpath.write_text(
                mpath.read_text(encoding="utf-8").replace(
                    '"version": 10', '"version": 11'
                ),
                encoding="utf-8",
                newline="\n",
            )
            with self.assertRaises(publish_packs.PackRefusedError):
                publish_packs.verify_bundle(tampered_dir, pub_der)

            # Tampering 1 byte of a .bdic file breaks hash + BDic verification.
            tampered_bdic_dir = root / "tampered_bdic"
            shutil.copytree(out_dir, tampered_bdic_dir)
            bdic_path = tampered_bdic_dir / "es-ES-3-0.bdic"
            raw = bytearray(bdic_path.read_bytes())
            raw[-1] ^= 0xFF
            bdic_path.write_bytes(bytes(raw))
            with self.assertRaises(publish_packs.PackRefusedError):
                publish_packs.verify_bundle(tampered_bdic_dir, pub_der)

    def test_bdic_and_wasm_validation_rejects_corrupt_inputs(self) -> None:
        valid_bdic = publish_packs.build_minimal_valid_bdic_for_test(b"es-ES")
        ok, reason = publish_packs.validate_bdic_bytes(valid_bdic)
        self.assertTrue(ok, reason)

        # Bad magic
        bad_magic = b"NOPE" + valid_bdic[4:]
        self.assertFalse(publish_packs.validate_bdic_bytes(bad_magic)[0])

        # Corrupt MD5 digest in v2 header
        bad_md5 = bytearray(valid_bdic)
        bad_md5[16] ^= 0x01
        self.assertFalse(publish_packs.validate_bdic_bytes(bytes(bad_md5))[0])

        # Truncated file
        self.assertFalse(publish_packs.validate_bdic_bytes(b"BDic\x02\x00")[0])

        # WASM validation
        self.assertTrue(
            publish_packs.validate_wasm_bytes(publish_packs.WASM_MAGIC + b"\x00")[0]
        )
        self.assertFalse(publish_packs.validate_wasm_bytes(b"not-wasm-at-all")[0])

        # Non-HTTPS base URL rejected
        with self.assertRaises(publish_packs.PackRefusedError):
            publish_packs.build_baked_in_catalog(
                base_url="http://example.invalid/packs/"
            )


class PacksWorkflowHygieneTest(unittest.TestCase):
    def test_packs_workflow_yaml_and_security_isolation(self) -> None:
        if yaml is None:
            self.skipTest("PyYAML is not installed")
        self.assertTrue(PACKS_WORKFLOW.is_file(), ".github/workflows/packs.yml missing")
        raw = PACKS_WORKFLOW.read_text(encoding="utf-8")
        self.assertIsNone(EM_DASH_RE.search(raw))

        parsed = yaml.safe_load(raw)
        self.assertIsInstance(parsed, dict)
        triggers = parsed.get(True) if True in parsed else parsed.get("on")
        self.assertIsInstance(triggers, dict)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("schedule", triggers)

        # Zero forbidden contexts in top-level or job-level env.
        for key, val in (parsed.get("env") or {}).items():
            if isinstance(val, str):
                self.assertIsNone(
                    FORBIDDEN_JOB_ENV_RE.search(val), f"env.{key} has forbidden context"
                )
        jobs = parsed.get("jobs") or {}
        self.assertIn("build", jobs)
        self.assertIn("publish", jobs)
        for job_id, job in jobs.items():
            for key, val in (job.get("env") or {}).items():
                if isinstance(val, str):
                    self.assertIsNone(
                        FORBIDDEN_JOB_ENV_RE.search(val),
                        f"jobs.{job_id}.env.{key} has forbidden context",
                    )

        # Build job must never see signing secret or lists environment.
        self.assertNotIn("environment", jobs["build"])
        self.assertNotIn("BORING_LIST_SIGNING_KEY", json.dumps(jobs["build"]))

        # Publish job uses environment: lists + BORING_LIST_SIGNING_KEY + release tag 'packs'.
        pub = jobs["publish"]
        self.assertEqual(pub.get("environment"), "lists")
        pub_dump = json.dumps(pub)
        self.assertIn("BORING_LIST_SIGNING_KEY", pub_dump)
        self.assertIn("gh release upload packs", pub_dump)
        self.assertNotIn("gh release upload lists", pub_dump)


class OfflineCatalogCppProbeTest(unittest.TestCase):
    def test_model_registry_loads_baked_in_pack_catalog_offline(self) -> None:
        probe_src = r"""
#include <iostream>
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/pack_catalog_data.h"

int main() {
  using namespace boring::translate;
  ModelRegistry reg;
  const ManifestError err = reg.LoadCatalogJson(kDefaultPackCatalogJson);
  if (err != ManifestError::kOk) {
    std::cerr << "LoadCatalogJson failed: " << static_cast<int>(err) << "\n";
    return 1;
  }
  if (reg.size() != 20) {
    std::cerr << "Expected 20 pairs, got " << reg.size() << "\n";
    return 2;
  }
  const TranslationPlan direct = reg.PlanTranslation("es", "en");
  if (!direct.ok() || direct.is_pivot() || direct.hops.size() != 1) {
    std::cerr << "Direct es->en plan failed\n";
    return 3;
  }
  const TranslationPlan pivot = reg.PlanTranslation("ja", "de");
  if (!pivot.ok() || !pivot.is_pivot() || pivot.hops.size() != 2 ||
      pivot.hops[0].pair_id != "ja-en" || pivot.hops[1].pair_id != "en-de") {
    std::cerr << "Pivot ja->de plan failed\n";
    return 4;
  }
  std::cout << "OK pairs=" << reg.size()
            << " direct_bytes=" << direct.hops[0].TotalSizeBytes()
            << " pivot_hops=" << pivot.hops.size() << "\n";
  return 0;
}
"""
        with _make_temp_dir("boring-pack-catalog-probe-") as td:
            probe_cc = Path(td) / "catalog_probe.cc"
            probe_cc.write_text(probe_src, encoding="ascii")
            exe = _probe_cache.build_probe(
                "wave13b_catalog_probe",
                [
                    probe_cc,
                    TRANSLATE_DIR / "language_detector.cc",
                    TRANSLATE_DIR / "model_registry.cc",
                ],
                include_dirs=[CORE],
                extra_flags=("/DBORING_TRANSLATE_STANDALONE",),
            )
            done = subprocess.run(
                [exe],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
            self.assertIn("OK pairs=20", done.stdout)
            self.assertIn("pivot_hops=2", done.stdout)


class BergamotZeroNetworkWorkerNodeTest(unittest.TestCase):
    def test_zero_network_worker_bootstrap_and_local_host_job_lifecycle(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")

        js_script = r"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const bridge = require(process.argv[1]);

// 1. Verify connect-src 'none' CSP and lockdown of network globals inside worker script.
assert.ok(bridge.ZERO_NETWORK_WORKER_CSP.includes("connect-src 'none'"));
assert.ok(bridge.ZERO_NETWORK_WORKER_CSP.includes("default-src 'none'"));

const wrapped = bridge.buildZeroNetworkWorkerScript('globalThis.__workerRan = true;');
const workerScope = {
  fetch: () => 'leak',
  XMLHttpRequest: function() {},
  WebSocket: function() {},
  EventSource: function() {},
  importScripts: () => 'leak',
  navigator: { sendBeacon: () => true },
};
workerScope.self = workerScope;
workerScope.globalThis = workerScope;
vm.runInNewContext(wrapped, workerScope);
assert.equal(workerScope.__workerRan, true);
assert.equal(workerScope.fetch, undefined);
assert.equal(workerScope.XMLHttpRequest, undefined);
assert.equal(workerScope.WebSocket, undefined);
assert.equal(workerScope.EventSource, undefined);
assert.equal(workerScope.importScripts, undefined);
assert.equal(workerScope.navigator.sendBeacon, undefined);

// 2. Verify createLocalWasmWorkerEngineFactory + startLocalHostJob + pollLocalHostJob
//    with transferred ArrayBuffers and 2-hop English pivot (ja -> en -> de).
let spawned = 0;
let terminated = 0;
const receivedBuffers = [];

class MockLocalWorker {
  constructor(script, opts) {
    spawned += 1;
    assert.ok(script.includes("connect-src 'none'"));
    this.opts = opts;
    this.onmessage = null;
    this.onerror = null;
  }
  postMessage(msg, transferables) {
    if (msg.type === 'init') {
      assert.ok(Array.isArray(transferables) && transferables.length === 4);
      receivedBuffers.push({
        from: msg.payload.from,
        to: msg.payload.to,
        wasmLen: msg.payload.wasmBuffer.byteLength,
        modelLen: msg.payload.modelBuffer.byteLength,
      });
      setTimeout(() => {
        if (this.onmessage) {
          this.onmessage({ data: { id: msg.id, ok: true, result: { ready: true } } });
        }
      }, 2);
      return;
    }
    if (msg.type === 'translateBatch') {
      setTimeout(() => {
        const out = msg.payload.texts.map(
          (t) => `[${msg.payload.from}->${msg.payload.to}]${t}`
        );
        if (this.onmessage) {
          this.onmessage({ data: { id: msg.id, ok: true, result: out } });
        }
      }, 2);
    }
  }
  terminate() {
    terminated += 1;
  }
}

async function run() {
  const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
  const payload = {
    from: 'ja',
    to: 'de',
    pivotViaEnglish: true,
    hops: [
      { from: 'ja', to: 'en' },
      { from: 'en', to: 'de' },
    ],
    batches: [
      {
        batchIndex: 0,
        charCount: 10,
        items: [{ id: 'n1', text: '  Konnichiwa  ' }],
      },
    ],
    bundle: {
      wasmBase64: b64('\0asm\x01\0\0\0wasm'),
      workerScript: '// local worker',
      hops: {
        'ja-en': { modelBase64: b64('ja-en-m'), vocabBase64: b64('ja-en-v'), lexBase64: b64('ja-en-l') },
        'en-de': { modelBase64: b64('en-de-m'), vocabBase64: b64('en-de-v'), lexBase64: b64('en-de-l') },
      },
    },
  };

  const started = bridge.startLocalHostJob(payload, { WorkerCtor: MockLocalWorker });
  assert.equal(started.status, 'running');

  let polled = null;
  for (let i = 0; i < 50; i++) {
    await new Promise((r) => setTimeout(r, 10));
    polled = bridge.pollLocalHostJob(started.jobId);
    if (polled.status === 'done') break;
  }
  assert.equal(polled.status, 'done');
  assert.equal(polled.result.ok, true);
  assert.equal(polled.result.items.length, 1);
  assert.equal(polled.result.items[0].id, 'n1');
  assert.equal(polled.result.items[0].text, '  [en->de][ja->en]Konnichiwa  ');
  assert.equal(spawned, 2);
  assert.equal(terminated, 2);
  assert.equal(receivedBuffers.length, 2);
  console.log('NODE_WORKER_OK');
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        done = subprocess.run(
            [node, "-e", js_script, str(TRANSLATE_DIR / "bergamot_bridge.js")],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + "\n" + done.stderr)
        self.assertIn("NODE_WORKER_OK", done.stdout)


class Wave13BSourceAndPatchContractsTest(unittest.TestCase):
    def test_pack_downloader_security_and_redirect_invariants(self) -> None:
        h_text = (TRANSLATE_DIR / "pack_downloader.h").read_text(encoding="utf-8")
        cc_text = (TRANSLATE_DIR / "pack_downloader.cc").read_text(encoding="utf-8")
        for token in (
            "CheckDownloadGate(",
            "CredentialsMode::kOmit",
            "net::LOAD_DISABLE_CACHE",
            "net::ReferrerPolicy::NO_REFERRER",
            "crypto::sign::Verify(",
            "crypto::sign::ECDSA_SHA256",
            "IsEcP256()",
            "ecdsa-p256-sha256",
            "9ae7a55e96128e93",
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
            "InstallModelFiles(",
            "SetOnRedirectCallback(",
        ):
            self.assertIn(token, cc_text, f"Missing {token!r} in pack_downloader.cc")
        self.assertIn("boring-packs-url", h_text)
        # No ThreadPool data race or UAF on raw ModelStore*: pass ModelStoreConfig by value.
        self.assertNotIn("raw_ptr<ModelStore>", h_text)
        self.assertNotIn("base::Unretained(job.store", cc_text)
        self.assertIn("ModelStoreConfig store_config", h_text)
        # Initial packs.json and packs.json.sig fetches enforce host allowlist.
        self.assertGreaterEqual(cc_text.count("IsHostAllowedForPacks("), 6)

    def test_bergamot_worker_host_and_spellcheck_installer_contracts(self) -> None:
        host_h = (TRANSLATE_DIR / "bergamot_worker_host.h").read_text(encoding="utf-8")
        host_cc = (TRANSLATE_DIR / "bergamot_worker_host.cc").read_text(
            encoding="utf-8"
        )
        for token in (
            "ResolveInstalledFilePath(",
            "base::MayBlock()",
            "ExecuteJavaScriptInIsolatedWorld(",
            "TranslateTabHelper::IsolatedWorldId()",
            "SetModelDownloadCallback(",
            "SetRuntimeTranslateCallback(",
            "LoadBakedInCatalog()",
        ):
            self.assertIn(token, host_cc)
        self.assertIn("connect-src 'none'", host_h)
        # Zero SimpleURLLoader or direct network literals in worker host.
        self.assertNotIn("SimpleURLLoader", host_cc)
        # Lifetime & concurrency invariants: weak ptrs invalidated before CancelAll,
        # bound helpers tracked unconditionally with expired WeakPtr pruning, and
        # ModelStore swapped cleanly on UI thread.
        self.assertIn("weak_factory_.InvalidateWeakPtrs();", host_cc)
        self.assertIn("std::erase_if(bound_helpers_", host_cc)
        self.assertIn("SwapModelStore(", host_cc)
        self.assertIn("TrackBoundHelper(", host_cc)
        self.assertLess(
            host_cc.index("weak_factory_.InvalidateWeakPtrs();"),
            host_cc.index("pack_downloader_->CancelAll();"),
        )

        sp_cc = (TRANSLATE_DIR / "spellcheck_pack_installer.cc").read_text(
            encoding="utf-8"
        )
        for token in (
            "hunspell::BDict::Verify(",
            "VerifySha256Hex(",
            "base::ReplaceFile(",
            "spellcheck::prefs::kSpellCheckDictionaries",
            "DownloadTrigger::kExplicitUserRequest",
        ):
            self.assertIn(token, sp_cc)
        self.assertNotIn("SimpleURLLoader", sp_cc)
        self.assertNotIn("https://", sp_cc)

    def test_translate_bubble_and_cui_toolbar_patch_zero_location_bar_edits(
        self,
    ) -> None:
        bubble_h = (VIEWS_BORING_DIR / "boring_translate_bubble.h").read_text(
            encoding="utf-8"
        )
        bubble_cc = (VIEWS_BORING_DIR / "boring_translate_bubble.cc").read_text(
            encoding="utf-8"
        )
        for text, name in (
            (bubble_h, "boring_translate_bubble.h"),
            (bubble_cc, "boring_translate_bubble.cc"),
        ):
            self.assertIsNone(EM_DASH_RE.search(text), f"em dash in {name}")
            self.assertNotIn("senior", text.lower(), f"forbidden word in {name}")

        for token in (
            "DownloadTrigger::kExplicitUserRequest",
            "FormatModelSize(",
            "ChangeTargetLanguage(",
            "RevertToOriginal(",
            "SetNeverTranslateLanguage(",
            "SetNeverTranslateSite(",
            "chrome::DIR_USER_DATA",
            "SpellcheckPackInstaller",
            "kActionShowTranslate",
            "RegisterBrowserDidClose(",
            "OnTranslateTabHelperDestroyed(",
            "DestroySynchronously(",
        ):
            self.assertIn(token, bubble_cc)
        self.assertIn("base::WeakPtr<boring::translate::TranslateTabHelper>", bubble_h)
        self.assertNotIn("raw_ptr<boring::translate::TranslateTabHelper>", bubble_h)

        # Tab helper destruction notifies observers cleanly.
        th_h = (TRANSLATE_DIR / "translate_tab_helper.h").read_text(encoding="utf-8")
        th_cc = (TRANSLATE_DIR / "translate_tab_helper.cc").read_text(encoding="utf-8")
        self.assertIn("OnTranslateTabHelperDestroyed()", th_h)
        self.assertIn("NotifyTabHelperDestroyed()", th_cc)

        # Patch hygiene: LF-only, zero translate edits in location_bar_view, hooks translate page action.
        patch_bytes = CUI_TOOLBAR_PATCH.read_bytes()
        self.assertNotIn(b"\r\n", patch_bytes, "CRLF in cui-toolbar.patch")
        patch_text = patch_bytes.decode("utf-8")
        loc_marker = "+++ b/chrome/browser/ui/views/location_bar/location_bar_view.cc\n"
        if loc_marker in patch_text:
            loc_section = patch_text.split(loc_marker, 1)[1].split("\ndiff --git ", 1)[
                0
            ]
            self.assertNotIn("BoringTranslateBubble", loc_section)
            self.assertNotIn("TranslateRuntimeBinder", loc_section)
        self.assertIn("translate_page_action_controller.h", patch_text)
        self.assertIn("translate_page_action_controller.cc", patch_text)
        self.assertIn("chrome/browser/ui/views/translate/BUILD.gn", patch_text)
        self.assertIn("BoringTranslateBubble::ToggleForBrowser", patch_text)
        self.assertIn("TranslateRuntimeBinder::BindToTabHelper", patch_text)
        self.assertIn("OnTranslateBarStateChanged", patch_text)
        self.assertIn("OnTranslateTabHelperDestroyed", patch_text)
        self.assertIn("ShowSuggestionChip(kActionShowTranslate)", patch_text)

        # connections.json + BUILD.gn separation invariants hold.
        self.assertEqual(check_connections.check(CORE), [])
        gn = (TRANSLATE_DIR / "BUILD.gn").read_text(encoding="utf-8")
        self.assertIn('source_set("translate_packs")', gn)
        self.assertIn('source_set("translate_runtime")', gn)


if __name__ == "__main__":
    unittest.main()
