#!/usr/bin/env python3
"""Offline tests for Phase 3 Private On-Device Page Translation runtime bridge.

Exercises:
  1. Real production C++20 state machine (translate_bar_state.cc) compiled
     standalone alongside language_detector.cc, model_registry.cc, and
     model_store.cc via MSVC /std:c++20:
       - All 6 TranslateBarPhase states (kHidden, kOfferTranslate,
         kDownloadingModel, kTranslating, kTranslated, kError)
       - Explicit-user-click consent gate (kExplicitUserRequest +
         user_gesture_confirmed == true; zero automatic downloads)
       - 2-hop English pivot download & translation progress (ja -> en -> de)
       - Never-translate-language and never-translate-site toggles
       - Target-language switching, Show Original revert, Dismiss, and
         navigation reset
       - Calm plain-language labels across all states and errors with zero
         em dashes
  2. Chromium 159 clang-cl /Zs warning-free check (-Wall -Wextra
     -Wexit-time-destructors -Wunused-function -Wunreachable-code -Werror)
  3. Source, BUILD.gn layering, embed_scripts.py, Chromium 159 header,
     connections.json opt-in transparency, and zero-auto-network contracts
  4. Node.js unit test suites on bergamot_bridge.js and dom_translator.js

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_translate_bridge.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TESTS.parents[1]
TRANSLATE_DIR = CORE / "components" / "boring" / "translate"
PROTECTION_DIR = CORE / "components" / "boring" / "protection"
EMBED_SCRIPTS = CORE / "components" / "boring" / "assistance" / "embed_scripts.py"

LANG_DETECTOR_CC = TRANSLATE_DIR / "language_detector.cc"
MODEL_REGISTRY_CC = TRANSLATE_DIR / "model_registry.cc"
MODEL_STORE_CC = TRANSLATE_DIR / "model_store.cc"
BAR_STATE_CC = TRANSLATE_DIR / "translate_bar_state.cc"
BAR_STATE_H = TRANSLATE_DIR / "translate_bar_state.h"
TAB_HELPER_CC = TRANSLATE_DIR / "translate_tab_helper.cc"
TAB_HELPER_H = TRANSLATE_DIR / "translate_tab_helper.h"
BUILD_GN = TRANSLATE_DIR / "BUILD.gn"
DOM_TRANSLATOR_JS = TRANSLATE_DIR / "dom_translator.js"
DOM_TRANSLATOR_TEST_JS = TRANSLATE_DIR / "test_dom_translator.js"
BERGAMOT_BRIDGE_JS = TRANSLATE_DIR / "bergamot_bridge.js"
BERGAMOT_BRIDGE_TEST_JS = TRANSLATE_DIR / "test_bergamot_bridge.js"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

for p in (str(TESTS), str(TOOLS)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _probe_cache  # noqa: E402
import check_connections  # noqa: E402

PROBE_SOURCE = r"""
// Standalone C++20 probe for translate_bar_state.{h,cc}.
#include <cstdint>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/translate/language_detector.h"
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/model_store.h"
#include "components/boring/translate/translate_bar_state.h"

namespace tr = boring::translate;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string FromHex(std::string_view hex) {
  if (hex == "-") return {};
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) break;
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHex(std::string_view s) {
  if (s.empty()) return "-";
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0Fu]);
    out.push_back(kHex[c & 0x0Fu]);
  }
  return out;
}

std::vector<std::string> SplitCsv(std::string_view csv) {
  std::vector<std::string> out;
  if (csv.empty()) return out;
  size_t pos = 0;
  while (pos <= csv.size()) {
    const size_t comma = csv.find(',', pos);
    if (comma == std::string_view::npos) {
      out.emplace_back(csv.substr(pos));
      break;
    }
    out.emplace_back(csv.substr(pos, comma - pos));
    pos = comma + 1;
  }
  return out;
}

std::string JoinCsv(const std::vector<std::string>& items) {
  if (items.empty()) return "-";
  std::string out;
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) out.push_back(',');
    out.append(items[i]);
  }
  return out;
}

tr::DownloadTrigger ParseTrigger(std::string_view s) {
  if (s == "automatic_background") {
    return tr::DownloadTrigger::kAutomaticBackground;
  }
  if (s == "page_load_detected") {
    return tr::DownloadTrigger::kPageLoadDetected;
  }
  if (s == "explicit_user_request") {
    return tr::DownloadTrigger::kExplicitUserRequest;
  }
  return tr::DownloadTrigger::kNone;
}

tr::TranslateBarError ParseBarError(std::string_view s) {
  if (s == "unsupported_language_pair") {
    return tr::TranslateBarError::kUnsupportedLanguagePair;
  }
  if (s == "download_rejected_needs_user_click") {
    return tr::TranslateBarError::kDownloadRejectedNeedsUserClick;
  }
  if (s == "model_download_failed") {
    return tr::TranslateBarError::kModelDownloadFailed;
  }
  if (s == "model_verification_failed") {
    return tr::TranslateBarError::kModelVerificationFailed;
  }
  if (s == "disk_budget_exceeded") {
    return tr::TranslateBarError::kDiskBudgetExceeded;
  }
  if (s == "runtime_unavailable") {
    return tr::TranslateBarError::kRuntimeUnavailable;
  }
  if (s == "translation_timed_out") {
    return tr::TranslateBarError::kTranslationTimedOut;
  }
  if (s == "translation_failed") {
    return tr::TranslateBarError::kTranslationFailed;
  }
  return tr::TranslateBarError::kNone;
}

const char* StoreErrName(tr::StoreError err) {
  switch (err) {
    case tr::StoreError::kOk:
      return "ok";
    case tr::StoreError::kDownloadRequiresExplicitUserRequest:
      return "download_requires_explicit_user_request";
    case tr::StoreError::kInvalidManifest:
      return "invalid_manifest";
    case tr::StoreError::kNotFound:
      return "not_found";
    default:
      return "other_error";
  }
}

void PrintSnapshot(const tr::TranslateBarState& state) {
  const tr::TranslateBarSnapshot s = state.Snapshot();
  std::cout << "OK " << tr::TranslateBarPhaseToString(s.phase) << " "
            << tr::TranslateBarErrorToString(s.error) << " "
            << (s.detected_lang.empty() ? "-" : s.detected_lang) << " "
            << (s.target_lang.empty() ? "-" : s.target_lang) << " "
            << (s.is_pivot_via_english ? 1 : 0) << " "
            << JoinCsv(s.required_pairs) << " "
            << JoinCsv(s.missing_pairs) << " "
            << (s.active_download_pair.empty() ? "-" : s.active_download_pair)
            << " " << s.completed_download_pairs << " "
            << s.total_download_pairs << " " << s.download_bytes_received
            << " " << s.download_bytes_total << " " << s.download_percent
            << " " << s.active_hop_index << " " << s.total_hops << " "
            << s.translate_percent << " " << s.translated_nodes << " "
            << s.consent_rejections << "\n";
}

void PrintLabels(const tr::TranslateBarLabels& l) {
  std::cout << "OK " << ToHex(l.chip_label) << " " << ToHex(l.headline) << " "
            << ToHex(l.detail) << " " << ToHex(l.primary_action) << " "
            << ToHex(l.secondary_action) << " " << ToHex(l.never_lang_label)
            << " " << ToHex(l.never_site_label) << "\n";
}

}  // namespace

int main() {
  tr::ModelRegistry registry;
  tr::TranslateBarState state("en");
  std::string line;

  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;

    if (cmd == "LOAD_CATALOG") {
      std::string cat_hex;
      iss >> cat_hex;
      const auto err = registry.LoadCatalogJson(FromHex(cat_hex));
      std::cout << (err == tr::ManifestError::kOk ? "OK\n" : "ERR\n");
    } else if (cmd == "RESET") {
      uint64_t gen = 0;
      iss >> gen;
      state.OnNavigationReset(gen);
      PrintSnapshot(state);
    } else if (cmd == "SET_UI_LANG") {
      std::string lang_hex;
      iss >> lang_hex;
      state.SetUiLanguage(FromHex(lang_hex));
      std::cout << "OK " << state.ui_lang() << "\n";
    } else if (cmd == "DETECT_PAGE") {
      std::string url_hex, text_hex, html_lang_hex, target_hex, missing_hex;
      iss >> url_hex >> text_hex >> html_lang_hex >> target_hex >> missing_hex;
      const std::string target = FromHex(target_hex);
      const tr::DetectionResult det =
          tr::DetectLanguage(FromHex(text_hex), FromHex(html_lang_hex));
      const tr::TranslationPlan plan =
          registry.PlanTranslation(det.language, target);
      const auto missing = SplitCsv(FromHex(missing_hex));
      state.OnPageLanguageDetected(det, FromHex(url_hex), target, plan, missing);
      PrintSnapshot(state);
    } else if (cmd == "SET_TARGET") {
      std::string new_target_hex, missing_hex;
      iss >> new_target_hex >> missing_hex;
      const std::string new_target = FromHex(new_target_hex);
      const std::string from = state.Snapshot().detected_lang;
      const tr::TranslationPlan plan = registry.PlanTranslation(from, new_target);
      const auto missing = SplitCsv(FromHex(missing_hex));
      state.SetTargetLanguage(new_target, plan, missing);
      PrintSnapshot(state);
    } else if (cmd == "REQUEST_TRANSLATE") {
      std::string trigger_s;
      int gesture = 0;
      iss >> trigger_s >> gesture;
      const tr::TranslateStartDecision dec =
          state.RequestTranslate(ParseTrigger(trigger_s), gesture != 0);
      std::cout << "OK " << (dec.allowed ? 1 : 0) << " "
                << (dec.requires_download ? 1 : 0) << " "
                << StoreErrName(dec.gate_error) << " "
                << JoinCsv(dec.pairs_to_download) << " "
                << dec.download_requests.size() << " "
                << tr::TranslateBarPhaseToString(state.phase()) << " "
                << state.Snapshot().consent_rejections << "\n";
    } else if (cmd == "DL_PROGRESS") {
      std::string pair;
      uint64_t recv = 0, total = 0;
      iss >> pair >> recv >> total;
      state.OnModelDownloadProgress(pair, recv, total);
      PrintSnapshot(state);
    } else if (cmd == "DL_DONE") {
      std::string pair;
      iss >> pair;
      const bool ready = state.OnModelPairDownloaded(pair);
      std::cout << "OK " << (ready ? 1 : 0) << " "
                << tr::TranslateBarPhaseToString(state.phase()) << " "
                << state.Snapshot().download_percent << " "
                << (state.Snapshot().active_download_pair.empty()
                        ? "-"
                        : state.Snapshot().active_download_pair)
                << "\n";
    } else if (cmd == "DL_FAIL") {
      std::string err_s, detail_hex;
      iss >> err_s >> detail_hex;
      state.OnModelDownloadFailed(ParseBarError(err_s), FromHex(detail_hex));
      PrintSnapshot(state);
    } else if (cmd == "TR_PROGRESS") {
      size_t done = 0, total = 0, hop = 0, hops = 1;
      iss >> done >> total >> hop >> hops;
      state.OnTranslationProgress(done, total, hop, hops);
      PrintSnapshot(state);
    } else if (cmd == "TR_DONE") {
      size_t nodes = 0;
      iss >> nodes;
      state.OnTranslationComplete(nodes);
      PrintSnapshot(state);
    } else if (cmd == "TR_FAIL") {
      std::string err_s, detail_hex;
      iss >> err_s >> detail_hex;
      state.OnTranslationFailed(ParseBarError(err_s), FromHex(detail_hex));
      PrintSnapshot(state);
    } else if (cmd == "SHOW_ORIGINAL") {
      state.RequestShowOriginal();
      PrintSnapshot(state);
    } else if (cmd == "DISMISS") {
      state.Dismiss();
      PrintSnapshot(state);
    } else if (cmd == "NEVER_LANG") {
      std::string lang_hex;
      int flag = 0;
      iss >> lang_hex >> flag;
      const bool ok = state.SetNeverTranslateLanguage(FromHex(lang_hex), flag != 0);
      std::cout << "OK " << (ok ? 1 : 0) << " "
                << tr::TranslateBarPhaseToString(state.phase()) << " "
                << JoinCsv(state.never_translate_langs()) << "\n";
    } else if (cmd == "NEVER_SITE") {
      std::string site_hex;
      int flag = 0;
      iss >> site_hex >> flag;
      const bool ok = state.SetNeverTranslateSite(FromHex(site_hex), flag != 0);
      std::cout << "OK " << (ok ? 1 : 0) << " "
                << tr::TranslateBarPhaseToString(state.phase()) << " "
                << JoinCsv(state.never_translate_sites()) << "\n";
    } else if (cmd == "LABELS") {
      PrintLabels(state.BuildLabels());
    } else if (cmd == "SNAP") {
      PrintSnapshot(state);
    } else {
      std::cout << "ERR unknown_command\n";
    }
  }
  return 0;
}
"""


def to_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_manifest(
    from_lang: str,
    to_lang: str,
    size_bytes: int,
    *,
    download_url: str = "https://models.example.org/bergamot/pack.bin",
) -> dict:
    payload = (f"{from_lang}-{to_lang}-" * 8).encode("ascii")
    # Use exact digest of a small synthetic chunk while declaring test size_bytes.
    # For ParseManifestJson / registry planning, size_bytes only needs to be valid.
    return {
        "pair_id": f"{from_lang}-{to_lang}",
        "from_lang": from_lang,
        "to_lang": to_lang,
        "version": "1.0.0",
        "engine": "bergamot-opus-mt",
        "download_url": download_url,
        "files": [
            {
                "relative_path": "model.bin",
                "sha256_hex": sha256_hex(payload),
                "size_bytes": size_bytes,
                "role": "model",
            }
        ],
    }


def write_probe_source() -> Path:
    digest = hashlib.sha256(PROBE_SOURCE.encode("utf-8")).hexdigest()[:16]
    cdir = _probe_cache.cache_dir()
    target = cdir / f"translate_bridge_probe-{digest}.cc"
    if target.is_file():
        return target
    tmp = cdir / f"translate_bridge_probe-{digest}-{os.getpid()}.tmp.cc"
    tmp.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
    try:
        os.replace(tmp, target)
    except OSError:
        tmp.unlink(missing_ok=True)
    return target


class TranslateBarStateProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        probe_cc = write_probe_source()
        cls.exe = _probe_cache.build_probe(
            "translate_bridge_probe",
            [
                probe_cc,
                BAR_STATE_CC,
                LANG_DETECTOR_CC,
                MODEL_REGISTRY_CC,
                MODEL_STORE_CC,
            ],
            include_dirs=[CORE],
            extra_flags=("/DBORING_TRANSLATE_STANDALONE",),
        )

    def ask(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def parse_labels(self, line: str) -> dict[str, str]:
        parts = line.split(" ")
        self.assertEqual(parts[0], "OK", line)
        labels = {
            "chip_label": from_hex(parts[1]),
            "headline": from_hex(parts[2]),
            "detail": from_hex(parts[3]),
            "primary_action": from_hex(parts[4]),
            "secondary_action": from_hex(parts[5]),
            "never_lang_label": from_hex(parts[6]),
            "never_site_label": from_hex(parts[7]),
        }
        for key, val in labels.items():
            self.assertNotIn("\u2014", val, f"em dash in {key}: {val!r}")
            self.assertNotIn("&mdash;", val.lower(), f"&mdash; in {key}: {val!r}")
        return labels

    def build_catalog_json(self) -> str:
        return json.dumps(
            {
                "schema_version": 1,
                "models": [
                    make_manifest("fr", "en", 12 * 1024 * 1024),
                    make_manifest("ja", "en", 10 * 1024 * 1024),
                    make_manifest("en", "de", 10 * 1024 * 1024),
                    make_manifest("es", "en", 8 * 1024 * 1024),
                ],
            }
        )

    def test_explicit_consent_gate_blocks_all_automatic_triggers(self) -> None:
        fr_sample = (
            "La traduction privee sur votre appareil garde chaque page que vous "
            "lisez dans le navigateur sans envoyer vos donnees vers un serveur."
        )
        lines = self.ask(
            f"LOAD_CATALOG {to_hex(self.build_catalog_json())}",
            "RESET 1",
            (
                f"DETECT_PAGE {to_hex('https://journal.example.org/story')} "
                f"{to_hex(fr_sample)} {to_hex('fr')} {to_hex('en')} {to_hex('fr-en')}"
            ),
            "LABELS",
            # Every non-explicit or unconfirmed trigger MUST be rejected!
            "REQUEST_TRANSLATE none 0",
            "REQUEST_TRANSLATE none 1",
            "REQUEST_TRANSLATE automatic_background 1",
            "REQUEST_TRANSLATE page_load_detected 1",
            "REQUEST_TRANSLATE explicit_user_request 0",
            # Only explicit user click with confirmed gesture is allowed.
            "REQUEST_TRANSLATE explicit_user_request 1",
            "LABELS",
        )
        self.assertEqual(lines[0], "OK")
        self.assertTrue(lines[1].startswith("OK hidden "), lines[1])
        self.assertTrue(
            lines[2].startswith("OK offer_translate none fr en 0 fr-en fr-en "),
            lines[2],
        )

        offer_labels = self.parse_labels(lines[3])
        self.assertEqual(offer_labels["chip_label"], "Translate")
        self.assertIn("French to English", offer_labels["headline"])
        self.assertEqual(offer_labels["primary_action"], "Download and translate")
        self.assertIn("12.0 MB", offer_labels["detail"])
        self.assertEqual(offer_labels["never_lang_label"], "Never translate French")
        self.assertEqual(
            offer_labels["never_site_label"], "Never translate journal.example.org"
        )

        # 5 rejections: allowed=0, requires_download=0, 0 download_requests,
        # phase remains offer_translate!
        for idx, line in enumerate(lines[4:9], start=1):
            self.assertEqual(
                line,
                f"OK 0 0 download_requires_explicit_user_request - 0 offer_translate {idx}",
                f"Rejection #{idx} mismatch: {line}",
            )

        # Confirmed user click transitions cleanly into downloading_model.
        self.assertEqual(
            lines[9],
            "OK 1 1 ok fr-en 1 downloading_model 5",
        )
        dl_labels = self.parse_labels(lines[10])
        self.assertEqual(dl_labels["chip_label"], "Downloading 0%")
        self.assertEqual(dl_labels["secondary_action"], "Cancel")

    def test_two_hop_english_pivot_download_translate_and_revert_lifecycle(
        self,
    ) -> None:
        ja_sample = (
            "オンデバイスのプライベート翻訳機能は、閲覧しているページの内容を"
            "外部サーバーへ送信せずにブラウザ内で安全に翻訳します。"
        )
        ten_mb = 10 * 1024 * 1024
        lines = self.ask(
            f"LOAD_CATALOG {to_hex(self.build_catalog_json())}",
            "SET_UI_LANG " + to_hex("de"),
            "RESET 2",
            (
                f"DETECT_PAGE {to_hex('https://news.example.jp/article')} "
                f"{to_hex(ja_sample)} {to_hex('ja')} {to_hex('de')} "
                f"{to_hex('ja-en,en-de')}"
            ),
            "LABELS",
            "REQUEST_TRANSLATE explicit_user_request 1",
            # Hop 1 halfway -> overall 25% across 20 MB total.
            f"DL_PROGRESS ja-en {ten_mb // 2} {ten_mb}",
            "LABELS",
            # Hop 1 finished -> stays in downloading_model at 50%, active pair = en-de.
            "DL_DONE ja-en",
            # Hop 2 halfway -> overall 75%.
            f"DL_PROGRESS en-de {ten_mb // 2} {ten_mb}",
            # Hop 2 finished -> auto-enters translating!
            "DL_DONE en-de",
            # Multi-hop translation progress (hop 0 -> 25%, hop 1 -> 75%).
            "TR_PROGRESS 1 2 0 2",
            "LABELS",
            "TR_PROGRESS 1 2 1 2",
            "TR_DONE 42",
            "LABELS",
            # Show original returns cleanly to offer_translate with 0 missing pairs.
            "SHOW_ORIGINAL",
            "LABELS",
            # Second Translate click now skips downloading_model -> translating directly!
            "REQUEST_TRANSLATE explicit_user_request 1",
        )
        self.assertEqual(lines[1], "OK de")
        self.assertTrue(
            lines[3].startswith(
                "OK offer_translate none ja de 1 ja-en,en-de ja-en,en-de "
            ),
            lines[3],
        )
        offer_labels = self.parse_labels(lines[4])
        self.assertIn("2-step English bridge", offer_labels["detail"])
        self.assertIn("20.0 MB", offer_labels["detail"])

        self.assertEqual(lines[5], "OK 1 1 ok ja-en,en-de 2 downloading_model 0")
        # DL_PROGRESS ja-en 50% -> overall download_percent = 25.
        self.assertEqual(lines[6].split(" ")[13], "25", lines[6])
        dl_labels = self.parse_labels(lines[7])
        self.assertIn("1 of 2", dl_labels["headline"])
        self.assertIn("Japanese to English", dl_labels["detail"])

        self.assertEqual(lines[8], "OK 0 downloading_model 50 en-de")
        self.assertEqual(lines[9].split(" ")[13], "75", lines[9])
        self.assertEqual(lines[10], "OK 1 translating 100 -")

        # Translation progress across 2 hops.
        self.assertEqual(lines[11].split(" ")[16], "25", lines[11])
        tr_labels = self.parse_labels(lines[12])
        self.assertIn("Step 1 of 2", tr_labels["detail"])
        self.assertEqual(lines[13].split(" ")[16], "75", lines[13])

        # Completed.
        self.assertTrue(lines[14].startswith("OK translated none ja de 1 "), lines[14])
        self.assertEqual(lines[14].split(" ")[17], "42", lines[14])
        done_labels = self.parse_labels(lines[15])
        self.assertEqual(done_labels["chip_label"], "Translated")
        self.assertEqual(done_labels["primary_action"], "Show original")

        # Show original -> offer_translate with models already installed!
        self.assertTrue(
            lines[16].startswith("OK offer_translate none ja de 1 ja-en,en-de - "),
            lines[16],
        )
        reoffer_labels = self.parse_labels(lines[17])
        self.assertEqual(reoffer_labels["primary_action"], "Translate")

        # Clicking Translate again goes straight to translating (requires_download=0).
        self.assertEqual(lines[18], "OK 1 0 ok - 0 translating 0")

    def test_never_translate_language_and_site_toggles_and_error_labels(self) -> None:
        es_sample = (
            "La traduccion privada en el dispositivo mantiene cada pagina que lees "
            "dentro del navegador sin enviar datos a servidores externos."
        )
        fr_sample = (
            "La traduction privee sur votre appareil garde chaque page que vous "
            "lisez dans le navigateur sans envoyer vos donnees vers un serveur."
        )
        lines = self.ask(
            f"LOAD_CATALOG {to_hex(self.build_catalog_json())}",
            "RESET 10",
            (
                f"DETECT_PAGE {to_hex('https://sub.news.example.org/p')} "
                f"{to_hex(es_sample)} {to_hex('es')} {to_hex('en')} {to_hex('-')}"
            ),
            # Never-translate Spanish hides bar immediately.
            f"NEVER_LANG {to_hex('ES-mx')} 1",
            # Re-detecting Spanish on a new page stays hidden.
            "RESET 11",
            (
                f"DETECT_PAGE {to_hex('https://other.example.net/p')} "
                f"{to_hex(es_sample)} {to_hex('es')} {to_hex('en')} {to_hex('-')}"
            ),
            # French page still offers translation.
            "RESET 12",
            (
                f"DETECT_PAGE {to_hex('https://sub.news.example.org/fr')} "
                f"{to_hex(fr_sample)} {to_hex('fr')} {to_hex('en')} {to_hex('-')}"
            ),
            # Never-translate parent domain example.org hides subdomain immediately.
            f"NEVER_SITE {to_hex('https://example.org/home')} 1",
            # Partial lookalike domain notexample.org is NOT suppressed.
            "RESET 13",
            (
                f"DETECT_PAGE {to_hex('https://notexample.org/fr')} "
                f"{to_hex(fr_sample)} {to_hex('fr')} {to_hex('en')} {to_hex('-')}"
            ),
            # Switch target to unsupported Korean -> kError (unsupported_language_pair).
            f"SET_TARGET {to_hex('ko')} {to_hex('-')}",
            "LABELS",
            # Verify all error variants produce plain-language copy without em dashes.
            f"DL_FAIL model_verification_failed {to_hex('sha mismatch')}",
            "LABELS",
            f"DL_FAIL disk_budget_exceeded {to_hex('')}",
            "LABELS",
            f"TR_FAIL translation_timed_out {to_hex('')}",
            "LABELS",
            # Dismiss hides cleanly.
            "DISMISS",
        )
        self.assertTrue(lines[2].startswith("OK offer_translate "), lines[2])
        self.assertEqual(lines[3], "OK 1 hidden es")
        self.assertTrue(lines[5].startswith("OK hidden "), lines[5])
        self.assertTrue(lines[7].startswith("OK offer_translate "), lines[7])
        self.assertEqual(lines[8], "OK 1 hidden example.org")
        self.assertTrue(lines[10].startswith("OK offer_translate "), lines[10])
        self.assertTrue(
            lines[11].startswith("OK error unsupported_language_pair "), lines[11]
        )

        unsup_labels = self.parse_labels(lines[12])
        self.assertEqual(unsup_labels["chip_label"], "Translate failed")
        self.assertIn("not available", unsup_labels["headline"])

        sha_labels = self.parse_labels(lines[14])
        self.assertIn("SHA-256", sha_labels["detail"])

        budget_labels = self.parse_labels(lines[16])
        self.assertIn("storage limit", budget_labels["detail"])

        timeout_labels = self.parse_labels(lines[18])
        self.assertIn("timed out", timeout_labels["headline"])

        self.assertTrue(lines[19].startswith("OK hidden "), lines[19])


class TranslateClangCheckTest(unittest.TestCase):
    def test_clang_cl_warning_free_on_standalone_translate_sources(self) -> None:
        if not CHROMIUM_159_CLANG_CL.is_file():
            self.skipTest(f"Chromium 159 clang-cl not found at {CHROMIUM_159_CLANG_CL}")

        cmd = [
            str(CHROMIUM_159_CLANG_CL),
            "/Zs",
            "/std:c++20",
            "/DBORING_TRANSLATE_STANDALONE",
            "/I",
            str(CORE),
            "/clang:-Wall",
            "/clang:-Wextra",
            "/clang:-Wexit-time-destructors",
            "/clang:-Wunused-function",
            "/clang:-Wunreachable-code",
            "/clang:-Werror",
            str(BAR_STATE_CC),
            str(LANG_DETECTOR_CC),
            str(MODEL_REGISTRY_CC),
            str(MODEL_STORE_CC),
        ]
        done = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"clang-cl failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


class TranslateBridgeContractsTest(unittest.TestCase):
    def test_build_gn_separates_standalone_core_and_tab_helper(self) -> None:
        gn = BUILD_GN.read_text(encoding="utf-8")
        self.assertIn('action("scripts")', gn)
        self.assertIn('source_set("translate_core")', gn)
        self.assertIn('source_set("translate")', gn)
        for name in (
            "language_detector.cc",
            "language_detector.h",
            "model_registry.cc",
            "model_registry.h",
            "model_store.cc",
            "model_store.h",
            "translate_bar_state.cc",
            "translate_bar_state.h",
            "translate_tab_helper.cc",
            "translate_tab_helper.h",
            "dom_translator.js",
            "bergamot_bridge.js",
        ):
            self.assertIn(f'"{name}"', gn)
            self.assertTrue((TRANSLATE_DIR / name).is_file(), name)

        # translate_core MUST stay free of content/ WebContents dependencies.
        core_block = gn.split('source_set("translate_core")', 1)[1].split(
            'source_set("translate")', 1
        )[0]
        self.assertNotIn("//content/", core_block)

        tab_block = gn.split('source_set("translate")', 1)[1]
        self.assertIn('public_deps = [ ":translate_core" ]', tab_block)
        self.assertIn('":scripts"', tab_block)
        self.assertIn('"//content/public/browser"', tab_block)
        self.assertIn('"//content/public/common"', tab_block)
        self.assertIn('"//url"', tab_block)

    def test_embed_scripts_handles_dom_translator_and_bergamot_bridge(self) -> None:
        base_tmp = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
        with tempfile.TemporaryDirectory(
            prefix="boring-translate-embed-", dir=base_tmp
        ) as td:
            out_h = Path(td) / "translate_scripts.h"
            done = subprocess.run(
                [
                    sys.executable,
                    str(EMBED_SCRIPTS),
                    str(out_h),
                    f"kTranslateDomScript={DOM_TRANSLATOR_JS}",
                    f"kTranslateBergamotBridgeScript={BERGAMOT_BRIDGE_JS}",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            header = out_h.read_text(encoding="utf-8")
            self.assertIn("inline constexpr char kTranslateDomScript[]", header)
            self.assertIn(
                "inline constexpr char kTranslateBergamotBridgeScript[]", header
            )

    def test_tab_helper_chromium_159_and_zero_auto_network_contracts(self) -> None:
        h_text = TAB_HELPER_H.read_text(encoding="utf-8")
        cc_text = TAB_HELPER_CC.read_text(encoding="utf-8")

        # WebContentsUserData + WebContentsObserver + isolated world contract.
        self.assertIn("public content::WebContentsObserver", h_text)
        self.assertIn("public content::WebContentsUserData<TranslateTabHelper>", h_text)
        self.assertIn("WEB_CONTENTS_USER_DATA_KEY_DECL();", h_text)
        self.assertIn("WEB_CONTENTS_USER_DATA_KEY_IMPL(TranslateTabHelper);", cc_text)
        self.assertIn("content::ISOLATED_WORLD_ID_CONTENT_END + 1", cc_text)
        self.assertIn("ExecuteJavaScriptInIsolatedWorld(", cc_text)
        self.assertNotIn("ExecuteJavaScript(", cc_text)
        self.assertIn("base::WriteJson(", cc_text)
        self.assertIn("base::ThreadPool::PostTaskAndReplyWithResult(", cc_text)
        self.assertIn("base::MayBlock()", cc_text)

        # Verify Chromium 159 isolated world ID matches read-only source header.
        world_ids_h = (
            CHROMIUM_159_SRC / "chrome" / "common" / "chrome_isolated_world_ids.h"
        )
        if world_ids_h.is_file():
            world_ids_text = world_ids_h.read_text(encoding="utf-8")
            self.assertIn(
                "ISOLATED_WORLD_ID_TRANSLATE = content::ISOLATED_WORLD_ID_CONTENT_END + 1",
                world_ids_text,
            )

        # Zero automatic network APIs or hardcoded remote URLs across runtime files.
        forbidden_tokens = (
            "SimpleURLLoader",
            "URLLoaderFactory",
            "XMLHttpRequest",
            "WebSocket(",
            "fetch(",
            "navigator.sendBeacon",
        )
        url_re = re.compile(r"['\"]https?://[A-Za-z0-9.-]+")
        for path in (
            BAR_STATE_H,
            BAR_STATE_CC,
            TAB_HELPER_H,
            TAB_HELPER_CC,
            DOM_TRANSLATOR_JS,
            BERGAMOT_BRIDGE_JS,
        ):
            raw = path.read_text(encoding="utf-8")
            non_comment_lines = [
                ln
                for ln in raw.splitlines()
                if not ln.lstrip().startswith(("//", "/*", "*"))
            ]
            code = "\n".join(non_comment_lines)
            for token in forbidden_tokens:
                self.assertNotIn(token, code, f"{token!r} found in {path.name}")
            # Allow standard W3C XML namespace URIs in dom_translator.js only.
            for match in url_re.findall(code):
                self.assertIn(
                    "www.w3.org",
                    match,
                    f"Unexpected hardcoded remote URL {match!r} in {path.name}",
                )

        # DocumentOnLoadCompletedInPrimaryMainFrame & OnLanguageSampleExtracted
        # must NEVER invoke download_callback_!
        on_load_idx = cc_text.index(
            "TranslateTabHelper::DocumentOnLoadCompletedInPrimaryMainFrame"
        )
        on_req_idx = cc_text.index("TranslateTabHelper::RequestTranslate(")
        page_load_section = cc_text[on_load_idx:on_req_idx]
        self.assertNotIn("download_callback_", page_load_section)
        self.assertNotIn("StartNextExplicitModelDownload", page_load_section)

        # Explicit request path MUST check both bar_state_.RequestTranslate and CheckDownloadGate.
        req_section = cc_text[on_req_idx:]
        self.assertIn(
            "bar_state_.RequestTranslate(trigger, user_gesture_confirmed)", req_section
        )
        self.assertIn("CheckDownloadGate(", req_section)

        # OnDomApplied must fail cleanly (never report kTranslated) on JS failure / non-dict.
        on_applied_idx = cc_text.index("TranslateTabHelper::OnDomApplied(")
        on_applied_end = cc_text.index("TranslateTabHelper::ChangeTargetLanguage(")
        on_applied_section = cc_text[on_applied_idx:on_applied_end]
        self.assertIn("if (!dict)", on_applied_section)
        self.assertIn(
            "bar_state_.OnTranslationFailed(TranslateBarError::kTranslationFailed);",
            on_applied_section,
        )

        # Never-translate toggles must only cancel an in-flight job when the active page
        # was actually suppressed (prev_phase != kHidden -> phase == kHidden).
        never_idx = cc_text.index("TranslateTabHelper::SetNeverTranslateLanguage(")
        never_section = cc_text[never_idx:]
        self.assertGreaterEqual(never_section.count("suppressed_active"), 4)

    def test_zero_em_dashes_and_connections_json_transparency(self) -> None:
        for path in TRANSLATE_DIR.iterdir():
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", text, f"em dash found in {path.name}")
                self.assertNotIn(
                    "&mdash;", text.lower(), f"&mdash; found in {path.name}"
                )
                self.assertNotIn("&#8212;", text, f"&#8212; found in {path.name}")

        # Verify transparent opt-in connections.json entry and synced header.
        self.assertEqual(check_connections.check(CORE), [])
        conn_data = json.loads(
            (PROTECTION_DIR / "connections.json").read_text(encoding="utf-8")
        )
        auto_ids = {e["id"] for e in conn_data["connections"]}
        self.assertNotIn("translate_models", auto_ids)
        user_entry = next(
            e for e in conn_data["user_connections"] if e["id"] == "translate_models"
        )
        self.assertIn("Only when you press Translate", user_entry["why"])
        self.assertIn("SHA-256", user_entry["why"])
        self.assertNotIn("\u2014", user_entry["why"])
        for expected_code in (
            "components/boring/translate/model_store.cc",
            "components/boring/translate/model_store.h",
            "components/boring/translate/translate_tab_helper.cc",
            "components/boring/translate/translate_tab_helper.h",
        ):
            self.assertIn(expected_code, user_entry["code"])


class TranslateBridgeNodeTest(unittest.TestCase):
    def test_node_bergamot_bridge_and_dom_translator_suites(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        for script in (BERGAMOT_BRIDGE_TEST_JS, DOM_TRANSLATOR_TEST_JS):
            with self.subTest(script=script.name):
                self.assertTrue(script.is_file())
                done = subprocess.run(
                    [node, "--test", str(script)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=60,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"node --test {script.name} failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
