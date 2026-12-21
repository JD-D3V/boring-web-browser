#!/usr/bin/env python3
"""Offline tests for Phase 3 Private On-Device Page Translation foundation.

Compiles and runs the real production C++ translation modules:
  - components/boring/translate/language_detector.cc
  - components/boring/translate/model_registry.cc
  - components/boring/translate/model_store.cc

And runs Node.js unit tests on:
  - components/boring/translate/test_dom_translator.js

Covers:
  - Offline detection accuracy across all 20 top web languages
  - <html lang> hint honoring when consistent and rejection when contradictory
  - Low-confidence abstention on empty/short/numeric/URL/gibberish inputs
  - ShouldOfferTranslate allow/deny rules (UI lang, never-langs, never-sites)
  - Direct pair and 2-hop English pivot translation planning
  - Mandatory SHA-256 checksum verification and tamper rejection (install & disk)
  - Strict path-traversal rejection across manifest fields and file payloads
  - Atomic temp-file install hygiene and persistence across store reloads
  - Configurable LRU disk budget eviction
  - Explicit-user-request-only download gate (zero automatic network requests)
  - Isolated-world DOM extract -> apply -> lossless revert and idempotence

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_translate.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
TRANSLATE_DIR = CORE / "components" / "boring" / "translate"
LANG_DETECTOR_CC = TRANSLATE_DIR / "language_detector.cc"
MODEL_REGISTRY_CC = TRANSLATE_DIR / "model_registry.cc"
MODEL_STORE_CC = TRANSLATE_DIR / "model_store.cc"
DOM_TRANSLATOR_JS = TRANSLATE_DIR / "dom_translator.js"
DOM_TRANSLATOR_TEST_JS = TRANSLATE_DIR / "test_dom_translator.js"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402

TOP_20_LANGUAGES = (
    "en",
    "es",
    "fr",
    "de",
    "pt",
    "it",
    "nl",
    "pl",
    "ru",
    "uk",
    "tr",
    "ar",
    "hi",
    "ja",
    "ko",
    "zh",
    "vi",
    "id",
    "sv",
    "cs",
)

# Realistic multi-clause web text samples covering all 20 target languages.
LANGUAGE_SAMPLES: dict[str, str] = {
    "en": (
        "Private on-device translation keeps every page you read inside your "
        "browser without sending text to external cloud servers."
    ),
    "es": (
        "La traduccion privada en el dispositivo mantiene cada pagina que lees "
        "dentro del navegador sin enviar datos a servidores externos."
    ),
    "fr": (
        "La traduction privee sur votre appareil garde chaque page que vous "
        "lisez dans le navigateur sans envoyer vos donnees vers un serveur."
    ),
    "de": (
        "Die private Uebersetzung direkt auf dem Geraet verarbeitet jede Seite "
        "im Browser, ohne dass Texte ueber fremde Server geschickt werden."
    ),
    "pt": (
        "A traducao privada no dispositivo mantem todas as paginas que voce "
        "le dentro do navegador sem enviar informacoes para servidores."
    ),
    "it": (
        "La traduzione privata sul dispositivo mantiene ogni pagina che leggi "
        "nel browser senza inviare contenuti a server esterni."
    ),
    "nl": (
        "Prive vertalen op het apparaat houdt elke pagina die je leest in de "
        "browser zonder dat er tekst naar een externe server wordt gestuurd."
    ),
    "pl": (
        "Prywatne tlumaczenie na urzadzeniu utrzymuje kazda strone, ktora "
        "czytasz w przegladarce, bez wysylania danych na zewnetrzne serwery."
    ),
    "ru": (
        "Приватный перевод прямо на устройстве обрабатывает каждую страницу "
        "внутри браузера и никогда не отправляет текст на внешние серверы."
    ),
    "uk": (
        "Приватний переклад безпосередньо на пристрої обробляє кожну сторінку "
        "всередині браузера та не надсилає ваші дані на зовнішні сервери."
    ),
    "tr": (
        "Cihaz uzerinde gizli ceviri, okudugunuz her sayfayi tarayici icinde "
        "isleyerek verilerinizi dis sunuculara hic gondermeden cevirir."
    ),
    "ar": (
        "الترجمة الخاصة على الجهاز تحافظ على كل صفحة تقرأها داخل المتصفح "
        "دون إرسال أي بيانات أو نصوص إلى خوادم خارجية."
    ),
    "hi": (
        "डिवाइस पर निजी अनुवाद आपके द्वारा पढ़े जाने वाले हर वेब पेज को "
        "ब्राउज़र के भीतर ही सुरक्षित रखता है और बाहर कोई डेटा नहीं भेजता।"
    ),
    "ja": (
        "オンデバイスのプライベート翻訳機能は、閲覧しているページの内容を"
        "外部サーバーへ送信せずにブラウザ内で安全に翻訳します。"
    ),
    "ko": (
        "기기 내 비공개 번역 기능은 사용자가 읽는 모든 웹 페이지를 외부 서버로 "
        "전송하지 않고 브라우저 안에서 안전하게 번역합니다."
    ),
    "zh": (
        "本地隐私翻译功能完全在您的浏览器中运行，无需将任何网页内容发送"
        "到远程服务器，从而保护您的浏览隐私与数据安全。"
    ),
    "vi": (
        "Tinh nang dich rieng tu tren thiet bi giu moi trang web ban doc "
        "trong trinh duyet ma khong gui du lieu len may chu ben ngoai."
    ),
    "id": (
        "Terjemahan pribadi di perangkat menjaga setiap halaman yang Anda baca "
        "tetap berada di dalam peramban tanpa mengirim data ke server luar."
    ),
    "sv": (
        "Privat oversattning direkt pa enheten haller varje sida som du laser "
        "i webblasaren utan att skicka text till externa servrar."
    ),
    "cs": (
        "Soukromy preklad primo v zarizeni zpracovava kazdou stranku, kterou "
        "ctete v prohlizeci, aniž by odesilal data na externi servery."
    ),
}

# Accented / native orthography variants to verify Unicode trigram & diacritic paths.
DIACRITIC_SAMPLES: dict[str, str] = {
    "es": "¿Cómo funciona esta página? También protege todos los años de historia.",
    "fr": "L'été dernier, nous avons vérifié où étaient stockées ces données très sûres.",
    "de": "Für größere Sicherheit prüfen wir die Straße und überarbeiten alle Entwürfe.",
    "pt": "Não há razão para enviar informações confidenciais através de conexões públicas.",
    "it": "Perché è più sicuro? Questa città offre molte opportunità ogni giorno.",
    "pl": "Można włączyć tłumaczenie stron, które zawierają polskie znaki i źródła.",
    "tr": "Büyük ölçüde güvenli çeviri için çağdaş yöntemler geliştiriliyor.",
    "vi": "Người dùng có thể dịch các trang web tiếng Việt mà không cần kết nối mạng.",
    "sv": "Våra användare får hjälp på svenska och kan läsa överallt på nätet.",
    "cs": "Příliš žluťoučký kůň úpěl ďábelské ódy a také řešil běžné otázky.",
}


def to_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return raw.hex() if raw else "-"


def from_hex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_temp_dir() -> tempfile.TemporaryDirectory[str]:
    base = r"E:\tmp" if os.path.isdir(r"E:\tmp") else None
    return tempfile.TemporaryDirectory(prefix="boring-translate-test-", dir=base)


def build_manifest(
    from_lang: str,
    to_lang: str,
    files: dict[str, bytes],
    *,
    version: str = "1.0.0",
    download_url: str = "https://models.example.org/bergamot/pair.tar",
) -> dict:
    return {
        "pair_id": f"{from_lang}-{to_lang}",
        "from_lang": from_lang,
        "to_lang": to_lang,
        "version": version,
        "engine": "bergamot-opus-mt",
        "download_url": download_url,
        "files": [
            {
                "relative_path": rel,
                "sha256_hex": sha256_hex(payload),
                "size_bytes": len(payload),
                "role": "vocab" if rel.endswith(".spm") else "model",
            }
            for rel, payload in files.items()
        ],
    }


class TranslateStaticChecksTest(unittest.TestCase):
    def test_build_gn_and_source_hygiene(self) -> None:
        build_gn = (TRANSLATE_DIR / "BUILD.gn").read_text(encoding="utf-8")
        self.assertIn('source_set("translate")', build_gn)
        for name in (
            "language_detector.cc",
            "language_detector.h",
            "model_registry.cc",
            "model_registry.h",
            "model_store.cc",
            "model_store.h",
        ):
            self.assertIn(f'"{name}"', build_gn)
            self.assertTrue((TRANSLATE_DIR / name).is_file(), name)

        # No em dashes anywhere in boring-core/components/boring/translate/.
        for path in TRANSLATE_DIR.iterdir():
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", text, f"em dash found in {path.name}")
                self.assertNotIn("&mdash;", text, f"&mdash; found in {path.name}")


class TranslateProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "translate_probe",
            [
                TESTS / "translate_probe.cc",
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

    def detect(self, text: str, html_lang: str = "") -> tuple[str, float, bool, bool]:
        (line,) = self.ask(f"DETECT {to_hex(html_lang)} {to_hex(text)}")
        status, lang, conf_s, rel_s, hint_s = line.split(" ")
        self.assertEqual(status, "OK", line)
        return (
            "" if lang == "-" else lang,
            float(conf_s),
            rel_s == "1",
            hint_s == "1",
        )

    def should_offer(
        self,
        lang: str,
        conf: float,
        reliable: bool,
        ui_lang: str,
        *,
        host: str = "https://news.example.org/article",
        never_langs: list[str] | None = None,
        never_sites: list[str] | None = None,
    ) -> bool:
        nl = ",".join(never_langs or [])
        ns = ",".join(never_sites or [])
        (line,) = self.ask(
            f"OFFER {to_hex(lang)} {conf:.6f} {int(reliable)} "
            f"{to_hex(ui_lang)} {to_hex(host)} {to_hex(nl)} {to_hex(ns)}"
        )
        status, flag = line.split(" ")
        self.assertEqual(status, "OK", line)
        return flag == "1"

    def test_supported_languages_cover_top_20(self) -> None:
        (line,) = self.ask("SUPPORTED")
        status, csv = line.split(" ", 1)
        self.assertEqual(status, "OK")
        self.assertEqual(tuple(csv.split(",")), TOP_20_LANGUAGES)

    def test_detects_all_20_languages_offline(self) -> None:
        for expected_lang, sample in LANGUAGE_SAMPLES.items():
            lang, conf, reliable, used_hint = self.detect(sample)
            self.assertEqual(
                lang,
                expected_lang,
                f"Expected {expected_lang}, got {lang!r} (conf={conf:.3f}) on: {sample}",
            )
            self.assertTrue(reliable, f"{expected_lang} should be reliable")
            self.assertGreaterEqual(
                conf, 0.60, f"{expected_lang} confidence too low: {conf}"
            )
            self.assertFalse(used_hint)

    def test_detects_diacritic_orthography_variants(self) -> None:
        for expected_lang, sample in DIACRITIC_SAMPLES.items():
            lang, conf, reliable, _ = self.detect(sample)
            self.assertEqual(
                lang,
                expected_lang,
                f"Diacritic sample failed for {expected_lang}: got {lang!r} ({conf:.3f})",
            )
            self.assertTrue(reliable)

    def test_honors_consistent_html_lang_and_ignores_contradictory_hint(self) -> None:
        # Consistent hint (with BCP-47 region subtag) boosts confidence & sets used_hint.
        lang_no_hint, conf_no_hint, rel0, used0 = self.detect(LANGUAGE_SAMPLES["fr"])
        lang_hint, conf_hint, rel1, used1 = self.detect(
            LANGUAGE_SAMPLES["fr"], html_lang="fr-CA"
        )
        self.assertEqual(lang_no_hint, "fr")
        self.assertEqual(lang_hint, "fr")
        self.assertTrue(rel0 and rel1)
        self.assertFalse(used0)
        self.assertTrue(used1)
        self.assertGreaterEqual(conf_hint, conf_no_hint)

        # Pure-Han Japanese headline honors consistent lang="ja".
        lang_ja, conf_ja, rel_ja, used_ja = self.detect(
            "東京国際空港出発便情報案内", html_lang="ja-JP"
        )
        self.assertEqual(lang_ja, "ja")
        self.assertTrue(rel_ja and used_ja)
        self.assertGreaterEqual(conf_ja, 0.70)

        # Contradictory script hint (ja on English) MUST be ignored.
        lang_en, _, rel_en, used_en = self.detect(
            LANGUAGE_SAMPLES["en"], html_lang="ja"
        )
        self.assertEqual(lang_en, "en")
        self.assertTrue(rel_en)
        self.assertFalse(used_en)

        # Contradictory Latin hint (de on Spanish) MUST be ignored.
        lang_es, _, rel_es, used_es = self.detect(
            LANGUAGE_SAMPLES["es"], html_lang="de-DE"
        )
        self.assertEqual(lang_es, "es")
        self.assertTrue(rel_es)
        self.assertFalse(used_es)

    def test_low_confidence_abstention(self) -> None:
        abstention_inputs = [
            "",
            "    \n\t   ",
            "1234567890 987654321",
            "https://example.org/docs/v2/index.html user@example.org",
            "ok",
            "xqzwv kjfpb mnlrt qzxcv bnmkl zxwqp vfjkr",
            "Ελληνικά κείμενα για δοκιμή ανίχνευσης γλώσσας",  # Unsupported Greek
        ]
        for sample in abstention_inputs:
            lang, conf, reliable, used_hint = self.detect(sample, html_lang="en")
            self.assertEqual(
                lang, "", f"Should abstain on {sample!r}, got {lang!r} ({conf:.3f})"
            )
            self.assertFalse(reliable, f"Should not be reliable on {sample!r}")
            self.assertFalse(used_hint)
            self.assertLess(conf, 0.55)

    def test_should_offer_translate_allow_and_deny_rules(self) -> None:
        # Valid foreign language web page -> offer!
        self.assertTrue(self.should_offer("fr", 0.90, True, "en-US"))

        # Same language (including region normalization) -> deny.
        self.assertFalse(self.should_offer("en", 0.95, True, "en-US"))
        self.assertFalse(self.should_offer("pt-BR", 0.92, True, "pt-PT"))

        # Low confidence or unreliable -> deny.
        self.assertFalse(self.should_offer("fr", 0.45, True, "en"))
        self.assertFalse(self.should_offer("fr", 0.90, False, "en"))
        self.assertFalse(self.should_offer("", 0.90, True, "en"))

        # Never-translate language rule (case & region normalized) -> deny.
        self.assertFalse(
            self.should_offer("fr", 0.92, True, "en", never_langs=["de", "FR-fr"])
        )
        self.assertTrue(
            self.should_offer("es", 0.92, True, "en", never_langs=["de", "fr"])
        )

        # Never-translate site rule: exact match & subdomain boundary match.
        self.assertFalse(
            self.should_offer(
                "fr",
                0.92,
                True,
                "en",
                host="https://example.org/page",
                never_sites=["example.org"],
            )
        )
        self.assertFalse(
            self.should_offer(
                "fr",
                0.92,
                True,
                "en",
                host="https://sub.news.example.org:8443/a",
                never_sites=["example.org"],
            )
        )
        # Must NOT match partial suffix lookalike!
        self.assertTrue(
            self.should_offer(
                "fr",
                0.92,
                True,
                "en",
                host="https://notexample.org/page",
                never_sites=["example.org"],
            )
        )

        # Non-web browser schemes must never trigger offer.
        for internal in (
            "chrome://settings",
            "boring://protection",
            "about:blank",
            "file:///C:/Users/test/doc.html",
            "data:text/html,bonjour",
            "javascript:void(0)",
        ):
            self.assertFalse(
                self.should_offer("fr", 0.95, True, "en", host=internal),
                f"Should deny internal URL {internal}",
            )

    def test_sha256_matches_python_hashlib(self) -> None:
        vectors = [
            b"",
            b"abc",
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            bytes(range(256)) * 5,
        ]
        for payload in vectors:
            (line,) = self.ask(f"SHA256 {to_hex(payload)}")
            status, digest = line.split(" ")
            self.assertEqual(status, "OK")
            self.assertEqual(digest, sha256_hex(payload))

    def test_direct_and_two_hop_english_pivot_planning(self) -> None:
        m_es_en = build_manifest("es", "en", {"model.bin": b"es-en-weights"})
        m_ja_en = build_manifest("ja", "en", {"model.bin": b"ja-en-weights"})
        m_en_de = build_manifest("en", "de", {"model.bin": b"en-de-weights"})
        m_en_fr = build_manifest("en", "fr", {"model.bin": b"en-fr-weights"})
        m_es_pt = build_manifest("es", "pt", {"model.bin": b"es-pt-direct"})
        m_en_pt = build_manifest("en", "pt", {"model.bin": b"en-pt-weights"})

        catalog = json.dumps(
            {
                "schema_version": 1,
                "models": [m_es_en, m_ja_en, m_en_de, m_en_fr, m_es_pt, m_en_pt],
            }
        )
        cat_hex = to_hex(catalog)

        # Direct es->en (with BCP-47 region tags).
        lines = self.ask(
            f"PLAN {cat_hex} {to_hex('es-MX')} {to_hex('en-US')}",
            # 2-hop English pivot ja->de via ja-en + en-de.
            f"PLAN {cat_hex} {to_hex('ja')} {to_hex('de')}",
            # Direct es->pt preferred over 2-hop es->en->pt when both exist!
            f"PLAN {cat_hex} {to_hex('es')} {to_hex('pt')}",
            # Same language rejected.
            f"PLAN {cat_hex} {to_hex('de-AT')} {to_hex('de-DE')}",
            # Missing reverse hop de->ja unsupported.
            f"PLAN {cat_hex} {to_hex('de')} {to_hex('ja')}",
        )
        self.assertEqual(lines[0], "OK direct - es-en")
        self.assertEqual(lines[1], "OK pivot_en en ja-en,en-de")
        self.assertEqual(lines[2], "OK direct - es-pt")
        self.assertEqual(lines[3], "OK same_language - -")
        self.assertEqual(lines[4], "OK unsupported_pair - -")

    def test_store_dir_convention(self) -> None:
        (line,) = self.ask(f"STORE_DIR {to_hex(r'C:\Users\demo\Profile 1')}")
        status, path_hex = line.split(" ")
        self.assertEqual(status, "OK")
        self.assertEqual(
            from_hex(path_hex).decode("utf-8"),
            r"C:\Users\demo\Profile 1\boring_translate_models",
        )

    def test_sha256_tamper_rejection_on_install_and_post_install(self) -> None:
        with make_temp_dir() as tmp:
            store_root = os.path.join(tmp, "boring_translate_models")
            good_model = b"bergamot-intgemm-es-en-v1-payload-bytes"
            good_vocab = b"sentencepiece-vocab-es-en"
            manifest = build_manifest(
                "es",
                "en",
                {"model.bin": good_model, "vocab.spm": good_vocab},
            )
            tampered_model = bytearray(good_model)
            tampered_model[5] ^= 0x01  # Single-bit flip!

            lines = self.ask(
                f"STORE_OPEN {to_hex(store_root)} 1048576",
                # Tampered install MUST fail checksum_mismatch.
                (
                    f"STORE_INSTALL {to_hex(json.dumps(manifest))} 1000 2 "
                    f"{to_hex('model.bin')} {to_hex(bytes(tampered_model))} "
                    f"{to_hex('vocab.spm')} {to_hex(good_vocab)}"
                ),
                # Size mismatch MUST fail size_mismatch.
                (
                    f"STORE_INSTALL {to_hex(json.dumps(manifest))} 1001 2 "
                    f"{to_hex('model.bin')} {to_hex(good_model + b'X')} "
                    f"{to_hex('vocab.spm')} {to_hex(good_vocab)}"
                ),
                # Clean install MUST succeed.
                (
                    f"STORE_INSTALL {to_hex(json.dumps(manifest))} 1002 2 "
                    f"{to_hex('model.bin')} {to_hex(good_model)} "
                    f"{to_hex('vocab.spm')} {to_hex(good_vocab)}"
                ),
                f"STORE_VERIFY {to_hex('es-en')}",
            )
            self.assertEqual(lines[0], "OK ok 0 0")
            self.assertEqual(lines[1], "OK checksum_mismatch - 0")
            self.assertEqual(lines[2], "OK size_mismatch - 0")
            expected_bytes = len(good_model) + len(good_vocab)
            self.assertEqual(lines[3], f"OK ok - {expected_bytes}")
            self.assertEqual(lines[4], "OK ok")

            # Verify zero leftover .tmp. files after atomic install.
            leftovers = [
                p.name for p in Path(store_root).rglob("*") if ".tmp." in p.name
            ]
            self.assertEqual(leftovers, [])

            # Tamper with file on disk after install -> VerifyInstalledModel detects it!
            on_disk_model = Path(store_root) / "es-en" / "model.bin"
            self.assertTrue(on_disk_model.is_file())
            corrupted = bytearray(on_disk_model.read_bytes())
            corrupted[0] ^= 0xFF
            on_disk_model.write_bytes(bytes(corrupted))

            post_lines = self.ask(
                f"STORE_OPEN {to_hex(store_root)} 1048576",
                f"STORE_VERIFY {to_hex('es-en')}",
            )
            self.assertEqual(post_lines[0], f"OK ok 1 {expected_bytes}")
            self.assertEqual(post_lines[1], "OK checksum_mismatch")

    def test_path_traversal_rejection(self) -> None:
        with make_temp_dir() as tmp:
            store_root = os.path.join(tmp, "boring_translate_models")
            payload = b"malicious-payload"
            digest = sha256_hex(payload)

            bad_rel_paths = [
                "../escape.bin",
                "sub/../../escape.bin",
                "/abs/path.bin",
                r"C:\Windows\evil.bin",
                r"sub\backslash.bin",
                ".hidden.bin",
                "..",
                "CON.bin",
                "trailing.",
            ]
            cmds = [f"STORE_OPEN {to_hex(store_root)} 1048576"]
            for bad_rel in bad_rel_paths:
                cmds.append(
                    f"STORE_INSTALL_RAW {to_hex('es-en')} {to_hex('es')} "
                    f"{to_hex('en')} {to_hex('1.0.0')} {to_hex('https://models.example.org/a')} "
                    f"{to_hex(bad_rel)} {to_hex(digest)} {len(payload)} 1000 "
                    f"{to_hex(bad_rel)} {to_hex(payload)}"
                )
            # Also reject traversal in pair_id and version, and mismatched payload path!
            cmds.append(
                f"STORE_INSTALL_RAW {to_hex('../en')} {to_hex('..')} "
                f"{to_hex('en')} {to_hex('1.0.0')} {to_hex('https://models.example.org/a')} "
                f"{to_hex('model.bin')} {to_hex(digest)} {len(payload)} 1000 "
                f"{to_hex('model.bin')} {to_hex(payload)}"
            )
            cmds.append(
                f"STORE_INSTALL_RAW {to_hex('es-en')} {to_hex('es')} "
                f"{to_hex('en')} {to_hex('1..2')} {to_hex('https://models.example.org/a')} "
                f"{to_hex('model.bin')} {to_hex(digest)} {len(payload)} 1000 "
                f"{to_hex('model.bin')} {to_hex(payload)}"
            )
            cmds.append(
                f"STORE_INSTALL_RAW {to_hex('es-en')} {to_hex('es')} "
                f"{to_hex('en')} {to_hex('1.0.0')} {to_hex('https://models.example.org/a')} "
                f"{to_hex('model.bin')} {to_hex(digest)} {len(payload)} 1000 "
                f"{to_hex('../escape.bin')} {to_hex(payload)}"
            )

            lines = self.ask(*cmds)
            self.assertEqual(lines[0], "OK ok 0 0")
            for idx, line in enumerate(lines[1:], start=1):
                self.assertEqual(
                    line, "OK path_traversal - 0", f"Case #{idx} did not reject: {line}"
                )

            # Confirm nothing escaped into parent temp directory!
            self.assertFalse((Path(tmp) / "escape.bin").exists())
            self.assertFalse(Path(store_root).exists())

    def test_lru_disk_budget_eviction_and_persistence(self) -> None:
        with make_temp_dir() as tmp:
            store_root = os.path.join(tmp, "boring_translate_models")
            # Each model is 100 bytes; cap budget at 250 bytes -> holds at most 2.
            data_es = b"A" * 100
            data_fr = b"B" * 100
            data_de = b"C" * 100
            data_ja = b"D" * 100
            data_huge = b"Z" * 300

            m_es = build_manifest("es", "en", {"model.bin": data_es})
            m_fr = build_manifest("fr", "en", {"model.bin": data_fr})
            m_de = build_manifest("de", "en", {"model.bin": data_de})
            m_ja = build_manifest("ja", "en", {"model.bin": data_ja})
            m_huge = build_manifest("ko", "en", {"model.bin": data_huge})

            lines = self.ask(
                f"STORE_OPEN {to_hex(store_root)} 250",
                # Install es-en at t=100, fr-en at t=200 (total 200 <= 250).
                f"STORE_INSTALL {to_hex(json.dumps(m_es))} 100 1 {to_hex('model.bin')} {to_hex(data_es)}",
                f"STORE_INSTALL {to_hex(json.dumps(m_fr))} 200 1 {to_hex('model.bin')} {to_hex(data_fr)}",
                # Touch es-en at t=300 so fr-en becomes the LRU victim!
                f"STORE_TOUCH {to_hex('es-en')} 300",
                # Install de-en at t=400 -> MUST evict fr-en (not es-en!).
                f"STORE_INSTALL {to_hex(json.dumps(m_de))} 400 1 {to_hex('model.bin')} {to_hex(data_de)}",
                "STORE_LIST",
                # Oversized model (300 > 250) MUST be rejected WITHOUT evicting existing models!
                f"STORE_INSTALL {to_hex(json.dumps(m_huge))} 450 1 {to_hex('model.bin')} {to_hex(data_huge)}",
                # Install ja-en at t=500 -> evicts es-en (t=300 < de-en t=400).
                f"STORE_INSTALL {to_hex(json.dumps(m_ja))} 500 1 {to_hex('model.bin')} {to_hex(data_ja)}",
                "STORE_LIST",
            )
            self.assertEqual(lines[0], "OK ok 0 0")
            self.assertEqual(lines[1], "OK ok - 100")
            self.assertEqual(lines[2], "OK ok - 200")
            self.assertEqual(lines[3], "OK ok")
            self.assertEqual(lines[4], "OK ok fr-en 200")
            self.assertIn("es-en:300:", lines[5])
            self.assertIn("de-en:400:", lines[5])
            self.assertNotIn("fr-en", lines[5])
            self.assertEqual(lines[6], "OK exceeds_disk_budget - 200")
            self.assertEqual(lines[7], "OK ok es-en 200")
            self.assertIn("de-en:400:", lines[8])
            self.assertIn("ja-en:500:", lines[8])
            self.assertNotIn("es-en", lines[8])

            # Evicted pair directories MUST be removed from disk.
            self.assertFalse((Path(store_root) / "fr-en").exists())
            self.assertFalse((Path(store_root) / "es-en").exists())
            self.assertTrue((Path(store_root) / "de-en" / "model.bin").is_file())
            self.assertTrue((Path(store_root) / "ja-en" / "model.bin").is_file())

            # Fresh ModelStore reopening the same directory reloads exact state!
            catalog = json.dumps({"schema_version": 1, "models": [m_ja, m_de]})
            reopen_lines = self.ask(
                f"STORE_OPEN {to_hex(store_root)} 250",
                f"STORE_VERIFY {to_hex('de-en')}",
                f"STORE_VERIFY {to_hex('ja-en')}",
                f"STORE_MISSING {to_hex(catalog)} {to_hex('ja')} {to_hex('en')}",
                "STORE_EVICT 100",
                "STORE_LIST",
            )
            self.assertEqual(reopen_lines[0], "OK ok 2 200")
            self.assertEqual(reopen_lines[1], "OK ok")
            self.assertEqual(reopen_lines[2], "OK ok")
            self.assertEqual(reopen_lines[3], "OK direct -")
            self.assertEqual(reopen_lines[4], "OK de-en 100")
            self.assertIn("ja-en:500:", reopen_lines[5])

    def test_zero_auto_network_explicit_user_request_download_gate(self) -> None:
        with make_temp_dir() as tmp:
            store_root = os.path.join(tmp, "boring_translate_models")
            data = b"verified-es-en-model-bytes"
            manifest = build_manifest("es", "en", {"model.bin": data})
            m_hex = to_hex(json.dumps(manifest))

            # Manifest with insecure http:// URL must also never invoke fetch!
            insecure_manifest = build_manifest(
                "fr",
                "en",
                {"model.bin": data},
                download_url="http://insecure.example.org/fr-en.bin",
            )

            lines = self.ask(
                f"STORE_OPEN {to_hex(store_root)} 1048576",
                # 1. Trigger kNone -> blocked, 0 fetches.
                f"STORE_DOWNLOAD_GATE {m_hex} {to_hex('es-en')} none 0 1000 1 1 {to_hex('model.bin')} {to_hex(data)}",
                # 2. Automatic background trigger -> blocked even if gesture bit set!
                f"STORE_DOWNLOAD_GATE {m_hex} {to_hex('es-en')} automatic_background 1 1001 1 1 {to_hex('model.bin')} {to_hex(data)}",
                # 3. Page-load detection trigger -> blocked, 0 fetches!
                f"STORE_DOWNLOAD_GATE {m_hex} {to_hex('es-en')} page_load_detected 0 1002 1 1 {to_hex('model.bin')} {to_hex(data)}",
                # 4. Explicit trigger WITHOUT confirmed user gesture -> blocked, 0 fetches!
                f"STORE_DOWNLOAD_GATE {m_hex} {to_hex('es-en')} explicit_user_request 0 1003 1 1 {to_hex('model.bin')} {to_hex(data)}",
                # 5. Confused-deputy pair mismatch -> blocked, 0 fetches!
                f"STORE_DOWNLOAD_GATE {m_hex} {to_hex('de-en')} explicit_user_request 1 1004 1 1 {to_hex('model.bin')} {to_hex(data)}",
                # 6. Non-HTTPS download URL -> blocked, 0 fetches!
                f"STORE_DOWNLOAD_GATE {to_hex(json.dumps(insecure_manifest))} {to_hex('fr-en')} explicit_user_request 1 1005 1 1 {to_hex('model.bin')} {to_hex(data)}",
                # 7. Explicit user request + confirmed gesture -> ALLOWED, exactly 1 fetch!
                f"STORE_DOWNLOAD_GATE {m_hex} {to_hex('es-en')} explicit_user_request 1 1006 1 1 {to_hex('model.bin')} {to_hex(data)}",
                f"STORE_VERIFY {to_hex('es-en')}",
            )
            self.assertEqual(lines[0], "OK ok 0 0")
            self.assertEqual(
                lines[1], "OK download_requires_explicit_user_request 0 1 0 -"
            )
            self.assertEqual(
                lines[2], "OK download_requires_explicit_user_request 0 2 0 -"
            )
            self.assertEqual(
                lines[3], "OK download_requires_explicit_user_request 0 3 0 -"
            )
            self.assertEqual(
                lines[4], "OK download_requires_explicit_user_request 0 4 0 -"
            )
            self.assertEqual(lines[5], "OK invalid_manifest 0 5 0 -")
            # Insecure manifest fails manifest validation before fetch is ever called.
            self.assertTrue(lines[6].startswith("OK "), lines[6])
            self.assertEqual(lines[6].split(" ")[2], "0", f"Fetch called: {lines[6]}")
            self.assertEqual(
                lines[6].split(" ")[4], "0", f"Net count nonzero: {lines[6]}"
            )
            # Explicit user request + confirmed gesture succeeds with 1 fetch.
            self.assertEqual(lines[7], "OK ok 1 6 1 -")
            self.assertEqual(lines[8], "OK ok")

    def test_manifest_schema_validation_and_pivot_missing_hops(self) -> None:
        good_data = b"weights-payload"
        good_sha = sha256_hex(good_data)
        valid_manifest = build_manifest("ja", "en", {"model.bin": good_data})
        en_de_manifest = build_manifest("en", "de", {"model.bin": good_data})

        bad_cases = [
            (
                "missing_checksum",
                {
                    **valid_manifest,
                    "files": [
                        {
                            "relative_path": "model.bin",
                            "sha256_hex": "",
                            "size_bytes": 15,
                        }
                    ],
                },
                "invalid_checksum",
            ),
            (
                "short_checksum",
                {
                    **valid_manifest,
                    "files": [
                        {
                            "relative_path": "model.bin",
                            "sha256_hex": good_sha[:-1],
                            "size_bytes": 15,
                        }
                    ],
                },
                "invalid_checksum",
            ),
            (
                "duplicate_case_insensitive_path",
                {
                    **valid_manifest,
                    "files": [
                        {
                            "relative_path": "Model.bin",
                            "sha256_hex": good_sha,
                            "size_bytes": 15,
                        },
                        {
                            "relative_path": "model.bin",
                            "sha256_hex": good_sha,
                            "size_bytes": 15,
                        },
                    ],
                },
                "duplicate_file_path",
            ),
            (
                "same_language_pair",
                {
                    **valid_manifest,
                    "pair_id": "en-en",
                    "from_lang": "en",
                    "to_lang": "en",
                },
                "invalid_language_pair",
            ),
            (
                "zero_size_file",
                {
                    **valid_manifest,
                    "files": [
                        {
                            "relative_path": "model.bin",
                            "sha256_hex": good_sha,
                            "size_bytes": 0,
                        }
                    ],
                },
                "invalid_file_size",
            ),
            (
                "http_download_url",
                {**valid_manifest, "download_url": "http://example.org/model.bin"},
                "invalid_download_url",
            ),
            (
                "empty_files",
                {**valid_manifest, "files": []},
                "empty_files",
            ),
        ]
        cmds = [
            f"VALIDATE_MANIFEST {to_hex(json.dumps(obj))}" for _, obj, _ in bad_cases
        ]
        lines = self.ask(*cmds)
        for (label, _, expected_err), line in zip(bad_cases, lines, strict=True):
            self.assertEqual(line, f"OK {expected_err} -", f"Case {label}: {line}")

        # Verify 2-hop English pivot missing-hops tracking and atomic version upgrade.
        with make_temp_dir() as tmp:
            store_root = os.path.join(tmp, "boring_translate_models")
            catalog = json.dumps(
                {"schema_version": 1, "models": [valid_manifest, en_de_manifest]}
            )
            v2_data = b"upgraded-weights-v2"
            v2_manifest = build_manifest(
                "ja", "en", {"model_v2.bin": v2_data}, version="2.0.0"
            )
            step_lines = self.ask(
                f"STORE_OPEN {to_hex(store_root)} 1048576",
                f"STORE_MISSING {to_hex(catalog)} {to_hex('ja')} {to_hex('de')}",
                f"STORE_INSTALL {to_hex(json.dumps(valid_manifest))} 100 1 {to_hex('model.bin')} {to_hex(good_data)}",
                f"STORE_MISSING {to_hex(catalog)} {to_hex('ja')} {to_hex('de')}",
                f"STORE_INSTALL {to_hex(json.dumps(en_de_manifest))} 101 1 {to_hex('model.bin')} {to_hex(good_data)}",
                f"STORE_MISSING {to_hex(catalog)} {to_hex('ja')} {to_hex('de')}",
                f"STORE_INSTALL {to_hex(json.dumps(v2_manifest))} 102 1 {to_hex('model_v2.bin')} {to_hex(v2_data)}",
                f"STORE_VERIFY {to_hex('ja-en')}",
            )
            self.assertEqual(step_lines[1], "OK pivot_en ja-en,en-de")
            self.assertEqual(step_lines[3], "OK pivot_en en-de")
            self.assertEqual(step_lines[5], "OK pivot_en -")
            self.assertEqual(step_lines[6], f"OK ok - {len(good_data) + len(v2_data)}")
            self.assertEqual(step_lines[7], "OK ok")
            # Old model.bin should have been cleaned up on v2 upgrade.
            self.assertFalse((Path(store_root) / "ja-en" / "model.bin").exists())
            self.assertTrue((Path(store_root) / "ja-en" / "model_v2.bin").is_file())


class DomTranslatorNodeTest(unittest.TestCase):
    def test_node_dom_translator_suite(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed here")
        self.assertTrue(DOM_TRANSLATOR_JS.is_file())
        self.assertTrue(DOM_TRANSLATOR_TEST_JS.is_file())
        done = subprocess.run(
            [node, "--test", str(DOM_TRANSLATOR_TEST_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode,
            0,
            f"node --test failed:\nSTDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
