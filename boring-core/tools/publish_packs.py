#!/usr/bin/env python3
"""Build, validate, and ECDSA P-256 sign Boring Browser opt-in language packs.

Produces a signed catalog (`packs.json` + `packs.json.sig`) for the separate
GitHub Release tag `packs`, keeping multi-megabyte on-device translation models
and Hunspell spellcheck dictionaries decoupled from the daily `lists` bundle.

The catalog uses `schema_version: 1` and matches `ModelRegistry::LoadCatalogJson`
in `components/boring/translate/model_registry.cc`, while also describing:
  - `runtime`: pinned Bergamot WASM runtime artifacts
    (`bergamot-translator-worker.wasm` + `bergamot-translator-worker.js`)
  - `models`: curated Opus-MT / Bergamot language-pair packs
    (`es-en`, `fr-en`, `de-en`, `pt-en`, `it-en`, `nl-en`, `pl-en`, `ru-en`,
     `ja-en`, `zh-en` plus their reverse `en-*` pairs)
  - `spellcheck_packs`: curated Hunspell `.bdic` dictionary packs
    (`es-ES`, `fr-FR`, `de-DE`, `pt-BR`, `it-IT`, `nl-NL`, `pl-PL`, `uk-UA`)
    validated for `BDic` magic, header bounds, and v2 MD5 checksum before signing.

The signature envelope (`packs.json.sig`) uses the exact `ecdsa-p256-sha256`
format shared with `tools/publish_lists.py` and `components/boring/lists/`:

    {
      "alg": "ecdsa-p256-sha256",
      "key": "9ae7a55e96128e93",
      "sig": "<base64 DER ECDSA-P256-SHA256 over exact bytes of packs.json>"
    }

Usage:
  python publish_packs.py --assets-dir DIR --out DIR [--version N]
                          [--previous DIR] [--sign-key PEM | --unsigned]
  python publish_packs.py --sign-bundle DIR [--sign-key PEM]
  python publish_packs.py --verify-bundle DIR [--pub-der PATH | --spki-b64 B64]
  python publish_packs.py --write-header PATH [--catalog JSON]
  python publish_packs.py --gen-test-key [DIR]
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MANIFEST_NAME = "packs.json"
SIGNATURE_NAME = "packs.json.sig"

SCHEMA_VERSION = 1
SIGNATURE_ALG = "ecdsa-p256-sha256"
SIGNING_KEY_ENV = "BORING_LIST_SIGNING_KEY"

DEFAULT_PACKS_BASE_URL = (
    "https://github.com/JD-D3V/boring-web-browser/releases/download/packs/"
)
DEFAULT_TEST_KEY_DIR = r"E:\tmp\boring-packs-test-key"

# Built-in production ECDSA P-256 public key (matches list_updater.cc).
BUILTIN_KEY_ID = "9ae7a55e96128e93"
BUILTIN_SPKI_BASE64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExg3NJqnVcqheRyGhePcb7aIv/fX5VnrQ2nF"
    "wcYfBFfFgX0C9u8OcB14zTJfuCfGjVK6aDo7VlKvDB4U8LSunvQ=="
)

# DER OIDs inside SubjectPublicKeyInfo: id-ecPublicKey + prime256v1 (P-256).
OID_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
OID_PRIME256V1 = bytes.fromhex("2a8648ce3d030107")

# WebAssembly binary magic + version 1 header.
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"

# Hunspell BDICT binary dictionary constants (third_party/hunspell/google/bdict.h).
BDIC_MAGIC = b"BDic"
BDIC_HEADER_SIZE = 32  # 4 magic + 2 major + 2 minor + 4 aff + 4 dic + 16 MD5
BDIC_AFF_HEADER_SIZE = 16
BDIC_MAX_MAJOR_VERSION = 2

MAX_MODEL_FILE_BYTES = 256 * 1024 * 1024
MAX_BDIC_FILE_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_JSON_BYTES = 256 * 1024

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PAIR_ID_RE = re.compile(r"^[a-z]{2}-[a-z]{2}$")
LOCALE_RE = re.compile(r"^[a-z]{2}-[A-Z]{2}$")


class PackRefusedError(Exception):
    """Raised when a pack bundle fails validation or signing."""


@dataclasses.dataclass(frozen=True)
class CuratedPairSpec:
    from_lang: str
    to_lang: str
    version: str
    approx_model_bytes: int
    approx_vocab_bytes: int
    approx_lex_bytes: int

    @property
    def pair_id(self) -> str:
        return f"{self.from_lang}-{self.to_lang}"

    def file_names(self) -> tuple[tuple[str, str, int], ...]:
        pid = self.pair_id
        return (
            (f"translate-{pid}-model.bin", "model", self.approx_model_bytes),
            (f"translate-{pid}-vocab.spm", "vocab", self.approx_vocab_bytes),
            (f"translate-{pid}-lex.bin", "lex", self.approx_lex_bytes),
        )


@dataclasses.dataclass(frozen=True)
class CuratedSpellcheckSpec:
    locale: str
    lang_code: str
    display_name: str
    # Exact Chromium 159 filename from spellcheck::GetVersionedFileName().
    file_name: str
    version: str
    approx_size_bytes: int


# 10 curated core languages paired bidirectionally with English (20 pairs).
# With ModelRegistry's 2-hop English pivot, these cover 100+ language pairs.
CURATED_TRANSLATE_PAIRS: tuple[CuratedPairSpec, ...] = (
    CuratedPairSpec("es", "en", "1.0.0", 16_500_000, 820_000, 2_100_000),
    CuratedPairSpec("en", "es", "1.0.0", 16_600_000, 820_000, 2_150_000),
    CuratedPairSpec("fr", "en", "1.0.0", 16_400_000, 810_000, 2_050_000),
    CuratedPairSpec("en", "fr", "1.0.0", 16_500_000, 810_000, 2_100_000),
    CuratedPairSpec("de", "en", "1.0.0", 17_100_000, 840_000, 2_250_000),
    CuratedPairSpec("en", "de", "1.0.0", 17_200_000, 840_000, 2_300_000),
    CuratedPairSpec("pt", "en", "1.0.0", 16_200_000, 800_000, 1_950_000),
    CuratedPairSpec("en", "pt", "1.0.0", 16_300_000, 800_000, 2_000_000),
    CuratedPairSpec("it", "en", "1.0.0", 16_100_000, 790_000, 1_900_000),
    CuratedPairSpec("en", "it", "1.0.0", 16_200_000, 790_000, 1_950_000),
    CuratedPairSpec("nl", "en", "1.0.0", 15_900_000, 780_000, 1_850_000),
    CuratedPairSpec("en", "nl", "1.0.0", 16_000_000, 780_000, 1_900_000),
    CuratedPairSpec("pl", "en", "1.0.0", 16_800_000, 830_000, 2_200_000),
    CuratedPairSpec("en", "pl", "1.0.0", 16_900_000, 830_000, 2_250_000),
    CuratedPairSpec("ru", "en", "1.0.0", 17_400_000, 860_000, 2_400_000),
    CuratedPairSpec("en", "ru", "1.0.0", 17_500_000, 860_000, 2_450_000),
    CuratedPairSpec("ja", "en", "1.0.0", 18_200_000, 910_000, 2_600_000),
    CuratedPairSpec("en", "ja", "1.0.0", 18_300_000, 910_000, 2_650_000),
    CuratedPairSpec("zh", "en", "1.0.0", 18_000_000, 900_000, 2_550_000),
    CuratedPairSpec("en", "zh", "1.0.0", 18_100_000, 900_000, 2_600_000),
)

CURATED_RUNTIME_FILES: tuple[tuple[str, str, int], ...] = (
    ("bergamot-translator-worker.wasm", "wasm", 4_200_000),
    ("bergamot-translator-worker.js", "config", 145_000),
)

# Exact Chromium 159 versioned `.bdic` filenames from
# `components/spellcheck/common/spellcheck_common.cc:110-180`.
CURATED_SPELLCHECK_PACKS: tuple[CuratedSpellcheckSpec, ...] = (
    CuratedSpellcheckSpec("es-ES", "es", "Spanish", "es-ES-3-0.bdic", "3-0", 1_050_000),
    CuratedSpellcheckSpec("fr-FR", "fr", "French", "fr-FR-3-1.bdic", "3-1", 1_120_000),
    CuratedSpellcheckSpec("de-DE", "de", "German", "de-DE-3-1.bdic", "3-1", 2_450_000),
    CuratedSpellcheckSpec(
        "pt-BR", "pt", "Portuguese (Brazil)", "pt-BR-3-1.bdic", "3-1", 1_380_000
    ),
    CuratedSpellcheckSpec("it-IT", "it", "Italian", "it-IT-3-0.bdic", "3-0", 1_180_000),
    CuratedSpellcheckSpec("nl-NL", "nl", "Dutch", "nl-NL-3-1.bdic", "3-1", 1_750_000),
    CuratedSpellcheckSpec("pl-PL", "pl", "Polish", "pl-PL-3-0.bdic", "3-0", 3_100_000),
    CuratedSpellcheckSpec(
        "uk-UA", "uk", "Ukrainian", "uk-UA-5-0.bdic", "5-0", 2_250_000
    ),
)


def is_safe_asset_name(name: str) -> bool:
    if not name or not SAFE_ASSET_RE.fullmatch(name):
        return False
    return not (".." in name or name.startswith(".") or name.endswith("."))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return hasher.hexdigest(), total


def validate_bdic_bytes(data: bytes) -> tuple[bool, str]:
    """Validate Hunspell BDICT binary dictionary bytes identically to
    Chromium's `hunspell::BDict::Verify` (`third_party/hunspell/google/bdict.cc`).
    """
    if len(data) <= BDIC_HEADER_SIZE:
        return False, f"bdic too small ({len(data)} bytes, need > {BDIC_HEADER_SIZE})"
    if len(data) > MAX_BDIC_FILE_BYTES:
        return False, f"bdic exceeds {MAX_BDIC_FILE_BYTES} bytes ({len(data)})"
    if data[:4] != BDIC_MAGIC:
        return False, f"invalid BDic magic {data[:4]!r}"

    major_ver, _minor_ver, aff_offset, dic_offset = struct.unpack_from("<HHII", data, 4)
    if major_ver > BDIC_MAX_MAJOR_VERSION:
        return False, f"unsupported BDic major version {major_ver}"
    if aff_offset > len(data) or dic_offset > len(data):
        return False, (
            f"BDic offsets out of range (aff={aff_offset}, dic={dic_offset}, "
            f"len={len(data)})"
        )
    if aff_offset + BDIC_AFF_HEADER_SIZE > len(data):
        return False, "BDic truncated before AffHeader"

    (affix_group_offset,) = struct.unpack_from("<I", data, aff_offset)
    if affix_group_offset + 4 > len(data):
        return False, (
            f"BDic affix_group_offset out of range ({affix_group_offset} vs {len(data)})"
        )

    if major_ver >= 2:
        expected_md5 = data[16:32]
        actual_md5 = hashlib.md5(data[aff_offset:], usedforsecurity=False).digest()
        if actual_md5 != expected_md5:
            return False, "BDic v2 MD5 header checksum mismatch"

    return True, "ok"


def build_minimal_valid_bdic_for_test(word_tag: bytes = b"test") -> bytes:
    """Build a minimal structurally valid v2 BDic buffer for offline tests."""
    aff_offset = BDIC_HEADER_SIZE
    affix_group_offset = aff_offset + BDIC_AFF_HEADER_SIZE
    # AffHeader: 4 uint32 offsets (group, rule, rep, other)
    aff_payload = bytearray()
    aff_payload.extend(
        struct.pack(
            "<IIII",
            affix_group_offset,
            affix_group_offset + 4,
            affix_group_offset + 6,
            affix_group_offset + 8,
        )
    )
    # Minimal affix group / rule / rep / other null terminators + tag
    aff_payload.extend(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    aff_payload.extend(word_tag)
    aff_payload.extend(b"\x00\x00")
    dic_offset = aff_offset + len(aff_payload)
    dic_payload = b"\x00\x00\x00\x00"
    body = bytes(aff_payload) + dic_payload
    md5_digest = hashlib.md5(body, usedforsecurity=False).digest()
    header = (
        BDIC_MAGIC + struct.pack("<HHII", 2, 0, aff_offset, dic_offset) + md5_digest
    )
    return header + body


def validate_wasm_bytes(data: bytes) -> tuple[bool, str]:
    if len(data) < len(WASM_MAGIC):
        return False, f"wasm too small ({len(data)} bytes)"
    if data[: len(WASM_MAGIC)] != WASM_MAGIC:
        return False, f"invalid wasm magic header {data[:8]!r}"
    return True, "ok"


def openssl(args: list[str], stdin: bytes | None = None) -> bytes:
    """Runs openssl and returns stdout. Raises PackRefusedError on failure."""
    try:
        done = subprocess.run(
            ["openssl", *args],
            input=stdin,
            capture_output=True,
            check=True,
        )
    except FileNotFoundError as exc:
        raise PackRefusedError(
            "openssl is not on PATH, so packs.json cannot be signed or verified."
        ) from exc
    except subprocess.CalledProcessError as exc:
        msg = exc.stderr.decode("utf-8", "replace").strip()
        raise PackRefusedError(f"openssl {args[0]} failed: {msg}") from exc
    return done.stdout


def key_id_for(spki_der: bytes) -> str:
    """First 16 lowercase hex chars of SHA-256(SPKI DER), matching list_updater.cc."""
    return hashlib.sha256(spki_der).hexdigest()[:16]


def public_key_der(key_pem_path: str) -> bytes:
    spki = openssl(["pkey", "-in", key_pem_path, "-pubout", "-outform", "DER"])
    if OID_EC_PUBLIC_KEY not in spki or OID_PRIME256V1 not in spki:
        raise PackRefusedError("the signing key is not an ECDSA P-256 key")
    return spki


def sign_manifest(manifest_path: str, key_pem_path: str, work: str) -> dict[str, str]:
    """Sign exact bytes of `packs.json` with ECDSA P-256 SHA-256 and self-verify."""
    spki = public_key_der(key_pem_path)
    signature = openssl(["dgst", "-sha256", "-sign", key_pem_path, manifest_path])

    pub_pem = os.path.join(work, "signer-pub.pem")
    sig_der = os.path.join(work, "packs.sig.der")
    with open(pub_pem, "wb") as f:
        f.write(openssl(["pkey", "-in", key_pem_path, "-pubout"]))
    with open(sig_der, "wb") as f:
        f.write(signature)
    openssl(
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

    return {
        "alg": SIGNATURE_ALG,
        "key": key_id_for(spki),
        "sig": base64.b64encode(signature).decode("ascii"),
    }


def verify_signature_envelope(
    manifest_path: str,
    sig_dict: dict[str, Any],
    spki_der: bytes,
    work: str,
) -> None:
    """Verify `packs.json.sig` envelope against an ECDSA P-256 SPKI DER key."""
    if not isinstance(sig_dict, dict):
        raise PackRefusedError("signature file is not a JSON object")
    alg = sig_dict.get("alg")
    key_id = sig_dict.get("key")
    sig_b64 = sig_dict.get("sig")
    if alg != SIGNATURE_ALG:
        raise PackRefusedError(f"unsupported signature algorithm {alg!r}")
    if OID_EC_PUBLIC_KEY not in spki_der or OID_PRIME256V1 not in spki_der:
        raise PackRefusedError("verification key is not ECDSA P-256")
    expected_kid = key_id_for(spki_der)
    if key_id != expected_kid:
        raise PackRefusedError(
            f"signature key id {key_id!r} does not match expected {expected_kid!r}"
        )
    if not isinstance(sig_b64, str) or not sig_b64:
        raise PackRefusedError("signature file missing base64 'sig'")
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except ValueError as exc:
        raise PackRefusedError(f"invalid base64 in signature: {exc}") from exc

    spki_path = os.path.join(work, "verify-pub.der")
    pub_pem_path = os.path.join(work, "verify-pub.pem")
    sig_der_path = os.path.join(work, "verify.sig.der")
    with open(spki_path, "wb") as f:
        f.write(spki_der)
    with open(sig_der_path, "wb") as f:
        f.write(sig_bytes)
    pub_pem = openssl(
        ["pkey", "-pubin", "-inform", "DER", "-in", spki_path, "-outform", "PEM"]
    )
    with open(pub_pem_path, "wb") as f:
        f.write(pub_pem)
    openssl(
        [
            "dgst",
            "-sha256",
            "-verify",
            pub_pem_path,
            "-signature",
            sig_der_path,
            manifest_path,
        ]
    )


def resolve_key(sign_key_arg: str | None, work: str) -> str:
    if sign_key_arg:
        if not os.path.isfile(sign_key_arg):
            raise PackRefusedError(f"no signing key at {sign_key_arg}")
        return sign_key_arg

    pem = os.environ.get(SIGNING_KEY_ENV)
    if not pem:
        raise PackRefusedError(
            f"no signing key: pass --sign-key PATH or set {SIGNING_KEY_ENV} "
            "to the key's PEM text, or pass --unsigned for dry-run builds."
        )
    path = os.path.join(work, "signing-key.pem")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(pem if pem.endswith("\n") else pem + "\n")
    return path


def gen_test_key(directory: str) -> int:
    os.makedirs(directory, exist_ok=True)
    key_path = os.path.join(directory, "key.pem")
    fd = os.open(key_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout"]))

    spki = public_key_der(key_path)
    spki_path = os.path.join(directory, "pub.der")
    with open(spki_path, "wb") as f:
        f.write(spki)

    print("wrote a test pack signing key:")
    print("  private key ", key_path)
    print("  public key  ", spki_path)
    print("  key id      ", key_id_for(spki))
    print("  base64 SPKI ", base64.b64encode(spki).decode("ascii"))
    return 0


def version_for(day: datetime.date) -> int:
    return (day - datetime.date(2026, 1, 1)).days + 1


def _normalize_base_url(url: str) -> str:
    trimmed = url.strip()
    if not trimmed.startswith("https://"):
        raise PackRefusedError(f"download base URL must use https://, got {url!r}")
    return trimmed if trimmed.endswith("/") else trimmed + "/"


def build_baked_in_catalog(
    *,
    base_url: str = DEFAULT_PACKS_BASE_URL,
    version: int = 1,
    updated: str = "2026-12-22",
) -> dict[str, Any]:
    """Build the deterministic offline catalog snapshot shipped in pack_catalog_data.h.

    Every entry passes `ModelRegistry::LoadCatalogJson` offline (valid 64-char
    SHA-256 digests, bounded positive sizes, safe relative paths, HTTPS URL).
    When a user explicitly clicks Translate or Install dictionary, PackDownloader
    fetches and ECDSA-verifies the live signed `packs.json` + `packs.json.sig`
    before trusting any downloaded artifact bytes.
    """
    norm_url = _normalize_base_url(base_url)

    def _snapshot_digest(tag: str) -> str:
        return hashlib.sha256(
            f"boring-packs-snapshot-v1:{tag}".encode("ascii")
        ).hexdigest()

    runtime_files = [
        {
            "relative_path": fname,
            "sha256_hex": _snapshot_digest(f"runtime/{fname}"),
            "size_bytes": approx_size,
            "role": role,
        }
        for fname, role, approx_size in CURATED_RUNTIME_FILES
    ]

    models = []
    for pair in CURATED_TRANSLATE_PAIRS:
        models.append(
            {
                "pair_id": pair.pair_id,
                "from_lang": pair.from_lang,
                "to_lang": pair.to_lang,
                "version": pair.version,
                "engine": "bergamot-opus-mt",
                "download_url": norm_url,
                "files": [
                    {
                        "relative_path": fname,
                        "sha256_hex": _snapshot_digest(
                            f"models/{pair.pair_id}/{fname}"
                        ),
                        "size_bytes": approx_size,
                        "role": role,
                    }
                    for fname, role, approx_size in pair.file_names()
                ],
            }
        )

    spellcheck_packs = [
        {
            "locale": sp.locale,
            "lang_code": sp.lang_code,
            "display_name": sp.display_name,
            "file_name": sp.file_name,
            "version": sp.version,
            "sha256_hex": _snapshot_digest(f"spellcheck/{sp.file_name}"),
            "size_bytes": sp.approx_size_bytes,
            "download_url": norm_url,
        }
        for sp in CURATED_SPELLCHECK_PACKS
    ]

    catalog: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "version": version,
        "updated": updated,
        "release_tag": "packs",
        "runtime": {
            "id": "bergamot-wasm",
            "version": "1.0.0",
            "engine": "bergamot-wasm-simd",
            "download_url": norm_url,
            "files": runtime_files,
        },
        "models": models,
        "spellcheck_packs": spellcheck_packs,
    }
    validate_catalog(catalog)
    return catalog


def validate_catalog(catalog: dict[str, Any]) -> None:
    """Validate structural, path-safety, size, and SHA-256 invariants on packs.json."""
    if not isinstance(catalog, dict):
        raise PackRefusedError("catalog root must be a JSON object")
    if catalog.get("schema_version") != SCHEMA_VERSION:
        raise PackRefusedError(
            f"schema_version must be {SCHEMA_VERSION}, got {catalog.get('schema_version')!r}"
        )
    version = catalog.get("version")
    if not isinstance(version, int) or version <= 0:
        raise PackRefusedError(
            f"catalog version must be a positive int, got {version!r}"
        )

    runtime = catalog.get("runtime")
    if not isinstance(runtime, dict):
        raise PackRefusedError("catalog missing 'runtime' object")
    rt_files = runtime.get("files")
    if not isinstance(rt_files, list) or not rt_files:
        raise PackRefusedError("runtime.files must be a non-empty list")
    _normalize_base_url(str(runtime.get("download_url", "")))
    seen_rt: set[str] = set()
    for fentry in rt_files:
        if not isinstance(fentry, dict):
            raise PackRefusedError("runtime file entry must be an object")
        rpath = str(fentry.get("relative_path", ""))
        if not is_safe_asset_name(rpath) or rpath in seen_rt:
            raise PackRefusedError(f"invalid or duplicate runtime file path {rpath!r}")
        seen_rt.add(rpath)
        digest = str(fentry.get("sha256_hex", ""))
        if not SHA256_RE.fullmatch(digest):
            raise PackRefusedError(f"runtime {rpath}: invalid sha256_hex {digest!r}")
        sz = fentry.get("size_bytes")
        if not isinstance(sz, int) or sz <= 0 or sz > MAX_MODEL_FILE_BYTES:
            raise PackRefusedError(f"runtime {rpath}: invalid size_bytes {sz!r}")

    models = catalog.get("models")
    if not isinstance(models, list) or not models:
        raise PackRefusedError("catalog 'models' must be a non-empty list")
    seen_pairs: set[str] = set()
    for model in models:
        if not isinstance(model, dict):
            raise PackRefusedError("model entry must be an object")
        pid = str(model.get("pair_id", ""))
        from_lang = str(model.get("from_lang", ""))
        to_lang = str(model.get("to_lang", ""))
        if not PAIR_ID_RE.fullmatch(pid) or pid != f"{from_lang}-{to_lang}":
            raise PackRefusedError(f"invalid language pair {pid!r}")
        if from_lang == to_lang:
            raise PackRefusedError(f"same-language pair not allowed: {pid!r}")
        if pid in seen_pairs:
            raise PackRefusedError(f"duplicate pair_id {pid!r}")
        seen_pairs.add(pid)
        _normalize_base_url(str(model.get("download_url", "")))
        mfiles = model.get("files")
        if not isinstance(mfiles, list) or not mfiles:
            raise PackRefusedError(f"model {pid}: files must be non-empty")
        seen_mf: set[str] = set()
        for fentry in mfiles:
            rpath = str(fentry.get("relative_path", ""))
            if not is_safe_asset_name(rpath) or rpath in seen_mf:
                raise PackRefusedError(f"model {pid}: invalid file path {rpath!r}")
            seen_mf.add(rpath)
            digest = str(fentry.get("sha256_hex", ""))
            if not SHA256_RE.fullmatch(digest):
                raise PackRefusedError(f"model {pid}/{rpath}: invalid sha256_hex")
            sz = fentry.get("size_bytes")
            if not isinstance(sz, int) or sz <= 0 or sz > MAX_MODEL_FILE_BYTES:
                raise PackRefusedError(
                    f"model {pid}/{rpath}: invalid size_bytes {sz!r}"
                )

    spellchecks = catalog.get("spellcheck_packs")
    if not isinstance(spellchecks, list) or not spellchecks:
        raise PackRefusedError("catalog 'spellcheck_packs' must be a non-empty list")
    seen_locales: set[str] = set()
    for sp in spellchecks:
        if not isinstance(sp, dict):
            raise PackRefusedError("spellcheck pack entry must be an object")
        locale = str(sp.get("locale", ""))
        if not LOCALE_RE.fullmatch(locale) or locale in seen_locales:
            raise PackRefusedError(f"invalid or duplicate spellcheck locale {locale!r}")
        seen_locales.add(locale)
        fname = str(sp.get("file_name", ""))
        if not is_safe_asset_name(fname) or not fname.endswith(".bdic"):
            raise PackRefusedError(
                f"spellcheck {locale}: invalid .bdic filename {fname!r}"
            )
        digest = str(sp.get("sha256_hex", ""))
        if not SHA256_RE.fullmatch(digest):
            raise PackRefusedError(f"spellcheck {locale}: invalid sha256_hex")
        sz = sp.get("size_bytes")
        if not isinstance(sz, int) or sz <= 0 or sz > MAX_BDIC_FILE_BYTES:
            raise PackRefusedError(f"spellcheck {locale}: invalid size_bytes {sz!r}")
        _normalize_base_url(str(sp.get("download_url", "")))

    encoded = json.dumps(catalog, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_MANIFEST_JSON_BYTES:
        raise PackRefusedError(
            f"serialized packs.json exceeds {MAX_MANIFEST_JSON_BYTES} bytes ({len(encoded)})"
        )


def build_bundle_from_assets(
    assets_dir: Path,
    out_dir: Path,
    *,
    base_url: str = DEFAULT_PACKS_BASE_URL,
    version: int | None = None,
    previous_dir: Path | None = None,
    sign_key: str | None = None,
    unsigned: bool = False,
    allow_partial: bool = False,
) -> dict[str, Any]:
    """Scan local binary assets, validate magic/BDic/SHA-256, stage, and sign."""
    if not assets_dir.is_dir():
        raise PackRefusedError(f"assets directory does not exist: {assets_dir}")

    norm_url = _normalize_base_url(base_url)
    today = datetime.date.today()
    resolved_version = version if version is not None else version_for(today)

    if previous_dir is not None and (previous_dir / MANIFEST_NAME).is_file():
        try:
            prev_data = json.loads(
                (previous_dir / MANIFEST_NAME).read_text(encoding="utf-8")
            )
            prev_ver = prev_data.get("version")
            if isinstance(prev_ver, int) and resolved_version <= prev_ver:
                raise PackRefusedError(
                    f"version {resolved_version} must be strictly greater than "
                    f"previous published version {prev_ver}"
                )
        except (OSError, ValueError):
            pass

    staged_files: list[Path] = []

    # 1. Runtime artifacts (WASM + JS worker).
    rt_entries: list[dict[str, Any]] = []
    for fname, role, _approx in CURATED_RUNTIME_FILES:
        src = assets_dir / fname
        if not src.is_file():
            raise PackRefusedError(f"missing required runtime asset: {src}")
        raw = src.read_bytes()
        if fname.endswith(".wasm"):
            ok, reason = validate_wasm_bytes(raw)
            if not ok:
                raise PackRefusedError(f"runtime {fname}: {reason}")
        elif not raw.strip():
            raise PackRefusedError(f"runtime {fname}: file is empty")
        rt_entries.append(
            {
                "relative_path": fname,
                "sha256_hex": sha256_bytes(raw),
                "size_bytes": len(raw),
                "role": role,
            }
        )
        staged_files.append(src)

    # 2. Language-pair models.
    model_entries: list[dict[str, Any]] = []
    for pair in CURATED_TRANSLATE_PAIRS:
        pair_files: list[dict[str, Any]] = []
        missing_for_pair: list[str] = []
        for fname, role, _approx in pair.file_names():
            src = assets_dir / fname
            if not src.is_file():
                missing_for_pair.append(fname)
                continue
            digest, size = sha256_file(src)
            if size <= 0 or size > MAX_MODEL_FILE_BYTES:
                raise PackRefusedError(f"model {fname}: invalid size {size}")
            pair_files.append(
                {
                    "relative_path": fname,
                    "sha256_hex": digest,
                    "size_bytes": size,
                    "role": role,
                }
            )
            staged_files.append(src)
        if missing_for_pair:
            if allow_partial and not pair_files:
                continue
            raise PackRefusedError(
                f"model pair {pair.pair_id}: missing files {', '.join(missing_for_pair)}"
            )
        model_entries.append(
            {
                "pair_id": pair.pair_id,
                "from_lang": pair.from_lang,
                "to_lang": pair.to_lang,
                "version": pair.version,
                "engine": "bergamot-opus-mt",
                "download_url": norm_url,
                "files": pair_files,
            }
        )

    # 3. Hunspell .bdic spellcheck packs (strict BDic magic + MD5 validation).
    spellcheck_entries: list[dict[str, Any]] = []
    for sp in CURATED_SPELLCHECK_PACKS:
        src = assets_dir / sp.file_name
        if not src.is_file():
            if allow_partial:
                continue
            raise PackRefusedError(
                f"spellcheck {sp.locale}: missing {sp.file_name} in {assets_dir}"
            )
        raw = src.read_bytes()
        ok, reason = validate_bdic_bytes(raw)
        if not ok:
            raise PackRefusedError(f"spellcheck {sp.locale} ({sp.file_name}): {reason}")
        spellcheck_entries.append(
            {
                "locale": sp.locale,
                "lang_code": sp.lang_code,
                "display_name": sp.display_name,
                "file_name": sp.file_name,
                "version": sp.version,
                "sha256_hex": sha256_bytes(raw),
                "size_bytes": len(raw),
                "download_url": norm_url,
            }
        )
        staged_files.append(src)

    catalog: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "version": resolved_version,
        "updated": today.isoformat(),
        "release_tag": "packs",
        "runtime": {
            "id": "bergamot-wasm",
            "version": "1.0.0",
            "engine": "bergamot-wasm-simd",
            "download_url": norm_url,
            "files": rt_entries,
        },
        "models": model_entries,
        "spellcheck_packs": spellcheck_entries,
    }
    validate_catalog(catalog)

    work = tempfile.mkdtemp(prefix="boring-packs-")
    try:
        staging = Path(work) / "bundle"
        staging.mkdir(parents=True, exist_ok=True)
        for src in staged_files:
            shutil.copyfile(src, staging / src.name)

        manifest_path = staging / MANIFEST_NAME
        manifest_text = json.dumps(catalog, indent=2, sort_keys=False) + "\n"
        manifest_path.write_text(manifest_text, encoding="utf-8", newline="\n")

        out_names = [src.name for src in staged_files]
        if not unsigned:
            key_path = resolve_key(sign_key, work)
            sig = sign_manifest(str(manifest_path), key_path, work)
            sig_path = staging / SIGNATURE_NAME
            sig_path.write_text(
                json.dumps(sig, indent=2) + "\n", encoding="utf-8", newline="\n"
            )
            out_names.append(SIGNATURE_NAME)

        out_dir.mkdir(parents=True, exist_ok=True)
        # Copy binary assets first, packs.json and packs.json.sig last.
        for name in [*out_names, MANIFEST_NAME]:
            src_staged = staging / name
            if not src_staged.exists():
                continue
            dst = out_dir / name
            pending = out_dir / (name + ".new")
            shutil.copyfile(src_staged, pending)
            os.replace(pending, dst)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    return catalog


def sign_existing_bundle(
    bundle_dir: Path, sign_key: str | None = None
) -> dict[str, str]:
    """Validate and sign an already-staged pack bundle directory in place."""
    manifest_path = bundle_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        raise PackRefusedError(f"missing {MANIFEST_NAME} in {bundle_dir}")
    catalog = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_catalog(catalog)

    # Re-verify every named file on disk before signing.
    for fentry in catalog["runtime"]["files"]:
        fpath = bundle_dir / fentry["relative_path"]
        if not fpath.is_file():
            raise PackRefusedError(f"missing runtime file on disk: {fpath}")
        digest, size = sha256_file(fpath)
        if size != fentry["size_bytes"] or digest != fentry["sha256_hex"]:
            raise PackRefusedError(f"runtime file hash/size mismatch: {fpath.name}")

    for model in catalog["models"]:
        for fentry in model["files"]:
            fpath = bundle_dir / fentry["relative_path"]
            if not fpath.is_file():
                raise PackRefusedError(f"missing model file on disk: {fpath}")
            digest, size = sha256_file(fpath)
            if size != fentry["size_bytes"] or digest != fentry["sha256_hex"]:
                raise PackRefusedError(f"model file hash/size mismatch: {fpath.name}")

    for sp in catalog["spellcheck_packs"]:
        fpath = bundle_dir / sp["file_name"]
        if not fpath.is_file():
            raise PackRefusedError(f"missing spellcheck file on disk: {fpath}")
        raw = fpath.read_bytes()
        ok, reason = validate_bdic_bytes(raw)
        if not ok:
            raise PackRefusedError(f"spellcheck {fpath.name}: {reason}")
        if len(raw) != sp["size_bytes"] or sha256_bytes(raw) != sp["sha256_hex"]:
            raise PackRefusedError(f"spellcheck hash/size mismatch: {fpath.name}")

    work = tempfile.mkdtemp(prefix="boring-packs-sign-")
    try:
        key_path = resolve_key(sign_key, work)
        sig = sign_manifest(str(manifest_path), key_path, work)
        sig_pending = bundle_dir / (SIGNATURE_NAME + ".new")
        sig_pending.write_text(
            json.dumps(sig, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        os.replace(sig_pending, bundle_dir / SIGNATURE_NAME)
        return sig
    finally:
        shutil.rmtree(work, ignore_errors=True)


def verify_bundle(bundle_dir: Path, spki_der: bytes) -> dict[str, Any]:
    """Verify ECDSA P-256 signature + schema + all file hashes + BDic integrity."""
    manifest_path = bundle_dir / MANIFEST_NAME
    sig_path = bundle_dir / SIGNATURE_NAME
    if not manifest_path.is_file() or not sig_path.is_file():
        raise PackRefusedError(
            f"bundle must contain both {MANIFEST_NAME} and {SIGNATURE_NAME}"
        )
    sig_dict = json.loads(sig_path.read_text(encoding="utf-8"))

    work = tempfile.mkdtemp(prefix="boring-packs-verify-")
    try:
        verify_signature_envelope(str(manifest_path), sig_dict, spki_der, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    catalog = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_catalog(catalog)

    for fentry in catalog["runtime"]["files"]:
        fpath = bundle_dir / fentry["relative_path"]
        raw = fpath.read_bytes()
        if fentry["relative_path"].endswith(".wasm"):
            ok, reason = validate_wasm_bytes(raw)
            if not ok:
                raise PackRefusedError(f"runtime {fpath.name}: {reason}")
        if (
            len(raw) != fentry["size_bytes"]
            or sha256_bytes(raw) != fentry["sha256_hex"]
        ):
            raise PackRefusedError(f"runtime file mismatch: {fpath.name}")

    for model in catalog["models"]:
        for fentry in model["files"]:
            fpath = bundle_dir / fentry["relative_path"]
            digest, size = sha256_file(fpath)
            if size != fentry["size_bytes"] or digest != fentry["sha256_hex"]:
                raise PackRefusedError(f"model file mismatch: {fpath.name}")

    for sp in catalog["spellcheck_packs"]:
        fpath = bundle_dir / sp["file_name"]
        raw = fpath.read_bytes()
        ok, reason = validate_bdic_bytes(raw)
        if not ok:
            raise PackRefusedError(f"spellcheck {fpath.name}: {reason}")
        if len(raw) != sp["size_bytes"] or sha256_bytes(raw) != sp["sha256_hex"]:
            raise PackRefusedError(f"spellcheck file mismatch: {fpath.name}")

    return catalog


def render_catalog_header(catalog: dict[str, Any]) -> str:
    """Render `components/boring/translate/pack_catalog_data.h` from a validated catalog."""
    validate_catalog(catalog)
    compact_json = json.dumps(catalog, separators=(",", ":"), ensure_ascii=True)
    # Chunk raw string literals to <= 8 KB each so MSVC cl.exe (16,380-byte
    # single-literal limit, C2026) and clang-cl both compile cleanly.
    chunk_size = 8000
    chunks = [
        f'    R"json({compact_json[i : i + chunk_size]})json"'
        for i in range(0, len(compact_json), chunk_size)
    ]
    joined = "\n".join(chunks)
    return (
        "// Copyright 2026 boring. BSD style license.\n"
        "\n"
        "// Baked-in offline catalog snapshot of curated Bergamot translation packs,\n"
        "// WASM runtime metadata, and Hunspell .bdic spellcheck packs. Generated by\n"
        "// boring-core/tools/publish_packs.py --write-header so ModelRegistry is\n"
        "// populated offline with zero startup network calls.\n"
        "//\n"
        "// Explicit user-initiated downloads verify a live ECDSA P-256 signed\n"
        "// packs.json + packs.json.sig before installing any binary artifact.\n"
        "\n"
        "#ifndef COMPONENTS_BORING_TRANSLATE_PACK_CATALOG_DATA_H_\n"
        "#define COMPONENTS_BORING_TRANSLATE_PACK_CATALOG_DATA_H_\n"
        "\n"
        "namespace boring::translate {\n"
        "\n"
        "inline constexpr char kDefaultPackCatalogJson[] =\n" + joined + ";\n"
        "\n"
        "}  // namespace boring::translate\n"
        "\n"
        "#endif  // COMPONENTS_BORING_TRANSLATE_PACK_CATALOG_DATA_H_\n"
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build, validate, and ECDSA P-256 sign Boring Browser language packs."
    )
    parser.add_argument(
        "--assets-dir", type=Path, help="Input directory of binary pack assets"
    )
    parser.add_argument(
        "--out", type=Path, help="Output directory for staged pack bundle"
    )
    parser.add_argument(
        "--previous", type=Path, help="Previously published packs directory"
    )
    parser.add_argument(
        "--version", type=int, help="Monotonic integer pack catalog version"
    )
    parser.add_argument("--base-url", default=DEFAULT_PACKS_BASE_URL)
    parser.add_argument("--sign-key", help="Path to ECDSA P-256 private key PEM")
    parser.add_argument(
        "--unsigned",
        action="store_true",
        help="Stage packs.json without signing (for build job before signing job)",
    )
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow building a subset of curated pairs/dictionaries (for local testing)",
    )
    parser.add_argument(
        "--sign-bundle",
        type=Path,
        help="Validate and sign an already-staged bundle directory in place",
    )
    parser.add_argument(
        "--verify-bundle",
        type=Path,
        help="Verify packs.json.sig and every asset hash/BDic header in a bundle dir",
    )
    parser.add_argument(
        "--pub-der", type=Path, help="SPKI DER public key for --verify-bundle"
    )
    parser.add_argument("--spki-b64", help="Base64 SPKI public key for --verify-bundle")
    parser.add_argument(
        "--write-header",
        type=Path,
        help="Write baked-in C++ catalog snapshot header (pack_catalog_data.h)",
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        help="Optional packs.json input for --write-header (defaults to curated snapshot)",
    )
    parser.add_argument(
        "--gen-test-key",
        nargs="?",
        const=DEFAULT_TEST_KEY_DIR,
        help="Generate a throwaway ECDSA P-256 test signing keypair",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.gen_test_key is not None:
            return gen_test_key(args.gen_test_key)

        if args.write_header is not None:
            if args.catalog is not None:
                catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
            else:
                catalog = build_baked_in_catalog(base_url=args.base_url)
            header = render_catalog_header(catalog)
            args.write_header.parent.mkdir(parents=True, exist_ok=True)
            args.write_header.write_text(header, encoding="utf-8", newline="\n")
            print(
                f"wrote {args.write_header} ({len(catalog['models'])} pairs, "
                f"{len(catalog['spellcheck_packs'])} spellcheck packs)"
            )
            return 0

        if args.sign_bundle is not None:
            sig = sign_existing_bundle(args.sign_bundle, sign_key=args.sign_key)
            print(f"signed {args.sign_bundle / MANIFEST_NAME} with key {sig['key']}")
            return 0

        if args.verify_bundle is not None:
            if args.pub_der is not None:
                spki_der = args.pub_der.read_bytes()
            elif args.spki_b64:
                spki_der = base64.b64decode(args.spki_b64)
            else:
                spki_der = base64.b64decode(BUILTIN_SPKI_BASE64)
            catalog = verify_bundle(args.verify_bundle, spki_der)
            print(
                f"verified {args.verify_bundle}: version={catalog['version']} "
                f"models={len(catalog['models'])} "
                f"spellcheck_packs={len(catalog['spellcheck_packs'])}"
            )
            return 0

        if args.assets_dir is None or args.out is None:
            raise PackRefusedError(
                "specify --assets-dir and --out, or one of --sign-bundle, "
                "--verify-bundle, --write-header, --gen-test-key"
            )

        catalog = build_bundle_from_assets(
            args.assets_dir,
            args.out,
            base_url=args.base_url,
            version=args.version,
            previous_dir=args.previous,
            sign_key=args.sign_key,
            unsigned=args.unsigned,
            allow_partial=args.allow_partial,
        )
        print(
            f"staged packs bundle v{catalog['version']}: "
            f"{len(catalog['models'])} models, "
            f"{len(catalog['spellcheck_packs'])} spellcheck packs"
        )
        return 0
    except PackRefusedError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
