#!/usr/bin/env python3
"""Deterministic compile-time C++20 i18n catalog generator and validator.

Reads `boring-core/components/boring/i18n/locales/{en,es,fr,de,pt-BR,ja}.json`
and generates `boring-core/components/boring/i18n/catalog_data.inc` with zero
runtime disk I/O and strict safety checks:
  - 100% key parity across all 6 locales
  - 100% numbered placeholder ({0}, {1}, ...) set parity across all 6 locales
  - Zero em dashes, zero forbidden words, zero empty values, zero BOMs
  - Zero raw HTML tags, <script>, javascript:, or inline event handler patterns
  - Pure 7-bit ASCII C++ literal encoding using safe 3-digit octal UTF-8 escapes
    so MSVC cl.exe, clang-cl, clang++, and g++ emit identical UTF-8 bytes
    regardless of host codepage.

Usage:
  python boring-core/tools/gen_i18n_catalog.py --write
  python boring-core/tools/gen_i18n_catalog.py --check
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
CORE_DIR = TOOLS_DIR.parent
I18N_DIR = CORE_DIR / "components" / "boring" / "i18n"
LOCALES_DIR = I18N_DIR / "locales"
DEFAULT_OUTPUT = I18N_DIR / "catalog_data.inc"

LOCALE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("en", "kEn", "kStringsEn"),
    ("es", "kEs", "kStringsEs"),
    ("fr", "kFr", "kStringsFr"),
    ("de", "kDe", "kStringsDe"),
    ("pt-BR", "kPtBr", "kStringsPtBr"),
    ("ja", "kJa", "kStringsJa"),
)

KEY_RE = re.compile(r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$")
PLACEHOLDER_RE = re.compile(r"\{(\d+)\}")
BAD_PLACEHOLDER_RE = re.compile(r"\{[^0-9}]*\}|\{[0-9]+[^0-9}]+[^}]*\}")
EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;|\\u2014)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)
RAW_HTML_TAG_RE = re.compile(r"<\s*/?\s*[a-zA-Z!][a-zA-Z0-9:-]*[^>]*>")
XSS_PATTERN_RE = re.compile(
    r"(?:<\s*/?\s*script\b|javascript\s*:|vbscript\s*:|data\s*:\s*text/html|"
    r"\bon(?:click|error|load|mouseover|focus|input|submit)\s*=)",
    re.IGNORECASE,
)


def key_to_enum_name(key: str) -> str:
    """Convert 'welcome.start_browsing' -> 'kWelcomeStartBrowsing'."""
    parts = re.split(r"[._]+", key)
    return "k" + "".join(part[:1].upper() + part[1:] for part in parts if part)


def c_escape_utf8_literal(text: str) -> str:
    """Encode UTF-8 string as a pure ASCII C++ string literal.

    Uses fixed 3-digit octal escapes for non-ASCII bytes so trailing hex digits
    can never merge with an escape sequence across MSVC/Clang/GCC.
    """
    raw = text.encode("utf-8")
    out: list[str] = ['"']
    for byte in raw:
        if byte == 0x22:  # '"'
            out.append('\\"')
        elif byte == 0x5C:  # '\\'
            out.append("\\\\")
        elif byte == 0x0A:
            out.append("\\n")
        elif byte == 0x0D:
            out.append("\\r")
        elif byte == 0x09:
            out.append("\\t")
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append(f"\\{byte:03o}")
    out.append('"')
    return "".join(out)


def load_locale_file(path: Path) -> tuple[dict[str, str], list[str]]:
    errors: list[str] = []
    if not path.is_file():
        return {}, [f"Missing locale file: {path}"]
    raw_bytes = path.read_bytes()
    if len(raw_bytes) == 0:
        return {}, [f"Zero-byte locale file: {path}"]
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        errors.append(f"UTF-8 BOM forbidden in locale file: {path.name}")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {}, [f"Invalid UTF-8 in {path.name}: {exc}"]

    def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        seen: dict[str, object] = {}
        for k, v in pairs:
            if k in seen:
                errors.append(f"Duplicate key {k!r} in {path.name}")
            seen[k] = v
        return seen

    try:
        data = json.loads(raw_text, object_pairs_hook=_reject_duplicates)
    except json.JSONDecodeError as exc:
        return {}, [f"Invalid JSON in {path.name}: {exc}"]

    if not isinstance(data, dict):
        return {}, [f"Locale root must be a JSON object in {path.name}"]

    cleaned: dict[str, str] = {}
    for k, v in data.items():
        if not isinstance(k, str) or not KEY_RE.match(k):
            errors.append(f"Invalid key syntax {k!r} in {path.name}")
            continue
        if not isinstance(v, str) or not v.strip():
            errors.append(f"Key {k!r} in {path.name} must be a non-empty string")
            continue
        if EM_DASH_RE.search(v):
            errors.append(f"Em dash forbidden in {path.name}[{k!r}]")
        if FORBIDDEN_WORD_RE.search(v):
            errors.append(f"Forbidden word in {path.name}[{k!r}]")
        if RAW_HTML_TAG_RE.search(v) or XSS_PATTERN_RE.search(v):
            errors.append(f"Raw HTML or XSS pattern forbidden in {path.name}[{k!r}]")
        if BAD_PLACEHOLDER_RE.search(v):
            errors.append(
                f"Only numbered placeholders {{0}}/{{1}} allowed in {path.name}[{k!r}]"
            )
        if any(ord(ch) < 0x20 and ch not in ("\n", "\t") for ch in v):
            errors.append(f"Control character forbidden in {path.name}[{k!r}]")
        cleaned[k] = v

    return cleaned, errors


def validate_catalog(locales_dir: Path) -> tuple[dict[str, dict[str, str]], list[str]]:
    errors: list[str] = []
    catalogs: dict[str, dict[str, str]] = {}

    for tag, _enum_name, _table_name in LOCALE_SPECS:
        data, file_errors = load_locale_file(locales_dir / f"{tag}.json")
        errors.extend(file_errors)
        catalogs[tag] = data

    en_data = catalogs.get("en", {})
    if not en_data:
        errors.append("Reference locale en.json has zero valid entries")
        return catalogs, errors

    en_keys = set(en_data.keys())
    enum_names: dict[str, str] = {}
    for key in sorted(en_keys):
        ename = key_to_enum_name(key)
        if ename in enum_names:
            errors.append(
                f"Enum name collision {ename!r} for keys {enum_names[ename]!r} and {key!r}"
            )
        enum_names[ename] = key

    for tag, _enum_name, _table_name in LOCALE_SPECS:
        if tag == "en":
            continue
        loc_data = catalogs.get(tag, {})
        loc_keys = set(loc_data.keys())
        missing = sorted(en_keys - loc_keys)
        extra = sorted(loc_keys - en_keys)
        if missing:
            errors.append(
                f"{tag}.json missing {len(missing)} key(s): {', '.join(missing[:10])}"
            )
        if extra:
            errors.append(
                f"{tag}.json has {len(extra)} extra key(s): {', '.join(extra[:10])}"
            )
        for key in sorted(en_keys & loc_keys):
            en_ph = set(PLACEHOLDER_RE.findall(en_data[key]))
            loc_ph = set(PLACEHOLDER_RE.findall(loc_data[key]))
            if en_ph != loc_ph:
                errors.append(
                    f"Placeholder mismatch for {key!r} in {tag}.json: "
                    f"expected {sorted(en_ph)}, got {sorted(loc_ph)}"
                )

    return catalogs, errors


def render_catalog_inc(catalogs: dict[str, dict[str, str]]) -> str:
    keys = sorted(catalogs["en"].keys())
    lines: list[str] = [
        "// Copyright 2026 boring. BSD style license.",
        "// Auto-generated by boring-core/tools/gen_i18n_catalog.py. Do not edit by hand.",
        "// NOLINTBEGIN",
        "",
        "#if defined(BORING_I18N_ENUM_ENTRIES)",
    ]
    for key in keys:
        lines.append(f"  {key_to_enum_name(key)},")
    lines.extend(
        [
            "#elif defined(BORING_I18N_KEY_ENTRIES)",
        ]
    )
    for key in keys:
        lines.append(f"  {c_escape_utf8_literal(key)},")
    lines.extend(
        [
            "#elif defined(BORING_I18N_LOCALE_TABLES)",
        ]
    )
    for tag, _enum_name, table_name in LOCALE_SPECS:
        loc_map = catalogs[tag]
        lines.append(
            f"inline constexpr std::array<std::string_view, kStringCount> {table_name} = {{"
        )
        for key in keys:
            lines.append(f"    {c_escape_utf8_literal(loc_map[key])},")
        lines.append("};")
        lines.append("")
    lines.extend(
        [
            "#else",
            '#error "Include catalog_data.inc only via components/boring/i18n/i18n.{h,cc}"',
            "#endif",
            "// NOLINTEND",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate or verify Boring Browser compile-time i18n catalog."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="Validate locales and write catalog_data.inc",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Validate locales and verify catalog_data.inc has zero drift",
    )
    parser.add_argument(
        "--locales-dir",
        type=Path,
        default=LOCALES_DIR,
        help="Directory containing {en,es,fr,de,pt-BR,ja}.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="Path to generated catalog_data.inc",
    )
    args = parser.parse_args(argv)

    catalogs, errors = validate_catalog(args.locales_dir)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    rendered = render_catalog_inc(catalogs)
    rendered_bytes = rendered.encode("utf-8")

    if args.write:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(
            f"Wrote {args.output} ({len(catalogs['en'])} keys x {len(LOCALE_SPECS)} locales, "
            f"{len(rendered_bytes)} bytes)"
        )
        return 0

    if not args.output.is_file():
        print(f"ERROR: Missing generated catalog: {args.output}", file=sys.stderr)
        return 1
    try:
        existing_text = args.output.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        print(f"ERROR: Invalid UTF-8 in {args.output}: {exc}", file=sys.stderr)
        return 1
    if existing_text.replace("\r\n", "\n") != rendered:
        print(
            f"ERROR: Drift detected in {args.output}. "
            "Run: python boring-core/tools/gen_i18n_catalog.py --write",
            file=sys.stderr,
        )
        return 1
    print(
        f"OK: {args.output} is up to date ({len(catalogs['en'])} keys x "
        f"{len(LOCALE_SPECS)} locales)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
