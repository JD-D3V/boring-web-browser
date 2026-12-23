#!/usr/bin/env python3
r"""Validate Boring Browser Windows Group Policy ADMX/ADML templates and C++ parity.

Checks:
  1. XML well-formedness and Microsoft GroupPolicy 2006/07 schema root tags
     for both boring-browser.admx and en-US/boring-browser.adml.
  2. Strict 1:1 coverage between ADMX $(string.<id>) / $(presentation.<id>)
     references and ADML <stringTable> / <presentationTable> definitions
     (zero missing, zero duplicates, zero unused orphans), plus 1:1 parity
     between ADMX <elements> IDs and ADML presentation refIds.
  3. Valid category hierarchy and supportedOn definition references.
  4. Exact Windows registry keys:
       - Category 1 (Chromium-native policies): Software\Policies\Chromium
       - Category 2 (Boring-specific policies): Software\Policies\BoringBrowser
  5. Exact 1:1 parity between Category 2 policies in boring-browser.admx and
     the C++20 table in boring-core/components/boring/policy/policy_mapping.cc
     (names, value types, numeric enum ranges, and registered boring_prefs.h
     preference paths).
  6. Hygiene: zero em dashes, zero legacy forbidden terms, and zero .md files
     inside packaging/enterprise/.

Usage:
  python boring-core/tools/validate_admx.py
  python boring-core/tools/validate_admx.py --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CORE = HERE.parent
REPO = CORE.parent

DEFAULT_ADMX = REPO / "packaging" / "enterprise" / "boring-browser.admx"
DEFAULT_ADML = REPO / "packaging" / "enterprise" / "en-US" / "boring-browser.adml"
DEFAULT_POLICY_MAPPING_CC = (
    CORE / "components" / "boring" / "policy" / "policy_mapping.cc"
)
DEFAULT_POLICY_MAPPING_H = (
    CORE / "components" / "boring" / "policy" / "policy_mapping.h"
)
DEFAULT_BORING_PREFS_H = CORE / "components" / "boring" / "core" / "boring_prefs.h"

ADMX_NS = "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"
CHROMIUM_REG_KEY = r"Software\Policies\Chromium"
BORING_REG_KEY = r"Software\Policies\BoringBrowser"

EXPECTED_CHROMIUM_POLICIES: tuple[str, ...] = (
    "DnsOverHttpsMode",
    "DnsOverHttpsTemplates",
    "WebRtcIPHandling",
    "ExtensionInstallBlocklist",
    "ExtensionInstallAllowlist",
    "NativeMessagingAllowlist",
    "IncognitoModeAvailability",
    "PasswordManagerEnabled",
    "DownloadRestrictions",
    "DefaultNotificationsSetting",
)

EXPECTED_BORING_POLICIES: tuple[str, ...] = (
    "BoringStopTakeovers",
    "BoringWarnScamTricks",
    "BoringNoScamBypass",
    "BoringListUpdates",
    "BoringScriptletHotUpdates",
    "BoringAdblockLevel",
    "BoringFingerprintNoise",
    "BoringStripTrackingParams",
    "BoringSkipRedirects",
    "BoringBlockCookieBanners",
    "BoringEphemeralGlobal",
    "BoringWebAppInstallApis",
    "BoringSelfHostSyncAllowed",
    "BoringContainerProxyAllowed",
    "BoringUpdatesEnabled",
)

STRING_REF_RE = re.compile(r"\$\(string\.([A-Za-z0-9_.-]+)\)")
PRES_REF_RE = re.compile(r"\$\(presentation\.([A-Za-z0-9_.-]+)\)")
EM_DASH_RE = re.compile(r"(?:\u2014|&mdash;|&#8212;|&#x2014;)", re.IGNORECASE)
FORBIDDEN_WORD_RE = re.compile(r"\bsenior\b", re.IGNORECASE)

CPP_SPEC_RE = re.compile(
    r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*'
    r"PolicyValueType::(kBoolean|kInteger)\s*,\s*"
    r"PolicyScope::(kProfile|kLocalState)\s*,\s*"
    r"(-?\d+)\s*,\s*(-?\d+)\s*\}",
    re.MULTILINE,
)

CPP_REG_PATH_RE = re.compile(
    r'k(Chromium|Boring)PolicyRegistryPath\[\]\s*=\s*"([^"]+)"\s*;',
    re.MULTILINE,
)


@dataclass(frozen=True)
class CppPolicySpec:
    policy_name: str
    pref_path: str
    value_type: str  # "kBoolean" | "kInteger"
    scope: str  # "kProfile" | "kLocalState"
    min_value: int
    max_value: int


def _q(tag: str) -> str:
    return f"{{{ADMX_NS}}}{tag}"


def _local(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_cpp_policy_mapping(mapping_cc_path: Path) -> list[CppPolicySpec]:
    text = mapping_cc_path.read_text(encoding="utf-8")
    specs: list[CppPolicySpec] = []
    for match in CPP_SPEC_RE.finditer(text):
        specs.append(
            CppPolicySpec(
                policy_name=match.group(1),
                pref_path=match.group(2),
                value_type=match.group(3),
                scope=match.group(4),
                min_value=int(match.group(5)),
                max_value=int(match.group(6)),
            )
        )
    return specs


def parse_cpp_registry_paths(mapping_h_path: Path) -> dict[str, str]:
    text = mapping_h_path.read_text(encoding="utf-8")
    out: dict[str, str] = {}
    for match in CPP_REG_PATH_RE.finditer(text):
        # C++ string literal uses escaped backslashes ("Software\\Policies\\...")
        out[match.group(1).lower()] = match.group(2).replace("\\\\", "\\")
    return out


def validate_all(
    *,
    admx_path: Path = DEFAULT_ADMX,
    adml_path: Path = DEFAULT_ADML,
    policy_mapping_cc: Path = DEFAULT_POLICY_MAPPING_CC,
    policy_mapping_h: Path = DEFAULT_POLICY_MAPPING_H,
    boring_prefs_h: Path = DEFAULT_BORING_PREFS_H,
) -> dict[str, Any]:
    errors: list[str] = []

    for label, path in (
        ("admx", admx_path),
        ("adml", adml_path),
        ("policy_mapping.cc", policy_mapping_cc),
        ("policy_mapping.h", policy_mapping_h),
        ("boring_prefs.h", boring_prefs_h),
    ):
        if not path.is_file():
            errors.append(f"Missing required file ({label}): {path}")

    if errors:
        return {
            "ok": False,
            "errors": errors,
            "chromium_policies": [],
            "boring_policies": [],
            "cpp_policies": [],
        }

    # Check zero markdown files in packaging/enterprise/.
    enterprise_dir = admx_path.parent
    md_files = sorted(
        p.relative_to(enterprise_dir).as_posix() for p in enterprise_dir.rglob("*.md")
    )
    if md_files:
        errors.append(
            f"Forbidden markdown files in {enterprise_dir}: {', '.join(md_files)}"
        )

    admx_text = admx_path.read_text(encoding="utf-8")
    adml_text = adml_path.read_text(encoding="utf-8")

    for label, text in (("admx", admx_text), ("adml", adml_text)):
        if not text.strip():
            errors.append(f"{label} file is empty")
        if EM_DASH_RE.search(text):
            errors.append(f"Em dash found in {label}")
        if FORBIDDEN_WORD_RE.search(text):
            errors.append(f"Forbidden legacy word found in {label}")

    try:
        admx_root = ET.fromstring(admx_text)
    except ET.ParseError as exc:
        errors.append(f"ADMX XML parse error: {exc}")
        admx_root = None

    try:
        adml_root = ET.fromstring(adml_text)
    except ET.ParseError as exc:
        errors.append(f"ADML XML parse error: {exc}")
        adml_root = None

    if admx_root is None or adml_root is None:
        return {
            "ok": False,
            "errors": errors,
            "chromium_policies": [],
            "boring_policies": [],
            "cpp_policies": [],
        }

    if admx_root.tag != _q("policyDefinitions"):
        errors.append(
            f"ADMX root tag must be {_q('policyDefinitions')}, got {admx_root.tag}"
        )
    if adml_root.tag != _q("policyDefinitionResources"):
        errors.append(
            f"ADML root tag must be {_q('policyDefinitionResources')}, "
            f"got {adml_root.tag}"
        )

    # Parse ADML stringTable and presentationTable.
    adml_strings: dict[str, str] = {}
    adml_presentations: dict[str, list[str]] = {}

    resources = adml_root.find(_q("resources"))
    if resources is None:
        errors.append("ADML missing <resources> section")
    else:
        string_table = resources.find(_q("stringTable"))
        if string_table is None:
            errors.append("ADML missing <stringTable>")
        else:
            for s_el in string_table.findall(_q("string")):
                sid = (s_el.attrib.get("id") or "").strip()
                text = (s_el.text or "").strip()
                if not sid:
                    errors.append("ADML <string> element missing id attribute")
                    continue
                if sid in adml_strings:
                    errors.append(f"Duplicate ADML string id: {sid}")
                if not text:
                    errors.append(f"ADML string {sid!r} has empty text")
                adml_strings[sid] = text

        pres_table = resources.find(_q("presentationTable"))
        if pres_table is None:
            errors.append("ADML missing <presentationTable>")
        else:
            for p_el in pres_table.findall(_q("presentation")):
                pid = (p_el.attrib.get("id") or "").strip()
                if not pid:
                    errors.append("ADML <presentation> element missing id attribute")
                    continue
                if pid in adml_presentations:
                    errors.append(f"Duplicate ADML presentation id: {pid}")
                ref_ids: list[str] = []
                for child in p_el:
                    rid = child.attrib.get("refId")
                    if rid:
                        ref_ids.append(rid)
                adml_presentations[pid] = ref_ids

    # Collect all string & presentation references from ADMX attributes.
    referenced_strings: set[str] = set()
    referenced_presentations: set[str] = set()
    for elem in admx_root.iter():
        for attr_val in elem.attrib.values():
            for m in STRING_REF_RE.finditer(attr_val):
                referenced_strings.add(m.group(1))
            for m in PRES_REF_RE.finditer(attr_val):
                referenced_presentations.add(m.group(1))

    missing_strings = sorted(referenced_strings - set(adml_strings))
    orphan_strings = sorted(set(adml_strings) - referenced_strings)
    if missing_strings:
        errors.append(
            "ADMX references undefined ADML string ID(s): " + ", ".join(missing_strings)
        )
    if orphan_strings:
        errors.append(
            "ADML defines unused orphan string ID(s): " + ", ".join(orphan_strings)
        )

    missing_pres = sorted(referenced_presentations - set(adml_presentations))
    orphan_pres = sorted(set(adml_presentations) - referenced_presentations)
    if missing_pres:
        errors.append(
            "ADMX references undefined ADML presentation ID(s): "
            + ", ".join(missing_pres)
        )
    if orphan_pres:
        errors.append(
            "ADML defines unused orphan presentation ID(s): " + ", ".join(orphan_pres)
        )

    # Validate supportedOn definitions and category graph.
    supported_defs: set[str] = set()
    supp_el = admx_root.find(_q("supportedOn"))
    if supp_el is not None:
        defs_el = supp_el.find(_q("definitions"))
        if defs_el is not None:
            for d_el in defs_el.findall(_q("definition")):
                name = (d_el.attrib.get("name") or "").strip()
                if name:
                    supported_defs.add(name)
    if not supported_defs:
        errors.append("ADMX defines no <supportedOn> definitions")

    categories: dict[str, str | None] = {}
    cats_el = admx_root.find(_q("categories"))
    if cats_el is not None:
        for c_el in cats_el.findall(_q("category")):
            cname = (c_el.attrib.get("name") or "").strip()
            parent_el = c_el.find(_q("parentCategory"))
            parent_ref = parent_el.attrib.get("ref") if parent_el is not None else None
            if not cname:
                errors.append("ADMX <category> missing name")
                continue
            if cname in categories:
                errors.append(f"Duplicate ADMX category: {cname}")
            categories[cname] = parent_ref

    for cname, pref in categories.items():
        if pref is not None and pref not in categories:
            errors.append(
                f"Category {cname!r} references missing parentCategory {pref!r}"
            )

    # Parse policies and validate keys, classes, presentations, and elements.
    chromium_policies: list[str] = []
    boring_policies: list[str] = []
    admx_boring_details: dict[str, dict[str, Any]] = {}
    seen_policy_names: set[str] = set()

    policies_el = admx_root.find(_q("policies"))
    if policies_el is None:
        errors.append("ADMX missing <policies> section")
    else:
        for p_el in policies_el.findall(_q("policy")):
            pname = (p_el.attrib.get("name") or "").strip()
            pclass = (p_el.attrib.get("class") or "").strip()
            pkey = (p_el.attrib.get("key") or "").strip()
            pvalue_name = (p_el.attrib.get("valueName") or "").strip()
            pres_attr = (p_el.attrib.get("presentation") or "").strip()

            if not pname:
                errors.append("ADMX <policy> missing name attribute")
                continue
            if pname in seen_policy_names:
                errors.append(f"Duplicate ADMX policy name: {pname}")
            seen_policy_names.add(pname)

            if pclass != "Both":
                errors.append(
                    f"Policy {pname!r} must use class='Both' (HKLM + HKCU), got {pclass!r}"
                )

            pcat_el = p_el.find(_q("parentCategory"))
            pcat = pcat_el.attrib.get("ref") if pcat_el is not None else ""
            if pcat not in categories:
                errors.append(
                    f"Policy {pname!r} references undefined parentCategory {pcat!r}"
                )

            psupp_el = p_el.find(_q("supportedOn"))
            psupp = psupp_el.attrib.get("ref") if psupp_el is not None else ""
            if psupp not in supported_defs:
                errors.append(
                    f"Policy {pname!r} references undefined supportedOn {psupp!r}"
                )

            # Match presentation refIds to ADMX <elements> IDs.
            pres_match = PRES_REF_RE.fullmatch(pres_attr)
            pres_id = pres_match.group(1) if pres_match else ""
            elem_ids: list[str] = []
            elements_el = p_el.find(_q("elements"))
            enum_decimal_values: list[int] = []
            element_kinds: list[str] = []
            if elements_el is not None:
                for child in elements_el:
                    kind = _local(child.tag)
                    element_kinds.append(kind)
                    cid = (child.attrib.get("id") or "").strip()
                    if cid:
                        elem_ids.append(cid)
                    if kind == "list":
                        list_key = (child.attrib.get("key") or "").strip()
                        expected_list_key = f"{pkey}\\{pname}"
                        if list_key != expected_list_key:
                            errors.append(
                                f"List policy {pname!r} has key {list_key!r}, "
                                f"expected {expected_list_key!r}"
                            )
                    elif kind == "enum":
                        evn = (child.attrib.get("valueName") or "").strip()
                        if evn != pname:
                            errors.append(
                                f"Enum policy {pname!r} has valueName {evn!r}, "
                                f"expected {pname!r}"
                            )
                        for item in child.findall(_q("item")):
                            val_el = item.find(_q("value"))
                            dec_el = (
                                val_el.find(_q("decimal"))
                                if val_el is not None
                                else None
                            )
                            if dec_el is not None and "value" in dec_el.attrib:
                                enum_decimal_values.append(int(dec_el.attrib["value"]))
                    elif kind in ("text", "decimal"):
                        cvn = (child.attrib.get("valueName") or "").strip()
                        if cvn != pname:
                            errors.append(
                                f"Policy {pname!r} element has valueName {cvn!r}, "
                                f"expected {pname!r}"
                            )

            if pres_id in adml_presentations and sorted(elem_ids) != sorted(
                adml_presentations[pres_id]
            ):
                errors.append(
                    f"Policy {pname!r} element IDs {elem_ids} do not match "
                    f"ADML presentation refIds {adml_presentations[pres_id]}"
                )

            enabled_el = p_el.find(_q("enabledValue"))
            disabled_el = p_el.find(_q("disabledValue"))
            is_boolean_main = enabled_el is not None and disabled_el is not None
            if is_boolean_main:
                if pvalue_name != pname:
                    errors.append(
                        f"Boolean policy {pname!r} must have valueName={pname!r}, "
                        f"got {pvalue_name!r}"
                    )
                en_dec = enabled_el.find(_q("decimal"))
                dis_dec = disabled_el.find(_q("decimal"))
                if en_dec is None or en_dec.attrib.get("value") != "1":
                    errors.append(
                        f"Boolean policy {pname!r} enabledValue must be decimal 1"
                    )
                if dis_dec is None or dis_dec.attrib.get("value") != "0":
                    errors.append(
                        f"Boolean policy {pname!r} disabledValue must be decimal 0"
                    )

            if pkey == CHROMIUM_REG_KEY:
                chromium_policies.append(pname)
            elif pkey == BORING_REG_KEY:
                boring_policies.append(pname)
                admx_boring_details[pname] = {
                    "is_boolean": is_boolean_main,
                    "element_kinds": element_kinds,
                    "enum_decimal_values": sorted(enum_decimal_values),
                }
            else:
                errors.append(
                    f"Policy {pname!r} uses unexpected registry key {pkey!r} "
                    f"(allowed: {CHROMIUM_REG_KEY!r} or {BORING_REG_KEY!r})"
                )

    # Verify exact Category 1 & Category 2 policy sets.
    if set(chromium_policies) != set(EXPECTED_CHROMIUM_POLICIES):
        missing_c = sorted(set(EXPECTED_CHROMIUM_POLICIES) - set(chromium_policies))
        extra_c = sorted(set(chromium_policies) - set(EXPECTED_CHROMIUM_POLICIES))
        if missing_c:
            errors.append(
                f"Missing Chromium-native ADMX policies: {', '.join(missing_c)}"
            )
        if extra_c:
            errors.append(
                f"Unexpected Chromium-native ADMX policies: {', '.join(extra_c)}"
            )

    if set(boring_policies) != set(EXPECTED_BORING_POLICIES):
        missing_b = sorted(set(EXPECTED_BORING_POLICIES) - set(boring_policies))
        extra_b = sorted(set(boring_policies) - set(EXPECTED_BORING_POLICIES))
        if missing_b:
            errors.append(
                f"Missing Boring-specific ADMX policies: {', '.join(missing_b)}"
            )
        if extra_b:
            errors.append(
                f"Unexpected Boring-specific ADMX policies: {', '.join(extra_b)}"
            )

    # Verify 1:1 parity with policy_mapping.{h,cc} and boring_prefs.h.
    cpp_reg = parse_cpp_registry_paths(policy_mapping_h)
    if cpp_reg.get("chromium") != CHROMIUM_REG_KEY:
        errors.append(
            f"policy_mapping.h kChromiumPolicyRegistryPath={cpp_reg.get('chromium')!r} "
            f"!= {CHROMIUM_REG_KEY!r}"
        )
    if cpp_reg.get("boring") != BORING_REG_KEY:
        errors.append(
            f"policy_mapping.h kBoringPolicyRegistryPath={cpp_reg.get('boring')!r} "
            f"!= {BORING_REG_KEY!r}"
        )

    cpp_specs = parse_cpp_policy_mapping(policy_mapping_cc)
    cpp_by_name = {spec.policy_name: spec for spec in cpp_specs}
    if len(cpp_by_name) != len(cpp_specs):
        errors.append("Duplicate policy_name entries in policy_mapping.cc")

    admx_boring_set = set(boring_policies)
    cpp_set = set(cpp_by_name)
    if admx_boring_set != cpp_set:
        only_admx = sorted(admx_boring_set - cpp_set)
        only_cpp = sorted(cpp_set - admx_boring_set)
        if only_admx:
            errors.append(
                "Boring ADMX policies missing from policy_mapping.cc: "
                + ", ".join(only_admx)
            )
        if only_cpp:
            errors.append(
                "policy_mapping.cc entries missing from boring-browser.admx: "
                + ", ".join(only_cpp)
            )

    prefs_h_text = boring_prefs_h.read_text(encoding="utf-8")
    for spec in cpp_specs:
        if f'"{spec.pref_path}"' not in prefs_h_text:
            errors.append(
                f"policy_mapping.cc pref_path {spec.pref_path!r} (policy "
                f"{spec.policy_name!r}) is not declared in boring_prefs.h"
            )
        details = admx_boring_details.get(spec.policy_name)
        if details is None:
            continue
        if spec.value_type == "kBoolean":
            if not details["is_boolean"] or details["element_kinds"]:
                errors.append(
                    f"Policy {spec.policy_name!r} is kBoolean in policy_mapping.cc "
                    "but is not a boolean enabledValue/disabledValue policy in ADMX"
                )
            if (spec.min_value, spec.max_value) != (0, 1):
                errors.append(
                    f"Boolean policy {spec.policy_name!r} must have range [0, 1]"
                )
        elif spec.value_type == "kInteger":
            if details["is_boolean"] or "enum" not in details["element_kinds"]:
                errors.append(
                    f"Integer policy {spec.policy_name!r} must use an <enum> in ADMX"
                )
            expected_vals = list(range(spec.min_value, spec.max_value + 1))
            if details["enum_decimal_values"] != expected_vals:
                errors.append(
                    f"Integer policy {spec.policy_name!r} ADMX enum values "
                    f"{details['enum_decimal_values']} != C++ range {expected_vals}"
                )

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "chromium_policies": chromium_policies,
        "boring_policies": boring_policies,
        "cpp_policies": [s.policy_name for s in cpp_specs],
        "adml_string_count": len(adml_strings),
        "adml_presentation_count": len(adml_presentations),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Validate Boring Browser ADMX/ADML templates and C++ policy parity."
    )
    ap.add_argument("--admx", type=Path, default=DEFAULT_ADMX)
    ap.add_argument("--adml", type=Path, default=DEFAULT_ADML)
    ap.add_argument("--policy-mapping-cc", type=Path, default=DEFAULT_POLICY_MAPPING_CC)
    ap.add_argument("--policy-mapping-h", type=Path, default=DEFAULT_POLICY_MAPPING_H)
    ap.add_argument("--boring-prefs-h", type=Path, default=DEFAULT_BORING_PREFS_H)
    ap.add_argument("--json", action="store_true", help="Emit JSON result.")
    opts = ap.parse_args(argv)

    result = validate_all(
        admx_path=opts.admx,
        adml_path=opts.adml,
        policy_mapping_cc=opts.policy_mapping_cc,
        policy_mapping_h=opts.policy_mapping_h,
        boring_prefs_h=opts.boring_prefs_h,
    )

    if opts.json:
        print(json.dumps(result, indent=2))
    elif result["ok"]:
        print(
            "validate_admx: PASS "
            f"({len(result['chromium_policies'])} Chromium-native + "
            f"{len(result['boring_policies'])} Boring policies, "
            f"{result['adml_string_count']} ADML strings, "
            f"{result['adml_presentation_count']} presentations, "
            "1:1 C++ parity)"
        )
    else:
        print("validate_admx: FAIL", file=sys.stderr)
        for err in result["errors"]:
            print(f"  - {err}", file=sys.stderr)

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
