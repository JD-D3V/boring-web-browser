#!/usr/bin/env python3
"""Build, validate, and ECDSA-sign uBlock Origin scriptlet hot-update bundles.

Keeps scriptlets strictly separated from the daily automated filter-list bundle
(lists.json / tag "lists" never carries resources.json). This tool builds
resources.json exclusively from the pinned uBlock Origin tag, tarball SHA-256,
and git commit in get_ubo_resources.py, runs strict supply-chain validation
(schema, size cap, scriptlet-name allowlist, forbidden-API lint, and optional
Rust boring_resources_new parse check), and emits:

  resources.json              uBO scriptlets and $redirect stubs (<= 2 MB)
  NOTICES-uBlock-resources.txt GPL-3.0 licence notice and commit provenance
  scriptlets.json             Signed manifest with version, uBO tag/commit,
                              size, SHA-256, and min_engine_crate_version
  scriptlets.json.sig         ECDSA P-256 SHA-256 signature over the exact
                              bytes of scriptlets.json

Usage:
  python publish_scriptlets.py --out DIR [--previous DIR] [--version N]
                               [--sign-key PEM | --unsigned] [--node PATH]
                               [--lib PATH] [--require-engine-check]
  python publish_scriptlets.py --sign-bundle DIR [--sign-key PEM]
                               [--lib PATH] [--require-engine-check]
  python publish_scriptlets.py --validate-only DIR [--lib PATH]
                               [--require-engine-check]
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile

from get_filterlists import FeedError, fetch_url, utc_stamp, version_for
from get_ubo_resources import (
    FUNCTION_RE,
    MIME_BY_EXTENSION,
    MIN_REDIRECTS,
    MIN_SCRIPTLETS,
    NOTICE_NAME,
    REQUIRED_NAMES,
    SCRIPTLET_FIELDS,
    TRUSTED_PERMISSION,
    UBO_COMMIT,
    UBO_TAG,
    Built,
    FormatError,
    check_resources,
    default_node,
    notice_text,
)
from get_ubo_resources import build as build_ubo_resources
from publish_lists import (
    RUST_DIR,
    SIGNING_KEY_ENV,
    RefusedError,
    move_into_place,
    resolve_key,
    sign_manifest,
)

MANIFEST_NAME = "scriptlets.json"
SIGNATURE_NAME = "scriptlets.json.sig"
RESOURCES_NAME = "resources.json"

# Hard 2 MB size cap matching components/boring/lists/list_paths.h.
MAX_RESOURCES_BYTES = 2 * 1024 * 1024
MAX_RESOURCE_ENTRIES = 2048

# Minimum adblock-rust crate version required by this resources.json format.
MIN_ENGINE_CRATE_VERSION = "0.13.3"

# Expected production publishing key ID (ECDSA P-256, compiled into list_updater.cc).
PRODUCTION_KEY_ID = "9ae7a55e96128e93"

LIB_ENV = "BORING_ADBLOCK_LIB"

ALLOWED_RESOURCE_KEYS = frozenset(
    {"name", "aliases", "kind", "content", "dependencies", "permission"}
)
ALLOWED_MIMES = frozenset(
    set(MIME_BY_EXTENSION.values()) | {"fn/javascript", "application/octet-stream"}
)
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,127}$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")

# Explicit scriptlet, helper, and redirect resource allowlist from pinned
# uBlock Origin 1.75.0 (98 scriptlets, 53 .fn helpers, 46 redirects = 197).
# Any resource name outside this reviewed set is refused so a compromised or
# tampered upstream source cannot smuggle an arbitrary scriptlet into users'
# browsers.
ALLOWED_SCRIPTLET_NAMES = frozenset(
    {
        "abort-current-script.js",
        "abort-on-property-read.js",
        "abort-on-property-write.js",
        "abort-on-stack-trace.js",
        "adjust-setInterval.js",
        "adjust-setTimeout.js",
        "alert-buster.js",
        "break-on-call.js",
        "call-nothrow.js",
        "close-window.js",
        "disable-newtab-links.js",
        "edit-element-object.js",
        "edit-inbound-object.js",
        "edit-object-on-getter.js",
        "edit-object-on-setter.js",
        "edit-outbound-object.js",
        "edit-this-object.js",
        "evaldata-prune.js",
        "freeze-element-property.js",
        "href-sanitizer.js",
        "json-edit-fetch-request.js",
        "json-edit-fetch-response.js",
        "json-edit-xhr-request.js",
        "json-edit-xhr-response.js",
        "json-edit.js",
        "json-prune-fetch-response.js",
        "json-prune-xhr-response.js",
        "json-prune.js",
        "jsonl-edit-fetch-response.js",
        "jsonl-edit-xhr-response.js",
        "m3u-prune.js",
        "mpegdash-prune.js",
        "multiup.js",
        "noeval-if.js",
        "nowebrtc.js",
        "overlay-buster.js",
        "prevent-addEventListener.js",
        "prevent-bab.js",
        "prevent-canvas.js",
        "prevent-clipboard-write.js",
        "prevent-dialog.js",
        "prevent-fetch.js",
        "prevent-innerHTML.js",
        "prevent-navigation.js",
        "prevent-refresh.js",
        "prevent-requestAnimationFrame.js",
        "prevent-setInterval.js",
        "prevent-setTimeout.js",
        "prevent-window-open.js",
        "prevent-xhr.js",
        "proxy-apply-config.js",
        "remove-attr.js",
        "remove-class.js",
        "remove-cookie.js",
        "remove-node-text.js",
        "set-attr.js",
        "set-constant.js",
        "set-cookie-reload.js",
        "set-cookie.js",
        "set-local-storage-item.js",
        "set-session-storage-item.js",
        "spoof-css.js",
        "trusted-click-element.js",
        "trusted-create-html.js",
        "trusted-edit-element-object.js",
        "trusted-edit-inbound-object.js",
        "trusted-edit-object-on-getter.js",
        "trusted-edit-object-on-setter.js",
        "trusted-edit-outbound-object.js",
        "trusted-edit-this-object.js",
        "trusted-json-edit-fetch-request.js",
        "trusted-json-edit-fetch-response.js",
        "trusted-json-edit-xhr-request.js",
        "trusted-json-edit-xhr-response.js",
        "trusted-json-edit.js",
        "trusted-jsonl-edit-fetch-response.js",
        "trusted-jsonl-edit-xhr-response.js",
        "trusted-override-element-method.js",
        "trusted-prevent-dom-bypass.js",
        "trusted-prevent-fetch.js",
        "trusted-prevent-xhr.js",
        "trusted-prune-inbound-object.js",
        "trusted-prune-outbound-object.js",
        "trusted-replace-argument.js",
        "trusted-replace-fetch-response.js",
        "trusted-replace-node-text.js",
        "trusted-replace-outbound-text.js",
        "trusted-replace-xhr-response.js",
        "trusted-set-attr.js",
        "trusted-set-constant.js",
        "trusted-set-cookie-reload.js",
        "trusted-set-cookie.js",
        "trusted-set-local-storage-item.js",
        "trusted-set-session-storage-item.js",
        "trusted-suppress-native-method.js",
        "webrtc-if.js",
        "window.name-defuser.js",
        "xml-prune.js",
    }
)

ALLOWED_HELPER_NAMES = frozenset(
    {
        "abort-current-script.fn",
        "arglist-parser.fn",
        "collate-fetch-arguments.fn",
        "edit-element-object.fn",
        "edit-inbound-object.fn",
        "edit-object-on-getter.fn",
        "edit-object-on-setter.fn",
        "edit-outbound-object.fn",
        "edit-this-object.fn",
        "generate-content.fn",
        "get-all-cookies.fn",
        "get-all-local-storage.fn",
        "get-cookie.fn",
        "get-exception-token.fn",
        "get-random-token.fn",
        "get-safe-cookie-values.fn",
        "json-edit-fetch-request.fn",
        "json-edit-fetch-response.fn",
        "json-edit-xhr-request.fn",
        "json-edit-xhr-response.fn",
        "json-edit.fn",
        "jsonl-edit-fetch-response.fn",
        "jsonl-edit-xhr-response.fn",
        "jsonl-edit.fn",
        "jsonpath.fn",
        "lookup-elements.fn",
        "match-object-properties.fn",
        "matches-stack-trace.fn",
        "modify-xhr-response.fn",
        "object-find-owner.fn",
        "object-prune.fn",
        "off-idle.fn",
        "on-idle.fn",
        "parse-properties-to-match.fn",
        "parse-replace.fn",
        "prevent-fetch.fn",
        "prevent-xhr.fn",
        "proxy-apply.fn",
        "proxy-tostring.fn",
        "range-parser.fn",
        "replace-fetch-response.fn",
        "replace-node-text.fn",
        "run-at-html-element.fn",
        "run-at.fn",
        "safe-self.fn",
        "set-attr.fn",
        "set-constant.fn",
        "set-cookie.fn",
        "set-local-storage-item.fn",
        "sleep.fn",
        "trap-property-access.fn",
        "urlskip.fn",
        "validate-constant.fn",
    }
)

ALLOWED_REDIRECT_NAMES = frozenset(
    {
        "1x1.gif",
        "2x2.png",
        "32x32.png",
        "3x2.png",
        "adthrive_abd.js",
        "amazon_ads.js",
        "amazon_apstag.js",
        "ampproject_v0.js",
        "chartbeat.js",
        "doubleclick_instream_ad_status.js",
        "empty",
        "fingerprint2.js",
        "fingerprint3.js",
        "google-analytics_analytics.js",
        "google-analytics_cx_api.js",
        "google-analytics_ga.js",
        "google-analytics_inpage_linkid.js",
        "google-ima-dai.js",
        "google-ima.js",
        "googlesyndication_adsbygoogle.js",
        "googletagservices_gpt.js",
        "hd-main.js",
        "nitropay_ads.js",
        "nobab2.js",
        "noeval-silent.js",
        "noeval.js",
        "nofab.js",
        "noop-0.1s.mp3",
        "noop-0.5s.mp3",
        "noop-1s.mp4",
        "noop-vast2.xml",
        "noop-vast3.xml",
        "noop-vast4.xml",
        "noop-vmap1.xml",
        "noop.css",
        "noop.html",
        "noop.js",
        "noop.json",
        "noop.txt",
        "outbrain-widget.js",
        "piano-analytics.js",
        "popads-dummy.js",
        "popads.js",
        "prebid-ads.js",
        "scorecardresearch_beacon.js",
        "sensors-analytics.js",
    }
)

ALLOWED_RESOURCE_NAMES = frozenset(
    ALLOWED_SCRIPTLET_NAMES | ALLOWED_HELPER_NAMES | ALLOWED_REDIRECT_NAMES
)

# Forbidden dangerous JS APIs and the exact uBO built-in templates that
# legitimately wrap, prune, or defuse each API. Any other scriptlet calling
# these APIs is refused.
FORBIDDEN_API_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"(?:\b(?:window|self|globalThis)\.)?\beval\s*\(")),
    (
        "Function",
        re.compile(r"\bnew\s+Function\b|(?<!\.)\bFunction\s*\("),
    ),
    (
        "fetch",
        re.compile(
            r"(?:\b(?:window|self|globalThis)\.)?\bfetch\s*\(|\b(?:window|self|globalThis)\.fetch\b"
        ),
    ),
    ("XMLHttpRequest", re.compile(r"\bXMLHttpRequest\b")),
    ("sendBeacon", re.compile(r"\bsendBeacon\b")),
    ("WebSocket", re.compile(r"\bWebSocket\b")),
)

SAFE_API_TEMPLATES: dict[str, frozenset[str]] = {
    "eval": frozenset(
        {"noeval.js", "noeval-if.js", "noeval-silent.js", "evaldata-prune.js"}
    ),
    "Function": frozenset(
        {
            "safe-self.fn",
            "proxy-apply.fn",
            "noeval-if.js",
        }
    ),
    "fetch": frozenset(
        {
            "safe-self.fn",
            "google-ima-dai.js",
            "json-prune-fetch-response.js",
            "m3u-prune.js",
            "prevent-fetch.fn",
            "prevent-fetch.js",
            "replace-fetch-response.fn",
            "trusted-replace-fetch-response.js",
            "xml-prune.js",
        }
    ),
    "XMLHttpRequest": frozenset(
        {
            "safe-self.fn",
            "generate-content.fn",
            "json-edit-xhr-request.fn",
            "json-edit-xhr-response.fn",
            "json-prune-xhr-response.js",
            "jsonl-edit-xhr-response.fn",
            "m3u-prune.js",
            "modify-xhr-response.fn",
            "prevent-xhr.fn",
            "prevent-xhr.js",
            "trusted-replace-xhr-response.js",
        }
    ),
    "sendBeacon": frozenset(
        {
            "prevent-xhr.fn",
            "prevent-fetch.fn",
            "trusted-suppress-native-method.js",
        }
    ),
    "WebSocket": frozenset({"safe-self.fn"}),
}

# Strip JS line and block comments before API linting while preserving string
# literals so a comment mentioning "fetch" never false-positives.
_JS_COMMENT_OR_STRING_RE = re.compile(
    r'"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|`(?:\\.|[^`\\])*`"
    r"|//[^\n]*"
    r"|/\*.*?\*/",
    re.DOTALL,
)


def strip_js_comments(source: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith("//"):
            return ""
        if token.startswith("/*"):
            return "\n" * token.count("\n")
        return token

    return _JS_COMMENT_OR_STRING_RE.sub(_replace, source)


def default_adblock_lib() -> str | None:
    env_path = os.environ.get(LIB_ENV)
    if env_path:
        return env_path
    lib_name = (
        "boring_adblock.dll"
        if os.name == "nt"
        else (
            "libboring_adblock.dylib"
            if sys.platform == "darwin"
            else "libboring_adblock.so"
        )
    )
    candidates = [
        os.path.join(RUST_DIR, "target", "release", lib_name),
        os.path.join(
            os.path.dirname(RUST_DIR),
            "components",
            "boring",
            "adblock",
            "lib",
            "boring_adblock.dll",
        ),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def check_with_rust_library(raw_bytes: bytes, lib_path: str) -> tuple[int, str]:
    """Parses resources.json through boring_resources_new in the Rust library."""
    if not os.path.isfile(lib_path):
        raise RefusedError(
            f"boring_adblock library not found at {lib_path}; cannot run "
            "boring_resources_new parse check"
        )
    try:
        lib = ctypes.CDLL(lib_path)
        lib.boring_resources_new.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.boring_resources_new.restype = ctypes.c_void_p
        lib.boring_resources_count.argtypes = [ctypes.c_void_p]
        lib.boring_resources_count.restype = ctypes.c_size_t
        lib.boring_resources_free.argtypes = [ctypes.c_void_p]
        lib.boring_resources_free.restype = None
        lib.boring_adblock_crate_version.argtypes = []
        lib.boring_adblock_crate_version.restype = ctypes.c_char_p
    except (OSError, AttributeError) as e:
        raise RefusedError(f"failed to load boring_adblock library: {e}") from e

    handle = lib.boring_resources_new(raw_bytes, len(raw_bytes))
    if not handle:
        raise RefusedError("boring_resources_new rejected resources.json")
    try:
        count = int(lib.boring_resources_count(handle))
    finally:
        lib.boring_resources_free(handle)
    crate_raw = lib.boring_adblock_crate_version()
    crate_version = crate_raw.decode("ascii", "replace") if crate_raw else ""
    if count <= 0:
        raise RefusedError("boring_resources_new loaded 0 resources")
    return count, crate_version


def lint_scriptlet_code(name: str, source: str) -> None:
    """Raises RefusedError when `source` uses forbidden APIs outside safe templates."""
    cleaned = strip_js_comments(source)
    for api_name, pattern in FORBIDDEN_API_PATTERNS:
        if pattern.search(cleaned) and name not in SAFE_API_TEMPLATES.get(
            api_name, frozenset()
        ):
            raise RefusedError(
                f"{name}: forbidden API {api_name!r} outside allowlisted uBO templates"
            )


def is_safe_alias(alias: object) -> bool:
    if not isinstance(alias, str) or not SAFE_ALIAS_RE.fullmatch(alias):
        return False
    return not (
        ".." in alias
        or "//" in alias
        or alias.startswith(("/", ":"))
        or alias.endswith(("/", ":"))
    )


def validate_resource_entry(
    entry: object,
    *,
    allowed_names: frozenset[str] = ALLOWED_RESOURCE_NAMES,
    require_scriptlet_function_names: frozenset[str] | None = None,
) -> tuple[str, str]:
    """Validates one serialized adblock-rust Resource entry.

    Returns (name, mime) on success or raises RefusedError.
    """
    if not isinstance(entry, dict):
        raise RefusedError("a resource entry is not a JSON object")
    unknown = set(entry) - ALLOWED_RESOURCE_KEYS
    if unknown:
        raise RefusedError(
            f"resource {entry.get('name')!r} has unknown fields {sorted(unknown)}"
        )

    name = entry.get("name")
    if not isinstance(name, str) or not SAFE_NAME_RE.fullmatch(name) or ".." in name:
        raise RefusedError(f"invalid resource name: {name!r}")
    if name not in allowed_names:
        raise RefusedError(f"resource {name!r} is not in the reviewed allowlist")

    aliases = entry.get("aliases")
    if not isinstance(aliases, list) or not all(is_safe_alias(a) for a in aliases):
        raise RefusedError(f"{name}: invalid aliases field")

    kind = entry.get("kind")
    if not isinstance(kind, dict) or set(kind) != {"mime"}:
        raise RefusedError(f"{name}: invalid kind field")
    mime = kind.get("mime")
    if not isinstance(mime, str) or mime not in ALLOWED_MIMES:
        raise RefusedError(f"{name}: disallowed MIME type {mime!r}")

    # Verify extension <-> MIME consistency so JS cannot masquerade as data.
    if name.endswith(".fn"):
        if mime != "fn/javascript":
            raise RefusedError(f"{name}: .fn helper must use mime fn/javascript")
    elif "." in name:
        ext = name.rsplit(".", 1)[-1]
        expected_mime = MIME_BY_EXTENSION.get(ext, "application/octet-stream")
        if mime != expected_mime:
            raise RefusedError(
                f"{name}: mime {mime!r} does not match extension .{ext} ({expected_mime!r})"
            )

    content_b64 = entry.get("content")
    allow_empty_content = name == "empty" and mime == "application/octet-stream"
    if not isinstance(content_b64, str) or (
        not content_b64 and not allow_empty_content
    ):
        raise RefusedError(f"{name}: missing base64 content")
    if content_b64:
        try:
            raw = base64.b64decode(content_b64.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError) as e:
            raise RefusedError(f"{name}: invalid base64 content") from e
    else:
        raw = b""

    deps = entry.get("dependencies", [])
    if not isinstance(deps, list) or not all(
        isinstance(d, str) and SAFE_NAME_RE.fullmatch(d) for d in deps
    ):
        raise RefusedError(f"{name}: invalid dependencies field")

    perm = entry.get("permission", 0)
    if (
        not isinstance(perm, int)
        or isinstance(perm, bool)
        or perm not in (0, TRUSTED_PERMISSION)
    ):
        raise RefusedError(f"{name}: invalid permission {perm!r}")

    if mime in ("application/javascript", "fn/javascript"):
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            raise RefusedError(f"{name}: JavaScript content is not valid UTF-8") from e
        if (
            require_scriptlet_function_names is not None
            and name in require_scriptlet_function_names
            and name.endswith(".js")
            and not FUNCTION_RE.match(source)
        ):
            raise RefusedError(f"{name}: scriptlet is not a named function")
        lint_scriptlet_code(name, source)

    return name, mime


def validate_resources_bundle(
    raw_bytes: bytes,
    *,
    allowed_names: frozenset[str] = ALLOWED_RESOURCE_NAMES,
    enforce_counts: bool = True,
    require_scriptlet_function_names: frozenset[str] | None = None,
    check_resources_fn=None,
) -> tuple[list[dict], int, int]:
    """Validates serialized resources.json bytes.

    Returns (resources, scriptlet_count, redirect_count) or raises RefusedError.
    """
    if not raw_bytes:
        raise RefusedError("resources.json is empty")
    if len(raw_bytes) > MAX_RESOURCES_BYTES:
        raise RefusedError(
            f"resources.json is {len(raw_bytes)} bytes, exceeding cap "
            f"{MAX_RESOURCES_BYTES} bytes"
        )
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise RefusedError(f"resources.json is not valid UTF-8 JSON: {e}") from e
    if not isinstance(parsed, list) or not parsed:
        raise RefusedError("resources.json must be a non-empty JSON array")
    if len(parsed) > MAX_RESOURCE_ENTRIES:
        raise RefusedError(
            f"resources.json has {len(parsed)} entries, exceeding cap {MAX_RESOURCE_ENTRIES}"
        )

    # Confirm SCRIPTLET_FIELDS & REQUIRED_NAMES remain intact from get_ubo_resources.
    if "name" not in SCRIPTLET_FIELDS or "fn" not in SCRIPTLET_FIELDS:
        raise RefusedError("unexpected SCRIPTLET_FIELDS schema")

    scriptlet_count = 0
    redirect_count = 0
    for entry in parsed:
        name, mime = validate_resource_entry(
            entry,
            allowed_names=allowed_names,
            require_scriptlet_function_names=require_scriptlet_function_names,
        )
        if mime == "fn/javascript" or name in ALLOWED_SCRIPTLET_NAMES:
            scriptlet_count += 1
        else:
            redirect_count += 1

    try:
        check_resources(parsed)
    except FormatError as e:
        raise RefusedError(str(e)) from e

    if enforce_counts:
        if scriptlet_count < MIN_SCRIPTLETS:
            raise RefusedError(
                f"only {scriptlet_count} scriptlets (floor {MIN_SCRIPTLETS})"
            )
        if redirect_count < MIN_REDIRECTS:
            raise RefusedError(
                f"only {redirect_count} redirect resources (floor {MIN_REDIRECTS})"
            )
    else:
        names = {e["name"] for e in parsed}
        for req in REQUIRED_NAMES:
            if req not in names:
                raise RefusedError(f"required resource {req} is missing")

    if check_resources_fn is not None:
        loaded_count, _crate_ver = check_resources_fn(raw_bytes)
        if loaded_count != len(parsed):
            raise RefusedError(
                f"boring_resources_new loaded {loaded_count} of {len(parsed)} resources"
            )

    return parsed, scriptlet_count, redirect_count


def read_previous_manifest(directory: str | None) -> dict | None:
    if not directory:
        return None
    path = os.path.join(directory, MANIFEST_NAME)
    try:
        with open(path, encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError):
        return None
    return manifest if isinstance(manifest, dict) else None


def validate_manifest_and_bundle_dir(
    directory: str,
    *,
    allowed_names: frozenset[str] = ALLOWED_RESOURCE_NAMES,
    enforce_counts: bool = True,
    check_resources_fn=None,
) -> tuple[dict, bytes]:
    """Validates scriptlets.json and resources.json in `directory`."""
    manifest_path = os.path.join(directory, MANIFEST_NAME)
    resources_path = os.path.join(directory, RESOURCES_NAME)
    if not os.path.isfile(manifest_path):
        raise RefusedError(f"no {MANIFEST_NAME} in {directory}")
    if not os.path.isfile(resources_path):
        raise RefusedError(f"no {RESOURCES_NAME} in {directory}")

    try:
        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError) as e:
        raise RefusedError(f"cannot read {MANIFEST_NAME}: {e}") from e
    if not isinstance(manifest, dict):
        raise RefusedError(f"{MANIFEST_NAME} must be a JSON object")

    ver = manifest.get("version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver <= 0:
        raise RefusedError(f"{MANIFEST_NAME}: invalid version {ver!r}")
    if manifest.get("file") != RESOURCES_NAME:
        raise RefusedError(f"{MANIFEST_NAME}: file must be {RESOURCES_NAME!r}")
    tag = manifest.get("ubo_tag")
    commit = manifest.get("ubo_commit")
    sha256 = manifest.get("sha256")
    size = manifest.get("size")
    min_crate = manifest.get("min_engine_crate_version")
    if not isinstance(tag, str) or not SAFE_TAG_RE.fullmatch(tag):
        raise RefusedError(f"{MANIFEST_NAME}: invalid ubo_tag {tag!r}")
    if not isinstance(commit, str) or not HEX_COMMIT_RE.fullmatch(commit):
        raise RefusedError(f"{MANIFEST_NAME}: invalid ubo_commit {commit!r}")
    if not isinstance(sha256, str) or not HEX_SHA256_RE.fullmatch(sha256):
        raise RefusedError(f"{MANIFEST_NAME}: invalid sha256 {sha256!r}")
    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or size <= 0
        or size > MAX_RESOURCES_BYTES
    ):
        raise RefusedError(f"{MANIFEST_NAME}: invalid size {size!r}")
    if not isinstance(min_crate, str) or not min_crate:
        raise RefusedError(f"{MANIFEST_NAME}: missing min_engine_crate_version")

    with open(resources_path, "rb") as f:
        raw_bytes = f.read(MAX_RESOURCES_BYTES + 1)
    if len(raw_bytes) != size:
        raise RefusedError(
            f"{RESOURCES_NAME} size is {len(raw_bytes)}, manifest says {size}"
        )
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != sha256:
        raise RefusedError(
            f"{RESOURCES_NAME} SHA-256 is {actual_sha}, manifest says {sha256}"
        )

    validate_resources_bundle(
        raw_bytes,
        allowed_names=allowed_names,
        enforce_counts=enforce_counts,
        check_resources_fn=check_resources_fn,
    )
    return manifest, raw_bytes


def resolve_engine_checker(args, check_resources_fn=None):
    if check_resources_fn is not None:
        return check_resources_fn
    lib_path = args.lib or default_adblock_lib()
    if lib_path and os.path.isfile(lib_path):
        return lambda raw: check_with_rust_library(raw, lib_path)
    if args.require_engine_check:
        raise RefusedError(
            "engine parse check requested (--require-engine-check) but "
            "boring_adblock library was not found"
        )
    return None


def build_bundle(
    args,
    fetch=fetch_url,
    *,
    built: Built | None = None,
    allowed_names: frozenset[str] = ALLOWED_RESOURCE_NAMES,
    enforce_counts: bool = True,
    check_resources_fn=None,
    now: datetime.datetime | None = None,
) -> int:
    previous_dir = args.previous or args.out
    previous = read_previous_manifest(previous_dir)

    today = (now or datetime.datetime.now(datetime.UTC)).date()
    version = args.version if args.version is not None else version_for(today)
    previous_version = (previous or {}).get("version")
    if isinstance(previous_version, int) and version <= previous_version:
        raise RefusedError(
            f"version {version} is not greater than published {previous_version}; "
            "scriptlet versions must increase strictly"
        )

    if built is None:
        try:
            built = build_ubo_resources(fetch=fetch, node=args.node)
        except (FeedError, FormatError) as e:
            raise RefusedError(str(e)) from e

    raw_text = built.json_text()
    raw_bytes = raw_text.encode("utf-8")
    checker = resolve_engine_checker(args, check_resources_fn)
    scriptlet_names = frozenset(
        e["name"] for e in built.resources[: built.scriptlets] if "name" in e
    )
    _, scriptlet_count, redirect_count = validate_resources_bundle(
        raw_bytes,
        allowed_names=allowed_names,
        enforce_counts=enforce_counts,
        require_scriptlet_function_names=scriptlet_names,
        check_resources_fn=checker,
    )

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    fetched_at = utc_stamp(now or datetime.datetime.now(datetime.UTC))
    notice = notice_text(
        built.licence_text, fetched_at, sha256, (built.scriptlets, built.redirects)
    )

    manifest = {
        "version": version,
        "updated": today.isoformat(),
        "ubo_tag": UBO_TAG,
        "ubo_commit": UBO_COMMIT,
        "min_engine_crate_version": MIN_ENGINE_CRATE_VERSION,
        "file": RESOURCES_NAME,
        "size": len(raw_bytes),
        "sha256": sha256,
        "resources": len(built.resources),
        "scriptlets": scriptlet_count,
        "redirects": redirect_count,
        "notice": NOTICE_NAME,
    }

    work = tempfile.mkdtemp(prefix="boring-scriptlets-")
    try:
        staging = os.path.join(work, "bundle")
        os.makedirs(staging)

        resources_path = os.path.join(staging, RESOURCES_NAME)
        with open(resources_path, "wb") as f:
            f.write(raw_bytes)
        with open(
            os.path.join(staging, NOTICE_NAME), "w", encoding="utf-8", newline="\n"
        ) as f:
            f.write(notice)
        manifest_path = os.path.join(staging, MANIFEST_NAME)
        with open(manifest_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(manifest, f, indent=2)
            f.write("\n")

        # Re-read and verify staged files match manifest before signing/moving.
        validate_manifest_and_bundle_dir(
            staging,
            allowed_names=allowed_names,
            enforce_counts=enforce_counts,
            check_resources_fn=checker,
        )

        names = [RESOURCES_NAME, NOTICE_NAME]
        if args.unsigned:
            print(
                "WARNING: publishing scriptlets without a signature (local testing only)."
            )
        else:
            signature = sign_manifest(manifest_path, resolve_key(args, work), work)
            with open(
                os.path.join(staging, SIGNATURE_NAME),
                "w",
                encoding="utf-8",
                newline="\n",
            ) as f:
                json.dump(signature, f, indent=2)
                f.write("\n")
            names.append(SIGNATURE_NAME)
            print("signed scriptlets manifest with key", signature["key"])

        # Resources and notice first, manifest last (fail-closed order).
        move_into_place(staging, args.out, [*names, MANIFEST_NAME])
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(
        f"scriptlets bundle version {version} (uBO {UBO_TAG} {UBO_COMMIT[:12]}): "
        f"{len(raw_bytes)} bytes, {len(built.resources)} resources, "
        f"sha256 {sha256[:12]}"
    )
    return 0


def sign_existing_bundle(
    args,
    *,
    allowed_names: frozenset[str] = ALLOWED_RESOURCE_NAMES,
    enforce_counts: bool = True,
    check_resources_fn=None,
) -> int:
    directory = args.sign_bundle
    checker = resolve_engine_checker(args, check_resources_fn)
    validate_manifest_and_bundle_dir(
        directory,
        allowed_names=allowed_names,
        enforce_counts=enforce_counts,
        check_resources_fn=checker,
    )
    manifest_path = os.path.join(directory, MANIFEST_NAME)
    work = tempfile.mkdtemp(prefix="boring-scriptlets-sign-")
    try:
        signature = sign_manifest(manifest_path, resolve_key(args, work), work)
        sig_path = os.path.join(directory, SIGNATURE_NAME)
        pending = sig_path + ".new"
        with open(pending, "w", encoding="utf-8", newline="\n") as f:
            json.dump(signature, f, indent=2)
            f.write("\n")
        os.replace(pending, sig_path)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print("signed scriptlets manifest with key", signature["key"])
    return 0


def main(
    argv: list[str] | None = None,
    *,
    fetch=fetch_url,
    built: Built | None = None,
    allowed_names: frozenset[str] = ALLOWED_RESOURCE_NAMES,
    enforce_counts: bool = True,
    check_resources_fn=None,
    now: datetime.datetime | None = None,
) -> int:
    ap = argparse.ArgumentParser(description="Build and sign Boring scriptlet bundles.")
    ap.add_argument("--out", help="Output directory for the scriptlets bundle")
    ap.add_argument(
        "--previous",
        help="Previous published scriptlets directory for strict monotonic version check",
    )
    ap.add_argument("--version", type=int, help="Override bundle version number")
    ap.add_argument("--node", default=default_node(), help="Path to node executable")
    ap.add_argument(
        "--lib", help=f"Path to boring_adblock shared library (or {LIB_ENV})"
    )
    ap.add_argument(
        "--require-engine-check",
        action="store_true",
        help="Fail closed if boring_adblock library is not available for boring_resources_new check",
    )
    ap.add_argument(
        "--sign-key",
        help=f"Path to ECDSA P-256 signing key PEM (else {SIGNING_KEY_ENV})",
    )
    ap.add_argument(
        "--unsigned",
        action="store_true",
        help="Build without signing (for build job before reviewed publish job)",
    )
    ap.add_argument(
        "--sign-bundle",
        help="Validate and sign an already-built scriptlets bundle directory",
    )
    ap.add_argument(
        "--validate-only",
        help="Validate an existing scriptlets bundle directory and exit",
    )
    args = ap.parse_args(argv)

    try:
        if args.validate_only:
            checker = resolve_engine_checker(args, check_resources_fn)
            validate_manifest_and_bundle_dir(
                args.validate_only,
                allowed_names=allowed_names,
                enforce_counts=enforce_counts,
                check_resources_fn=checker,
            )
            print("scriptlets bundle valid:", args.validate_only)
            return 0
        if args.sign_bundle:
            return sign_existing_bundle(
                args,
                allowed_names=allowed_names,
                enforce_counts=enforce_counts,
                check_resources_fn=check_resources_fn,
            )
        if not args.out:
            ap.error(
                "--out is required unless --sign-bundle or --validate-only is given"
            )
        return build_bundle(
            args,
            fetch=fetch,
            built=built,
            allowed_names=allowed_names,
            enforce_counts=enforce_counts,
            check_resources_fn=check_resources_fn,
            now=now,
        )
    except RefusedError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
