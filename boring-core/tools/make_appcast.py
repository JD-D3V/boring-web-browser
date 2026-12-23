#!/usr/bin/env python3
"""Write the update feed the browser reads to find new versions.

The feed is a small appcast XML file in the shape WinSparkle reads. Put
the file and the installer on any static host, for example GitHub
Releases, and point the browser at the file's address. The address must
be a fixed one that never mentions a version, or a browser two releases
behind has nowhere to look.

WinSparkle trusts an installer only when the enclosure carries an EdDSA
signature made with the key whose public half is compiled into the
browser. Give that signature with --ed-signature, or let this script
make it with --private-key-file (or BORING_UPDATE_KEY_FILE), which runs
`winsparkle-tool sign`. The key file's path is never printed.

With --check-key-from, the signature is also checked against the public
key the browser was built with, so a release signed with the wrong key
file is caught here and not on everyone's machine.

Usage:
  python make_appcast.py --installer dist\\BoringBrowser_..._installer_x64.exe \\
      --version 153.0.8010.52 --release 1 \\
      --base-url https://github.com/JD-D3V/boring-web-browser/releases/download/v1 \\
      --feed-url https://jd-d3v.github.io/boring-web-browser/appcast.xml \\
      --require-signature --out dist\\appcast.xml
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from product_name import NAME

TOOLS = Path(__file__).resolve().parent
DEFAULT_TOOL = TOOLS.parent / "third_party" / "winsparkle" / "winsparkle-tool.exe"

# Read when --private-key-file is not given, so the path can come from a
# secret without ever being typed into a log.
KEY_FILE_ENV = "BORING_UPDATE_KEY_FILE"

# The one address the browser reads, compiled into browser_updater.cc.
FEED_URL = "https://jd-d3v.github.io/boring-web-browser/appcast.xml"

BORING_NS = "https://jd-d3v.github.io/boring-web-browser/ns/appcast"
SUPPORTED_ARCHES = ("x64", "arm64")
OS_BY_ARCH: dict[str | None, str] = {
    None: "windows",
    "x64": "windows-x64",
    "arm64": "windows-arm64",
}

CONFIG_ERROR = 2

TEMPLATE = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" xmlns:boring="https://jd-d3v.github.io/boring-web-browser/ns/appcast">
  <channel>
    <title>{name} updates</title>
    <link>{feed_url}</link>
    <description>Updates for {name}</description>
    <language>en</language>
    <item>
      <title>Version {build_version}</title>
      <pubDate>{date}</pubDate>
      <description><![CDATA[{notes}]]></description>
      <enclosure url="{base_url}/{filename}"
                 sparkle:version="{build_version}"
                 sparkle:shortVersionString="{build_version}"
                 sparkle:os="{os_attr}"
                 boring:sha256="{sha256}"{extra}
                 length="{size}"
                 type="application/octet-stream" />{deltas_block}
    </item>
  </channel>
</rss>
"""

DEFAULT_NOTES = """<h2>What changed</h2>
<p>Security fixes from the latest Chromium, plus our own changes. See
the release notes on the project page.</p>"""

_UPDATE_KEY_LINE = re.compile(r'constexpr\s+char\s+kUpdateKey\[\]\s*=\s*"([^"]*)"\s*;')
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BORING_VERSION_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){4}$")


@dataclass(frozen=True)
class DeltaEntry:
    """One verified delta enclosure emitted inside <sparkle:deltas>."""

    delta_from_version: str
    url: str
    length_bytes: int
    sha256: str
    ed_signature: str | None = None
    delta_path: str | None = None


class SigningError(RuntimeError):
    """The installer could not be signed or its signature did not check out."""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Write the browser's update feed.")
    ap.add_argument("--installer", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument(
        "--base-url",
        required=True,
        help="where this version's installer is hosted, no trailing slash",
    )
    ap.add_argument(
        "--feed-url",
        required=True,
        help=(
            "the fixed address of this file, which must never mention a "
            "version: a browser two releases behind looks here"
        ),
    )
    ap.add_argument("--out", required=True)
    ap.add_argument("--notes", default=DEFAULT_NOTES)
    ap.add_argument(
        "--release",
        type=int,
        default=None,
        help=(
            "our release number on top of the Chromium version, the "
            "kBoringRelease the browser was built with. The browser "
            "compares <version>.<release> against the feed, so a fix to "
            "our own code on the same Chromium still counts as newer"
        ),
    )
    ap.add_argument(
        "--require-signature",
        action="store_true",
        help="refuse to write a feed without a signature (release use)",
    )
    signature = ap.add_mutually_exclusive_group()
    signature.add_argument(
        "--ed-signature",
        default=None,
        help="base64 EdDSA signature of the installer, from winsparkle-tool sign",
    )
    signature.add_argument(
        "--private-key-file",
        default=None,
        help=(
            "sign the installer with this EdDSA private key file. Defaults "
            f"to ${KEY_FILE_ENV} when that is set. Never printed"
        ),
    )
    ap.add_argument(
        "--winsparkle-tool",
        default=str(DEFAULT_TOOL),
        help="winsparkle-tool.exe, from get_winsparkle.py",
    )
    ap.add_argument(
        "--public-key",
        default=None,
        help="check the signature against this base64 public key",
    )
    ap.add_argument(
        "--check-key-from",
        default=None,
        metavar="BROWSER_UPDATER_CC",
        help=(
            "check the signature against kUpdateKey in this browser_updater.cc, "
            "the key the browser was built to trust"
        ),
    )
    ap.add_argument(
        "--installer-arguments",
        default=None,
        help="sparkle:installerArguments, for the local update test only",
    )
    ap.add_argument(
        "--arch",
        choices=SUPPORTED_ARCHES,
        default=None,
        help="target Windows architecture (x64 -> windows-x64, arm64 -> windows-arm64; omitted -> windows)",
    )
    ap.add_argument(
        "--delta",
        action="append",
        default=None,
        metavar="SPEC_OR_JSON",
        help=(
            "repeatable binary delta offer: either a make_delta.py --json-meta "
            "file path or FROM_VERSION:PATH:URL:SIG[:SHA256]"
        ),
    )
    return ap


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def decoded_length(value: str) -> int | None:
    """How many bytes a base64 string holds, or None if it is not base64."""
    try:
        return len(base64.b64decode(value.strip(), validate=True))
    except (binascii.Error, ValueError):
        return None


def is_ed25519_public_key(value: str) -> bool:
    return decoded_length(value) == 32


def is_ed25519_signature(value: str) -> bool:
    return decoded_length(value) == 64


def is_sha256_hex(value: str) -> bool:
    return bool(_SHA256_HEX_RE.match(value.strip()))


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    if not _BORING_VERSION_RE.match(version):
        return None
    parts = tuple(int(p) for p in version.split("."))
    if parts[0] < 1 or parts[4] < 1:
        return None
    return parts


def parse_delta_spec(spec: str, *, base_url: str | None = None) -> DeltaEntry:
    """Parse a repeatable --delta argument (JSON metadata path or colon spec).

    Colon spec syntax:
      FROM_VERSION:PATH:URL:SIG[:SHA256]
    Handles Windows drive letters in PATH (e.g. C:\\...) and ports in URL.
    """
    raw = spec.strip()
    if not raw:
        raise SigningError("empty --delta specification")

    candidate_path = Path(raw)
    if candidate_path.is_file() and candidate_path.suffix.lower() == ".json":
        try:
            meta = json.loads(candidate_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
            raise SigningError(f"could not read delta JSON metadata: {err}") from err
        if not isinstance(meta, dict):
            raise SigningError("delta JSON metadata must be an object")

        from_ver = str(meta.get("from_version") or meta.get("delta_from") or "").strip()
        delta_path_raw = str(meta.get("delta_path") or "").strip()
        delta_path: str | None = delta_path_raw or None
        url = str(meta.get("url") or "").strip()
        if not url and base_url:
            fname = str(
                meta.get("delta_filename")
                or (os.path.basename(delta_path) if delta_path else "")
            ).strip()
            if fname:
                url = f"{base_url.rstrip('/')}/{fname}"

        sig_raw = str(
            meta.get("delta_ed_signature") or meta.get("ed_signature") or ""
        ).strip()
        sig = sig_raw or None
        digest = (
            str(meta.get("delta_sha256") or meta.get("sha256") or "").strip().lower()
        )
        length_val = meta.get("delta_size", meta.get("length", 0))
        try:
            length_bytes = int(length_val)
        except (TypeError, ValueError) as err:
            raise SigningError("delta JSON length must be an integer") from err

        if delta_path and os.path.isfile(delta_path):
            actual_size = os.path.getsize(delta_path)
            actual_sha = sha256_of(delta_path).lower()
            if length_bytes <= 0:
                length_bytes = actual_size
            elif length_bytes != actual_size:
                raise SigningError("delta JSON size does not match file on disk")
            if not digest:
                digest = actual_sha
            elif digest != actual_sha:
                raise SigningError("delta JSON sha256 does not match file on disk")

        if not from_ver or not url:
            raise SigningError("delta JSON metadata must include from_version and url")
        if length_bytes <= 0:
            raise SigningError("delta length must be greater than zero")
        if not is_sha256_hex(digest):
            raise SigningError("delta metadata sha256 must be 64 hex characters")
        if sig is not None and not is_ed25519_signature(sig):
            raise SigningError("delta Ed25519 signature in JSON metadata is invalid")
        return DeltaEntry(
            delta_from_version=from_ver,
            url=url,
            length_bytes=length_bytes,
            sha256=digest,
            ed_signature=sig,
            delta_path=delta_path,
        )

    first_colon = raw.find(":")
    if first_colon <= 0:
        raise SigningError(
            "invalid --delta spec; expected FROM_VERSION:PATH:URL:SIG[:SHA256] or .json"
        )
    from_ver = raw[:first_colon].strip()
    rest = raw[first_colon + 1 :]

    scheme_idx = -1
    for marker in (":https://", ":http://"):
        idx = rest.find(marker)
        if idx >= 0 and (scheme_idx < 0 or idx < scheme_idx):
            scheme_idx = idx
    if scheme_idx < 0:
        raise SigningError(
            "invalid --delta spec: expected :https:// or :http:// URL field"
        )

    delta_path = rest[:scheme_idx].strip()
    url_and_tail = rest[scheme_idx + 1 :]
    if not delta_path or not os.path.isfile(delta_path):
        raise SigningError(f"delta file not found: {delta_path}")

    tail_sep = url_and_tail.rfind(":")
    if tail_sep <= 0:
        raise SigningError(
            "invalid --delta spec: expected :SIG (or :SIG:SHA256) after URL"
        )
    last_token = url_and_tail[tail_sep + 1 :].strip()
    prefix = url_and_tail[:tail_sep]

    explicit_sha: str | None = None
    if is_sha256_hex(last_token):
        explicit_sha = last_token.lower()
        sig_sep = prefix.rfind(":")
        if sig_sep <= 0:
            raise SigningError("invalid --delta spec: missing SIG before SHA256")
        sig_token = prefix[sig_sep + 1 :].strip()
        url = prefix[:sig_sep].strip()
    else:
        sig_token = last_token
        url = prefix.strip()

    if not url or not (url.startswith("https://") or url.startswith("http://")):
        raise SigningError("invalid --delta URL")

    actual_sha = sha256_of(delta_path).lower()
    if explicit_sha is not None and explicit_sha != actual_sha:
        raise SigningError("explicit --delta SHA-256 does not match delta file")
    digest = explicit_sha or actual_sha

    sig = sig_token or None
    if sig is not None and not is_ed25519_signature(sig):
        raise SigningError("--delta Ed25519 signature is not a valid base64 signature")

    size = os.path.getsize(delta_path)
    if size <= 0:
        raise SigningError("delta file must be non-empty")

    return DeltaEntry(
        delta_from_version=from_ver,
        url=url,
        length_bytes=size,
        sha256=digest,
        ed_signature=sig,
        delta_path=delta_path,
    )


def _render_deltas_block(
    deltas: Sequence[DeltaEntry] | None,
    *,
    build_version: str,
    os_attr: str,
) -> str:
    if not deltas:
        return ""
    target_tuple = _parse_version_tuple(build_version)
    lines = ["\n      <sparkle:deltas>"]
    for delta in deltas:
        from_ver = delta.delta_from_version.strip()
        if not from_ver:
            raise SigningError("delta_from_version cannot be empty")
        from_tuple = _parse_version_tuple(from_ver)
        if (
            target_tuple is not None
            and from_tuple is not None
            and not (from_tuple < target_tuple)
        ):
            raise SigningError(
                f"delta_from_version {from_ver} must be older than {build_version}"
            )
        if delta.length_bytes <= 0:
            raise SigningError("delta length_bytes must be positive")
        if not is_sha256_hex(delta.sha256):
            raise SigningError("delta sha256 must be 64 hex characters")
        extra_sig = ""
        if delta.ed_signature:
            if not is_ed25519_signature(delta.ed_signature):
                raise SigningError(
                    "delta ed_signature is not a valid Ed25519 signature"
                )
            extra_sig = "\n                   sparkle:edSignature=" + quoteattr(
                delta.ed_signature
            )
        lines.append(
            f"        <enclosure url={quoteattr(delta.url)}\n"
            f"                   sparkle:version={quoteattr(build_version)}\n"
            f"                   sparkle:deltaFrom={quoteattr(from_ver)}\n"
            f"                   sparkle:os={quoteattr(os_attr)}\n"
            f"                   boring:sha256={quoteattr(delta.sha256.strip().lower())}{extra_sig}\n"
            f'                   length="{delta.length_bytes}"\n'
            '                   type="application/octet-stream" />'
        )
    lines.append("      </sparkle:deltas>")
    return "\n".join(lines)


def read_update_key(path: str) -> str:
    """kUpdateKey from browser_updater.cc, or raise if it is not a real key."""
    text = Path(path).read_text(encoding="utf-8")
    found = _UPDATE_KEY_LINE.findall(text)
    if len(found) != 1:
        raise SigningError(f"expected one kUpdateKey in {path}, found {len(found)}")
    if not is_ed25519_public_key(found[0]):
        raise SigningError(
            "the browser was built without a real update key (kUpdateKey is "
            "still a placeholder), so no copy of it would ever read this feed"
        )
    return found[0]


def _hide(text: str, secret: str) -> str:
    return text.replace(secret, "***") if secret else text


def sign_installer(tool: str, key_file: str, installer: str) -> str:
    """Run winsparkle-tool sign and return the base64 signature.

    The key file's path is kept out of everything this raises or prints.
    """
    if not os.path.isfile(tool):
        raise SigningError(f"no winsparkle-tool at {tool}, run get_winsparkle.py")
    if not os.path.isfile(key_file):
        raise SigningError("the update key file is not there")
    done = subprocess.run(
        [tool, "sign", "--private-key-file", key_file, installer],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        said = _hide((done.stdout + done.stderr).strip(), key_file)
        raise SigningError(f"winsparkle-tool sign failed: {said}")
    signature = done.stdout.strip()
    if not is_ed25519_signature(signature):
        raise SigningError("winsparkle-tool sign did not print an EdDSA signature")
    return signature


def verify_signature(tool: str, public_key: str, signature: str, path: str) -> None:
    """Raise unless the signature is good for this file and this key."""
    if not os.path.isfile(tool):
        raise SigningError(f"no winsparkle-tool at {tool}, run get_winsparkle.py")
    done = subprocess.run(
        [tool, "verify", "--public-key", public_key, "--signature", signature, path],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        said = (done.stdout + done.stderr).strip()
        raise SigningError(
            "the signature does not check out against the key the browser "
            f"trusts, so every copy would refuse this update: {said}"
        )


def os_for_arch(arch: str | None) -> str:
    """Return the sparkle:os attribute value for arch (or generic 'windows')."""
    if arch is None:
        return OS_BY_ARCH[None]
    cleaned = arch.strip().lower()
    if cleaned not in SUPPORTED_ARCHES:
        raise ValueError(
            f"unsupported arch {arch!r}; expected one of {', '.join(SUPPORTED_ARCHES)}"
        )
    return OS_BY_ARCH[cleaned]


def render_feed(
    *,
    installer: str,
    version: str,
    base_url: str,
    feed_url: str,
    release: int | None = None,
    ed_signature: str | None = None,
    notes: str = DEFAULT_NOTES,
    installer_arguments: str | None = None,
    arch: str | None = None,
    sha256: str | None = None,
    deltas: Sequence[DeltaEntry] | None = None,
    now: datetime.datetime | None = None,
) -> str:
    """The appcast XML for one installer (with optional <sparkle:deltas>)."""
    build_version = version if release is None else f"{version}.{release}"
    os_attr = os_for_arch(arch)
    digest = (sha256 if sha256 is not None else sha256_of(installer)).strip().lower()
    extra = ""
    if ed_signature:
        extra += "\n                 sparkle:edSignature=" + quoteattr(ed_signature)
    if installer_arguments:
        extra += "\n                 sparkle:installerArguments=" + quoteattr(
            installer_arguments
        )
    deltas_block = _render_deltas_block(
        deltas, build_version=build_version, os_attr=os_attr
    )
    now = now or datetime.datetime.now(datetime.UTC)
    return TEMPLATE.format(
        name=escape(NAME),
        base_url=escape(base_url.rstrip("/")),
        feed_url=escape(feed_url),
        version=escape(version),
        build_version=escape(build_version),
        os_attr=escape(os_attr),
        sha256=escape(digest),
        filename=escape(os.path.basename(installer)),
        size=os.path.getsize(installer),
        extra=extra,
        deltas_block=deltas_block,
        date=now.strftime("%a, %d %b %Y %H:%M:%S +0000"),
        notes=notes,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)

    if not os.path.isfile(args.installer):
        print("no installer at " + args.installer, file=sys.stderr)
        return CONFIG_ERROR

    if any(part in args.feed_url for part in args.version.split("-")):
        print(
            "the feed address contains the version, so a browser on an "
            "older version would have nowhere to look: " + args.feed_url,
            file=sys.stderr,
        )
        return CONFIG_ERROR

    key_file = args.private_key_file
    if key_file is None and args.ed_signature is None:
        key_file = os.environ.get(KEY_FILE_ENV) or None

    try:
        public_key = args.public_key
        if args.check_key_from:
            built_in = read_update_key(args.check_key_from)
            if public_key and public_key != built_in:
                raise SigningError(
                    "--public-key is not the key the browser was built with"
                )
            public_key = built_in
        if public_key and not is_ed25519_public_key(public_key):
            raise SigningError("--public-key is not a base64 Ed25519 public key")

        signature = args.ed_signature
        if key_file:
            signature = sign_installer(args.winsparkle_tool, key_file, args.installer)
            print("signed the installer with the update key")
        elif signature and not is_ed25519_signature(signature):
            raise SigningError("--ed-signature is not a base64 EdDSA signature")

        if args.require_signature and not signature:
            raise SigningError(
                "refusing to write an unsigned feed: every browser that reads "
                "it would run an installer nobody vouched for"
            )
        if public_key and not signature:
            raise SigningError("a key to check against, but no signature to check")
        if public_key:
            verify_signature(
                args.winsparkle_tool, public_key, signature, args.installer
            )
            print("the signature checks out against the browser's key")

        delta_entries: list[DeltaEntry] = []
        for raw_delta in args.delta or ():
            entry = parse_delta_spec(raw_delta, base_url=args.base_url)
            entry_sig = entry.ed_signature
            if entry_sig is None and key_file and entry.delta_path:
                entry_sig = sign_installer(
                    args.winsparkle_tool, key_file, entry.delta_path
                )
            if args.require_signature and not entry_sig:
                raise SigningError(
                    "refusing to write an unsigned delta offer with --require-signature"
                )
            if public_key and entry_sig and entry.delta_path:
                verify_signature(
                    args.winsparkle_tool, public_key, entry_sig, entry.delta_path
                )
            delta_entries.append(
                DeltaEntry(
                    delta_from_version=entry.delta_from_version,
                    url=entry.url,
                    length_bytes=entry.length_bytes,
                    sha256=entry.sha256,
                    ed_signature=entry_sig,
                    delta_path=entry.delta_path,
                )
            )
    except (SigningError, OSError) as error:
        print(str(error), file=sys.stderr)
        return CONFIG_ERROR

    installer_sha256 = sha256_of(args.installer)
    try:
        xml = render_feed(
            installer=args.installer,
            version=args.version,
            base_url=args.base_url,
            feed_url=args.feed_url,
            release=args.release,
            ed_signature=signature,
            notes=args.notes,
            installer_arguments=args.installer_arguments,
            arch=args.arch,
            sha256=installer_sha256,
            deltas=delta_entries or None,
        )
    except (SigningError, ValueError, OSError) as error:
        print(str(error), file=sys.stderr)
        return CONFIG_ERROR

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(xml)

    print("wrote", args.out)
    print("installer size:", os.path.getsize(args.installer))
    print("sha256:", installer_sha256)
    if not signature:
        # WinSparkle authenticates an update by the EdDSA signature on
        # the enclosure, not by the installer's Authenticode signature.
        # Without one, anything that can answer for the feed's host can
        # hand the browser a different installer.
        print()
        print("WARNING: no signature, so this feed is unauthenticated.")
        print("See docs/release/UPDATER.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
