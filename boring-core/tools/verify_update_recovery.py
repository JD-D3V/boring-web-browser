#!/usr/bin/env python3
"""Offline automatic update verification, downgrade protection, and recovery harness.

Simulates real Sparkle appcast delivery, Ed25519 + SHA-256 verification,
strict monotonic 5-part Boring version enforcement, HTTPS URL pinning,
mid-stream download truncation, exponential backoff, and profile-safe
recovery entirely offline over 127.0.0.1 loopback and temporary directories.

Zero live network calls. Zero third-party Python packages. Zero visible browser
windows.

Usage:
  python boring-core/tools/verify_update_recovery.py
  python boring-core/tools/verify_update_recovery.py --json
  python boring-core/tools/verify_update_recovery.py --markdown
  python boring-core/tools/verify_update_recovery.py --list
  python boring-core/tools/verify_update_recovery.py --scenario partial_download_retry_recovery
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import datetime
import email.utils
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import socket
import sys
import tempfile
import threading
import xml.etree.ElementTree as ElementTree
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

SCHEMA_VERSION = 1

SPARKLE_NS = "http://www.andymatuschak.org/xml-namespaces/sparkle"
SPARKLE_TAG = f"{{{SPARKLE_NS}}}"

DEFAULT_ALLOWED_FEED_HOSTS: tuple[str, ...] = ("jd-d3v.github.io",)
DEFAULT_ALLOWED_ENCLOSURE_HOSTS: tuple[str, ...] = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "jd-d3v.github.io",
)

MAX_UPDATE_URL_LENGTH = 2048
MAX_INSTALLER_BYTES = 512 * 1024 * 1024

DEFAULT_BASE_BACKOFF_SECONDS = 300
DEFAULT_MAX_BACKOFF_SECONDS = 86400
DEFAULT_MAX_CONSECUTIVE_FAILURES = 3
DEFAULT_MAX_FEED_AGE_SECONDS = 30 * 86400
DEFAULT_MAX_FUTURE_SKEW_SECONDS = 86400
DEFAULT_CHECK_INTERVAL_SECONDS = 86400

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_CONFIG_ERROR = 2


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (stdlib only, zero third-party dependencies).

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = ((y * y - 1) * pow((_ED_D * y * y + 1) % _ED_P, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_BASE: tuple[int, int, int, int] = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_NEUTRAL: tuple[int, int, int, int] = (0, 1, 1, 0)


def _ed_point_add(
    p: tuple[int, int, int, int], q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_point_mul(
    scalar: int, point: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    acc = _ED_NEUTRAL
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return acc


def _ed_point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return ((x1 * z2 - x2 * z1) % _ED_P == 0) and ((y1 * z2 - y2 * z1) % _ED_P == 0)


def _ed_point_compress(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zinv = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zinv) % _ED_P
    ay = (y * zinv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_point_decompress(encoded: bytes) -> tuple[int, int, int, int] | None:
    if len(encoded) != 32:
        return None
    raw = int.from_bytes(encoded, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED_P)


def _ed_secret_expand(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    scalar, _ = _ed_secret_expand(seed)
    return _ed_point_compress(_ed_point_mul(scalar, _ED_BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign message with a 32-byte RFC 8032 Ed25519 seed (returns 64 bytes)."""
    scalar, prefix = _ed_secret_expand(seed)
    pub = _ed_point_compress(_ed_point_mul(scalar, _ED_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_bytes = _ed_point_compress(_ed_point_mul(r, _ED_BASE))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little")
        % _ED_L
    )
    s = (r + k * scalar) % _ED_L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature (strict canonical S < L)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _ed_point_decompress(public_key)
    if a_point is None:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    r_point = _ed_point_decompress(r_bytes)
    if r_point is None:
        return False
    k = (
        int.from_bytes(
            hashlib.sha512(r_bytes + public_key + message).digest(), "little"
        )
        % _ED_L
    )
    lhs = _ed_point_mul(s, _ED_BASE)
    rhs = _ed_point_add(r_point, _ed_point_mul(k, a_point))
    return _ed_point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Policy parity helpers (mirroring components/boring/update/update_policy.cc).

_CANONICAL_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_ESCAPE_RE = re.compile(r"%([0-9a-fA-F]{2})")


@dataclass(frozen=True, order=True)
class ChromiumVersion:
    major: int
    minor: int
    build: int
    patch: int

    def format(self) -> str:
        return f"{self.major}.{self.minor}.{self.build}.{self.patch}"


@dataclass(frozen=True, order=True)
class BoringVersion:
    chromium: ChromiumVersion
    boring_release: int

    def format(self) -> str:
        return f"{self.chromium.format()}.{self.boring_release}"


def parse_boring_version(text: str) -> BoringVersion | None:
    """Parse strict 5-part <major>.<minor>.<build>.<patch>.<boring_release>."""
    if not text or len(text) > 64:
        return None
    parts = text.split(".")
    if len(parts) != 5:
        return None
    nums: list[int] = []
    for part in parts:
        if not _CANONICAL_UINT_RE.match(part):
            return None
        val = int(part)
        if val > 0xFFFFFFFF:
            return None
        nums.append(val)
    if nums[0] < 1 or nums[4] < 1:
        return None
    return BoringVersion(
        chromium=ChromiumVersion(nums[0], nums[1], nums[2], nums[3]),
        boring_release=nums[4],
    )


def evaluate_version_upgrade(current: str, candidate: str) -> str:
    """Enforce strict monotonic upgrades and reject same-Chromium-version offers."""
    cur = parse_boring_version(current)
    if cur is None:
        return "reject_invalid_current_version"
    cand = parse_boring_version(candidate)
    if cand is None:
        return "reject_invalid_candidate_version"
    if cand < cur:
        return "reject_downgrade"
    if cand.chromium == cur.chromium:
        return "reject_same_chromium_version"
    return "allow"


def _strict_b64_decoded_len(encoded: str) -> int | None:
    if not encoded or len(encoded) % 4 != 0:
        return None
    if any(c in " \t\r\n" for c in encoded):
        return None
    try:
        raw = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None
    # Enforce canonical RFC 4648 zero pad bits by round-tripping.
    if base64.b64encode(raw).decode("ascii") != encoded:
        return None
    return len(raw)


def is_valid_ed25519_public_key_b64(value: str) -> bool:
    return _strict_b64_decoded_len(value) == 32


def is_valid_ed25519_signature_b64(value: str) -> bool:
    return _strict_b64_decoded_len(value) == 64


def is_valid_sha256_hex(value: str) -> bool:
    return bool(_SHA256_HEX_RE.match(value))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _percent_decode_once(text: str) -> str | None:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "%":
            if i + 2 >= n:
                return None
            hex_pair = text[i + 1 : i + 3]
            try:
                byte_val = int(hex_pair, 16)
            except ValueError:
                return None
            out.append(chr(byte_val))
            i += 3
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _is_valid_dns_or_ipv4_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if host[0] in ".-" or host[-1] in ".-" or ".." in host:
        return False
    prev_dot = False
    for idx, ch in enumerate(host):
        if ch == ".":
            if prev_dot or (idx > 0 and host[idx - 1] == "-"):
                return False
            prev_dot = True
            continue
        if ch == "-":
            if prev_dot:
                return False
            prev_dot = False
            continue
        if not (("a" <= ch <= "z") or ("0" <= ch <= "9")):
            return False
        prev_dot = False
    return True


def _is_dot_or_traversal_segment(segment: str) -> bool:
    return segment in (".", "..") or segment.startswith(("..;", ".;"))


def _has_suspicious_decoded_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code <= 0x1F or code == 0x7F or ch in ("/", "\\"):
            return True
    return False


def validate_pinned_url(
    url: str,
    allowed_hosts: Sequence[str],
    *,
    allow_localhost_http: bool = False,
) -> str:
    """Validate an HTTPS-only pinned feed/enclosure URL."""
    if not url or len(url) > MAX_UPDATE_URL_LENGTH:
        return "reject_malformed_url"
    for ch in url:
        code = ord(ch)
        if code <= 0x20 or code >= 0x7F:
            return "reject_malformed_url"
        if ch == "\\":
            return "reject_path_traversal"
        if ch == "#":
            return "reject_malformed_url"

    sep = url.find("://")
    if sep <= 0:
        return "reject_malformed_url"
    scheme = url[:sep].lower()
    if scheme not in ("https", "http"):
        return "reject_insecure_scheme"

    auth_start = sep + 3
    slash_idx = url.find("/", auth_start)
    q_idx = url.find("?", auth_start)
    if slash_idx == -1 or (q_idx != -1 and q_idx < slash_idx):
        return "reject_malformed_url"
    authority = url[auth_start:slash_idx]
    if not authority:
        return "reject_malformed_url"
    if "@" in authority:
        return "reject_url_credentials"

    is_ipv6 = False
    raw_port = ""
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return "reject_malformed_url"
        raw_host = authority[: close + 1]
        is_ipv6 = True
        if close + 1 < len(authority):
            if authority[close + 1] != ":":
                return "reject_malformed_url"
            raw_port = authority[close + 2 :]
            if not raw_port:
                return "reject_malformed_url"
    else:
        if authority.count(":") > 1:
            return "reject_malformed_url"
        if ":" in authority:
            raw_host, raw_port = authority.split(":", 1)
            if not raw_port:
                return "reject_malformed_url"
        else:
            raw_host = authority

    lower_host = raw_host.lower()
    loopback = lower_host in ("127.0.0.1", "localhost", "[::1]")
    if is_ipv6:
        if not loopback:
            return "reject_untrusted_host"
    elif not _is_valid_dns_or_ipv4_host(lower_host):
        return "reject_malformed_url"

    if scheme == "http" and not (allow_localhost_http and loopback):
        return "reject_insecure_scheme"

    if raw_port:
        if not _CANONICAL_UINT_RE.match(raw_port):
            return "reject_malformed_url"
        port_num = int(raw_port)
        if port_num < 1 or port_num > 65535:
            return "reject_malformed_url"
        if not (allow_localhost_http and loopback) and port_num != 443:
            return "reject_disallowed_port"

    if not (allow_localhost_http and loopback):
        allowed_set = {h.lower() for h in allowed_hosts}
        if lower_host not in allowed_set:
            return "reject_untrusted_host"

    path_and_query = url[slash_idx:]
    if "?" in path_and_query:
        path, query = path_and_query.split("?", 1)
    else:
        path, query = path_and_query, ""

    if len(path) < 2 or path.endswith("/"):
        return "reject_malformed_url"

    for seg in path[1:].split("/"):
        if not seg or _is_dot_or_traversal_segment(seg):
            return "reject_path_traversal"
        current = seg
        for _ in range(4):
            if "%" not in current:
                break
            dec = _percent_decode_once(current)
            if dec is None:
                return "reject_malformed_url"
            if _has_suspicious_decoded_chars(dec) or _is_dot_or_traversal_segment(dec):
                return "reject_path_traversal"
            if dec == current:
                break
            current = dec

    if query:
        current_q = query
        for _ in range(2):
            if "%" not in current_q:
                break
            dec_q = _percent_decode_once(current_q)
            if dec_q is None:
                return "reject_malformed_url"
            if dec_q == current_q:
                break
            current_q = dec_q
        for ch in current_q:
            code = ord(ch)
            if code <= 0x1F or code == 0x7F or ch == "\\":
                return "reject_path_traversal"
        if "../" in current_q or "/.." in current_q:
            return "reject_path_traversal"

    return "allow"


def is_feed_stale(
    feed_published_unix: int,
    now_unix: int,
    *,
    max_feed_age_seconds: int = DEFAULT_MAX_FEED_AGE_SECONDS,
    max_future_skew_seconds: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS,
) -> bool:
    if feed_published_unix <= 0 or now_unix <= 0:
        return True
    if now_unix >= feed_published_unix:
        return (now_unix - feed_published_unix) > max_feed_age_seconds
    return (feed_published_unix - now_unix) > max_future_skew_seconds


def compute_backoff_seconds(
    consecutive_failures: int,
    *,
    base_backoff_seconds: int = DEFAULT_BASE_BACKOFF_SECONDS,
    max_backoff_seconds: int = DEFAULT_MAX_BACKOFF_SECONDS,
) -> int:
    if consecutive_failures <= 0:
        return 0
    base = max(1, base_backoff_seconds)
    cap = max(base, max_backoff_seconds)
    delay = base
    for _ in range(1, consecutive_failures):
        if delay >= cap // 2:
            return cap
        delay *= 2
    return min(delay, cap)


_SECURITY_HOLD_FAILURES = frozenset(
    {
        "downgrade_blocked",
        "same_chromium_blocked",
        "invalid_url",
        "signature_mismatch",
        "digest_mismatch",
    }
)


@dataclass
class RecoveryState:
    phase: str = "healthy"
    last_failure: str = "none"
    consecutive_failures: int = 0
    last_attempt_unix_seconds: int = 0
    next_retry_unix_seconds: int = 0
    last_success_unix_seconds: int = 0
    last_feed_published_unix_seconds: int = 0
    profile_intact: bool = True
    last_known_good_version: str = ""
    rejected_candidate_version: str = ""

    def record_failure(
        self,
        failure: str,
        now_unix: int,
        candidate_version: str = "",
        *,
        base_backoff_seconds: int = DEFAULT_BASE_BACKOFF_SECONDS,
        max_backoff_seconds: int = DEFAULT_MAX_BACKOFF_SECONDS,
        max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    ) -> int:
        if failure == "none":
            return 0
        self.consecutive_failures += 1
        self.last_failure = failure
        self.last_attempt_unix_seconds = now_unix
        self.profile_intact = True
        if candidate_version:
            self.rejected_candidate_version = candidate_version
        backoff = compute_backoff_seconds(
            self.consecutive_failures,
            base_backoff_seconds=base_backoff_seconds,
            max_backoff_seconds=max_backoff_seconds,
        )
        self.next_retry_unix_seconds = now_unix + backoff
        threshold = max(1, max_consecutive_failures)
        if failure in _SECURITY_HOLD_FAILURES:
            self.phase = "security_hold"
        elif self.consecutive_failures >= threshold:
            self.phase = "rollback_recommended"
        elif failure == "stale_feed":
            self.phase = "stale_feed_warning"
        else:
            self.phase = "retrying_with_backoff"
        return backoff

    def record_success(
        self,
        installed_version: str,
        feed_published_unix: int,
        now_unix: int,
        *,
        normal_check_interval_seconds: int = DEFAULT_CHECK_INTERVAL_SECONDS,
    ) -> None:
        self.phase = "healthy"
        self.last_failure = "none"
        self.consecutive_failures = 0
        self.last_attempt_unix_seconds = now_unix
        self.last_success_unix_seconds = now_unix
        self.last_feed_published_unix_seconds = feed_published_unix
        self.profile_intact = True
        self.last_known_good_version = installed_version
        self.rejected_candidate_version = ""
        self.next_retry_unix_seconds = now_unix + max(1, normal_check_interval_seconds)

    def can_auto_retry_now(self, now_unix: int) -> bool:
        if self.phase == "rollback_recommended":
            return False
        return now_unix >= self.next_retry_unix_seconds

    def status_message(self) -> str:
        if self.phase == "healthy":
            if self.last_known_good_version:
                return (
                    f"Boring Browser {self.last_known_good_version} is up to date "
                    "and automatic update checks are working."
                )
            return "Automatic update checks are working normally."
        if self.phase == "retrying_with_backoff":
            if self.last_failure == "partial_download":
                return (
                    "The update download was interrupted before it finished. "
                    "Boring Browser cleaned up the incomplete file and will retry "
                    "automatically after a short wait."
                )
            if self.last_failure == "feed_unreachable":
                return (
                    "Could not reach the update feed. Boring Browser will retry "
                    "automatically after a short wait."
                )
            return (
                "The last update attempt did not finish. Boring Browser kept "
                "your current version working and will retry automatically after "
                "a short wait."
            )
        if self.phase == "stale_feed_warning":
            return (
                "The update feed looks older than expected, so Boring Browser did "
                "not apply an update yet. Your current version stays active."
            )
        if self.phase == "security_hold":
            messages = {
                "downgrade_blocked": (
                    "Blocked an update that offered an older version than the "
                    "browser already installed."
                ),
                "same_chromium_blocked": (
                    "Skipped an update on the same Chromium version because "
                    "Windows cannot replace files in use by the running browser."
                ),
                "invalid_url": (
                    "Blocked an update because its download address failed HTTPS "
                    "and host safety checks."
                ),
                "signature_mismatch": (
                    "Blocked an update because its Ed25519 signature did not "
                    "match the trusted Boring Browser signing key."
                ),
                "digest_mismatch": (
                    "Blocked an update because the downloaded file did not match "
                    "its expected SHA-256 checksum."
                ),
            }
            return messages.get(
                self.last_failure,
                "Blocked an update that did not pass verification checks.",
            )
        if self.phase == "rollback_recommended":
            return (
                f"Automatic updates paused after {self.consecutive_failures} "
                "failed attempts. Your current browser installation was left "
                "unchanged."
            )
        return "Update status is unavailable."

    def recovery_guidance(self) -> str:
        if self.phase == "healthy":
            return (
                "No action needed. Your bookmarks, preferences, and profile data "
                "stay intact across updates."
            )
        if self.phase == "retrying_with_backoff":
            return (
                "Keep browsing normally. Your bookmarks, preferences, and profile "
                "data were not changed. You can also run Check for updates again "
                "once your network connection is steady."
            )
        if self.phase == "stale_feed_warning":
            return (
                "Check your system clock and network connection, then try Check "
                "for updates again. Your bookmarks, preferences, and profile data "
                "were not changed."
            )
        if self.phase == "security_hold":
            return (
                "Do not install unverified packages. Your current version, "
                "bookmarks, preferences, and profile data were not touched. Wait "
                "for a verified release or compare SHA256SUMS.txt from the "
                "official release page."
            )
        if self.phase == "rollback_recommended":
            ver_note = (
                f"version {self.last_known_good_version}"
                if self.last_known_good_version
                else "your current working version"
            )
            return (
                f"Keep running {ver_note} while automatic retries stay paused. "
                "Your bookmarks, preferences, and profile data were not changed. "
                "To recover manually, close Boring Browser, download the official "
                "installer, verify its SHA-256 checksum against SHA256SUMS.txt, "
                "and run it."
            )
        return "Your bookmarks, preferences, and profile data were not changed."


# ---------------------------------------------------------------------------
# Appcast rendering & local fault-injecting loopback HTTP server.

_APPCAST_TEMPLATE = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="{ns}">
  <channel>
    <title>Boring Browser updates</title>
    <link>{feed_url}</link>
    <description>Updates for Boring Browser</description>
    <language>en</language>
    <item>
      <title>Version {build_version}</title>
      <pubDate>{pub_date}</pubDate>
      <description><![CDATA[<p>Security fixes and update test fixture.</p>]]></description>
      <enclosure url="{enclosure_url}"
                 sparkle:version="{build_version}"
                 sparkle:shortVersionString="{build_version}"
                 sparkle:os="windows"{sig_attr}
                 length="{size}"
                 type="application/octet-stream" />
    </item>
  </channel>
</rss>
"""


def format_rfc2822_utc(unix_seconds: int) -> str:
    dt = datetime.datetime.fromtimestamp(unix_seconds, tz=datetime.UTC)
    return email.utils.format_datetime(dt, usegmt=True)


def render_appcast_xml(
    *,
    feed_url: str,
    enclosure_url: str,
    build_version: str,
    size_bytes: int,
    published_unix_seconds: int,
    ed_signature: str | None = None,
) -> str:
    sig_attr = ""
    if ed_signature is not None:
        sig_attr = "\n                 sparkle:edSignature=" + quoteattr(ed_signature)
    return _APPCAST_TEMPLATE.format(
        ns=SPARKLE_NS,
        feed_url=escape(feed_url),
        enclosure_url=escape(enclosure_url),
        build_version=escape(build_version),
        pub_date=escape(format_rfc2822_utc(published_unix_seconds)),
        sig_attr=sig_attr,
        size=size_bytes,
    )


@dataclass
class FaultRoute:
    """Response specification for one path on the local loopback test server."""

    body: bytes
    content_type: str = "application/octet-stream"
    # Per-request behaviors in order; once exhausted, defaults to complete 200.
    # Entries may be:
    #   - "complete"
    #   - "http_503"
    #   - ("truncate", <bytes_to_send>)
    attempt_behaviors: list[Any] = field(default_factory=list)


@dataclass
class RecordedHttpRequest:
    path: str
    attempt_index: int
    status_code: int
    advertised_length: int
    bytes_sent: int
    truncated: bool


class LocalAppcastServer:
    """Strictly loopback (127.0.0.1) HTTP server with deterministic fault injection."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._routes: dict[str, FaultRoute] = {}
        self._attempt_counts: dict[str, int] = {}
        self.requests: list[RecordedHttpRequest] = []
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                with server._lock:
                    route = server._routes.get(path)
                    attempt = server._attempt_counts.get(path, 0)
                    server._attempt_counts[path] = attempt + 1

                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    with server._lock:
                        server.requests.append(
                            RecordedHttpRequest(path, attempt, 404, 0, 0, False)
                        )
                    return

                behavior: Any = "complete"
                if attempt < len(route.attempt_behaviors):
                    behavior = route.attempt_behaviors[attempt]

                if behavior == "http_503":
                    msg = b"service unavailable"
                    self.send_response(503)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(msg)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    with contextlib.suppress(OSError):
                        self.wfile.write(msg)
                        self.wfile.flush()
                    with server._lock:
                        server.requests.append(
                            RecordedHttpRequest(
                                path, attempt, 503, len(msg), len(msg), False
                            )
                        )
                    return

                body = route.body
                truncated = False
                to_send = body
                if isinstance(behavior, tuple) and behavior[0] == "truncate":
                    cut = max(0, min(len(body), int(behavior[1])))
                    to_send = body[:cut]
                    truncated = cut < len(body)

                self.send_response(200)
                self.send_header("Content-Type", route.content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                sent = 0
                with contextlib.suppress(OSError):
                    if to_send:
                        self.wfile.write(to_send)
                        self.wfile.flush()
                        sent = len(to_send)
                if truncated:
                    # Force abrupt connection close so client observes short read.
                    with contextlib.suppress(OSError):
                        self.connection.shutdown(socket.SHUT_WR)
                    self.close_connection = True

                with server._lock:
                    server.requests.append(
                        RecordedHttpRequest(
                            path, attempt, 200, len(body), sent, truncated
                        )
                    )

            def log_message(self, *args: Any) -> None:
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> LocalAppcastServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def set_routes(self, routes: dict[str, FaultRoute]) -> None:
        with self._lock:
            self._routes = dict(routes)
            self._attempt_counts = {}
            self.requests = []

    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def request_count(self, path: str | None = None) -> int:
        with self._lock:
            if path is None:
                return len(self.requests)
            return sum(1 for r in self.requests if r.path == path)


# ---------------------------------------------------------------------------
# Filesystem profile + installed-browser fixture.


class ProfileAndAppFixture:
    """Isolated temporary browser install + user profile fixture on disk."""

    def __init__(self, root: Path, initial_version: str) -> None:
        parsed = parse_boring_version(initial_version)
        if parsed is None:
            raise ValueError(f"invalid initial_version: {initial_version!r}")
        self.root = root
        self.user_data = root / "UserData"
        self.default_profile = self.user_data / "Default"
        self.app_dir = root / "Application"
        self.staging_dir = root / "Staging"

        self.default_profile.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self._write_installed_app(parsed)
        self._seed_user_profile()

    def _write_installed_app(self, version: BoringVersion) -> None:
        ver_dir = self.app_dir / version.chromium.format() / "Installer"
        ver_dir.mkdir(parents=True, exist_ok=True)
        (ver_dir / "setup.exe").write_bytes(
            f"BORING-SETUP-{version.format()}".encode("ascii")
        )
        (self.app_dir / "chrome.exe").write_bytes(
            f"BORING-CHROME-{version.format()}".encode("ascii")
        )
        (self.app_dir / "CURRENT_VERSION.txt").write_text(
            version.format() + "\n", encoding="utf-8", newline="\n"
        )

    def _seed_user_profile(self) -> None:
        local_state = {
            "dns_over_https": {"mode": "secure"},
            "boring": {"install_integrity_canary": "keep-untouched"},
        }
        prefs = {
            "boring": {
                "list_updates": True,
                "reader_theme": "sepia",
                "shield_mode": "standard",
            },
            "profile": {"name": "Personal"},
        }
        bookmarks = {
            "version": 1,
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bookmarks bar",
                    "children": [
                        {
                            "type": "url",
                            "name": "Boring Docs",
                            "url": "https://example.invalid/docs",
                        },
                        {
                            "type": "url",
                            "name": "Local Reference",
                            "url": "https://example.invalid/ref",
                        },
                    ],
                }
            },
        }
        (self.user_data / "Local State").write_text(
            json.dumps(local_state, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (self.default_profile / "Preferences").write_text(
            json.dumps(prefs, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (self.default_profile / "Bookmarks").write_text(
            json.dumps(bookmarks, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )

    def current_version(self) -> str:
        return (
            (self.app_dir / "CURRENT_VERSION.txt").read_text(encoding="utf-8").strip()
        )

    def apply_verified_installer(
        self, candidate_version: str, installer_bytes: bytes
    ) -> None:
        """Apply a verified installer to Application/ only, never touching UserData/."""
        parsed = parse_boring_version(candidate_version)
        if parsed is None:
            raise ValueError(f"invalid candidate_version: {candidate_version!r}")
        self._write_installed_app(parsed)
        (self.app_dir / "LAST_APPLIED_SHA256.txt").write_text(
            sha256_hex(installer_bytes) + "\n", encoding="utf-8", newline="\n"
        )

    def snapshot_profile_hashes(self) -> dict[str, str]:
        hashes: dict[str, str] = {}
        for path in sorted(self.user_data.rglob("*")):
            if path.is_file():
                rel = path.relative_to(self.user_data).as_posix()
                hashes[rel] = sha256_hex(path.read_bytes())
        return hashes

    def staging_files(self) -> list[str]:
        if not self.staging_dir.exists():
            return []
        return sorted(
            p.relative_to(self.staging_dir).as_posix()
            for p in self.staging_dir.rglob("*")
            if p.is_file()
        )


# ---------------------------------------------------------------------------
# Offline updater verification client.


@dataclass
class AttemptOutcome:
    applied: bool
    decision: str
    failure_kind: str
    candidate_version: str
    sha256_ok: bool | None
    ed25519_ok: bool | None
    download_bytes_received: int
    expected_length_bytes: int
    backoff_seconds: int
    recovery_phase: str
    status_message: str
    recovery_guidance: str


def _fetch_loopback_bytes(
    url: str, *, timeout: float = 10.0
) -> tuple[int, int | None, bytes, bool]:
    """Fetch bytes strictly from 127.0.0.1 loopback.

    Returns (status_code, content_length, payload_bytes, truncated_flag).
    """
    prefix = "http://127.0.0.1:"
    if not url.startswith(prefix):
        raise ValueError(f"offline harness refuses non-loopback URL: {url!r}")
    rest = url[len(prefix) :]
    slash = rest.find("/")
    if slash <= 0:
        raise ValueError(f"malformed loopback URL: {url!r}")
    port = int(rest[:slash])
    path = rest[slash:]

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close"})
        resp = conn.getresponse()
        status = resp.status
        cl_header = resp.getheader("Content-Length")
        declared_len = int(cl_header) if cl_header is not None else None

        chunks: list[bytes] = []
        truncated = False
        try:
            while True:
                block = resp.read(4096)
                if not block:
                    break
                chunks.append(block)
        except http.client.IncompleteRead as exc:
            if exc.partial:
                chunks.append(exc.partial)
            truncated = True
        except OSError:
            truncated = True

        data = b"".join(chunks)
        if declared_len is not None and len(data) != declared_len:
            truncated = True
        return status, declared_len, data, truncated
    finally:
        conn.close()


def _parse_sha256sums(text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for line in text.splitlines():
        if "  " not in line:
            continue
        digest, name = line.split("  ", 1)
        mapping[name.strip()] = digest.strip().lower()
    return mapping


def _parse_pubdate_unix(pub_date_text: str) -> int:
    try:
        dt = email.utils.parsedate_to_datetime(pub_date_text.strip())
    except (TypeError, ValueError):
        return 0
    if dt is None:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.UTC)
    return int(dt.timestamp())


def run_update_attempt(
    *,
    fixture: ProfileAndAppFixture,
    recovery: RecoveryState,
    feed_url: str,
    pinned_public_key_b64: str,
    now_unix: int,
    sha256sums_url: str | None = None,
    allow_localhost_http: bool = True,
    max_feed_age_seconds: int = DEFAULT_MAX_FEED_AGE_SECONDS,
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
) -> AttemptOutcome:
    """Execute one full update check/verify/stage/apply cycle against loopback."""
    current_version = fixture.current_version()

    if not is_valid_ed25519_public_key_b64(pinned_public_key_b64):
        backoff = recovery.record_failure(
            "signature_mismatch",
            now_unix,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_invalid_public_key",
            failure_kind="signature_mismatch",
            candidate_version="",
            sha256_ok=None,
            ed25519_ok=False,
            download_bytes_received=0,
            expected_length_bytes=0,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    feed_url_decision = validate_pinned_url(
        feed_url,
        DEFAULT_ALLOWED_FEED_HOSTS,
        allow_localhost_http=allow_localhost_http,
    )
    if feed_url_decision != "allow":
        backoff = recovery.record_failure(
            "invalid_url",
            now_unix,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision=feed_url_decision,
            failure_kind="invalid_url",
            candidate_version="",
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=0,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    try:
        status, _, xml_bytes, xml_truncated = _fetch_loopback_bytes(feed_url)
    except OSError:
        backoff = recovery.record_failure(
            "feed_unreachable",
            now_unix,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_feed_unreachable",
            failure_kind="feed_unreachable",
            candidate_version="",
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=0,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    if status != 200 or xml_truncated:
        backoff = recovery.record_failure(
            "feed_unreachable",
            now_unix,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_feed_unreachable",
            failure_kind="feed_unreachable",
            candidate_version="",
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=0,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    try:
        root = ElementTree.fromstring(xml_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ElementTree.ParseError):
        backoff = recovery.record_failure(
            "feed_unreachable",
            now_unix,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_malformed_appcast",
            failure_kind="feed_unreachable",
            candidate_version="",
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=0,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    item = root.find("./channel/item")
    enclosure = item.find("enclosure") if item is not None else None
    pub_date_el = item.find("pubDate") if item is not None else None
    if item is None or enclosure is None:
        backoff = recovery.record_failure(
            "feed_unreachable",
            now_unix,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_malformed_appcast",
            failure_kind="feed_unreachable",
            candidate_version="",
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=0,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    candidate_version = enclosure.get(SPARKLE_TAG + "version", "")
    enclosure_url = enclosure.get("url", "")
    ed_sig_b64 = enclosure.get(SPARKLE_TAG + "edSignature", "")
    length_raw = enclosure.get("length", "0")
    try:
        expected_length = int(length_raw)
    except ValueError:
        expected_length = 0
    pub_unix = (
        _parse_pubdate_unix(pub_date_el.text or "") if pub_date_el is not None else 0
    )

    # 1. Strict monotonic version enforcement BEFORE any download.
    ver_decision = evaluate_version_upgrade(current_version, candidate_version)
    if ver_decision != "allow":
        fail_kind = (
            "downgrade_blocked"
            if ver_decision == "reject_downgrade"
            else "same_chromium_blocked"
            if ver_decision == "reject_same_chromium_version"
            else "invalid_url"
        )
        backoff = recovery.record_failure(
            fail_kind,
            now_unix,
            candidate_version,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision=ver_decision,
            failure_kind=fail_kind,
            candidate_version=candidate_version,
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=expected_length,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    # 2. Enclosure URL validation BEFORE any download.
    enc_decision = validate_pinned_url(
        enclosure_url,
        DEFAULT_ALLOWED_ENCLOSURE_HOSTS,
        allow_localhost_http=allow_localhost_http,
    )
    if enc_decision != "allow":
        backoff = recovery.record_failure(
            "invalid_url",
            now_unix,
            candidate_version,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision=enc_decision,
            failure_kind="invalid_url",
            candidate_version=candidate_version,
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=expected_length,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    # 3. Payload size & Ed25519 attribute format validation BEFORE download.
    if expected_length <= 0 or expected_length > MAX_INSTALLER_BYTES:
        backoff = recovery.record_failure(
            "invalid_url",
            now_unix,
            candidate_version,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_invalid_payload_length",
            failure_kind="invalid_url",
            candidate_version=candidate_version,
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=expected_length,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    if not ed_sig_b64:
        backoff = recovery.record_failure(
            "signature_mismatch",
            now_unix,
            candidate_version,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_missing_signature",
            failure_kind="signature_mismatch",
            candidate_version=candidate_version,
            sha256_ok=None,
            ed25519_ok=False,
            download_bytes_received=0,
            expected_length_bytes=expected_length,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    if not is_valid_ed25519_signature_b64(ed_sig_b64):
        backoff = recovery.record_failure(
            "signature_mismatch",
            now_unix,
            candidate_version,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_malformed_signature",
            failure_kind="signature_mismatch",
            candidate_version=candidate_version,
            sha256_ok=None,
            ed25519_ok=False,
            download_bytes_received=0,
            expected_length_bytes=expected_length,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    # 4. Feed freshness validation BEFORE download.
    if is_feed_stale(
        pub_unix,
        now_unix,
        max_feed_age_seconds=max_feed_age_seconds,
    ):
        backoff = recovery.record_failure(
            "stale_feed",
            now_unix,
            candidate_version,
            max_consecutive_failures=max_consecutive_failures,
        )
        return AttemptOutcome(
            applied=False,
            decision="reject_stale_feed",
            failure_kind="stale_feed",
            candidate_version=candidate_version,
            sha256_ok=None,
            ed25519_ok=None,
            download_bytes_received=0,
            expected_length_bytes=expected_length,
            backoff_seconds=backoff,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )

    # 5. Optional SHA256SUMS.txt lookup before download.
    expected_sha256: str | None = None
    filename = os.path.basename(enclosure_url.split("?", 1)[0])
    if sha256sums_url is not None:
        try:
            s_code, _, s_bytes, s_trunc = _fetch_loopback_bytes(sha256sums_url)
        except OSError:
            s_code, s_bytes, s_trunc = 0, b"", True
        if s_code != 200 or s_trunc:
            backoff = recovery.record_failure(
                "feed_unreachable",
                now_unix,
                candidate_version,
                max_consecutive_failures=max_consecutive_failures,
            )
            return AttemptOutcome(
                applied=False,
                decision="reject_missing_sha256",
                failure_kind="feed_unreachable",
                candidate_version=candidate_version,
                sha256_ok=False,
                ed25519_ok=None,
                download_bytes_received=0,
                expected_length_bytes=expected_length,
                backoff_seconds=backoff,
                recovery_phase=recovery.phase,
                status_message=recovery.status_message(),
                recovery_guidance=recovery.recovery_guidance(),
            )
        sums = _parse_sha256sums(s_bytes.decode("ascii", errors="replace"))
        expected_sha256 = sums.get(filename)
        if not expected_sha256 or not is_valid_sha256_hex(expected_sha256):
            backoff = recovery.record_failure(
                "digest_mismatch",
                now_unix,
                candidate_version,
                max_consecutive_failures=max_consecutive_failures,
            )
            return AttemptOutcome(
                applied=False,
                decision="reject_malformed_sha256",
                failure_kind="digest_mismatch",
                candidate_version=candidate_version,
                sha256_ok=False,
                ed25519_ok=None,
                download_bytes_received=0,
                expected_length_bytes=expected_length,
                backoff_seconds=backoff,
                recovery_phase=recovery.phase,
                status_message=recovery.status_message(),
                recovery_guidance=recovery.recovery_guidance(),
            )

    # 6. Download enclosure into an isolated Staging/*.part file.
    part_path = fixture.staging_dir / f"{filename}.part"
    try:
        try:
            dl_status, _, payload, dl_truncated = _fetch_loopback_bytes(enclosure_url)
        except OSError:
            backoff = recovery.record_failure(
                "partial_download",
                now_unix,
                candidate_version,
                max_consecutive_failures=max_consecutive_failures,
            )
            return AttemptOutcome(
                applied=False,
                decision="reject_partial_download",
                failure_kind="partial_download",
                candidate_version=candidate_version,
                sha256_ok=False,
                ed25519_ok=False,
                download_bytes_received=0,
                expected_length_bytes=expected_length,
                backoff_seconds=backoff,
                recovery_phase=recovery.phase,
                status_message=recovery.status_message(),
                recovery_guidance=recovery.recovery_guidance(),
            )

        part_path.write_bytes(payload)

        if dl_status != 200 or dl_truncated or len(payload) != expected_length:
            backoff = recovery.record_failure(
                "partial_download",
                now_unix,
                candidate_version,
                max_consecutive_failures=max_consecutive_failures,
            )
            return AttemptOutcome(
                applied=False,
                decision="reject_partial_download",
                failure_kind="partial_download",
                candidate_version=candidate_version,
                sha256_ok=False,
                ed25519_ok=False,
                download_bytes_received=len(payload),
                expected_length_bytes=expected_length,
                backoff_seconds=backoff,
                recovery_phase=recovery.phase,
                status_message=recovery.status_message(),
                recovery_guidance=recovery.recovery_guidance(),
            )

        # 7. Verify BOTH SHA-256 and Ed25519 over the exact staged bytes.
        actual_sha256 = sha256_hex(payload)
        sha_ok: bool | None = None
        if expected_sha256 is not None:
            sha_ok = hmac.compare_digest(actual_sha256.lower(), expected_sha256.lower())

        pub_bytes = base64.b64decode(pinned_public_key_b64)
        sig_bytes = base64.b64decode(ed_sig_b64)
        ed_ok = ed25519_verify(pub_bytes, payload, sig_bytes)

        if sha_ok is False:
            backoff = recovery.record_failure(
                "digest_mismatch",
                now_unix,
                candidate_version,
                max_consecutive_failures=max_consecutive_failures,
            )
            decision = (
                "reject_tampered_sha256_and_ed25519"
                if not ed_ok
                else "reject_sha256_mismatch"
            )
            return AttemptOutcome(
                applied=False,
                decision=decision,
                failure_kind="digest_mismatch",
                candidate_version=candidate_version,
                sha256_ok=False,
                ed25519_ok=ed_ok,
                download_bytes_received=len(payload),
                expected_length_bytes=expected_length,
                backoff_seconds=backoff,
                recovery_phase=recovery.phase,
                status_message=recovery.status_message(),
                recovery_guidance=recovery.recovery_guidance(),
            )

        if not ed_ok:
            backoff = recovery.record_failure(
                "signature_mismatch",
                now_unix,
                candidate_version,
                max_consecutive_failures=max_consecutive_failures,
            )
            return AttemptOutcome(
                applied=False,
                decision="reject_ed25519_signature",
                failure_kind="signature_mismatch",
                candidate_version=candidate_version,
                sha256_ok=sha_ok,
                ed25519_ok=False,
                download_bytes_received=len(payload),
                expected_length_bytes=expected_length,
                backoff_seconds=backoff,
                recovery_phase=recovery.phase,
                status_message=recovery.status_message(),
                recovery_guidance=recovery.recovery_guidance(),
            )

        # 8. All cryptographic and policy checks passed -> apply cleanly.
        fixture.apply_verified_installer(candidate_version, payload)
        recovery.record_success(candidate_version, pub_unix, now_unix)
        return AttemptOutcome(
            applied=True,
            decision="allow",
            failure_kind="none",
            candidate_version=candidate_version,
            sha256_ok=sha_ok,
            ed25519_ok=True,
            download_bytes_received=len(payload),
            expected_length_bytes=expected_length,
            backoff_seconds=0,
            recovery_phase=recovery.phase,
            status_message=recovery.status_message(),
            recovery_guidance=recovery.recovery_guidance(),
        )
    finally:
        with contextlib.suppress(FileNotFoundError):
            part_path.unlink()


# ---------------------------------------------------------------------------
# End-to-end offline scenarios.

_FIXED_NOW_UNIX = 1798000000  # 2026-12-23T04:26:40Z (deterministic offline clock)
_TRUSTED_SEED = hashlib.sha256(b"boring-offline-update-harness-trusted-key-v1").digest()
_ROGUE_SEED = hashlib.sha256(b"boring-offline-update-harness-rogue-key-v1").digest()


def _make_installer_payload(version: str, size: int = 16384) -> bytes:
    header = f"MZ-BORING-INSTALLER-FIXTURE-{version}\n".encode("ascii")
    body = hashlib.sha512(f"payload-body-{version}".encode("ascii")).digest()
    raw = header + (body * ((size // len(body)) + 1))
    return raw[:size]


def _installer_name(version: str) -> str:
    return f"BoringBrowser_{version}_installer_x64.exe"


@dataclass
class ScenarioResult:
    name: str
    passed: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)


def _setup_fixture_and_keys(
    work: Path, initial_version: str
) -> tuple[ProfileAndAppFixture, RecoveryState, dict[str, str], str]:
    fixture = ProfileAndAppFixture(work, initial_version)
    recovery = RecoveryState(last_known_good_version=initial_version)
    before_hashes = fixture.snapshot_profile_hashes()
    pub_b64 = base64.b64encode(ed25519_public_key(_TRUSTED_SEED)).decode("ascii")
    return fixture, recovery, before_hashes, pub_b64


def scenario_valid_signed_upgrade(server: LocalAppcastServer) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.112.1"
    payload = _make_installer_payload(candidate)
    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(payload),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-valid-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        out = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        profile_intact = fixture.snapshot_profile_hashes() == before
        leftovers = fixture.staging_files()
        final_version = fixture.current_version()

    passed = (
        out.applied
        and out.decision == "allow"
        and out.sha256_ok is True
        and out.ed25519_ok is True
        and out.recovery_phase == "healthy"
        and final_version == candidate
        and profile_intact
        and not leftovers
    )
    return ScenarioResult(
        name="valid_signed_upgrade",
        passed=passed,
        summary=(
            f"Valid Ed25519 + SHA-256 upgrade {current} -> {candidate} applied cleanly "
            "with profile untouched."
            if passed
            else f"Valid upgrade failed: {out.decision} (final={final_version})"
        ),
        details={
            "current": current,
            "candidate": candidate,
            "final_version": final_version,
            "profile_intact": profile_intact,
            "staging_leftovers": leftovers,
            "outcome": asdict(out),
        },
    )


def scenario_tampered_installer_byte_flip(server: LocalAppcastServer) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.112.1"
    clean_payload = _make_installer_payload(candidate)
    tampered = bytearray(clean_payload)
    tampered[len(tampered) // 2] ^= 0x01  # Single-bit flip, identical byte length.
    tampered_bytes = bytes(tampered)

    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, clean_payload)).decode(
        "ascii"
    )
    clean_digest = sha256_hex(clean_payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(clean_payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{clean_digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(tampered_bytes),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-tamper-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        out = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        profile_intact = fixture.snapshot_profile_hashes() == before
        leftovers = fixture.staging_files()
        final_version = fixture.current_version()

    passed = (
        not out.applied
        and out.decision == "reject_tampered_sha256_and_ed25519"
        and out.sha256_ok is False
        and out.ed25519_ok is False
        and out.recovery_phase == "security_hold"
        and final_version == current
        and profile_intact
        and not leftovers
    )
    return ScenarioResult(
        name="tampered_installer_byte_flip",
        passed=passed,
        summary=(
            "Single-bit tampered installer rejected by both SHA-256 and Ed25519; "
            "staging cleaned and profile untouched."
            if passed
            else f"Tamper test unexpected outcome: {out.decision}"
        ),
        details={
            "current": current,
            "candidate": candidate,
            "final_version": final_version,
            "profile_intact": profile_intact,
            "staging_leftovers": leftovers,
            "outcome": asdict(out),
        },
    )


def scenario_wrong_signing_key(server: LocalAppcastServer) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.112.1"
    payload = _make_installer_payload(candidate)
    filename = _installer_name(candidate)
    # Signed with a rogue key, even though SHA-256 matches the served bytes.
    rogue_sig_b64 = base64.b64encode(ed25519_sign(_ROGUE_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=rogue_sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(payload),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-wrongkey-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        out = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        profile_intact = fixture.snapshot_profile_hashes() == before
        leftovers = fixture.staging_files()
        final_version = fixture.current_version()

    passed = (
        not out.applied
        and out.decision == "reject_ed25519_signature"
        and out.sha256_ok is True
        and out.ed25519_ok is False
        and out.recovery_phase == "security_hold"
        and final_version == current
        and profile_intact
        and not leftovers
    )
    return ScenarioResult(
        name="wrong_signing_key",
        passed=passed,
        summary=(
            "Installer signed by an untrusted Ed25519 key rejected despite valid "
            "SHA-256; current version and profile untouched."
            if passed
            else f"Wrong-key test unexpected outcome: {out.decision}"
        ),
        details={
            "current": current,
            "candidate": candidate,
            "final_version": final_version,
            "profile_intact": profile_intact,
            "staging_leftovers": leftovers,
            "outcome": asdict(out),
        },
    )


def scenario_downgrade_attack(server: LocalAppcastServer) -> ScenarioResult:
    current = "159.0.8154.112.1"
    candidate = "159.0.8154.58.1"
    payload = _make_installer_payload(candidate)
    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(payload),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-downgrade-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        out = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        profile_intact = fixture.snapshot_profile_hashes() == before
        leftovers = fixture.staging_files()
        final_version = fixture.current_version()
        dl_requests = server.request_count(f"/files/{filename}")

    passed = (
        not out.applied
        and out.decision == "reject_downgrade"
        and out.failure_kind == "downgrade_blocked"
        and out.recovery_phase == "security_hold"
        and dl_requests == 0
        and final_version == current
        and profile_intact
        and not leftovers
    )
    return ScenarioResult(
        name="downgrade_attack",
        passed=passed,
        summary=(
            f"Downgrade offer {current} -> {candidate} blocked before download; "
            "profile untouched."
            if passed
            else f"Downgrade test unexpected outcome: {out.decision} (dl={dl_requests})"
        ),
        details={
            "current": current,
            "candidate": candidate,
            "final_version": final_version,
            "download_requests": dl_requests,
            "profile_intact": profile_intact,
            "staging_leftovers": leftovers,
            "outcome": asdict(out),
        },
    )


def scenario_same_chromium_version_offer(server: LocalAppcastServer) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.58.2"
    payload = _make_installer_payload(candidate)
    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(payload),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-samecr-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        out = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        profile_intact = fixture.snapshot_profile_hashes() == before
        leftovers = fixture.staging_files()
        final_version = fixture.current_version()
        dl_requests = server.request_count(f"/files/{filename}")

    passed = (
        not out.applied
        and out.decision == "reject_same_chromium_version"
        and out.failure_kind == "same_chromium_blocked"
        and out.recovery_phase == "security_hold"
        and dl_requests == 0
        and final_version == current
        and profile_intact
        and not leftovers
    )
    return ScenarioResult(
        name="same_chromium_version_offer",
        passed=passed,
        summary=(
            f"Same-Chromium offer {current} -> {candidate} rejected before download "
            "(Windows running-installer invariant enforced); profile untouched."
            if passed
            else f"Same-Chromium test unexpected outcome: {out.decision}"
        ),
        details={
            "current": current,
            "candidate": candidate,
            "final_version": final_version,
            "download_requests": dl_requests,
            "profile_intact": profile_intact,
            "staging_leftovers": leftovers,
            "outcome": asdict(out),
        },
    )


def scenario_partial_download_retry_recovery(
    server: LocalAppcastServer,
) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.112.1"
    payload = _make_installer_payload(candidate, size=16384)
    truncated_len = 6144
    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            # Attempt 1 drops mid-stream; Attempt 2 delivers the complete payload.
            f"/files/{filename}": FaultRoute(
                payload,
                attempt_behaviors=[("truncate", truncated_len), "complete"],
            ),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-partial-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)

        # Attempt 1: mid-stream truncation.
        out1 = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        after_fail_profile_ok = fixture.snapshot_profile_hashes() == before
        after_fail_leftovers = fixture.staging_files()
        after_fail_version = fixture.current_version()
        retry_blocked_early = not recovery.can_auto_retry_now(_FIXED_NOW_UNIX + 120)
        retry_ready_after_backoff = recovery.can_auto_retry_now(
            _FIXED_NOW_UNIX + DEFAULT_BASE_BACKOFF_SECONDS
        )

        # Attempt 2: after backoff elapses, complete download recovers cleanly.
        out2 = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX + DEFAULT_BASE_BACKOFF_SECONDS,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        final_profile_ok = fixture.snapshot_profile_hashes() == before
        final_leftovers = fixture.staging_files()
        final_version = fixture.current_version()

    passed = (
        not out1.applied
        and out1.decision == "reject_partial_download"
        and out1.download_bytes_received == truncated_len
        and out1.backoff_seconds == DEFAULT_BASE_BACKOFF_SECONDS
        and out1.recovery_phase == "retrying_with_backoff"
        and after_fail_version == current
        and after_fail_profile_ok
        and not after_fail_leftovers
        and retry_blocked_early
        and retry_ready_after_backoff
        and out2.applied
        and out2.decision == "allow"
        and out2.sha256_ok is True
        and out2.ed25519_ok is True
        and out2.recovery_phase == "healthy"
        and recovery.consecutive_failures == 0
        and final_version == candidate
        and final_profile_ok
        and not final_leftovers
    )
    return ScenarioResult(
        name="partial_download_retry_recovery",
        passed=passed,
        summary=(
            f"Truncated download ({truncated_len}/{len(payload)} bytes) cleaned up, "
            f"backed off {DEFAULT_BASE_BACKOFF_SECONDS}s, then recovered cleanly to "
            f"{candidate} with profile/bookmarks/prefs intact."
            if passed
            else "Partial download retry recovery did not satisfy all invariants."
        ),
        details={
            "attempt1": asdict(out1),
            "attempt2": asdict(out2),
            "after_fail_version": after_fail_version,
            "after_fail_profile_intact": after_fail_profile_ok,
            "after_fail_staging_leftovers": after_fail_leftovers,
            "retry_blocked_early": retry_blocked_early,
            "retry_ready_after_backoff": retry_ready_after_backoff,
            "final_version": final_version,
            "final_profile_intact": final_profile_ok,
            "final_staging_leftovers": final_leftovers,
        },
    )


def scenario_stale_feed_rejected(server: LocalAppcastServer) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.112.1"
    payload = _make_installer_payload(candidate)
    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    # Feed is 45 days old (beyond the 30-day freshness window).
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - (45 * 86400),
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(payload),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-stale-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        out = run_update_attempt(
            fixture=fixture,
            recovery=recovery,
            feed_url=f"{base}/appcast.xml",
            pinned_public_key_b64=pub_b64,
            now_unix=_FIXED_NOW_UNIX,
            sha256sums_url=f"{base}/SHA256SUMS.txt",
        )
        profile_intact = fixture.snapshot_profile_hashes() == before
        dl_requests = server.request_count(f"/files/{filename}")
        final_version = fixture.current_version()

    passed = (
        not out.applied
        and out.decision == "reject_stale_feed"
        and out.recovery_phase == "stale_feed_warning"
        and dl_requests == 0
        and final_version == current
        and profile_intact
        and "\u2014" not in out.status_message
        and "\u2014" not in out.recovery_guidance
    )
    return ScenarioResult(
        name="stale_feed_rejected",
        passed=passed,
        summary=(
            "Stale 45-day-old appcast rejected before download with plain-language "
            "warning; profile untouched."
            if passed
            else f"Stale feed test unexpected outcome: {out.decision}"
        ),
        details={
            "download_requests": dl_requests,
            "final_version": final_version,
            "profile_intact": profile_intact,
            "outcome": asdict(out),
        },
    )


def scenario_repeated_failures_rollback_guidance(
    server: LocalAppcastServer,
) -> ScenarioResult:
    current = "159.0.8154.58.1"
    candidate = "159.0.8154.112.1"
    payload = _make_installer_payload(candidate, size=16384)
    filename = _installer_name(candidate)
    sig_b64 = base64.b64encode(ed25519_sign(_TRUSTED_SEED, payload)).decode("ascii")
    digest = sha256_hex(payload)

    base = server.base_url()
    xml = render_appcast_xml(
        feed_url=f"{base}/appcast.xml",
        enclosure_url=f"{base}/files/{filename}",
        build_version=candidate,
        size_bytes=len(payload),
        published_unix_seconds=_FIXED_NOW_UNIX - 3600,
        ed_signature=sig_b64,
    )
    server.set_routes(
        {
            "/appcast.xml": FaultRoute(xml.encode("utf-8"), "application/xml"),
            "/SHA256SUMS.txt": FaultRoute(
                f"{digest}  {filename}\n".encode("ascii"), "text/plain"
            ),
            f"/files/{filename}": FaultRoute(
                payload,
                attempt_behaviors=[
                    ("truncate", 2048),
                    ("truncate", 4096),
                    "http_503",
                ],
            ),
        }
    )

    with tempfile.TemporaryDirectory(prefix="boring-upd-backoff-") as tmp:
        fixture, recovery, before, pub_b64 = _setup_fixture_and_keys(Path(tmp), current)
        now = _FIXED_NOW_UNIX
        outcomes: list[AttemptOutcome] = []
        for _ in range(3):
            out = run_update_attempt(
                fixture=fixture,
                recovery=recovery,
                feed_url=f"{base}/appcast.xml",
                pinned_public_key_b64=pub_b64,
                now_unix=now,
                sha256sums_url=f"{base}/SHA256SUMS.txt",
            )
            outcomes.append(out)
            now += out.backoff_seconds

        profile_intact = fixture.snapshot_profile_hashes() == before
        leftovers = fixture.staging_files()
        final_version = fixture.current_version()
        auto_retry_paused = not recovery.can_auto_retry_now(now + 100000)

    backoffs = [o.backoff_seconds for o in outcomes]
    phases = [o.recovery_phase for o in outcomes]
    last = outcomes[-1]
    passed = (
        backoffs == [300, 600, 1200]
        and phases
        == ["retrying_with_backoff", "retrying_with_backoff", "rollback_recommended"]
        and auto_retry_paused
        and final_version == current
        and profile_intact
        and not leftovers
        and current in last.recovery_guidance
        and "SHA256SUMS.txt" in last.recovery_guidance
        and "\u2014" not in last.status_message
        and "\u2014" not in last.recovery_guidance
    )
    return ScenarioResult(
        name="repeated_failures_rollback_guidance",
        passed=passed,
        summary=(
            "3 consecutive failures triggered exponential backoff (300s, 600s, 1200s), "
            "paused automatic retries, and surfaced safe rollback guidance."
            if passed
            else f"Backoff/rollback mismatch: backoffs={backoffs}, phases={phases}"
        ),
        details={
            "backoffs": backoffs,
            "phases": phases,
            "auto_retry_paused": auto_retry_paused,
            "final_version": final_version,
            "profile_intact": profile_intact,
            "staging_leftovers": leftovers,
            "final_status": last.status_message,
            "final_guidance": last.recovery_guidance,
        },
    )


def scenario_pinned_url_policy_hardening(server: LocalAppcastServer) -> ScenarioResult:
    del server  # Pure policy verification, zero network needed.
    cases: list[tuple[str, Sequence[str], str]] = [
        (
            "https://jd-d3v.github.io/boring-web-browser/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "allow",
        ),
        (
            "https://github.com/JD-D3V/boring-web-browser/releases/download/v6/BoringBrowser_159.0.8154.112.1_installer_x64.exe",
            DEFAULT_ALLOWED_ENCLOSURE_HOSTS,
            "allow",
        ),
        (
            "http://jd-d3v.github.io/boring-web-browser/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_insecure_scheme",
        ),
        (
            "https://user:pass@jd-d3v.github.io/boring-web-browser/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_url_credentials",
        ),
        (
            "https://jd-d3v.github.io@evil.invalid/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_url_credentials",
        ),
        (
            "https://jd-d3v.github.io.evil.invalid/boring-web-browser/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_untrusted_host",
        ),
        (
            "https://jd-d3v.github.io:8443/boring-web-browser/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_disallowed_port",
        ),
        (
            "https://jd-d3v.github.io/boring-web-browser/../evil/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_path_traversal",
        ),
        (
            "https://jd-d3v.github.io/boring-web-browser/%2e%2e/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_path_traversal",
        ),
        (
            "https://jd-d3v.github.io/boring-web-browser/%252e%252e/appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_path_traversal",
        ),
        (
            "https://jd-d3v.github.io/boring-web-browser\\..\\appcast.xml",
            DEFAULT_ALLOWED_FEED_HOSTS,
            "reject_path_traversal",
        ),
    ]
    mismatches: list[dict[str, str]] = []
    for url, hosts, expected in cases:
        got = validate_pinned_url(url, hosts, allow_localhost_http=False)
        if got != expected:
            mismatches.append({"url": url, "expected": expected, "got": got})

    passed = not mismatches
    return ScenarioResult(
        name="pinned_url_policy_hardening",
        passed=passed,
        summary=(
            f"All {len(cases)} pinned HTTPS feed/enclosure URL policy checks passed."
            if passed
            else f"{len(mismatches)} URL policy mismatch(es)"
        ),
        details={"checked": len(cases), "mismatches": mismatches},
    )


SCENARIOS: tuple[
    tuple[str, str, Callable[[LocalAppcastServer], ScenarioResult]], ...
] = (
    (
        "valid_signed_upgrade",
        "Valid Ed25519 + SHA-256 upgrade (159.0.8154.58.1 -> 159.0.8154.112.1) passes",
        scenario_valid_signed_upgrade,
    ),
    (
        "tampered_installer_byte_flip",
        "Tampered installer byte-flip rejected by SHA-256 and Ed25519",
        scenario_tampered_installer_byte_flip,
    ),
    (
        "wrong_signing_key",
        "Installer signed with wrong Ed25519 key rejected",
        scenario_wrong_signing_key,
    ),
    (
        "downgrade_attack",
        "Downgrade offer (159.0.8154.112.1 -> 159.0.8154.58.1) rejected before download",
        scenario_downgrade_attack,
    ),
    (
        "same_chromium_version_offer",
        "Same-Chromium-version offer (159.0.8154.58.1 -> 159.0.8154.58.2) rejected",
        scenario_same_chromium_version_offer,
    ),
    (
        "partial_download_retry_recovery",
        "Truncated download cleaned up, backed off, and recovered with profile intact",
        scenario_partial_download_retry_recovery,
    ),
    (
        "stale_feed_rejected",
        "Stale appcast rejected before download with recovery warning",
        scenario_stale_feed_rejected,
    ),
    (
        "repeated_failures_rollback_guidance",
        "Repeated failures apply exponential backoff and pause with rollback guidance",
        scenario_repeated_failures_rollback_guidance,
    ),
    (
        "pinned_url_policy_hardening",
        "HTTPS-only pinned URL policy rejects HTTP, credentials, bad hosts, traversal",
        scenario_pinned_url_policy_hardening,
    ),
)

SCENARIO_MAP: dict[str, Callable[[LocalAppcastServer], ScenarioResult]] = {
    name: fn for name, _, fn in SCENARIOS
}


def run_all_scenarios(
    selected: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Run all (or selected) offline scenarios against a loopback server."""
    if selected:
        unknown = [name for name in selected if name not in SCENARIO_MAP]
        if unknown:
            raise ValueError(f"unknown scenario(s): {', '.join(unknown)}")
        names = list(selected)
    else:
        names = [name for name, _, _ in SCENARIOS]

    server = LocalAppcastServer().start()
    results: list[ScenarioResult] = []
    try:
        for name in names:
            results.append(SCENARIO_MAP[name](server))
    finally:
        server.stop()

    passed_count = sum(1 for r in results if r.passed)
    failed_count = len(results) - passed_count
    return {
        "schema_version": SCHEMA_VERSION,
        "offline_loopback_only": True,
        "total": len(results),
        "passed": passed_count,
        "failed": failed_count,
        "all_passed": failed_count == 0,
        "scenarios": [asdict(r) for r in results],
    }


def format_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Boring Browser Update Verification and Recovery Report",
        "",
        f"- Offline loopback only: `{report['offline_loopback_only']}`",
        f"- Scenarios passed: `{report['passed']}/{report['total']}`",
        "",
        "| Scenario | Status | Summary |",
        "| --- | --- | --- |",
    ]
    for item in report["scenarios"]:
        status = "PASS" if item["passed"] else "FAIL"
        lines.append(f"| `{item['name']}` | {status} | {item['summary']} |")
    return "\n".join(lines) + "\n"


def format_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    for item in report["scenarios"]:
        tag = "PASS" if item["passed"] else "FAIL"
        lines.append(f"{tag} {item['name']}: {item['summary']}")
    lines.append(
        f"Summary: {report['passed']}/{report['total']} passed, "
        f"{report['failed']} failed."
    )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Offline verification harness for Boring Browser automatic update "
            "verification, downgrade protection, and failure recovery."
        )
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="list available offline scenarios and exit",
    )
    parser.add_argument(
        "--scenario",
        action="append",
        default=None,
        help="run only the named scenario (may be repeated)",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json",
        action="store_true",
        help="emit structured JSON report to stdout",
    )
    output_group.add_argument(
        "--markdown",
        action="store_true",
        help="emit Markdown summary table to stdout",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list:
        for name, desc, _ in SCENARIOS:
            print(f"{name}: {desc}")
        return EXIT_OK

    try:
        report = run_all_scenarios(args.scenario)
    except ValueError as err:
        print(f"verify_update_recovery: {err}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif args.markdown:
        sys.stdout.write(format_markdown(report))
    else:
        sys.stdout.write(format_text(report))
    return EXIT_OK if report["all_passed"] else EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
