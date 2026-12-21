#!/usr/bin/env python3
"""Offline unit tests for Widevine/DRM Edge handoff URI builder & policy.

Compiles and executes the real production C++20 code directly:
  - components/boring/drm_handoff/drm_handoff.cc
  - components/boring/drm_handoff/drm_handoff.h

Exercises:
  - Strict https:// public hostname URI validation & canonicalization
  - Scheme rejection (http, javascript, file, data, edge, chrome, microsoft-edge)
  - Credential rejection (user:pass@, user@, @host)
  - Control, whitespace, quote, backslash, metacharacter, and encoded-control
    injection resistance
  - Localhost, private/RFC1918, link-local, CGNAT, obfuscated IPv4, IPv6 local
    and public IP literal rejection
  - Known DRM streaming-site domain-boundary matching & EME key-system policy
  - Per-site dismiss / never-ask preference & global disable handling
  - Explicit-consent launch gate (NEVER auto-launches without explicit click)
  - Plain-language copy with zero em dashes

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_drm_handoff.py
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
CORE = TESTS.parents[1]
DRM_DIR = CORE / "components" / "boring" / "drm_handoff"
DRM_CC = DRM_DIR / "drm_handoff.cc"
DRM_H = DRM_DIR / "drm_handoff.h"
DRM_GN = DRM_DIR / "BUILD.gn"

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import _probe_cache  # noqa: E402


def to_hex(text: str) -> str:
    raw = text.encode("utf-8")
    return raw.hex() if raw else "-"


def from_hex(text: str) -> str:
    return "" if text == "-" else bytes.fromhex(text).decode("utf-8")


class DrmHandoffSourceTest(unittest.TestCase):
    def test_no_em_dashes_in_component_files(self) -> None:
        for path in (DRM_H, DRM_CC, DRM_GN):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)

    def test_build_gn_declares_static_library(self) -> None:
        gn = DRM_GN.read_text(encoding="utf-8")
        self.assertIn('static_library("drm_handoff")', gn)
        self.assertIn('"drm_handoff.cc"', gn)
        self.assertIn('"drm_handoff.h"', gn)


class DrmHandoffProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = _probe_cache.build_probe(
            "drm_handoff_probe",
            [TESTS / "drm_handoff_probe.cc", DRM_CC],
            include_dirs=[CORE],
        )

    def ask(self, *commands: str) -> list[str]:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe],
            input="\n".join(commands) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(commands), lines)
        return lines

    def build_uri(self, url: str) -> dict[str, str]:
        (line,) = self.ask(f"BUILD {to_hex(url)}")
        reason, uri, norm, host, site_key = line.split(" ")
        return {
            "reason": reason,
            "uri": from_hex(uri),
            "normalized_url": from_hex(norm),
            "host": from_hex(host),
            "site_key": from_hex(site_key),
        }

    def eval_policy(
        self,
        url: str,
        *,
        drm_avail: bool = False,
        eme_failed: bool = False,
        key_system: str = "",
        prompt_known: bool = True,
        global_never: bool = False,
        dismissed: list[str] | None = None,
        incognito: bool = False,
        is_windows: bool = True,
    ) -> dict[str, object]:
        csv = ",".join(dismissed or [])
        cmd = (
            f"POLICY {to_hex(url)} {int(drm_avail)} {int(eme_failed)} "
            f"{to_hex(key_system)} {int(prompt_known)} {int(global_never)} "
            f"{to_hex(csv)} {int(incognito)} {int(is_windows)}"
        )
        (line,) = self.ask(cmd)
        parts = line.split(" ")
        self.assertEqual(len(parts), 15, parts)
        return {
            "should_prompt": parts[0] == "1",
            "can_launch_on_user_click": parts[1] == "1",
            "auto_launch_allowed": parts[2] == "1",
            "can_persist_dismissal": parts[3] == "1",
            "trigger": parts[4],
            "reason": parts[5],
            "url_reject_reason": parts[6],
            "site_key": from_hex(parts[7]),
            "site_display_name": from_hex(parts[8]),
            "handoff_uri": from_hex(parts[9]),
            "title": from_hex(parts[10]),
            "body": from_hex(parts[11]),
            "open_button": from_hex(parts[12]),
            "dismiss_button": from_hex(parts[13]),
            "never_ask_site_button": from_hex(parts[14]),
        }

    def prepare_launch(
        self,
        url: str,
        *,
        gesture: bool,
        confirmed: bool,
        is_windows: bool = True,
    ) -> dict[str, str]:
        (line,) = self.ask(
            f"LAUNCH {to_hex(url)} {int(gesture)} {int(confirmed)} {int(is_windows)}"
        )
        status, reject, uri = line.split(" ")
        return {"status": status, "url_reject_reason": reject, "uri": from_hex(uri)}

    def test_valid_public_https_urls_build_canonical_edge_uris(self) -> None:
        res = self.build_uri(
            "HTTPS://WWW.NETFLIX.COM:443/watch/80057281?trackId=14170286&tctx=0%2C0#play"
        )
        self.assertEqual(res["reason"], "ok")
        self.assertEqual(
            res["normalized_url"],
            "https://www.netflix.com/watch/80057281?trackId=14170286&tctx=0%2C0#play",
        )
        self.assertEqual(
            res["uri"],
            "microsoft-edge:https://www.netflix.com/watch/80057281?trackId=14170286&tctx=0%2C0#play",
        )
        self.assertEqual(res["host"], "www.netflix.com")
        self.assertEqual(res["site_key"], "netflix.com")

        # Non-default valid port is preserved cleanly.
        custom = self.build_uri("https://stream.example.org:8443/live/room-1")
        self.assertEqual(custom["reason"], "ok")
        self.assertEqual(
            custom["uri"],
            "microsoft-edge:https://stream.example.org:8443/live/room-1",
        )
        self.assertEqual(custom["site_key"], "stream.example.org")

        # Punycode internationalized public domain is accepted.
        idn = self.build_uri("https://xn--bcher-kva.example.de/video")
        self.assertEqual(idn["reason"], "ok")
        self.assertEqual(
            idn["uri"], "microsoft-edge:https://xn--bcher-kva.example.de/video"
        )

    def test_rejects_disallowed_schemes(self) -> None:
        bad_schemes = [
            "http://www.netflix.com/watch/1",
            "HTTP://www.netflix.com/",
            "javascript:alert(1)",
            "JAVASCRIPT:void(0)",
            "file:///C:/Windows/System32/cmd.exe",
            "data:text/html,<script>alert(1)</script>",
            "edge://settings",
            "chrome://settings",
            "microsoft-edge:https://www.netflix.com/",
            "about:blank",
            "blob:https://www.netflix.com/uuid",
            "ftp://files.example.org/movie.mp4",
            "ms-settings:windowsupdate",
            "https:www.netflix.com",
            "//www.netflix.com/watch/1",
        ]
        for url in bad_schemes:
            with self.subTest(url=url):
                res = self.build_uri(url)
                self.assertEqual(res["reason"], "unsupported_scheme")
                self.assertEqual(res["uri"], "")

    def test_rejects_credentials_in_authority(self) -> None:
        for url in (
            "https://user:pass@www.netflix.com/watch/1",
            "https://alice@www.netflix.com/",
            "https://@www.netflix.com/",
            "https://www.netflix.com@evil.example.com/",
        ):
            with self.subTest(url=url):
                res = self.build_uri(url)
                self.assertEqual(res["reason"], "credentials_not_allowed")
                self.assertEqual(res["uri"], "")

    def test_rejects_control_whitespace_quote_and_metacharacters(self) -> None:
        attacks = [
            "https://www.netflix.com/watch/1 --disable-web-security",
            " https://www.netflix.com/",
            "https://www.netflix.com/\tfoo",
            "https://www.netflix.com/\r\n--flag",
            "https://www.netflix.com/watch\x00evil",
            'https://www.netflix.com/watch" --gpu-launcher=calc',
            "https://www.netflix.com/watch'&calc",
            "https://www.netflix.com/watch`calc`",
            r"https://www.netflix.com\evil.example.com",
            "https://www.netflix.com/<script>",
            "https://www.netflix.com/{test}",
            "https://www.netflix.com/a|calc",
            "https://www.netflix.com/a^b",
            "https://www.netflix.com/$(whoami)",
            "https://www.netflix.com/watch;calc",
            "https://www.netflix.com/watch!1",
            "https://www.netflix.com/watch*",
            "https://www.netflix.com/watch(1)",
            "https://www.netflix.com/%00",
            "https://www.netflix.com/%0a--flag",
            "https://www.netflix.com/%0d--flag",
            "https://www.netflix.com/%22--flag",
            "https://www.netflix.com/%27--flag",
            "https://www.netflix.com/%5cevil",
            "https://www.netflix.com/%60calc%60",
            "https://www.netflix.com/%ZZ",
            "https://www.netflix.com/%2",
            "https://www.netfl\u202ex.com/",  # non-ASCII bidi override
            "https://www.netflix.com/%7ccalc",
            "https://www.netflix%2ecom/watch",
        ]
        for url in attacks:
            with self.subTest(url=url):
                res = self.build_uri(url)
                self.assertEqual(res["reason"], "unsafe_characters")
                self.assertEqual(res["uri"], "")

    def test_rejects_localhost_private_rfc1918_link_local_and_ip_literals(self) -> None:
        private_urls = [
            "https://localhost/watch",
            "https://app.localhost/watch",
            "https://printer.local/",
            "https://portal.internal/",
            "https://router.home.arpa/",
            "https://box.localdomain/",
            "https://server.lan/",
            "https://app.corp/",
            "https://127.0.0.1/",
            "https://127.0.0.1:8443/watch",
            "https://127.1/",
            "https://0177.0.0.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://0.0.0.0/",
            "https://10.0.0.1/",
            "https://10.255.255.254/",
            "https://172.16.0.1/",
            "https://172.31.255.254/",
            "https://192.168.1.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/",
            "https://224.0.0.1/",
            "https://255.255.255.255/",
            "https://[::1]/",
            "https://[::]/",
            "https://[fe80::1]/",
            "https://[fc00::1]/",
            "https://[fd12:3456:789a::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:7f00:1]/",
            "https://[::ffff:192.168.1.10]/",
            "https://[2001:db8::1]/",
        ]
        for url in private_urls:
            with self.subTest(url=url):
                res = self.build_uri(url)
                self.assertEqual(res["reason"], "private_or_local_host")
                self.assertEqual(res["uri"], "")

        # Public raw IP literals are also refused (valid public hostnames only).
        for url in (
            "https://8.8.8.8/",
            "https://1.1.1.1/watch",
            "https://172.15.0.1/",
            "https://[2606:4700:4700::1111]/",
        ):
            with self.subTest(url=url):
                res = self.build_uri(url)
                self.assertEqual(res["reason"], "ip_literal_not_allowed")
                self.assertEqual(res["uri"], "")

    def test_rejects_empty_oversized_invalid_hosts_and_ports(self) -> None:
        self.assertEqual(self.build_uri("")["reason"], "empty_url")
        self.assertEqual(
            self.build_uri("https://www.netflix.com/" + "a" * 2048)["reason"],
            "url_too_long",
        )
        for bad_port in (
            "https://www.netflix.com:/",
            "https://www.netflix.com:0/",
            "https://www.netflix.com:0443/",
            "https://www.netflix.com:65536/",
            "https://www.netflix.com:abc/",
        ):
            with self.subTest(url=bad_port):
                self.assertEqual(self.build_uri(bad_port)["reason"], "invalid_port")

        for bad_host in (
            "https:///watch",
            "https://intranet/watch",
            "https://.netflix.com/",
            "https://netflix.com./",
            "https://a..b.com/",
            "https://-bad.example.com/",
            "https://bad-.example.com/",
            "https://example.123/",
            "https://[not-ipv6]/",
            "https://[::1",
        ):
            with self.subTest(url=bad_host):
                self.assertEqual(self.build_uri(bad_host)["reason"], "invalid_host")

    def test_known_drm_site_domain_boundary_matching(self) -> None:
        for host, expected_domain, expected_name in (
            ("netflix.com", "netflix.com", "Netflix"),
            ("www.netflix.com", "netflix.com", "Netflix"),
            ("WATCH.DISNEYPLUS.COM", "disneyplus.com", "Disney+"),
            ("open.spotify.com", "open.spotify.com", "Spotify"),
            ("tv.apple.com", "tv.apple.com", "Apple TV+"),
            ("play.max.com", "max.com", "Max"),
            ("www.primevideo.com", "primevideo.com", "Prime Video"),
        ):
            with self.subTest(host=host):
                (line,) = self.ask(f"KNOWN {to_hex(host)}")
                flag, dom, name = line.split(" ")
                self.assertEqual(flag, "YES")
                self.assertEqual(from_hex(dom), expected_domain)
                self.assertEqual(from_hex(name), expected_name)

        # Lookalikes / non-DRM subdomains must NOT match.
        for host in (
            "evil-netflix.com",
            "netflix.com.attacker.example",
            "apple.com",
            "youtube.com",
            "example.org",
        ):
            with self.subTest(host=host):
                (line,) = self.ask(f"KNOWN {to_hex(host)}")
                self.assertTrue(line.startswith("NO "), line)

    def test_eme_key_system_classification(self) -> None:
        self.assertEqual(
            self.ask(
                f"KEY_SYSTEM {to_hex('com.widevine.alpha')}",
                f"KEY_SYSTEM {to_hex('COM.WIDEVINE.ALPHA.EXPERIMENT')}",
                f"KEY_SYSTEM {to_hex('com.microsoft.playready.recommendation')}",
                f"KEY_SYSTEM {to_hex('com.apple.fps.2_0')}",
                f"KEY_SYSTEM {to_hex('org.w3.clearkey')}",
                f"KEY_SYSTEM {to_hex('')}",
                f"KEY_SYSTEM {to_hex('com.widevine.alphafake')}",
            ),
            ["1", "1", "1", "1", "0", "0", "0"],
        )

    def test_prompt_policy_triggers_prefs_and_plain_copy(self) -> None:
        # 1. Known DRM site triggers prompt with plain copy and NEVER auto-launches.
        d = self.eval_policy("https://www.netflix.com/watch/12345")
        self.assertTrue(d["should_prompt"])
        self.assertTrue(d["can_launch_on_user_click"])
        self.assertFalse(d["auto_launch_allowed"])
        self.assertTrue(d["can_persist_dismissal"])
        self.assertEqual(d["trigger"], "known_drm_site")
        self.assertEqual(d["reason"], "prompt_eligible")
        self.assertEqual(d["site_key"], "netflix.com")
        self.assertEqual(d["site_display_name"], "Netflix")
        self.assertEqual(
            d["handoff_uri"], "microsoft-edge:https://www.netflix.com/watch/12345"
        )
        self.assertIn("Netflix", str(d["title"]))
        self.assertIn("Open in Edge", str(d["body"]))
        for field in (
            "title",
            "body",
            "open_button",
            "dismiss_button",
            "never_ask_site_button",
        ):
            self.assertNotIn("\u2014", str(d[field]))

        # 2. Unknown site with Widevine EME failure triggers EME prompt.
        eme = self.eval_policy(
            "https://videos.indie-cinema.org/film/42",
            eme_failed=True,
            key_system="com.widevine.alpha",
        )
        self.assertTrue(eme["should_prompt"])
        self.assertFalse(eme["auto_launch_allowed"])
        self.assertEqual(eme["trigger"], "eme_key_system_unavailable")
        self.assertEqual(
            eme["handoff_uri"],
            "microsoft-edge:https://videos.indie-cinema.org/film/42",
        )

        # 3. ClearKey failure does NOT prompt for Edge handoff.
        ck = self.eval_policy(
            "https://videos.indie-cinema.org/film/42",
            eme_failed=True,
            key_system="org.w3.clearkey",
        )
        self.assertFalse(ck["should_prompt"])
        self.assertEqual(ck["reason"], "non_proprietary_key_system")
        self.assertEqual(ck["handoff_uri"], "")

        # 4. Known site + EME failure reports trigger == both.
        both = self.eval_policy(
            "https://www.hulu.com/watch/abc",
            eme_failed=True,
            key_system="com.widevine.alpha",
        )
        self.assertTrue(both["should_prompt"])
        self.assertEqual(both["trigger"], "both")

        # 5. Per-site dismiss preference suppresses prompt (even across subdomains).
        dismissed = self.eval_policy(
            "https://watch.netflix.com/title/99",
            eme_failed=True,
            key_system="com.widevine.alpha",
            dismissed=["www.netflix.com"],
        )
        self.assertFalse(dismissed["should_prompt"])
        self.assertEqual(dismissed["reason"], "site_dismissed")
        self.assertEqual(dismissed["handoff_uri"], "")

        # 6. Global never-ask preference suppresses all prompts.
        glob = self.eval_policy("https://www.netflix.com/", global_never=True)
        self.assertFalse(glob["should_prompt"])
        self.assertEqual(glob["reason"], "globally_disabled")

        # 7. When DRM is available in the build, prompt never appears.
        avail = self.eval_policy(
            "https://www.netflix.com/", drm_avail=True, eme_failed=True
        )
        self.assertFalse(avail["should_prompt"])
        self.assertEqual(avail["reason"], "drm_already_available")

        # 8. Non-Windows never offers microsoft-edge: handoff.
        non_win = self.eval_policy("https://www.netflix.com/", is_windows=False)
        self.assertFalse(non_win["should_prompt"])
        self.assertEqual(non_win["reason"], "unsupported_platform")

        # 9. Incognito allows prompt if not dismissed, but blocks persistence.
        incog = self.eval_policy("https://www.netflix.com/", incognito=True)
        self.assertTrue(incog["should_prompt"])
        self.assertFalse(incog["can_persist_dismissal"])

        # 10. Unsafe URL never prompts even with EME failure.
        unsafe = self.eval_policy(
            "http://www.netflix.com/",
            eme_failed=True,
            key_system="com.widevine.alpha",
        )
        self.assertFalse(unsafe["should_prompt"])
        self.assertEqual(unsafe["reason"], "invalid_or_unsafe_url")
        self.assertEqual(unsafe["url_reject_reason"], "unsupported_scheme")
        self.assertEqual(unsafe["handoff_uri"], "")

    def test_explicit_launch_gate_never_auto_launches(self) -> None:
        url = "https://www.netflix.com/watch/80057281"
        # Missing gesture or confirmation MUST refuse to launch.
        for gesture, confirmed in ((False, False), (True, False), (False, True)):
            with self.subTest(gesture=gesture, confirmed=confirmed):
                res = self.prepare_launch(url, gesture=gesture, confirmed=confirmed)
                self.assertEqual(res["status"], "user_consent_required")
                self.assertEqual(res["uri"], "")

        # Both explicit gesture and user confirmation required to produce URI.
        ok = self.prepare_launch(url, gesture=True, confirmed=True)
        self.assertEqual(ok["status"], "ready")
        self.assertEqual(ok["uri"], "microsoft-edge:" + url)

        # Even with full consent, unsafe URL is rejected at the launch gate.
        bad = self.prepare_launch(
            "https://127.0.0.1/watch", gesture=True, confirmed=True
        )
        self.assertEqual(bad["status"], "invalid_or_unsafe_url")
        self.assertEqual(bad["url_reject_reason"], "private_or_local_host")
        self.assertEqual(bad["uri"], "")

        # Non-Windows blocked at the launch gate too.
        nw = self.prepare_launch(url, gesture=True, confirmed=True, is_windows=False)
        self.assertEqual(nw["status"], "unsupported_platform")
        self.assertEqual(nw["uri"], "")

    def test_dismissed_site_list_helpers(self) -> None:
        (line,) = self.ask("DISMISS_TEST")
        self.assertEqual(line, "1 0 1 1 1 0 1")


if __name__ == "__main__":
    unittest.main()
