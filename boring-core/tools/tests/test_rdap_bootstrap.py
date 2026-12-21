#!/usr/bin/env python3
"""The list of registry servers the browser ships (IANA's RDAP bootstrap
file, trimmed by get_rdap_bootstrap.py): the committed file is well formed,
its age is printed, and the tool refuses what it should. No network."""

import datetime
import json
import re
import socket
import sys
import unittest
import urllib.request
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import get_rdap_bootstrap as tool  # noqa: E402

# Offline freshness ceiling for the committed IANA bootstrap snapshot.
# Run tools/get_rdap_bootstrap.py before a release if this threshold is crossed.
MAX_BOOTSTRAP_AGE_DAYS = 365
# Realistic modern floor for IANA DNS RDAP endings with HTTPS servers.
MIN_COMMITTED_ENDINGS = 1000
PRIVATE_ENDINGS = ("local", "localhost", "internal", "arpa", "lan", "home")


def iana_file(services, **changed):
    data = {
        "description": "RDAP bootstrap file for Domain Name System registrations",
        "publication": "2026-11-20T23:00:03Z",
        "services": services,
        "version": "1.0",
    }
    data.update(changed)
    return json.dumps(data).encode("utf-8")


def many(*extra):
    """Enough endings to pass the count, then the ones a test is about."""
    filler = [f"pad{n}" for n in range(tool.MIN_ENDINGS)]
    return [[filler, ["https://rdap.pad.net/"]], *extra]


class CommittedFileTest(unittest.TestCase):
    def test_it_is_well_formed(self):
        published, servers = tool.read_back(tool.OUT.read_text(encoding="utf-8"))
        age = tool.age_in_days(published)
        print(f"\nrdap_bootstrap.inc: {len(servers)} endings, {age} days old")
        self.assertGreaterEqual(age, 0)
        for address in servers.values():
            self.assertTrue(address.startswith("https://"))
            self.assertTrue(address.endswith("/"))
        # Endings people meet, and one the registry answers for by itself.
        for ending in ("com", "net", "org", "xyz", "shop", "top", "uk", "fr"):
            self.assertIn(ending, servers)

    def test_it_is_what_the_tool_writes(self):
        text = tool.OUT.read_text(encoding="utf-8")
        published, servers = tool.read_back(text)
        dropped = text.split("is not here (")[1].split(" ")[0]
        self.assertEqual(
            tool.render(published, servers, ["x"] * int(dropped)),
            text,
            "edited by hand? run tools/get_rdap_bootstrap.py",
        )

    def test_the_browser_never_downloads_it(self):
        # The one use of IANA's address is the tool and the file's comment.
        core = TOOLS.parent
        for folder in ("components", "chromium_src"):
            for path in (core / folder).rglob("*"):
                if path.suffix in (".cc", ".h"):
                    self.assertNotIn(
                        "data.iana.org", path.read_text(encoding="utf-8"), path.name
                    )

    def test_offline_metadata_freshness_and_tld_floor(self):
        raw = tool.OUT.read_text(encoding="utf-8")
        published, servers = tool.read_back(raw)

        # Header metadata matches the parsed rows and valid UTC timestamp.
        pub_dt = datetime.datetime.fromisoformat(published.replace("Z", "+00:00"))
        self.assertEqual(pub_dt.tzinfo, datetime.UTC)
        self.assertGreaterEqual(pub_dt.year, 2026)

        age = tool.age_in_days(published)
        self.assertGreaterEqual(age, 0, f"future IANA timestamp: {published}")
        self.assertLessEqual(
            age,
            MAX_BOOTSTRAP_AGE_DAYS,
            f"rdap_bootstrap.inc is {age} days old (published {published}); "
            "refresh with tools/get_rdap_bootstrap.py",
        )

        # Count floor: above both the tool floor and realistic modern floor.
        self.assertGreaterEqual(len(servers), tool.MIN_ENDINGS)
        self.assertGreaterEqual(len(servers), MIN_COMMITTED_ENDINGS)
        self.assertRegex(raw, re.compile(rf"^// Endings: {len(servers)}$", re.M))
        self.assertRegex(raw, r"is not here \(\d+ of them\)\.")

        # Core gTLDs, frequent scam/phishing TLDs, and major ccTLDs.
        for ending in (
            "com",
            "net",
            "org",
            "gov",
            "ai",
            "app",
            "dev",
            "xyz",
            "shop",
            "top",
            "online",
            "site",
            "vip",
            "click",
            "club",
            "buzz",
            "icu",
            "uk",
            "fr",
            "ca",
            "au",
            "nl",
            "br",
            "in",
        ):
            self.assertIn(ending, servers, f"missing expected TLD: {ending}")

    def test_every_entry_has_valid_https_url_and_no_malformed_lines(self):
        raw = tool.OUT.read_text(encoding="utf-8")
        seen = set()
        ordered = []
        for lineno, line in enumerate(raw.splitlines(), start=1):
            if not line or line.startswith("//"):
                continue
            match = tool.ROW.fullmatch(line)
            self.assertIsNotNone(match, f"malformed entry on line {lineno}: {line!r}")
            ending, address = match.group(1), match.group(2)
            self.assertRegex(ending, tool.ENDING, f"invalid TLD on line {lineno}")
            self.assertNotIn(ending, seen, f"duplicate TLD on line {lineno}: {ending}")
            seen.add(ending)
            ordered.append(ending)

            # Strict HTTPS URL integrity: default port, public host, clean path.
            self.assertEqual(tool.check_address(address), address)
            parts = urlsplit(address)
            self.assertEqual(parts.scheme, "https")
            self.assertTrue(address.endswith("/"), address)
            self.assertIsNone(parts.username)
            self.assertIsNone(parts.password)
            self.assertIsNone(parts.port)
            self.assertEqual(parts.query, "")
            self.assertEqual(parts.fragment, "")
            self.assertNotIn("..", parts.path)
            self.assertNotIn("//", parts.path)
            self.assertLessEqual(len(address), tool.MAX_ADDRESS)
            host_labels = (parts.hostname or "").split(".")
            self.assertGreaterEqual(len(host_labels), 2, address)
            self.assertNotIn(host_labels[-1], PRIVATE_ENDINGS, address)

        self.assertEqual(ordered, sorted(ordered), "entries must stay sorted")
        self.assertGreaterEqual(len(ordered), MIN_COMMITTED_ENDINGS)

    def test_integrity_checks_have_zero_live_network_dependency(self):
        def forbid_network(*args, **kwargs):
            raise AssertionError(
                f"offline RDAP bootstrap test must never touch network: {args!r}"
            )

        with (
            mock.patch.object(urllib.request, "urlopen", side_effect=forbid_network),
            mock.patch.object(socket, "create_connection", side_effect=forbid_network),
        ):
            raw = tool.OUT.read_text(encoding="utf-8")
            published, servers = tool.read_back(raw)
            self.assertGreaterEqual(len(servers), MIN_COMMITTED_ENDINGS)
            self.assertGreaterEqual(tool.age_in_days(published), 0)
            sample = tool.trim(iana_file(many([["example"], ["https://rdap.ex.net/"]])))
            self.assertIn("example", sample[1])


class ToolTest(unittest.TestCase):
    def test_output_is_the_same_whatever_the_order(self):
        one = many([["bb", "aa"], ["https://b.net/x"]], [["zz"], ["https://z.net/"]])
        two = many(
            [["zz"], ["https://z.net/"]],
            [["aa"], ["https://b.net/x/"]],
            [["bb"], ["https://b.net/x/"]],
        )
        two.reverse()
        self.assertEqual(
            tool.render(*tool.trim(iana_file(one))),
            tool.render(*tool.trim(iana_file(two))),
        )

    def test_first_https_address_wins_and_gets_its_slash(self):
        _, servers, left_out = tool.trim(
            iana_file(
                many(
                    [["aa"], ["http://rdap.aa.net/", "https://rdap.aa.net/v1"]],
                    [["bb"], ["http://rdap.bb.net/"]],
                    [["cc"], []],
                )
            )
        )
        self.assertEqual(servers["aa"], "https://rdap.aa.net/v1/")
        self.assertEqual(left_out, ["bb", "cc"])
        self.assertNotIn("bb", servers)

    def test_addresses_that_are_refused(self):
        for address in (
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://rdap/",
            "https://rdap.aa.net:8443/",
            "https://rdap.aa.net:443/",
            "https://user:pass@rdap.aa.net/",
            "https://rdap.aa.net/?q=",
            "https://rdap.aa.net/#x",
            "https://rdap.aa.net/../x/",
            "https://rdap.aa.net//x/",
            'https://rdap.aa.net/"},{"com',
            "https://rdap.aa.net\\x/",
            "https://RDAP.aa.net/",
            "https://rdap.aa.net/" + "a" * 300,
        ):
            with self.assertRaises(ValueError, msg=address):
                tool.trim(iana_file(many([["aa"], [address]])))

    def test_files_that_are_refused(self):
        good = many([["aa"], ["https://rdap.aa.net/"]])
        tool.trim(iana_file(good))
        for raw in (
            iana_file(good, version="2.0"),
            iana_file(good, publication="yesterday"),
            iana_file(many([["aa"], ["https://a.net/"]], [["aa"], ["https://b.net/"]])),
            iana_file(many([["a b"], ["https://a.net/"]])),
            iana_file(many([['x"'], ["https://a.net/"]])),
            iana_file(many([["123"], ["https://a.net/"]])),
            iana_file([[["aa"], ["https://a.net/"]]]),  # cut off
            b"x" * (tool.MAX_BYTES + 1),
            b"<html>",
        ):
            with self.assertRaises(ValueError, msg=raw[:60]):
                tool.trim(raw)

    def test_a_damaged_file_is_noticed(self):
        text = tool.render(*tool.trim(iana_file(many())))
        tool.read_back(text)
        lines = text.splitlines(keepends=True)
        for broken in (
            "".join(lines[:-1]),  # a row lost
            text + lines[-1],  # a row twice
            "".join(lines[:-2] + [lines[-1], lines[-2]]),  # out of order
            text.replace("https://rdap.pad.net/", "http://rdap.pad.net/", 1),
            text.replace("// IANA published", "// published"),
            text + '#include "x"\n',
        ):
            with self.assertRaises(ValueError):
                tool.read_back(broken)


if __name__ == "__main__":
    unittest.main()
