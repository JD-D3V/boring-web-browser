#!/usr/bin/env python3
"""Tests for the rules of "Check registration date" on the Passport.

components/boring/passport/registry_rules.cc picks the registry's server,
makes the one address that is asked, says where a redirect may go, reads the
date and says it. It is plain standard C++, so this compiles the real file
into a small program (registry_probe.cc) with the Visual Studio compiler and
asks it a table of questions. No Chromium tree, no browser, no network.

Usage: python -m unittest tools.tests.test_registry_rules (from boring-core)
"""

import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(TESTS))

import get_rdap_bootstrap  # noqa: E402

CORE = os.path.dirname(os.path.dirname(TESTS))
FOLDER = os.path.join(CORE, "components", "boring", "passport")
SOURCES = [
    os.path.join(TESTS, "registry_probe.cc"),
    os.path.join(FOLDER, "registry_rules.cc"),
    os.path.join(FOLDER, "passport_words.cc"),
]
VCVARS = (
    r"C:\Program Files\Microsoft Visual Studio\2022\Community"
    r"\VC\Auxiliary\Build\vcvars64.bat"
)

DAY = 86_400
NO_ANSWER, NO_DATE, DATE = range(3)


def unix(year, month, day, hour=0, minute=0, second=0):
    return int(
        datetime.datetime(
            year, month, day, hour, minute, second, tzinfo=datetime.UTC
        ).timestamp()
    )


NOW = unix(2026, 12, 1, 12)


class RegistryRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(VCVARS):
            raise unittest.SkipTest("Visual Studio 2022 is not installed here")
        cls.workdir = tempfile.mkdtemp(prefix="registry-", dir=os.environ.get("TMP"))
        cls.exe = os.path.join(cls.workdir, "registry_probe.exe")
        bat = os.path.join(cls.workdir, "build.bat")
        sources = " ".join(f'"{s}"' for s in SOURCES)
        with open(bat, "w") as f:
            f.write(
                "@echo off\n"
                f'call "{VCVARS}" >nul\n'
                f'cd /d "{cls.workdir}"\n'
                "cl /nologo /EHsc /std:c++20 /W3 /O1 "
                f'/I "{CORE}" /Fe"{cls.exe}" {sources}\n'
            )
        done = subprocess.run(
            ["cmd", "/c", bat], capture_output=True, text=True, timeout=300
        )
        if done.returncode != 0 or not os.path.exists(cls.exe):
            raise AssertionError("probe did not build:\n" + done.stdout + done.stderr)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.workdir, ignore_errors=True)

    def ask(self, *questions):
        done = subprocess.run(
            [self.exe],
            input="\n".join(questions) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        answers = done.stdout.splitlines()
        self.assertEqual(len(answers), len(questions))
        return answers

    # Which server.
    def test_every_ending_in_the_table_is_found(self):
        _, servers = get_rdap_bootstrap.read_back(
            get_rdap_bootstrap.OUT.read_text(encoding="utf-8")
        )
        endings = sorted(servers)
        got = self.ask(*[f"server|{e}" for e in endings])
        self.assertEqual(got, [servers[e] for e in endings])

    def test_endings_with_no_server_have_none(self):
        # Not in IANA's file, or not an ending at all.
        for ending in ("de", "io", "example", "local", "", "CO", "com.", "0", "zzzz"):
            self.assertEqual(self.ask(f"server|{ending}"), [""], ending)

    # The address: the registrable name and nothing else.
    def test_address_is_the_server_and_the_name(self):
        com, idn, uk = self.ask(
            "address|shop-deals.com",
            # Punycode, as a registry expects an international name.
            "address|xn--bcher-kva.com",
            "address|shop.co.uk",
        )
        self.assertEqual(com, "https://rdap.verisign.com/com/v1/domain/shop-deals.com")
        self.assertEqual(
            idn, "https://rdap.verisign.com/com/v1/domain/xn--bcher-kva.com"
        )
        self.assertEqual(uk, "https://rdap.nominet.uk/uk/domain/shop.co.uk")
        self.assertEqual(self.ask("ending|shop.co.uk", "ending|com"), ["uk", ""])

    def test_nothing_that_is_not_a_plain_name_gets_an_address(self):
        for name in (
            "",
            "com",  # a single label
            "localhost",
            "127.0.0.1",
            "[::1]",
            "shop.com.",  # a trailing dot
            ".shop.com",
            "a..com",
            "shop.com/../../x",
            "shop.com?x=1",
            "shop.com#x",
            "user@shop.com",
            "shop.com:8443",
            "Shop.com",  # GURL gives lower case
            "my shop.com",
            "shop%2ecom.com",
            "-shop.com",
            "shop-.com",
            "a" * 64 + ".com",
            ".".join(["a" * 60] * 5) + ".com",
            "shop.de",  # no server
        ):
            self.assertEqual(self.ask(f"address|{name}"), [""], name)

    # Redirects.
    def hop(self, host, allowed=False, **other):
        given = dict(scheme="https", port=443, login=0, public=1, same=1, hop=1)
        given.update(other)
        got = self.ask(
            "hop|{scheme}|{host}|{port}|{login}|{public}|{same}|{hop}".format(
                host=host, **given
            )
        )
        self.assertEqual(got, ["1" if allowed else "0"], (host, given))

    def test_a_redirect_within_the_registry_is_followed_three_times(self):
        for hop in (1, 2, 3):
            self.hop("rdap2.registry.com", hop=hop, allowed=True)
        self.hop("rdap2.registry.com", hop=4)
        self.hop("rdap2.registry.com", hop=0)

    def test_another_registry_may_be_asked_but_nobody_else(self):
        # The browser says the registry is asked, and shows the date as its
        # word. The company that sold the name is neither.
        self.hop("rdap.verisign.com", same=0, allowed=True)
        self.hop("rdap.nominet.uk", same=0, allowed=True)
        for host in (
            "rdap.registrar.com",
            "verisign.com",
            "rdap.verisign.com.evil.top",
            "a.rdap.verisign.com",
            "evil.top",
        ):
            self.hop(host, same=0)

    def test_redirects_that_are_refused(self):
        self.hop("rdap.verisign.com", scheme="http", port=80)
        self.hop("rdap.verisign.com", scheme="http", port=443)
        self.hop("rdap.verisign.com", scheme="ftp")
        self.hop("", scheme="data", port=-1)
        self.hop("rdap.verisign.com", port=8443)
        self.hop("rdap.verisign.com", port=80)
        self.hop("rdap.verisign.com", login=1)
        # The caller says no registry can hold the name: localhost, intranet.
        self.hop("printer.local", public=0)
        # Never by address, even if the caller did not notice.
        for host in (
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "8.8.8.8",
            "[::1]",
            "[fe80::1]",
            "[2001:4860:4860::8888]",
            "localhost",
            "router",
            "rdap.verisign.com.",
            "",
        ):
            self.hop(host)

    def test_limits_are_the_specs(self):
        self.assertEqual(self.ask("limits"), ["5 65536 3"])

    # Dates.
    def date(self, text, now=NOW):
        return self.ask(f"date|{now}|{text}")[0]

    def test_dates_registries_write(self):
        self.assertEqual(
            self.date("2026-11-25T08:30:15Z"), str(unix(2026, 11, 25, 8, 30, 15))
        )
        same = str(unix(2026, 11, 25, 8, 30, 15))
        for text in (
            "2026-11-25T08:30:15.123Z",
            "2026-11-25T08:30:15.123456789Z",
            "2026-11-25t08:30:15z",
            "2026-11-25T10:30:15+02:00",
            "2026-11-25T03:00:15-05:30",
            "2026-11-25T10:30:15+0200",
            "2026-11-25T08:30:15",
            "2026-11-25 08:30:15",
        ):
            self.assertEqual(self.date(text), same, text)
        self.assertEqual(self.date("2026-11-25T08:30Z"), str(unix(2026, 11, 25, 8, 30)))
        self.assertEqual(self.date("2026-11-25"), str(unix(2026, 11, 25)))
        self.assertEqual(self.date("2024-02-29"), str(unix(2024, 2, 29)))
        self.assertEqual(self.date("2000-02-29"), str(unix(2000, 2, 29)))
        self.assertEqual(self.date("1985-03-15T04:00:00Z"), str(unix(1985, 3, 15, 4)))

    def test_every_day_is_counted_right(self):
        start = datetime.date(1985, 1, 1)
        days = [start + datetime.timedelta(days=n) for n in range(0, 15300, 7)]
        got = self.ask(*[f"date|{NOW}|{d.isoformat()}" for d in days])
        self.assertEqual(got, [str(unix(d.year, d.month, d.day)) for d in days])

    def test_what_is_not_a_date_says_nothing(self):
        for text in (
            "",
            "yesterday",
            "25-11-2026",
            "2026/11/25",
            "2026-13-01",
            "2026-00-10",
            "2026-11-00",
            "2026-11-31",
            "2025-02-29",
            "1900-02-29",
            "2026-11-25T",
            "2026-11-25T24:00:00Z",
            "2026-11-25T08:60:00Z",
            "2026-11-25T08:30:61Z",
            "2026-11-25T08:30:15.Z",
            "2026-11-25T08:30:15+2",
            "2026-11-25T08:30:15+25:00",
            "2026-11-25T08:30:15Zx",
            "2026-11-25T08:30:15Z ",
            " 2026-11-25",
            "+026-11-25",
            "20261125",
            "2026-11-25<b>",
            "2026-11-25T08:30:15." + "1" * 60 + "Z",
            "9999999999",
        ):
            self.assertEqual(self.date(text), "none", text)

    def test_before_1985_and_the_future_say_nothing(self):
        self.assertEqual(self.date("1984-12-31T23:59:59Z"), "none")
        self.assertEqual(self.date("1985-01-01T00:00:00Z"), str(unix(1985, 1, 1)))
        self.assertEqual(self.date("0000-01-01"), "none")
        self.assertEqual(self.date("1970-01-01T00:00:00Z"), "none")
        self.assertEqual(self.date("2026-12-01T12:00:00Z"), str(NOW))
        self.assertEqual(self.date("2026-12-01T12:00:01Z"), "none")
        self.assertEqual(self.date("2126-01-01"), "none")
        self.assertEqual(self.date("9999-12-31T23:59:59Z"), "none")
        # An offset cannot carry a date over either edge.
        self.assertEqual(self.date("1985-01-01T00:00:00+01:00"), "none")
        self.assertEqual(self.date("2026-12-01T12:30:00-01:00"), "none")

    # Words.
    def fact(self, kind, registered=0, ending="xyz"):
        text, recent = self.ask(f"fact|{kind}|{registered}|{NOW}|{ending}")[0].split(
            "|"
        )
        return text, recent == "1"

    def test_recent_dates_are_said_in_days(self):
        for seconds, words in (
            (0, "less than a day ago"),
            (DAY - 1, "less than a day ago"),
            (DAY, "1 day ago"),
            (2 * DAY - 1, "1 day ago"),
            (6 * DAY + 5, "6 days ago"),
            (59 * DAY, "59 days ago"),
        ):
            text, recent = self.fact(DATE, NOW - seconds)
            self.assertEqual(text, f"Registered {words}, says the .xyz registry.")
            self.assertEqual(recent, seconds < 30 * DAY)

    def test_older_dates_are_said_by_month_and_never_as_safe(self):
        self.assertEqual(
            self.fact(DATE, NOW - 60 * DAY),
            ("Registered in October 2026, says the .xyz registry.", False),
        )
        self.assertEqual(
            self.fact(DATE, unix(2014, 3, 31, 23, 59, 59), "com"),
            ("Registered in March 2014, says the .com registry.", False),
        )
        self.assertEqual(
            self.fact(DATE, unix(1985, 1, 1), "com")[0],
            "Registered in January 1985, says the .com registry.",
        )
        for month in range(1, 13):
            name = datetime.date(2020, month, 1).strftime("%B")
            for day in (1, 28):
                self.assertEqual(
                    self.fact(DATE, unix(2020, month, day))[0],
                    f"Registered in {name} 2020, says the .xyz registry.",
                )

    def test_the_recent_line_is_thirty_days(self):
        self.assertTrue(self.fact(DATE, NOW - 30 * DAY + 1)[1])
        self.assertFalse(self.fact(DATE, NOW - 30 * DAY)[1])
        self.assertFalse(self.fact(NO_DATE)[1])
        self.assertFalse(self.fact(NO_ANSWER)[1])

    def test_no_date_and_no_answer(self):
        self.assertEqual(
            self.fact(NO_DATE, ending="fr")[0],
            "The .fr registry does not say when this site was registered.",
        )
        self.assertEqual(
            self.fact(NO_ANSWER)[0], "The registry did not answer. Try again later."
        )

    def test_the_button_says_what_it_does_first(self):
        self.assertEqual(
            self.ask("note|shop"),
            [
                "Check registration date|"
                "Asks the .shop registry. It will see this site's name.|"
                "Checking..."
            ],
        )

    def test_no_word_reassures(self):
        with open(SOURCES[1], encoding="utf-8") as f:
            words = [w for line in f for w in line.split('u"')[1:]]
        with open(os.path.join(FOLDER, "registry_rules.h"), encoding="utf-8") as f:
            words += [w for line in f for w in line.split('u"')[1:]]
        self.assertTrue(words)
        for word in words:
            for bad in ("safe", "trust", "genuine", "Chrom", "\u2014"):
                self.assertNotIn(bad, word)


if __name__ == "__main__":
    unittest.main()
