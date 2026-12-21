#!/usr/bin/env python3
"""Exhaustive offline probe tests for Site Passport composite risk explanations.

Compiles the real Chromium-free C++ production sources (risk_explainer.cc and
passport_words.cc) via passport_probe.cc and tests every risk combination,
severity tier, plain-language wording guarantee, and zero-false-positive rule
on legitimate known sites. No Chromium tree, no browser, and zero network.

Usage: python -m unittest tools.tests.test_passport_risk (from boring-core)
"""

import itertools
import os
import subprocess
import sys
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.dirname(os.path.dirname(TESTS))
PASSPORT_DIR = os.path.join(CORE, "components", "boring", "passport")
WORDS = os.path.join(PASSPORT_DIR, "passport_words.cc")
RISK = os.path.join(PASSPORT_DIR, "risk_explainer.cc")
RISK_H = os.path.join(PASSPORT_DIR, "risk_explainer.h")
if TESTS not in sys.path:
    sys.path.insert(0, TESTS)

import _probe_cache  # noqa: E402

# Chip enum values from passport_words.h.
NONE, KNOWN, NEW, BLOCKED, SCAM = range(5)

# RiskSeverity enum values from risk_explainer.h.
RISK_NONE, RISK_CAUTION, RISK_HIGH = range(3)


def risk_query(
    layout=NEW,
    first_visit=0,
    lookalike=0,
    official="-",
    brand="-",
    used_site=0,
    punycode=0,
    asks_card=0,
    asks_password=0,
    recent_rdap=0,
    insecure_http=0,
    phone_scam=0,
):
    return "|".join(
        [
            "risk",
            str(layout),
            str(int(bool(first_visit))),
            str(int(bool(lookalike))),
            official or "-",
            brand or "-",
            str(int(bool(used_site))),
            str(int(bool(punycode))),
            str(int(bool(asks_card))),
            str(int(bool(asks_password))),
            str(int(bool(recent_rdap))),
            str(int(bool(insecure_http))),
            str(int(bool(phone_scam))),
        ]
    )


def parse_risk(line):
    sev_num, sev_name, headline, bullets_raw, guidance = line.split("|")
    bullets = [b for b in bullets_raw.split(";") if b]
    return int(sev_num), sev_name, headline, bullets, guidance


class PassportRiskExplainerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exe = _probe_cache.build_probe(
            "passport_probe",
            [os.path.join(TESTS, "passport_probe.cc"), WORDS, RISK],
            include_dirs=[CORE],
        )

    def ask(self, *questions):
        done = subprocess.run(
            [self.exe],
            input="\n".join(questions) + "\n",
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = done.stdout.splitlines()
        self.assertEqual(len(lines), len(questions))
        return lines

    def explain(self, **kw):
        return parse_risk(self.ask(risk_query(**kw))[0])

    def test_fake_bank_login_lookalike_new_site_is_high_risk(self):
        sev, name, headline, bullets, guidance = self.explain(
            layout=NEW,
            first_visit=1,
            lookalike=1,
            official="chase.com",
            asks_password=1,
        )
        self.assertEqual((sev, name), (RISK_HIGH, "highRisk"))
        self.assertEqual(headline, "High risk: pause before signing in or paying.")
        self.assertEqual(
            bullets,
            [
                "This site may be impersonating Chase.",
                "Its address looks like chase.com.",
                "It asks for sign-in details.",
                "You have never visited this site before.",
            ],
        )
        self.assertIn("Do not enter passwords or card details", guidance)

    def test_fake_bank_login_with_card_and_recent_rdap_lists_all_signals(self):
        sev, name, headline, bullets, guidance = self.explain(
            layout=NEW,
            first_visit=1,
            lookalike=1,
            official="wellsfargo.com",
            asks_password=1,
            asks_card=1,
            recent_rdap=1,
        )
        self.assertEqual((sev, name), (RISK_HIGH, "highRisk"))
        self.assertEqual(headline, "High risk: pause before signing in or paying.")
        self.assertEqual(
            bullets,
            [
                "This site may be impersonating Wells Fargo.",
                "Its address looks like wellsfargo.com.",
                "It asks for sign-in and card details.",
                "You have never visited this site before.",
                "The domain was registered recently.",
            ],
        )
        self.assertTrue(guidance)

    def test_legit_known_bank_with_password_or_card_form_is_none(self):
        for kw in (
            dict(layout=KNOWN, asks_password=1),
            dict(layout=KNOWN, asks_card=1),
            dict(layout=KNOWN, asks_password=1, asks_card=1),
            dict(layout=KNOWN, first_visit=1, asks_password=1, asks_card=1),
            dict(layout=KNOWN),
        ):
            sev, name, headline, bullets, guidance = self.explain(**kw)
            self.assertEqual((sev, name), (RISK_NONE, "none"), kw)
            self.assertEqual(headline, "", kw)
            self.assertEqual(bullets, [], kw)
            self.assertEqual(guidance, "", kw)

    def test_plain_new_site_without_risk_signals_stays_quiet(self):
        sev, name, headline, bullets, guidance = self.explain(layout=NEW, first_visit=1)
        self.assertEqual((sev, name), (RISK_NONE, "none"))
        self.assertEqual((headline, bullets, guidance), ("", [], ""))

    def test_neutral_and_blocked_layouts(self):
        # 1-day visited neutral page with a normal sign-in form stays quiet.
        self.assertEqual(
            self.explain(layout=NONE, asks_password=1)[:2], (RISK_NONE, "none")
        )
        # Blocked interstitial already owns the full screen.
        self.assertEqual(
            self.explain(
                layout=BLOCKED,
                first_visit=1,
                lookalike=1,
                official="paypal.com",
                asks_password=1,
                phone_scam=1,
            )[:2],
            (RISK_NONE, "none"),
        )

    def test_punycode_plus_card_form_is_high_risk(self):
        sev, name, headline, bullets, guidance = self.explain(
            layout=NEW,
            first_visit=1,
            punycode=1,
            asks_card=1,
        )
        self.assertEqual((sev, name), (RISK_HIGH, "highRisk"))
        self.assertEqual(headline, "High risk: pause before signing in or paying.")
        self.assertEqual(
            bullets,
            [
                "Its address uses disguised characters that can mimic another site.",
                "It asks for card details.",
                "You have never visited this site before.",
            ],
        )
        self.assertIn("Do not enter passwords or card details", guidance)

    def test_punycode_plus_matched_brand_and_card_form(self):
        sev, _, _, bullets, _ = self.explain(
            layout=NEW,
            first_visit=1,
            lookalike=1,
            official="apple.com",
            punycode=1,
            asks_card=1,
        )
        self.assertEqual(sev, RISK_HIGH)
        self.assertEqual(
            bullets,
            [
                "This site may be impersonating Apple.",
                "Its address looks like apple.com.",
                "Its address uses disguised characters that can mimic another site.",
                "It asks for card details.",
                "You have never visited this site before.",
            ],
        )

    def test_newly_registered_rdap_plus_password_form_is_high_risk(self):
        sev, name, headline, bullets, guidance = self.explain(
            layout=NEW,
            first_visit=1,
            recent_rdap=1,
            asks_password=1,
        )
        self.assertEqual((sev, name), (RISK_HIGH, "highRisk"))
        self.assertEqual(headline, "High risk: pause before entering your details.")
        self.assertEqual(
            bullets,
            [
                "It asks for sign-in details.",
                "You have never visited this site before.",
                "The domain was registered recently.",
            ],
        )
        self.assertIn("Do not enter passwords or card details", guidance)

    def test_insecure_http_plus_password_or_card_form_is_high_risk(self):
        sev, name, headline, bullets, guidance = self.explain(
            layout=NEW,
            first_visit=1,
            insecure_http=1,
            asks_password=1,
        )
        self.assertEqual((sev, name), (RISK_HIGH, "highRisk"))
        self.assertEqual(headline, "High risk: pause before entering your details.")
        self.assertEqual(
            bullets,
            [
                "It asks for sign-in details.",
                "The connection is not private, so anything you type could be seen "
                "by others.",
                "You have never visited this site before.",
            ],
        )
        self.assertTrue(guidance)

        # Even on a known/neutral site, entering a password over plain HTTP is High Risk.
        sev_known, _, _, bullets_known, _ = self.explain(
            layout=KNOWN, insecure_http=1, asks_password=1
        )
        self.assertEqual(sev_known, RISK_HIGH)
        self.assertIn("It asks for sign-in details.", bullets_known)
        self.assertIn(
            "The connection is not private, so anything you type could be seen "
            "by others.",
            bullets_known,
        )

    def test_phone_scam_signal_is_always_high_risk(self):
        for layout in (NEW, KNOWN, NONE):
            sev, name, headline, bullets, guidance = self.explain(
                layout=layout, phone_scam=1
            )
            self.assertEqual((sev, name), (RISK_HIGH, "highRisk"), layout)
            self.assertEqual(headline, "High risk: this looks like a support scam.")
            self.assertIn("This page showed a fake support warning.", bullets)
            self.assertIn("Do not call any phone number", guidance)

    def test_scam_list_is_always_high_risk(self):
        sev, name, headline, bullets, guidance = self.explain(
            layout=SCAM,
            first_visit=1,
            lookalike=1,
            official="paypal.com",
            asks_card=1,
        )
        self.assertEqual((sev, name), (RISK_HIGH, "highRisk"))
        self.assertEqual(headline, "High risk: this site is on the scam list.")
        self.assertEqual(bullets[0], "This site is on the scam list.")
        self.assertIn("This site may be impersonating PayPal.", bullets)
        self.assertIn("It asks for card details.", bullets)
        self.assertTrue(guidance)

    def test_single_signal_caution_cases(self):
        cases = [
            (
                dict(layout=NEW, first_visit=1, asks_password=1),
                [
                    "It asks for sign-in details.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(layout=NEW, first_visit=1, asks_card=1),
                [
                    "It asks for card details.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(layout=NEW, first_visit=1, asks_password=1, asks_card=1),
                [
                    "It asks for sign-in and card details.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(layout=NEW, first_visit=1, lookalike=1, official="paypal.com"),
                [
                    "This site may be impersonating PayPal.",
                    "Its address looks like paypal.com.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(
                    layout=NEW,
                    first_visit=1,
                    lookalike=1,
                    official="royalpost.net",
                    used_site=1,
                ),
                [
                    "This site may be impersonating a site you use.",
                    "Its address looks like royalpost.net.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(
                    layout=NEW,
                    first_visit=1,
                    lookalike=1,
                    official="paypal.com",
                    used_site=1,
                ),
                [
                    "This site may be impersonating PayPal.",
                    "Its address looks like paypal.com, a site you use.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(
                    layout=NEW,
                    first_visit=0,
                    lookalike=1,
                    official="fnb.example",
                    brand="First National Bank",
                ),
                [
                    "This site may be impersonating First National Bank.",
                    "Its address looks like fnb.example.",
                    "You do not visit this site regularly.",
                ],
            ),
            (
                dict(layout=NEW, first_visit=1, punycode=1),
                [
                    "Its address uses disguised characters that can mimic another site.",
                    "You have never visited this site before.",
                ],
            ),
            (
                dict(layout=NEW, first_visit=1, recent_rdap=1),
                [
                    "You have never visited this site before.",
                    "The domain was registered recently.",
                ],
            ),
            (
                dict(layout=NEW, first_visit=1, insecure_http=1),
                [
                    "The connection is not private.",
                    "You have never visited this site before.",
                ],
            ),
        ]
        for kw, expected_bullets in cases:
            sev, name, headline, bullets, guidance = self.explain(**kw)
            self.assertEqual((sev, name), (RISK_CAUTION, "caution"), kw)
            self.assertEqual(headline, "Take a closer look at this site.", kw)
            self.assertEqual(bullets, expected_bullets, kw)
            self.assertTrue(guidance, kw)

    def test_compound_structural_signals_escalate_to_high_risk_without_forms(self):
        for kw in (
            dict(layout=NEW, lookalike=1, official="chase.com", recent_rdap=1),
            dict(layout=NEW, punycode=1, recent_rdap=1),
            dict(layout=NEW, lookalike=1, official="chase.com", insecure_http=1),
            dict(layout=NEW, punycode=1, insecure_http=1),
            dict(layout=NEW, recent_rdap=1, insecure_http=1),
        ):
            sev, name, headline, bullets, guidance = self.explain(**kw)
            self.assertEqual((sev, name), (RISK_HIGH, "highRisk"), kw)
            self.assertEqual(headline, "High risk: take extra care on this site.", kw)
            self.assertGreaterEqual(len(bullets), 2, kw)
            self.assertTrue(guidance, kw)

    def test_display_brand_for_domain(self):
        got = self.ask(
            "brand paypal.com",
            "brand WWW.CHASE.COM.",
            "brand wellsfargo.com",
            "brand bankofamerica.com",
            "brand barclays.co.uk",
            "brand my-credit-union.example",
            "brand royalpost.net",
            "brand -",
        )
        self.assertEqual(
            got,
            [
                "PayPal",
                "Chase",
                "Wells Fargo",
                "Bank of America",
                "Barclays",
                "My Credit Union",
                "Royalpost",
                "",
            ],
        )

    def test_exhaustive_signal_matrix_on_new_and_known_sites(self):
        # Exercise every single combination of the 7 core local booleans (128
        # combinations per layout = 256 total) in a single probe invocation.
        queries = []
        expected = []
        for layout in (NEW, KNOWN):
            for bits in itertools.product((0, 1), repeat=7):
                (
                    first_visit,
                    lookalike,
                    punycode,
                    asks_card,
                    asks_password,
                    recent_rdap,
                    insecure_http,
                ) = bits
                official = "chase.com" if lookalike else "-"
                queries.append(
                    risk_query(
                        layout=layout,
                        first_visit=first_visit,
                        lookalike=lookalike,
                        official=official,
                        punycode=punycode,
                        asks_card=asks_card,
                        asks_password=asks_password,
                        recent_rdap=recent_rdap,
                        insecure_http=insecure_http,
                    )
                )
                impersonation = bool(lookalike or punycode)
                asks_sensitive = bool(asks_card or asks_password)
                structural = int(impersonation) + int(recent_rdap) + int(insecure_http)
                if (asks_sensitive and structural >= 1) or structural >= 2:
                    want = RISK_HIGH
                elif structural >= 1 or (layout == NEW and asks_sensitive):
                    want = RISK_CAUTION
                else:
                    want = RISK_NONE
                expected.append((layout, bits, want))

        answers = self.ask(*queries)
        for (layout, bits, want), raw in zip(expected, answers, strict=True):
            sev, _, headline, bullets, guidance = parse_risk(raw)
            self.assertEqual(sev, want, (layout, bits, raw))
            if want == RISK_NONE:
                self.assertEqual((headline, bullets, guidance), ("", [], ""))
            else:
                self.assertTrue(headline, (layout, bits))
                self.assertTrue(bullets, (layout, bits))
                self.assertTrue(guidance, (layout, bits))
                all_text = " ".join([headline, *bullets, guidance])
                self.assertNotIn("\u2014", all_text)
                for forbidden in ("Chrom", "safe", "trust", "genuine"):
                    self.assertNotIn(forbidden, all_text.lower(), all_text)

    def test_no_em_dashes_or_browser_names_in_risk_explainer_sources(self):
        for path in (RISK_H, RISK):
            with open(path, encoding="utf-8") as f:
                content = f.read()
            self.assertNotIn("\u2014", content, path)
            if path == RISK:
                self.assertNotIn("Chrome", content, path)
                self.assertNotIn("Chromium", content, path)


if __name__ == "__main__":
    unittest.main()
