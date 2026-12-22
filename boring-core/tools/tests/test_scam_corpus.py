#!/usr/bin/env python3
"""Offline legitimate + scam false-positive and recall corpus tests.

Compiles the real Chromium-free C++ rules via _probe_cache.build_probe()
(lookalike_brands.cc, passport_words.cc, list_versions.cc) and evaluates:
  1. 0.00% FP hard gate on Chromium's vendored Top-10k domains.list (bare
     domains plus common benign subdomains).
  2. <0.1% FP hard gate on a large international & subdomain legitimate corpus
     (brand x partner SaaS platforms, regional banks/postal/tax ccTLDs,
     deceptive everyday words, gateways/translators, and native-script IDNs).
  3. High recall across global-brand ASCII homoglyphs, hyphen splits, free
     hosting platforms, subdomain target embedding, account-word combos,
     fake-gateway bypasses, Passport soft-lookalike/punycode cues, and daily
     scam-list freshness scheduling.

Zero network traffic, zero Chromium build tree required.
Usage: python -m pytest boring-core/tools/tests/test_scam_corpus.py -s
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(TESTS)
CORE = os.path.dirname(TOOLS)
SCAM = os.path.join(CORE, "components", "boring", "scam")
PASSPORT = os.path.join(CORE, "components", "boring", "passport")
LISTS = os.path.join(CORE, "components", "boring", "lists")
for _p in (TOOLS, TESTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import get_scamlist  # noqa: E402

SUFFIXES = get_scamlist.load_public_suffixes()
TOP_DOMAINS = get_scamlist.TOP_DOMAINS_FILE

# SaaS, enterprise SSO, and hosting platforms where real companies keep a
# tenant subdomain named after their brand.
PARTNER_PLATFORMS = (
    "zendesk.com",
    "freshdesk.com",
    "my.salesforce.com",
    "my.site.com",
    "force.com",
    "okta.com",
    "auth0.com",
    "onelogin.com",
    "awsapps.com",
    "atlassian.net",
    "statuspage.io",
    "service-now.com",
    "myworkdayjobs.com",
    "greenhouse.io",
    "sharepoint.com",
    "onmicrosoft.com",
    "qualtrics.com",
    "stackexchange.com",
    "wordpress.com",
    "myshopify.com",
    "squarespace.com",
    "webflow.io",
    "carrd.co",
    "github.io",
    "pages.dev",
    "netlify.app",
    "vercel.app",
    "cloudfront.net",
)

# Ordinary international hosts, brand ccTLD variants, everyday words containing
# rn/vv/0/1 substrings, gateways, and legitimate native-script IDNs (punycode).
HARD_LEGIT_HOSTS = (
    # Ordinary words with rn/vv/0/1 patterns or near-brand shapes.
    "modern.de",
    "corner.co.uk",
    "northern.ca",
    "turnip.org",
    "vivid.com",
    "ovvio.it",
    "stearn.example.edu",
    "1cloud.example-host.net",
    "learn.ac.uk",
    "barn.com",
    "born.de",
    "horn.ch",
    "corn.fr",
    "stern.de",
    "kern.at",
    "bern.ch",
    "cairn.info",
    "vorne.de",
    "savvydog.com",
    "revved.io",
    "postoffice.co.uk",
    "monza.it",
    "klara.de",
    "rabbi.org",
    "swed.se",
    "in-post.example.org",
    "elster-valley.de",
    "ameli-hotel.fr",
    "inter-ac.example.edu",
    "by-bit.example.dev",
    "evri-day.org",
    "yodel-music.ch",
    "halifax-tourism.ca",
    "nationwide-roofing.co.uk",
    "phantom-theater.com",
    "exodus-travel.com",
    "chase-music.org",
    "wise-choice.co.uk",
    "booking-guide.eu",
    "ledger-books.org",
    "target-archery.net",
    "postbank-fans.de",
    "halifax.account-login.com",
    "nationwide.account-login.com",
    "phantom.account-login.com",
    "exodus.account-login.com",
    # Legitimate multi-country ccTLDs and brand-owned domains.
    "amazon.de",
    "amazon.co.jp",
    "amazon.com.br",
    "paypal.co.uk",
    "ebay.de",
    "ebay.com.au",
    "santander.co.uk",
    "santander.es",
    "hsbc.co.uk",
    "hsbc.com.hk",
    "bnpparibas.fr",
    "nordea.se",
    "nordea.fi",
    "nordea.dk",
    "nordea.no",
    "swedbank.lt",
    "revolut.eu",
    "klarna.de",
    "klarna.se",
    "monzo.me",
    "rabobank.com",
    "commerzbank.com",
    "sparkasse.at",
    "raiffeisen.at",
    "postnord.dk",
    "postnord.no",
    "postnord.fi",
    "correos.cl",
    "inpost.co.uk",
    "inpost.it",
    "rakuten.com",
    "shopee.sg",
    "shopee.co.id",
    "mercadolibre.com.ar",
    "mercadolibre.com.mx",
    "mercadopago.com.br",
    "nubank.com.mx",
    "itau.cl",
    "deutschebank.de",
    "creditagricole.fr",
    "protonmail.com",
    # Legitimate brand subdomains on their own domains.
    "online.deutsche-bank.de",
    "mein.sparkasse.de",
    "mabanque.bnpparibas.com",
    "netbank.commbank.com.au",
    "app.nubank.com.br",
    "suivi.laposte.fr",
    "tracking.postnord.se",
    "mijn.belastingdienst.nl",
    "login.elster.de",
    "app.uniswap.org",
    "mail.proton.me",
    # Legitimate translator, gateway, and CDN hosts showing global brands.
    "www-deutsche-bank-de.translate.goog",
    "www-laposte-fr.cdn.ampproject.org",
    "www-commbank-com-au.turbopages.org",
    "www.commbank.com.au.mcas.ms",
    "www.belastingdienst.nl.rproxy.goskope.com",
    "www-rabobank-nl.ezproxy.library.ubc.ca",
    "www-nubank-com-br.eu1.proxy.openathens.net",
    "www.rakuten.co.jp.edgekey.net",
    "www.postnord.se.globalredir.akadns.net",
    "www-monzo-com.ezproxy-prd.example.ac.uk",
    # Legitimate native-script internationalized domains (punycode).
    # lookalike_brands.cc leaves xn-- labels to Chromium's IDN spoof checks.
    "xn--mnchen-3ya.de",
    "xn--bcher-kva.de",
    "xn--e1afmkfd.xn--p1ai",
    "xn--wgv71a119e.jp",
    "xn--kprw13d.tw",
    "xn--o3cw4h.th",
    "xn--caf-dma.fr",
    "xn--strae-oqa.de",
    "xn--gteborg-90a.se",
    "xn--kbenhavn-54a.dk",
    "xn--zrich-kva.ch",
    "xn--d87aa.kr",
    "xn--mnchen-3ya.github.io",
    "xn--bcher-kva.pages.dev",
)

# Representative non-everyday global brands across all added regions/verticals
# for combo / account-word and embedding recall verification.
GLOBAL_BRAND_SAMPLES = (
    # EU banks
    ("deutschebank", "deutsche-bank.de"),
    ("commerzbank", "commerzbank.de"),
    ("sparkasse", "sparkasse.de"),
    ("bnpparibas", "bnpparibas.com"),
    ("creditagricole", "credit-agricole.fr"),
    ("rabobank", "rabobank.nl"),
    ("caixabank", "caixabank.es"),
    ("unicredit", "unicredit.it"),
    ("nordea", "nordea.com"),
    ("swedbank", "swedbank.se"),
    ("monzo", "monzo.com"),
    ("klarna", "klarna.com"),
    ("mbank", "mbank.pl"),
    # APAC banks & platforms
    ("commbank", "commbank.com.au"),
    ("westpac", "westpac.com.au"),
    ("rakuten", "rakuten.co.jp"),
    ("alipay", "alipay.com"),
    ("hdfcbank", "hdfcbank.com"),
    ("shopee", "shopee.com"),
    # LATAM & North America fintech
    ("nubank", "nubank.com.br"),
    ("mercadolibre", "mercadolibre.com"),
    ("mercadopago", "mercadopago.com"),
    ("interac", "interac.ca"),
    ("wealthsimple", "wealthsimple.com"),
    # Crypto wallets & exchanges
    ("rabby", "rabby.io"),
    ("trustwallet", "trustwallet.com"),
    ("uniswap", "uniswap.org"),
    ("bybit", "bybit.com"),
    ("kucoin", "kucoin.com"),
    ("solflare", "solflare.com"),
    # Postal carriers
    ("deutschepost", "deutschepost.de"),
    ("laposte", "laposte.fr"),
    ("postnord", "postnord.se"),
    ("auspost", "auspost.com.au"),
    ("postnl", "postnl.nl"),
    ("inpost", "inpost.pl"),
    ("correios", "correios.com.br"),
    # Tax & digital ID portals
    ("belastingdienst", "belastingdienst.nl"),
    ("impots", "impots.gouv.fr"),
    ("elster", "elster.de"),
    ("skatteverket", "skatteverket.se"),
    ("digid", "digid.nl"),
    ("bankid", "bankid.com"),
    # Cloud / security
    ("protonmail", "proton.me"),
    ("bitwarden", "bitwarden.com"),
    ("cloudflare", "cloudflare.com"),
)


def site_of(host: str) -> str:
    return get_scamlist.registrable_domain(host, *SUFFIXES) or host


def load_brands() -> list[tuple[str, str]]:
    with open(os.path.join(SCAM, "lookalike_brands.inc"), encoding="utf-8") as f:
        return re.findall(r'\{"([^"]*)",\s*"([^"]*)"\}', f.read())


def load_top_domains() -> list[str]:
    with open(TOP_DOMAINS, encoding="utf-8") as f:
        return [
            line.strip()
            for line in f.read().splitlines()
            if line.strip() and not line.startswith("#")
        ]


def run_probe(exe: str, lines: list[str]) -> list[str]:
    done = subprocess.run(
        [exe],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    answers = done.stdout.split("\n")[:-1]
    assert len(answers) == len(lines), (len(answers), len(lines))
    return [a.strip() for a in answers]


def ascii_homoglyph_mutations(name: str) -> list[tuple[str, str]]:
    out = []
    for old, new in (("o", "0"), ("l", "1"), ("m", "rn"), ("w", "vv")):
        if old in name:
            out.append((name.replace(old, new, 1), f"{old}->{new}"))
    return out


class ScamCorpusTest(unittest.TestCase):
    lookalike_exe: str
    passport_exe: str
    lists_exe: str

    @classmethod
    def setUpClass(cls):
        cls.lookalike_exe = _probe_cache.build_probe(
            "lookalike_probe",
            [
                os.path.join(TESTS, "lookalike_probe.cc"),
                os.path.join(SCAM, "lookalike_brands.cc"),
            ],
            include_dirs=[CORE],
        )
        cls.passport_exe = _probe_cache.build_probe(
            "passport_probe",
            [
                os.path.join(TESTS, "passport_probe.cc"),
                os.path.join(PASSPORT, "passport_words.cc"),
                os.path.join(PASSPORT, "risk_explainer.cc"),
            ],
            include_dirs=[CORE],
        )
        cls.lists_exe = _probe_cache.build_probe(
            "lists_floor_probe",
            [
                os.path.join(TESTS, "lists_floor_probe.cc"),
                os.path.join(LISTS, "list_versions.cc"),
            ],
            include_dirs=[CORE],
        )

    def ask_domains(self, domains: list[str]) -> list[str]:
        return run_probe(self.lookalike_exe, domains)

    def ask_hosts(self, hosts: list[str]) -> list[str]:
        answers = run_probe(self.lookalike_exe, [f"{h} {site_of(h)}" for h in hosts])
        brands = []
        for ans in answers:
            brand = ans.split(" ", 1)[0]
            brands.append("" if brand == "-" else brand)
        return brands

    def test_global_brand_list_coverage_and_hygiene(self):
        pairs = load_brands()
        self.assertGreaterEqual(len(pairs), 180)
        names = [n for n, _ in pairs]
        self.assertEqual(len(names), len(set(names)), "duplicate brand name")

        by_name = dict(pairs)
        for name, domain in GLOBAL_BRAND_SAMPLES:
            with self.subTest(brand=name):
                self.assertEqual(by_name.get(name), domain)

        for name, domain in pairs:
            with self.subTest(name=name, domain=domain):
                self.assertRegex(name, r"^[a-z0-9]{4,}$")
                self.assertRegex(domain, r"^[a-z0-9.-]+\.[a-z]+$")
                self.assertEqual(
                    get_scamlist.registrable_domain(domain, *SUFFIXES),
                    domain,
                    f"{domain} is not a registrable domain under vendored PSL",
                )

    def test_top_domains_zero_false_positives(self):
        """Hard gate: 0.00% FP on Chromium's Top-10k domains.list."""
        top = load_top_domains()
        self.assertGreater(len(top), 8000)

        bare_hits = [
            (d, got) for d, got in zip(top, self.ask_domains(top), strict=True) if got
        ]
        # Also test common benign subdomains on every top domain.
        sub_hosts = [
            f"{prefix}.{d}"
            for d in top
            for prefix in ("www", "login", "app", "mail", "support")
        ]
        sub_hits = [
            (h, got)
            for h, got in zip(sub_hosts, self.ask_hosts(sub_hosts), strict=True)
            if got
        ]
        total = len(top) + len(sub_hosts)
        fp = len(bare_hits) + len(sub_hits)
        print(
            f"\ncorpus top-domains: {fp}/{total} flagged "
            f"({fp / total * 100:.4f}% FP, bare={len(bare_hits)}, sub={len(sub_hits)})"
        )
        self.assertEqual(bare_hits, [], f"Top-domain bare FPs: {bare_hits[:20]}")
        self.assertEqual(sub_hits, [], f"Top-domain subdomain FPs: {sub_hits[:20]}")

    def test_hard_international_and_subdomain_legit_corpus_under_0_1_pct_fp(self):
        """Hard gate: <0.1% FP across >=15k hard international & partner hosts."""
        pairs = load_brands()
        legit_hosts = list(HARD_LEGIT_HOSTS)
        for name, _ in pairs:
            for platform in PARTNER_PLATFORMS:
                legit_hosts.append(f"{name}.{platform}")
                legit_hosts.append(f"www.{name}.{platform}")
                legit_hosts.append(f"{name}-support.{platform}")
        self.assertGreater(len(legit_hosts), 15_000)

        flagged = [
            (h, got)
            for h, got in zip(legit_hosts, self.ask_hosts(legit_hosts), strict=True)
            if got
        ]
        fp_rate = len(flagged) / len(legit_hosts)
        print(
            f"\ncorpus hard-legit: {len(flagged)}/{len(legit_hosts)} flagged "
            f"({fp_rate * 100:.4f}% FP)"
        )
        for host, brand in flagged[:20]:
            print(f"  FP: {host} -> {brand}")
        self.assertLess(fp_rate, 0.001, f"FP rate >= 0.1%: {flagged[:20]}")
        self.assertEqual(flagged, [], f"Unexpected legit FPs: {flagged[:20]}")

    def test_global_brand_homoglyph_embedding_and_combo_recall(self):
        """Strong recall across global-brand homoglyphs, embedding, and combos."""
        pairs = load_brands()

        # Class A: ASCII homoglyphs across all brands (bare, affixed, hosted)
        # + hyphen-split brand labels.
        homoglyph_cases: list[tuple[str, str]] = []
        for name, domain in pairs:
            tld = domain.split(".", 1)[1]
            if len(name) >= 6:
                mid = len(name) // 2
                split_label = f"{name[:mid]}-{name[mid:]}"
                if f"{split_label}.{tld}" != domain:
                    homoglyph_cases.append((f"{split_label}.{tld}", domain))
            for mutated, _swap in ascii_homoglyph_mutations(name):
                homoglyph_cases.append((f"{mutated}.{tld}", domain))
                homoglyph_cases.append((f"secure-{mutated}.top", domain))
                homoglyph_cases.append((f"{mutated}-verify.github.io", domain))
                homoglyph_cases.append((f"{mutated}.pages.dev", domain))
                homoglyph_cases.append((f"{mutated}.workers.dev", domain))

        # Class B: Global subdomain target embedding + other addresses.
        embed_cases: list[tuple[str, str]] = [
            ("deutschebank.de.account-check.xyz", "deutsche-bank.de"),
            ("creditagricole.fr.secure-area.info", "credit-agricole.fr"),
            ("protonmail.com.auth-check.top", "proton.me"),
        ]
        for name, domain in GLOBAL_BRAND_SAMPLES:
            embed_cases.append((f"{domain}.account-check.xyz", domain))
            embed_cases.append((f"www.{domain}-verify.top", domain))
            embed_cases.append((f"{domain}.verify-team.github.io", domain))
            if domain.endswith(".com"):
                hyphened = domain.replace(".", "-")
                embed_cases.append((f"www-{hyphened}.login-check.top", domain))
            muts = ascii_homoglyph_mutations(name)
            if muts:
                embed_cases.append((f"{muts[0][0]}.secure-portal.info", domain))

        # Class C: Account-word combo subdomains on non-everyday global brands.
        combo_cases: list[tuple[str, str]] = []
        for name, domain in GLOBAL_BRAND_SAMPLES:
            combo_cases.append((f"www-{name}.secure-login.top", domain))
            combo_cases.append((f"{name}.account-verify.info", domain))
            combo_cases.append((f"{name}-login.verify-account.net", domain))

        # Class D: Whole-host private-registry spoofs and fake-gateway bypasses.
        bypass_cases: list[tuple[str, str]] = [
            ("rnetamask.user.fm", "metamask.io"),
            ("phant0m.user.fm", "phantom.app"),
            ("revo1ut.user.fm", "revolut.com"),
            ("1aposte.user.fm", "laposte.fr"),
            ("c0mmbank.user.fm", "commbank.com.au"),
            ("c0mmerzbank.user.fm", "commerzbank.de"),
            ("belastingd1enst.user.fm", "belastingdienst.nl"),
            ("deutsche-bank.de.proxy.evil.top", "deutsche-bank.de"),
            ("laposte.fr.lib.evil.top", "laposte.fr"),
            (
                "www-monzo-com-parcel--fee-net.turbopages.org",
                "monzo.com",
            ),
            (
                "www-bnpparibas-com-parcel--fee-net.cdn.ampproject.org",
                "bnpparibas.com",
            ),
            ("www.nubank.com.br.proxy-login.top", "nubank.com.br"),
        ]

        # Translated scammer sites on translate.goog (a private suffix, handled
        # by Chromium's target-embedding rule) must NOT be exempted by ShowsSite().
        translated_not_shown = [
            ("www-monzo-com-parcel--fee-net.translate.goog", "monzo.com"),
            ("www-commbank-com-au-parcel--fee-net.translate.goog", "commbank.com.au"),
            (
                "www-deutsche-bank-de-verify--login-top.translate.goog",
                "deutsche-bank.de",
            ),
        ]
        shows_answers = run_probe(
            self.lookalike_exe,
            [f"{h} {site_of(h)} {addr}" for h, addr in translated_not_shown],
        )
        self.assertEqual(shows_answers, ["0"] * len(translated_not_shown))

        for label, cases, min_recall in (
            ("homoglyphs+splits+hosted", homoglyph_cases, 0.99),
            ("subdomain-embedding", embed_cases, 0.98),
            ("account-word-combos", combo_cases, 1.00),
            ("whole-host+fake-gateway", bypass_cases, 1.00),
        ):
            got = self.ask_hosts([h for h, _ in cases])
            missed = [
                (h, want, actual)
                for (h, want), actual in zip(cases, got, strict=True)
                if actual != want
            ]
            caught = len(cases) - len(missed)
            recall = caught / len(cases)
            print(
                f"\ncorpus recall [{label}]: {caught}/{len(cases)} "
                f"({recall * 100:.2f}%)"
            )
            for host, want, actual in missed[:10]:
                print(f"  miss: {host} -> {actual or 'none'}, want {want}")
            self.assertGreaterEqual(
                recall,
                min_recall,
                f"{label} recall {recall:.4f} < {min_recall}: {missed[:10]}",
            )

    def test_passport_and_daily_scam_freshness_matrix(self):
        """Verifies Passport punycode/lookalike rules and daily scam freshness."""
        # Passport: chip/facts for normal, soft-lookalike, and punycode spoof.
        passport_out = run_probe(
            self.passport_exe,
            [
                # Known site (2 days, clean) -> Known (1)
                "chip 1 0 0 0 0 2 0 0 0 0 0",
                # Soft-lookalike on previously visited site -> New to you (2)
                "chip 1 0 0 0 0 5 1 0 0 0 0",
                # Punycode spoof on previously visited site -> New to you (2)
                "chip 1 0 0 0 0 5 0 0 0 0 1",
                # Marked known overrides soft-lookalike / punycode on chip -> Known (1)
                "chip 1 0 0 0 1 5 1 0 0 0 1",
                # Facts on New to you with punycode spoof alone -> visits;twin;
                "facts 2 0 0 1 0 0 1",
                # Punycode cue wording has no em dash and explains punycode.
                "twin - 0 1",
                "twin apple.com 0 1",
            ],
        )
        self.assertTrue(passport_out[0].startswith("1|Known site|"))
        self.assertTrue(passport_out[1].startswith("2|New to you|"))
        self.assertTrue(passport_out[2].startswith("2|New to you|"))
        self.assertTrue(passport_out[3].startswith("1|Known site|"))
        self.assertEqual(passport_out[4], "visits;twin;")
        self.assertIn("punycode", passport_out[5])
        self.assertIn("apple.com", passport_out[6])
        self.assertIn("punycode", passport_out[6])
        for line in passport_out:
            self.assertNotIn("\u2014", line)

        # Daily scam freshness vs 7-day filter freshness.
        now = 1_796_000_000
        day = 86_400
        freshness_cases = [
            # (filters_age_days, scam_age_days, checked_age_days, want_check)
            (0, 0, None, "no"),
            (6, 0.5, None, "no"),
            (0, 1, None, "yes"),
            (3, 1, None, "yes"),
            (3, 2, 0.5, "no"),
            (3, 2, 1, "yes"),
            (7, 0, None, "yes"),
            (7, 0, 0.5, "no"),
            (7, 0, 1, "yes"),
        ]
        queries = []
        for f_age, s_age, c_age, _ in freshness_cases:
            f_ts = now - int(f_age * day)
            s_ts = now - int(s_age * day)
            c_ts = "-" if c_age is None else str(now - int(c_age * day))
            queries.append(f"check {f_ts} {s_ts} {c_ts} {now}")
        got = run_probe(self.lists_exe, queries)
        for case, actual in zip(freshness_cases, got, strict=True):
            with self.subTest(case=case):
                self.assertEqual(actual, case[3])


if __name__ == "__main__":
    unittest.main()
