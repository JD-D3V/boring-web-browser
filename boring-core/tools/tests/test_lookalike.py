#!/usr/bin/env python3
"""Tests for the look-alike address matcher.

components/boring/scam/lookalike_brands.cc decides whether a plain-letter
address (paypa1.com) is dressed up as a well known site (paypal.com). It is
plain standard C++, so this compiles the real file, not a copy, into a
small program with the Visual Studio compiler and asks it a table of
questions. No Chromium tree and no browser.

It also judges whole addresses: a brand put in front of another site's name
(paypal.com.account-check.xyz, paypa1.secure-check.com). The tests split an
address into the site and what is in front of it with the public suffix list
in tools/data, the way the browser does with its own copy.

Two kinds of case matter equally. The positives are what scammers register.
The negatives are every ordinary site, and a warning that cries wolf on
them gets turned off, so they are as much of the contract as the positives.

Addresses with letters of other alphabets (xn--) are Chromium's job, using
its own spoof checks and top-site list. They are covered by the real
browser in smoke_lookalike.py; here they only have to be left alone.

Usage: python -m pytest boring-core/tools/tests/test_lookalike.py -s
"""

import os
import re
import subprocess
import sys
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(TESTS)
CORE = os.path.dirname(TOOLS)
SCAM = os.path.join(CORE, "components", "boring", "scam")
for _p in (TOOLS, TESTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _probe_cache  # noqa: E402
import get_scamlist  # noqa: E402
import smoke_lookalike  # noqa: E402

# Chromium's own list of the most visited sites, the copy in tools/data. A
# real, unbiased sample of ordinary addresses.
TOP_DOMAINS = get_scamlist.TOP_DOMAINS_FILE

# (address, the site it copies)
HITS = [
    # Free hosting platforms count as registries (pass 2, T1).
    ("paypa1-login.github.io", "paypal.com"),
    ("amaz0n.netlify.app", "amazon.com"),
    ("paypa1.pages.dev", "paypal.com"),
    ("paypa1.com", "paypal.com"),
    ("rnicrosoft.com", "microsoft.com"),
    ("micros0ft.com", "microsoft.com"),
    ("g00gle.com", "google.com"),
    ("goog1e.com", "google.com"),
    ("amaz0n.com", "amazon.com"),
    ("arnazon.com", "amazon.com"),
    ("app1e.com", "apple.com"),
    ("faceb00k.com", "facebook.com"),
    ("netf1ix.com", "netflix.com"),
    ("1nstagram.com", "instagram.com"),
    ("instagrarn.com", "instagram.com"),
    ("vvalmart.com", "walmart.com"),
    ("c0inbase.com", "coinbase.com"),
    ("z00m.us", "zoom.us"),
    ("wellsfarg0.com", "wellsfargo.com"),
    ("rbcroya1bank.com", "rbcroyalbank.com"),
    # Another ending is no help: the name is what people read.
    ("paypa1.net", "paypal.com"),
    ("paypa1.co.uk", "paypal.com"),
    ("paypa1.shop", "paypal.com"),
    # Words added around the copy, the shape the plan names.
    ("paypa1-support.com", "paypal.com"),
    ("secure-paypa1.com", "paypal.com"),
    ("micros0ft-account-verify.com", "microsoft.com"),
    ("login-rnicrosoft.com", "microsoft.com"),
    # A hyphen put inside the name.
    ("pay-pal.com", "paypal.com"),
    ("e-bay.com", "ebay.com"),
    ("face-book.com", "facebook.com"),
    ("goo-gle.com", "google.com"),
]

# Ordinary addresses: nothing to say about any of these.
CLEAN = [
    "paypal.github.io",
    "my-notes.github.io",
    # The brands themselves, on their own and other endings.
    "paypal.com",
    "paypal.org",
    "paypal.me",
    "microsoft.com",
    "microsoft.ca",
    "wal-mart.com",
    "google.co.uk",
    "amazon.co.uk",
    "amazon.de",
    "apple.com",
    "ebay.com",
    "t-mobile.com",
    "canadapost-postescanada.ca",
    # The brand's own name plus words: a different trouble, left alone.
    "paypal-support.com",
    "apple-tree.com",
    "google-analytics.com",
    "amazon-prime-day.com",
    "my-microsoft.net",
    # Ordinary words and names that share letters with brands.
    "appie.com",
    "apples.com",
    "learn.com",
    "turnip.com",
    "northern.com",
    "corner.com",
    "modern.org",
    "rnartin.com",
    "bigcorn.com",
    "wellsfargo-fans.com",
    "vivid.com",
    "ovvio.it",
    "gooogle.com",
    "gogle.com",
    "faceboook.com",
    "wise-owl.com",
    "ledgerlive.org",
    "bookings.com",
    "example.com",
    "wikipedia.org",
    "nytimes.com",
    "bbc.co.uk",
    "mtroyal.ca",
    "kelpie.dev",
    # Digits that belong in the name.
    "web2.com",
    "2020census.org",
    "b2b-shop.com",
    "route66.com",
    "1password.com",
    "7-eleven.com",
    "100percent.com",
    "mp3tunes.com",
    "h1ghway.org",
    # Too short to say anything about.
    "g00.com",
    "a1.com",
    "",
    "com",
    # Other alphabets are Chromium's, not ours.
    "xn--pple-43d.com",
    "xn--80ak6aa92e.com",
    "xn--paypa1-9xa.com",
    # Not the shape of a name at all.
    "UPPER.COM",
    "under_score.com",
    "a.b.c.d",
]


# (address, the site it copies): a brand in front of another site's name.
SUB_HITS = [
    # The whole address, written out with dots.
    ("paypal.com.account-check.xyz", "paypal.com"),
    ("www.paypal.com.secure.account-check.xyz", "paypal.com"),
    ("chase.com.online-banking.top", "chase.com"),
    ("login.microsoftonline.com.auth-check.info", "microsoft.com"),
    ("login.live.com.signin-check.info", "microsoft.com"),
    ("www1.royalbank.com.client-area.info", "rbcroyalbank.com"),
    ("amazon.co.uk.order-7781.shop", "amazon.com"),
    ("barclays.co.uk.review.help", "barclays.co.uk"),
    ("my-paypal.com.account-check.xyz", "paypal.com"),
    ("canadapost-postescanada.ca.parcel-fee.com", "canadapost-postescanada.ca"),
    ("steamcommunity.com.trade-offer.ru", "steampowered.com"),
    # With a hyphen for the dot.
    ("paypal-com.account-check.xyz", "paypal.com"),
    ("www-scotiabank-com.client-area.info", "scotiabank.com"),
    ("accounts-google-com.example-host.top", "google.com"),
    ("www-booking-com.reservation-9.top", "booking.com"),
    # Running into the site's own name at a hyphen.
    ("royalbank.com-verify.info", "rbcroyalbank.com"),
    ("chase.com-secure.net", "chase.com"),
    ("www.barclays.co.uk-review.com", "barclays.co.uk"),
    ("metamask.io-wallet.app", "metamask.io"),
    # A misspelt copy, as a part of the name or a word of one.
    ("paypa1.secure-check.com", "paypal.com"),
    ("www.paypa1.secure-check.com", "paypal.com"),
    ("login.micros0ft.example-host.net", "microsoft.com"),
    ("arnazon-orders.example-host.net", "amazon.com"),
    ("vvellsfargo.example-host.net", "wellsfargo.com"),
    ("z00m.example-host.net", "zoom.us"),
    # Spelt right, on a site named only with words for signing in.
    ("www-paypal.secure-login.top", "paypal.com"),
    ("paypal.account-verify.com", "paypal.com"),
    ("paypal-login.secure-verification.net", "paypal.com"),
    ("www.apple.verify-account.me", "apple.com"),
    # On free hosting the tenant's name is the site.
    ("paypal.com.verify-team.github.io", "paypal.com"),
    ("paypa1.some-tenant.workers.dev", "paypal.com"),
    # And where the platform gives the name out whole, the host is.
    ("rnetamask.user.fm", "metamask.io"),
    ("0pensea-login.user.fm", "opensea.io"),
    # A gateway's word on a name anyone can register is the copy's own.
    ("paypal.com.proxy.evil.top", "paypal.com"),
    ("www.paypal.com.proxy.evil.top", "paypal.com"),
    ("www.paypal.com.lib.evil.top", "paypal.com"),
    ("paypal.com.library.evil.top", "paypal.com"),
    ("paypal.com.proxy1.evil.top", "paypal.com"),
    ("paypal.com.lib-login.evil.top", "paypal.com"),
    ("www-paypal-com.ezproxy.evil.top", "paypal.com"),
    ("www-paypal-com.ezproxy.library.evil.ca", "paypal.com"),
    # Endings that only look like a school's, and names that do.
    ("paypal.com.proxy.edu.top", "paypal.com"),
    ("paypal.com.proxy.evil-edu.com", "paypal.com"),
    ("paypal.com.proxy.evil.edu.pl", "paypal.com"),
    ("paypal.com.proxy.ubc.ca.evil.top", "paypal.com"),
    ("paypal.com.proxy.not-ubc.ca", "paypal.com"),
    # A name that only says gateway is no gateway, and neither is one that
    # comes before the address or between two of them.
    ("paypal.com.proxy-login.top", "paypal.com"),
    ("paypal.com.secure.proxy-login.top", "paypal.com"),
    ("www.lib.paypal.com.evil.top", "paypal.com"),
    ("www.lib.paypal.com.secure.evil.top", "paypal.com"),
    ("login.proxy.paypal.com.evil.top", "paypal.com"),
    ("secure.library.microsoft.com.parcel-fee.net", "microsoft.com"),
    ("a.proxy.scotiabank.com.parcel-fee.net", "scotiabank.com"),
    ("a.proxy.scotiabank-com.parcel-fee.net", "scotiabank.com"),
    ("paypal.com.proxy.microsoft.com.evil.top", "paypal.com"),
    ("paypal.com.lib.paypal.com.evil.top", "paypal.com"),
    # More of another name follows the address in the one part it is in.
    ("www-paypal-com-parcel--fee-net.cdn.ampproject.org", "paypal.com"),
    ("www-scotiabank-com-parcel--fee-net.turbopages.org", "scotiabank.com"),
    ("www-paypal-com-parcel-fee.proxy.evil.top", "paypal.com"),
    # The site's own name is asked first.
    ("login.paypa1.com", "paypal.com"),
]

# Addresses that are real, or built the way real ones are.
SUB_CLEAN = [
    # The brands' own machines and other domains.
    "www.paypal.com",
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "www1.royalbank.com",
    "appleid.cdn-apple.com",
    "c.paypal.com.paypal.ca",
    "static.paypalobjects.com",
    "www.amazon.co.uk",
    "smile.amazon.com.au",
    "amazon.com.be",
    "www.ebay.com.hk",
    "outlook.office365.com",
    "contoso.sharepoint.com",
    "secure-paypal.paypal-corp.com",
    # A brand's name in front, as companies and platforms use it.
    "apple.stackexchange.com",
    "google.example.edu",
    "amazon.jobs.example.org",
    "paypal.github.io",
    "target.bigshop.com",
    "booking.seaside-hotel.com",
    "booking-com.channel-manager.com",
    "secure-hotel-booking.com.page-host.net",
    "office.cityschool.org",
    "chase.family-name.net",
    "visa.consulate.org",
    "www-nike.design-agency.com",
    "zoom.us.example-company.com",
    "microsoft-login.example-company.com",
    "sso.example-company.com",
    "paypal.customer-support.com",
    "target.account-login.com",
    "apple.account.com",
    # Ordinary subdomains that join into a brand or read like one.
    "drop-box.example.edu",
    "best-buy.example-shop.com",
    "face-book.example.edu",
    "home-depot.example-city.org",
    "stearn.example.edu",
    "1cloud.example-host.net",
    "550e8400-e29b-c1bc-a716-446655440000.example-host.net",
    "learn.example.edu",
    "modern.example-shop.com",
    "evisa.com-pany.net",
    "shoppaypal.example-shop.com",
    "telegram.community.example.org",
    # Services that put other sites' addresses in front of their own name.
    "www-paypal-com.translate.goog",
    "www-ebay-com.cdn.ampproject.org",
    "www-amazon-com.turbopages.org",
    "www.dropbox.com.mcas.ms",
    "login.microsoftonline.com.us3.mcas.ms",
    "www.dropbox.com.rproxy.goskope.com",
    "github.com.ipaddress.com",
    "www-linkedin-com.ezproxy.library.ubc.ca",
    "www-linkedin-com.proxy.lib.sfu.ca",
    "www-linkedin-com.proxy1.lib.uwo.ca",
    "www.linkedin.com.libproxy.example.edu",
    "www-amazon-com.ezproxy-prd.example.ac.uk",
    "www-linkedin-com.example.idm.oclc.org",
    "www-linkedin-com.eu1.proxy.openathens.net",
    "www.apple.com.edgekey.net",
    "www.apple.com.globalredir.akadns.net",
    "img-prod-cms-rt-microsoft-com.akamaized.net",
    # The brand's own site for a country, through the same services.
    "www-amazon-com-au.cdn.ampproject.org",
    "www-amazon-com-au.ezproxy.library.ubc.ca",
    "www.amazon.com.au.ezproxy.library.ubc.ca",
    "www.amazon.com.au.us3.mcas.ms",
    # Not the shape of a name.
    "under_score.example.com",
    "xn--pypal-4ve.secure-login.top",
]

# Where companies keep a page of their own on someone else's site. Every
# brand is tried in front of each.
PARTNERS = [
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
    "wd5.myworkdayjobs.com",
    "greenhouse.io",
    "sharepoint.com",
    "onmicrosoft.com",
    "qualtrics.com",
    "stackexchange.com",
    "fandom.com",
    "wordpress.com",
    "myshopify.com",
    "cloudfront.net",
    "p.rapidapi.com",
    "rewardgateway.co.uk",
]

# Real hosts that carry a brand's name or address in front of another site's,
# out of the 67,904 real hosts with a subdomain in the filter lists, the HSTS
# preload list, DevTools' third party list and Chromium's own source. All of
# them were run on 2026-12-01: the rules for what is in front of a name
# flagged none that the browser did not already warn about.
REAL_SAMPLE = [
    "adobe-analytics-dc.belastingdienst.nl",
    "adobe-ep.healthcare.gov",
    "adobe-secure.cjone.com",
    "adobe.autoscout24.se",
    "adobe.com.ssl.d1.sc.omtrdc.net",
    "adobe.demdex.net",
    "adobe.dynamic.ca",
    "aep-target.credit-suisse.com",
    "alibaba.tanx.com",
    "amazon-email.branch.rocks",
    "amazon.com.be",
    "amazon.wii-info.fr",
    "apple.www.letv.com",
    "bestbuy.7tiv.net",
    "bestbuy.actonservice.com",
    "blockchain.actonservice.com",
    "booking.alps-resorts.com",
    "booking.autoeurope.com",
    "booking.autopartner.dk",
    "booking.getwaitnot.com",
    "booking.reederei-zingst.de",
    "booking.rm.dk",
    "booking.weisse-flotte.de",
    "ct.ddc.venmo.com.fpc.datadome.co",
    "data.discover.ringcentral.com",
    "datadome.secure-hotel-booking.com.first-party-js.datadome.co",
    "dd.qa.moneygram.com.first-party-js.datadome.co",
    "ddbm2.paypal.com.first-party-js.datadome.co",
    "discover.harvardbusiness.org",
    "discover.parker.com",
    "discover.tenplay.com.au",
    "dm-target.thermofisher.com",
    "email-adobe.branch.rocks",
    "facebook.app.link",
    "g.whatsapp.net.iberostar.com",
    "github.github.com",
    "google.aip.dev",
    "h-microsoft.online-metrix.net",
    "h-usps.online-metrix.net",
    "homedepot.com.ssl.d2.sc.omtrdc.net",
    "imgur-com.translate.goog",
    "instagram.xx.fbcdn.net.iberostar.com",
    "kraken.rambler.ru",
    "messenger.upservice.io",
    "metrics.adobe.nb.com",
    "metrics.cbc.youtube.mercedes-benz.com",
    "microsoft.eventionapp.com",
    "origin-target.humana.com",
    "outlook.office.com",
    "paypal.com.first-party-js.datadome.co",
    "reddit.musicplayer.io",
    "rs-stripe.wsj.com",
    "s-adobe.wacoal.jp",
    "santander.rewardgateway.co.uk",
    "scookies-adobe.kbc.be",
    "shopify-gtm-suite.getelevar.com",
    "shopify-webhooks.sailthru.com",
    "shopify.privy.com",
    "static-global-s-msn-com.akamaized.net",
    "static.whatsapp.net.iberostar.com",
    "target-omtrdc.deka.de",
    "target-test.cisco.com",
    "target.carrieres.pwc.fr",
    "target.footlocker.co.uk",
    "target.openbank.nl",
    "target.questrade.com",
    "target.swinburne.edu.au",
    "techcrunch-com.translate.goog",
    "tiktok.tray.com.br",
    "twitch-tools.rootonline.de",
    "verizon-branch.locationlabs.com",
    "widget-yahoo.ofx.com",
    "www-google-analytics.l.google.com",
    "yahoo-jp.portal.connectedgamestore.com",
    "youtube-player.sbtlab.io",
    "youtube.videodeck.net",
    "zelle.odencat.com",
    "zoom.cnews.ru",
    "zoom.zshu.net",
]

# Scam hosts with a subdomain, from the scam list as shipped, and the site
# each copies. On 2026-12-01 the rules caught 15 of its 34,748 (it is mostly
# Polish brands, which are not ours), 13 of them new. The second list is left
# alone on purpose: a brand's name spelt right in front of a stranger's is
# also how 384 of those 67,904 real hosts are built.
SCAM_CAUGHT = [
    ("b00king.page48372.shop", "booking.com"),
    ("opensea.io.bid-listings.com", "opensea.io"),
    ("pay.www.sber.avito.booking.com-id20341.info", "booking.com"),
    ("sber.avito.pay.booking.com-id20341.info", "booking.com"),
    ("store.sberbank.avito.avito.avito.booking.com-id3212341.info", "booking.com"),
    ("store.yandex.avito.sber.booking.com-id3212341.info", "booking.com"),
    ("www.sber.avito.avito.sberbank.booking.com-id90123.info", "booking.com"),
    ("www.sberbank.www.avito.www.booking.com-id123251.info", "booking.com"),
    ("store.pay.avito.avito.avito.b00king.com-id16313.info", "booking.com"),
    ("www.yandex.avito.avito.b0oking.com-id16313.info", "booking.com"),
]
SCAM_MISSED = [
    "booking.confirmation-id124.com",
    "wise.binjaikia.shop",
    "spotify-login-accounts.kremnickemedovniky.sk",
    "ledger-update.gewingroup.com",
    "amazon.prime-sub.com",
]


SUFFIXES = get_scamlist.load_public_suffixes()


def site_of(host):
    """The site's own name, the way GetBlockingSite() splits it: the whole host
    where the suffix list leaves no name of its own (*.user.fm)."""
    return get_scamlist.registrable_domain(host, *SUFFIXES) or host


def run_probe(exe, names):
    done = subprocess.run(
        [exe], input="\n".join(names) + "\n", capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    answers = done.stdout.split("\n")[:-1]
    assert len(answers) == len(names), (len(answers), len(names))
    return [a.strip() for a in answers]


def brands():
    """The (name, domain) pairs from the real list file."""
    with open(os.path.join(SCAM, "lookalike_brands.inc"), encoding="utf-8") as f:
        text = f.read()
    return re.findall(r'\{"([^"]*)",\s*"([^"]*)"\}', text)


def mutations(name):
    """Spellings a scammer would try for a brand name, with the swap used.

    Only swaps that exist in the name are produced. Each is one swap, so
    the result is what a person could still mistake for the brand."""
    out = []
    for old, new in (("o", "0"), ("l", "1"), ("m", "rn"), ("w", "vv")):
        if old in name:
            out.append((name.replace(old, new, 1), f"{old}->{new}"))
    return out


class LookalikeMatcher(unittest.TestCase):
    exe = None

    @classmethod
    def setUpClass(cls):
        cls.exe = _probe_cache.build_probe(
            "lookalike_probe",
            [
                os.path.join(TESTS, "lookalike_probe.cc"),
                os.path.join(SCAM, "lookalike_brands.cc"),
            ],
            include_dirs=[CORE],
        )

    def ask(self, names):
        return run_probe(self.exe, names)

    def test_lookalikes_name_the_real_site(self):
        answers = self.ask([d for d, _ in HITS])
        for (domain, want), got in zip(HITS, answers, strict=True):
            with self.subTest(domain=domain):
                self.assertEqual(got, want)

    def test_ordinary_addresses_are_left_alone(self):
        answers = self.ask(CLEAN)
        for domain, got in zip(CLEAN, answers, strict=True):
            with self.subTest(domain=domain):
                self.assertEqual(got, "")

    def test_the_brand_list_is_well_formed(self):
        pairs = brands()
        self.assertGreater(len(pairs), 80)
        names = [n for n, _ in pairs]
        self.assertEqual(len(names), len(set(names)), "a name is listed twice")
        for name, domain in pairs:
            with self.subTest(name=name):
                self.assertRegex(name, r"^[a-z0-9]{4,}$")
                self.assertRegex(domain, r"^[a-z0-9.-]+\.[a-z]+$")
        # Each brand's own address is never warned about.
        for (_name, domain), got in zip(
            pairs, self.ask([d for _, d in pairs]), strict=True
        ):
            with self.subTest(domain=domain):
                self.assertEqual(got, "")

    def test_every_brand_is_caught_when_dressed_up(self):
        """For each brand, each one-swap spelling that exists in its name."""
        cases = []
        for name, domain in brands():
            tld = domain.split(".", 1)[1]
            for spelled, swap in mutations(name):
                cases.append((f"{spelled}.{tld}", domain, swap))
        self.assertGreater(len(cases), 80)
        answers = self.ask([c[0] for c in cases])
        missed = [
            f"{c[0]} ({c[2]}) -> {a or 'nothing'}, want {c[1]}"
            for c, a in zip(cases, answers, strict=True)
            if a != c[1]
        ]
        # A swap can land on another listed brand's name or leave a name too
        # short; the numbers are printed. Any real miss is listed here.
        caught = len(cases) - len(missed)
        print(f"\nlook-alikes: {caught}/{len(cases)} generated spellings caught")
        for line in missed:
            print("  missed:", line)
        self.assertLessEqual(len(missed), len(cases) // 100)

    def test_report_the_false_positive_count(self):
        """Counts how many ordinary addresses the matcher would warn about."""
        wrong = [d for d, a in zip(CLEAN, self.ask(CLEAN), strict=True) if a]
        print(
            f"\nlook-alikes: curated ordinary addresses {len(CLEAN)} "
            f"with {len(wrong)} false positives"
        )
        self.assertEqual(wrong, [])

        with open(TOP_DOMAINS, encoding="utf-8") as f:
            lines = f.read().splitlines()
        sites = [x.strip() for x in lines if x.strip() and not x.startswith("#")]
        own = {d for _, d in brands()}
        answers = self.ask(sites)
        flagged = [
            (s, a) for s, a in zip(sites, answers, strict=True) if a and s not in own
        ]
        print(
            f"look-alikes: Chromium's top {len(sites)} sites with {len(flagged)} "
            f"flagged ({len(flagged) / len(sites) * 100:.3f}%)"
        )
        for site, brand in flagged:
            print(f"  flagged: {site} -> {brand}")
        # The browser also skips any address on that same list (see
        # lookalike_navigation_throttle.cc), so these would not warn anyway.
        self.assertEqual(flagged, [])

    # --- a brand in front of another site's name ---------------------------

    def ask_hosts(self, hosts):
        """(brand or "", site the page names or "-") per address."""
        answers = self.ask([f"{h} {site_of(h)}" for h in hosts])
        pairs = [a.split(" ") for a in answers]
        return [("" if brand == "-" else brand, site) for brand, site in pairs]

    def ask_shows(self, cases):
        """Whether a service in the host shows the site at the address."""
        answers = self.ask([f"{h} {site_of(h)} {address}" for h, address in cases])
        return [a == "1" for a in answers]

    def test_a_brand_in_front_of_another_site_is_caught(self):
        answers = self.ask_hosts([h for h, _ in SUB_HITS])
        for (host, want), (got, _) in zip(SUB_HITS, answers, strict=True):
            with self.subTest(host=host):
                self.assertEqual(got, want)

    def test_real_shapes_are_left_alone(self):
        for host, (got, _) in zip(SUB_CLEAN, self.ask_hosts(SUB_CLEAN), strict=True):
            with self.subTest(host=host):
                self.assertEqual(got, "")

    def test_every_brand_on_every_partner_is_left_alone(self):
        hosts = [f"{n}.{p}" for n, _ in brands() for p in PARTNERS]
        hosts += [f"{n}-support.{p}" for n, _ in brands() for p in PARTNERS]
        hosts += [f"www.{n}.{p}" for n, _ in brands() for p in PARTNERS]
        wrong = [h for h, a in zip(hosts, self.ask_hosts(hosts), strict=True) if a[0]]
        self.assertGreater(len(hosts), 7000)
        self.assertEqual(wrong, [])

    def test_every_brand_is_caught_in_front_of_a_stranger(self):
        cases = []
        for name, domain in brands():
            if domain != "zoom.us":  # also how a company names Zoom in the US
                cases.append((f"{domain}.sign-9.example-host.top", domain))
                cases.append((f"www.{domain}-9.top", domain))
            if domain.endswith(".com"):
                label = domain.replace(".", "-")
                cases.append((f"www-{label}.example-host.top", domain))
            for spelled, swap in mutations(name):
                if (spelled, swap) != ("stearn", "m->rn"):  # a surname
                    cases.append((f"{spelled}.example-host.top", domain))
        self.assertGreater(len(cases), 380)
        answers = self.ask_hosts([h for h, _ in cases])
        wrong = [
            f"{h} -> {a[0] or 'nothing'}, want {want}"
            for (h, want), a in zip(cases, answers, strict=True)
            if a[0] != want
        ]
        self.assertEqual(wrong, [])

    def test_the_real_hosts_sample_is_left_alone(self):
        answers = self.ask_hosts(REAL_SAMPLE)
        wrong = [h for h, a in zip(REAL_SAMPLE, answers, strict=True) if a[0]]
        self.assertEqual(wrong, [])
        # And not by luck of the sample: each carries something a looser rule
        # would have flagged.
        names = {n for n, _ in brands()}
        loose = [h for h in REAL_SAMPLE if names & set(re.split(r"[.-]", h))]
        self.assertGreater(len(loose), 70)

    def test_the_scam_list_sample(self):
        answers = self.ask_hosts([h for h, _ in SCAM_CAUGHT])
        for (host, want), (got, _) in zip(SCAM_CAUGHT, answers, strict=True):
            with self.subTest(host=host):
                self.assertEqual(got, want)
        # Misses known and accepted. If one of these starts to warn, the real
        # sample has to be measured again first.
        got = [a[0] for a in self.ask_hosts(SCAM_MISSED)]
        self.assertEqual(got, [""] * len(SCAM_MISSED))

    def test_the_smoke_asks_what_the_rules_answer(self):
        # The browser check's own names, so a change here shows up there.
        self.assertEqual(
            self.ask_hosts([h for h, _, _ in smoke_lookalike.SUB]),
            [(real, site) for _, real, site in smoke_lookalike.SUB],
        )
        ordinary = smoke_lookalike.SUB_ORDINARY
        got = self.ask_hosts(ordinary)
        self.assertEqual([a[0] for a in got], [""] * len(ordinary))
        # Chromium's rule finds an address in each of these, and the throttle
        # drops what it finds only where this says so.
        shown = smoke_lookalike.SHOWN
        self.assertEqual(self.ask_shows(shown), [True] * len(shown))
        self.assertTrue({h for h, _ in shown} <= set(ordinary))
        copies = [(h, real) for h, real, _ in smoke_lookalike.SUB]
        copies += smoke_lookalike.TRANSLATED
        self.assertEqual(self.ask_shows(copies), [False] * len(copies))
        same, other, first = self.ask_hosts(
            [
                smoke_lookalike.SUB_SAME_SITE,
                smoke_lookalike.SUB_OTHER_SITE,
                smoke_lookalike.SUB[3][0],
            ]
        )
        self.assertTrue(same[0] and other[0])
        self.assertEqual(same[1], first[1])
        self.assertNotEqual(other[1], first[1])

    def test_a_name_given_out_whole_is_the_site(self):
        # eth.limo is newer than the suffix list in tools/data, so the site is
        # given here as the browser's own list has it.
        hosts = smoke_lookalike.WHOLE
        self.assertEqual(
            self.ask([f"{h} {h}" for h, _ in hosts]),
            [f"{real} -" for _, real in hosts],
        )
        self.assertEqual(len({h.split(".", 1)[1] for h, _ in hosts}), 1)
        self.assertEqual(site_of("rnetamask.user.fm"), "rnetamask.user.fm")

    def test_services_that_show_other_sites(self):
        yes = [
            ("www-paypal-com.translate.goog", "paypal.com"),
            ("my--paypal-com.translate.goog", "paypal.com"),
            ("www-amazon-com-au.translate.goog", "amazon.com"),
            ("www-amazon-co-uk.translate.goog", "amazon.co.uk"),
            ("www-paypal-com.cdn.ampproject.org", "paypal.com"),
            ("www-paypal-com.turbopages.org", "paypal.com"),
            ("www.dropbox.com.mcas.ms", "dropbox.com"),
            ("login.microsoftonline.com.us3.mcas.ms", "microsoftonline.com"),
            ("www-linkedin-com.ezproxy.library.ubc.ca", "linkedin.com"),
            ("www-linkedin-com.proxy1.lib.uwo.ca", "linkedin.com"),
            ("www.linkedin.com.libproxy.example.edu", "www.linkedin.com"),
            ("github.com.ipaddress.com", "github.com"),
        ]
        no = [
            # The service's own page, and names that only look like it.
            ("mcas.ms", "paypal.com"),
            ("paypal.com.fake-mcas.ms", "paypal.com"),
            ("paypal.com.mcas.ms.evil.top", "paypal.com"),
            # The gateway word is there, but a stranger has the name.
            ("paypal.com.proxy.evil.top", "paypal.com"),
            ("www.paypal.com.lib.evil.top", "paypal.com"),
            ("www-paypal-com.ezproxy.evil.top", "paypal.com"),
            ("paypal.com.proxy1.evil.top", "paypal.com"),
            ("paypal.com.proxy.evil.edu.pl", "paypal.com"),
            # The gateway word is the site's own name.
            ("paypal.com.proxy-login.top", "paypal.com"),
            ("paypal.com.library.top", "paypal.com"),
            ("paypal.com.secure.library.top", "paypal.com"),
            ("paypal.com.proxypal.evil.top", "paypal.com"),
            # It comes before the address, as the first part or a later one.
            ("proxy.paypal.com.evil.top", "paypal.com"),
            ("www.lib.paypal.com.evil.top", "paypal.com"),
            ("login.proxy.paypal.com.evil.top", "paypal.com"),
            ("login.proxy.paypal-com.evil.top", "paypal.com"),
            ("login.proxy.paypal.com.secure.evil.top", "paypal.com"),
            ("paypal.com.lib.paypal.com.evil.top", "paypal.com"),
            ("www.paypal.com.account-check.xyz", "paypal.com"),
            # A stranger's site, translated: its own name folds in as well.
            ("www-paypal-com-parcel-fee-net.translate.goog", "paypal.com"),
            ("paypal-com-parcel--fee-net.translate.goog", "paypal.com"),
            ("www-paypal-com-top.translate.goog", "paypal.com"),
            ("www-paypal-com-parcel--fee-net.cdn.ampproject.org", "paypal.com"),
            ("www-paypal-com-parcel--fee-net.turbopages.org", "paypal.com"),
            ("www-paypal-com-my--paypal-com.translate.goog", "paypal.com"),
            ("www-paypal-com-parcel-fee-net.akamaized.net", "paypal.com"),
            ("www-paypal-com-notpaypal-com.translate.goog", "paypal.com"),
            ("www.paypal.com.parcel-fee.net.translate.goog", "paypal.com"),
            # Another address than the one written there, or a misspelt one.
            ("www-paypal-com.translate.goog", "microsoft.com"),
            ("www-paypa1-com.translate.goog", "paypal.com"),
        ]
        self.assertEqual(
            [c for c, shows in zip(yes, self.ask_shows(yes), strict=True) if not shows],
            [],
        )
        self.assertEqual(
            [c for c, shows in zip(no, self.ask_shows(no), strict=True) if shows], []
        )

    def test_the_page_names_the_site_when_more_is_in_front(self):
        cases = {
            "paypal.com.account-check.xyz": "account-check.xyz",
            "login.paypa1.com": "paypa1.com",
            "paypal.com.verify-team.github.io": "verify-team.github.io",
            "www.mail.paypa1.com": "paypa1.com",
            # Here the address is the site's name already.
            "paypa1.com": "-",
            "www.paypa1.com": "-",
            "paypa1-login.github.io": "-",
            "rnetamask.user.fm": "-",
        }
        got = [a[1] for a in self.ask_hosts(list(cases))]
        self.assertEqual(got, list(cases.values()))

    def test_the_other_addresses_belong_to_listed_brands(self):
        with open(os.path.join(SCAM, "lookalike_brands.cc"), encoding="utf-8") as f:
            cc = f.read()
        block = cc.split("kOtherAddresses[] = {", 1)[1].split("};", 1)[0]
        pairs = re.findall(r'\{"([^"]+)", "([^"]+)"\}', block)
        self.assertGreaterEqual(len(pairs), 9)
        real = {d for _, d in brands()}
        for address, domain in pairs:
            with self.subTest(address=address):
                self.assertIn(domain, real)
                self.assertEqual(site_of(address), address)
        # A brand's other address is its own site, whatever is in front.
        hosts = [f"paypal.com.{a}" for a, _ in pairs] + [a for a, _ in pairs]
        self.assertEqual({a[0] for a in self.ask_hosts(hosts)}, {""})


def source(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


class ThrottleUsesPrivateRegistries(unittest.TestCase):
    """Pass 2, T1. The check sees the name on a hosting platform."""

    def test_domain_counts_private_registries(self):
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        self.assertIn("INCLUDE_PRIVATE_REGISTRIES", cc)
        # A platform that gives names out whole (*.eth.limo) leaves no such
        # name: then the platform's decides, for this question only.
        self.assertRegex(
            cc,
            r"IsDomainAndRegistryATopDomain\(\s*"
            r"domain\.empty\(\) \? public_domain : domain\)",
        )
        self.assertIn("FindLookalikeBrandInAddress(host, site)", cc)
        self.assertNotIn("IsTopDomain(url)", cc)


class SubdomainCopiesInTheBrowser(unittest.TestCase):
    """Ledger 18: the warning, the click-through, Forget and the Passport all
    speak about the site, not about the name in front of it."""

    def _candidate_body(self):
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        after = cc.split(
            "std::optional<LookalikeCandidate> ExtractLookalikeCandidate(", 1
        )[1]
        return after.split(") {", 1)[1].split("\n}\n", 1)[0]

    def _find_lookalike_body(self):
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        after = cc.split("std::optional<Lookalike> FindLookalike(", 1)[1]
        return after.split(") {", 1)[1].split("\n}\n", 1)[0]

    def test_the_early_outs_come_before_every_rule(self):
        # Wave 16B runs cheap early-outs in ExtractLookalikeCandidate() before
        # GetLatestEngagedSites() and FindLookalike()'s GetMatchingDomain().
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        combined = self._candidate_body() + "\n" + self._find_lookalike_body()
        first_rule = combined.index("GetMatchingDomain(")
        for early in (
            "HostStringIsLocalhost(host)",
            "IsHostnameNonUnique(host)",
            "public_domain.empty()",
            "IsSafeTLD(host)",
            "IsDomainAndRegistryATopDomain(",
        ):
            with self.subTest(early=early):
                self.assertLess(combined.index(early), first_rule)
        check_fn = cc.split("LookalikeNavigationThrottle::Check() {", 1)[1]
        self.assertLess(
            check_fn.index("ExtractLookalikeCandidate(url)"),
            check_fn.index("GetLatestEngagedSites()"),
        )

    def test_chromiums_embedding_rule_leaves_gateways_alone(self):
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        self.assertRegex(
            cc,
            r"kTargetEmbedding &&\s+!ShowsSite\(host, site, matched\)\)",
        )

    def test_the_warning_and_the_click_through_use_the_site(self):
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        self.assertIn("IsLookalikeAllowed(context, found->site)", cc)
        self.assertRegex(
            cc, r"Create\(\s+contents, url, found->safe_url, found->site\)"
        )
        page = source(SCAM, "lookalike_blocking_page.cc")
        self.assertIn("AllowLookalike(context_, domain_);", page)
        self.assertIn("SiteBehindAddress(request_url().host(), domain_)", page)
        words = re.sub(r'"\s*\n\s*"', "", page)
        # Both wordings, and the one for an address names the site.
        self.assertIn(
            '", but it is a different site. Scammers copy names like this '
            'to get logins and payments."',
            words,
        )
        self.assertIn('", but it is a different site: " + site +', words)
        self.assertIn('". If you know " + site + ", you can continue."', words)

    def test_the_throttle_and_forget_have_one_key(self):
        """rnetamask.eth.limo: the suffix list leaves no registrable name, and
        a fallback of the throttle's own ("eth.limo") let every other name on
        the platform through, with nothing for Forget this site to find."""
        find = self._find_lookalike_body()
        self.assertEqual(
            re.findall(r"std::string site\b.*", find),
            ["std::string site = GetBlockingSite(url);"],
        )
        # Every answer carries it, and no other name of the host.
        answers = re.findall(r"return Lookalike\{(\w+),", find)
        self.assertEqual(answers, ["site"] * 4)
        # The platform's public name is asked about only, never handed on.
        self.assertEqual(
            len(re.findall(r"\bpublic_domain\b", find)), 4, "a new use of public_domain"
        )
        # Forget this site and the Passport's own question ask for the same.
        views = os.path.join(CORE, "chromium_src", "chrome", "browser", "ui", "views")
        bubble = source(views, "boring", "boring_passport_bubble.cc")
        self.assertRegex(
            bubble,
            r"site = boring::GetBlockingSite\(url_\);(?s:.){0,400}?"
            r"boring::ForgetSite\(",
        )
        shield = source(views, "toolbar", "boring_protection_button.cc")
        self.assertIn("boring::GetBlockingSite(web_contents()->", shield)
        prefs = source(CORE, "components", "boring", "core", "boring_prefs.cc")
        key = prefs.split("std::string GetBlockingSite(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("INCLUDE_PRIVATE_REGISTRIES", key)
        self.assertRegex(key, r"site\.empty\(\)\) \{\s+site = url\.HostNoBrackets\(\);")

    def test_forget_this_site_clears_the_site_and_names_under_it(self):
        page = source(SCAM, "lookalike_blocking_page.cc")
        fn = page.split("void ForgetLookalike(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('domain == site || domain.ends_with("." + site)', fn)
        self.assertIn("std::erase_if(allowed->domains, is_site_or_under)", fn)
        self.assertIn("is_site_or_under(value.GetString())", fn)
        # An empty site would match nothing and "." + "" anything with a dot.
        self.assertLess(fn.index("site.empty()"), fn.index("ends_with"))

    def test_throttle_wires_profile_engaged_sites_and_private_registry_idn(self):
        cc = source(SCAM, "lookalike_navigation_throttle.cc")
        self.assertIn("LookalikeUrlServiceFactory::GetForProfile(profile)", cc)
        self.assertIn("service->GetLatestEngagedSites()", cc)
        # DomainInfo has const fields (deleted copy assignment), so never
        # assign GetLatestEngagedSites() into an existing std::vector.
        self.assertNotIn("engaged_sites = service->GetLatestEngagedSites()", cc)
        self.assertIn("LookalikeUrlMatchType::kSkeletonMatchSiteEngagement", cc)
        # Excludes same eTLD+1 before GetMatchingDomain so Chromium's DCHECK_NE
        # never triggers and an already-engaged site never blocks itself.
        self.assertIn("engaged.domain_and_registry == info.domain_and_registry", cc)
        # Private-registry IDN spoof check runs when site != public_domain.
        self.assertIn("site != public_domain", cc)
        self.assertIn("UnsafeIDNToUnicodeWithDetails(site)", cc)
        self.assertIn("ShouldBlockBySpoofCheckResult(tenant_info)", cc)

    def test_the_passport_asks_the_same_rule(self):
        cc = source(
            CORE, "chromium_src", "chrome", "browser", "ui", "views", "boring",
            "boring_passport_tab_helper.cc",
        )  # fmt: skip
        self.assertRegex(
            cc,
            r"FindLookalikeBrandInAddress\(\s+url\.host\(\), "
            r"boring::GetBlockingSite\(url\)\)",
        )
        self.assertNotIn("FindLookalikeBrand(", cc)
        engaged = cc.split("::OnEngagedSites(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("LookalikeUrlMatchType::kTargetEmbedding", engaged)
        self.assertRegex(
            engaged,
            r"!boring::ShowsSite\(facts_\.url\.host\(\),\s+"
            r"boring::GetBlockingSite\(facts_\.url\), matched\)",
        )
        # "a site you use" also for a brand found by its name.
        self.assertIn("is_used(facts_.lookalike_of)", engaged)
        # The brand is looked for first: the engaged sites may answer at once.
        self.assertLess(
            cc.index("FindLookalikeBrandInAddress("),
            cc.index("service->EngagedSitesNeedUpdating()"),
        )


class AllowListIsWrittenAtOnce(unittest.TestCase):
    def test_continue_anyway_commits_the_pref_write(self):
        path = os.path.join(SCAM, "lookalike_blocking_page.cc")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        body = text[text.index("void AllowLookalike(") :]
        body = body[: body.index("\n}\n")]
        self.assertIn("prefs::kLookalikeAllowedSites", body)
        # Closing the browser right after the click must not lose it.
        self.assertIn("prefs->CommitPendingWrite();", body)


if __name__ == "__main__":
    unittest.main()
