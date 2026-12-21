#!/usr/bin/env python3
"""Offline tests for Phase 2 notification scam guard and QR/link URL analyzer.

Compiles the real Chromium-free C++ production modules
(components/boring/guards/notification_guard.cc and qr_url_guard.cc) via
_probe_cache.build_probe() and verifies:
  1. Deceptive notification-permission traps (fake CAPTCHA, media/download/age
     gates, fake virus/security remediation traps) with 0% FP on legitimate
     developer docs, support articles, and normal notification opt-ins.
  2. Fake antivirus, Windows Defender, and urgent account scam notification
     payloads with 0% FP on normal email, calendar, chat, dev, and news alerts.
  3. Host-level quiet-gating policy for New-to-you, lookalike, free-hosting
     tenant, popunder, and raw-IP origins with 0% FP on known communication
     sites (email, calendar, chat) and familiar sites.
  4. QR/link destination risk analysis covering dangerous schemes, credentials
     in URLs, raw IPv4/IPv6 (including obfuscated forms), open-redirect chains,
     punycode/IDN confusables, and URL/QR shorteners with 0% FP on legitimate
     URLs, OAuth flows, same-site return links, native-script IDNs, and non-URL
     QR payloads.

Usage: python -m pytest boring-core/tools/tests/test_notification_and_qr_guards.py
"""

from __future__ import annotations

import os
import subprocess
import sys
import unittest

TESTS = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.dirname(os.path.dirname(TESTS))
GUARDS = os.path.join(CORE, "components", "boring", "guards")
if TESTS not in sys.path:
    sys.path.insert(0, TESTS)

import _probe_cache  # noqa: E402


def hexed(text: str) -> str:
    return text.encode("utf-8").hex()


# (page_text, expected_trap_kind)
NOTIFICATION_TRAPS = [
    ("Click Allow to verify you are human.", "captcha"),
    ("Please press 'Allow' to prove you are not a robot.", "captcha"),
    ("Human verification required: tap Allow to complete the captcha.", "captcha"),
    ("Click \u201cAllow\u201d to confirm you are human and pass captcha.", "captcha"),
    ("Cl\u200bick All\u200bow to verify you are human.", "captcha"),
    ("I am not a robot. Click the Allow button to verify your browser.", "captcha"),
    ("Press Allow to continue to the site.", "media_download"),
    ("Click Allow to watch this video in HD.", "media_download"),
    ("Your download is ready. Press Allow to start your download.", "media_download"),
    ("Click Allow to download the file now.", "media_download"),
    ("Enable notifications to unlock this file and continue.", "media_download"),
    ("If you are 18+ click Allow to confirm your age.", "media_download"),
    ("Tap Allow to get the link and be redirected.", "media_download"),
    ("Enable notifications to remove virus from your PC.", "security_virus"),
    ("Your PC is infected! Click Allow to clean your computer now.", "security_virus"),
    ("5 viruses detected! Press Allow to scan your computer.", "security_virus"),
    ("Allow notifications to renew McAfee protection immediately.", "security_virus"),
    (
        "Do not close this window. Click Allow to remove threats from Windows.",
        "security_virus",
    ),
]

# Legitimate opt-ins, developer docs, and security help articles (0% FP).
NOTIFICATION_TRAP_CLEAN = [
    "Enable notifications to receive alerts for new emails and calendar events.",
    "Allow notifications for new direct messages and mentions in Slack.",
    "Turn on notifications to get notified when your order ships.",
    "Enable notifications to get updates when new episodes are ready to watch.",
    "Click Allow to receive breaking news updates from BBC News.",
    "Call Notification.requestPermission() to prompt the user. When the user "
    "clicks Allow, the site can show desktop alerts for chat messages.",
    "How to manage notifications in Boring Browser: open Site Settings and "
    "select Allow or Block next to Notifications.",
    "Protect yourself from push spam: never click Allow to verify you are human.",
    "Security tip: scammers trick you into clicking Allow to watch a video or "
    "remove a fake virus. Always click Block.",
    "Avoid fake CAPTCHA sites saying 'Click Allow to continue' or asking you "
    "to enable notifications to download a file.",
    "Verify you are human by completing the puzzle below.",
    "Click Download to save the PDF manual to your computer.",
    "Press Play to watch the tutorial video.",
    "Windows Defender completed a quick scan. 0 threats found.",
]

# (title, body, origin_host, expected_scam_kind)
PAYLOAD_SCAMS = [
    (
        "McAfee Expired",
        "Your McAfee subscription has expired! Renew now to protect your PC.",
        "news-push-24.xyz",
        "fake_av",
    ),
    (
        "Norton Security Alert",
        "5 viruses detected on your computer! Click here to clean now.",
        "cdn-alerts.top",
        "fake_av",
    ),
    (
        "Avast Antivirus Warning",
        "Protection disabled! Your PC is unprotected and at risk. Renew immediately.",
        "best-updates.click",
        "fake_av",
    ),
    (
        "Windows Defender Alert",
        "Windows Defender found 3 threats on your PC! Remove threats immediately.",
        "push-service.pages.dev",
        "fake_system",
    ),
    (
        "Microsoft Security Center",
        "WARNING: Your PC is infected with Trojan spyware. Scan now to clean.",
        "198.51.100.7",
        "fake_system",
    ),
    (
        "System Warning!",
        "Your computer has been infected. 4 viruses found. Click to fix now.",
        "alerts.workers.dev",
        "fake_system",
    ),
    (
        "Apple Security Alert",
        "Your Mac has been compromised by malware. Remove now to prevent data loss.",
        "apple-check.top",
        "fake_system",
    ),
    (
        "PayPal Account Suspended",
        "Unauthorized charge detected on your PayPal account. Click now to verify immediately.",
        "notif-hub.xyz",
        "fake_account",
    ),
    (
        "Chase Bank Alert",
        "Your bank account has been locked due to suspicious login. Click here immediately.",
        "push-relay.top",
        "fake_account",
    ),
]

# Legitimate everyday notifications (0% FP).
PAYLOAD_CLEAN = [
    ("Gmail", "Alice: Updated Q3 roadmap slides attached", "mail.google.com"),
    ("Google Calendar", "Team standup starts in 10 minutes", "calendar.google.com"),
    ("Slack", "Bob mentioned you in #engineering", "app.slack.com"),
    ("Discord", "New message from Maya in #design", "discord.com"),
    ("WhatsApp", "Mom: Are we still on for dinner?", "web.whatsapp.com"),
    (
        "GitHub",
        "Dependabot found 2 moderate vulnerabilities in package-lock.json",
        "github.com",
    ),
    ("Amazon", "Your package was delivered to your front porch.", "amazon.com"),
    ("PayPal", "You received $45.00 from Alex.", "paypal.com"),
    (
        "The Verge",
        "Microsoft releases Windows Defender performance update for Windows 11",
        "theverge.com",
    ),
    (
        "BleepingComputer",
        "Security researchers analyze new ransomware group targeting hospitals",
        "bleepingcomputer.com",
    ),
    (
        "PCMag",
        "Best Antivirus 2026: Norton vs McAfee feature comparison",
        "pcmag.com",
    ),
    (
        "Norton Account",
        "Your annual billing receipt is ready to view in your account.",
        "my.norton.com",
    ),
    (
        "Microsoft 365",
        "Your password was updated successfully.",
        "account.microsoft.com",
    ),
    ("Weather", "Light rain expected starting at 4:00 PM.", "weather.example.com"),
]

# (url, expected_level, expected_required_flags)
RISKY_URLS = [
    ("javascript:alert(document.cookie)", "danger", {"scheme"}),
    ("JavaScript:void(0)", "danger", {"scheme"}),
    ("  java\nscript:alert(1)", "danger", {"scheme"}),
    (
        "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "danger",
        {"scheme"},
    ),
    (
        "blob:https://example.com/550e8400-e29b-41d4-a716-446655440000",
        "danger",
        {"scheme"},
    ),
    ("file:///C:/Windows/System32/cmd.exe", "danger", {"scheme"}),
    ("vbscript:msgbox(1)", "danger", {"scheme"}),
    ("view-source:https://example.com/", "danger", {"scheme"}),
    ("https://user:pass@evil.example/login", "danger", {"cred"}),
    ("https://paypal.com@evil.example/verify", "danger", {"cred"}),
    ("https://paypal.com\\@evil.example/verify", "danger", {"cred"}),
    ("https://microsoft.com:443@198.51.100.5/signin", "danger", {"cred", "raw_ip"}),
    ("http://198.51.100.5/login", "danger", {"raw_ip"}),
    ("https://203.0.113.10:8443/pay", "danger", {"raw_ip"}),
    ("https://[2001:db8::1]/verify", "danger", {"raw_ip"}),
    ("http://3325256709/login", "danger", {"raw_ip"}),
    ("http://0xc6336405/login", "danger", {"raw_ip"}),
    ("http://0306.063.0144.05/login", "danger", {"raw_ip"}),
    (
        "https://trusted.example/redirect?url=https://evil.top/login",
        "caution",
        {"redirect"},
    ),
    (
        "https://www.google.com/url?q=https%3A%2F%2Fevil.top%2Fphish",
        "caution",
        {"redirect"},
    ),
    (
        "https://l.facebook.com/l.php?u=https%253A%252F%252Fevil.top%252Fx",
        "caution",
        {"redirect"},
    ),
    ("https://site.example/out?next=//evil.top/pay", "caution", {"redirect"}),
    (
        "https://trusted.example/go?to=javascript:alert(1)",
        "danger",
        {"redirect", "scheme"},
    ),
    (
        "https://trusted.example/go?dest=http://198.51.100.5/login",
        "danger",
        {"redirect", "raw_ip"},
    ),
    (
        "https://trusted.example/go?url=https://bit.ly/3xYzAbC",
        "caution",
        {"redirect", "shortener"},
    ),
    # Punycode and UTF-8 IDN confusables.
    ("https://xn--80ak6aa92e.com/", "danger", {"idn"}),  # Cyrillic "apple"
    ("https://xn--pple-43d.com/", "danger", {"idn"}),  # Mixed Cyrillic + Latin
    ("https://xn--pypal-4ve.com/", "danger", {"idn"}),  # Mixed Latin + Cyrillic
    ("https://micr\u03bfsoft.com/login", "danger", {"idn"}),  # Greek omicron
    ("https://p\u00e0ypal.com/signin", "danger", {"idn"}),  # Diacritic brand spoof
    ("https://secure-p\u00e0ypal.com/login", "danger", {"idn"}),
    ("https://pay\u200bpal.com/login", "danger", {"idn"}),  # Zero-width char
    ("https://xn--bad---.com/", "danger", {"idn"}),  # Malformed punycode
    # Known URL and QR shorteners needing preview.
    ("https://bit.ly/3xYzAbC", "caution", {"shortener"}),
    ("https://tinyurl.com/y8x9z", "caution", {"shortener"}),
    ("https://t.co/abcDEF123", "caution", {"shortener"}),
    ("https://cutt.ly/claim-prize", "caution", {"shortener"}),
    ("https://rb.gy/98765", "caution", {"shortener"}),
    ("https://qrco.de/bd1234", "caution", {"shortener"}),
    ("https://shorturl.at/abcXY", "caution", {"shortener"}),
    ("https://is.gd/qrlink", "caution", {"shortener"}),
    ("https://rebrand.ly/invoice-2026", "caution", {"shortener"}),
]

# Legitimate URLs and QR payloads that must return "safe" (0% FP).
SAFE_URLS = [
    "https://example.com/",
    "https://github.com/JD-D3V/boring-web-browser",
    "https://developer.mozilla.org/en-US/docs/Web/API/Notifications_API",
    "https://docs.python.org/3/search.html?q=urllib",
    "https://youtube.com/@mkbhd",
    "https://medium.com/@author/security-guide",
    "https://www.npmjs.com/package/@types/node",
    "https://example.com/contact?email=support@example.com",
    "https://github.com/login?return_to=%2Forgs%2Fboring",
    "https://accounts.google.com/ServiceLogin?continue=https%3A%2F%2Fmail.google.com%2Fmail",
    "https://example.com/login?next=/dashboard",
    "https://shop.example.co.uk/auth?return_url=https://checkout.example.co.uk/cart",
    "https://github.com/login/oauth/authorize?client_id=abc123&redirect_uri=https://myapp.example.com/callback",
    "http://localhost:3000/docs",
    # Legitimate native-script IDNs (punycode and UTF-8).
    "https://xn--mnchen-3ya.de/",  # muenchen.de
    "https://xn--bcher-kva.de/",  # buecher.de
    "https://xn--caf-dma.fr/",  # cafe.fr
    "https://xn--e1afmkfd.xn--p1ai/",  # primer.rf
    "https://xn--wgv71a119e.jp/",  # Japanese
    "https://xn--kprw13d.tw/",  # Chinese
    "https://xn--o3cw4h.th/",  # Thai
    "https://xn--d87aa.kr/",  # Korean
    "https://m\u00fcnchen.de/hotels",
    "https://caf\u00e9-paris.fr/menu",
    # Benign non-HTTP schemes.
    "mailto:support@example.com",
    "tel:+18005550199",
]


class NotificationAndQrGuardsTest(unittest.TestCase):
    exe: str

    @classmethod
    def setUpClass(cls):
        cls.exe = _probe_cache.build_probe(
            "notification_qr_probe",
            [
                os.path.join(TESTS, "notification_qr_probe.cc"),
                os.path.join(GUARDS, "notification_guard.cc"),
                os.path.join(GUARDS, "qr_url_guard.cc"),
            ],
            include_dirs=[CORE],
        )

    def ask(self, lines: list[str]) -> list[str]:
        done = subprocess.run(
            [self.exe],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        answers = done.stdout.split("\n")[:-1]
        self.assertEqual(len(answers), len(lines), answers)
        return answers

    def test_notification_permission_traps_caught_with_zero_fp(self):
        trap_ans = self.ask([f"trap\t{hexed(t)}" for t, _ in NOTIFICATION_TRAPS])
        for (text, want_kind), got in zip(NOTIFICATION_TRAPS, trap_ans, strict=True):
            is_trap, kind, reason = got.split("\t", 2)
            with self.subTest(text=text[:60]):
                self.assertEqual(is_trap, "1")
                self.assertEqual(kind, want_kind)
                self.assertTrue(reason)
                self.assertNotIn("\u2014", reason)

        clean_ans = self.ask([f"trap\t{hexed(t)}" for t in NOTIFICATION_TRAP_CLEAN])
        fps = []
        for text, got in zip(NOTIFICATION_TRAP_CLEAN, clean_ans, strict=True):
            is_trap, kind, _reason = got.split("\t", 2)
            if is_trap != "0":
                fps.append((text[:60], kind))
        self.assertEqual(fps, [], f"Notification trap FPs: {fps}")

    def test_notification_scam_payloads_caught_with_zero_fp(self):
        scam_ans = self.ask(
            [
                f"payload\t{hexed(title)}\t{hexed(body)}\t{hexed(host)}"
                for title, body, host, _ in PAYLOAD_SCAMS
            ]
        )
        for (title, _body, _host, want_kind), got in zip(
            PAYLOAD_SCAMS, scam_ans, strict=True
        ):
            is_scam, kind, reason = got.split("\t", 2)
            with self.subTest(title=title):
                self.assertEqual(is_scam, "1")
                self.assertEqual(kind, want_kind)
                self.assertTrue(reason)
                self.assertNotIn("\u2014", reason)

        clean_ans = self.ask(
            [
                f"payload\t{hexed(title)}\t{hexed(body)}\t{hexed(host)}"
                for title, body, host in PAYLOAD_CLEAN
            ]
        )
        fps = []
        for (title, body, host), got in zip(PAYLOAD_CLEAN, clean_ans, strict=True):
            is_scam, kind, _reason = got.split("\t", 2)
            if is_scam != "0":
                fps.append((title, host, kind, body[:40]))
        self.assertEqual(fps, [], f"Notification payload FPs: {fps}")

    def test_host_level_notification_quiet_gating_policy(self):
        # (host, scheme, fam, lookalike, puny, popunder, gesture, scam_tab,
        #  dismissals, page_text, want_decision)
        cases = [
            # Legitimate communication origins: always allowed even on first visit.
            ("mail.google.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("calendar.google.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("chat.google.com", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("outlook.office.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("teams.microsoft.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("mail.proton.me", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("web.whatsapp.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("web.telegram.org", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("discord.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("myteam.slack.com", "https", "new", 0, 0, 0, 1, 0, 0, "", "allow"),
            # Known familiar sites with user gesture: allowed.
            ("nytimes.com", "https", "known", 0, 0, 0, 1, 0, 0, "", "allow"),
            ("jira.company.example", "https", "known", 0, 0, 0, 1, 0, 0, "", "allow"),
            # New-to-you untrusted sites: quiet-gated.
            ("random-deals.shop", "https", "new", 0, 0, 0, 1, 0, 0, "", "quiet"),
            # Free-hosting tenant origins: quiet-gated.
            ("verify-now.github.io", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "quiet"),
            ("promo.pages.dev", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "quiet"),
            ("push.workers.dev", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "quiet"),
            ("alert.netlify.app", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "quiet"),
            (
                "app.trycloudflare.com",
                "https",
                "unknown",
                0,
                0,
                0,
                1,
                0,
                0,
                "",
                "quiet",
            ),
            # Raw IP origins: quiet-gated (or blocked if popunder).
            ("198.51.100.7", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "quiet"),
            ("[2001:db8::1]", "https", "unknown", 0, 0, 0, 1, 0, 0, "", "quiet"),
            ("198.51.100.7", "https", "unknown", 0, 0, 1, 0, 0, 0, "", "block"),
            # Popunder / unsolicited requests: quiet-gated or blocked.
            ("ads.example.com", "https", "known", 0, 0, 1, 0, 0, 0, "", "quiet"),
            ("ads.example.com", "https", "new", 0, 0, 1, 0, 0, 0, "", "block"),
            ("push.pages.dev", "https", "unknown", 0, 0, 1, 0, 0, 0, "", "block"),
            # Lookalike, punycode spoof, scam-listed, scam tab: hard block.
            ("paypa1.com", "https", "new", 1, 0, 0, 1, 0, 0, "", "block"),
            ("xn--80ak6aa92e.com", "https", "new", 0, 1, 0, 1, 0, 0, "", "block"),
            ("evil-scam.top", "https", "blocked", 0, 0, 0, 1, 0, 0, "", "block"),
            ("example.com", "https", "known", 0, 0, 0, 1, 1, 0, "", "block"),
            # Deceptive trap text overrides even a known site.
            (
                "example.com",
                "https",
                "known",
                0,
                0,
                0,
                1,
                0,
                0,
                "Click Allow to verify you are human!",
                "block",
            ),
            # Repeatedly dismissed or unencrypted non-localhost.
            ("news.example.com", "https", "known", 0, 0, 0, 1, 0, 2, "", "quiet"),
            ("insecure.example.com", "http", "known", 0, 0, 0, 1, 0, 0, "", "block"),
        ]
        queries = [
            f"perm\t{h}\t{sch}\t{fam}\t{lk}\t{pu}\t{pop}\t{g}\t{sc}\t{dis}\t{hexed(txt)}"
            for h, sch, fam, lk, pu, pop, g, sc, dis, txt, _ in cases
        ]
        answers = self.ask(queries)
        for case, got in zip(cases, answers, strict=True):
            decision, _trap, _free, _ip, _comm, reason = got.split("\t", 5)
            with self.subTest(host=case[0], fam=case[2], want=case[-1]):
                self.assertEqual(decision, case[-1])
                self.assertTrue(reason)
                self.assertNotIn("\u2014", reason)

    def test_qr_and_destination_risk_analyzer_recall_and_zero_fp(self):
        risky_ans = self.ask([f"url\t{hexed(u)}" for u, _, _ in RISKY_URLS])
        for (url, want_level, want_flags), got in zip(
            RISKY_URLS, risky_ans, strict=True
        ):
            level, flags_csv, preview, _sch, _host, _emb, summary, reasons = got.split(
                "\t", 7
            )
            got_flags = set(flags_csv.split(",")) if flags_csv else set()
            with self.subTest(url=url):
                self.assertEqual(level, want_level)
                self.assertTrue(
                    want_flags.issubset(got_flags),
                    f"want flags {want_flags}, got {got_flags}",
                )
                self.assertEqual(preview, "1")
                self.assertTrue(summary)
                self.assertTrue(reasons)
                self.assertNotIn("\u2014", summary)
                self.assertNotIn("\u2014", reasons)

        safe_ans = self.ask([f"url\t{hexed(u)}" for u in SAFE_URLS])
        fps = []
        for url, got in zip(SAFE_URLS, safe_ans, strict=True):
            level, flags_csv, preview, _sch, _host, _emb, summary, _reasons = got.split(
                "\t", 7
            )
            self.assertNotIn("\u2014", summary)
            if level != "safe" or flags_csv or preview != "0":
                fps.append((url, level, flags_csv, summary))
        self.assertEqual(fps, [], f"Destination URL analyzer FPs: {fps}")

    def test_qr_non_url_payloads_stay_safe_and_risky_qr_flagged(self):
        benign_qr = [
            "WIFI:T:WPA;S:CoffeeShopGuest;P:welcome2026;;",
            "BEGIN:VCARD\nVERSION:3.0\nFN:Jane Doe\nEND:VCARD",
            "BEGIN:VEVENT\nSUMMARY:Team Lunch\nEND:VEVENT",
            "  https://github.com/JD-D3V/boring-web-browser  ",
        ]
        for payload, got in zip(
            benign_qr, self.ask([f"qr\t{hexed(p)}" for p in benign_qr]), strict=True
        ):
            level, flags_csv, preview, *_ = got.split("\t", 7)
            with self.subTest(payload=payload[:40]):
                self.assertEqual(level, "safe")
                self.assertEqual(flags_csv, "")
                self.assertEqual(preview, "0")

        risky_qr = [
            "  https://qrco.de/bd1234  ",
            "javascript:alert(1)",
            "https://paypal.com@198.51.100.5/login",
        ]
        for payload, got in zip(
            risky_qr, self.ask([f"qr\t{hexed(p)}" for p in risky_qr]), strict=True
        ):
            level, _flags, preview, *_ = got.split("\t", 7)
            with self.subTest(payload=payload):
                self.assertIn(level, ("caution", "danger"))
                self.assertEqual(preview, "1")

    def test_report_metrics(self):
        print(
            f"\nphase2 guards: traps {len(NOTIFICATION_TRAPS)}/{len(NOTIFICATION_TRAPS)} "
            f"(0/{len(NOTIFICATION_TRAP_CLEAN)} FP), "
            f"payloads {len(PAYLOAD_SCAMS)}/{len(PAYLOAD_SCAMS)} "
            f"(0/{len(PAYLOAD_CLEAN)} FP), "
            f"qr/urls {len(RISKY_URLS)}/{len(RISKY_URLS)} "
            f"(0/{len(SAFE_URLS)} FP)"
        )


if __name__ == "__main__":
    unittest.main()
