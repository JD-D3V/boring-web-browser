#!/usr/bin/env python3
"""Three plain switches replaced Senior Safe Mode.

Source-level checks only: nothing here needs the built browser. The
migration itself is run in the real build by smoke_switches.py.

Usage:
  python -m unittest boring-core/tools/tests/test_switches.py -v
"""

import re
import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
BORING = CORE / "components" / "boring"
PATCHES = CORE / "patches"
PREFS_H = BORING / "core" / "boring_prefs.h"
PREFS_CC = BORING / "core" / "boring_prefs.cc"
PROTECTION = BORING / "protection" / "protection_ui.cc"
PROTECTION_HTML = BORING / "protection" / "protection_page.html"
PROTECTION_CSS = BORING / "protection" / "protection_page.css"
PROTECTION_JS = BORING / "protection" / "protection_page.js"
WELCOME = BORING / "welcome" / "welcome_ui.cc"

# The one place the old name may still appear: the pref that migration
# reads once and clears.
OLD_PREF = "boring.senior_safe_mode"

# Official BIP-39 English dictionary entry inside clipboard_shield.cc (word
# #1562 of the 2,048-word BIP-39 spec, unrelated to the retired mode name).
BIP39_WORDLIST_ENTRY = '"seminar", "senior", "sense"'

LINES = {
    "Stop screen takeovers": "Stops a page from locking your screen or keyboard "
    "with fake alerts.",
    "No way past scam warnings": "Takes away the continue anyway link on a scam "
    "warning.",
    "Hide sponsored results": "Removes paid results from Google and Bing searches.",
}


def read(p):
    return p.read_text(encoding="utf-8")


def flat(text):
    """Page source with its line breaks and indents folded to single spaces."""
    return re.sub(r"\s+", " ", text)


class NamedModeIsGoneTest(unittest.TestCase):
    def test_no_browser_source_names_the_old_mode(self):
        for path in BORING.rglob("*"):
            if path.suffix not in {".cc", ".h", ".gn", ".html", ".ts", ".js"}:
                continue
            text = read(path).replace(OLD_PREF, "")
            if path == BORING / "clipboard_shield" / "clipboard_shield.cc":
                text = text.replace(BIP39_WORDLIST_ENTRY, "", 1)
            self.assertNotRegex(text, r"(?i)senior", str(path))

    def test_no_patch_set_names_the_old_mode(self):
        for path in PATCHES.rglob("*.patch"):
            self.assertNotRegex(read(path), r"(?i)senior", str(path))

    def test_the_command_line_switch_is_gone(self):
        self.assertNotIn("senior-safe-mode", read(PREFS_CC))
        self.assertNotIn("IsSeniorSafeMode", read(PREFS_H))


class DefaultsTest(unittest.TestCase):
    def test_pref_names(self):
        text = read(PREFS_H)
        self.assertIn('kStopTakeovers[] = "boring.protection.stop_takeovers"', text)
        self.assertIn('kNoScamBypass[] = "boring.protection.no_scam_bypass"', text)
        self.assertIn('kHideSponsoredResults[] = "boring.hide_sponsored_results"', text)

    def test_takeovers_and_hide_sponsored_on_the_bypass_switch_off(self):
        text = read(PREFS_CC)
        self.assertIn("RegisterBooleanPref(prefs::kStopTakeovers, true)", text)
        self.assertIn("RegisterBooleanPref(prefs::kNoScamBypass, false)", text)
        self.assertIn("RegisterBooleanPref(prefs::kHideSponsoredResults, true)", text)

    def test_one_pref_for_hiding_sponsored_results(self):
        # The existing setting is kept; no second pref for the same thing.
        defined = re.findall(r"constexpr char k\w*Sponsored\w*\[\]", read(PREFS_H))
        self.assertEqual(len(defined), 1)


class MigrationTest(unittest.TestCase):
    def body(self):
        text = read(PREFS_CC)
        start = text.index("void MigrateObsoleteProfilePrefs(")
        return text[start : text.index("\n}\n", start)]

    def test_old_pref_on_turns_every_switch_on(self):
        body = self.body()
        self.assertRegex(body, r"if \(prefs->GetBoolean\(kObsoleteModePref\)\)")
        for pref in ("kStopTakeovers", "kNoScamBypass", "kHideSponsoredResults"):
            self.assertIn(f"prefs->SetBoolean(prefs::{pref}, true);", body)

    def test_old_pref_is_cleared_either_way(self):
        body = self.body()
        # After the if block, not inside it.
        self.assertRegex(body, r"\}\n  prefs->ClearPref\(kObsoleteModePref\);")

    def test_old_pref_is_the_old_name(self):
        text = read(PREFS_CC)
        self.assertIn(f'kObsoleteModePref[] = "{OLD_PREF}"', text)
        self.assertIn("RegisterBooleanPref(kObsoleteModePref, false)", text)

    def test_chromium_runs_it_for_every_profile(self):
        for path in (
            PATCHES / "chrome-browser-prefs.patch",
            PATCHES / "154" / "chrome-browser-prefs.patch",
            patch_file("chrome-browser-prefs.patch"),
        ):
            text = read(path)
            self.assertIn(
                "+  boring::MigrateObsoleteProfilePrefs(profile_prefs);", text
            )
            self.assertRegex(
                text,
                r"BEGIN_MIGRATE_OBSOLETE_PROFILE_PREFS\n[^\n]*\n[+ ]\n\+  // boring",
            )


class EveryPrefHasASwitchTest(unittest.TestCase):
    # Not set by a handler here: bookkeeping the browser keeps itself, or
    # a pref the folder copy service sets on the page's behalf.
    # kEarlierEnabled (cui-earlier) is set from Settings, Appearance, and the
    # first-run page, not from Protection.
    # kAppearanceGlass (cui-glass) is set from Settings, Appearance, not from
    # Protection.
    # kBoringWebAppInstallApis and kBoringUpdatesEnabled are Local State prefs
    # (enterprise GPO / restart-scoped), not profile-scoped Protection switches.
    # kBoringContainerProxyAllowed is an enterprise GPO policy pref for Cookie
    # Container proxy overrides, not a Protection switch.
    # kBoringSelfHostSyncEnabled is set from Settings via SiteRulesHandler, not
    # from Protection.
    INTERNAL = {
        "kNativeHostsDecided",
        "kBoringFolderCopyArmed",
        "kEarlierEnabled",
        "kAppearanceGlass",
        "kBoringWebAppInstallApis",
        "kBoringUpdatesEnabled",
        "kBoringContainerProxyAllowed",
        "kBoringSelfHostSyncEnabled",
    }

    def test_every_yes_or_no_pref_is_set_from_the_protection_page(self):
        registered = re.findall(r"RegisterBooleanPref\(prefs::(k\w+),", read(PREFS_CC))
        self.assertGreaterEqual(len(registered), 9)
        page = read(PROTECTION)
        for pref in registered:
            if pref in self.INTERNAL:
                continue
            self.assertRegex(
                page, rf"SetBoolean\(prefs::{pref},", f"no switch handler for {pref}"
            )


class PagesTest(unittest.TestCase):
    def test_protection_page_has_the_three_switches_with_their_lines(self):
        text = flat(read(PROTECTION_HTML))
        for label, line in LINES.items():
            self.assertIn(f"<strong>{label}</strong> <p>{line}</p>", text)

    def test_protection_page_asks_before_turning_off_the_bypass_switch(self):
        html = read(PROTECTION_HTML)
        js = read(PROTECTION_JS)
        self.assertIn("Nobody from a bank or tech company will ever ask", html)
        self.assertIn("chrome.send('setNoScamBypass', [true]);", js)
        self.assertIn("chrome.send('setNoScamBypass', [false]);", js)
        # Only the turn off button sends the off message.
        self.assertEqual(js.count("setNoScamBypass', [false]"), 1)

    def test_welcome_offers_only_the_one_that_starts_off(self):
        text = flat(read(WELCOME))
        self.assertIn("No way past scam warnings", text)
        self.assertNotIn("sponsored", text.lower())
        self.assertNotIn("screen takeovers", text.lower())
        for line in [LINES["No way past scam warnings"]]:
            self.assertIn(line, text)

    def test_no_em_dash_in_either_page(self):
        for path in (
            PROTECTION,
            PROTECTION_HTML,
            PROTECTION_CSS,
            PROTECTION_JS,
            WELCOME,
        ):
            self.assertNotIn("—", read(path), path.name)
            self.assertNotIn("&mdash;", read(path), path.name)

    def test_settings_page_binds_the_same_prefs(self):
        for path in (
            PATCHES / "settings-boring-pages.patch",
            PATCHES / "154" / "settings-boring-pages.patch",
        ):
            text = read(path)
            for pref in (
                "boring.protection.stop_takeovers",
                "boring.protection.no_scam_bypass",
                "boring.hide_sponsored_results",
            ):
                self.assertIn(f'(*s_allowlist)["{pref}"]', text)
                self.assertIn('pref="{{prefs.' + pref + '}}"', text)

    def test_settings_page_binds_through_pref_key(self):
        # Since 157 nothing passes a prefs object down to settings-main's pages,
        # so a {{prefs.x}} binding shows every toggle off (ledger 118).
        text = read(patch_file("settings-boring-pages.patch"))
        for pref in (
            "boring.protection.stop_takeovers",
            "boring.protection.no_scam_bypass",
            "boring.hide_sponsored_results",
            "boring.list_updates",
        ):
            self.assertIn(f'(*s_allowlist)["{pref}"]', text)
            self.assertIn(f'pref-key="{pref}"', text)
        self.assertNotIn("{{prefs", text)
        self.assertNotIn("prefs.boring", text)
        self.assertIn("this.mirrorPref('boring.ai.provider', 'providerPref_')", text)


if __name__ == "__main__":
    unittest.main()
