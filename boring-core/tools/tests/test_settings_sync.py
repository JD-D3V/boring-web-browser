#!/usr/bin/env python3
"""Source-level tests for Settings routing, Appearance <-> Customize profile
theme sync, dynamic glass mesh, dead Google link removal, and Protection
security parity in settings-restyle.patch.

Usage:
  pytest boring-core/tools/tests/test_settings_sync.py
"""

import unittest
from pathlib import Path

from newest_set import patch as patch_file

CORE = Path(__file__).resolve().parents[2]
PATCH = patch_file("settings-restyle.patch")
BORING_PAGES_PATCH = patch_file("settings-boring-pages.patch")
ACCOUNTS_HTML = (
    CORE
    / "chromium_src"
    / "chrome"
    / "browser"
    / "resources"
    / "settings"
    / "boring_page"
    / "boring_accounts_page.html"
)


def section(relpath, patch_path=PATCH):
    """Unified diff chunk for one file in a settings patch."""
    text = patch_path.read_text(encoding="utf-8")
    marker = f"+++ b/{relpath}\n"
    if marker not in text:
        raise AssertionError(f"{patch_path.name} does not touch {relpath}")
    rest = text.split(marker, 1)[1]
    return rest.split("\ndiff --git ", 1)[0]


def added(relpath, patch_path=PATCH):
    return "\n".join(
        ln[1:]
        for ln in section(relpath, patch_path).splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    )


def removed(relpath):
    return "\n".join(
        ln[1:]
        for ln in section(relpath).splitlines()
        if ln.startswith("-") and not ln.startswith("---")
    )


class ThemePickerAndAppearanceSyncTest(unittest.TestCase):
    def test_default_swatch_maps_boring_seed_and_resets_cleanly(self):
        rel = (
            "chrome/browser/ui/webui/cr_components/theme_color_picker/"
            "theme_color_picker_handler.cc"
        )
        plus = added(rel)
        self.assertIn("theme_service_->UseDefaultTheme();", plus)
        self.assertIn("SkColorSetRGB(0x4f, 0x46, 0xe5)", plus)
        self.assertIn("!theme_service_->GetIsGrayscale()", plus)
        self.assertIn("user_color = std::nullopt;", plus)

    def test_prefs_util_allowlists_theme_picker_prefs(self):
        plus = added("chrome/browser/extensions/api/settings_private/prefs_util.cc")
        self.assertIn('(*s_allowlist)["browser.theme.user_color2"]', plus)
        self.assertIn("settings_api::PrefType::kNumber", plus)
        self.assertIn('(*s_allowlist)["browser.theme.is_grayscale2"]', plus)
        self.assertIn("settings_api::PrefType::kBoolean", plus)

    def test_appearance_page_syncs_and_embeds_theme_color_picker(self):
        ts = added(
            "chrome/browser/resources/settings/appearance_page/appearance_page.ts"
        )
        self.assertIn(
            "chrome://resources/cr_components/theme_color_picker/theme_color_picker.js",
            ts,
        )
        self.assertIn("'browser.theme.user_color2': 'themeUserColorPref_'", ts)
        self.assertIn("'browser.theme.is_grayscale2': 'themeIsGrayscalePref_'", ts)
        self.assertIn("protected isPickedThemeActive_(): boolean", ts)
        self.assertIn("argb !== 0 && argb !== 0xff4f46e5", ts)
        self.assertIn("!this.isPickedThemeActive_()", ts)
        self.assertIn("Router.getInstance().navigateTo(routes.MANAGE_PROFILE)", ts)

        html = added(
            "chrome/browser/resources/settings/appearance_page/appearance_page.html.ts"
        )
        self.assertIn('id="boringThemeColorRow"', html)
        self.assertIn("<cr-theme-color-picker", html)
        self.assertIn('id="customizeProfileLink"', html)
        self.assertIn("Theme color", html)
        self.assertIn("Translucent glass panels and window frame.", html)
        self.assertIn("side tabs in the Shelf", html)
        for forbidden in ("Chrome", "Chromium", "\u2014"):
            self.assertNotIn(forbidden, html)


class DynamicGlassMeshTest(unittest.TestCase):
    def test_theme_source_emits_dynamic_mesh_variables(self):
        plus = added("chrome/browser/ui/webui/theme_source.cc")
        self.assertIn('append_color("--boring-glass-mesh-a", mesh_a);', plus)
        self.assertIn('append_color("--boring-glass-mesh-b", mesh_b);', plus)
        self.assertIn("primary_hsl.h - 18.0 / 360.0", plus)
        self.assertIn("primary_hsl.h + 22.0 / 360.0", plus)
        self.assertIn("if (is_grayscale || primary_hsl.s < 0.12)", plus)

    def test_settings_vars_and_fallbacks_updated(self):
        vars_plus = added("chrome/browser/resources/settings/settings_vars.css")
        self.assertIn(
            "var(--boring-glass-mesh-a, rgba(125, 182, 248, 0.22))", vars_plus
        )
        self.assertIn(
            "var(--boring-glass-mesh-b, rgba(192, 174, 246, 0.20))", vars_plus
        )
        self.assertIn("var(--boring-glass-mesh-a, rgba(96, 156, 248, 0.26))", vars_plus)
        self.assertIn(
            "var(--boring-glass-mesh-b, rgba(154, 134, 238, 0.24))", vars_plus
        )
        self.assertNotIn("#176b5b", vars_plus)
        self.assertNotIn("#92d4bb", vars_plus)

        menu_plus = added(
            "chrome/browser/resources/settings/settings_menu/settings_menu.css"
        )
        self.assertIn("#4f46e5", menu_plus)
        self.assertIn("#9b98ff", menu_plus)

        accounts = ACCOUNTS_HTML.read_text(encoding="utf-8")
        self.assertIn(
            "--cr-card-background-image: var(--boring-glass-sheen);", accounts
        )


class SettingsRoutingAndCleanupTest(unittest.TestCase):
    def test_default_route_and_sync_routes_removed(self):
        route_plus = added("chrome/browser/resources/settings/route.ts")
        route_minus = removed("chrome/browser/resources/settings/route.ts")
        self.assertIn("return routes.PROTECTION ||", route_plus)
        self.assertIn("routes.PEOPLE", route_plus)
        for dead in (
            "r.SYNC =",
            "r.SYNC_ADVANCED =",
            "r.ACCOUNT =",
            "r.GOOGLE_SERVICES =",
        ):
            self.assertIn(dead, route_minus)
            self.assertNotIn(dead, route_plus)

    def test_guest_page_visibility_matches_sidebar(self):
        vis_plus = added("chrome/browser/resources/settings/page_visibility.ts")
        for key in ("protection: false,", "reading: false,", "summaries: false,"):
            self.assertIn(key, vis_plus)

    def test_people_page_drops_ghost_sync_and_adds_profile_subtitle(self):
        idx_minus = removed(
            "chrome/browser/resources/settings/people_page/people_page_index.html.ts"
        )
        for tag in (
            "<settings-sync-page",
            "<settings-sync-controls-page",
            "<settings-account-page",
            "<settings-google-services-page",
        ):
            self.assertIn(tag, idx_minus)

        ppl_plus = added(
            "chrome/browser/resources/settings/people_page/people_page.html.ts"
        )
        ppl_minus = removed(
            "chrome/browser/resources/settings/people_page/people_page.html.ts"
        )
        self.assertIn("Customize profile and theme color", ppl_plus)
        for dead in (
            'id="sync-setup"',
            'id="google-services"',
            'id="manage-google-account"',
        ):
            self.assertIn(dead, ppl_minus)

    def test_search_suggest_toggle_moved_to_search_page(self):
        html = added(
            "chrome/browser/resources/settings/search_page/search_page.html.ts"
        )
        self.assertIn('id="searchSuggestToggle"', html)
        self.assertIn('pref-key="search.suggest_enabled"', html)

    def test_privacy_guide_disabled_and_safety_hub_blocked_in_search(self):
        ui_plus = added("chrome/browser/ui/webui/settings/settings_ui.cc")
        self.assertIn('html_source->AddBoolean("showPrivacyGuide", false);', ui_plus)

        priv_plus = added(
            "chrome/browser/resources/settings/privacy_page/privacy_page_index.html"
        )
        self.assertIn('if="[[!inSearchMode]]"', priv_plus)
        self.assertIn("no-search", priv_plus)

    def test_dead_google_links_removed_and_summaries_searchable(self):
        af_minus = removed(
            "chrome/browser/resources/settings/autofill_page/autofill_page.html.ts"
        )
        af_plus = added(
            "chrome/browser/resources/settings/autofill_page/autofill_page.html.ts"
        )
        self.assertIn('id="googleWalletButton"', af_minus)
        self.assertIn('id="googleAccountButton"', af_minus)
        self.assertIn("yourSavedInfoRelatedServicesTitle", af_minus)
        self.assertNotIn("googleWalletButton", af_plus)

        main_plus = added(
            "chrome/browser/resources/settings/settings_main/settings_main.html.ts"
        )
        self.assertIn("No matching settings found.", main_plus)
        self.assertNotIn("searchNoResultsHelp", main_plus)

        sum_plus = added(
            "chrome/browser/resources/settings/boring_page/boring_summaries_page.html",
            BORING_PAGES_PATCH,
        )
        self.assertIn("AI", sum_plus)
        self.assertIn("summary", sum_plus.lower())

    def test_customize_chrome_side_panel_guards_hidden_appearance(self):
        app_plus = added("chrome/browser/resources/side_panel/customize_chrome/app.ts")
        self.assertIn("isAppearanceHidden_()", app_plus)
        self.assertIn("CustomizeChromeSection.kAppearance", app_plus)
        self.assertIn("#toolbarButton", app_plus)

    def test_protection_toggle_requires_confirmation_before_disabling(self):
        html = added(
            "chrome/browser/resources/settings/boring_page/boring_protection_page.html"
        )
        ts = added(
            "chrome/browser/resources/settings/boring_page/boring_protection_page.ts",
            BORING_PAGES_PATCH,
        )
        self.assertIn("no-set-pref", html)
        self.assertIn('id="confirmNoBypassOffDialog"', html)
        self.assertIn(
            "Nobody from a bank or tech company will ever ask you to turn this off.",
            html,
        )
        self.assertIn("toggle.resetToPrefValue();", ts)
        self.assertIn("toggle.sendPrefChange();", ts)
        self.assertNotIn("#176b5b", html)
        self.assertNotIn("#92d4bb", html)

    def test_zero_em_dashes_in_patch_and_overlay(self):
        self.assertNotIn("\u2014", PATCH.read_text(encoding="utf-8"))
        self.assertNotIn("\u2014", ACCOUNTS_HTML.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
