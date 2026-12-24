// Copyright 2026 boring. BSD style license.

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "build/build_config.h"
#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/adblock/privacy_activity_log.h"
#include "components/boring/bookmarks/bookmark_hygiene.h"
#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/command_palette/panic_lockdown.h"
#include "components/boring/command_palette/tab_cleanup_planner.h"
#include "components/boring/command_palette/tab_group_planner.h"
#include "components/boring/downloads/binary_inspector.h"
#include "components/boring/downloads/download_hygiene.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/guards/clickfix_page_guard.h"
#include "components/boring/guards/qr_inspector.h"
#include "components/boring/guards/shell_command.h"
#include "components/boring/i18n/i18n.h"
#include "components/boring/importer/bookmarks_html_importer.h"
#include "components/boring/media/media_diagnostics.h"
#include "components/boring/notes/notes_store.h"
#include "components/boring/password_hygiene/password_strength.h"
#include "components/boring/performance/memory_summary.h"
#include "components/boring/permissions/permissions_audit.h"
#include "components/boring/privacy/doh_providers.h"
#include "components/boring/privacy/fingerprint_audit.h"
#include "components/boring/privacy/link_unwrapper.h"
#include "components/boring/privacy/site_troubleshooter.h"
#include "components/boring/privacy/tracking_params.h"
#include "components/boring/reader/article_archiver.h"
#include "components/boring/reader/reader_prefs.h"
#include "components/boring/scam/bitb_oauth_guard.h"
#include "components/boring/scam/family_safe_mode.h"
#include "components/boring/scam/safety_log.h"
#include "components/boring/scam/wallet_seed_guard.h"
#include "components/boring/screenshot/pii_redactor.h"
#include "components/boring/search/search_bangs.h"
#include "components/boring/session_guard/named_sessions_store.h"
#include "components/boring/session_guard/session_snapshot.h"
#include "components/boring/shortcuts/shortcut_model.h"
#include "components/boring/shortcuts/shortcut_store.h"
#include "components/boring/storage/storage_footprint.h"
#include "components/boring/sync/pairing_qr.h"
#include "components/boring/webstore/extension_auditor.h"
#include "components/boring/webstore/webstore_integrity.h"
#include "components/boring/workspaces/workspace_export.h"
#include "testing/gtest/include/gtest/gtest.h"

#if BUILDFLAG(IS_WIN)
#include "components/boring/update/delta_patch.h"
#include "components/boring/update/update_policy.h"
#endif

namespace boring {
namespace {

std::string MakeHttpsTestUrl(std::string_view host, std::string_view suffix) {
  std::string out("https://");
  out.append(host);
  out.append(suffix);
  return out;
}

TEST(BoringAccessibilityTest, PresetsZoomResolutionAndRoundTrip) {
  namespace a11y = boring::accessibility;

  a11y::A11yPrefs prefs = a11y::MakePresetPrefs(a11y::ComfortPreset::kLargePrint);
  EXPECT_GT(prefs.default_zoom_pct, a11y::kDefaultZoomPct);
  EXPECT_EQ(a11y::DetectComfortPreset(prefs), a11y::ComfortPreset::kLargePrint);

  EXPECT_EQ(a11y::SetSiteZoomOverride(&prefs, "news.example.invalid", 150),
            a11y::A11yStatus::kOk);
  EXPECT_EQ(a11y::SetSiteZoomOverride(&prefs, "example.invalid", 125),
            a11y::A11yStatus::kOk);

  // Exact host beats parent domain; unrelated suffix falls back to default.
  EXPECT_EQ(a11y::ResolveZoomForHost(prefs, "news.example.invalid"), 150);
  EXPECT_EQ(a11y::ResolveZoomForHost(prefs, "docs.example.invalid"), 125);
  EXPECT_EQ(a11y::ResolveZoomForHost(prefs, "notexample.invalid"),
            prefs.default_zoom_pct);

  const std::string json = a11y::SerializeA11yPrefs(prefs);
  const a11y::A11yPrefsParseResult parsed = a11y::ParseA11yPrefs(json);
  EXPECT_EQ(parsed.status, a11y::A11yPrefsParseStatus::kOk);
  EXPECT_EQ(parsed.prefs, prefs);

  const std::string css = a11y::GenerateA11yStylesheet(prefs);
  EXPECT_EQ(css.find("@import"), std::string::npos);
  EXPECT_EQ(css.find("http://"), std::string::npos);
  EXPECT_EQ(css.find("https://"), std::string::npos);

  a11y::ResetToStandard(&prefs, /*clear_site_zoom_overrides=*/true);
  EXPECT_EQ(prefs.default_zoom_pct, a11y::kDefaultZoomPct);
  EXPECT_TRUE(prefs.site_zoom_overrides.empty());
}

TEST(BoringCommandPaletteTest, PrefixFiltersSanitizationAndSearch) {
  namespace cp = boring::command_palette;

  const cp::ParsedQuery action_q = cp::ParseQuery(">screenshot");
  EXPECT_EQ(action_q.scope, cp::FilterScope::kActions);
  EXPECT_EQ(action_q.query, "screenshot");

  const cp::ParsedQuery tab_q = cp::ParseQuery("@docs");
  EXPECT_EQ(tab_q.scope, cp::FilterScope::kTabs);
  EXPECT_EQ(tab_q.query, "docs");

  // Credentials, ports, queries, and fragments are stripped from display hosts.
  EXPECT_EQ(cp::ExtractSafeDisplayHost(
                "https://alice:secret@example.invalid:8443/private?tok=1#sec"),
            "example.invalid");
  EXPECT_TRUE(cp::ExtractSafeDisplayHost("javascript:alert(1)").empty());

  cp::CommandPaletteModel model;
  model.AddBuiltInActions();
  cp::OpenTabInput tab;
  tab.tab_id = 42;
  tab.title = "Release Notes";
  tab.url_or_host = "https://user:pass@example.invalid/releases";
  tab.last_used_ms = 1700000000000;
  EXPECT_TRUE(model.AddOpenTab(tab));

  std::string err;
  EXPECT_TRUE(model.CheckInvariants(&err)) << err;

  const cp::SearchResponse resp = model.Search("@release");
  ASSERT_FALSE(resp.results.empty());
  EXPECT_EQ(resp.results[0].item.kind, cp::ItemKind::kOpenTab);
  EXPECT_EQ(resp.results[0].item.host, "example.invalid");
}

TEST(BoringDownloadHygieneTest, MotwPrivacyAndZoneEnforcement) {
  namespace dl = boring::downloads;

  const dl::MotwUrlSanitizeResult clean = dl::SanitizeMotwUrl(
      "https://alice:pw@example.invalid/private/doc.pdf?fbclid=abc#frag");
  EXPECT_EQ(clean.status, dl::MotwUrlSanitizeStatus::kSanitized);
  EXPECT_EQ(clean.sanitized_url, "https://example.invalid/");
  EXPECT_TRUE(clean.stripped_credentials);
  EXPECT_TRUE(clean.stripped_fragment);

  const dl::MotwUrlSanitizeResult injected =
      dl::SanitizeMotwUrl("https://example.invalid/\r\nZoneId=0");
  EXPECT_EQ(injected.status, dl::MotwUrlSanitizeStatus::kRejectedInjection);
  EXPECT_TRUE(injected.rejected_injection);

  // Crafting ZoneId=0 must never weaken Mark-of-the-Web below ZoneId=3.
  const dl::MotwSanitizeResult ini = dl::SanitizeZoneIdentifier(
      "[ZoneTransfer]\r\nZoneId=0\r\n"
      "HostUrl=https://u:p@example.invalid/secret?token=xyz\r\n");
  EXPECT_EQ(ini.effective_zone_id, dl::kInternetZoneId);
  EXPECT_TRUE(ini.zone_id_enforced);
  EXPECT_NE(ini.sanitized_ini.find("ZoneId=3\r\n"), std::string::npos);
  EXPECT_EQ(ini.sanitized_ini.find("token=xyz"), std::string::npos);
}

TEST(BoringPasswordHygieneTest, OfflineAuditAndKeyedReuseGrouping) {
  namespace ph = boring::password_hygiene;

  const ph::PasswordAuditResult weak = ph::AuditPasswordStrength("password123");
  EXPECT_LE(static_cast<int>(weak.strength),
            static_cast<int>(ph::PasswordStrength::kWeak));
  EXPECT_TRUE(weak.matched_common_password);
  EXPECT_EQ(weak.summary.find("password123"), std::string::npos);

  const ph::PasswordAuditResult strong =
      ph::AuditPasswordStrength("C0rrect!Hors3#B@ttery-St4ple-99");
  EXPECT_GE(static_cast<int>(strong.strength),
            static_cast<int>(ph::PasswordStrength::kStrong));

  ph::PasswordReuseAuditor auditor;
  EXPECT_TRUE(auditor.AddCredential("bank.example.invalid", "SharedPass#2026!"));
  EXPECT_TRUE(auditor.AddCredential("mail.example.invalid", "SharedPass#2026!"));
  EXPECT_TRUE(auditor.AddCredential("shop.example.invalid", "UniquePass#2026!"));

  const ph::PasswordReuseReport report = auditor.BuildReport();
  EXPECT_EQ(report.total_entries, 3u);
  EXPECT_EQ(report.unique_passwords, 2u);
  EXPECT_EQ(report.reused_group_count, 1u);
  EXPECT_EQ(report.affected_site_count, 2u);

  auditor.Reset();
  EXPECT_EQ(auditor.entry_count(), 0u);
}

TEST(BoringReaderPrefsTest, ClampingStylesheetAndNewerSchemaGuard) {
  namespace rdr = boring::reader;

  EXPECT_EQ(rdr::ClampFontSizePx(4), rdr::kMinFontSizePx);
  EXPECT_EQ(rdr::ClampFontSizePx(999), rdr::kMaxFontSizePx);
  EXPECT_EQ(rdr::ClampColumnWidthPx(100), rdr::kMinColumnWidthPx);
  EXPECT_DOUBLE_EQ(rdr::ClampTtsRate(5.0), rdr::kMaxTtsRate);

  rdr::ReaderPrefs prefs;
  prefs.font_family = rdr::ReaderFontFamily::kSans;
  prefs.font_size_px = 22;
  prefs.line_height = 1.8;
  prefs.column_width_px = 760;
  prefs.theme = rdr::ReaderTheme::kSepia;
  prefs.tts_rate = 1.25;

  const std::string json = rdr::SerializeReaderPrefs(prefs);
  const rdr::ReaderPrefsParseResult parsed = rdr::ParseReaderPrefs(json);
  EXPECT_EQ(parsed.status, rdr::ReaderPrefsParseStatus::kOk);
  EXPECT_EQ(parsed.prefs, prefs);

  const std::string css = rdr::GenerateReaderStylesheet(prefs);
  EXPECT_NE(css.find("@media print"), std::string::npos);
  EXPECT_EQ(css.find("https://"), std::string::npos);

  const rdr::ReaderPrefsParseResult newer =
      rdr::ParseReaderPrefs(R"({"schema_version": 99})");
  EXPECT_EQ(newer.status, rdr::ReaderPrefsParseStatus::kNewerSchemaVersion);
  EXPECT_FALSE(newer.can_safely_overwrite());
}

TEST(BoringSessionGuardTest, StripsCredentialsAndDropsIncognitoWindows) {
  namespace sg = boring::session_guard;

  bool stripped = false;
  const auto clean = sg::SanitizeSessionUrl(
      "HTTPS://alice:pw@example.invalid:443/inbox?id=1", &stripped);
  ASSERT_TRUE(clean.has_value());
  EXPECT_TRUE(stripped);
  EXPECT_EQ(*clean, "https://example.invalid/inbox?id=1");
  EXPECT_FALSE(sg::SanitizeSessionUrl("chrome://settings").has_value());
  EXPECT_FALSE(sg::SanitizeSessionUrl("javascript:alert(1)").has_value());

  sg::SessionSnapshot raw;
  raw.snapshot_seq = 5;
  raw.captured_at_ms = 1770000000000;

  sg::SessionWindow normal_win;
  normal_win.window_id = 1;
  normal_win.tabs.push_back(
      {"https://bob:pw@example.invalid/home", "Home", true, "", "", "", 100});
  normal_win.tabs.push_back(
      {"chrome://flags", "Flags", false, "", "", "", 101});
  raw.windows.push_back(normal_win);

  sg::SessionWindow otr_win;
  otr_win.window_id = 2;
  otr_win.is_incognito = true;
  otr_win.tabs.push_back(
      {"https://example.invalid/private", "Private", false, "", "", "", 102});
  raw.windows.push_back(otr_win);

  sg::SanitizeStats stats;
  const sg::SessionSnapshot clean_snap = sg::SanitizeSessionSnapshot(raw, &stats);
  EXPECT_EQ(stats.dropped_incognito_windows, 1u);
  EXPECT_EQ(stats.dropped_invalid_urls, 1u);
  EXPECT_EQ(stats.stripped_credentials, 1u);
  ASSERT_EQ(clean_snap.windows.size(), 1u);
  ASSERT_EQ(clean_snap.windows[0].tabs.size(), 1u);
  EXPECT_EQ(clean_snap.windows[0].tabs[0].url, "https://example.invalid/home");

  const std::string json = sg::SerializeSessionSnapshot(clean_snap);
  const sg::SnapshotParseResult reparsed = sg::ParseSessionSnapshot(json);
  EXPECT_TRUE(reparsed.ok());
  EXPECT_EQ(reparsed.snapshot, clean_snap);
}

#if BUILDFLAG(IS_WIN)
TEST(BoringUpdatePolicyTest, MonotonicUpgradesUrlPinningAndBackoff) {
  namespace upd = boring::update;

  EXPECT_EQ(upd::EvaluateVersionUpgrade("159.0.8154.58.1", "159.0.8154.112.1"),
            upd::UpdatePolicyDecision::kAllow);
  EXPECT_EQ(upd::EvaluateVersionUpgrade("159.0.8154.112.1", "159.0.8154.58.1"),
            upd::UpdatePolicyDecision::kRejectDowngrade);
  EXPECT_EQ(upd::EvaluateVersionUpgrade("159.0.8154.112.1", "159.0.8154.112.2"),
            upd::UpdatePolicyDecision::kRejectSameChromiumVersion);

  constexpr std::string_view kAllowed[] = {"example.invalid"};
  EXPECT_EQ(upd::ValidatePinnedUrl("https://example.invalid/appcast.xml",
                                   kAllowed, /*allow_localhost_http=*/false),
            upd::UpdatePolicyDecision::kAllow);
  EXPECT_EQ(upd::ValidatePinnedUrl("http://example.invalid/appcast.xml",
                                   kAllowed, /*allow_localhost_http=*/false),
            upd::UpdatePolicyDecision::kRejectInsecureScheme);
  EXPECT_EQ(upd::ValidatePinnedUrl("https://example.invalid/../escape.xml",
                                   kAllowed, /*allow_localhost_http=*/false),
            upd::UpdatePolicyDecision::kRejectPathTraversal);

  EXPECT_EQ(upd::ComputeBackoffSeconds(1), upd::kDefaultBaseBackoffSeconds);
  EXPECT_GT(upd::ComputeBackoffSeconds(2), upd::ComputeBackoffSeconds(1));
  EXPECT_LE(upd::ComputeBackoffSeconds(30), upd::kDefaultMaxBackoffSeconds);
}

TEST(BoringUpdatePolicyTest, DeltaOfferValidationAndDeltaPatchHeaderGuards) {
  namespace upd = boring::update;

  constexpr std::string_view kAllowed[] = {"example.invalid"};
  upd::UpdatePolicyConfig cfg;
  cfg.allowed_enclosure_hosts = kAllowed;

  upd::DeltaOffer offer;
  offer.delta_from_version = "159.0.8154.58.1";
  offer.url = "https://example.invalid/delta.bdelta";
  offer.ed_signature_b64 = std::string(86, 'A') + "==";
  offer.sha256_hex = std::string(64, 'a');
  offer.length_bytes = 4096;
  EXPECT_EQ(upd::ValidateDeltaOffer(offer, "159.0.8154.58.1",
                                    "159.0.8154.112.1", cfg)
                .decision,
            upd::UpdatePolicyDecision::kAllow);
  EXPECT_EQ(upd::ValidateDeltaOffer(offer, "159.0.8154.58.1",
                                    "159.0.8154.58.1", cfg)
                .decision,
            upd::UpdatePolicyDecision::kRejectDeltaNotMonotonic);

  const uint8_t bad_magic[] = {'B', 'A', 'D', 'M', 'A', 'G', 'I', 'C'};
  upd::DeltaHeader header;
  EXPECT_NE(upd::ParseDeltaHeader(bad_magic, &header),
            upd::DeltaApplyStatus::kOk);
  std::vector<uint8_t> out;
  EXPECT_NE(upd::ApplyDeltaBuffer(bad_magic, bad_magic, &out),
            upd::DeltaApplyStatus::kOk);
  EXPECT_TRUE(out.empty());
}
#endif

TEST(BoringWebstoreIntegrityTest, Sha256VerificationAndConstantTimeCompare) {
  namespace ws = boring::webstore;

  constexpr std::string_view kEmptySha256 =
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  EXPECT_EQ(ws::ComputeSha256Hex(""), kEmptySha256);
  EXPECT_TRUE(ws::IsValidSha256Hex(kEmptySha256));
  EXPECT_FALSE(ws::IsValidSha256Hex("not-a-hash"));

  const ws::FileIntegrityResult ok = ws::VerifyBytesSha256("", kEmptySha256);
  EXPECT_TRUE(ok.ok);
  EXPECT_EQ(ok.status, ws::FileVerifyStatus::kOk);

  const ws::FileIntegrityResult bad =
      ws::VerifyBytesSha256("tampered", kEmptySha256);
  EXPECT_FALSE(bad.ok);
  EXPECT_EQ(bad.status, ws::FileVerifyStatus::kHashMismatch);

  EXPECT_TRUE(ws::ConstantTimeEquals("abcdef", "abcdef"));
  EXPECT_FALSE(ws::ConstantTimeEquals("abcdef", "abcdeg"));
}

TEST(BoringI18nTest, LocaleResolutionFormattingAndWebUiEscaping) {
  namespace i18n = boring::i18n;

  EXPECT_EQ(i18n::ResolveBoringLocale("en-US"), i18n::Locale::kEn);
  EXPECT_EQ(i18n::ResolveBoringLocale("es-MX"), i18n::Locale::kEs);
  EXPECT_EQ(i18n::ResolveBoringLocale("fr_CA"), i18n::Locale::kFr);
  EXPECT_EQ(i18n::ResolveBoringLocale("de-AT"), i18n::Locale::kDe);
  EXPECT_EQ(i18n::ResolveBoringLocale("pt-PT"), i18n::Locale::kPtBr);
  EXPECT_EQ(i18n::ResolveBoringLocale("ja-JP"), i18n::Locale::kJa);
  EXPECT_EQ(i18n::ResolveBoringLocale("unknown-ZZ"), i18n::Locale::kEn);
  EXPECT_EQ(i18n::LocaleTag(i18n::Locale::kPtBr), "pt-BR");

  EXPECT_FALSE(
      i18n::GetString(i18n::StringId::kProtectionTitle, i18n::Locale::kJa)
          .empty());
  EXPECT_FALSE(
      i18n::GetString16(i18n::StringId::kWelcomeTitle, i18n::Locale::kFr)
          .empty());

  // Single-pass placeholder substitution must not re-scan substituted tokens.
  const std::string formatted = i18n::FormatString(
      i18n::StringId::kMediaAutoplayA11y, i18n::Locale::kEn, {"{1}", "Site"});
  EXPECT_EQ(formatted, "{1} for Site");

  // WebUI JSON escaping neutralizes closing script tags and HTML chars.
  const std::string escaped =
      i18n::EscapeJsonStringForWebUi("a</script>\"&b");
  EXPECT_EQ(escaped.find("</script>"), std::string::npos);
  EXPECT_NE(escaped.find("\\u003c"), std::string::npos);

  const std::string json =
      i18n::SerializeWebUiStringsJson(i18n::Locale::kDe, "protection.");
  EXPECT_NE(json.find("\"protection.title\""), std::string::npos);
  EXPECT_EQ(json.find("\"welcome.title\""), std::string::npos);

  const std::string localized_html =
      i18n::LocalizeHtmlLang("<html lang=\"en\">", i18n::Locale::kPtBr);
  EXPECT_EQ(localized_html, "<html lang=\"pt-BR\">");
}

TEST(BoringShortcutsTest, WindowsSafetyValidationAndStoreRoundTrip) {
  namespace sc = boring::shortcuts;

  const auto ctrl_alt = sc::ParseShortcutChord("Ctrl+Alt+P");
  ASSERT_TRUE(ctrl_alt.has_value());
  EXPECT_EQ(sc::ValidateShortcutBinding(*ctrl_alt).error,
            sc::ShortcutValidationError::kForbiddenCtrlAlt);

  const auto bare = sc::ParseShortcutChord("K");
  ASSERT_TRUE(bare.has_value());
  EXPECT_EQ(sc::ValidateShortcutBinding(*bare).error,
            sc::ShortcutValidationError::kMissingSafeModifier);

  const auto reserved = sc::ParseShortcutChord("Ctrl+W");
  ASSERT_TRUE(reserved.has_value());
  EXPECT_EQ(sc::ValidateShortcutBinding(*reserved).error,
            sc::ShortcutValidationError::kReservedChord);

  const auto safe_chord = sc::ParseShortcutChord("alt+shift+k");
  ASSERT_TRUE(safe_chord.has_value());
  EXPECT_EQ(sc::FormatShortcutChord(*safe_chord), "Alt+Shift+K");
  EXPECT_TRUE(sc::ValidateShortcutBinding(*safe_chord).ok());

  sc::ShortcutOverrideMap overrides;
  overrides["boring.command_palette"] = *safe_chord;
  EXPECT_TRUE(sc::ValidateShortcutMap(overrides).ok());

  const std::string serialized = sc::SerializeShortcutStore(overrides);
  const sc::ShortcutParseResult reparsed = sc::ParseShortcutStore(serialized);
  EXPECT_TRUE(reparsed.ok());
  EXPECT_EQ(reparsed.overrides, overrides);

  // Off-the-record shortcut store must refuse disk writes cleanly.
  const sc::ShortcutStore otr_store("", /*is_off_the_record=*/true);
  EXPECT_EQ(otr_store.Save(overrides).status,
            sc::ShortcutStoreStatus::kReadOnlyOtr);
  EXPECT_EQ(otr_store.ResetToDefaults().status,
            sc::ShortcutStoreStatus::kReadOnlyOtr);
}

TEST(BoringCommandPaletteTest, TabCleanupPlannerDedupSleepAndMute) {
  namespace cp = boring::command_palette;

  EXPECT_EQ(cp::CanonicalizeTabUrlForDedup(
                "HTTPS://Example.Invalid:443/docs/?a=1#frag"),
            "https://example.invalid/docs?a=1");
  EXPECT_TRUE(cp::CanonicalizeTabUrlForDedup("chrome://settings").empty());

  const std::vector<cp::TabCleanupEntry> entries = {
      {0, "https://example.invalid/page#top", "example.invalid", false, false,
       false, false, false, false, false, false, 0},
      {1, "https://example.invalid/page#mid", "example.invalid", true, false,
       true, false, false, false, false, false, 0},
      {2, "https://example.invalid/app", "sub.keep.example.invalid", false,
       false, false, false, false, false, false, false, 0},
      {3, "https://example.invalid/news", "idle.example.invalid", false, false,
       false, false, false, false, false, false, 0},
      {4, "https://example.invalid/live", "music.example.invalid", false, false,
       true, false, false, false, false, false, 0},
      {5, "chrome://boring-protection", "", false, false, false, false, false,
       false, false, true, 0},
  };

  // Duplicate closes index 0 because index 1 is active.
  EXPECT_EQ(cp::PlanCloseDuplicateTabs(entries), std::vector<int>({0}));

  // Sleep selects only index 0 and 3 (skips active 1, never-sleep subdomain 2,
  // audible 4, and internal 5).
  const std::vector<std::string> never_sleep = {"keep.example.invalid"};
  EXPECT_TRUE(
      cp::HostMatchesNeverSleepSites("sub.keep.example.invalid", never_sleep));
  EXPECT_EQ(cp::PlanSleepBackgroundTabs(entries, never_sleep),
            std::vector<int>({0, 3}));

  // Mute-others selects only non-active audible unmuted tab 4.
  EXPECT_EQ(cp::PlanMuteOtherTabs(entries), std::vector<int>({4}));
}

TEST(BoringPerformanceTest, MemorySummaryAndPlanSleepHeavyTabs) {
  namespace perf = boring::performance;
  namespace cp = boring::command_palette;

  EXPECT_EQ(perf::FormatMemoryBytes(0), "");
  EXPECT_EQ(perf::FormatMemoryBytes(42ULL * perf::kMiB), "42 MB");
  EXPECT_EQ(perf::FormatMemoryBytes(1181116006ULL), "1.1 GB");

  const std::array<uint64_t, 3> tab_ram = {
      100ULL * perf::kMiB,
      500ULL * perf::kMiB,
      600ULL * perf::kMiB,
  };
  const perf::WorkspaceMemorySummary summary =
      perf::SummarizeWorkspaceMemory(tab_ram);
  EXPECT_EQ(summary.tab_count, 3u);
  EXPECT_EQ(summary.heavy_tab_count, 2u);
  EXPECT_EQ(perf::FormatCompactBadge(summary), "1.2 GB");
  const std::string tooltip =
      perf::FormatWorkspaceMemoryTooltip("Work", summary, 1);
  EXPECT_NE(tooltip.find("Work"), std::string::npos);
  EXPECT_NE(tooltip.find("1.2 GB"), std::string::npos);

  const std::vector<cp::TabCleanupEntry> tabs = {
      {0, "https://example.invalid/light", "light.example.invalid", false,
       false, false, false, false, false, false, false, 120ULL * perf::kMiB},
      {1, "https://example.invalid/heavy", "heavy.example.invalid", false,
       false, false, false, false, false, false, false, 520ULL * perf::kMiB},
      {2, "https://example.invalid/active", "active.example.invalid", true,
       false, false, false, false, false, false, false, 900ULL * perf::kMiB},
      {3, "https://example.invalid/keep", "sub.keep.example.invalid", false,
       false, false, false, false, false, false, false, 700ULL * perf::kMiB},
  };
  const std::vector<std::string> never_sleep = {"keep.example.invalid"};
  EXPECT_EQ(cp::PlanSleepHeavyTabs(tabs, never_sleep), std::vector<int>({1}));
}

TEST(BoringPrivacyTest, DohProvidersAndTrackingParamsForCopy) {
  const boring::DohProviderPreset* quad9 =
      boring::LookupDohProviderById("quad9");
  ASSERT_NE(quad9, nullptr);
  EXPECT_TRUE(quad9->is_default);
  EXPECT_EQ(boring::IdentifyDohProviderFromTemplate(quad9->uri_template),
            "quad9");

  const boring::DohTemplateValidationResult valid_custom =
      boring::ValidateCustomDohTemplate(
          "https://example.invalid/resolve{?dns}");
  EXPECT_TRUE(valid_custom.valid);
  EXPECT_EQ(valid_custom.host, "example.invalid");

  EXPECT_FALSE(
      boring::ValidateCustomDohTemplate("http://example.invalid/resolve")
          .valid);
  EXPECT_FALSE(
      boring::ValidateCustomDohTemplate("https://127.0.0.1/resolve").valid);
  EXPECT_FALSE(
      boring::ValidateCustomDohTemplate("https://[::127.0.0.1]/resolve")
          .valid);

  // Domain-scoped `si` is preserved on general hosts and stripped on YouTube.
  EXPECT_EQ(
      boring::StripTrackingParamsForCopy(
          "https://example.invalid/watch?v=123&utm_source=x&fbclid=y&si=z#t=9"),
      "https://example.invalid/watch?v=123&si=z#t=9");
  EXPECT_EQ(
      boring::StripTrackingParamsForCopy(MakeHttpsTestUrl(
          "www.youtube.com", "/watch?v=123&utm_source=x&FBCLID=Y&si=z#t=9")),
      MakeHttpsTestUrl("www.youtube.com", "/watch?v=123#t=9"));
  EXPECT_EQ(boring::StripTrackingParamsForCopy("chrome://settings"),
            "chrome://settings");
}

TEST(BoringWebstoreAuditorTest, SideloadHighRiskCombosAndEscalation) {
  namespace ws = boring::webstore;

  ws::ExtensionAuditInput safe_ext;
  safe_ext.extension_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  safe_ext.extension_name = "Simple Reader";
  safe_ext.install_source = ws::ExtensionInstallSource::kInternal;
  safe_ext.active_api_permissions = {"storage"};
  const ws::ExtensionAuditReport safe_rep =
      ws::AuditInstalledExtension(safe_ext);
  EXPECT_EQ(safe_rep.risk_level, ws::ExtensionRiskLevel::kLow);

  ws::ExtensionAuditInput risky_ext;
  risky_ext.extension_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  risky_ext.extension_name = "Sideloaded Inspector";
  risky_ext.install_source = ws::ExtensionInstallSource::kUnpacked;
  risky_ext.from_webstore = false;
  risky_ext.active_api_permissions = {"cookies", "scripting", "debugger"};
  risky_ext.active_host_permissions = {"<all_urls>"};
  risky_ext.has_granted_permissions = true;
  risky_ext.granted_api_permissions = {"storage"};
  const ws::ExtensionAuditReport risky_rep =
      ws::AuditInstalledExtension(risky_ext);
  EXPECT_EQ(risky_rep.risk_level, ws::ExtensionRiskLevel::kHigh);
  EXPECT_TRUE(risky_rep.is_sideloaded);
  EXPECT_TRUE(risky_rep.has_high_risk_combo);
  EXPECT_TRUE(risky_rep.has_permission_escalation);
}

TEST(BoringDownloadBinaryInspectorTest, LnkIsoPeAndSha256) {
  namespace dl = boring::downloads;

  EXPECT_EQ(dl::ComputeSha256Hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  // Minimal PE32+ executable disguised with a .jpg extension.
  std::vector<uint8_t> pe(512u, 0u);
  pe[0] = 'M';
  pe[1] = 'Z';
  pe[0x3C] = 0x80u;
  pe[0x80] = 'P';
  pe[0x81] = 'E';
  pe[0x80 + 4] = 0x64u;
  pe[0x80 + 5] = 0x86u;
  pe[0x80 + 20] = 240u;
  pe[0x80 + 24] = 0x0Bu;
  pe[0x80 + 25] = 0x02u;
  pe[0x80 + 24 + 108] = 16u;

  const dl::BinaryInspectionReport disguised =
      dl::InspectBinaryBytes(pe, "vacation_photo.jpg");
  EXPECT_EQ(disguised.kind, dl::BinaryFileKind::kPeBinary);
  EXPECT_TRUE(disguised.is_pe64);
  EXPECT_TRUE(disguised.extension_mismatch);
  EXPECT_EQ(disguised.risk_level, dl::BinaryRiskLevel::kDangerous);

  const dl::BinaryInspectionReport unsigned_exe =
      dl::InspectBinaryBytes(pe, "tool.exe");
  EXPECT_EQ(unsigned_exe.kind, dl::BinaryFileKind::kPeBinary);
  EXPECT_FALSE(unsigned_exe.has_authenticode_table);
  EXPECT_EQ(unsigned_exe.risk_level, dl::BinaryRiskLevel::kCaution);
}

TEST(BoringQrInspectorTest, SafeDangerousSchemesAndDisplaySanitization) {
  namespace guards = boring::guards;

  const guards::QrInspectionResult safe_res =
      guards::InspectDecodedQrPayload("https://example.invalid/docs");
  EXPECT_EQ(safe_res.verdict, guards::QrRiskVerdict::kSafe);
  EXPECT_EQ(safe_res.payload_kind, guards::QrPayloadKind::kWebUrl);
  EXPECT_TRUE(safe_res.open_allowed);
  EXPECT_FALSE(safe_res.open_blocked);

  const guards::QrInspectionResult js_res =
      guards::InspectDecodedQrPayload("javascript:alert(1)");
  EXPECT_EQ(js_res.verdict, guards::QrRiskVerdict::kDangerous);
  EXPECT_EQ(js_res.payload_kind, guards::QrPayloadKind::kDangerousScheme);
  EXPECT_TRUE(js_res.open_blocked);
  EXPECT_FALSE(js_res.open_allowed);

  const std::string clean =
      guards::FormatQrPayloadForDisplay("https://example.invalid/\x07test", 64);
  EXPECT_EQ(clean.find('\x07'), std::string::npos);
}

TEST(BoringFamilySafetyTest, SnapshotRoundTripAndSafetyLogSanitization) {
  EXPECT_FALSE(boring::GetFamilySafePrefSpecs().empty());

  boring::FamilySafeModeSnapshot snap;
  snap.active = true;
  snap.enabled_at_epoch_sec = 1766500000;
  boring::FamilySafePrefSnapshotEntry entry;
  entry.pref_name =
      std::string(boring::GetFamilySafePrefSpecs()[0].pref_name);
  entry.had_user_value = true;
  entry.previous_value = false;
  snap.entries.push_back(entry);

  const std::string serialized = boring::SerializeFamilySafeSnapshot(snap);
  const boring::FamilySafeParseResult parsed =
      boring::ParseFamilySafeSnapshot(serialized);
  EXPECT_TRUE(parsed.ok());
  EXPECT_TRUE(parsed.snapshot.active);

  EXPECT_EQ(boring::SanitizeSafetyLogHost(
                "https://alice:secret@phish.example.invalid:8443/login?k=1"),
            "phish.example.invalid");
  EXPECT_TRUE(boring::SanitizeSafetyLogHost("javascript:alert(1)").empty());

  boring::SafetyLogEntry ev;
  ev.id = 1;
  ev.category = boring::SafetyEventCategory::kFakeUpdate;
  ev.origin_host = "fake-update.example.invalid";
  ev.action = "Blocked lure";
  ev.timestamp_utc_sec = 1766500100;
  const std::string md = boring::ExportSafetyLogMarkdown({ev}, 1766500200);
  EXPECT_NE(md.find("fake-update.example.invalid"), std::string::npos);
  EXPECT_EQ(md.find("<script"), std::string::npos);
}

TEST(BoringProfileBackupAndPairingQrTest, EncryptedPreviewAndNumericQrSvg) {
  namespace fc = boring::folder_copy;
  namespace sync = boring::sync;

  const fc::EncryptOptions def_opts = fc::DefaultProfileBackupEncryptOptions();
  EXPECT_EQ(def_opts.kdf, fc::KdfAlgorithm::kScrypt);
  EXPECT_EQ(def_opts.cipher, fc::AeadAlgorithm::kAes256Gcm);

  fc::ProfileBackupManifest manifest;
  manifest.bookmarks.push_back(
      {"bm-1", "https://example.invalid/", "Home", "bar", 0});
  manifest.settings["boring.adblock.level"] = "1";
  manifest.filters.custom_rules.push_back("||ads.example.invalid^");

  fc::EncryptOptions fast_opts;
  fast_opts.kdf = fc::KdfAlgorithm::kPbkdf2HmacSha256;
  fast_opts.cipher = fc::AeadAlgorithm::kAes256Gcm;
  fast_opts.pbkdf2_iterations = fc::kMinPbkdf2Iterations;

  const fc::BackupCreateResult created = fc::CreateProfileBackup(
      manifest, "unit-test-backup-pass-21", fast_opts,
      /*is_off_the_record=*/false);
  ASSERT_TRUE(created.ok());
  const fc::BackupPreviewResult preview = fc::PreviewProfileBackup(
      created.archive_bytes, "unit-test-backup-pass-21");
  ASSERT_TRUE(preview.ok());
  EXPECT_EQ(preview.counts.bookmarks, 1u);
  EXPECT_EQ(preview.counts.settings, 1u);
  EXPECT_EQ(preview.counts.custom_rules, 1u);

  EXPECT_EQ(
      fc::ParseProfileBackupManifest(
          "{\"schema_version\":1,\"cookies\":[{\"name\":\"sid\"}]}")
          .error,
      fc::BackupError::kForbiddenOrUnknownKey);

  sync::PairingBundleInput pair_in;
  pair_in.server_url = "https://example.invalid:8443";
  pair_in.vault_id = "vault-gtest-01";
  pair_in.key_fingerprint = sync::ComputeKeyFingerprintHex(
      std::span<const uint8_t>(
          reinterpret_cast<const uint8_t*>("gtest-key-fp"), 12u));
  const sync::PairingQrSvgResult qr = sync::BuildPairingQrSvg(pair_in, 4, 4);
  ASSERT_TRUE(qr.ok());
  EXPECT_FALSE(qr.includes_ephemeral_token);
  EXPECT_EQ(qr.svg.find("<script"), std::string::npos);
  const sync::PairingDecodeResult decoded =
      sync::DecodePairingBundle(qr.bundle_text);
  ASSERT_TRUE(decoded.ok());
  EXPECT_EQ(decoded.vault_id, "vault-gtest-01");
}

TEST(BoringTabGroupPlannerTest, AutoGroupAndSplitRatioCycle) {
  namespace cp = boring::command_palette;

  EXPECT_EQ(cp::ExtractRegistrableSiteForGrouping("docs.example.invalid"),
            "example.invalid");
  EXPECT_EQ(cp::ExtractRegistrableSiteForGrouping(
                "https://example.invalid/en/get-started"),
            "example.invalid");
  EXPECT_TRUE(cp::ExtractRegistrableSiteForGrouping("chrome://settings").empty());

  const std::vector<cp::TabGroupEntry> tabs = {
      {0, "https://example.invalid/a", "docs.example.invalid", false, false,
       false, false},
      {1, "https://example.invalid/b", "blog.example.invalid", false, false,
       false, false},
      {2, "https://127.0.0.1/solo", "127.0.0.1", false, false, false, false},
  };
  const std::vector<cp::PlannedTabGroup> groups =
      cp::PlanAutoGroupTabsBySite(tabs);
  ASSERT_EQ(groups.size(), 1u);
  EXPECT_EQ(groups[0].site_key, "example.invalid");
  EXPECT_EQ(groups[0].tab_indices, std::vector<int>({0, 1}));

  EXPECT_NEAR(cp::PlanNextSplitRatio(0.50), 0.65, 0.001);
  EXPECT_NEAR(cp::PlanNextSplitRatio(0.65), 0.35, 0.001);
  EXPECT_NEAR(cp::PlanNextSplitRatio(0.35), 0.50, 0.001);
}

TEST(BoringScreenshotPiiRedactorTest, DetectPiiAndIrreversibleBlackout) {
  namespace sc = boring::screenshot;

  const std::vector<sc::PiiSpan> spans = sc::DetectPiiSpans(
      "Contact alice@example.invalid with token sk_live_1234567890abcdef");
  EXPECT_GE(spans.size(), 2u);

  std::vector<uint8_t> rgba(16u * 16u * 4u, 200u);
  sc::RedactionRect rect;
  rect.x = 2;
  rect.y = 2;
  rect.width = 4;
  rect.height = 4;
  rect.mode = sc::RedactionMode::kBlackout;
  rect.color = {10, 20, 30, 255};
  const sc::RedactionApplyStats stats =
      sc::ApplyRedactionsToRgbaBuffer(rgba.data(), 16, 16, 16 * 4, {&rect, 1u});
  EXPECT_TRUE(stats.ok);
  EXPECT_EQ(stats.pixels_modified, 16u);
  const size_t px = (2u * 16u + 2u) * 4u;
  EXPECT_EQ(rgba[px], 10u);
  EXPECT_EQ(rgba[px + 1u], 20u);
  EXPECT_EQ(rgba[px + 2u], 30u);
  EXPECT_EQ(rgba[px + 3u], 255u);
}

TEST(BoringBookmarksHtmlImporterTest, StrictSchemeAndEntityDecoding) {
  EXPECT_EQ(boring::DecodeHtmlEntities("A &amp; B &lt;3"), "A & B <3");
  EXPECT_TRUE(boring::IsAllowedBookmarkUrl("https://example.invalid/page"));
  EXPECT_FALSE(boring::IsAllowedBookmarkUrl("javascript:alert(1)"));

  const char kHtml[] =
      "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>"
      "<DT><H3>Work</H3><DL><p>"
      "<DT><A HREF=\"https://example.invalid/one\">One</A>"
      "<DT><A HREF=\"javascript:evil()\">Bad</A>"
      "</DL><p></DL><p>";
  const boring::BookmarksHtmlParseResult parsed =
      boring::ParseBookmarksHtml(kHtml);
  ASSERT_EQ(parsed.bookmarks.size(), 1u);
  EXPECT_EQ(parsed.bookmarks[0].url, "https://example.invalid/one");
  EXPECT_EQ(parsed.bookmarks[0].title, "One");
  EXPECT_EQ(parsed.skipped_invalid_scheme, 1u);
}

TEST(BoringBitbOAuthGuardTest, BitbFakePopupAndOAuthDeviceCode) {
  BitbSignal fake;
  fake.page_host = "untrusted-login.example.invalid";
  fake.has_floating_overlay = true;
  fake.has_titlebar = true;
  fake.has_window_controls = true;
  fake.has_fake_address_bar = true;
  fake.has_fake_https_lock = true;
  fake.has_signin_surface = true;
  fake.spoofed_url_text = MakeHttpsTestUrl("accounts.google.com", "/v3/signin");
  fake.fake_title_text = "Sign in - Google Accounts";
  const BitbVerdict bitb = AnalyzeBitbSignal(fake);
  EXPECT_TRUE(bitb.is_bitb);
  EXPECT_EQ(bitb.kind, BitbThreatKind::kFakeLoginPopup);
  EXPECT_EQ(bitb.spoofed_idp_host, "accounts.google.com");

  // Same-origin legitimate IdP is never flagged as BitB.
  BitbSignal legit = fake;
  legit.page_host = "accounts.google.com";
  EXPECT_FALSE(AnalyzeBitbSignal(legit).is_bitb);

  // Over-privileged OAuth consent with IP redirect triggers high-risk warning.
  const OAuthAnalysisVerdict consent = AnalyzeOAuthAuthorizationUrl(
      MakeHttpsTestUrl(
          "login.microsoftonline.com",
          "/common/oauth2/v2.0/authorize"
          "?scope=openid%20offline_access%20Mail.ReadWrite"
          "%20Files.ReadWrite.All"
          "&redirect_uri=http%3A%2F%2F198.51.100.42%2Fcb"));
  EXPECT_TRUE(consent.is_phishing);
  EXPECT_EQ(consent.kind, OAuthThreatKind::kOverPrivilegedConsent);
  EXPECT_TRUE(HasOAuthRiskFlag(consent, OAuthRiskFlag::kDangerousScopes));
  EXPECT_TRUE(HasOAuthRiskFlag(consent, OAuthRiskFlag::kIpRedirectUri));

  // Pre-filled device-code phishing lure is caught; direct docs link is safe.
  const OAuthAnalysisVerdict lure = AnalyzeOAuthAuthorizationUrl(
      MakeHttpsTestUrl("login.microsoftonline.com",
                       "/common/oauth2/deviceauth?otc=A1B2C3"));
  EXPECT_TRUE(lure.is_phishing);
  EXPECT_EQ(lure.kind, OAuthThreatKind::kDeviceCodePhishing);

  OAuthNavigationContext docs_ctx;
  docs_ctx.referrer_url =
      MakeHttpsTestUrl("github.com", "/Azure/azure-cli/blob/main/README");
  docs_ctx.previous_url = docs_ctx.referrer_url;
  const OAuthAnalysisVerdict docs_nav = AnalyzeOAuthAuthorizationUrl(
      MakeHttpsTestUrl("microsoft.com", "/devicelogin"), docs_ctx);
  EXPECT_FALSE(docs_nav.is_phishing);
}

TEST(BoringPermissionsAuditTest, RiskTiersStaleGpoAndOtrRefusal) {
  namespace bp = boring::permissions;

  const int64_t now = 1750000000;
  std::vector<bp::RawSitePermission> raw;

  bp::RawSitePermission stale_cam;
  stale_cam.primary_pattern = "https://example.invalid:443";
  stale_cam.secondary_pattern = "*";
  stale_cam.display_origin = "https://example.invalid";
  stale_cam.type = bp::PermissionType::kCamera;
  stale_cam.last_used_epoch_sec = now - 90 * bp::kSecondsPerDay;
  raw.push_back(stale_cam);

  bp::RawSitePermission gpo_mic;
  gpo_mic.primary_pattern = "https://example.invalid:8443";
  gpo_mic.secondary_pattern = "*";
  gpo_mic.display_origin = "https://example.invalid:8443";
  gpo_mic.type = bp::PermissionType::kMicrophone;
  gpo_mic.is_policy_managed = true;
  gpo_mic.is_user_modifiable = false;
  gpo_mic.last_used_epoch_sec = now - 120 * bp::kSecondsPerDay;
  raw.push_back(gpo_mic);

  const bp::PermissionsAuditReport regular =
      bp::BuildPermissionsAuditReport(raw, now, /*is_off_the_record=*/false);
  EXPECT_EQ(regular.total_grants, 2u);
  EXPECT_EQ(regular.high_risk_count, 2u);
  EXPECT_EQ(regular.stale_count, 2u);
  EXPECT_EQ(regular.revocable_stale_count, 1u);
  EXPECT_EQ(regular.policy_managed_count, 1u);

  // Bulk revoke targets the stale user grant and preserves the GPO grant.
  const bp::BulkRevokePlan plan =
      bp::PlanBulkRevoke(regular, bp::BulkRevokeMode::kStaleOnly);
  EXPECT_FALSE(plan.refused_off_the_record);
  ASSERT_EQ(plan.targets.size(), 1u);
  EXPECT_EQ(plan.targets[0].primary_pattern, stale_cam.primary_pattern);
  EXPECT_EQ(plan.skipped_policy_managed, 1u);

  // Off-The-Record audit is strictly read-only and refuses all revocations.
  const bp::PermissionsAuditReport otr =
      bp::BuildPermissionsAuditReport(raw, now, /*is_off_the_record=*/true);
  EXPECT_TRUE(otr.is_off_the_record);
  EXPECT_EQ(otr.revocable_stale_count, 0u);
  const bp::BulkRevokePlan otr_plan =
      bp::PlanBulkRevoke(otr, bp::BulkRevokeMode::kAllRevocable);
  EXPECT_TRUE(otr_plan.refused_off_the_record);
  EXPECT_TRUE(otr_plan.targets.empty());
}

TEST(BoringSearchBangsTest, CuratedExpansionValidationAndCustomStore) {
  // Doubled bang is never treated as a bang trigger.
  EXPECT_EQ(ParseBangInput("!!w quantum").kind, BangInputKind::kNone);

  const BangExpansionResult exp = ExpandBangInput("!w quantum & physics");
  EXPECT_TRUE(exp.ok);
  EXPECT_EQ(exp.bang.trigger, "w");
  EXPECT_NE(exp.expanded_url.find("https://"), std::string::npos);
  EXPECT_NE(exp.expanded_url.find("quantum%20%26%20physics"),
            std::string::npos);

  // Strict HTTPS-only validator blocks HTTP, loopback, and non-GUA IPv6.
  EXPECT_FALSE(ValidateBangTemplate("http://example.invalid/?q=%s").ok());
  EXPECT_FALSE(ValidateBangTemplate("https://127.0.0.1/?q=%s").ok());
  EXPECT_FALSE(ValidateBangTemplate("https://[2001::1]/?q=%s").ok());
  EXPECT_TRUE(
      ValidateBangTemplate("https://example.invalid/?q={searchTerms}").ok());

  CustomBangStore store;
  EXPECT_EQ(store.AddOrUpdate("docs", "My Docs",
                              "https://example.invalid/search?q=%s"),
            BangAddStatus::kOk);
  const std::string json = SerializeCustomBangs(store);
  const BangStoreParseResult reparsed = ParseCustomBangsJson(json);
  EXPECT_TRUE(reparsed.ok());
  EXPECT_EQ(reparsed.store, store);

  const BangExpansionResult custom_exp =
      ExpandBangInput("!docs omnibox", &reparsed.store);
  EXPECT_TRUE(custom_exp.ok);
  EXPECT_EQ(custom_exp.expanded_url, "https://example.invalid/search?q=omnibox");
}

TEST(BoringNotesAndWorkspaceExportTest, NotesOtrAndWorkspaceRoundTrip) {
  namespace bn = boring::notes;
  namespace bw = boring::workspaces;

  bn::NotesStore store(/*is_off_the_record=*/false);
  bn::NoteEntry note;
  note.scope = bn::NoteScope::kPage;
  note.url = "https://alice:secret@example.invalid/guide#top";
  note.title = "Guide Notes";
  note.body = "Remember to verify hashes.";
  const bn::NotesUpsertResult inserted = store.UpsertNote(note, 1766500000000);
  EXPECT_TRUE(inserted.ok());
  const std::vector<bn::NoteEntry> matched =
      store.FindNotesForUrl("https://example.invalid/guide");
  ASSERT_EQ(matched.size(), 1u);
  EXPECT_EQ(matched[0].url, "https://example.invalid/guide");

  const std::string serialized = bn::SerializeNotesStore(store);
  const bn::NotesParseResult reparsed = bn::ParseNotesJson(serialized);
  EXPECT_TRUE(reparsed.ok());
  EXPECT_EQ(reparsed.store.size(), 1u);

  bn::NotesStore otr_store(/*is_off_the_record=*/true);
  EXPECT_EQ(otr_store.UpsertNote(note, 1766500000000).status,
            bn::NotesStatus::kOffTheRecordRefused);

  bw::WorkspaceExportBundle bundle;
  bw::ExportedWorkspace ws;
  ws.id = "work";
  ws.name = "Work <script>";
  bw::ExportedTab tab;
  tab.url = "https://user:pw@example.invalid/docs";
  tab.title = "Docs";
  ws.tabs.push_back(tab);
  bundle.workspaces.push_back(ws);

  const std::string html = bw::ExportWorkspacesToHtml(bundle);
  EXPECT_EQ(html.find("<script>"), std::string::npos);
  const bw::WorkspaceImportResult imported = bw::ImportWorkspaceHtml(html);
  EXPECT_TRUE(imported.ok());
  ASSERT_EQ(imported.bundle.workspaces.size(), 1u);
  ASSERT_EQ(imported.bundle.workspaces[0].tabs.size(), 1u);
  EXPECT_EQ(imported.bundle.workspaces[0].tabs[0].url,
            "https://example.invalid/docs");
}

TEST(BoringLinkUnwrapperAndTroubleshooterTest, UnwrapAuditAndDiagnose) {
  namespace bp = boring::privacy;

  const bp::UnwrapResult amp = bp::UnwrapUrl(
      MakeHttpsTestUrl("www.google.com", "/amp/s/example.invalid/article"));
  EXPECT_TRUE(amp.modified);
  EXPECT_EQ(amp.unwrapped_url, "https://example.invalid/article");

  const bp::UnwrapResult blocked = bp::UnwrapUrl(
      MakeHttpsTestUrl("www.google.com", "/url?q=javascript:alert(1)"));
  EXPECT_FALSE(blocked.modified);

  PrivacyActivityLog log;
  EXPECT_FALSE(log.RecordEvent(PrivacyActivityKind::kDebounceUnwrapped,
                               "https://example.invalid/a?secret=1",
                               MakeHttpsTestUrl("tracker.example.invalid", "/x"),
                               /*is_otr=*/true, 1000));
  EXPECT_EQ(log.Size(), 0u);
  EXPECT_TRUE(log.RecordEvent(PrivacyActivityKind::kDebounceUnwrapped,
                              "https://example.invalid/a?secret=1",
                              MakeHttpsTestUrl("tracker.example.invalid", "/x"),
                              /*is_otr=*/false, 1000));
  EXPECT_EQ(log.GetSummaryForSite("example.invalid").debounce_unwrapped_count,
            1u);

  bp::SiteProtectionState state;
  state.site_host = "example.invalid";
  state.js_blocked = true;
  state.aggressive_mode = true;
  const bp::TroubleshootReport diag = bp::DiagnoseSiteBreakage(state);
  EXPECT_TRUE(diag.has_actionable_fix);
  ASSERT_FALSE(diag.suggestions.empty());
  EXPECT_EQ(diag.suggestions[0].action,
            bp::TroubleshootActionKind::kUnblockJavaScript);
}

TEST(BoringStorageFootprintTest, KeepLoginsInvariantAndPreResolvedPsl) {
  namespace bs = boring::storage;

  const int64_t now_ms = 1766500000000LL;
  std::vector<bs::RawSiteStorageEntry> storage = {
      {"myblog.blogspot.com", bs::StorageItemKind::kCache, 4u * 1024u * 1024u,
       now_ms},
      {"other.blogspot.com", bs::StorageItemKind::kIndexedDb,
       2u * 1024u * 1024u, now_ms},
  };
  std::vector<bs::RawCookieMeta> cookies = {
      {"myblog.blogspot.com", true, false, now_ms + 120 * bs::kMsPerDay,
       now_ms - bs::kMsPerDay},
  };
  const bs::StorageFootprintReport report = bs::BuildStorageFootprintReport(
      storage, cookies,
      bs::ScanBoringProfileStoreHealth("", /*is_off_the_record=*/false), now_ms,
      /*is_off_the_record=*/false, /*hosts_pre_resolved=*/true);
  ASSERT_EQ(report.sites.size(), 2u);
  EXPECT_EQ(report.sites[0].site, "myblog.blogspot.com");
  EXPECT_EQ(report.sites[1].site, "other.blogspot.com");

  const bs::CleanBloatPlan plan = bs::PlanCleanBloatKeepLogins(
      report, "myblog.blogspot.com", /*site_pre_resolved=*/true);
  EXPECT_TRUE(plan.ok);
  EXPECT_TRUE(plan.preserves_cookies);
  EXPECT_EQ(plan.remove_category_mask & bs::kCookies, 0u);
  EXPECT_FALSE(bs::PlanClearSiteCookies(report, " all ").ok);
}

TEST(BoringMediaDiagnosticsTest, CodecMatrixWebRtcAndGpuRestartCooldown) {
  namespace bm = boring::media;

  bm::MediaDiagnosticsInput input;
  input.gpu_data_available = true;
  input.hardware_acceleration_active = true;
  input.decode_profiles = {
      {bm::MediaCodecFamily::kAv1, 3840, 2160, false, false},
      {bm::MediaCodecFamily::kH264, 1920, 1080, false, false},
  };
  input.encode_profiles = {
      {bm::MediaCodecFamily::kH264, 1920, 1080, false, false},
  };
  input.capture_devices_enumerated = true;
  input.audio_input_count = 1u;
  input.video_input_count = 1u;
  input.webrtc_ip_handling_policy =
      std::string(bm::kWebRtcPolicyDisableNonProxiedUdp);

  const bm::MediaDiagnosticsReport report = bm::ClassifyMediaDiagnostics(input);
  const bm::CodecSupportEntry* av1 =
      report.codecs.FindCodec(bm::MediaCodecFamily::kAv1);
  ASSERT_NE(av1, nullptr);
  EXPECT_TRUE(av1->hw_decode);
  EXPECT_EQ(av1->max_decode_tier, bm::ResolutionTier::k4K);
  EXPECT_TRUE(report.webrtc.strict_udp_warning);
  EXPECT_EQ(report.webrtc.readiness, bm::WebRtcCallReadiness::kRestrictedUdpPolicy);

  bm::GpuRecoveryController recovery;
  EXPECT_TRUE(recovery.RequestGpuRestart(10000).allowed);
  EXPECT_FALSE(recovery.RequestGpuRestart(15000).allowed);
  EXPECT_TRUE(recovery.RequestGpuRestart(20000).allowed);
}

TEST(BoringBookmarkHygieneTest, CleanDedupAndUndoRoundTrip) {
  EXPECT_EQ(CleanBookmarkTrackingParams(
                "https://example.invalid/post?id=7&utm_source=news#sec"),
            "https://example.invalid/post?id=7#sec");
  EXPECT_EQ(CleanBookmarkTrackingParams("javascript:alert('utm_source=1')"),
            "javascript:alert('utm_source=1')");
  EXPECT_TRUE(IsInsecurePublicHttpUrl("http://example.invalid/"));
  EXPECT_FALSE(IsInsecurePublicHttpUrl("http://127.0.0.1:8080/"));

  std::vector<BookmarkNodeSnapshot> tree;
  BookmarkNodeSnapshot bar;
  bar.id = 1;
  bar.is_folder = true;
  bar.is_permanent_root = true;
  bar.is_bookmark_bar = true;
  bar.title = "Bookmarks bar";
  tree.push_back(bar);

  BookmarkNodeSnapshot a;
  a.id = 10;
  a.parent_id = 1;
  a.title = "Article";
  a.url = "https://example.invalid/a?utm_medium=social";
  a.date_added_ms = 100;
  tree.push_back(a);

  BookmarkNodeSnapshot b;
  b.id = 11;
  b.parent_id = 1;
  b.title = "Article copy";
  b.url = "https://example.invalid/a";
  b.date_added_ms = 200;
  tree.push_back(b);

  BookmarkHygieneOptions opts;
  const BookmarkHygienePlan plan = BuildBookmarkHygienePlan(tree, opts);
  EXPECT_EQ(plan.error, HygienePlanError::kOk);
  EXPECT_EQ(plan.urls_to_clean.size(), 1u);
  EXPECT_EQ(plan.duplicates_to_remove.size(), 1u);

  const BookmarkHygieneUndoRecord undo = BuildUndoRecordFromPlan(plan, 500);
  const std::string json = SerializeBookmarkHygieneUndo(undo);
  EXPECT_TRUE(ParseBookmarkHygieneUndoJson(json).ok());

  opts.is_off_the_record = true;
  EXPECT_EQ(BuildBookmarkHygienePlan(tree, opts).error,
            HygienePlanError::kOffTheRecordRejected);
}

TEST(BoringNamedSessionsTest, SanitizeSerializeAndOtrRefusal) {
  namespace sg = boring::session_guard;

  sg::SessionSnapshot raw;
  sg::SessionWindow win;
  win.window_id = 1;
  win.tabs.push_back({"https://user:pw@example.invalid/work", "Work", false, "",
                      "", "", 10});
  raw.windows.push_back(win);
  sg::SessionWindow otr;
  otr.window_id = 2;
  otr.is_incognito = true;
  otr.tabs.push_back(
      {"https://example.invalid/secret", "Secret", false, "", "", "", 11});
  raw.windows.push_back(otr);

  sg::NamedSessionsStore store("", /*is_off_the_record=*/false);
  const sg::NamedSessionMutationResult saved =
      store.SaveSession("Morning Research", raw, 1766500000000,
                        /*persist_to_disk=*/false);
  ASSERT_TRUE(saved.ok());
  ASSERT_TRUE(saved.session.has_value());
  EXPECT_EQ(saved.session->WindowCount(), 1u);
  EXPECT_EQ(saved.session->TabCount(), 1u);

  const std::string json = sg::SerializeNamedSessions(store.ListSessions());
  const sg::NamedSessionsParseResult parsed = sg::ParseNamedSessionsJson(json);
  EXPECT_TRUE(parsed.ok());
  EXPECT_EQ(parsed.sessions.size(), 1u);

  sg::NamedSessionsStore otr_store("", /*is_off_the_record=*/true);
  EXPECT_EQ(otr_store
                .SaveSession("Private", raw, 1766500000000,
                             /*persist_to_disk=*/false)
                .status,
            sg::NamedSessionsStatus::kOffTheRecordRefused);
}

TEST(BoringArticleArchiverTest, SanitizeMarkdownAndOfflineHtmlCsp) {
  namespace br = boring::reader;

  br::ArticlePayload payload;
  payload.title = "Release Notes";
  payload.source_url = "https://user:pw@example.invalid/news?utm_source=x";
  payload.html =
      "<article><h1>Hello</h1><p>Body <a href=\"javascript:alert(1)\">bad</a>"
      "</p><script>evil()</script></article>";

  const br::ArchiveOutput md = br::ArchiveToMarkdown(payload);
  EXPECT_TRUE(md.ok);
  EXPECT_EQ(md.clean_source_url, "https://example.invalid/news");
  EXPECT_EQ(md.content.find("javascript:"), std::string::npos);

  const br::ArchiveOutput html = br::ArchiveToOfflineHtml(payload);
  EXPECT_TRUE(html.ok);
  EXPECT_NE(html.content.find(br::kOfflineHtmlCspContent), std::string::npos);
  EXPECT_EQ(html.content.find("<script"), std::string::npos);
  EXPECT_NE(br::SanitizeArchiveFilename("CON.txt", ".md"), "CON.md");
}

TEST(BoringWalletSeedGuardTest, DetectsSeedGridAndExemptsOfficialHosts) {
  EXPECT_EQ(SanitizeWalletHost(
                "https://user:pw@MetaMask-Verify.Example.Invalid:8443/path?a=1"),
            "metamask-verify.example.invalid");
  EXPECT_TRUE(IsOfficialOrExemptWalletHost("docs.metamask.io"));
  EXPECT_FALSE(IsOfficialOrExemptWalletHost("metamask-verify.example.invalid"));

  WalletSeedSignal sig;
  sig.page_host = "metamask-verify.example.invalid";
  sig.page_registrable_domain = "example.invalid";
  sig.seed_word_input_count = 12;
  sig.total_grid_text_inputs = 12;
  sig.has_word_count_selector = true;
  sig.title = "MetaMask Restore Wallet";
  sig.primary_heading = "Enter 12-word Secret Recovery Phrase";
  sig.cta_text = "Confirm Secret Recovery Phrase";

  const WalletSeedVerdict verdict = AnalyzeWalletSeedSignal(sig);
  EXPECT_TRUE(verdict.is_phishing);
  EXPECT_EQ(verdict.kind, WalletThreatKind::kSeedPhraseGrid);
  EXPECT_TRUE(HasWalletRiskFlag(verdict, WalletRiskFlag::kSeedWordInputGrid));
  EXPECT_EQ(verdict.impersonated_wallet, "MetaMask");

  sig.page_host = "docs.metamask.io";
  sig.page_registrable_domain = "metamask.io";
  const WalletSeedVerdict official = AnalyzeWalletSeedSignal(sig);
  EXPECT_FALSE(official.is_phishing);
  EXPECT_EQ(official.kind, WalletThreatKind::kNone);
}

TEST(BoringClickFixV2Test, PageStepGuardAndShellCommandDeobfuscation) {
  namespace bg = boring::guards;

  const bg::ClickFixPageResult run_res = bg::ClassifyClickFixPage(
      "Verify you are human: 1. Press Win+R 2. Press Ctrl+V 3. Press Enter",
      "Human Verification");
  EXPECT_TRUE(run_res.is_clickfix);
  EXPECT_EQ(run_res.kind, bg::ClickFixPageKind::kClickFixRunDialog);

  const bg::ClickFixPageResult filefix_res = bg::ClassifyClickFixPage(
      "Document Check: Open File Explorer address bar (Ctrl+L), press Ctrl+V, "
      "and press Enter to verify.",
      "Human Verification");
  EXPECT_TRUE(filefix_res.is_clickfix);
  EXPECT_EQ(filefix_res.kind, bg::ClickFixPageKind::kFileFixExplorerBar);

  const bg::ClickFixPageResult benign_res = bg::ClassifyClickFixPage(
      "Keyboard shortcuts in Windows: Win+R opens Run, Ctrl+C copies, "
      "Ctrl+V pastes, Ctrl+Z undoes, Alt+Tab switches windows.",
      "Windows Keyboard Shortcuts Reference");
  EXPECT_FALSE(benign_res.is_clickfix);

  const std::string obf = "p\xE2\x80\x8B''owershell -enc SQBFAFgA";
  const std::string clean = bg::DeobfuscateShellCommand(obf);
  EXPECT_EQ(clean.find("\xE2\x80\x8B"), std::string::npos);
  EXPECT_TRUE(bg::LooksLikeShellCommand(obf));
  EXPECT_TRUE(
      bg::LooksLikeShellCommand("\\\\evil.example@SSL\\DavWWWRoot\\verify.cmd"));
  EXPECT_TRUE(bg::LooksLikeShellCommand(
      "ms-msdt:/id PCWDiagnostic /skip force /param \"IT_RebrowseForFile=x\""));
  EXPECT_FALSE(bg::LooksLikeShellCommand("git status && pytest -n auto"));
}

TEST(BoringProfileBackupWave24Test, TenStoreAllowlistAndLegacyReaderAlias) {
  namespace fc = boring::folder_copy;

  EXPECT_TRUE(fc::IsAllowedBackupLocalFilename("Boring Notes"));
  EXPECT_TRUE(fc::IsAllowedBackupLocalFilename("Boring Search Bangs"));
  EXPECT_TRUE(fc::IsAllowedBackupLocalFilename("boring_named_sessions.json"));
  EXPECT_TRUE(fc::IsAllowedBackupLocalFilename("Boring Reader Prefs"));
  EXPECT_TRUE(fc::IsAllowedBackupLocalFilename("boring_reader_prefs.json"));
  EXPECT_FALSE(fc::IsAllowedBackupLocalFilename("../Boring Notes"));
  EXPECT_FALSE(fc::IsAllowedBackupLocalFilename("Cookies"));
  EXPECT_EQ(fc::ResolveBackupRestoreFilename("boring_reader_prefs.json"),
            "Boring Reader Prefs");
  EXPECT_EQ(fc::ResolveBackupRestoreFilename("Boring Notes"), "Boring Notes");
}

TEST(BoringFingerprintAuditTest, EvaluatesTenSurfacesHonestAudioOtrAndJson) {
  namespace bp = boring::privacy;

  EXPECT_EQ(bp::SanitizeAuditHost(
                "https://alice:secret@Shop.Example.Invalid:8443/pay?sid=1#top"),
            "shop.example.invalid");
  EXPECT_TRUE(bp::SanitizeAuditHost("javascript:alert(1)").empty());

  bp::AuditPostureInput posture;
  posture.site_host = "https://user:pw@shop.example.invalid/order?tok=SECRET";
  posture.fingerprint_shield_global_enabled = true;
  posture.webrtc_policy = "disable_non_proxied_udp";
  posture.referer_trimming_enabled = true;
  posture.lna_blocking_enabled = true;
  posture.bounce_protection_enabled = true;
  posture.pending_bounce_count = 3u;
  posture.doh_mode = "secure";
  posture.doh_provider_id = "quad9";
  posture.doh_filters_threats = true;

  const bp::AuditReport rep = bp::EvaluateFingerprintAudit(posture);
  EXPECT_EQ(rep.surfaces.size(), bp::kAuditSurfaceCount);
  EXPECT_EQ(rep.site_host, "shop.example.invalid");
  EXPECT_EQ(rep.protected_count, 9u);
  EXPECT_EQ(rep.caution_count, 1u);
  EXPECT_EQ(rep.exposed_count, 0u);
  EXPECT_EQ(rep.overall_score, 96u);

  const std::string json = bp::FormatAuditReportJson(rep);
  EXPECT_EQ(json.find("SECRET"), std::string::npos);
  EXPECT_EQ(json.find("user:pw"), std::string::npos);

  posture.is_otr = true;
  posture.js_blocked_for_site = true;
  const bp::AuditReport otr_rep = bp::EvaluateFingerprintAudit(posture);
  EXPECT_TRUE(otr_rep.is_otr);
  EXPECT_EQ(otr_rep.pending_bounce_count, 0u);
  EXPECT_EQ(otr_rep.overall_score, 100u);
}

TEST(BoringPanicLockdownTest, OrderedPlanOtrGpoGuardsAndZeroPiiAudit) {
  namespace cp = boring::command_palette;

  cp::PanicLockdownPosture posture;
  posture.is_otr = false;
  posture.open_tab_count = 4u;
  posture.audible_tab_count = 2u;
  posture.fullscreen_active = true;
  posture.harden_unlocked_prefs = true;
  posture.gpo_locked_flags = cp::kGpoLockStopTakeovers;

  const cp::PanicLockdownPlan plan = cp::PlanPanicLockdown(posture);
  std::string inv_err;
  EXPECT_TRUE(plan.CheckInvariants(&inv_err)) << inv_err;
  EXPECT_TRUE(plan.drop_fullscreen);
  EXPECT_TRUE(plan.mute_audio_tabs);
  EXPECT_TRUE(plan.clear_clipboard);
  EXPECT_TRUE(plan.trigger_forget_session);
  EXPECT_NE(plan.skipped_gpo_pref_mask & cp::kGpoLockStopTakeovers, 0u);

  posture.is_otr = true;
  const cp::PanicLockdownPlan otr_plan = cp::PlanPanicLockdown(posture);
  EXPECT_TRUE(otr_plan.CheckInvariants(&inv_err)) << inv_err;
  EXPECT_FALSE(otr_plan.mutate_persistent_prefs);

  cp::FamilySafetyAuditInput audit;
  audit.is_otr = false;
  audit.generated_at_utc_sec = 1766500000;
  audit.stop_takeovers = {true, true};
  audit.warn_scam_tricks = {true, false};
  audit.safety_event_counts.push_back(
      {MakeHttpsTestUrl("secret.example.invalid", "/phish?token=1"), 2u});

  const std::string md = cp::FormatFamilySafetyAuditMarkdown(audit);
  const std::string json = cp::FormatFamilySafetyAuditJson(audit);
  EXPECT_FALSE(cp::ContainsDisallowedAuditPii(md));
  EXPECT_FALSE(cp::ContainsDisallowedAuditPii(json));
  EXPECT_EQ(md.find("secret.example.invalid"), std::string::npos);
  EXPECT_EQ(json.find("secret.example.invalid"), std::string::npos);
}

}  // namespace
}  // namespace boring
