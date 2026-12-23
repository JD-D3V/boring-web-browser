// Copyright 2026 boring. BSD style license.

#include <string>

#include "build/build_config.h"
#include "components/boring/accessibility/a11y_prefs.h"
#include "components/boring/command_palette/command_palette_model.h"
#include "components/boring/downloads/download_hygiene.h"
#include "components/boring/password_hygiene/password_strength.h"
#include "components/boring/reader/reader_prefs.h"
#include "components/boring/session_guard/session_snapshot.h"
#include "components/boring/webstore/webstore_integrity.h"
#include "testing/gtest/include/gtest/gtest.h"

#if BUILDFLAG(IS_WIN)
#include "components/boring/update/delta_patch.h"
#include "components/boring/update/update_policy.h"
#endif

namespace boring {
namespace {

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

}  // namespace
}  // namespace boring
