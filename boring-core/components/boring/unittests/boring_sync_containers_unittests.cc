// Copyright 2026 boring. BSD style license.

#include <string>
#include <vector>

#include "components/boring/containers/container_model.h"
#include "components/boring/containers/container_proxy.h"
#include "components/boring/containers/container_store.h"
#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"
#include "components/boring/media/media_hub_model.h"
#include "components/boring/workspaces/workspace_model.h"
#include "components/boring/workspaces/workspace_store.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace boring {
namespace {

TEST(BoringFolderSyncCryptoTest, AllKdfAndAeadCombinationsRoundTripAndTamper) {
  namespace fc = boring::folder_copy;

  const std::string payload =
      R"({"schema_version":1,"origin_device_id":"dev-a","snapshot_revision":1,"updated_at_ms":1000,"device_revisions":{"dev-a":1},"bookmarks":[],"settings":[],"custom_rules":[]})";
  const std::string pass = "correct horse battery staple";
  const std::string aad = "boring-folder-sync-vault-v1";

  const std::vector<fc::EncryptOptions> matrix = {
      {fc::KdfAlgorithm::kPbkdf2HmacSha256, fc::AeadAlgorithm::kAes256Gcm, 1000,
       10, 8, 1},
      {fc::KdfAlgorithm::kPbkdf2HmacSha256,
       fc::AeadAlgorithm::kChaCha20Poly1305, 1000, 10, 8, 1},
      {fc::KdfAlgorithm::kScrypt, fc::AeadAlgorithm::kAes256Gcm, 1000, 10, 8,
       1},
      {fc::KdfAlgorithm::kScrypt, fc::AeadAlgorithm::kChaCha20Poly1305, 1000,
       10, 8, 1},
  };

  for (const fc::EncryptOptions& opts : matrix) {
    const fc::EncryptResult enc =
        fc::EncryptSnapshot(payload, pass, opts, aad);
    ASSERT_TRUE(enc.ok());
    EXPECT_EQ(enc.envelope.size(),
              fc::kEnvelopeHeaderSize + payload.size() + fc::kEnvelopeTagSize);

    const fc::DecryptResult dec =
        fc::DecryptSnapshot(enc.envelope, pass, aad);
    ASSERT_TRUE(dec.ok());
    EXPECT_EQ(dec.plaintext, payload);
    EXPECT_EQ(dec.header.kdf, opts.kdf);
    EXPECT_EQ(dec.header.cipher, opts.cipher);

    const fc::DecryptResult wrong_pass =
        fc::DecryptSnapshot(enc.envelope, "wrong-pass", aad);
    EXPECT_EQ(wrong_pass.error, fc::CryptoError::kAuthFailed);
    EXPECT_TRUE(wrong_pass.plaintext.empty());

    const fc::DecryptResult wrong_aad =
        fc::DecryptSnapshot(enc.envelope, pass, "other-aad");
    EXPECT_EQ(wrong_aad.error, fc::CryptoError::kAuthFailed);

    std::vector<uint8_t> tampered = enc.envelope;
    tampered.back() ^= 0x01;
    const fc::DecryptResult bad_tag = fc::DecryptSnapshot(tampered, pass, aad);
    EXPECT_EQ(bad_tag.error, fc::CryptoError::kAuthFailed);
  }

  // Scrypt memory cap (> 64 MiB: log2N=18, r=8, p=1 => 256 MiB) must fail.
  fc::EncryptOptions huge_scrypt;
  huge_scrypt.kdf = fc::KdfAlgorithm::kScrypt;
  huge_scrypt.scrypt_log2_n = 18;
  huge_scrypt.scrypt_r = 8;
  huge_scrypt.scrypt_p = 1;
  const fc::EncryptResult huge_res =
      fc::EncryptSnapshot("x", pass, huge_scrypt, aad);
  EXPECT_FALSE(huge_res.ok());
}

TEST(BoringFolderSyncMergeTest, CrdtCommutativityDeviceTabsAndWipeGuard) {
  namespace fc = boring::folder_copy;

  fc::SyncSnapshot a;
  const fc::ItemRevision ra = fc::NextRevision(&a, "dev-a", 1000);
  a.bookmarks["b1"] = {
      "b1", "https://example.invalid/a", "Site A", "bar", 0, false, ra};
  fc::DeviceTabSet tabs_a;
  tabs_a.device_id = "dev-a";
  tabs_a.device_label = "Laptop";
  tabs_a.updated_at_ms = 1000;
  tabs_a.rev = ra;
  tabs_a.tabs.push_back(
      {"https://example.invalid/tab-a", "Tab A", true, "work", "Work", false});
  a.device_tabs["dev-a"] = tabs_a;

  fc::SyncSnapshot b;
  const fc::ItemRevision rb = fc::NextRevision(&b, "dev-b", 2000);
  b.bookmarks["b2"] = {
      "b2", "https://example.invalid/b", "Site B", "other", 1, false, rb};

  fc::MergeOptions no_guard;
  no_guard.enable_wipe_guard = false;
  const fc::MergeResult ab = fc::MergeSnapshots(a, b, no_guard);
  const fc::MergeResult ba = fc::MergeSnapshots(b, a, no_guard);
  ASSERT_TRUE(ab.ok());
  ASSERT_TRUE(ba.ok());
  EXPECT_EQ(ab.merged, ba.merged);
  EXPECT_EQ(fc::CountLiveBookmarks(ab.merged), 2u);
  EXPECT_EQ(fc::CountLiveDeviceTabSets(ab.merged), 1u);

  // Round-trip JSON serialization including device_tabs.
  const std::string json = fc::SerializeSnapshot(ab.merged);
  const fc::ParseResult parsed = fc::ParseSnapshot(json);
  ASSERT_TRUE(parsed.ok());
  EXPECT_EQ(parsed.snapshot, ab.merged);

  // OTR tabs and non-HTTP(S) URLs are stripped by SanitizeSyncOpenTab.
  fc::SyncOpenTab otr;
  otr.url = "https://example.invalid/secret";
  otr.off_the_record = true;
  EXPECT_FALSE(fc::SanitizeSyncOpenTab(otr).has_value());
  EXPECT_FALSE(fc::SanitizeSyncedTabUrl("chrome://settings").has_value());
}

TEST(BoringContainersTest, RulesPrecedenceSafeDeletionAndStoreRoundTrip) {
  namespace ct = boring::containers;

  ct::ContainerModel model = ct::ContainerModel::CreateWithDefaultPresets(1000);
  std::string err;
  EXPECT_TRUE(model.CheckInvariants(&err)) << err;

  const ct::CreateContainerResult created =
      model.CreateContainer("Finance", "briefcase", "emerald", 1001);
  ASSERT_TRUE(created.ok());
  EXPECT_EQ(model.SetSiteRule("bank.example.invalid", created.container_id,
                              /*include_subdomains=*/true, 1002),
            ct::ContainerStatus::kOk);

  const ct::SiteMatchResult sub_match =
      model.MatchSiteRule("login.bank.example.invalid");
  EXPECT_TRUE(sub_match.matched_rule);
  EXPECT_EQ(sub_match.container_id, created.container_id);
  EXPECT_FALSE(model.MatchSiteRule("notbank.example.invalid").matched_rule);

  const std::string json = ct::SerializeContainerState(model);
  const ct::StoreParseResult parsed = ct::ParseContainerState(json);
  EXPECT_TRUE(parsed.ok());
  EXPECT_EQ(parsed.model, model);

  EXPECT_EQ(model.DeleteContainer(ct::kDefaultContainerId).status,
            ct::ContainerStatus::kCannotDeleteDefault);
  const ct::DeleteContainerResult del =
      model.DeleteContainer(created.container_id);
  EXPECT_TRUE(del.ok());
  EXPECT_EQ(del.rules_removed, 1u);
  EXPECT_TRUE(model.CheckInvariants(&err)) << err;
}

TEST(BoringContainersTest, ProxyValidationPartitionHashAndSchemaV1V2) {
  namespace ct = boring::containers;

  const ct::ProxyParseResult socks =
      ct::ParseContainerProxySpec("socks5://[::1]:1080", "localhost, .local");
  ASSERT_TRUE(socks.ok());
  EXPECT_EQ(ct::FormatChromiumProxyRules(socks.config), "socks5://[::1]:1080");
  EXPECT_EQ(ct::FormatBypassRules(socks.config), "localhost;.local");
  EXPECT_EQ(ct::FormatShortBadgeLabel(socks.config), "SOCKS5 :1080");

  EXPECT_EQ(
      ct::ParseContainerProxySpec("socks5://user:pass@127.0.0.1:1080").error,
      ct::ProxyValidationError::kCredentialsForbidden);
  EXPECT_EQ(
      ct::ParseContainerProxySpec("http://127.0.0.1:8080/proxy.pac").error,
      ct::ProxyValidationError::kPacUrlForbidden);
  EXPECT_FALSE(ct::ParseContainerProxySpec("socks5://127.0.0.1:0").ok());

  const std::string hex = ct::ComputeContainerPartitionPathHex("work");
  ASSERT_EQ(hex.size(), ct::kContainerPartitionHashHexLength);
  EXPECT_EQ(ct::ExtractContainerHashFromRelativePartitionPath(
                "Storage/ext/boring_container/" + hex),
            hex);
  EXPECT_EQ(ct::ExtractContainerHashFromRelativePartitionPath(
                "Storage\\ext\\boring_container\\" + hex),
            hex);
  EXPECT_FALSE(ct::ExtractContainerHashFromRelativePartitionPath(
                   "../Storage/ext/boring_container/" + hex)
                   .has_value());

  ct::ContainerModel model = ct::ContainerModel::CreateWithDefaultPresets(2000);
  EXPECT_EQ(model.SetContainerProxy("default", socks.config, 2001),
            ct::ContainerStatus::kInvalidProxy);
  EXPECT_EQ(model.SetContainerProxy("work", socks.config, 2002),
            ct::ContainerStatus::kOk);
  const std::string json = ct::SerializeContainerState(model);
  EXPECT_NE(json.find("\"schema_version\":2"), std::string::npos);
  const ct::StoreParseResult parsed = ct::ParseContainerState(json);
  EXPECT_TRUE(parsed.ok());
  EXPECT_EQ(parsed.model, model);
}

TEST(BoringWorkspacesTest, SwitchingMruSafeDeletionAndStoreRoundTrip) {
  namespace ws = boring::workspaces;

  ws::WorkspaceModel model =
      ws::WorkspaceModel::CreateWithStarterWorkspaces(1000);
  std::string err;
  EXPECT_TRUE(model.CheckInvariants(&err)) << err;

  const ws::CreateWorkspaceResult created =
      model.CreateWorkspace("Reading", "book", "amber", 1010);
  ASSERT_TRUE(created.ok());

  EXPECT_EQ(model.AddTab(created.workspace_id,
                         {101, "https://example.invalid/article", "Article", "",
                          false}),
            ws::WorkspaceStatus::kOk);
  EXPECT_EQ(model.SwitchToWorkspace(created.workspace_id, 1020),
            ws::WorkspaceStatus::kOk);
  EXPECT_EQ(model.active_workspace_id(), created.workspace_id);
  EXPECT_EQ(model.SwitchToPreviousWorkspace(1030), ws::WorkspaceStatus::kOk);
  EXPECT_EQ(model.active_workspace_id(), ws::kDefaultWorkspaceId);

  const std::string json = ws::SerializeWorkspaceState(model);
  const ws::StoreParseResult parsed = ws::ParseWorkspaceState(json);
  EXPECT_TRUE(parsed.ok());
  EXPECT_EQ(parsed.model, model);

  const ws::DeleteWorkspaceResult del = model.DeleteWorkspace(
      created.workspace_id, ws::DeleteTabPolicy::kMoveToDefault, "", 1040);
  EXPECT_TRUE(del.ok());
  EXPECT_EQ(del.tabs_moved, 1u);
  EXPECT_EQ(model.OwnerWorkspaceOfTab(101), ws::kDefaultWorkspaceId);
  EXPECT_TRUE(model.CheckInvariants(&err)) << err;
}

TEST(BoringMediaHubModelTest, MuteAllAutoplayPrecedenceAndRoundTrip) {
  namespace md = boring::media;

  md::MediaHubModel model;
  md::MediaTabSession tab1;
  tab1.tab_id = 1;
  tab1.playback_state = md::PlaybackState::kPlaying;
  tab1.audible = true;
  tab1.host = "video.example.invalid";
  EXPECT_EQ(model.UpsertMediaTab(tab1), md::MediaHubStatus::kOk);

  const md::MuteActionResult muted = model.MuteAll();
  EXPECT_TRUE(muted.ok());
  EXPECT_EQ(muted.affected_tabs, 1u);
  ASSERT_NE(model.FindMediaTab(1), nullptr);
  EXPECT_TRUE(model.FindMediaTab(1)->muted);

  const md::MuteActionResult restored = model.RestorePreviousMuteState();
  EXPECT_TRUE(restored.ok());
  EXPECT_FALSE(model.FindMediaTab(1)->muted);

  EXPECT_EQ(model.SetSiteAutoplayPolicy("example.invalid",
                                        md::AutoplayPolicy::kMuteAutoplay),
            md::MediaHubStatus::kOk);
  EXPECT_EQ(model.SetSiteAutoplayPolicy("video.example.invalid",
                                        md::AutoplayPolicy::kBlockAutoplay),
            md::MediaHubStatus::kOk);
  EXPECT_EQ(model.ResolveAutoplayPolicy("video.example.invalid"),
            md::AutoplayPolicy::kBlockAutoplay);
  EXPECT_EQ(model.ResolveAutoplayPolicy("music.example.invalid"),
            md::AutoplayPolicy::kMuteAutoplay);

  const std::string json = md::SerializeMediaHubState(model);
  const md::MediaHubParseResult parsed = md::ParseMediaHubState(json);
  EXPECT_TRUE(parsed.ok());
  EXPECT_TRUE(parsed.model.PersistentSettingsEqual(model));
}

}  // namespace
}  // namespace boring
