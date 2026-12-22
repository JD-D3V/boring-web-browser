// Standalone C++20 probe exercising the real production encrypted folder sync
// crypto envelope (folder_sync_crypto.cc) and CRDT merge engine
// (folder_sync_merge.cc). See test_folder_sync.py.

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/folder_sync_merge.h"

namespace fc = boring::folder_copy;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::vector<uint8_t> FromHex(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::vector<uint8_t> out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::string FromHexStr(std::string_view hex) {
  const auto bytes = FromHex(hex);
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string ToHex(std::span<const uint8_t> bytes) {
  if (bytes.empty()) {
    return "-";
  }
  std::string out;
  out.reserve(bytes.size() * 2);
  char buf[3];
  for (uint8_t b : bytes) {
    std::snprintf(buf, sizeof(buf), "%02x", static_cast<unsigned>(b));
    out.append(buf, 2);
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  return ToHex(
      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()),
                               s.size()));
}

const char* CryptoErrName(fc::CryptoError err) {
  switch (err) {
    case fc::CryptoError::kOk:
      return "ok";
    case fc::CryptoError::kEmptyPassphrase:
      return "empty_passphrase";
    case fc::CryptoError::kPassphraseTooLong:
      return "passphrase_too_long";
    case fc::CryptoError::kPlaintextTooLarge:
      return "plaintext_too_large";
    case fc::CryptoError::kInvalidParameters:
      return "invalid_parameters";
    case fc::CryptoError::kTruncated:
      return "truncated";
    case fc::CryptoError::kTooLarge:
      return "too_large";
    case fc::CryptoError::kInvalidMagic:
      return "invalid_magic";
    case fc::CryptoError::kUnsupportedVersion:
      return "unsupported_version";
    case fc::CryptoError::kUnsupportedAlgorithm:
      return "unsupported_algorithm";
    case fc::CryptoError::kInvalidHeader:
      return "invalid_header";
    case fc::CryptoError::kAuthFailed:
      return "auth_failed";
    case fc::CryptoError::kRandomFailed:
      return "random_failed";
    case fc::CryptoError::kKdfFailed:
      return "kdf_failed";
    case fc::CryptoError::kCipherFailed:
      return "cipher_failed";
    case fc::CryptoError::kIoFailed:
      return "io_failed";
  }
  return "unknown";
}

const char* MergeStatusName(fc::MergeStatus s) {
  switch (s) {
    case fc::MergeStatus::kOk:
      return "ok";
    case fc::MergeStatus::kBlockedAccidentalWipe:
      return "blocked_accidental_wipe";
  }
  return "unknown";
}

const char* ParseStatusName(fc::ParseStatus s) {
  switch (s) {
    case fc::ParseStatus::kOk:
      return "ok";
    case fc::ParseStatus::kEmpty:
      return "empty";
    case fc::ParseStatus::kTooLarge:
      return "too_large";
    case fc::ParseStatus::kTruncated:
      return "truncated";
    case fc::ParseStatus::kCorrupt:
      return "corrupt";
    case fc::ParseStatus::kUnsupportedVersion:
      return "unsupported_version";
  }
  return "unknown";
}

const char* RecoveryStatusName(fc::RecoveryStatus s) {
  switch (s) {
    case fc::RecoveryStatus::kClean:
      return "clean";
    case fc::RecoveryStatus::kRecoveredPartial:
      return "recovered_partial";
    case fc::RecoveryStatus::kFallbackToLocal:
      return "fallback_to_local";
  }
  return "unknown";
}

std::string RunSelfTest() {
  // Exercise NextRevision, validation helpers, and algebraic CRDT laws.
  if (!fc::IsAllowedSyncBookmarkUrl("https://example.org/path") ||
      !fc::IsAllowedSyncBookmarkUrl("http://example.com") ||
      fc::IsAllowedSyncBookmarkUrl("javascript:alert(1)") ||
      fc::IsAllowedSyncBookmarkUrl("chrome://settings") ||
      fc::IsAllowedSyncBookmarkUrl("file:///c:/windows/win.ini") ||
      fc::IsAllowedSyncBookmarkUrl("https://")) {
    return "FAIL url_validation";
  }
  if (!fc::IsBlockedSensitiveSettingKey("boring.user.password") ||
      !fc::IsBlockedSensitiveSettingKey("auth_token") ||
      !fc::IsBlockedSensitiveSettingKey("session_cookies") ||
      !fc::IsBlockedSensitiveSettingKey("ai.api_key") ||
      fc::IsBlockedSensitiveSettingKey("boring.protection.stop_takeovers")) {
    return "FAIL sensitive_key_validation";
  }

  fc::SyncSnapshot a;
  fc::SyncSnapshot b;
  fc::SyncSnapshot c;
  auto ra1 = fc::NextRevision(&a, "dev-a", 1000);
  auto ra2 = fc::NextRevision(&a, "dev-a", 1005);
  if (ra1.counter != 1 || ra2.counter != 2 || a.snapshot_revision != 2) {
    return "FAIL next_revision";
  }
  a.bookmarks["b1"] = {"b1", "https://a.example/", "A", "bar", 0, false, ra1};
  a.settings["s1"] = {"s1", "true", false, ra2};

  auto rb1 = fc::NextRevision(&b, "dev-b", 1000);
  auto rb2 = fc::NextRevision(&b, "dev-b", 1010);
  b.bookmarks["b1"] = {"b1", "https://b.example/", "B", "bar", 0, false, rb1};
  b.custom_rules["r1"] = {"r1", "||ads.example^", false, rb2};

  auto rc1 = fc::NextRevision(&c, "dev-c", 1002);
  c.bookmarks["b1"] = {"b1", "", "", "", 0, true, rc1};
  c.settings["s1"] = {"s1", "false", false, rc1};

  fc::MergeOptions no_guard;
  no_guard.enable_wipe_guard = false;

  // Commutativity: A + B == B + A.
  const auto ab = fc::MergeSnapshots(a, b, no_guard).merged;
  const auto ba = fc::MergeSnapshots(b, a, no_guard).merged;
  if (!(ab == ba)) {
    return "FAIL commutativity";
  }
  // Associativity: (A + B) + C == A + (B + C).
  const auto ab_c = fc::MergeSnapshots(ab, c, no_guard).merged;
  const auto bc = fc::MergeSnapshots(b, c, no_guard).merged;
  const auto a_bc = fc::MergeSnapshots(a, bc, no_guard).merged;
  if (!(ab_c == a_bc)) {
    return "FAIL associativity";
  }
  // Idempotence: M + M == M.
  const auto idemp = fc::MergeSnapshots(ab_c, ab_c, no_guard).merged;
  if (!(idemp == ab_c)) {
    return "FAIL idempotence";
  }

  // Open-tab URL sanitization & OTR exclusion.
  const auto clean_cred = fc::SanitizeSyncedTabUrl(
      "HTTPS://alice:secret@Example.Invalid:8443/path?email=bob@x.invalid#top");
  if (!clean_cred ||
      *clean_cred != "https://example.invalid:8443/path?email=bob@x.invalid#top") {
    return "FAIL sanitize_tab_url_cred";
  }
  const auto clean_v6 =
      fc::SanitizeSyncedTabUrl("https://u:p@[2001:DB8::1]:443/v6");
  if (!clean_v6 || *clean_v6 != "https://[2001:db8::1]:443/v6") {
    return "FAIL sanitize_tab_url_ipv6";
  }
  if (fc::SanitizeSyncedTabUrl("chrome://settings").has_value() ||
      fc::SanitizeSyncedTabUrl("chrome-extension://abcd/x.html").has_value() ||
      fc::SanitizeSyncedTabUrl("file:///c:/win.ini").has_value() ||
      fc::SanitizeSyncedTabUrl("javascript:alert(1)").has_value() ||
      fc::SanitizeSyncedTabUrl("https://u:p\\@evil.invalid/").has_value() ||
      fc::SanitizeSyncedTabUrl("https://u:p@/empty-host").has_value()) {
    return "FAIL sanitize_tab_url_reject";
  }
  fc::SyncOpenTab otr_tab;
  otr_tab.url = "https://private.example.invalid/";
  otr_tab.title = "Secret";
  otr_tab.off_the_record = true;
  if (fc::SanitizeSyncOpenTab(otr_tab).has_value()) {
    return "FAIL sanitize_otr_reject";
  }

  // Algebraic CRDT laws with per-device open tabs across 3 devices.
  fc::SyncSnapshot ta = a;
  fc::SyncSnapshot tb = b;
  fc::SyncSnapshot tc = c;
  fc::DeviceTabSet d_a;
  d_a.device_id = "dev-a";
  d_a.device_label = "Laptop";
  d_a.updated_at_ms = 2000;
  d_a.rev = fc::NextRevision(&ta, "dev-a", 2000);
  d_a.tabs.push_back({"https://a.example.invalid/", "A", true, "work", "Work",
                      false});
  ta.device_tabs["dev-a"] = d_a;

  fc::DeviceTabSet d_b;
  d_b.device_id = "dev-b";
  d_b.device_label = "Desktop";
  d_b.updated_at_ms = 2100;
  d_b.rev = fc::NextRevision(&tb, "dev-b", 2100);
  d_b.tabs.push_back({"https://b.example.invalid/", "B", false, "default",
                      "Personal", false});
  tb.device_tabs["dev-b"] = d_b;

  fc::DeviceTabSet d_a_newer;
  d_a_newer.device_id = "dev-a";
  d_a_newer.device_label = "Laptop";
  d_a_newer.updated_at_ms = 2200;
  d_a_newer.rev = fc::NextRevision(&tc, "dev-a", 2200);
  d_a_newer.tabs.push_back({"https://a2.example.invalid/", "A2", false, "", "",
                            false});
  tc.device_tabs["dev-a"] = d_a_newer;

  const auto tab_ab = fc::MergeSnapshots(ta, tb, no_guard).merged;
  const auto tab_ba = fc::MergeSnapshots(tb, ta, no_guard).merged;
  if (!(tab_ab == tab_ba) || tab_ab.device_tabs.size() != 2) {
    return "FAIL device_tabs_commutativity";
  }
  const auto tab_ab_c = fc::MergeSnapshots(tab_ab, tc, no_guard).merged;
  const auto tab_bc = fc::MergeSnapshots(tb, tc, no_guard).merged;
  const auto tab_a_bc = fc::MergeSnapshots(ta, tab_bc, no_guard).merged;
  if (!(tab_ab_c == tab_a_bc)) {
    return "FAIL device_tabs_associativity";
  }
  const auto tab_idemp = fc::MergeSnapshots(tab_ab_c, tab_ab_c, no_guard).merged;
  if (!(tab_idemp == tab_ab_c)) {
    return "FAIL device_tabs_idempotence";
  }
  return "OK";
}

}  // namespace

int main() {
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    std::istringstream in(line);
    std::string op;
    in >> op;

    if (op == "ENCRYPT") {
      uint32_t iterations = 0;
      std::string pass_hex, aad_hex, plain_hex;
      in >> iterations >> pass_hex >> aad_hex >> plain_hex;
      fc::EncryptOptions opts;
      opts.pbkdf2_iterations = iterations;
      const auto res = fc::EncryptSnapshot(
          FromHexStr(plain_hex), FromHexStr(pass_hex), opts,
          FromHexStr(aad_hex));
      if (res.ok()) {
        std::cout << "OK " << ToHex(res.envelope) << "\n";
      } else {
        std::cout << "ERR " << CryptoErrName(res.error) << "\n";
      }
    } else if (op == "DECRYPT") {
      std::string pass_hex, aad_hex, env_hex;
      in >> pass_hex >> aad_hex >> env_hex;
      const auto env = FromHex(env_hex);
      const auto res = fc::DecryptSnapshot(env, FromHexStr(pass_hex),
                                           FromHexStr(aad_hex));
      if (res.ok()) {
        std::cout << "OK " << ToHexStr(res.plaintext) << "\n";
      } else {
        std::cout << "ERR " << CryptoErrName(res.error) << "\n";
      }
    } else if (op == "PARSE_HEADER") {
      std::string env_hex;
      in >> env_hex;
      const auto env = FromHex(env_hex);
      fc::CryptoError err = fc::CryptoError::kOk;
      const auto hdr = fc::ParseEnvelopeHeader(env, &err);
      if (hdr) {
        std::cout << "OK " << hdr->version << " "
                  << static_cast<unsigned>(hdr->kdf) << " "
                  << static_cast<unsigned>(hdr->cipher) << " "
                  << hdr->kdf_param1 << " " << hdr->kdf_param2 << " "
                  << hdr->flags << " " << ToHex(hdr->salt) << " "
                  << ToHex(hdr->nonce) << "\n";
      } else {
        std::cout << "ERR " << CryptoErrName(err) << "\n";
      }
    } else if (op == "WRITE_FILE") {
      uint32_t iterations = 0;
      std::string path_hex, pass_hex, aad_hex, plain_hex;
      in >> path_hex >> iterations >> pass_hex >> aad_hex >> plain_hex;
      fc::EncryptOptions opts;
      opts.pbkdf2_iterations = iterations;
      const auto err = fc::WriteEncryptedSnapshotFile(
          FromHexStr(path_hex), FromHexStr(plain_hex), FromHexStr(pass_hex),
          opts, FromHexStr(aad_hex));
      std::cout << CryptoErrName(err) << "\n";
    } else if (op == "READ_FILE") {
      std::string path_hex, pass_hex, aad_hex;
      in >> path_hex >> pass_hex >> aad_hex;
      const auto res = fc::ReadEncryptedSnapshotFile(
          FromHexStr(path_hex), FromHexStr(pass_hex), FromHexStr(aad_hex));
      if (res.ok()) {
        std::cout << "OK " << ToHexStr(res.plaintext) << "\n";
      } else {
        std::cout << "ERR " << CryptoErrName(res.error) << "\n";
      }
    } else if (op == "WRITE_ATOMIC") {
      std::string path_hex, data_hex;
      in >> path_hex >> data_hex;
      const auto data = FromHex(data_hex);
      std::cout << (fc::WriteFileAtomicallyUtf8(FromHexStr(path_hex), data)
                        ? "OK"
                        : "ERR")
                << "\n";
    } else if (op == "READ_BOUNDED") {
      std::string path_hex;
      size_t max_bytes = 0;
      in >> path_hex >> max_bytes;
      std::vector<uint8_t> out;
      if (fc::ReadFileBoundedUtf8(FromHexStr(path_hex), max_bytes, &out)) {
        std::cout << "OK " << ToHex(out) << "\n";
      } else {
        std::cout << "ERR\n";
      }
    } else if (op == "PARSE") {
      std::string json_hex;
      in >> json_hex;
      const auto parsed = fc::ParseSnapshot(FromHexStr(json_hex));
      std::cout << ParseStatusName(parsed.status) << " "
                << parsed.skipped_invalid_items << " "
                << ToHexStr(fc::SerializeSnapshot(parsed.snapshot)) << "\n";
    } else if (op == "MERGE") {
      int enable_guard = 1;
      int force_wipe = 0;
      size_t min_live = 5;
      double max_drop = 0.5;
      std::string local_hex, remote_hex;
      in >> enable_guard >> force_wipe >> min_live >> max_drop >> local_hex >>
          remote_hex;
      const auto local = fc::ParseSnapshot(FromHexStr(local_hex));
      const auto remote = fc::ParseSnapshot(FromHexStr(remote_hex));
      if (!local.ok() || !remote.ok()) {
        std::cout << "BAD_INPUT\n";
        continue;
      }
      fc::MergeOptions opts;
      opts.enable_wipe_guard = enable_guard != 0;
      opts.force_allow_wipe = force_wipe != 0;
      opts.min_live_items_for_wipe_guard = min_live;
      opts.max_drop_ratio = max_drop;
      const auto res = fc::MergeSnapshots(local.snapshot, remote.snapshot, opts);
      std::cout << MergeStatusName(res.status) << " "
                << res.stats.local_live_bookmarks << " "
                << res.stats.merged_live_bookmarks << " "
                << res.stats.local_live_rules << " "
                << res.stats.merged_live_rules << " "
                << res.stats.conflicts_resolved << " "
                << res.stats.tombstones_applied << " "
                << (res.stats.wipe_guard_triggered ? 1 : 0) << " "
                << ToHexStr(fc::SerializeSnapshot(res.merged)) << "\n";
    } else if (op == "RECOVER") {
      int enable_guard = 1;
      int force_wipe = 0;
      std::string local_hex, remote_hex;
      in >> enable_guard >> force_wipe >> local_hex >> remote_hex;
      const auto local = fc::ParseSnapshot(FromHexStr(local_hex));
      if (!local.ok()) {
        std::cout << "BAD_INPUT\n";
        continue;
      }
      fc::MergeOptions opts;
      opts.enable_wipe_guard = enable_guard != 0;
      opts.force_allow_wipe = force_wipe != 0;
      const auto res = fc::RecoverAndMergePayload(
          local.snapshot, FromHexStr(remote_hex), opts);
      std::cout << RecoveryStatusName(res.status) << " "
                << ParseStatusName(res.parse_status) << " "
                << MergeStatusName(res.merge_status) << " "
                << res.salvaged_entries << " " << res.discarded_entries << " "
                << ToHexStr(fc::SerializeSnapshot(res.snapshot)) << "\n";
    } else if (op == "PRUNE") {
      int64_t cutoff = 0;
      std::string json_hex;
      in >> cutoff >> json_hex;
      auto parsed = fc::ParseSnapshot(FromHexStr(json_hex));
      if (!parsed.ok()) {
        std::cout << "BAD_INPUT\n";
        continue;
      }
      const size_t removed = fc::PruneTombstones(&parsed.snapshot, cutoff);
      std::cout << removed << " "
                << ToHexStr(fc::SerializeSnapshot(parsed.snapshot)) << "\n";
    } else if (op == "PRUNE_EXPIRED_TABS") {
      int64_t cutoff = 0;
      std::string preserve_hex, json_hex;
      in >> cutoff >> preserve_hex >> json_hex;
      auto parsed = fc::ParseSnapshot(FromHexStr(json_hex));
      if (!parsed.ok()) {
        std::cout << "BAD_INPUT\n";
        continue;
      }
      const size_t removed = fc::PruneExpiredDeviceTabs(
          &parsed.snapshot, cutoff, FromHexStr(preserve_hex));
      std::cout << removed << " "
                << ToHexStr(fc::SerializeSnapshot(parsed.snapshot)) << "\n";
    } else if (op == "MERGE_EXPIRY") {
      int enable_guard = 1;
      int force_wipe = 0;
      size_t min_live = 5;
      double max_drop = 0.5;
      int64_t expiry_cutoff = 0;
      std::string local_hex, remote_hex;
      in >> enable_guard >> force_wipe >> min_live >> max_drop >>
          expiry_cutoff >> local_hex >> remote_hex;
      const auto local = fc::ParseSnapshot(FromHexStr(local_hex));
      const auto remote = fc::ParseSnapshot(FromHexStr(remote_hex));
      if (!local.ok() || !remote.ok()) {
        std::cout << "BAD_INPUT\n";
        continue;
      }
      fc::MergeOptions opts;
      opts.enable_wipe_guard = enable_guard != 0;
      opts.force_allow_wipe = force_wipe != 0;
      opts.min_live_items_for_wipe_guard = min_live;
      opts.max_drop_ratio = max_drop;
      opts.device_tabs_expiry_cutoff_ms = expiry_cutoff;
      const auto res = fc::MergeSnapshots(local.snapshot, remote.snapshot, opts);
      std::cout << MergeStatusName(res.status) << " "
                << res.stats.local_live_bookmarks << " "
                << res.stats.merged_live_bookmarks << " "
                << res.stats.local_live_device_tab_sets << " "
                << res.stats.merged_live_device_tab_sets << " "
                << res.stats.expired_device_tab_sets_pruned << " "
                << res.stats.conflicts_resolved << " "
                << res.stats.tombstones_applied << " "
                << (res.stats.wipe_guard_triggered ? 1 : 0) << " "
                << ToHexStr(fc::SerializeSnapshot(res.merged)) << "\n";
    } else if (op == "SANITIZE_URL") {
      std::string url_hex;
      in >> url_hex;
      const auto clean = fc::SanitizeSyncedTabUrl(FromHexStr(url_hex));
      if (clean) {
        std::cout << "OK " << ToHexStr(*clean) << "\n";
      } else {
        std::cout << "REJECT\n";
      }
    } else if (op == "SANITIZE_TAB") {
      std::string url_hex, title_hex, ws_id_hex, ws_name_hex;
      int pinned = 0;
      int otr = 0;
      in >> url_hex >> title_hex >> pinned >> ws_id_hex >> ws_name_hex >> otr;
      fc::SyncOpenTab raw;
      raw.url = FromHexStr(url_hex);
      raw.title = FromHexStr(title_hex);
      raw.pinned = pinned != 0;
      raw.workspace_id = FromHexStr(ws_id_hex);
      raw.workspace_name = FromHexStr(ws_name_hex);
      raw.off_the_record = otr != 0;
      const auto clean = fc::SanitizeSyncOpenTab(raw);
      if (clean) {
        std::cout << "OK " << ToHexStr(clean->url) << " "
                  << ToHexStr(clean->title) << " " << (clean->pinned ? 1 : 0)
                  << " " << ToHexStr(clean->workspace_id) << " "
                  << ToHexStr(clean->workspace_name) << "\n";
      } else {
        std::cout << "REJECT\n";
      }
    } else if (op == "SELF_TEST") {
      std::cout << RunSelfTest() << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
