// Copyright 2026 boring. BSD style license.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/folder_copy/folder_sync_crypto.h"
#include "components/boring/folder_copy/profile_backup.h"
#include "components/boring/sync/pairing_qr.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

constexpr uint32_t kFuzzMaxFastPbkdf2Iters = 4096;
constexpr uint32_t kFuzzMaxFastScryptLog2N = 11;
constexpr std::string_view kFuzzBackupPassphrase =
    "fuzz-backup-passphrase-w21c";

bool IsHeaderFastForFuzz(const boring::folder_copy::EnvelopeHeader& hdr) {
  if (hdr.kdf == boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256) {
    return hdr.kdf_param1 <= kFuzzMaxFastPbkdf2Iters;
  }
  if (hdr.kdf == boring::folder_copy::KdfAlgorithm::kScrypt) {
    const uint32_t r = (hdr.kdf_param2 >> 16) & 0xffffu;
    const uint32_t p = hdr.kdf_param2 & 0xffffu;
    return hdr.kdf_param1 <= kFuzzMaxFastScryptLog2N && r <= 2 && p <= 1;
  }
  return false;
}

bool IsFramingFastForFuzz(const boring::folder_copy::BackupFramingInfo& info) {
  for (const auto& hdr : info.envelope_headers) {
    if (!IsHeaderFastForFuzz(hdr)) {
      return false;
    }
  }
  return true;
}

void WriteU32BE(std::vector<uint8_t>* buf, size_t offset, uint32_t value) {
  (*buf)[offset] = static_cast<uint8_t>((value >> 24) & 0xffu);
  (*buf)[offset + 1u] = static_cast<uint8_t>((value >> 16) & 0xffu);
  (*buf)[offset + 2u] = static_cast<uint8_t>((value >> 8) & 0xffu);
  (*buf)[offset + 3u] = static_cast<uint8_t>(value & 0xffu);
}

void VerifySvgSafety(const std::string& svg) {
  if (svg.empty()) {
    return;
  }
  if (svg.find("<script") != std::string::npos ||
      svg.find("javascript:") != std::string::npos ||
      svg.find("onload=") != std::string::npos ||
      svg.find("onclick=") != std::string::npos) {
    std::abort();
  }
  if (!svg.starts_with("<svg ") || !svg.ends_with("</svg>")) {
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> raw(data, size);
  const std::string_view as_text(
      reinterpret_cast<const char*>(data), size);

  // 1. Exercise .bbackup archive framing (both direct BSYNC01 and BBKP01).
  boring::folder_copy::BackupError frame_err =
      boring::folder_copy::BackupError::kOk;
  std::string frame_msg;
  const std::optional<boring::folder_copy::BackupFramingInfo> framing =
      boring::folder_copy::ParseProfileBackupFraming(raw, &frame_err,
                                                     &frame_msg);

  // 2. Exercise dry-run preview on both rejected framing and fast-KDF inputs.
  if (!framing) {
    const boring::folder_copy::BackupPreviewResult preview =
        boring::folder_copy::PreviewProfileBackup(raw, kFuzzBackupPassphrase);
    if (preview.ok()) {
      std::abort();
    }
  } else if (IsFramingFastForFuzz(*framing)) {
    const boring::folder_copy::BackupPreviewResult preview =
        boring::folder_copy::PreviewProfileBackup(raw, kFuzzBackupPassphrase);
    if (preview.ok() && preview.schema_version !=
                            boring::folder_copy::kProfileBackupSchemaVersion) {
      std::abort();
    }
  } else if (!framing->is_chunked &&
             size >= boring::folder_copy::kMinEnvelopeSize && size <= 65536u) {
    std::vector<uint8_t> fast_copy(raw.begin(), raw.end());
    fast_copy[10] = static_cast<uint8_t>(
        boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256);
    WriteU32BE(&fast_copy, 12u, boring::folder_copy::kMinPbkdf2Iterations);
    WriteU32BE(&fast_copy, 16u, 0u);
    (void)boring::folder_copy::PreviewProfileBackup(fast_copy,
                                                    kFuzzBackupPassphrase);
  }

  // 3. Exercise strict manifest JSON parser directly on untrusted bytes.
  const boring::folder_copy::BackupManifestParseResult parsed =
      boring::folder_copy::ParseProfileBackupManifest(as_text);
  if (parsed.ok()) {
    if (parsed.manifest.schema_version !=
        boring::folder_copy::kProfileBackupSchemaVersion) {
      std::abort();
    }
    for (const auto& lf : parsed.manifest.local_files) {
      if (!boring::folder_copy::IsAllowedBackupLocalFilename(lf.filename)) {
        std::abort();
      }
    }
  }

  // 4. Exercise BORING-PAIR-V1 pairing bundle decoder directly & with prefix.
  const boring::sync::PairingDecodeResult dec1 =
      boring::sync::DecodePairingBundle(as_text);
  if (dec1.ok() && dec1.includes_ephemeral_token && !dec1.short_lived_warning) {
    std::abort();
  }
  if (size <= 1024u) {
    std::string prefixed(boring::sync::kPairingBundlePrefix);
    prefixed.append(as_text);
    const boring::sync::PairingDecodeResult dec2 =
        boring::sync::DecodePairingBundle(prefixed);
    if (dec2.ok() && dec2.includes_ephemeral_token &&
        !dec2.short_lived_warning) {
      std::abort();
    }
  }

  // 5. Exercise bounded QR matrix + numeric SVG generation on short slices.
  const size_t qr_len = std::min<size_t>(size, 220u);
  if (qr_len > 0u) {
    const boring::sync::QrGenerateResult qr = boring::sync::GenerateQrMatrix(
        as_text.substr(0u, qr_len), boring::sync::QrEccLevel::kLow, false);
    if (qr.ok()) {
      if (qr.matrix.version < boring::sync::kMinQrVersion ||
          qr.matrix.version > boring::sync::kMaxQrVersion ||
          qr.matrix.size != 17 + 4 * qr.matrix.version) {
        std::abort();
      }
      VerifySvgSafety(boring::sync::RenderQrSvg(qr.matrix, 2, 2));
    }
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Seed 1: Real encrypted .bbackup archive (fast PBKDF2 for standalone smoke).
  boring::folder_copy::ProfileBackupManifest m;
  m.created_at_ms = 1766500000000LL;
  m.browser_version = "159.0.8154.112";
  m.bookmarks.push_back(
      {"bm-1", "https://example.invalid/doc", "Doc", "bar", 0});
  m.settings["boring.adblock.level"] = "1";
  m.containers.push_back({"ctr-work", "Work", "blue", "briefcase", "inherit",
                          "", 0, {}, {"work.example.invalid"}});
  m.workspaces.push_back({"ws-1", "Main", "indigo", "layers", true});
  m.shortcuts.push_back({"toggle_sidebar", "Ctrl+Shift+B"});
  m.reader_prefs = {true, "serif", 19, 1.65, 680, "sepia", 1.0};
  m.filters.custom_rules.push_back("||ads.example.invalid^");
  m.filters.user_list_urls.push_back("https://lists.example.invalid/list.txt");
  m.per_site_lists.never_sleep_sites.push_back("mail.example.invalid");
  m.local_files.push_back(
      {"boring_shortcuts.json", "{\"schema_version\":1,\"overrides\":{}}"});

  std::string manifest_json;
  if (boring::folder_copy::SerializeProfileBackupManifest(m, &manifest_json) !=
      boring::folder_copy::BackupError::kOk) {
    return 1;
  }
  seeds.push_back(boring::fuzz::BytesFromString(manifest_json));

  boring::folder_copy::EncryptOptions opts;
  opts.kdf = boring::folder_copy::KdfAlgorithm::kPbkdf2HmacSha256;
  opts.cipher = boring::folder_copy::AeadAlgorithm::kAes256Gcm;
  opts.pbkdf2_iterations = boring::folder_copy::kMinPbkdf2Iterations;
  const boring::folder_copy::BackupCreateResult created =
      boring::folder_copy::CreateProfileBackup(m, kFuzzBackupPassphrase, opts,
                                               /*is_off_the_record=*/false);
  if (!created.ok()) {
    return 1;
  }
  const boring::folder_copy::BackupPreviewResult check =
      boring::folder_copy::PreviewProfileBackup(created.archive_bytes,
                                                kFuzzBackupPassphrase);
  if (!check.ok() || check.counts.bookmarks != 1u ||
      check.counts.containers != 1u || check.counts.local_files != 1u) {
    return 1;
  }
  seeds.push_back(created.archive_bytes);

  // Seed 2: BBKP01 chunk framing edge seed.
  std::vector<uint8_t> chunk_seed(
      boring::folder_copy::kBackupChunkMagic.begin(),
      boring::folder_copy::kBackupChunkMagic.end());
  chunk_seed.push_back(0u);
  chunk_seed.push_back(1u);  // version 1
  chunk_seed.push_back(0u);
  chunk_seed.push_back(1u);  // 1 chunk
  chunk_seed.push_back(0u);
  chunk_seed.push_back(0u);
  chunk_seed.push_back(0u);
  chunk_seed.push_back(16u);
  seeds.push_back(std::move(chunk_seed));

  // Seed 3: Valid BORING-PAIR-V1 pairing bundle.
  boring::sync::PairingBundleInput pair_in;
  pair_in.server_url = "https://sync.example.invalid:8443";
  pair_in.vault_id = "vault-alpha-01";
  pair_in.key_fingerprint = boring::sync::ComputeKeyFingerprintHex(
      std::span<const uint8_t>(
          reinterpret_cast<const uint8_t*>("seed-key-material"), 17u));
  const boring::sync::PairingEncodeResult pair_enc =
      boring::sync::EncodePairingBundle(pair_in);
  if (!pair_enc.ok()) {
    return 1;
  }
  seeds.push_back(boring::fuzz::BytesFromString(pair_enc.bundle_text));

  // Seed 4: Malicious manifest attempts (dangerous keys + traversal).
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"cookies\":[{\"name\":\"sid\"}]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"local_files\":[{\"filename\":\"../Cookies\","
      "\"content_json\":\"{}\"}]}"));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_profile_backup", seeds, argc,
                                           argv, 2000, 0x21c0baccULL);
}
#endif
