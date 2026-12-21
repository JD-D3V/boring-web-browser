// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production translation components:
//   - components/boring/translate/language_detector.cc
//   - components/boring/translate/model_registry.cc
//   - components/boring/translate/model_store.cc
// See boring-core/tools/tests/test_translate.py.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/translate/language_detector.h"
#include "components/boring/translate/model_registry.h"
#include "components/boring/translate/model_store.h"

namespace tr = boring::translate;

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
  return ToHex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(s.data()), s.size()));
}

std::vector<std::string> SplitCsv(std::string_view csv) {
  std::vector<std::string> out;
  if (csv.empty()) {
    return out;
  }
  size_t pos = 0;
  while (pos <= csv.size()) {
    const size_t comma = csv.find(',', pos);
    if (comma == std::string_view::npos) {
      out.emplace_back(csv.substr(pos));
      break;
    }
    out.emplace_back(csv.substr(pos, comma - pos));
    pos = comma + 1;
  }
  return out;
}

std::string JoinCsv(const std::vector<std::string>& items) {
  if (items.empty()) {
    return "-";
  }
  std::string out;
  for (size_t i = 0; i < items.size(); ++i) {
    if (i > 0) out.push_back(',');
    out.append(items[i]);
  }
  return out;
}

const char* ManifestErrName(tr::ManifestError err) {
  switch (err) {
    case tr::ManifestError::kOk:
      return "ok";
    case tr::ManifestError::kInvalidJson:
      return "invalid_json";
    case tr::ManifestError::kInvalidLanguagePair:
      return "invalid_language_pair";
    case tr::ManifestError::kInvalidVersion:
      return "invalid_version";
    case tr::ManifestError::kInvalidDownloadUrl:
      return "invalid_download_url";
    case tr::ManifestError::kEmptyFiles:
      return "empty_files";
    case tr::ManifestError::kTooManyFiles:
      return "too_many_files";
    case tr::ManifestError::kInvalidRelativePath:
      return "invalid_relative_path";
    case tr::ManifestError::kDuplicateFilePath:
      return "duplicate_file_path";
    case tr::ManifestError::kInvalidChecksum:
      return "invalid_checksum";
    case tr::ManifestError::kInvalidFileSize:
      return "invalid_file_size";
  }
  return "unknown";
}

const char* PlanStatusName(tr::TranslationPlanStatus status) {
  switch (status) {
    case tr::TranslationPlanStatus::kDirect:
      return "direct";
    case tr::TranslationPlanStatus::kPivotViaEnglish:
      return "pivot_en";
    case tr::TranslationPlanStatus::kSameLanguage:
      return "same_language";
    case tr::TranslationPlanStatus::kUnsupportedPair:
      return "unsupported_pair";
  }
  return "unknown";
}

const char* StoreErrName(tr::StoreError err) {
  switch (err) {
    case tr::StoreError::kOk:
      return "ok";
    case tr::StoreError::kInvalidConfig:
      return "invalid_config";
    case tr::StoreError::kInvalidManifest:
      return "invalid_manifest";
    case tr::StoreError::kInvalidDownloadUrl:
      return "invalid_download_url";
    case tr::StoreError::kPathTraversal:
      return "path_traversal";
    case tr::StoreError::kChecksumInvalid:
      return "checksum_invalid";
    case tr::StoreError::kChecksumMismatch:
      return "checksum_mismatch";
    case tr::StoreError::kSizeMismatch:
      return "size_mismatch";
    case tr::StoreError::kMissingFile:
      return "missing_file";
    case tr::StoreError::kUnexpectedFile:
      return "unexpected_file";
    case tr::StoreError::kExceedsDiskBudget:
      return "exceeds_disk_budget";
    case tr::StoreError::kDownloadRequiresExplicitUserRequest:
      return "download_requires_explicit_user_request";
    case tr::StoreError::kDownloadFailed:
      return "download_failed";
    case tr::StoreError::kNotFound:
      return "not_found";
    case tr::StoreError::kIoError:
      return "io_error";
  }
  return "unknown";
}

tr::DownloadTrigger ParseTrigger(std::string_view s) {
  if (s == "automatic_background") {
    return tr::DownloadTrigger::kAutomaticBackground;
  }
  if (s == "page_load_detected") {
    return tr::DownloadTrigger::kPageLoadDetected;
  }
  if (s == "explicit_user_request") {
    return tr::DownloadTrigger::kExplicitUserRequest;
  }
  return tr::DownloadTrigger::kNone;
}

}  // namespace

int main() {
  std::unique_ptr<tr::ModelStore> store;
  std::string line;

  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    std::istringstream iss(line);
    std::string cmd;
    iss >> cmd;

    if (cmd == "SUPPORTED") {
      std::vector<std::string> langs;
      for (std::string_view code : tr::SupportedLanguages()) {
        langs.emplace_back(code);
      }
      std::cout << "OK " << JoinCsv(langs) << "\n";
    } else if (cmd == "NORM_LANG") {
      std::string raw_hex;
      iss >> raw_hex;
      const std::string norm = tr::NormalizeLanguageCode(FromHexStr(raw_hex));
      std::cout << "OK " << (norm.empty() ? "-" : norm) << "\n";
    } else if (cmd == "DETECT") {
      std::string hint_hex, text_hex;
      iss >> hint_hex >> text_hex;
      const tr::DetectionResult res =
          tr::DetectLanguage(FromHexStr(text_hex), FromHexStr(hint_hex));
      char conf_buf[32];
      std::snprintf(conf_buf, sizeof(conf_buf), "%.6f", res.confidence);
      std::cout << "OK " << (res.language.empty() ? "-" : res.language) << " "
                << conf_buf << " " << (res.is_reliable ? 1 : 0) << " "
                << (res.used_html_lang_hint ? 1 : 0) << "\n";
    } else if (cmd == "OFFER") {
      std::string lang_hex, ui_hex, host_hex, never_langs_hex, never_sites_hex;
      double conf = 0.0;
      int reliable = 0;
      iss >> lang_hex >> conf >> reliable >> ui_hex >> host_hex >>
          never_langs_hex >> never_sites_hex;
      tr::DetectionResult det;
      det.language = FromHexStr(lang_hex);
      det.confidence = conf;
      det.is_reliable = (reliable != 0);
      const std::vector<std::string> never_langs =
          SplitCsv(FromHexStr(never_langs_hex));
      const std::vector<std::string> never_sites =
          SplitCsv(FromHexStr(never_sites_hex));
      const bool offer = tr::ShouldOfferTranslate(
          det, FromHexStr(ui_hex), never_langs, never_sites,
          FromHexStr(host_hex));
      std::cout << "OK " << (offer ? 1 : 0) << "\n";
    } else if (cmd == "SHA256") {
      std::string data_hex;
      iss >> data_hex;
      const std::vector<uint8_t> bytes = FromHex(data_hex);
      std::cout << "OK " << tr::ComputeSha256Hex(bytes) << "\n";
    } else if (cmd == "VALIDATE_MANIFEST") {
      std::string json_hex;
      iss >> json_hex;
      tr::ModelManifest manifest;
      const tr::ManifestError err =
          tr::ParseManifestJson(FromHexStr(json_hex), &manifest);
      std::cout << "OK " << ManifestErrName(err) << " "
                << (manifest.pair_id.empty() ? "-" : manifest.pair_id) << "\n";
    } else if (cmd == "PLAN") {
      std::string catalog_hex, from_hex, to_hex;
      iss >> catalog_hex >> from_hex >> to_hex;
      tr::ModelRegistry reg;
      const tr::ManifestError load_err =
          reg.LoadCatalogJson(FromHexStr(catalog_hex));
      if (load_err != tr::ManifestError::kOk) {
        std::cout << "ERR " << ManifestErrName(load_err) << "\n";
        continue;
      }
      const tr::TranslationPlan plan =
          reg.PlanTranslation(FromHexStr(from_hex), FromHexStr(to_hex));
      std::vector<std::string> hop_ids;
      for (const auto& hop : plan.hops) {
        hop_ids.push_back(hop.pair_id);
      }
      std::cout << "OK " << PlanStatusName(plan.status) << " "
                << (plan.pivot_lang.empty() ? "-" : plan.pivot_lang) << " "
                << JoinCsv(hop_ids) << "\n";
    } else if (cmd == "STORE_DIR") {
      std::string profile_hex;
      iss >> profile_hex;
      std::cout << "OK "
                << ToHexStr(tr::GetModelStoreDirUtf8(FromHexStr(profile_hex)))
                << "\n";
    } else if (cmd == "STORE_OPEN") {
      std::string root_hex;
      uint64_t budget = 0;
      iss >> root_hex >> budget;
      tr::ModelStoreConfig cfg;
      cfg.store_root_utf8 = FromHexStr(root_hex);
      cfg.max_disk_budget_bytes = budget;
      store = std::make_unique<tr::ModelStore>(std::move(cfg));
      const tr::StoreError err = store->LoadIndexFromDisk();
      std::cout << "OK " << StoreErrName(err) << " "
                << store->ListInstalledModels().size() << " "
                << store->TotalBytesUsed() << "\n";
    } else if (cmd == "STORE_INSTALL") {
      if (!store) {
        std::cout << "ERR no_store\n";
        continue;
      }
      std::string manifest_hex;
      int64_t now_sec = 0;
      size_t count = 0;
      iss >> manifest_hex >> now_sec >> count;
      tr::ModelManifest manifest;
      const tr::ManifestError merr =
          tr::ParseManifestJson(FromHexStr(manifest_hex), &manifest);
      if (merr != tr::ManifestError::kOk) {
        std::cout << "OK " << ManifestErrName(merr) << " - "
                  << store->TotalBytesUsed() << "\n";
        continue;
      }
      std::vector<tr::ModelFilePayload> payloads;
      payloads.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        std::string rel_hex, data_hex;
        iss >> rel_hex >> data_hex;
        tr::ModelFilePayload p;
        p.relative_path = FromHexStr(rel_hex);
        p.bytes = FromHex(data_hex);
        payloads.push_back(std::move(p));
      }
      const tr::InstallResult res =
          store->InstallModelFiles(manifest, payloads, now_sec);
      std::cout << "OK " << StoreErrName(res.error) << " "
                << JoinCsv(res.evicted_pairs) << " "
                << store->TotalBytesUsed() << "\n";
    } else if (cmd == "STORE_INSTALL_RAW") {
      if (!store) {
        std::cout << "ERR no_store\n";
        continue;
      }
      std::string pair_hex, from_hex, to_hex, ver_hex, url_hex, rel_hex,
          sha_hex, payload_rel_hex, payload_data_hex;
      uint64_t size_bytes = 0;
      int64_t now_sec = 0;
      iss >> pair_hex >> from_hex >> to_hex >> ver_hex >> url_hex >> rel_hex >>
          sha_hex >> size_bytes >> now_sec >> payload_rel_hex >>
          payload_data_hex;
      tr::ModelManifest manifest;
      manifest.pair_id = FromHexStr(pair_hex);
      manifest.from_lang = FromHexStr(from_hex);
      manifest.to_lang = FromHexStr(to_hex);
      manifest.version = FromHexStr(ver_hex);
      manifest.download_url = FromHexStr(url_hex);
      tr::ModelFileSpec spec;
      spec.relative_path = FromHexStr(rel_hex);
      spec.sha256_hex = FromHexStr(sha_hex);
      spec.size_bytes = size_bytes;
      manifest.files.push_back(std::move(spec));

      tr::ModelFilePayload p;
      p.relative_path = FromHexStr(payload_rel_hex);
      p.bytes = FromHex(payload_data_hex);
      const tr::InstallResult res =
          store->InstallModelFiles(manifest, {std::move(p)}, now_sec);
      std::cout << "OK " << StoreErrName(res.error) << " "
                << JoinCsv(res.evicted_pairs) << " "
                << store->TotalBytesUsed() << "\n";
    } else if (cmd == "STORE_DOWNLOAD_GATE") {
      if (!store) {
        std::cout << "ERR no_store\n";
        continue;
      }
      std::string manifest_hex, req_pair_hex, trigger_str;
      int gesture = 0;
      int64_t now_sec = 0;
      int fetch_ok = 1;
      size_t count = 0;
      iss >> manifest_hex >> req_pair_hex >> trigger_str >> gesture >>
          now_sec >> fetch_ok >> count;
      std::vector<tr::ModelFilePayload> payloads;
      payloads.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        std::string rel_hex, data_hex;
        iss >> rel_hex >> data_hex;
        tr::ModelFilePayload p;
        p.relative_path = FromHexStr(rel_hex);
        p.bytes = FromHex(data_hex);
        payloads.push_back(std::move(p));
      }
      tr::ModelManifest manifest;
      const tr::ManifestError merr =
          tr::ParseManifestJson(FromHexStr(manifest_hex), &manifest);
      if (merr != tr::ManifestError::kOk) {
        // Still allow testing invalid download URL or manifest through gate.
        manifest.pair_id = FromHexStr(req_pair_hex);
      }
      tr::DownloadRequest req;
      req.pair_id = FromHexStr(req_pair_hex);
      req.trigger = ParseTrigger(trigger_str);
      req.user_gesture_confirmed = (gesture != 0);

      uint64_t fetch_calls = 0;
      const tr::InstallResult res = store->RequestModelDownload(
          manifest, req,
          [&](const tr::ModelManifest&,
              std::vector<tr::ModelFilePayload>* out) -> bool {
            ++fetch_calls;
            if (!fetch_ok) return false;
            *out = payloads;
            return true;
          },
          now_sec);
      const tr::StoreStats st = store->stats();
      std::cout << "OK " << StoreErrName(res.error) << " " << fetch_calls
                << " " << st.download_gate_rejections << " "
                << st.network_fetch_invocations << " "
                << JoinCsv(res.evicted_pairs) << "\n";
    } else if (cmd == "STORE_VERIFY") {
      std::string pair_hex;
      iss >> pair_hex;
      const tr::StoreError err =
          store ? store->VerifyInstalledModel(FromHexStr(pair_hex))
                : tr::StoreError::kInvalidConfig;
      std::cout << "OK " << StoreErrName(err) << "\n";
    } else if (cmd == "STORE_TOUCH") {
      std::string pair_hex;
      int64_t now_sec = 0;
      iss >> pair_hex >> now_sec;
      const tr::StoreError err =
          store ? store->TouchModel(FromHexStr(pair_hex), now_sec)
                : tr::StoreError::kInvalidConfig;
      std::cout << "OK " << StoreErrName(err) << "\n";
    } else if (cmd == "STORE_REMOVE") {
      std::string pair_hex;
      iss >> pair_hex;
      const tr::StoreError err =
          store ? store->RemoveModel(FromHexStr(pair_hex))
                : tr::StoreError::kInvalidConfig;
      std::cout << "OK " << StoreErrName(err) << "\n";
    } else if (cmd == "STORE_EVICT") {
      uint64_t budget = 0;
      iss >> budget;
      const auto evicted =
          store ? store->EvictToBudget(budget) : std::vector<std::string>{};
      std::cout << "OK " << JoinCsv(evicted) << " "
                << (store ? store->TotalBytesUsed() : 0ULL) << "\n";
    } else if (cmd == "STORE_LIST") {
      if (!store) {
        std::cout << "OK -\n";
        continue;
      }
      std::vector<std::string> items;
      for (const auto& rec : store->ListInstalledModels()) {
        items.push_back(rec.manifest.pair_id + ":" +
                        std::to_string(rec.last_used_at_sec) + ":" +
                        std::to_string(rec.use_sequence) + ":" +
                        std::to_string(rec.total_bytes));
      }
      std::cout << "OK " << JoinCsv(items) << "\n";
    } else if (cmd == "STORE_MISSING") {
      std::string catalog_hex, from_hex, to_hex;
      iss >> catalog_hex >> from_hex >> to_hex;
      tr::ModelRegistry reg;
      const tr::ManifestError err =
          reg.LoadCatalogJson(FromHexStr(catalog_hex));
      if (err != tr::ManifestError::kOk || !store) {
        std::cout << "ERR " << ManifestErrName(err) << "\n";
        continue;
      }
      const tr::TranslationPlan plan =
          reg.PlanTranslation(FromHexStr(from_hex), FromHexStr(to_hex));
      const auto missing = store->GetMissingPairsForPlan(plan);
      std::cout << "OK " << PlanStatusName(plan.status) << " "
                << JoinCsv(missing) << "\n";
    } else if (cmd == "STORE_RESOLVE") {
      std::string pair_hex, rel_hex;
      iss >> pair_hex >> rel_hex;
      const auto resolved =
          store ? store->ResolveInstalledFilePath(FromHexStr(pair_hex),
                                                  FromHexStr(rel_hex))
                : std::nullopt;
      std::cout << "OK "
                << (resolved.has_value() ? ToHexStr(*resolved) : "-") << "\n";
    } else {
      std::cout << "ERR unknown_command\n";
    }
  }
  return 0;
}
