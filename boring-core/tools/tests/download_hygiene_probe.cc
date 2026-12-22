// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production Download Safety and
// Privacy Hygiene Engine:
//   - components/boring/downloads/download_hygiene.cc
//   - components/boring/downloads/archive_inspector.cc
// See boring-core/tools/tests/test_download_hygiene.py.

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/downloads/archive_inspector.h"
#include "components/boring/downloads/download_hygiene.h"

namespace dl = boring::downloads;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

std::string FromHexStr(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0F]);
    out.push_back(kHex[c & 0x0F]);
  }
  return out;
}

void AppendJsonString(std::string_view s, std::string* out) {
  out->push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"':
        out->append("\\\"");
        break;
      case '\\':
        out->append("\\\\");
        break;
      case '\b':
        out->append("\\b");
        break;
      case '\f':
        out->append("\\f");
        break;
      case '\n':
        out->append("\\n");
        break;
      case '\r':
        out->append("\\r");
        break;
      case '\t':
        out->append("\\t");
        break;
      default:
        if (c < 0x20u) {
          char esc[8];
          std::snprintf(esc, sizeof(esc), "\\u%04x",
                        static_cast<unsigned int>(c));
          out->append(esc);
        } else {
          out->push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out->push_back('"');
}

void AppendBool(bool v, std::string* out) {
  out->append(v ? "true" : "false");
}

dl::MotwUrlPrivacyMode ParseUrlMode(std::string_view mode) {
  if (mode == "strip") {
    return dl::MotwUrlPrivacyMode::kStripSensitiveParts;
  }
  if (mode == "omit") {
    return dl::MotwUrlPrivacyMode::kOmitUrls;
  }
  return dl::MotwUrlPrivacyMode::kCollapseToOrigin;
}

std::string_view UrlStatusName(dl::MotwUrlSanitizeStatus status) {
  switch (status) {
    case dl::MotwUrlSanitizeStatus::kKept:
      return "kept";
    case dl::MotwUrlSanitizeStatus::kSanitized:
      return "sanitized";
    case dl::MotwUrlSanitizeStatus::kOmittedByPolicy:
      return "omitted_by_policy";
    case dl::MotwUrlSanitizeStatus::kEmpty:
      return "empty";
    case dl::MotwUrlSanitizeStatus::kRejectedInjection:
      return "rejected_injection";
    case dl::MotwUrlSanitizeStatus::kRejectedUnsupportedOrInvalid:
      return "rejected_unsupported_or_invalid";
  }
  return "unknown";
}

std::string UrlResultToJson(const dl::MotwUrlSanitizeResult& r) {
  std::string out = "{";
  out.append("\"status\":");
  AppendJsonString(UrlStatusName(r.status), &out);
  out.append(",\"sanitized_url\":");
  AppendJsonString(r.sanitized_url, &out);
  out.append(",\"stripped_credentials\":");
  AppendBool(r.stripped_credentials, &out);
  out.append(",\"stripped_fragment\":");
  AppendBool(r.stripped_fragment, &out);
  out.append(",\"stripped_path\":");
  AppendBool(r.stripped_path, &out);
  out.append(",\"stripped_query_params\":");
  out.append(std::to_string(r.stripped_query_params));
  out.append(",\"rejected_injection\":");
  AppendBool(r.rejected_injection, &out);
  out.push_back('}');
  return out;
}

std::string MotwResultToJson(const dl::MotwSanitizeResult& r) {
  std::string out = "{";
  out.append("\"sanitized_ini\":");
  AppendJsonString(r.sanitized_ini, &out);
  out.append(",\"original_zone_id\":");
  out.append(std::to_string(r.original_zone_id));
  out.append(",\"effective_zone_id\":");
  out.append(std::to_string(r.effective_zone_id));
  out.append(",\"zone_id_enforced\":");
  AppendBool(r.zone_id_enforced, &out);
  out.append(",\"sanitized_referrer_url\":");
  AppendJsonString(r.sanitized_referrer_url, &out);
  out.append(",\"sanitized_host_url\":");
  AppendJsonString(r.sanitized_host_url, &out);
  out.append(",\"stripped_credentials\":");
  AppendBool(r.stripped_credentials, &out);
  out.append(",\"stripped_tracking_or_query\":");
  AppendBool(r.stripped_tracking_or_query, &out);
  out.append(",\"stripped_fragment\":");
  AppendBool(r.stripped_fragment, &out);
  out.append(",\"stripped_path\":");
  AppendBool(r.stripped_path, &out);
  out.append(",\"dropped_unknown_entries\":");
  AppendBool(r.dropped_unknown_entries, &out);
  out.append(",\"rejected_injection\":");
  AppendBool(r.rejected_injection, &out);
  out.append(",\"modified\":");
  AppendBool(r.modified, &out);
  out.append(",\"summary\":");
  AppendJsonString(r.summary, &out);
  out.push_back('}');
  return out;
}

std::string ArchiveResultToJson(const dl::ArchiveInspectionResult& r) {
  std::string out = "{";
  out.append("\"verdict\":");
  AppendJsonString(dl::ArchiveVerdictToString(r.verdict), &out);
  out.append(",\"is_zip64\":");
  AppendBool(r.is_zip64, &out);
  out.append(",\"archive_size_bytes\":");
  out.append(std::to_string(r.archive_size_bytes));
  out.append(",\"declared_entry_count\":");
  out.append(std::to_string(r.declared_entry_count));
  out.append(",\"inspected_entry_count\":");
  out.append(std::to_string(r.inspected_entry_count));
  out.append(",\"total_compressed_bytes\":");
  out.append(std::to_string(r.total_compressed_bytes));
  out.append(",\"total_uncompressed_bytes\":");
  out.append(std::to_string(r.total_uncompressed_bytes));
  out.append(",\"threat_flags\":");
  out.append(std::to_string(r.threat_flags));
  out.append(",\"truncated_by_entry_limit\":");
  AppendBool(r.truncated_by_entry_limit, &out);
  out.append(",\"truncated_by_size_limit\":");
  AppendBool(r.truncated_by_size_limit, &out);
  out.append(",\"findings\":[");
  for (size_t i = 0; i < r.findings.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    const auto& f = r.findings[i];
    out.append("{\"display_name\":");
    AppendJsonString(f.display_name, &out);
    out.append(",\"detected_extension\":");
    AppendJsonString(f.detected_extension, &out);
    out.append(",\"flags\":");
    out.append(std::to_string(f.flags));
    out.append(",\"is_encrypted\":");
    AppendBool(f.is_encrypted, &out);
    out.append(",\"compressed_size\":");
    out.append(std::to_string(f.compressed_size));
    out.append(",\"uncompressed_size\":");
    out.append(std::to_string(f.uncompressed_size));
    out.push_back('}');
  }
  out.append("],\"warnings\":[");
  for (size_t i = 0; i < r.warnings.size(); ++i) {
    if (i > 0) {
      out.push_back(',');
    }
    AppendJsonString(r.warnings[i], &out);
  }
  out.append("],\"summary\":");
  AppendJsonString(r.summary, &out);
  out.append(",\"parse_error\":");
  AppendJsonString(r.parse_error, &out);
  out.push_back('}');
  return out;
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

    if (op == "IS_TRACKER") {
      std::string key_hex;
      in >> key_hex;
      const bool hit = dl::IsSensitiveOrTrackingQueryParam(FromHexStr(key_hex));
      std::cout << (hit ? "1\n" : "0\n");
    } else if (op == "SANITIZE_URL") {
      std::string mode_str;
      std::string url_hex;
      in >> mode_str >> url_hex;
      dl::MotwSanitizeOptions opts;
      opts.url_mode = ParseUrlMode(mode_str);
      const auto res = dl::SanitizeMotwUrl(FromHexStr(url_hex), opts);
      std::cout << ToHexStr(UrlResultToJson(res)) << "\n";
    } else if (op == "SANITIZE_INI") {
      std::string mode_str;
      int min_zone = dl::kInternetZoneId;
      int fallback_about = 0;
      std::string ini_hex;
      in >> mode_str >> min_zone >> fallback_about >> ini_hex;
      dl::MotwSanitizeOptions opts;
      opts.url_mode = ParseUrlMode(mode_str);
      opts.min_zone_id = min_zone;
      opts.fallback_host_to_about_internet = (fallback_about != 0);
      const auto res = dl::SanitizeZoneIdentifier(FromHexStr(ini_hex), opts);
      std::cout << ToHexStr(MotwResultToJson(res)) << "\n";
    } else if (op == "SANITIZE_INI_OVERSIZED") {
      size_t size_bytes = 0;
      in >> size_bytes;
      std::string huge = "[ZoneTransfer]\r\nZoneId=0\r\nHostUrl=https://";
      if (size_bytes > huge.size()) {
        huge.append(size_bytes - huge.size(), 'a');
      }
      const auto res = dl::SanitizeZoneIdentifier(huge);
      std::cout << ToHexStr(MotwResultToJson(res)) << "\n";
    } else if (op == "BUILD_INI") {
      std::string mode_str;
      int min_zone = dl::kInternetZoneId;
      int fallback_about = 0;
      int req_zone = dl::kInternetZoneId;
      std::string ref_hex;
      std::string host_hex;
      in >> mode_str >> min_zone >> fallback_about >> req_zone >> ref_hex >>
          host_hex;
      dl::MotwSanitizeOptions opts;
      opts.url_mode = ParseUrlMode(mode_str);
      opts.min_zone_id = min_zone;
      opts.fallback_host_to_about_internet = (fallback_about != 0);
      const auto res = dl::BuildZoneIdentifier(req_zone, FromHexStr(ref_hex),
                                               FromHexStr(host_hex), opts);
      std::cout << ToHexStr(MotwResultToJson(res)) << "\n";
    } else if (op == "STREAM_PATH") {
      std::string path_hex;
      in >> path_hex;
      const auto p = dl::BuildZoneIdentifierStreamPath(
          std::filesystem::path(FromHexStr(path_hex)));
      if (p.has_value()) {
        std::cout << "1 " << ToHexStr(p->string()) << "\n";
      } else {
        std::cout << "0 -\n";
      }
    } else if (op == "SANITIZE_FILE") {
      std::string mode_str;
      std::string path_hex;
      in >> mode_str >> path_hex;
      dl::MotwSanitizeOptions opts;
      opts.url_mode = ParseUrlMode(mode_str);
      dl::MotwSanitizeResult res;
      const bool ok = dl::SanitizeFileZoneIdentifier(
          std::filesystem::path(FromHexStr(path_hex)), &res, opts);
      if (ok) {
        std::cout << "1 " << ToHexStr(MotwResultToJson(res)) << "\n";
      } else {
        std::cout << "0 -\n";
      }
    } else if (op == "INSPECT_ZIP_BYTES") {
      size_t max_entries = dl::kMaxEntries;
      size_t max_cd_bytes = dl::kMaxCentralDirectoryBytes;
      uint64_t max_file_bytes = dl::kMaxArchiveFileBytes;
      std::string zip_hex;
      in >> max_entries >> max_cd_bytes >> max_file_bytes >> zip_hex;
      dl::ArchiveInspectOptions opts;
      opts.max_entries = max_entries;
      opts.max_central_directory_bytes = max_cd_bytes;
      opts.max_file_bytes = max_file_bytes;
      const std::string raw = FromHexStr(zip_hex);
      const auto res = dl::InspectZipBytes(raw, opts);
      std::cout << ToHexStr(ArchiveResultToJson(res)) << "\n";
    } else if (op == "INSPECT_ZIP_FILE") {
      size_t max_entries = dl::kMaxEntries;
      size_t max_cd_bytes = dl::kMaxCentralDirectoryBytes;
      uint64_t max_file_bytes = dl::kMaxArchiveFileBytes;
      std::string path_hex;
      in >> max_entries >> max_cd_bytes >> max_file_bytes >> path_hex;
      dl::ArchiveInspectOptions opts;
      opts.max_entries = max_entries;
      opts.max_central_directory_bytes = max_cd_bytes;
      opts.max_file_bytes = max_file_bytes;
      const auto res = dl::InspectZipFile(
          std::filesystem::path(FromHexStr(path_hex)), opts);
      std::cout << ToHexStr(ArchiveResultToJson(res)) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}
