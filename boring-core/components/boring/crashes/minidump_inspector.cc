// Copyright 2026 boring. BSD style license.

#include "components/boring/crashes/minidump_inspector.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <cwctype>
#include <fstream>
#include <sstream>
#include <system_error>
#include <utility>

#include "components/boring/session_guard/session_recovery_store.h"

namespace boring::crashes {

namespace {

constexpr std::array<std::string_view, 4> kAllowedBuckets = {
    "reports",
    "pending",
    "completed",
    "new",
};

constexpr uint16_t ReadLe16(std::span<const uint8_t> buf, size_t offset) {
  return static_cast<uint16_t>(buf[offset]) |
         (static_cast<uint16_t>(buf[offset + 1]) << 8);
}

constexpr uint32_t ReadLe32(std::span<const uint8_t> buf, size_t offset) {
  return static_cast<uint32_t>(buf[offset]) |
         (static_cast<uint32_t>(buf[offset + 1]) << 8) |
         (static_cast<uint32_t>(buf[offset + 2]) << 16) |
         (static_cast<uint32_t>(buf[offset + 3]) << 24);
}

constexpr uint64_t ReadLe64(std::span<const uint8_t> buf, size_t offset) {
  return static_cast<uint64_t>(ReadLe32(buf, offset)) |
         (static_cast<uint64_t>(ReadLe32(buf, offset + 4)) << 32);
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

char ToLowerAscii(char c) {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c - 'A' + 'a');
  }
  return c;
}

bool EndsWithDmpCaseInsensitive(std::string_view name) {
  if (name.size() < 5) {
    return false;
  }
  const std::string_view ext = name.substr(name.size() - 4);
  return ext[0] == '.' && ToLowerAscii(ext[1]) == 'd' &&
         ToLowerAscii(ext[2]) == 'm' && ToLowerAscii(ext[3]) == 'p';
}

bool IsAllowedBucket(std::string_view bucket) {
  for (std::string_view allowed : kAllowedBuckets) {
    if (bucket == allowed) {
      return true;
    }
  }
  return false;
}

bool IsSafeDumpFileName(std::string_view file_name) {
  if (file_name.empty() || file_name.size() > kMaxDumpIdLength) {
    return false;
  }
  if (file_name == "." || file_name == ".." || file_name.front() == '.') {
    return false;
  }
  if (file_name.find("..") != std::string_view::npos) {
    return false;
  }
  if (!EndsWithDmpCaseInsensitive(file_name)) {
    return false;
  }
  for (char c : file_name) {
    const bool ok = IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '.' ||
                    c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

bool SplitDumpId(std::string_view dump_id,
                 std::string_view* bucket_out,
                 std::string_view* file_name_out) {
  if (dump_id.empty() || dump_id.size() > kMaxDumpIdLength) {
    return false;
  }
  for (unsigned char c : dump_id) {
    if (c < 0x20u || c == 0x7Fu || c == '\\' || c == ':') {
      return false;
    }
  }
  if (dump_id.front() == '/' || dump_id.back() == '/') {
    return false;
  }
  const size_t slash = dump_id.find('/');
  if (slash == std::string_view::npos) {
    if (!IsSafeDumpFileName(dump_id)) {
      return false;
    }
    if (bucket_out) {
      *bucket_out = std::string_view();
    }
    if (file_name_out) {
      *file_name_out = dump_id;
    }
    return true;
  }
  // At most one slash: "<bucket>/<filename>.dmp".
  if (dump_id.find('/', slash + 1) != std::string_view::npos) {
    return false;
  }
  const std::string_view bucket = dump_id.substr(0, slash);
  const std::string_view file_name = dump_id.substr(slash + 1);
  if (!IsAllowedBucket(bucket) || !IsSafeDumpFileName(file_name)) {
    return false;
  }
  if (bucket_out) {
    *bucket_out = bucket;
  }
  if (file_name_out) {
    *file_name_out = file_name;
  }
  return true;
}

bool IsPathStrictlyInsideDir(const std::filesystem::path& base_dir,
                             const std::filesystem::path& candidate) {
  auto base_it = base_dir.begin();
  auto cand_it = candidate.begin();
  for (; base_it != base_dir.end(); ++base_it, ++cand_it) {
    if (cand_it == candidate.end()) {
      return false;
    }
#if defined(_WIN32)
    std::wstring a = base_it->wstring();
    std::wstring b = cand_it->wstring();
    std::transform(a.begin(), a.end(), a.begin(),
                   [](wchar_t ch) { return static_cast<wchar_t>(std::towlower(ch)); });
    std::transform(b.begin(), b.end(), b.begin(),
                   [](wchar_t ch) { return static_cast<wchar_t>(std::towlower(ch)); });
    if (a != b) {
      return false;
    }
#else
    if (*base_it != *cand_it) {
      return false;
    }
#endif
  }
  // Must have at least one component beneath base_dir.
  return cand_it != candidate.end();
}

void PopulateExceptionFields(MinidumpMetadata* meta,
                             std::span<const uint8_t> exc_header) {
  if (exc_header.size() < kMinidumpExceptionHeaderSize) {
    return;
  }
  // MINIDUMP_EXCEPTION_STREAM layout:
  //   0x00: uint32_t ThreadId
  //   0x04: uint32_t __alignment
  //   0x08: MINIDUMP_EXCEPTION.ExceptionCode (uint32_t)
  //   0x0C: MINIDUMP_EXCEPTION.ExceptionFlags (uint32_t)
  meta->has_exception = true;
  meta->exception_thread_id = ReadLe32(exc_header, 0);
  meta->exception_code = ReadLe32(exc_header, 8);
  meta->exception_code_hex = ExceptionCodeToHex(meta->exception_code);
  meta->exception_name = ExceptionCodeToName(meta->exception_code);
}

bool MatchesAsciiCaseInsensitiveAt(std::string_view text,
                                   size_t pos,
                                   std::string_view needle) {
  if (pos + needle.size() > text.size()) {
    return false;
  }
  for (size_t i = 0; i < needle.size(); ++i) {
    if (ToLowerAscii(text[pos + i]) != ToLowerAscii(needle[i])) {
      return false;
    }
  }
  return true;
}

bool IsTokenDelimiter(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' ||
         c == '\'' || c == '<' || c == '>' || c == '(' || c == ')' ||
         c == '[' || c == ']' || c == ',' || c == ';';
}

size_t FindTokenEnd(std::string_view s, size_t start) {
  size_t i = start;
  while (i < s.size() && !IsTokenDelimiter(s[i])) {
    ++i;
  }
  return i;
}

bool LooksLikeSchemeUrl(std::string_view s, size_t pos) {
  static constexpr std::array<std::string_view, 6> kSchemes = {
      "https://", "http://", "file://", "ftp://", "wss://", "ws://",
  };
  for (std::string_view scheme : kSchemes) {
    if (MatchesAsciiCaseInsensitiveAt(s, pos, scheme)) {
      return true;
    }
  }
  return false;
}

bool LooksLikeWindowsPath(std::string_view s, size_t pos) {
  if (pos + 3 <= s.size() && IsAsciiAlpha(s[pos]) && s[pos + 1] == ':' &&
      (s[pos + 2] == '\\' || s[pos + 2] == '/')) {
    return true;
  }
  if (pos + 2 <= s.size() && s[pos] == '\\' && s[pos + 1] == '\\') {
    return true;
  }
  return false;
}

bool LooksLikePosixUserPath(std::string_view s, size_t pos) {
  return MatchesAsciiCaseInsensitiveAt(s, pos, "/users/") ||
         MatchesAsciiCaseInsensitiveAt(s, pos, "/home/");
}

bool IsEmailLocalChar(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '.' || c == '_' ||
         c == '%' || c == '+' || c == '-';
}

bool IsEmailDomainChar(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c) || c == '.' || c == '-';
}

std::string RedactEmails(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  size_t i = 0;
  while (i < input.size()) {
    if (IsEmailLocalChar(input[i])) {
      size_t local_end = i;
      while (local_end < input.size() && IsEmailLocalChar(input[local_end])) {
        ++local_end;
      }
      if (local_end < input.size() && input[local_end] == '@' &&
          local_end + 1 < input.size()) {
        size_t dom_start = local_end + 1;
        size_t dom_end = dom_start;
        bool has_dot = false;
        while (dom_end < input.size() && IsEmailDomainChar(input[dom_end])) {
          if (input[dom_end] == '.') {
            has_dot = true;
          }
          ++dom_end;
        }
        // Trim trailing dots from domain punctuation.
        while (dom_end > dom_start && input[dom_end - 1] == '.') {
          --dom_end;
        }
        if (has_dot && dom_end > dom_start + 2) {
          out.append("[redacted-email]");
          i = dom_end;
          continue;
        }
      }
    }
    out.push_back(input[i]);
    ++i;
  }
  return out;
}

std::string RedactUsernameLiteral(std::string_view input,
                                  std::string_view username) {
  if (username.size() < 2) {
    return std::string(input);
  }
  std::string out;
  out.reserve(input.size());
  size_t i = 0;
  while (i < input.size()) {
    if (MatchesAsciiCaseInsensitiveAt(input, i, username)) {
      out.append("[redacted-user]");
      i += username.size();
    } else {
      out.push_back(input[i]);
      ++i;
    }
  }
  return out;
}

}  // namespace

std::string FormatUtcTimestampSeconds(uint64_t unix_seconds) {
  // Reject zero and absurd future timestamps beyond year 2500.
  if (unix_seconds == 0 || unix_seconds > 16725225600ULL) {
    return "unknown";
  }
  const std::time_t t = static_cast<std::time_t>(unix_seconds);
  std::tm utc_tm{};
#if defined(_WIN32)
  if (gmtime_s(&utc_tm, &t) != 0) {
    return "unknown";
  }
#else
  if (gmtime_r(&t, &utc_tm) == nullptr) {
    return "unknown";
  }
#endif
  char buf[32];
  const int n = std::snprintf(
      buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
      utc_tm.tm_year + 1900, utc_tm.tm_mon + 1, utc_tm.tm_mday,
      utc_tm.tm_hour, utc_tm.tm_min, utc_tm.tm_sec);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(buf)) {
    return "unknown";
  }
  return std::string(buf, static_cast<size_t>(n));
}

std::string FormatUtcTimestampMillis(int64_t unix_ms) {
  if (unix_ms <= 0) {
    return "unknown";
  }
  return FormatUtcTimestampSeconds(static_cast<uint64_t>(unix_ms / 1000));
}

std::string ExceptionCodeToHex(uint32_t code) {
  char buf[16];
  const int n = std::snprintf(buf, sizeof(buf), "0x%08X", code);
  if (n <= 0 || static_cast<size_t>(n) >= sizeof(buf)) {
    return "0x00000000";
  }
  return std::string(buf, static_cast<size_t>(n));
}

std::string ExceptionCodeToName(uint32_t code) {
  switch (code) {
    case 0x80000003u:
      return "EXCEPTION_BREAKPOINT";
    case 0x80000004u:
      return "EXCEPTION_SINGLE_STEP";
    case 0xC0000005u:
      return "EXCEPTION_ACCESS_VIOLATION";
    case 0xC0000006u:
      return "EXCEPTION_IN_PAGE_ERROR";
    case 0xC000001Du:
      return "EXCEPTION_ILLEGAL_INSTRUCTION";
    case 0xC0000094u:
      return "EXCEPTION_INT_DIVIDE_BY_ZERO";
    case 0xC0000096u:
      return "EXCEPTION_PRIV_INSTRUCTION";
    case 0xC00000FDu:
      return "EXCEPTION_STACK_OVERFLOW";
    case 0xC0000409u:
      return "STATUS_STACK_BUFFER_OVERRUN";
    case 0x40000015u:
      return "STATUS_FATAL_APP_EXIT";
    case 0xE0000008u:
      return "OUT_OF_MEMORY";
    default:
      return "UNKNOWN_EXCEPTION";
  }
}

MinidumpMetadata ParseMinidumpBytes(std::span<const uint8_t> data) {
  MinidumpMetadata meta;
  const size_t bounded_len = std::min(data.size(), kMaxMinidumpReadBytes);
  const std::span<const uint8_t> bounded = data.first(bounded_len);

  if (bounded.size() < kMinidumpHeaderSize) {
    meta.bytes_read = bounded.size();
    meta.error = "Minidump header is truncated (< 32 bytes).";
    return meta;
  }

  const uint32_t signature = ReadLe32(bounded, 0);
  if (signature != kMinidumpMagic) {
    meta.bytes_read = kMinidumpHeaderSize;
    meta.error = "Invalid minidump magic (expected MDMP).";
    return meta;
  }

  meta.format_version = ReadLe16(bounded, 4);
  meta.implementation_version = ReadLe16(bounded, 6);
  meta.stream_count = ReadLe32(bounded, 8);
  const uint32_t dir_rva = ReadLe32(bounded, 12);
  meta.time_date_stamp = ReadLe32(bounded, 20);
  meta.timestamp_utc = FormatUtcTimestampSeconds(meta.time_date_stamp);
  meta.flags = ReadLe64(bounded, 24);
  meta.bytes_read = kMinidumpHeaderSize;

  if (meta.stream_count > kMaxMinidumpStreams) {
    meta.error = "Minidump stream count exceeds bounded metadata limit.";
    return meta;
  }

  if (meta.stream_count > 0) {
    const size_t dir_bytes =
        static_cast<size_t>(meta.stream_count) * kMinidumpDirectoryEntrySize;
    if (dir_rva < kMinidumpHeaderSize || dir_rva > bounded.size() ||
        dir_bytes > bounded.size() - dir_rva ||
        meta.bytes_read + dir_bytes > kMaxMinidumpReadBytes) {
      meta.error = "Minidump stream directory is out of bounded header range.";
      return meta;
    }

    meta.bytes_read += dir_bytes;
    for (uint32_t i = 0; i < meta.stream_count; ++i) {
      const size_t entry_off =
          static_cast<size_t>(dir_rva) +
          static_cast<size_t>(i) * kMinidumpDirectoryEntrySize;
      const uint32_t stream_type = ReadLe32(bounded, entry_off);
      const uint32_t data_size = ReadLe32(bounded, entry_off + 4);
      const uint32_t rva = ReadLe32(bounded, entry_off + 8);

      // Strictly parse ONLY ExceptionStream (type 6) 16-byte header.
      // Never inspect memory, stack, thread, or module streams.
      if (stream_type == kMinidumpStreamTypeException &&
          data_size >= kMinidumpExceptionHeaderSize && rva <= bounded.size() &&
          kMinidumpExceptionHeaderSize <= bounded.size() - rva &&
          meta.bytes_read + kMinidumpExceptionHeaderSize <=
              kMaxMinidumpReadBytes) {
        PopulateExceptionFields(
            &meta, bounded.subspan(rva, kMinidumpExceptionHeaderSize));
        meta.bytes_read += kMinidumpExceptionHeaderSize;
        break;
      }
    }
  }

  meta.valid = true;
  return meta;
}

MinidumpMetadata InspectMinidumpFile(const std::filesystem::path& file_path) {
  MinidumpMetadata meta;
  std::error_code ec;
  const std::filesystem::file_status st =
      std::filesystem::symlink_status(file_path, ec);
  if (ec || !std::filesystem::exists(st)) {
    meta.error = "Minidump file not found.";
    return meta;
  }
  if (std::filesystem::is_symlink(st) ||
      !std::filesystem::is_regular_file(st)) {
    meta.error = "Refused non-regular or symlink minidump path.";
    return meta;
  }

  const uint64_t file_size = std::filesystem::file_size(file_path, ec);
  if (ec || file_size < kMinidumpHeaderSize) {
    meta.error = "Minidump file is truncated (< 32 bytes).";
    return meta;
  }

  std::ifstream in(file_path, std::ios::binary);
  if (!in.is_open()) {
    meta.error = "Unable to open minidump file for reading.";
    return meta;
  }

  std::array<uint8_t, kMinidumpHeaderSize> header{};
  in.read(reinterpret_cast<char*>(header.data()),
          static_cast<std::streamsize>(header.size()));
  const size_t header_got = static_cast<size_t>(in.gcount());
  meta.bytes_read = header_got;
  if (header_got < kMinidumpHeaderSize) {
    meta.error = "Minidump header read failed.";
    return meta;
  }

  if (ReadLe32(header, 0) != kMinidumpMagic) {
    meta.error = "Invalid minidump magic (expected MDMP).";
    return meta;
  }

  meta.format_version = ReadLe16(header, 4);
  meta.implementation_version = ReadLe16(header, 6);
  meta.stream_count = ReadLe32(header, 8);
  const uint32_t dir_rva = ReadLe32(header, 12);
  meta.time_date_stamp = ReadLe32(header, 20);
  meta.timestamp_utc = FormatUtcTimestampSeconds(meta.time_date_stamp);
  meta.flags = ReadLe64(header, 24);

  if (meta.stream_count > kMaxMinidumpStreams) {
    meta.error = "Minidump stream count exceeds bounded metadata limit.";
    return meta;
  }

  if (meta.stream_count > 0) {
    const size_t dir_bytes =
        static_cast<size_t>(meta.stream_count) * kMinidumpDirectoryEntrySize;
    if (dir_rva < kMinidumpHeaderSize || dir_rva > file_size ||
        dir_bytes > file_size - dir_rva ||
        meta.bytes_read + dir_bytes > kMaxMinidumpReadBytes) {
      meta.error = "Minidump stream directory is out of bounded range.";
      return meta;
    }

    std::vector<uint8_t> dir_buf(dir_bytes);
    in.seekg(static_cast<std::streamoff>(dir_rva), std::ios::beg);
    in.read(reinterpret_cast<char*>(dir_buf.data()),
            static_cast<std::streamsize>(dir_buf.size()));
    const size_t dir_got = static_cast<size_t>(in.gcount());
    meta.bytes_read += dir_got;
    if (dir_got < dir_bytes) {
      meta.error = "Minidump stream directory read truncated.";
      return meta;
    }

    for (uint32_t i = 0; i < meta.stream_count; ++i) {
      const size_t off = static_cast<size_t>(i) * kMinidumpDirectoryEntrySize;
      const uint32_t stream_type = ReadLe32(dir_buf, off);
      const uint32_t data_size = ReadLe32(dir_buf, off + 4);
      const uint32_t rva = ReadLe32(dir_buf, off + 8);
      if (stream_type != kMinidumpStreamTypeException) {
        continue;
      }
      // Strictly read ONLY the 16-byte exception header (ThreadId +
      // ExceptionCode + ExceptionFlags). Never read stack/heap/module memory.
      if (data_size >= kMinidumpExceptionHeaderSize && rva <= file_size &&
          kMinidumpExceptionHeaderSize <= file_size - rva &&
          meta.bytes_read + kMinidumpExceptionHeaderSize <=
              kMaxMinidumpReadBytes) {
        std::array<uint8_t, kMinidumpExceptionHeaderSize> exc_buf{};
        in.seekg(static_cast<std::streamoff>(rva), std::ios::beg);
        in.read(reinterpret_cast<char*>(exc_buf.data()),
                static_cast<std::streamsize>(exc_buf.size()));
        const size_t exc_got = static_cast<size_t>(in.gcount());
        meta.bytes_read += exc_got;
        if (exc_got == kMinidumpExceptionHeaderSize) {
          PopulateExceptionFields(&meta, exc_buf);
        }
      }
      break;
    }
  }

  meta.valid = true;
  return meta;
}

bool IsValidCrashDumpId(std::string_view dump_id) {
  return SplitDumpId(dump_id, nullptr, nullptr);
}

std::optional<std::filesystem::path> ResolveSafeCrashDumpPath(
    const std::filesystem::path& crashpad_dir,
    std::string_view dump_id) {
  if (crashpad_dir.empty()) {
    return std::nullopt;
  }
  std::string_view bucket;
  std::string_view file_name;
  if (!SplitDumpId(dump_id, &bucket, &file_name)) {
    return std::nullopt;
  }

  std::error_code ec;
  const std::filesystem::file_status root_st =
      std::filesystem::symlink_status(crashpad_dir, ec);
  if (ec || !std::filesystem::exists(root_st) ||
      std::filesystem::is_symlink(root_st) ||
      !std::filesystem::is_directory(root_st)) {
    return std::nullopt;
  }

  const std::filesystem::path canonical_root =
      std::filesystem::canonical(crashpad_dir, ec);
  if (ec || canonical_root.empty()) {
    return std::nullopt;
  }

  std::filesystem::path target_dir = canonical_root;
  if (!bucket.empty()) {
    target_dir /= std::filesystem::path(std::string(bucket));
    const std::filesystem::file_status bucket_st =
        std::filesystem::symlink_status(target_dir, ec);
    if (ec || !std::filesystem::exists(bucket_st) ||
        std::filesystem::is_symlink(bucket_st) ||
        !std::filesystem::is_directory(bucket_st)) {
      return std::nullopt;
    }
  }

  const std::filesystem::path candidate =
      target_dir / std::filesystem::path(std::string(file_name));
  const std::filesystem::file_status file_st =
      std::filesystem::symlink_status(candidate, ec);
  if (ec || !std::filesystem::exists(file_st) ||
      std::filesystem::is_symlink(file_st) ||
      !std::filesystem::is_regular_file(file_st)) {
    return std::nullopt;
  }

  const std::filesystem::path canonical_target =
      std::filesystem::canonical(candidate, ec);
  if (ec || !IsPathStrictlyInsideDir(canonical_root, canonical_target)) {
    return std::nullopt;
  }

  return canonical_target;
}

std::vector<CrashDumpRecord> ScanCrashpadDirectory(
    const std::filesystem::path& crashpad_dir,
    size_t max_entries) {
  std::vector<CrashDumpRecord> records;
  if (crashpad_dir.empty() || max_entries == 0) {
    return records;
  }

  std::error_code ec;
  const std::filesystem::file_status root_st =
      std::filesystem::symlink_status(crashpad_dir, ec);
  if (ec || !std::filesystem::exists(root_st) ||
      std::filesystem::is_symlink(root_st) ||
      !std::filesystem::is_directory(root_st)) {
    return records;
  }

  const auto scan_dir = [&](const std::filesystem::path& dir,
                            std::string_view bucket) {
    std::error_code dir_ec;
    const std::filesystem::file_status dst =
        std::filesystem::symlink_status(dir, dir_ec);
    if (dir_ec || !std::filesystem::exists(dst) ||
        std::filesystem::is_symlink(dst) ||
        !std::filesystem::is_directory(dst)) {
      return;
    }

    for (const auto& entry :
         std::filesystem::directory_iterator(dir, dir_ec)) {
      if (dir_ec) {
        break;
      }
      std::error_code item_ec;
      const std::filesystem::file_status fst =
          std::filesystem::symlink_status(entry.path(), item_ec);
      if (item_ec || std::filesystem::is_symlink(fst) ||
          !std::filesystem::is_regular_file(fst)) {
        continue;
      }
      const std::u8string raw_u8 = entry.path().filename().u8string();
      const std::string fname(reinterpret_cast<const char*>(raw_u8.data()),
                              raw_u8.size());
      if (!IsSafeDumpFileName(fname)) {
        continue;
      }

      CrashDumpRecord rec;
      rec.bucket = bucket.empty() ? "root" : std::string(bucket);
      rec.file_name = fname;
      rec.id = bucket.empty() ? fname : (std::string(bucket) + "/" + fname);
      rec.file_size_bytes =
          std::filesystem::file_size(entry.path(), item_ec);
      if (item_ec) {
        rec.file_size_bytes = 0;
      }
      rec.metadata = InspectMinidumpFile(entry.path());
      records.push_back(std::move(rec));
    }
  };

  for (std::string_view bucket : kAllowedBuckets) {
    scan_dir(crashpad_dir / std::filesystem::path(std::string(bucket)), bucket);
  }
  scan_dir(crashpad_dir, std::string_view());

  std::sort(records.begin(), records.end(),
            [](const CrashDumpRecord& a, const CrashDumpRecord& b) {
              if (a.metadata.time_date_stamp != b.metadata.time_date_stamp) {
                return a.metadata.time_date_stamp > b.metadata.time_date_stamp;
              }
              return a.id < b.id;
            });

  if (records.size() > max_entries) {
    records.resize(max_entries);
  }
  return records;
}

bool DeleteLocalCrashDump(const std::filesystem::path& crashpad_dir,
                          std::string_view dump_id) {
  const std::optional<std::filesystem::path> safe_path =
      ResolveSafeCrashDumpPath(crashpad_dir, dump_id);
  if (!safe_path.has_value()) {
    return false;
  }
  std::error_code ec;
  return std::filesystem::remove(*safe_path, ec) && !ec;
}

SessionCrashHistory LoadSessionCrashHistory(std::string_view profile_dir_utf8,
                                            int64_t now_ms) {
  SessionCrashHistory history;
  if (profile_dir_utf8.empty()) {
    return history;
  }

  session_guard::CrashLoopTracker tracker;
  session_guard::RecoveryLoadOptions opts;
  // Strictly read-only inspection: never quarantine or modify files on disk.
  opts.quarantine_corrupt_file = false;

  const session_guard::RecoveryIoStatus status =
      session_guard::LoadCrashStateFile(profile_dir_utf8, &tracker, opts);
  if (status == session_guard::RecoveryIoStatus::kNotFound ||
      status == session_guard::RecoveryIoStatus::kCorrupt ||
      status == session_guard::RecoveryIoStatus::kIoError) {
    return history;
  }

  history.available = true;
  history.session_active = tracker.session_active();
  history.last_startup_ms = tracker.last_startup_ms();
  history.last_clean_shutdown_ms = tracker.last_clean_shutdown_ms();
  history.last_startup_utc = FormatUtcTimestampMillis(history.last_startup_ms);
  history.last_clean_shutdown_utc =
      FormatUtcTimestampMillis(history.last_clean_shutdown_ms);
  history.recent_unclean_timestamps_ms = tracker.recent_unclean_timestamps_ms();
  history.recent_unclean_timestamps_utc.reserve(
      history.recent_unclean_timestamps_ms.size());
  for (int64_t ts : history.recent_unclean_timestamps_ms) {
    history.recent_unclean_timestamps_utc.push_back(
        FormatUtcTimestampMillis(ts));
  }
  history.recent_crash_count = tracker.RecentCrashCount(now_ms);
  history.crash_loop_detected = tracker.IsCrashLoop(now_ms);
  return history;
}

std::string SanitizeForBugReport(std::string_view raw,
                                 std::string_view redact_username) {
  std::string cleaned;
  cleaned.reserve(raw.size());

  size_t i = 0;
  while (i < raw.size()) {
    const unsigned char ch = static_cast<unsigned char>(raw[i]);
    if (ch < 0x20u || ch == 0x7Fu) {
      if (ch == '\t' || ch == '\r' || ch == '\n') {
        cleaned.push_back(' ');
      }
      ++i;
      continue;
    }

    if (LooksLikeSchemeUrl(raw, i)) {
      cleaned.append("[redacted-url]");
      i = FindTokenEnd(raw, i);
      continue;
    }

    if (LooksLikeWindowsPath(raw, i)) {
      cleaned.append("[redacted-path]");
      i = FindTokenEnd(raw, i);
      continue;
    }

    if (LooksLikePosixUserPath(raw, i)) {
      cleaned.append("[redacted-path]");
      i = FindTokenEnd(raw, i);
      continue;
    }

    cleaned.push_back(raw[i]);
    ++i;
  }

  cleaned = RedactEmails(cleaned);
  cleaned = RedactUsernameLiteral(cleaned, redact_username);

  // Trim leading/trailing spaces.
  size_t start = 0;
  while (start < cleaned.size() && cleaned[start] == ' ') {
    ++start;
  }
  size_t end = cleaned.size();
  while (end > start && cleaned[end - 1] == ' ') {
    --end;
  }
  return cleaned.substr(start, end - start);
}

std::string FormatPrivacySafeBugReport(const BugReportContext& context) {
  const auto clean = [&](std::string_view value,
                         std::string_view fallback) -> std::string {
    std::string s = SanitizeForBugReport(value, context.redact_username);
    return s.empty() ? std::string(fallback) : s;
  };

  std::ostringstream out;
  out << "Boring Browser Local Crash Report (Privacy-Safe)\n";
  out << "================================================\n";
  out << "Uploads: disabled (local-only inspector; nothing was sent)\n";
  out << "Boring Version: " << clean(context.boring_version, "unknown") << "\n";
  out << "Chromium Version: " << clean(context.chromium_version, "unknown")
      << "\n";
  out << "OS: " << clean(context.os_version, "unknown") << "\n";
  out << "Architecture: " << clean(context.architecture, "unknown") << "\n";

  out << "Enabled Boring Switches: ";
  if (context.enabled_switches.empty()) {
    out << "none\n";
  } else {
    bool first = true;
    for (const std::string& sw : context.enabled_switches) {
      const std::string sanitized = clean(sw, "");
      if (sanitized.empty()) {
        continue;
      }
      if (!first) {
        out << ", ";
      }
      out << sanitized;
      first = false;
    }
    if (first) {
      out << "none";
    }
    out << "\n";
  }

  out << "\nLocal Minidump Metadata (" << context.dumps.size() << "):\n";
  if (context.dumps.empty()) {
    out << "  (no local minidumps found)\n";
  } else {
    for (const CrashDumpRecord& dump : context.dumps) {
      out << "  - id=" << clean(dump.id, "unknown")
          << " | bucket=" << clean(dump.bucket, "unknown")
          << " | size=" << dump.file_size_bytes << "B";
      if (dump.metadata.valid) {
        out << " | time_utc=" << clean(dump.metadata.timestamp_utc, "unknown")
            << " | mdmp_ver=" << dump.metadata.format_version
            << " | streams=" << dump.metadata.stream_count;
        if (dump.metadata.has_exception) {
          out << " | exception="
              << clean(dump.metadata.exception_code_hex, "0x00000000") << " ("
              << clean(dump.metadata.exception_name, "UNKNOWN_EXCEPTION") << ")"
              << " | thread=" << dump.metadata.exception_thread_id;
        } else {
          out << " | exception=none";
        }
      } else {
        out << " | status=invalid ("
            << clean(dump.metadata.error, "unreadable header") << ")";
      }
      out << "\n";
    }
  }

  out << "\nSession Recovery Crash-Loop History:\n";
  if (!context.session_history.available) {
    out << "  (no local crash-loop state recorded)\n";
  } else {
    out << "  recent_unclean_startups: "
        << context.session_history.recent_crash_count << "\n";
    out << "  crash_loop_detected: "
        << (context.session_history.crash_loop_detected ? "yes" : "no") << "\n";
    out << "  last_startup_utc: "
        << clean(context.session_history.last_startup_utc, "unknown") << "\n";
    out << "  last_clean_shutdown_utc: "
        << clean(context.session_history.last_clean_shutdown_utc, "unknown")
        << "\n";
    if (!context.session_history.recent_unclean_timestamps_utc.empty()) {
      out << "  unclean_timestamps_utc: ";
      for (size_t i = 0;
           i < context.session_history.recent_unclean_timestamps_utc.size();
           ++i) {
        if (i > 0) {
          out << ", ";
        }
        out << clean(context.session_history.recent_unclean_timestamps_utc[i],
                     "unknown");
      }
      out << "\n";
    }
  }

  out << "\nPrivacy Guarantee: No URLs, no usernames, no file paths, and no "
         "stack or heap memory are included.\n";
  return out.str();
}

}  // namespace boring::crashes
