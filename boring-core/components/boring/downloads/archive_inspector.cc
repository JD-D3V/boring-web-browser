// Copyright 2026 boring. BSD style license.

#include "components/boring/downloads/archive_inspector.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::downloads {

namespace {

constexpr uint32_t kSigCentralDirHeader = 0x02014b50u;
constexpr uint32_t kSigEocd = 0x06054b50u;
constexpr uint32_t kSigZip64Eocd = 0x06064b50u;
constexpr uint32_t kSigZip64Locator = 0x07064b50u;

constexpr uint64_t kEocdMinSize = 22u;
constexpr uint64_t kZip64LocatorSize = 20u;
constexpr uint64_t kZip64EocdMinSize = 56u;
constexpr uint64_t kZip64EocdMinRecordSize = 44u;
constexpr uint64_t kCdfhMinSize = 46u;
constexpr uint64_t kLocalHeaderMinSize = 30u;
constexpr uint64_t kMaxZipCommentBytes = 65535u;

constexpr uint16_t kZip64Sentinel16 = 0xFFFFu;
constexpr uint32_t kZip64Sentinel32 = 0xFFFFFFFFu;

constexpr uint16_t kGpFlagEncrypted = 0x0001u;
constexpr uint16_t kGpFlagStrongEncrypted = 0x0040u;
constexpr uint16_t kCompressionMethodAes = 99u;

constexpr uint16_t kExtraTagZip64 = 0x0001u;
constexpr uint16_t kExtraTagUnicodePath = 0x7075u;

// High-risk Windows executable, script, shortcut, and mountable disk-image
// extensions commonly hidden inside downloaded ZIP lures.
constexpr std::string_view kDangerousExtensions[] = {
    "exe", "scr", "dll", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js",
    "jse", "wsf", "hta", "lnk", "iso", "img", "vhd", "vhdx", "chm", "msc",
    "com", "pif", "wsh", "cpl", "reg", "msp",
};

// Benign document, media, and lure-noun inner extensions abused in
// double-extension disguises such as "report.pdf.exe" or "acme.invoice.lnk".
constexpr std::string_view kDisguiseInnerExtensions[] = {
    "pdf",      "doc",     "docx",   "xls",      "xlsx",    "ppt",
    "pptx",     "rtf",     "odt",    "ods",      "txt",     "csv",
    "jpg",      "jpeg",    "png",    "gif",      "bmp",     "webp",
    "svg",      "tiff",    "mp3",    "mp4",      "mov",     "avi",
    "wav",      "html",    "htm",    "xml",      "ics",     "eml",
    "msg",      "invoice", "receipt", "statement", "document", "report",
    "contract", "order",   "tax",    "payroll",  "photo",   "scan",
};

uint16_t ReadLe16(const uint8_t* p) {
  return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                               (static_cast<uint16_t>(p[1]) << 8u));
}

uint32_t ReadLe32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8u) |
         (static_cast<uint32_t>(p[2]) << 16u) |
         (static_cast<uint32_t>(p[3]) << 24u);
}

uint64_t ReadLe64(const uint8_t* p) {
  return static_cast<uint64_t>(ReadLe32(p)) |
         (static_cast<uint64_t>(ReadLe32(p + 4)) << 32u);
}

bool CheckedRangeWithin(uint64_t offset, uint64_t length, uint64_t limit) {
  return offset <= limit && length <= (limit - offset);
}

uint64_t SaturatingAdd(uint64_t a, uint64_t b) {
  const uint64_t max_u64 = std::numeric_limits<uint64_t>::max();
  return (a > max_u64 - b) ? max_u64 : (a + b);
}

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

std::string LowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(AsciiLower(c));
  }
  return out;
}

template <size_t N>
bool OneOf(std::string_view value, const std::string_view (&list)[N]) {
  for (std::string_view item : list) {
    if (value == item) {
      return true;
    }
  }
  return false;
}

// Detects Unicode bidirectional override/embedding/isolate control characters
// (U+202A..U+202E, U+2066..U+2069, U+061C) used in RLO filename spoofing.
bool ContainsBidiControl(std::string_view s) {
  for (size_t i = 0; i < s.size(); ++i) {
    const unsigned char b0 = static_cast<unsigned char>(s[i]);
    if (b0 == 0xD8u && i + 1 < s.size()) {
      const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
      if (b1 == 0x9Cu) {
        return true;  // U+061C Arabic Letter Mark
      }
    }
    if (b0 == 0xE2u && i + 2 < s.size()) {
      const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
      if ((b1 == 0x80u && b2 >= 0xAAu && b2 <= 0xAEu) ||
          (b1 == 0x81u && b2 >= 0xA6u && b2 <= 0xA9u)) {
        return true;
      }
    }
  }
  return false;
}

// Detects ZipSlip path traversal: parent segments (".."), absolute Unix/Windows
// roots ("/", "\"), UNC/device paths ("\\server\...", "//server/..."), and
// Windows drive-letter paths ("C:\...", "C:/...", "C:evil.exe").
bool HasPathTraversal(std::string_view name) {
  if (name.empty()) {
    return false;
  }
  if (name.front() == '/' || name.front() == '\\') {
    return true;
  }
  if (name.size() >= 2 && IsAsciiAlpha(name[0]) && name[1] == ':') {
    return true;
  }

  size_t pos = 0;
  while (pos <= name.size()) {
    const size_t sep = name.find_first_of("/\\", pos);
    std::string_view seg = (sep == std::string_view::npos)
                               ? name.substr(pos)
                               : name.substr(pos, sep - pos);
    // Strip trailing ASCII spaces Windows ignores on directory segments.
    while (!seg.empty() && (seg.back() == ' ' || seg.back() == '\t')) {
      seg.remove_suffix(1);
    }
    if (seg == "..") {
      return true;
    }
    if (sep == std::string_view::npos) {
      break;
    }
    pos = sep + 1;
  }
  return false;
}

std::string_view StripPaddingAndCopyNumber(std::string_view stem) {
  auto trim_right = [](std::string_view v) {
    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) {
      v.remove_suffix(1);
    }
    return v;
  };
  stem = trim_right(stem);
  if (stem.size() >= 3 && stem.back() == ')') {
    const size_t open = stem.rfind('(');
    if (open != std::string_view::npos && open + 1 < stem.size() - 1) {
      bool all_digits = true;
      for (size_t i = open + 1; i < stem.size() - 1; ++i) {
        if (!IsAsciiDigit(stem[i])) {
          all_digits = false;
          break;
        }
      }
      if (all_digits) {
        stem = trim_right(stem.substr(0, open));
      }
    }
  }
  return stem;
}

struct NameThreatAnalysis {
  uint32_t flags = kThreatNone;
  std::string detected_extension;
};

void AnalyzeSinglePathName(std::string_view raw_name,
                           bool is_directory_entry,
                           NameThreatAnalysis* out) {
  if (raw_name.empty()) {
    return;
  }

  const size_t nul_pos = raw_name.find('\0');
  if (nul_pos != std::string_view::npos) {
    out->flags |= kThreatNullByteInName;
    // Inspect both the pre-NUL prefix (which C/Win32 APIs see) and full view.
    AnalyzeSinglePathName(raw_name.substr(0, nul_pos), is_directory_entry, out);
  }

  if (HasPathTraversal(raw_name)) {
    out->flags |= kThreatPathTraversal;
  }
  if (ContainsBidiControl(raw_name)) {
    out->flags |= kThreatBidiSpoofing;
  }

  if (is_directory_entry) {
    return;
  }

  // Extract basename after the last '/' or '\'.
  std::string_view base = raw_name;
  const size_t slash = base.find_last_of("/\\");
  if (slash != std::string_view::npos) {
    base.remove_prefix(slash + 1);
  }

  // Strip trailing dots/spaces Windows silently ignores on execution.
  while (!base.empty() &&
         (base.back() == ' ' || base.back() == '\t' || base.back() == '.')) {
    base.remove_suffix(1);
  }

  const size_t last_dot = base.find_last_of('.');
  if (last_dot == std::string_view::npos || last_dot + 1 >= base.size()) {
    return;
  }

  const std::string outer_ext = LowerAscii(base.substr(last_dot + 1));
  if (!OneOf(outer_ext, kDangerousExtensions)) {
    return;
  }

  out->flags |= kThreatHiddenExecutable;
  if (out->detected_extension.empty()) {
    out->detected_extension = "." + outer_ext;
  }

  // Check for double-extension disguise (e.g. invoice.pdf.exe,
  // statement.invoice.lnk, receipt.pdf (1).scr).
  const std::string_view stem =
      StripPaddingAndCopyNumber(base.substr(0, last_dot));
  const size_t prev_dot = stem.find_last_of('.');
  if (prev_dot != std::string_view::npos && prev_dot > 0 &&
      prev_dot + 1 < stem.size()) {
    const std::string inner_ext = LowerAscii(stem.substr(prev_dot + 1));
    if (OneOf(inner_ext, kDisguiseInnerExtensions)) {
      out->flags |= kThreatDoubleExtension;
    }
  }
}

bool IsSuspiciousZipBombRatio(uint64_t compressed, uint64_t uncompressed) {
  if (uncompressed < kZipBombMinUncompressedBytes) {
    return false;
  }
  if (compressed == 0u) {
    return true;
  }
  return (uncompressed / compressed) >= kZipBombMinRatio;
}

class RandomAccessReader {
 public:
  virtual ~RandomAccessReader() = default;
  virtual uint64_t Size() const = 0;
  virtual bool ReadAt(uint64_t offset, uint8_t* dst, size_t len) = 0;
};

class SpanReader final : public RandomAccessReader {
 public:
  explicit SpanReader(std::span<const uint8_t> data) : data_(data) {}

  uint64_t Size() const override { return static_cast<uint64_t>(data_.size()); }

  bool ReadAt(uint64_t offset, uint8_t* dst, size_t len) override {
    if (!CheckedRangeWithin(offset, static_cast<uint64_t>(len), Size())) {
      return false;
    }
    if (len == 0) {
      return true;
    }
    const auto* src = data_.data() + static_cast<size_t>(offset);
    std::copy_n(src, len, dst);
    return true;
  }

 private:
  std::span<const uint8_t> data_;
};

class FileReader final : public RandomAccessReader {
 public:
  FileReader(std::ifstream stream, uint64_t size)
      : stream_(std::move(stream)), size_(size) {}

  uint64_t Size() const override { return size_; }

  bool ReadAt(uint64_t offset, uint8_t* dst, size_t len) override {
    if (!CheckedRangeWithin(offset, static_cast<uint64_t>(len), size_)) {
      return false;
    }
    if (len == 0) {
      return true;
    }
    if (offset >
        static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max())) {
      return false;
    }
    stream_.clear();
    stream_.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!stream_.good()) {
      return false;
    }
    stream_.read(reinterpret_cast<char*>(dst),
                 static_cast<std::streamsize>(len));
    return stream_.gcount() == static_cast<std::streamsize>(len);
  }

 private:
  std::ifstream stream_;
  uint64_t size_ = 0;
};

struct ResolvedCentralDirectory {
  bool ok = false;
  bool is_zip64 = false;
  uint64_t total_entries = 0;
  uint64_t cd_size = 0;
  uint64_t cd_offset = 0;
  uint64_t cd_limit = 0;
  std::string error;
};

ResolvedCentralDirectory ResolveEocdCandidate(RandomAccessReader* reader,
                                              const uint8_t* eocd,
                                              uint64_t eocd_offset) {
  ResolvedCentralDirectory res;
  const uint16_t disk_number = ReadLe16(eocd + 4);
  const uint16_t cd_start_disk = ReadLe16(eocd + 6);
  const uint16_t entries_on_disk = ReadLe16(eocd + 8);
  const uint16_t total_entries_16 = ReadLe16(eocd + 10);
  const uint32_t cd_size_32 = ReadLe32(eocd + 12);
  const uint32_t cd_offset_32 = ReadLe32(eocd + 16);

  const bool requires_zip64 =
      disk_number == kZip64Sentinel16 || cd_start_disk == kZip64Sentinel16 ||
      entries_on_disk == kZip64Sentinel16 ||
      total_entries_16 == kZip64Sentinel16 ||
      cd_size_32 == kZip64Sentinel32 || cd_offset_32 == kZip64Sentinel32;

  bool has_zip64_locator = false;
  uint8_t locator[kZip64LocatorSize] = {};
  if (eocd_offset >= kZip64LocatorSize) {
    const uint64_t locator_offset = eocd_offset - kZip64LocatorSize;
    if (reader->ReadAt(locator_offset, locator, sizeof(locator)) &&
        ReadLe32(locator) == kSigZip64Locator) {
      has_zip64_locator = true;
    }
  }

  if (requires_zip64 && !has_zip64_locator) {
    res.error = "missing_zip64_eocd_locator";
    return res;
  }

  if (has_zip64_locator) {
    const uint64_t locator_offset = eocd_offset - kZip64LocatorSize;
    const uint32_t z64_eocd_disk = ReadLe32(locator + 4);
    const uint64_t z64_eocd_offset = ReadLe64(locator + 8);
    const uint32_t total_disks = ReadLe32(locator + 16);

    bool valid_z64_record = false;
    uint8_t z64[kZip64EocdMinSize] = {};
    if (CheckedRangeWithin(z64_eocd_offset, kZip64EocdMinSize,
                           locator_offset) &&
        reader->ReadAt(z64_eocd_offset, z64, sizeof(z64)) &&
        ReadLe32(z64) == kSigZip64Eocd) {
      valid_z64_record = true;
    }

    if (!valid_z64_record) {
      if (requires_zip64) {
        res.error = "invalid_or_truncated_zip64_eocd";
        return res;
      }
      // False-positive PK\x06\x07 sequence inside preceding entry comment when
      // EOCD has no ZIP64 sentinels: fall through to standard ZIP32 parsing.
    } else {
      if (z64_eocd_disk != 0u || (total_disks != 0u && total_disks != 1u)) {
        res.error = "multi_disk_zip64_unsupported";
        return res;
      }
      const uint64_t z64_record_size = ReadLe64(z64 + 4);
      const uint64_t max_z64_body = locator_offset - z64_eocd_offset - 12u;
      if (z64_record_size < kZip64EocdMinRecordSize ||
          z64_record_size > max_z64_body) {
        res.error = "invalid_zip64_eocd_record_size";
        return res;
      }
      const uint32_t z64_disk = ReadLe32(z64 + 16);
      const uint32_t z64_cd_disk = ReadLe32(z64 + 20);
      const uint64_t z64_entries_on_disk = ReadLe64(z64 + 24);
      const uint64_t z64_total_entries = ReadLe64(z64 + 32);
      const uint64_t z64_cd_size = ReadLe64(z64 + 40);
      const uint64_t z64_cd_offset = ReadLe64(z64 + 48);

      if (z64_disk != 0u || z64_cd_disk != 0u) {
        res.error = "multi_disk_zip64_unsupported";
        return res;
      }
      if (z64_entries_on_disk != z64_total_entries) {
        res.error = "zip64_entry_count_mismatch";
        return res;
      }
      if (total_entries_16 != kZip64Sentinel16 &&
          total_entries_16 != z64_total_entries) {
        res.error = "zip64_eocd_entry_count_conflict";
        return res;
      }
      if (cd_size_32 != kZip64Sentinel32 && cd_size_32 != z64_cd_size) {
        res.error = "zip64_eocd_cd_size_conflict";
        return res;
      }
      if (cd_offset_32 != kZip64Sentinel32 && cd_offset_32 != z64_cd_offset) {
        res.error = "zip64_eocd_cd_offset_conflict";
        return res;
      }
      if (!CheckedRangeWithin(z64_cd_offset, z64_cd_size, z64_eocd_offset)) {
        res.error = "zip64_central_directory_out_of_bounds";
        return res;
      }

      res.ok = true;
      res.is_zip64 = true;
      res.total_entries = z64_total_entries;
      res.cd_size = z64_cd_size;
      res.cd_offset = z64_cd_offset;
      res.cd_limit = z64_eocd_offset;
      return res;
    }
  }

  // Standard ZIP32 validation.
  if (disk_number != 0u || cd_start_disk != 0u) {
    res.error = "multi_disk_archive_unsupported";
    return res;
  }
  if (entries_on_disk != total_entries_16) {
    res.error = "eocd_entry_count_mismatch";
    return res;
  }
  if (!CheckedRangeWithin(cd_offset_32, cd_size_32, eocd_offset)) {
    res.error = "central_directory_out_of_bounds";
    return res;
  }

  res.ok = true;
  res.is_zip64 = false;
  res.total_entries = total_entries_16;
  res.cd_size = cd_size_32;
  res.cd_offset = cd_offset_32;
  res.cd_limit = eocd_offset;
  return res;
}

ArchiveInspectionResult MakeCorruptResult(uint64_t archive_size,
                                          std::string parse_error) {
  ArchiveInspectionResult out;
  out.verdict = ArchiveVerdict::kCorruptOrTruncated;
  out.archive_size_bytes = archive_size;
  out.parse_error = std::move(parse_error);
  out.summary =
      "This ZIP file appears to be damaged, incomplete, or malformed and "
      "could not be verified.";
  out.warnings.push_back(out.summary);
  return out;
}

void PopulateWarningsAndVerdict(ArchiveInspectionResult* out) {
  const uint32_t f = out->threat_flags;

  const bool has_dangerous =
      (f & (kThreatHiddenExecutable | kThreatDoubleExtension |
            kThreatBidiSpoofing | kThreatPathTraversal |
            kThreatEncryptedExecutable | kThreatNullByteInName)) != 0u;
  const bool has_caution =
      (f & (kThreatEncryptedEntry | kThreatEntryLimitExceeded |
            kThreatZipBombSuspected)) != 0u;

  if (has_dangerous) {
    out->verdict = ArchiveVerdict::kDangerous;
  } else if (has_caution) {
    out->verdict = ArchiveVerdict::kCaution;
  } else {
    out->verdict = ArchiveVerdict::kSafe;
    out->summary = "No risky files were found inside this ZIP archive.";
    return;
  }

  if ((f & kThreatEncryptedExecutable) != 0u) {
    out->warnings.push_back(
        "This ZIP file is password-protected and contains programs or scripts "
        "that can run on your computer. Attackers use passwords to hide "
        "malware from antivirus scans.");
  }
  if ((f & kThreatDoubleExtension) != 0u) {
    out->warnings.push_back(
        "This ZIP file contains a file disguised to look like a document, but "
        "it is actually a program or shortcut that can run on your computer.");
  }
  if ((f & kThreatBidiSpoofing) != 0u) {
    out->warnings.push_back(
        "This ZIP file contains a file name with hidden text-direction "
        "characters used to disguise its real file type.");
  }
  if ((f & kThreatNullByteInName) != 0u) {
    out->warnings.push_back(
        "This ZIP file contains a file name with an embedded null byte used "
        "to hide its real extension.");
  }
  if ((f & kThreatPathTraversal) != 0u) {
    out->warnings.push_back(
        "This ZIP file contains an unsafe folder path that tries to write "
        "files outside the extraction folder.");
  }
  if ((f & kThreatHiddenExecutable) != 0u &&
      (f & kThreatEncryptedExecutable) == 0u) {
    out->warnings.push_back(
        "This ZIP file contains programs, scripts, shortcuts, or disk images "
        "that can run code on your computer.");
  }
  if ((f & kThreatEncryptedEntry) != 0u &&
      (f & kThreatEncryptedExecutable) == 0u) {
    out->warnings.push_back(
        "This ZIP file contains password-protected files. Because the "
        "contents are encrypted, antivirus tools cannot scan them before you "
        "open them.");
  }
  if ((f & kThreatZipBombSuspected) != 0u) {
    out->warnings.push_back(
        "This ZIP file expands to an unusually large size when extracted and "
        "may be a zip bomb.");
  }
  if ((f & kThreatEntryLimitExceeded) != 0u) {
    out->warnings.push_back(
        "This ZIP file contains too many entries to inspect completely. Only "
        "extract it if you trust the sender.");
  }

  out->summary = out->warnings.empty()
                     ? "No risky files were found inside this ZIP archive."
                     : out->warnings.front();
}

ArchiveInspectionResult InspectCentralDirectory(
    RandomAccessReader* reader,
    const ResolvedCentralDirectory& cd,
    uint64_t file_size,
    size_t effective_max_entries,
    size_t effective_max_cd_bytes) {
  // Consistency checks between entry count and Central Directory byte length.
  if (cd.total_entries == 0u && cd.cd_size != 0u) {
    return MakeCorruptResult(file_size,
                             "nonzero_central_directory_for_empty_archive");
  }
  if (cd.total_entries > cd.cd_size / kCdfhMinSize) {
    return MakeCorruptResult(file_size,
                             "declared_entries_exceed_central_directory_size");
  }

  ArchiveInspectionResult out;
  out.is_zip64 = cd.is_zip64;
  out.archive_size_bytes = file_size;
  out.declared_entry_count = cd.total_entries;

  const bool capped_by_entries = cd.total_entries > effective_max_entries;
  const uint64_t entries_to_inspect =
      capped_by_entries ? effective_max_entries : cd.total_entries;
  const uint64_t cd_read_u64 =
      std::min<uint64_t>(cd.cd_size, effective_max_cd_bytes);
  const size_t cd_read_len = static_cast<size_t>(cd_read_u64);

  std::vector<uint8_t> cd_buf(cd_read_len);
  if (cd_read_len > 0u &&
      !reader->ReadAt(cd.cd_offset, cd_buf.data(), cd_read_len)) {
    return MakeCorruptResult(file_size, "central_directory_read_failed");
  }

  size_t cd_pos = 0u;
  for (uint64_t idx = 0u; idx < entries_to_inspect; ++idx) {
    if (cd_buf.size() - cd_pos < static_cast<size_t>(kCdfhMinSize)) {
      if (cd.cd_size > cd_buf.size()) {
        out.truncated_by_size_limit = true;
        out.threat_flags |= kThreatEntryLimitExceeded;
        break;
      }
      return MakeCorruptResult(file_size, "truncated_central_directory_header");
    }

    const uint8_t* hdr = cd_buf.data() + cd_pos;
    if (ReadLe32(hdr) != kSigCentralDirHeader) {
      return MakeCorruptResult(file_size,
                               "invalid_central_directory_signature");
    }

    const uint16_t gp_flags = ReadLe16(hdr + 8);
    const uint16_t compression_method = ReadLe16(hdr + 10);
    const uint32_t comp_size_32 = ReadLe32(hdr + 20);
    const uint32_t uncomp_size_32 = ReadLe32(hdr + 24);
    const uint16_t name_len = ReadLe16(hdr + 28);
    const uint16_t extra_len = ReadLe16(hdr + 30);
    const uint16_t comment_len = ReadLe16(hdr + 32);
    const uint16_t disk_start_16 = ReadLe16(hdr + 34);
    const uint32_t local_offset_32 = ReadLe32(hdr + 42);

    const size_t entry_len = static_cast<size_t>(kCdfhMinSize) +
                             static_cast<size_t>(name_len) +
                             static_cast<size_t>(extra_len) +
                             static_cast<size_t>(comment_len);
    if (entry_len > cd_buf.size() - cd_pos) {
      if (cd.cd_size > cd_buf.size() &&
          CheckedRangeWithin(static_cast<uint64_t>(cd_pos),
                             static_cast<uint64_t>(entry_len), cd.cd_size)) {
        out.truncated_by_size_limit = true;
        out.threat_flags |= kThreatEntryLimitExceeded;
        break;
      }
      return MakeCorruptResult(file_size, "truncated_central_directory_entry");
    }

    const uint8_t* name_ptr = hdr + kCdfhMinSize;
    const uint8_t* extra_ptr = name_ptr + name_len;
    const std::string_view raw_name(reinterpret_cast<const char*>(name_ptr),
                                    name_len);

    uint64_t compressed_size = comp_size_32;
    uint64_t uncompressed_size = uncomp_size_32;
    uint64_t local_header_offset = local_offset_32;
    uint32_t disk_start = disk_start_16;

    const bool need_z64_uncomp = (uncomp_size_32 == kZip64Sentinel32);
    const bool need_z64_comp = (comp_size_32 == kZip64Sentinel32);
    const bool need_z64_offset = (local_offset_32 == kZip64Sentinel32);
    const bool need_z64_disk = (disk_start_16 == kZip64Sentinel16);
    const bool need_z64_extra =
        need_z64_uncomp || need_z64_comp || need_z64_offset || need_z64_disk;

    bool parsed_z64_extra = false;
    NameThreatAnalysis unicode_analysis;
    std::string_view first_flagged_unicode_name;

    // Walk extra field sub-blocks strictly within extra_len.
    size_t ex_pos = 0u;
    while (ex_pos + 4u <= extra_len) {
      const uint16_t tag = ReadLe16(extra_ptr + ex_pos);
      const uint16_t data_size = ReadLe16(extra_ptr + ex_pos + 2u);
      ex_pos += 4u;
      if (data_size > extra_len - ex_pos) {
        return MakeCorruptResult(file_size, "truncated_extra_field");
      }
      const uint8_t* data = extra_ptr + ex_pos;

      if (tag == kExtraTagZip64 && need_z64_extra) {
        if (parsed_z64_extra) {
          return MakeCorruptResult(file_size, "duplicate_zip64_extra_field");
        }
        size_t z_off = 0u;
        if (need_z64_uncomp) {
          if (data_size - z_off < 8u) {
            return MakeCorruptResult(file_size,
                                     "truncated_zip64_extra_uncomp_size");
          }
          uncompressed_size = ReadLe64(data + z_off);
          z_off += 8u;
        }
        if (need_z64_comp) {
          if (data_size - z_off < 8u) {
            return MakeCorruptResult(file_size,
                                     "truncated_zip64_extra_comp_size");
          }
          compressed_size = ReadLe64(data + z_off);
          z_off += 8u;
        }
        if (need_z64_offset) {
          if (data_size - z_off < 8u) {
            return MakeCorruptResult(file_size, "truncated_zip64_extra_offset");
          }
          local_header_offset = ReadLe64(data + z_off);
          z_off += 8u;
        }
        if (need_z64_disk) {
          if (data_size - z_off < 4u) {
            return MakeCorruptResult(file_size, "truncated_zip64_extra_disk");
          }
          disk_start = ReadLe32(data + z_off);
          z_off += 4u;
        }
        parsed_z64_extra = true;
        out.is_zip64 = true;
      } else if (tag == kExtraTagUnicodePath && data_size > 5u &&
                 data[0] == 1u) {
        // Info-ZIP Unicode Path Extra Field (version 1 + 4-byte CRC + UTF-8).
        // Inspect EVERY 0x7075 sub-block so a trailing benign duplicate cannot
        // mask an earlier malicious Unicode path honored by some extractors.
        const std::string_view uname(
            reinterpret_cast<const char*>(data + 5u), data_size - 5u);
        const bool unicode_is_dir =
            (uname.back() == '/' || uname.back() == '\\') &&
            compressed_size == 0u && uncompressed_size == 0u;
        NameThreatAnalysis block_analysis;
        AnalyzeSinglePathName(uname, unicode_is_dir, &block_analysis);
        if (block_analysis.flags != kThreatNone) {
          if (first_flagged_unicode_name.empty()) {
            first_flagged_unicode_name = uname;
          }
          unicode_analysis.flags |= block_analysis.flags;
          if (unicode_analysis.detected_extension.empty() &&
              !block_analysis.detected_extension.empty()) {
            unicode_analysis.detected_extension =
                std::move(block_analysis.detected_extension);
          }
        }
      }

      ex_pos += data_size;
    }

    if (need_z64_extra && !parsed_z64_extra) {
      return MakeCorruptResult(file_size, "missing_zip64_extra_field");
    }
    if (disk_start != 0u) {
      return MakeCorruptResult(file_size, "multi_disk_entry_unsupported");
    }

    // Overflow-safe bounds check on local file header offset and compressed
    // payload span relative to Central Directory start.
    if (!CheckedRangeWithin(local_header_offset, kLocalHeaderMinSize,
                            cd.cd_offset)) {
      return MakeCorruptResult(file_size, "local_header_offset_out_of_bounds");
    }
    if (!CheckedRangeWithin(local_header_offset + kLocalHeaderMinSize,
                            compressed_size, cd.cd_offset)) {
      return MakeCorruptResult(file_size,
                               "compressed_payload_exceeds_archive_bounds");
    }

    out.total_compressed_bytes =
        SaturatingAdd(out.total_compressed_bytes, compressed_size);
    out.total_uncompressed_bytes =
        SaturatingAdd(out.total_uncompressed_bytes, uncompressed_size);

    const bool is_encrypted = ((gp_flags & kGpFlagEncrypted) != 0u) ||
                              ((gp_flags & kGpFlagStrongEncrypted) != 0u) ||
                              (compression_method == kCompressionMethodAes);

    const bool is_directory =
        !raw_name.empty() &&
        (raw_name.back() == '/' || raw_name.back() == '\\') &&
        compressed_size == 0u && uncompressed_size == 0u;

    NameThreatAnalysis raw_analysis;
    AnalyzeSinglePathName(raw_name, is_directory, &raw_analysis);

    uint32_t entry_flags = raw_analysis.flags | unicode_analysis.flags;
    std::string detected_ext = !raw_analysis.detected_extension.empty()
                                   ? std::move(raw_analysis.detected_extension)
                                   : std::move(unicode_analysis.detected_extension);
    if (is_encrypted) {
      entry_flags |= kThreatEncryptedEntry;
      if ((entry_flags &
           (kThreatHiddenExecutable | kThreatDoubleExtension |
            kThreatBidiSpoofing | kThreatPathTraversal |
            kThreatNullByteInName)) != 0u) {
        entry_flags |= kThreatEncryptedExecutable;
      }
    }
    if (IsSuspiciousZipBombRatio(compressed_size, uncompressed_size)) {
      entry_flags |= kThreatZipBombSuspected;
    }

    out.threat_flags |= entry_flags;
    if (entry_flags != kThreatNone && out.findings.size() < kMaxFindings) {
      ArchiveEntryFinding finding;
      const std::string_view chosen_name =
          (!first_flagged_unicode_name.empty() &&
           raw_analysis.flags == kThreatNone)
              ? first_flagged_unicode_name
              : raw_name;
      finding.display_name = SanitizeEntryDisplayName(chosen_name);
      finding.detected_extension = std::move(detected_ext);
      finding.flags = entry_flags;
      finding.is_encrypted = is_encrypted;
      finding.compressed_size = compressed_size;
      finding.uncompressed_size = uncompressed_size;
      out.findings.push_back(std::move(finding));
    }

    cd_pos += entry_len;
    ++out.inspected_entry_count;
  }

  if (capped_by_entries) {
    out.truncated_by_entry_limit = true;
    out.threat_flags |= kThreatEntryLimitExceeded;
  } else if (!out.truncated_by_size_limit &&
             static_cast<uint64_t>(cd_pos) != cd.cd_size) {
    return MakeCorruptResult(file_size,
                             "central_directory_size_mismatch_after_parse");
  }

  const uint64_t effective_compressed_for_ratio =
      std::min<uint64_t>(out.total_compressed_bytes, file_size);
  if (IsSuspiciousZipBombRatio(effective_compressed_for_ratio,
                               out.total_uncompressed_bytes)) {
    out.threat_flags |= kThreatZipBombSuspected;
  }

  PopulateWarningsAndVerdict(&out);
  return out;
}

int VerdictSeverityRank(ArchiveVerdict verdict) {
  switch (verdict) {
    case ArchiveVerdict::kSafe:
      return 0;
    case ArchiveVerdict::kCaution:
      return 1;
    case ArchiveVerdict::kDangerous:
      return 2;
    case ArchiveVerdict::kCorruptOrTruncated:
      return -1;
  }
  return -1;
}

ArchiveInspectionResult InspectZipReader(RandomAccessReader* reader,
                                         const ArchiveInspectOptions& options) {
  const uint64_t file_size = reader->Size();
  const uint64_t max_file_bytes =
      (options.max_file_bytes == 0u ||
       options.max_file_bytes > kMaxArchiveFileBytes)
          ? kMaxArchiveFileBytes
          : options.max_file_bytes;

  if (file_size < kEocdMinSize) {
    return MakeCorruptResult(file_size, "file_smaller_than_eocd");
  }
  if (file_size > max_file_bytes) {
    ArchiveInspectionResult out;
    out.archive_size_bytes = file_size;
    out.truncated_by_size_limit = true;
    out.threat_flags |= kThreatEntryLimitExceeded;
    PopulateWarningsAndVerdict(&out);
    return out;
  }

  const size_t effective_max_entries =
      (options.max_entries == 0u || options.max_entries > kMaxEntries)
          ? kMaxEntries
          : options.max_entries;
  const size_t effective_max_cd_bytes =
      (options.max_central_directory_bytes < kCdfhMinSize ||
       options.max_central_directory_bytes > kMaxCentralDirectoryBytes)
          ? kMaxCentralDirectoryBytes
          : options.max_central_directory_bytes;

  // Read only the bounded tail window where EOCD can legally live.
  const uint64_t tail_len_u64 =
      std::min<uint64_t>(file_size, kEocdMinSize + kMaxZipCommentBytes);
  const size_t tail_len = static_cast<size_t>(tail_len_u64);
  const uint64_t tail_base = file_size - tail_len_u64;
  std::vector<uint8_t> tail(tail_len);
  if (!reader->ReadAt(tail_base, tail.data(), tail_len)) {
    return MakeCorruptResult(file_size, "tail_read_failed");
  }

  // Scan the entire bounded tail window and deduplicate structurally valid
  // EOCD candidates by (cd_offset, cd_size, total_entries, is_zip64) so
  // nested decoy EOCDs inside a ZIP comment cannot exhaust slots and shadow
  // the real outer archive. If distinct valid EOCDs still exceed the cap, we
  // still inspect the outermost (earliest) valid EOCD and never return kSafe.
  constexpr size_t kMaxUniqueEocdCandidates = 8u;
  std::vector<ResolvedCentralDirectory> candidates;
  bool eocd_candidate_overflow = false;
  bool has_earliest_candidate = false;
  ResolvedCentralDirectory earliest_candidate;
  std::string first_eocd_error;
  bool found_any_eocd = false;

  auto same_cd_key = [](const ResolvedCentralDirectory& a,
                        const ResolvedCentralDirectory& b) {
    return a.cd_offset == b.cd_offset && a.cd_size == b.cd_size &&
           a.total_entries == b.total_entries && a.is_zip64 == b.is_zip64;
  };

  for (size_t pos = tail_len - static_cast<size_t>(kEocdMinSize) + 1u;
       pos-- > 0;) {
    const uint8_t* cand = tail.data() + pos;
    if (ReadLe32(cand) != kSigEocd) {
      continue;
    }
    const uint16_t comment_len = ReadLe16(cand + 20);
    if (pos + static_cast<size_t>(kEocdMinSize) + comment_len != tail_len) {
      continue;
    }
    found_any_eocd = true;
    const uint64_t eocd_offset = tail_base + static_cast<uint64_t>(pos);
    ResolvedCentralDirectory attempt =
        ResolveEocdCandidate(reader, cand, eocd_offset);
    if (attempt.ok) {
      bool sig_ok = (attempt.total_entries == 0u && attempt.cd_size == 0u);
      if (!sig_ok && attempt.cd_size >= kCdfhMinSize) {
        uint8_t first_sig[4] = {};
        if (reader->ReadAt(attempt.cd_offset, first_sig, sizeof(first_sig)) &&
            ReadLe32(first_sig) == kSigCentralDirHeader) {
          sig_ok = true;
        }
      }
      if (sig_ok) {
        bool duplicate = false;
        for (const auto& existing : candidates) {
          if (same_cd_key(existing, attempt)) {
            duplicate = true;
            break;
          }
        }
        if (!duplicate) {
          if (candidates.size() < kMaxUniqueEocdCandidates) {
            candidates.push_back(std::move(attempt));
          } else {
            eocd_candidate_overflow = true;
            earliest_candidate = std::move(attempt);
            has_earliest_candidate = true;
          }
        }
      } else if (first_eocd_error.empty()) {
        first_eocd_error = "invalid_central_directory_signature";
      }
    } else if (first_eocd_error.empty()) {
      first_eocd_error = attempt.error;
    }
  }

  if (has_earliest_candidate) {
    bool already_in = false;
    for (const auto& existing : candidates) {
      if (same_cd_key(existing, earliest_candidate)) {
        already_in = true;
        break;
      }
    }
    if (!already_in) {
      candidates.push_back(std::move(earliest_candidate));
    }
  }

  if (candidates.empty()) {
    return MakeCorruptResult(
        file_size,
        found_any_eocd
            ? (first_eocd_error.empty() ? "invalid_eocd" : first_eocd_error)
            : "eocd_not_found");
  }

  ArchiveInspectionResult best;
  bool has_valid = false;
  ArchiveInspectionResult first_corrupt;
  bool has_corrupt = false;

  for (const auto& cd : candidates) {
    ArchiveInspectionResult current = InspectCentralDirectory(
        reader, cd, file_size, effective_max_entries, effective_max_cd_bytes);
    if (current.verdict == ArchiveVerdict::kCorruptOrTruncated) {
      if (!has_corrupt) {
        first_corrupt = std::move(current);
        has_corrupt = true;
      }
      continue;
    }

    if (!has_valid) {
      best = std::move(current);
      has_valid = true;
      continue;
    }

    // Multiple valid EOCDs in one file (comment-smuggling / polyglot):
    // prefer the stricter verdict, or on ties the non-empty archive, while
    // retaining all observed threat flags and findings.
    const int cur_rank = VerdictSeverityRank(current.verdict);
    const int best_rank = VerdictSeverityRank(best.verdict);
    const bool prefer_current =
        (cur_rank > best_rank) ||
        (cur_rank == best_rank &&
         current.declared_entry_count > best.declared_entry_count);

    ArchiveInspectionResult* primary = prefer_current ? &current : &best;
    ArchiveInspectionResult* secondary = prefer_current ? &best : &current;
    primary->threat_flags |= secondary->threat_flags;
    primary->truncated_by_entry_limit =
        primary->truncated_by_entry_limit ||
        secondary->truncated_by_entry_limit;
    primary->truncated_by_size_limit =
        primary->truncated_by_size_limit || secondary->truncated_by_size_limit;
    for (auto& f : secondary->findings) {
      if (primary->findings.size() >= kMaxFindings) {
        break;
      }
      primary->findings.push_back(std::move(f));
    }
    primary->warnings.clear();
    PopulateWarningsAndVerdict(primary);
    if (prefer_current) {
      best = std::move(current);
    }
  }

  if (has_valid && eocd_candidate_overflow) {
    // Ambiguous polyglot archive with more distinct valid EOCDs than cap:
    // never return kSafe even if all inspected candidates looked benign.
    best.truncated_by_entry_limit = true;
    best.threat_flags |= kThreatEntryLimitExceeded;
    best.warnings.clear();
    PopulateWarningsAndVerdict(&best);
  }

  return has_valid ? best : first_corrupt;
}

}  // namespace

std::string_view ArchiveVerdictToString(ArchiveVerdict verdict) {
  switch (verdict) {
    case ArchiveVerdict::kSafe:
      return "safe";
    case ArchiveVerdict::kCaution:
      return "caution";
    case ArchiveVerdict::kDangerous:
      return "dangerous";
    case ArchiveVerdict::kCorruptOrTruncated:
      return "corrupt_or_truncated";
  }
  return "corrupt_or_truncated";
}

std::string SanitizeEntryDisplayName(std::string_view raw_name) {
  std::string out;
  out.reserve(std::min(raw_name.size(), kMaxDisplayNameBytes));

  for (size_t i = 0; i < raw_name.size() && out.size() < kMaxDisplayNameBytes;) {
    const unsigned char b0 = static_cast<unsigned char>(raw_name[i]);
    // Escape UTF-8 bidi override/isolate controls visibly.
    if (b0 == 0xD8u && i + 1 < raw_name.size() &&
        static_cast<unsigned char>(raw_name[i + 1]) == 0x9Cu) {
      out.append("\\u061c");
      i += 2;
      continue;
    }
    if (b0 == 0xE2u && i + 2 < raw_name.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw_name[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw_name[i + 2]);
      if ((b1 == 0x80u && b2 >= 0xAAu && b2 <= 0xAEu) ||
          (b1 == 0x81u && b2 >= 0xA6u && b2 <= 0xA9u)) {
        const uint32_t cp =
            (static_cast<uint32_t>(b0 & 0x0Fu) << 12u) |
            (static_cast<uint32_t>(b1 & 0x3Fu) << 6u) |
            static_cast<uint32_t>(b2 & 0x3Fu);
        char esc[8];
        std::snprintf(esc, sizeof(esc), "\\u%04x", cp);
        out.append(esc);
        i += 3;
        continue;
      }
    }

    if (b0 < 0x20u || b0 == 0x7Fu) {
      char esc[6];
      std::snprintf(esc, sizeof(esc), "\\x%02x", static_cast<unsigned int>(b0));
      out.append(esc);
      ++i;
      continue;
    }

    out.push_back(static_cast<char>(b0));
    ++i;
  }

  if (out.size() > kMaxDisplayNameBytes) {
    out.resize(kMaxDisplayNameBytes);
  }
  return out;
}

ArchiveInspectionResult InspectZipBytes(std::span<const uint8_t> bytes,
                                        const ArchiveInspectOptions& options) {
  SpanReader reader(bytes);
  return InspectZipReader(&reader, options);
}

ArchiveInspectionResult InspectZipBytes(std::string_view bytes,
                                        const ArchiveInspectOptions& options) {
  const auto* ptr = reinterpret_cast<const uint8_t*>(bytes.data());
  return InspectZipBytes(std::span<const uint8_t>(ptr, bytes.size()), options);
}

ArchiveInspectionResult InspectZipFile(const std::filesystem::path& path,
                                       const ArchiveInspectOptions& options) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec) || ec) {
    return MakeCorruptResult(0u, "not_a_regular_file");
  }
  const uint64_t file_size = std::filesystem::file_size(path, ec);
  if (ec) {
    return MakeCorruptResult(0u, "file_size_failed");
  }

  std::ifstream stream(path, std::ios::binary);
  if (!stream.is_open()) {
    return MakeCorruptResult(file_size, "cannot_open_file");
  }

  FileReader reader(std::move(stream), file_size);
  return InspectZipReader(&reader, options);
}

}  // namespace boring::downloads
