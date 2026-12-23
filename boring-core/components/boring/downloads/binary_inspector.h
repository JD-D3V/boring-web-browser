// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_DOWNLOADS_BINARY_INSPECTOR_H_
#define COMPONENTS_BORING_DOWNLOADS_BINARY_INSPECTOR_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::downloads {

// Pure C++20 static analyzer for non-ZIP downloaded files and offline FIPS
// 180-4 SHA-256 hashing:
//   - Windows ShellLink (.lnk) MS-SHLLINK target, network path, arguments, and
//     LOLBin / obfuscation / hidden-window detector
//   - ISO-9660 (+ Joliet) disc image Primary Volume Descriptor and bounded
//     root directory executable/script/shortcut scanner (<= 256 entries)
//   - Windows PE32 / PE32+ (MZ / PE\0\0) header, Authenticode Security
//     Directory presence check (honestly distinguishing signature table
//     presence from OS certificate chain verification), and disguised-extension
//     mismatch detector
//   - Streaming FIPS 180-4 SHA-256 (in-memory and bounded streaming file hash)
//
// Zero Chromium/content dependencies, zero network calls, zero exceptions, and
// strictly overflow-safe bounds checks throughout.

inline constexpr uint64_t kMaxSha256FileBytes = 256ULL * 1024ULL * 1024ULL;
inline constexpr size_t kMaxIsoRootEntries = 256u;
inline constexpr size_t kMaxBinaryFindings = 64u;
inline constexpr size_t kMaxLnkInspectBytes = 2u * 1024u * 1024u;
inline constexpr size_t kMaxLnkStringChars = 4096u;
inline constexpr size_t kMaxDisplayFieldChars = 512u;
inline constexpr size_t kMaxPeHeaderBytes = 64u * 1024u;
inline constexpr uint64_t kMaxPeHeaderOffset = 16ULL * 1024ULL * 1024ULL;
inline constexpr uint64_t kIsoPrimaryDescriptorOffset = 16ULL * 2048ULL;
inline constexpr uint64_t kIsoSectorSize = 2048ULL;
inline constexpr size_t kMaxIsoDescriptorsToScan = 16u;
inline constexpr size_t kMaxIsoRootDirectoryBytes = 512u * 1024u;

enum class BinaryFileKind {
  kUnknown = 0,
  kShellLink,
  kIso9660,
  kPeBinary,
  kMsiInstaller,
};

enum class BinaryRiskLevel {
  kSafe = 0,
  kCaution,
  kDangerous,
};

struct BinaryInspectionReport {
  BinaryFileKind kind = BinaryFileKind::kUnknown;
  BinaryRiskLevel risk_level = BinaryRiskLevel::kSafe;
  // Calm plain-language summary (zero em dashes).
  std::string summary;
  // Bounded list of plain-language findings (<= kMaxBinaryFindings, zero em
  // dashes).
  std::vector<std::string> findings;
  // Sanitized target path extracted from a .lnk shortcut (if applicable).
  std::string extracted_target;
  // Sanitized command-line arguments extracted from a .lnk shortcut.
  std::string extracted_args;
  // True only when a PE binary has an in-bounds DataDirectory[4]
  // (IMAGE_DIRECTORY_ENTRY_SECURITY) table with a valid WIN_CERTIFICATE length.
  // Presence of an Authenticode table does NOT imply OS trust chain validation.
  bool has_authenticode_table = false;
  // True when parsed PE optional header is PE32+ (0x020B).
  bool is_pe64 = false;
  // True when a PE binary uses a non-executable extension (e.g. .jpg, .pdf) or
  // a double-extension disguise (e.g. invoice.pdf.exe).
  bool extension_mismatch = false;
  // Lowercase 64-character hex FIPS 180-4 SHA-256 digest when computed, or
  // empty if skipped or file exceeds max_bytes.
  std::string sha256_hex;
};

// Streaming pure C++20 FIPS 180-4 SHA-256 hasher.
class Sha256Hasher {
 public:
  Sha256Hasher();

  void Update(std::span<const uint8_t> data);
  void Update(std::string_view data);

  std::array<uint8_t, 32> FinalizeBytes();
  std::string FinalizeHex();

 private:
  void ProcessBlock(const uint8_t block[64]);

  std::array<uint32_t, 8> state_{};
  std::array<uint8_t, 64> buffer_{};
  size_t buffer_len_ = 0;
  uint64_t total_bytes_ = 0;
  bool finalized_ = false;
  std::array<uint8_t, 32> cached_digest_{};
};

// Stable lowercase ASCII names for enums.
std::string_view BinaryFileKindToString(BinaryFileKind kind);
std::string_view BinaryRiskLevelToString(BinaryRiskLevel level);

// Returns true if `path_or_name` has a non-ZIP binary/shortcut/disc-image
// extension checked by the post-download safety guard:
// .lnk, .iso, .img, .exe, .msi, .dll, .scr (ASCII case-insensitive).
bool IsInspectableBinaryPath(std::string_view path_or_name);

// Computes lowercase 64-char hex FIPS 180-4 SHA-256 of an in-memory buffer.
std::string ComputeSha256Hex(std::span<const uint8_t> data);
std::string ComputeSha256Hex(std::string_view data);

// Computes bounded streaming FIPS 180-4 SHA-256 of a regular file on disk.
// Returns an empty string if the file does not exist, is not a regular file,
// cannot be read, or exceeds `max_bytes` (default 256 MiB).
std::string ComputeFileSha256Hex(const std::filesystem::path& path,
                                 uint64_t max_bytes = kMaxSha256FileBytes);

// Static Windows ShellLink (.lnk) parser on an in-memory byte span.
BinaryInspectionReport InspectShellLinkBytes(std::span<const uint8_t> bytes);

// Static ISO-9660 (+ Joliet) disc image inspector on an in-memory byte span.
BinaryInspectionReport InspectIso9660Bytes(std::span<const uint8_t> bytes);

// Static PE32 / PE32+ & Authenticode presence inspector on an in-memory span.
// `filename_hint` (optional) enables disguised-extension / double-extension
// mismatch detection. When inspecting only a header prefix of a larger file,
// pass `total_file_size_override` as the true file size so Security Directory
// bounds checks stay exact without reading the entire binary into RAM.
BinaryInspectionReport InspectPeBytes(std::span<const uint8_t> bytes,
                                      std::string_view filename_hint = {},
                                      uint64_t total_file_size_override = 0);

// Static Windows Installer (.msi) OLE Compound File Binary Format (CFBF)
// inspector with double-extension disguise detection and installer Caution
// baseline.
BinaryInspectionReport InspectMsiBytes(std::span<const uint8_t> bytes,
                                       std::string_view filename_hint = {});

// Auto-detects ShellLink, ISO-9660, or PE from magic bytes / `filename_hint`
// and runs the corresponding static analyzer on an in-memory span.
BinaryInspectionReport InspectBinaryBytes(std::span<const uint8_t> bytes,
                                          std::string_view filename_hint = {});

// Strictly bounded static inspection of a regular file on disk (never reads
// multi-gigabyte ISOs or installers into memory). Optionally computes bounded
// streaming SHA-256 when `compute_sha256` is true.
BinaryInspectionReport InspectBinaryFile(
    const std::filesystem::path& path,
    bool compute_sha256 = false,
    uint64_t max_sha256_bytes = kMaxSha256FileBytes);

}  // namespace boring::downloads

#endif  // COMPONENTS_BORING_DOWNLOADS_BINARY_INSPECTOR_H_
