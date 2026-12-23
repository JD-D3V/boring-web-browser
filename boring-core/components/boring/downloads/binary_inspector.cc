// Copyright 2026 boring. BSD style license.

#include "components/boring/downloads/binary_inspector.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::downloads {

namespace {

// FIPS 180-4 SHA-256 round constants.
constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
    0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
    0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
    0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
    0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
    0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
    0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
    0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
    0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

// MS-SHLLINK fixed header size and LinkCLSID
// {00021401-0000-0000-C000-000000000046}.
constexpr uint32_t kShellLinkHeaderSize = 0x0000004Cu;
constexpr std::array<uint8_t, 16> kShellLinkClsid = {
    0x01u, 0x14u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u,
};

// MS-SHLLINK LinkFlags bits.
constexpr uint32_t kLnkFlagHasLinkTargetIdList = 0x00000001u;
constexpr uint32_t kLnkFlagHasLinkInfo = 0x00000002u;
constexpr uint32_t kLnkFlagHasName = 0x00000004u;
constexpr uint32_t kLnkFlagHasRelativePath = 0x00000008u;
constexpr uint32_t kLnkFlagHasWorkingDir = 0x00000010u;
constexpr uint32_t kLnkFlagHasArguments = 0x00000020u;
constexpr uint32_t kLnkFlagHasIconLocation = 0x00000040u;
constexpr uint32_t kLnkFlagIsUnicode = 0x00000080u;

// MS-SHLLINK LinkInfoFlags bits.
constexpr uint32_t kLinkInfoFlagVolumeAndLocal = 0x00000001u;
constexpr uint32_t kLinkInfoFlagNetworkRelative = 0x00000002u;

// MS-SHLLINK ExtraData EnvironmentVariableDataBlock signature.
constexpr uint32_t kLnkExtraEnvVarSig = 0xA0000001u;
constexpr uint32_t kLnkExtraEnvVarSize = 0x00000314u;
constexpr size_t kMaxLnkExtraBlocks = 64u;

// PE / COFF constants.
constexpr uint16_t kPe32Magic = 0x010Bu;
constexpr uint16_t kPe32PlusMagic = 0x020Bu;
constexpr size_t kPeSecurityDirIndex = 4u;

// OLE Compound File Binary Format (CFBF) magic used by Windows Installer (.msi).
constexpr std::array<uint8_t, 8> kCfbfMagic = {
    0xD0u, 0xCFu, 0x11u, 0xE0u, 0xA1u, 0xB1u, 0x1Au, 0xE1u,
};

// Extensions checked by download_guard.cc for binary/disc/shortcut inspection.
constexpr std::string_view kInspectableBinaryExtensions[] = {
    "lnk", "iso", "img", "exe", "msi", "dll", "scr",
};

// High-risk executable, script, shortcut, and library extensions inside ISOs.
constexpr std::string_view kDangerousIsoExtensions[] = {
    "exe", "msi", "lnk", "bat", "cmd", "ps1", "vbs", "vbe", "js",  "jse",
    "hta", "scr", "dll", "wsf", "pif", "com", "cpl", "reg", "msc", "msp",
};

// Legitimate extensions for Windows PE binaries. Any other non-empty extension
// carrying MZ + PE\0\0 headers is flagged as a disguised executable mismatch.
constexpr std::string_view kExpectedPeExtensions[] = {
    "exe", "dll", "scr", "sys", "ocx", "cpl", "drv", "efi", "pyd", "node",
    "msi", "com",
};

// Benign inner extensions abused in double-extension disguises (e.g.
// invoice.pdf.exe, photo.jpg.scr).
constexpr std::string_view kDisguiseInnerExtensions[] = {
    "pdf",      "doc",     "docx",   "xls",      "xlsx",    "ppt",
    "pptx",     "rtf",     "odt",    "ods",      "txt",     "csv",
    "jpg",      "jpeg",    "png",    "gif",      "bmp",     "webp",
    "svg",      "tiff",    "mp3",    "mp4",      "mov",     "avi",
    "wav",      "html",    "htm",    "xml",      "ics",     "eml",
    "msg",      "invoice", "receipt", "statement", "document", "report",
    "contract", "order",   "tax",    "payroll",  "photo",   "scan",
};

// Windows Living-off-the-Land binaries commonly abused in malicious .lnk files.
constexpr std::string_view kLolBinStems[] = {
    "powershell", "pwsh",     "cmd",      "mshta",    "wscript",
    "cscript",    "rundll32", "regsvr32", "certutil", "bitsadmin",
    "curl",       "msiexec",  "forfiles", "wmic",     "conhost",
    "bash",       "wsl",
};

uint32_t Rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

uint16_t ReadLe16(const uint8_t* p) {
  return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                               (static_cast<uint16_t>(p[1]) << 8u));
}

uint32_t ReadLe32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8u) |
         (static_cast<uint32_t>(p[2]) << 16u) |
         (static_cast<uint32_t>(p[3]) << 24u);
}

uint32_t ReadBe32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24u) |
         (static_cast<uint32_t>(p[1]) << 16u) |
         (static_cast<uint32_t>(p[2]) << 8u) | static_cast<uint32_t>(p[3]);
}

bool CheckedRangeWithin(uint64_t offset, uint64_t length, uint64_t limit) {
  return offset <= limit && length <= (limit - offset);
}

bool CheckedMulU64(uint64_t a, uint64_t b, uint64_t* out) {
  if (a != 0u && b > std::numeric_limits<uint64_t>::max() / a) {
    return false;
  }
  *out = a * b;
  return true;
}

char AsciiLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiAlphaNum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || IsAsciiDigit(c);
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

void AppendHexByte(std::string* out, uint8_t byte) {
  static constexpr char kHex[] = "0123456789abcdef";
  out->push_back(kHex[(byte >> 4u) & 0x0Fu]);
  out->push_back(kHex[byte & 0x0Fu]);
}

void AppendUtf8CodePoint(std::string* out, uint32_t cp) {
  if (cp <= 0x7Fu) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFu) {
    out->push_back(static_cast<char>(0xC0u | (cp >> 6u)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0xFFFFu) {
    out->push_back(static_cast<char>(0xE0u | (cp >> 12u)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0x10FFFFu) {
    out->push_back(static_cast<char>(0xF0u | (cp >> 18u)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
    out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

std::string DecodeUtf16ToUtf8(std::span<const uint8_t> raw,
                              bool big_endian,
                              size_t max_code_units) {
  const size_t avail_units = raw.size() / 2u;
  const size_t units = std::min(avail_units, max_code_units);
  std::string out;
  out.reserve(units);
  for (size_t i = 0; i < units; ++i) {
    const uint16_t u16 =
        big_endian
            ? static_cast<uint16_t>((static_cast<uint16_t>(raw[i * 2u]) << 8u) |
                                    static_cast<uint16_t>(raw[i * 2u + 1u]))
            : ReadLe16(raw.data() + i * 2u);
    if (u16 == 0u) {
      break;
    }
    if (u16 >= 0xD800u && u16 <= 0xDBFFu && i + 1u < units) {
      const uint16_t low =
          big_endian ? static_cast<uint16_t>(
                           (static_cast<uint16_t>(raw[(i + 1u) * 2u]) << 8u) |
                           static_cast<uint16_t>(raw[(i + 1u) * 2u + 1u]))
                     : ReadLe16(raw.data() + (i + 1u) * 2u);
      if (low >= 0xDC00u && low <= 0xDFFFu) {
        const uint32_t cp =
            0x10000u +
            ((static_cast<uint32_t>(u16 - 0xD800u) << 10u) |
             static_cast<uint32_t>(low - 0xDC00u));
        AppendUtf8CodePoint(&out, cp);
        ++i;
        continue;
      }
    }
    if (u16 >= 0xD800u && u16 <= 0xDFFFu) {
      out.push_back('?');
      continue;
    }
    AppendUtf8CodePoint(&out, u16);
  }
  return out;
}

std::string DecodeAnsiNullTerminated(std::span<const uint8_t> region,
                                     size_t max_chars) {
  const size_t limit = std::min(region.size(), max_chars);
  std::string out;
  out.reserve(limit);
  for (size_t i = 0; i < limit; ++i) {
    const uint8_t b = region[i];
    if (b == 0u) {
      break;
    }
    if (b < 0x80u) {
      out.push_back(static_cast<char>(b));
    } else {
      AppendUtf8CodePoint(&out, b);
    }
  }
  return out;
}

// Sanitizes untrusted binary text for safe UI rendering: strips/escapes ASCII
// control characters and Unicode bidi overrides, collapses long runs of
// whitespace, and bounds total output length.
std::string SanitizeDisplayText(std::string_view raw,
                                size_t max_chars = kMaxDisplayFieldChars) {
  std::string out;
  out.reserve(std::min(raw.size(), max_chars));
  bool prev_space = false;
  for (size_t i = 0; i < raw.size() && out.size() < max_chars; ++i) {
    const unsigned char b0 = static_cast<unsigned char>(raw[i]);
    if (b0 == 0xD8u && i + 1u < raw.size() &&
        static_cast<unsigned char>(raw[i + 1u]) == 0x9Cu) {
      out.append("[BIDI]");
      prev_space = false;
      ++i;
      continue;
    }
    if (b0 == 0xE2u && i + 2u < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1u]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2u]);
      if ((b1 == 0x80u && b2 >= 0xAAu && b2 <= 0xAEu) ||
          (b1 == 0x81u && b2 >= 0xA6u && b2 <= 0xA9u)) {
        out.append("[BIDI]");
        prev_space = false;
        i += 2u;
        continue;
      }
    }
    if (b0 == ' ' || b0 == '\t' || b0 == '\r' || b0 == '\n') {
      if (!prev_space && !out.empty()) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    if (b0 < 0x20u || b0 == 0x7Fu) {
      out.push_back('?');
      prev_space = false;
      continue;
    }
    out.push_back(static_cast<char>(b0));
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  if (out.size() > max_chars) {
    out.resize(max_chars);
  }
  return out;
}

void AddFinding(BinaryInspectionReport* report, std::string finding) {
  if (finding.empty() || report->findings.size() >= kMaxBinaryFindings) {
    return;
  }
  for (const std::string& existing : report->findings) {
    if (existing == finding) {
      return;
    }
  }
  report->findings.push_back(std::move(finding));
}

void RaiseRisk(BinaryInspectionReport* report, BinaryRiskLevel level) {
  if (static_cast<int>(level) > static_cast<int>(report->risk_level)) {
    report->risk_level = level;
  }
}

std::string_view StripTrailingWindowsNameJunk(std::string_view s) {
  while (!s.empty()) {
    const unsigned char tail = static_cast<unsigned char>(s.back());
    if (tail == ' ' || tail == '\t' || tail == '\r' || tail == '\n' ||
        tail == '.') {
      s.remove_suffix(1);
    } else {
      break;
    }
  }
  return s;
}

std::string_view BasenameView(std::string_view path) {
  const size_t sep = path.find_last_of("/\\");
  return (sep == std::string_view::npos) ? path : path.substr(sep + 1u);
}

std::string ExtractLowerExtension(std::string_view path_or_name) {
  std::string_view base = StripTrailingWindowsNameJunk(BasenameView(path_or_name));
  const size_t dot = base.find_last_of('.');
  if (dot == std::string_view::npos || dot == 0u || dot + 1u >= base.size()) {
    return {};
  }
  return LowerAscii(base.substr(dot + 1u));
}

std::string_view StripCopyNumber(std::string_view stem) {
  while (!stem.empty() && (stem.back() == ' ' || stem.back() == '\t')) {
    stem.remove_suffix(1);
  }
  if (stem.size() >= 3u && stem.back() == ')') {
    const size_t open = stem.rfind('(');
    if (open != std::string_view::npos && open + 1u < stem.size() - 1u) {
      bool digits = true;
      for (size_t i = open + 1u; i < stem.size() - 1u; ++i) {
        if (!IsAsciiDigit(stem[i])) {
          digits = false;
          break;
        }
      }
      if (digits) {
        stem = stem.substr(0, open);
        while (!stem.empty() && (stem.back() == ' ' || stem.back() == '\t')) {
          stem.remove_suffix(1);
        }
      }
    }
  }
  return stem;
}

bool HasDoubleExtensionDisguise(std::string_view path_or_name) {
  std::string_view base = StripTrailingWindowsNameJunk(BasenameView(path_or_name));
  const size_t last_dot = base.find_last_of('.');
  if (last_dot == std::string_view::npos || last_dot == 0u ||
      last_dot + 1u >= base.size()) {
    return false;
  }
  const std::string_view stem = StripCopyNumber(base.substr(0, last_dot));
  const size_t prev_dot = stem.find_last_of('.');
  if (prev_dot == std::string_view::npos || prev_dot == 0u ||
      prev_dot + 1u >= stem.size()) {
    return false;
  }
  const std::string inner = LowerAscii(stem.substr(prev_dot + 1u));
  return OneOf(inner, kDisguiseInnerExtensions);
}

std::string PathToUtf8(const std::filesystem::path& path) {
  const std::u8string u8 = path.filename().u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

bool IsTokenBoundaryChar(char c) {
  return !IsAsciiAlphaNum(c) && c != '_' && c != '-';
}

// Matches a token (or token + ".exe") at command/path boundaries in lowercase
// ASCII text so benign names like "mycmdtool.exe" or "curly.txt" do not match.
bool ContainsLolBinToken(std::string_view lower_text, std::string* matched_out) {
  if (lower_text.find("%comspec%") != std::string_view::npos) {
    if (matched_out) {
      *matched_out = "%comspec%";
    }
    return true;
  }
  for (std::string_view stem : kLolBinStems) {
    size_t pos = 0;
    while (pos < lower_text.size()) {
      const size_t found = lower_text.find(stem, pos);
      if (found == std::string_view::npos) {
        break;
      }
      const bool left_ok =
          (found == 0u) || IsTokenBoundaryChar(lower_text[found - 1u]);
      const size_t after = found + stem.size();
      bool right_ok = false;
      if (after == lower_text.size()) {
        right_ok = true;
      } else if (IsTokenBoundaryChar(lower_text[after]) &&
                 lower_text[after] != '.') {
        right_ok = true;
      } else if (lower_text.substr(after).starts_with(".exe")) {
        const size_t after_exe = after + 4u;
        right_ok = (after_exe == lower_text.size()) ||
                   IsTokenBoundaryChar(lower_text[after_exe]);
      }
      if (left_ok && right_ok) {
        if (matched_out) {
          *matched_out = std::string(stem);
        }
        return true;
      }
      pos = found + 1u;
    }
  }
  return false;
}

bool ContainsFlagToken(std::string_view lower_args, std::string_view flag) {
  size_t pos = 0;
  while (pos < lower_args.size()) {
    const size_t found = lower_args.find(flag, pos);
    if (found == std::string_view::npos) {
      break;
    }
    const bool left_ok =
        (found == 0u) || lower_args[found - 1u] == ' ' ||
        lower_args[found - 1u] == '\t' || lower_args[found - 1u] == '"' ||
        lower_args[found - 1u] == '\'';
    const size_t after = found + flag.size();
    const bool right_ok =
        (after == lower_args.size()) || lower_args[after] == ' ' ||
        lower_args[after] == '\t' || lower_args[after] == '=' ||
        lower_args[after] == ':' || lower_args[after] == '"';
    if (left_ok && right_ok) {
      return true;
    }
    pos = found + 1u;
  }
  return false;
}

bool ContainsRemoteUrlScheme(std::string_view lower_text) {
  return lower_text.find("http://") != std::string_view::npos ||
         lower_text.find("https://") != std::string_view::npos ||
         lower_text.find("ftp://") != std::string_view::npos;
}

// Detects UNC network paths (\\server\share as well as Windows extended/device
// UNC prefixes \\?\UNC\server\share and \\.\UNC\server\share) while ignoring
// local device paths such as \\?\C:\... and \\.\PhysicalDrive0.
bool ContainsUncPath(std::string_view text) {
  for (size_t i = 0; i + 4u < text.size(); ++i) {
    if (text[i] == '\\' && text[i + 1u] == '\\') {
      size_t host_start = i + 2u;
      const char next = text[i + 2u];
      if (next == '?' || next == '.') {
        if (i + 7u < text.size() && text[i + 3u] == '\\' &&
            AsciiLower(text[i + 4u]) == 'u' &&
            AsciiLower(text[i + 5u]) == 'n' &&
            AsciiLower(text[i + 6u]) == 'c' && text[i + 7u] == '\\') {
          host_start = i + 8u;
        } else {
          continue;
        }
      } else if (next == '\\' || next == ' ' || next == '"') {
        continue;
      }
      if (host_start >= text.size() || text[host_start] == '\\' ||
          text[host_start] == ' ' || text[host_start] == '"' ||
          text[host_start] == '\'') {
        continue;
      }
      // Require a host token followed by a backslash and share character.
      size_t j = host_start;
      while (j < text.size() && text[j] != '\\' && text[j] != ' ' &&
             text[j] != '"' && text[j] != '\'') {
        ++j;
      }
      if (j > host_start && j + 1u < text.size() && text[j] == '\\' &&
          text[j + 1u] != ' ' && text[j + 1u] != '"' && text[j + 1u] != '\\') {
        return true;
      }
    }
  }
  return false;
}

bool HasCfbfMagic(std::span<const uint8_t> bytes) {
  return bytes.size() >= kCfbfMagic.size() &&
         std::equal(kCfbfMagic.begin(), kCfbfMagic.end(), bytes.data());
}

bool HasExcessiveWhitespacePadding(std::string_view text) {
  size_t run = 0;
  for (char c : text) {
    if (c == ' ' || c == '\t') {
      ++run;
      if (run >= 40u) {
        return true;
      }
    } else {
      run = 0;
    }
  }
  return false;
}

bool HasShellLinkMagic(std::span<const uint8_t> bytes) {
  if (bytes.size() < kShellLinkHeaderSize) {
    return false;
  }
  if (ReadLe32(bytes.data()) != kShellLinkHeaderSize) {
    return false;
  }
  return std::equal(kShellLinkClsid.begin(), kShellLinkClsid.end(),
                    bytes.data() + 4u);
}

bool HasPeMagic(std::span<const uint8_t> bytes) {
  if (bytes.size() < 64u || bytes[0] != 'M' || bytes[1] != 'Z') {
    return false;
  }
  const uint32_t e_lfanew = ReadLe32(bytes.data() + 0x3Cu);
  if (e_lfanew < 0x40u || e_lfanew > kMaxPeHeaderOffset) {
    return false;
  }
  if (!CheckedRangeWithin(e_lfanew, 4u, bytes.size())) {
    return false;
  }
  return bytes[e_lfanew] == 'P' && bytes[e_lfanew + 1u] == 'E' &&
         bytes[e_lfanew + 2u] == 0u && bytes[e_lfanew + 3u] == 0u;
}

bool HasIsoDescriptorSignature(std::span<const uint8_t> sector) {
  return sector.size() >= 7u && sector[1] == 'C' && sector[2] == 'D' &&
         sector[3] == '0' && sector[4] == '0' && sector[5] == '1';
}

bool IsJolietEscapeSequence(std::span<const uint8_t> sector) {
  if (sector.size() < 91u) {
    return false;
  }
  // Standard Joliet UCS-2 Level 1/2/3 escape sequences in bytes 88..90:
  // "%/@", "%/C", or "%/E".
  return sector[88] == 0x25u && sector[89] == 0x2Fu &&
         (sector[90] == 0x40u || sector[90] == 0x43u || sector[90] == 0x45u);
}

bool IsValidIsoBlockSize(uint16_t block_size) {
  return block_size == 512u || block_size == 1024u || block_size == 2048u ||
         block_size == 4096u;
}

std::string NormalizeIsoEntryName(std::string_view raw_name) {
  // Strip ISO-9660 version suffix ";1".
  const size_t semi = raw_name.find(';');
  if (semi != std::string_view::npos) {
    raw_name = raw_name.substr(0, semi);
  }
  raw_name = StripTrailingWindowsNameJunk(raw_name);
  return SanitizeDisplayText(raw_name, 128u);
}

void ScanIsoRootDirectoryBuffer(std::span<const uint8_t> dir_buf,
                                uint16_t block_size,
                                bool is_joliet_utf16be,
                                size_t* total_entries_seen,
                                bool* hit_entry_limit,
                                bool* saw_malformed,
                                BinaryInspectionReport* report) {
  size_t off = 0u;
  while (off < dir_buf.size()) {
    const uint8_t rec_len = dir_buf[off];
    if (rec_len == 0u) {
      // Zero padding at end of logical sector: jump to next block boundary.
      const size_t bs = static_cast<size_t>(block_size);
      const size_t next_block = ((off / bs) + 1u) * bs;
      if (next_block <= off || next_block >= dir_buf.size()) {
        break;
      }
      off = next_block;
      continue;
    }
    if (rec_len < 34u || rec_len > dir_buf.size() - off) {
      *saw_malformed = true;
      break;
    }

    const uint8_t file_flags = dir_buf[off + 25u];
    const uint8_t name_len = dir_buf[off + 32u];
    if (static_cast<size_t>(33u) + static_cast<size_t>(name_len) > rec_len) {
      *saw_malformed = true;
      break;
    }

    const bool is_special_dot =
        (name_len == 1u &&
         (dir_buf[off + 33u] == 0x00u || dir_buf[off + 33u] == 0x01u));
    if (!is_special_dot) {
      if (*total_entries_seen >= kMaxIsoRootEntries) {
        *hit_entry_limit = true;
        break;
      }
      ++(*total_entries_seen);

      const bool is_dir = (file_flags & 0x02u) != 0u;
      const bool is_hidden = (file_flags & 0x01u) != 0u;
      if (!is_dir && name_len > 0u) {
        std::string decoded;
        const std::span<const uint8_t> name_span =
            dir_buf.subspan(off + 33u, name_len);
        if (is_joliet_utf16be) {
          decoded = DecodeUtf16ToUtf8(name_span, /*big_endian=*/true,
                                      name_len / 2u);
        } else {
          decoded = DecodeAnsiNullTerminated(name_span, name_len);
        }
        const std::string clean_name = NormalizeIsoEntryName(decoded);
        const std::string ext = ExtractLowerExtension(clean_name);
        if (!ext.empty() && OneOf(ext, kDangerousIsoExtensions)) {
          RaiseRisk(report, BinaryRiskLevel::kDangerous);
          std::string msg = "Embedded ";
          if (is_hidden) {
            msg.append("hidden ");
          }
          msg.append("executable/script/shortcut in disc image: ");
          msg.append(clean_name);
          AddFinding(report, std::move(msg));
        }
      }
    }

    off += rec_len;
  }
}

struct IsoDescriptorRef {
  bool found = false;
  bool is_joliet = false;
  uint16_t block_size = 2048u;
  uint32_t root_extent_lba = 0u;
  uint32_t root_data_length = 0u;
};

bool ParseIsoVolumeDescriptor(std::span<const uint8_t> sector,
                              IsoDescriptorRef* out) {
  if (sector.size() < 2048u || !HasIsoDescriptorSignature(sector)) {
    return false;
  }
  const uint8_t type = sector[0];
  if (type != 1u && type != 2u) {
    return false;
  }
  if (type == 2u && !IsJolietEscapeSequence(sector)) {
    return false;
  }
  const uint16_t block_size = ReadLe16(sector.data() + 128u);
  if (!IsValidIsoBlockSize(block_size)) {
    return false;
  }
  const uint8_t root_rec_len = sector[156u];
  if (root_rec_len < 34u) {
    return false;
  }
  out->found = true;
  out->is_joliet = (type == 2u);
  out->block_size = block_size;
  out->root_extent_lba = ReadLe32(sector.data() + 156u + 2u);
  out->root_data_length = ReadLe32(sector.data() + 156u + 10u);
  return true;
}

void FinalizeIsoReport(BinaryInspectionReport* report,
                       bool found_pvd,
                       bool hit_entry_limit,
                       bool saw_malformed) {
  if (!found_pvd) {
    RaiseRisk(report, BinaryRiskLevel::kCaution);
    AddFinding(report,
               "Missing or unrecognized ISO-9660 Primary Volume Descriptor.");
    report->summary =
        "Disc image header is incomplete or non-ISO-9660 and could not be "
        "fully inspected.";
    return;
  }
  if (hit_entry_limit) {
    RaiseRisk(report, BinaryRiskLevel::kCaution);
    AddFinding(report,
               "Disc image root directory exceeds the 256-entry static scan "
               "limit.");
  }
  if (saw_malformed) {
    RaiseRisk(report, BinaryRiskLevel::kCaution);
    AddFinding(report,
               "Disc image contains truncated or malformed directory entries.");
  }
  if (report->risk_level == BinaryRiskLevel::kDangerous) {
    report->summary =
        "This disc image contains programs, scripts, or shortcuts that can "
        "run code on your computer.";
  } else if (report->risk_level == BinaryRiskLevel::kCaution) {
    report->summary = report->findings.empty()
                          ? "This disc image could not be completely inspected."
                          : report->findings.front();
  } else {
    report->summary =
        "No executables, scripts, or shortcuts were found in the disc image "
        "root directory.";
  }
}

BinaryInspectionReport InspectPeCore(std::span<const uint8_t> header_bytes,
                                     std::string_view filename_hint,
                                     uint64_t total_file_size,
                                     std::span<const uint8_t> cert_hdr_override,
                                     bool has_cert_hdr_override) {
  BinaryInspectionReport report;
  report.kind = BinaryFileKind::kPeBinary;

  if (header_bytes.size() < 64u || header_bytes[0] != 'M' ||
      header_bytes[1] != 'Z') {
    report.risk_level = BinaryRiskLevel::kCaution;
    AddFinding(&report, "File does not start with a valid DOS MZ header.");
    report.summary = "Executable header is incomplete or malformed.";
    return report;
  }

  const uint32_t e_lfanew = ReadLe32(header_bytes.data() + 0x3Cu);
  if (e_lfanew < 0x40u || e_lfanew > kMaxPeHeaderOffset ||
      !CheckedRangeWithin(e_lfanew, 24u, header_bytes.size()) ||
      !CheckedRangeWithin(e_lfanew, 24u, total_file_size)) {
    report.risk_level = BinaryRiskLevel::kCaution;
    AddFinding(&report, "PE header offset (e_lfanew) is truncated or invalid.");
    report.summary = "Executable header is incomplete or malformed.";
    return report;
  }

  const uint8_t* nt = header_bytes.data() + e_lfanew;
  if (nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0u || nt[3] != 0u) {
    report.risk_level = BinaryRiskLevel::kCaution;
    AddFinding(&report, "Missing PE signature at e_lfanew.");
    report.summary = "Executable header is incomplete or malformed.";
    return report;
  }

  const uint16_t size_of_optional_header = ReadLe16(nt + 20u);
  const uint64_t opt_off = static_cast<uint64_t>(e_lfanew) + 24u;
  if (size_of_optional_header < 2u ||
      !CheckedRangeWithin(opt_off, size_of_optional_header,
                          header_bytes.size()) ||
      !CheckedRangeWithin(opt_off, size_of_optional_header, total_file_size)) {
    report.risk_level = BinaryRiskLevel::kCaution;
    AddFinding(&report, "PE optional header is truncated or out of bounds.");
    report.summary = "Executable header is incomplete or malformed.";
    return report;
  }

  const uint8_t* opt = header_bytes.data() + static_cast<size_t>(opt_off);
  const uint16_t magic = ReadLe16(opt);
  size_t num_rva_off = 0u;
  size_t data_dir_off = 0u;
  if (magic == kPe32Magic) {
    report.is_pe64 = false;
    num_rva_off = 92u;
    data_dir_off = 96u;
  } else if (magic == kPe32PlusMagic) {
    report.is_pe64 = true;
    num_rva_off = 108u;
    data_dir_off = 112u;
  } else {
    report.risk_level = BinaryRiskLevel::kCaution;
    AddFinding(&report, "Unrecognized PE optional header magic.");
    report.summary = "Executable header could not be verified.";
    return report;
  }

  bool tampered_security_dir = false;
  if (size_of_optional_header >= num_rva_off + 4u) {
    const uint32_t num_dirs = ReadLe32(opt + num_rva_off);
    const size_t sec_entry_rel = data_dir_off + kPeSecurityDirIndex * 8u;
    if (num_dirs > kPeSecurityDirIndex &&
        size_of_optional_header >= sec_entry_rel + 8u) {
      const uint32_t sec_file_offset = ReadLe32(opt + sec_entry_rel);
      const uint32_t sec_size = ReadLe32(opt + sec_entry_rel + 4u);
      if (sec_file_offset != 0u || sec_size != 0u) {
        const uint64_t min_valid_offset = opt_off + size_of_optional_header;
        if (sec_file_offset < min_valid_offset || sec_size < 8u ||
            !CheckedRangeWithin(sec_file_offset, sec_size, total_file_size)) {
          tampered_security_dir = true;
        } else {
          // Verify WIN_CERTIFICATE.dwLength if header bytes are readable.
          bool cert_hdr_ok = true;
          const uint8_t* cert_ptr = nullptr;
          if (has_cert_hdr_override && cert_hdr_override.size() >= 8u) {
            cert_ptr = cert_hdr_override.data();
          } else if (CheckedRangeWithin(sec_file_offset, 8u,
                                        header_bytes.size())) {
            cert_ptr = header_bytes.data() + sec_file_offset;
          }
          if (cert_ptr != nullptr) {
            const uint32_t dw_length = ReadLe32(cert_ptr);
            if (dw_length < 8u || dw_length > sec_size) {
              cert_hdr_ok = false;
            }
          }
          if (cert_hdr_ok) {
            report.has_authenticode_table = true;
          } else {
            tampered_security_dir = true;
          }
        }
      }
    }
  }

  // Extension mismatch & double-extension disguise detection.
  if (!filename_hint.empty()) {
    const std::string ext = ExtractLowerExtension(filename_hint);
    if (!ext.empty()) {
      if (!OneOf(ext, kExpectedPeExtensions)) {
        report.extension_mismatch = true;
        RaiseRisk(&report, BinaryRiskLevel::kDangerous);
        AddFinding(
            &report,
            "Disguised Windows executable: file carries PE headers despite ." +
                ext + " extension.");
      } else if (HasDoubleExtensionDisguise(filename_hint)) {
        report.extension_mismatch = true;
        RaiseRisk(&report, BinaryRiskLevel::kDangerous);
        AddFinding(
            &report,
            "Double-extension executable disguise detected in file name.");
      }
    }
  }

  if (tampered_security_dir) {
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(
        &report,
        "PE Authenticode Security Directory offset or size is out of bounds or "
        "malformed.");
  } else if (report.has_authenticode_table) {
    AddFinding(
        &report,
        "Authenticode signature table present (certificate chain trust is "
        "verified by Windows, not this offline check).");
  } else {
    RaiseRisk(&report, BinaryRiskLevel::kCaution);
    AddFinding(&report,
               "No Authenticode signature table present (unsigned Windows "
               "executable).");
  }

  if (report.risk_level == BinaryRiskLevel::kDangerous) {
    if (report.extension_mismatch) {
      report.summary =
          "This file is a Windows executable disguised with a misleading file "
          "name or extension.";
    } else {
      report.summary =
          "This Windows executable has a malformed Authenticode signature "
          "table.";
    }
  } else if (report.risk_level == BinaryRiskLevel::kCaution) {
    report.summary =
        "This Windows executable has no Authenticode signature table "
        "(unsigned).";
  } else {
    report.summary =
        "Windows executable with an Authenticode signature table present "
        "(Windows verifies full certificate trust on open).";
  }

  return report;
}

}  // namespace

Sha256Hasher::Sha256Hasher()
    : state_{0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
             0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u} {}

void Sha256Hasher::ProcessBlock(const uint8_t block[64]) {
  uint32_t w[64];
  for (size_t i = 0; i < 16u; ++i) {
    w[i] = ReadBe32(block + i * 4u);
  }
  for (size_t i = 16u; i < 64u; ++i) {
    const uint32_t s0 =
        Rotr32(w[i - 15u], 7u) ^ Rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
    const uint32_t s1 =
        Rotr32(w[i - 2u], 17u) ^ Rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
    w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
  }

  uint32_t a = state_[0];
  uint32_t b = state_[1];
  uint32_t c = state_[2];
  uint32_t d = state_[3];
  uint32_t e = state_[4];
  uint32_t f = state_[5];
  uint32_t g = state_[6];
  uint32_t h = state_[7];

  for (size_t i = 0; i < 64u; ++i) {
    const uint32_t s1 = Rotr32(e, 6u) ^ Rotr32(e, 11u) ^ Rotr32(e, 25u);
    const uint32_t ch = (e & f) ^ ((~e) & g);
    const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
    const uint32_t s0 = Rotr32(a, 2u) ^ Rotr32(a, 13u) ^ Rotr32(a, 22u);
    const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t temp2 = s0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state_[0] += a;
  state_[1] += b;
  state_[2] += c;
  state_[3] += d;
  state_[4] += e;
  state_[5] += f;
  state_[6] += g;
  state_[7] += h;
}

void Sha256Hasher::Update(std::span<const uint8_t> data) {
  if (finalized_ || data.empty()) {
    return;
  }
  total_bytes_ += static_cast<uint64_t>(data.size());
  size_t offset = 0u;
  if (buffer_len_ > 0u) {
    const size_t take = std::min(64u - buffer_len_, data.size());
    std::copy_n(data.data(), take, buffer_.data() + buffer_len_);
    buffer_len_ += take;
    offset += take;
    if (buffer_len_ == 64u) {
      ProcessBlock(buffer_.data());
      buffer_len_ = 0u;
    }
  }
  while (data.size() - offset >= 64u) {
    ProcessBlock(data.data() + offset);
    offset += 64u;
  }
  const size_t rem = data.size() - offset;
  if (rem > 0u) {
    std::copy_n(data.data() + offset, rem, buffer_.data());
    buffer_len_ = rem;
  }
}

void Sha256Hasher::Update(std::string_view data) {
  Update(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(data.data()),
                                  data.size()));
}

std::array<uint8_t, 32> Sha256Hasher::FinalizeBytes() {
  if (finalized_) {
    return cached_digest_;
  }
  finalized_ = true;

  const uint64_t total_bits = total_bytes_ << 3u;
  buffer_[buffer_len_++] = 0x80u;
  if (buffer_len_ > 56u) {
    std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_len_),
              buffer_.end(), 0u);
    ProcessBlock(buffer_.data());
    buffer_len_ = 0u;
  }
  std::fill(buffer_.begin() + static_cast<std::ptrdiff_t>(buffer_len_),
            buffer_.begin() + 56, 0u);
  for (size_t i = 0; i < 8u; ++i) {
    buffer_[56u + i] =
        static_cast<uint8_t>((total_bits >> ((7u - i) * 8u)) & 0xFFu);
  }
  ProcessBlock(buffer_.data());

  for (size_t i = 0; i < 8u; ++i) {
    cached_digest_[i * 4u + 0u] = static_cast<uint8_t>((state_[i] >> 24u) & 0xFFu);
    cached_digest_[i * 4u + 1u] = static_cast<uint8_t>((state_[i] >> 16u) & 0xFFu);
    cached_digest_[i * 4u + 2u] = static_cast<uint8_t>((state_[i] >> 8u) & 0xFFu);
    cached_digest_[i * 4u + 3u] = static_cast<uint8_t>(state_[i] & 0xFFu);
  }
  return cached_digest_;
}

std::string Sha256Hasher::FinalizeHex() {
  const auto digest = FinalizeBytes();
  std::string hex;
  hex.reserve(64u);
  for (uint8_t b : digest) {
    AppendHexByte(&hex, b);
  }
  return hex;
}

std::string_view BinaryFileKindToString(BinaryFileKind kind) {
  switch (kind) {
    case BinaryFileKind::kUnknown:
      return "unknown";
    case BinaryFileKind::kShellLink:
      return "shell_link";
    case BinaryFileKind::kIso9660:
      return "iso9660";
    case BinaryFileKind::kPeBinary:
      return "pe_binary";
    case BinaryFileKind::kMsiInstaller:
      return "msi_installer";
  }
  return "unknown";
}

std::string_view BinaryRiskLevelToString(BinaryRiskLevel level) {
  switch (level) {
    case BinaryRiskLevel::kSafe:
      return "safe";
    case BinaryRiskLevel::kCaution:
      return "caution";
    case BinaryRiskLevel::kDangerous:
      return "dangerous";
  }
  return "safe";
}

bool IsInspectableBinaryPath(std::string_view path_or_name) {
  const std::string ext = ExtractLowerExtension(path_or_name);
  return !ext.empty() && OneOf(ext, kInspectableBinaryExtensions);
}

std::string ComputeSha256Hex(std::span<const uint8_t> data) {
  Sha256Hasher hasher;
  hasher.Update(data);
  return hasher.FinalizeHex();
}

std::string ComputeSha256Hex(std::string_view data) {
  Sha256Hasher hasher;
  hasher.Update(data);
  return hasher.FinalizeHex();
}

std::string ComputeFileSha256Hex(const std::filesystem::path& path,
                                 uint64_t max_bytes) {
  if (path.empty()) {
    return {};
  }
  const uint64_t effective_max =
      (max_bytes == 0u || max_bytes > kMaxSha256FileBytes)
          ? kMaxSha256FileBytes
          : max_bytes;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec) || ec) {
    return {};
  }
  const uint64_t file_size = std::filesystem::file_size(path, ec);
  if (ec || file_size > effective_max) {
    return {};
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return {};
  }

  Sha256Hasher hasher;
  std::vector<uint8_t> chunk(65536u);
  uint64_t total_read = 0u;
  while (in.good()) {
    in.read(reinterpret_cast<char*>(chunk.data()),
            static_cast<std::streamsize>(chunk.size()));
    const std::streamsize got = in.gcount();
    if (got <= 0) {
      break;
    }
    const uint64_t got_u64 = static_cast<uint64_t>(got);
    if (got_u64 > effective_max - total_read) {
      return {};
    }
    hasher.Update(std::span<const uint8_t>(chunk.data(),
                                           static_cast<size_t>(got)));
    total_read += got_u64;
  }
  if (in.bad()) {
    return {};
  }
  return hasher.FinalizeHex();
}

BinaryInspectionReport InspectShellLinkBytes(std::span<const uint8_t> bytes) {
  BinaryInspectionReport report;
  report.kind = BinaryFileKind::kShellLink;

  if (!HasShellLinkMagic(bytes)) {
    report.risk_level = BinaryRiskLevel::kCaution;
    AddFinding(&report,
               "Shortcut file has a missing or invalid MS-SHLLINK header.");
    report.summary =
        "This Windows shortcut file appears malformed and could not be fully "
        "inspected.";
    return report;
  }

  const uint32_t link_flags = ReadLe32(bytes.data() + 20u);
  const uint32_t show_command = ReadLe32(bytes.data() + 60u);
  const bool is_unicode = (link_flags & kLnkFlagIsUnicode) != 0u;

  size_t pos = kShellLinkHeaderSize;
  bool truncated = false;

  // 1. Optional LinkTargetIDList.
  if ((link_flags & kLnkFlagHasLinkTargetIdList) != 0u) {
    if (!CheckedRangeWithin(pos, 2u, bytes.size())) {
      truncated = true;
    } else {
      const uint16_t id_list_size = ReadLe16(bytes.data() + pos);
      pos += 2u;
      if (!CheckedRangeWithin(pos, id_list_size, bytes.size())) {
        truncated = true;
      } else {
        pos += id_list_size;
      }
    }
  }

  // 2. Optional LinkInfo (local base path & UNC network share).
  std::string local_path;
  std::string network_path;
  if (!truncated && (link_flags & kLnkFlagHasLinkInfo) != 0u) {
    if (!CheckedRangeWithin(pos, 28u, bytes.size())) {
      truncated = true;
    } else {
      const uint32_t info_size = ReadLe32(bytes.data() + pos);
      const uint32_t info_hdr_size = ReadLe32(bytes.data() + pos + 4u);
      const uint32_t info_flags = ReadLe32(bytes.data() + pos + 8u);
      if (info_size < 28u || info_hdr_size < 28u ||
          info_hdr_size > info_size ||
          !CheckedRangeWithin(pos, info_size, bytes.size())) {
        truncated = true;
      } else {
        const std::span<const uint8_t> info = bytes.subspan(pos, info_size);
        const uint32_t local_off = ReadLe32(info.data() + 16u);
        const uint32_t net_off = ReadLe32(info.data() + 20u);
        const uint32_t suffix_off = ReadLe32(info.data() + 24u);
        uint32_t local_off_u = 0u;
        uint32_t suffix_off_u = 0u;
        if (info_hdr_size >= 36u) {
          local_off_u = ReadLe32(info.data() + 28u);
          suffix_off_u = ReadLe32(info.data() + 32u);
        }

        std::string common_suffix;
        if (suffix_off_u >= info_hdr_size && suffix_off_u < info.size()) {
          common_suffix = DecodeUtf16ToUtf8(
              info.subspan(suffix_off_u), /*big_endian=*/false,
              kMaxLnkStringChars);
        } else if (suffix_off >= 28u && suffix_off < info.size()) {
          common_suffix =
              DecodeAnsiNullTerminated(info.subspan(suffix_off),
                                       kMaxLnkStringChars);
        }

        if ((info_flags & kLinkInfoFlagVolumeAndLocal) != 0u) {
          if (local_off_u >= info_hdr_size && local_off_u < info.size()) {
            local_path = DecodeUtf16ToUtf8(
                info.subspan(local_off_u), /*big_endian=*/false,
                kMaxLnkStringChars);
          } else if (local_off >= 28u && local_off < info.size()) {
            local_path = DecodeAnsiNullTerminated(info.subspan(local_off),
                                                  kMaxLnkStringChars);
          }
          if (!local_path.empty() && !common_suffix.empty()) {
            if (local_path.back() != '\\' && common_suffix.front() != '\\') {
              local_path.push_back('\\');
            }
            local_path.append(common_suffix);
          }
        }

        if ((info_flags & kLinkInfoFlagNetworkRelative) != 0u &&
            net_off >= 28u && CheckedRangeWithin(net_off, 20u, info.size())) {
          const uint32_t cnrl_size = ReadLe32(info.data() + net_off);
          if (cnrl_size >= 20u &&
              CheckedRangeWithin(net_off, cnrl_size, info.size())) {
            const std::span<const uint8_t> cnrl =
                info.subspan(net_off, cnrl_size);
            const uint32_t net_name_off = ReadLe32(cnrl.data() + 8u);
            if (net_name_off > 20u && cnrl.size() >= 24u) {
              const uint32_t net_name_off_u = ReadLe32(cnrl.data() + 20u);
              if (net_name_off_u >= 24u && net_name_off_u < cnrl.size()) {
                network_path = DecodeUtf16ToUtf8(
                    cnrl.subspan(net_name_off_u), /*big_endian=*/false,
                    kMaxLnkStringChars);
              }
            }
            if (network_path.empty() && net_name_off >= 20u &&
                net_name_off < cnrl.size()) {
              network_path = DecodeAnsiNullTerminated(
                  cnrl.subspan(net_name_off), kMaxLnkStringChars);
            }
            if (!network_path.empty() && !common_suffix.empty()) {
              if (network_path.back() != '\\' &&
                  common_suffix.front() != '\\') {
                network_path.push_back('\\');
              }
              network_path.append(common_suffix);
            }
          }
        }
        pos += info_size;
      }
    }
  }

  // 3. Optional StringData in strict MS-SHLLINK order.
  auto read_string_data = [&](std::string* dst) {
    if (truncated) {
      return;
    }
    if (!CheckedRangeWithin(pos, 2u, bytes.size())) {
      truncated = true;
      return;
    }
    const uint16_t count_chars = ReadLe16(bytes.data() + pos);
    pos += 2u;
    const size_t char_bytes = is_unicode ? 2u : 1u;
    const size_t byte_len = static_cast<size_t>(count_chars) * char_bytes;
    if (!CheckedRangeWithin(pos, byte_len, bytes.size())) {
      truncated = true;
      return;
    }
    const std::span<const uint8_t> str_span = bytes.subspan(pos, byte_len);
    if (is_unicode) {
      *dst = DecodeUtf16ToUtf8(
          str_span, /*big_endian=*/false,
          std::min<size_t>(count_chars, kMaxLnkStringChars));
    } else {
      const size_t capped = std::min<size_t>(count_chars, kMaxLnkStringChars);
      dst->clear();
      dst->reserve(capped);
      for (size_t i = 0; i < capped; ++i) {
        const uint8_t b = str_span[i];
        if (b == 0u) {
          break;
        }
        if (b < 0x80u) {
          dst->push_back(static_cast<char>(b));
        } else {
          AppendUtf8CodePoint(dst, b);
        }
      }
    }
    pos += byte_len;
  };

  std::string name_str;
  std::string relative_path;
  std::string working_dir;
  std::string raw_args;
  std::string icon_location;
  if ((link_flags & kLnkFlagHasName) != 0u) {
    read_string_data(&name_str);
  }
  if ((link_flags & kLnkFlagHasRelativePath) != 0u) {
    read_string_data(&relative_path);
  }
  if ((link_flags & kLnkFlagHasWorkingDir) != 0u) {
    read_string_data(&working_dir);
  }
  if ((link_flags & kLnkFlagHasArguments) != 0u) {
    read_string_data(&raw_args);
  }
  if ((link_flags & kLnkFlagHasIconLocation) != 0u) {
    read_string_data(&icon_location);
  }

  // 4. Optional ExtraData blocks (bounded walk for EnvironmentVariableDataBlock).
  std::string env_target;
  if (!truncated) {
    for (size_t blk = 0; blk < kMaxLnkExtraBlocks && pos + 4u <= bytes.size();
         ++blk) {
      const uint32_t blk_size = ReadLe32(bytes.data() + pos);
      if (blk_size < 4u) {
        break;  // TerminalBlock
      }
      if (blk_size < 8u || !CheckedRangeWithin(pos, blk_size, bytes.size())) {
        break;
      }
      const uint32_t blk_sig = ReadLe32(bytes.data() + pos + 4u);
      if (blk_sig == kLnkExtraEnvVarSig && blk_size >= kLnkExtraEnvVarSize) {
        std::string u_target = DecodeUtf16ToUtf8(
            bytes.subspan(pos + 268u, 520u), /*big_endian=*/false, 260u);
        if (!u_target.empty()) {
          env_target = std::move(u_target);
        } else {
          env_target =
              DecodeAnsiNullTerminated(bytes.subspan(pos + 8u, 260u), 260u);
        }
      }
      pos += blk_size;
    }
  }

  // Pick primary target and preserve sanitized fields for UI display.
  std::string raw_target = !local_path.empty()      ? local_path
                           : !network_path.empty()  ? network_path
                           : !env_target.empty()    ? env_target
                                                    : relative_path;
  report.extracted_target = SanitizeDisplayText(raw_target);
  report.extracted_args = SanitizeDisplayText(raw_args);

  const std::string combined_targets_lower =
      LowerAscii(local_path + " " + network_path + " " + env_target + " " +
                 relative_path);
  const std::string lower_args = LowerAscii(raw_args);
  std::string collapsed_lower_args;
  collapsed_lower_args.reserve(lower_args.size());
  bool prev_ws = false;
  for (char c : lower_args) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      if (!prev_ws && !collapsed_lower_args.empty()) {
        collapsed_lower_args.push_back(' ');
        prev_ws = true;
      }
    } else {
      collapsed_lower_args.push_back(c);
      prev_ws = false;
    }
  }
  const std::string lower_all = combined_targets_lower + " " + collapsed_lower_args;

  std::string matched_lolbin;
  const bool has_lolbin_target =
      ContainsLolBinToken(combined_targets_lower, &matched_lolbin);
  std::string matched_args_lolbin;
  const bool has_lolbin_args =
      ContainsLolBinToken(collapsed_lower_args, &matched_args_lolbin);
  if (has_lolbin_target || has_lolbin_args) {
    const std::string& bin =
        has_lolbin_target ? matched_lolbin : matched_args_lolbin;
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(&report, "Shortcut invokes Windows system command tool (" + bin +
                            ").");
  }

  const bool working_dir_unc = ContainsUncPath(working_dir);
  if (!network_path.empty() || ContainsUncPath(raw_target) ||
      ContainsUncPath(raw_args) || working_dir_unc ||
      ContainsUncPath(icon_location)) {
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(&report,
               working_dir_unc && network_path.empty() &&
                       !ContainsUncPath(raw_target) &&
                       !ContainsUncPath(raw_args) &&
                       !ContainsUncPath(icon_location)
                   ? "Shortcut working directory references a remote network "
                     "share (UNC path)."
                   : "Shortcut references a remote network share (UNC path).");
  }

  const std::string lower_icon = LowerAscii(icon_location);
  const std::string lower_working_dir = LowerAscii(working_dir);
  const bool has_icon_remote_url = ContainsRemoteUrlScheme(lower_icon);
  const bool has_cmd_remote_url =
      ContainsRemoteUrlScheme(lower_all) ||
      ContainsRemoteUrlScheme(lower_working_dir);
  if (has_cmd_remote_url || has_icon_remote_url) {
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    if (has_cmd_remote_url) {
      AddFinding(&report,
                 "Shortcut command line references a remote network URL.");
    }
    if (has_icon_remote_url) {
      AddFinding(&report,
                 "Shortcut icon location references a remote network URL.");
    }
  }

  const bool has_encoded_or_download =
      ContainsFlagToken(collapsed_lower_args, "-enc") ||
      ContainsFlagToken(collapsed_lower_args, "/enc") ||
      ContainsFlagToken(collapsed_lower_args, "-encodedcommand") ||
      ContainsFlagToken(collapsed_lower_args, "-ec") ||
      ContainsFlagToken(collapsed_lower_args, "-en") ||
      collapsed_lower_args.find("frombase64string") != std::string::npos ||
      collapsed_lower_args.find("invoke-expression") != std::string::npos ||
      ContainsFlagToken(collapsed_lower_args, "iex") ||
      collapsed_lower_args.find("downloadstring") != std::string::npos ||
      collapsed_lower_args.find("downloadfile") != std::string::npos ||
      collapsed_lower_args.find("invoke-webrequest") != std::string::npos ||
      collapsed_lower_args.find("start-bitstransfer") != std::string::npos;
  if (has_encoded_or_download) {
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(
        &report,
        "Shortcut arguments contain encoded or remote download commands.");
  }

  const bool has_hidden_arg =
      collapsed_lower_args.find("-windowstyle hidden") != std::string::npos ||
      collapsed_lower_args.find("-window hidden") != std::string::npos ||
      collapsed_lower_args.find("-w hidden") != std::string::npos ||
      ContainsFlagToken(collapsed_lower_args, "-w h") ||
      collapsed_lower_args.find("-w 1") != std::string::npos ||
      collapsed_lower_args.find("-windowstyle 1") != std::string::npos ||
      collapsed_lower_args.find("-ep bypass") != std::string::npos ||
      collapsed_lower_args.find("-executionpolicy bypass") != std::string::npos;
  if (has_hidden_arg) {
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(
        &report,
        "Shortcut uses hidden-window or execution-policy bypass flags.");
  }

  if (HasExcessiveWhitespacePadding(raw_args)) {
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(
        &report,
        "Shortcut uses excessive blank padding to hide command-line "
        "arguments.");
  }

  const bool hidden_or_min_window =
      (show_command == 0u || show_command == 2u || show_command == 6u ||
       show_command == 7u);
  if (hidden_or_min_window) {
    if (has_lolbin_target || has_lolbin_args || !raw_args.empty()) {
      RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    } else {
      RaiseRisk(&report, BinaryRiskLevel::kCaution);
    }
    AddFinding(&report,
               "Shortcut is configured to launch minimized or hidden.");
  }

  if (!raw_args.empty() && report.risk_level == BinaryRiskLevel::kSafe) {
    RaiseRisk(&report, BinaryRiskLevel::kCaution);
    AddFinding(&report, "Shortcut passes custom command-line arguments.");
  }

  if (truncated) {
    RaiseRisk(&report, BinaryRiskLevel::kCaution);
    AddFinding(&report, "Shortcut structure is truncated or malformed.");
  }

  if (report.risk_level == BinaryRiskLevel::kDangerous) {
    report.summary =
        "This Windows shortcut runs a suspicious system command, remote "
        "target, or hidden script.";
  } else if (report.risk_level == BinaryRiskLevel::kCaution) {
    report.summary = report.findings.empty()
                         ? "This Windows shortcut requires caution before "
                           "opening."
                         : report.findings.front();
  } else {
    report.summary =
        "Shortcut target inspected; no suspicious commands were detected.";
  }
  return report;
}

BinaryInspectionReport InspectIso9660Bytes(std::span<const uint8_t> bytes) {
  BinaryInspectionReport report;
  report.kind = BinaryFileKind::kIso9660;

  IsoDescriptorRef pvd;
  IsoDescriptorRef joliet;
  for (size_t i = 0; i < kMaxIsoDescriptorsToScan; ++i) {
    const uint64_t desc_off =
        kIsoPrimaryDescriptorOffset + static_cast<uint64_t>(i) * kIsoSectorSize;
    if (!CheckedRangeWithin(desc_off, kIsoSectorSize, bytes.size())) {
      break;
    }
    const std::span<const uint8_t> sector =
        bytes.subspan(static_cast<size_t>(desc_off),
                      static_cast<size_t>(kIsoSectorSize));
    if (!HasIsoDescriptorSignature(sector)) {
      break;
    }
    if (sector[0] == 0xFFu) {
      break;  // Volume Descriptor Set Terminator
    }
    IsoDescriptorRef parsed;
    if (ParseIsoVolumeDescriptor(sector, &parsed)) {
      if (!parsed.is_joliet && !pvd.found) {
        pvd = parsed;
      } else if (parsed.is_joliet && !joliet.found) {
        joliet = parsed;
      }
    }
  }

  size_t total_entries = 0u;
  bool hit_limit = false;
  bool saw_malformed = false;

  auto scan_desc = [&](const IsoDescriptorRef& desc) {
    if (!desc.found) {
      return;
    }
    uint64_t root_offset = 0u;
    if (!CheckedMulU64(desc.root_extent_lba, desc.block_size, &root_offset) ||
        root_offset >= bytes.size()) {
      saw_malformed = true;
      return;
    }
    const uint64_t avail = static_cast<uint64_t>(bytes.size()) - root_offset;
    const uint64_t clamped_len =
        std::min<uint64_t>(desc.root_data_length, kMaxIsoRootDirectoryBytes);
    if (clamped_len > avail) {
      saw_malformed = true;
    }
    const size_t read_len = static_cast<size_t>(std::min<uint64_t>(clamped_len, avail));
    if (read_len == 0u) {
      return;
    }
    ScanIsoRootDirectoryBuffer(
        bytes.subspan(static_cast<size_t>(root_offset), read_len),
        desc.block_size, desc.is_joliet, &total_entries, &hit_limit,
        &saw_malformed, &report);
  };

  scan_desc(pvd);
  if (joliet.found &&
      (!pvd.found || joliet.root_extent_lba != pvd.root_extent_lba ||
       joliet.root_data_length != pvd.root_data_length)) {
    scan_desc(joliet);
  }

  FinalizeIsoReport(&report, pvd.found, hit_limit, saw_malformed);
  return report;
}

BinaryInspectionReport InspectPeBytes(std::span<const uint8_t> bytes,
                                      std::string_view filename_hint,
                                      uint64_t total_file_size_override) {
  const uint64_t effective_size =
      total_file_size_override >= bytes.size() ? total_file_size_override
                                               : static_cast<uint64_t>(bytes.size());
  return InspectPeCore(bytes, filename_hint, effective_size, {}, false);
}

BinaryInspectionReport InspectMsiBytes(std::span<const uint8_t> bytes,
                                       std::string_view filename_hint) {
  BinaryInspectionReport report;
  report.kind = BinaryFileKind::kMsiInstaller;

  const bool valid_cfbf = HasCfbfMagic(bytes);
  if (valid_cfbf) {
    RaiseRisk(&report, BinaryRiskLevel::kCaution);
    AddFinding(&report,
               "Windows Installer package (.msi, OLE compound file) can run "
               "setup scripts and install programs.");
  } else {
    RaiseRisk(&report, BinaryRiskLevel::kCaution);
    AddFinding(&report,
               "Windows Installer (.msi) file is missing a valid OLE compound "
               "file header.");
  }

  if (!filename_hint.empty() && HasDoubleExtensionDisguise(filename_hint)) {
    report.extension_mismatch = true;
    RaiseRisk(&report, BinaryRiskLevel::kDangerous);
    AddFinding(
        &report,
        "Double-extension installer disguise detected in file name.");
  }

  if (report.risk_level == BinaryRiskLevel::kDangerous) {
    report.summary =
        "This Windows Installer package uses a misleading double-extension "
        "file name.";
  } else if (valid_cfbf) {
    report.summary =
        "Windows Installer package (.msi) can install software and run setup "
        "actions; only open if you trust the source.";
  } else {
    report.summary = "Windows Installer (.msi) header is incomplete or "
                     "malformed.";
  }
  return report;
}

BinaryInspectionReport InspectBinaryBytes(std::span<const uint8_t> bytes,
                                          std::string_view filename_hint) {
  if (HasPeMagic(bytes)) {
    return InspectPeBytes(bytes, filename_hint, bytes.size());
  }
  if (HasShellLinkMagic(bytes)) {
    return InspectShellLinkBytes(bytes);
  }
  if (CheckedRangeWithin(kIsoPrimaryDescriptorOffset, kIsoSectorSize,
                         bytes.size()) &&
      HasIsoDescriptorSignature(
          bytes.subspan(static_cast<size_t>(kIsoPrimaryDescriptorOffset),
                        static_cast<size_t>(kIsoSectorSize)))) {
    return InspectIso9660Bytes(bytes);
  }

  const std::string ext = ExtractLowerExtension(filename_hint);
  if (ext == "lnk") {
    return InspectShellLinkBytes(bytes);
  }
  if (ext == "iso" || ext == "img") {
    return InspectIso9660Bytes(bytes);
  }
  if (ext == "msi") {
    return InspectMsiBytes(bytes, filename_hint);
  }
  if (ext == "exe" || ext == "dll" || ext == "scr") {
    return InspectPeBytes(bytes, filename_hint, bytes.size());
  }

  BinaryInspectionReport report;
  report.kind = BinaryFileKind::kUnknown;
  report.risk_level = BinaryRiskLevel::kSafe;
  report.summary = "No suspicious executable, shortcut, or disc-image "
                   "structures were detected.";
  return report;
}

BinaryInspectionReport InspectBinaryFile(const std::filesystem::path& path,
                                         bool compute_sha256,
                                         uint64_t max_sha256_bytes) {
  BinaryInspectionReport report;
  std::error_code ec;
  if (path.empty() || !std::filesystem::is_regular_file(path, ec) || ec) {
    report.risk_level = BinaryRiskLevel::kCaution;
    report.summary = "Downloaded file is unavailable for local inspection.";
    return report;
  }

  const uint64_t file_size = std::filesystem::file_size(path, ec);
  if (ec) {
    report.risk_level = BinaryRiskLevel::kCaution;
    report.summary = "Downloaded file size could not be read.";
    return report;
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    report.risk_level = BinaryRiskLevel::kCaution;
    report.summary = "Downloaded file could not be opened for inspection.";
    return report;
  }

  const std::string filename_utf8 = PathToUtf8(path);
  const std::string ext = ExtractLowerExtension(filename_utf8);

  const size_t head_len =
      static_cast<size_t>(std::min<uint64_t>(file_size, kMaxPeHeaderBytes));
  std::vector<uint8_t> head(head_len);
  if (head_len > 0u) {
    in.read(reinterpret_cast<char*>(head.data()),
            static_cast<std::streamsize>(head_len));
    const std::streamsize got = in.gcount();
    head.resize(got > 0 ? static_cast<size_t>(got) : 0u);
  }

  auto read_file_at = [&](uint64_t offset, uint8_t* dst, size_t len) -> size_t {
    if (len == 0u || !CheckedRangeWithin(offset, len, file_size) ||
        offset > static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max())) {
      return 0u;
    }
    in.clear();
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!in.good()) {
      return 0u;
    }
    in.read(reinterpret_cast<char*>(dst), static_cast<std::streamsize>(len));
    const std::streamsize got = in.gcount();
    return got > 0 ? static_cast<size_t>(got) : 0u;
  };

  if (HasPeMagic(head) || ext == "exe" || ext == "dll" || ext == "scr") {
    // If PE has a valid Security Directory beyond the 64 KiB header prefix,
    // do a bounded 8-byte seek to verify WIN_CERTIFICATE.dwLength directly.
    std::array<uint8_t, 8> cert_hdr{};
    bool has_cert_hdr = false;
    if (HasPeMagic(head)) {
      const uint32_t e_lfanew = ReadLe32(head.data() + 0x3Cu);
      if (CheckedRangeWithin(e_lfanew, 24u, head.size())) {
        const uint16_t opt_size = ReadLe16(head.data() + e_lfanew + 20u);
        const uint64_t opt_off = static_cast<uint64_t>(e_lfanew) + 24u;
        if (CheckedRangeWithin(opt_off, opt_size, head.size()) &&
            opt_size >= 2u) {
          const uint16_t magic = ReadLe16(head.data() + opt_off);
          const size_t num_off = (magic == kPe32PlusMagic) ? 108u : 92u;
          const size_t dir_off = (magic == kPe32PlusMagic) ? 112u : 96u;
          if ((magic == kPe32Magic || magic == kPe32PlusMagic) &&
              opt_size >= dir_off + (kPeSecurityDirIndex + 1u) * 8u) {
            const uint32_t num_dirs = ReadLe32(head.data() + opt_off + num_off);
            if (num_dirs > kPeSecurityDirIndex) {
              const size_t sec_pos =
                  static_cast<size_t>(opt_off) + dir_off +
                  kPeSecurityDirIndex * 8u;
              const uint32_t sec_off = ReadLe32(head.data() + sec_pos);
              const uint32_t sec_sz = ReadLe32(head.data() + sec_pos + 4u);
              if (sec_off >= opt_off + opt_size && sec_sz >= 8u &&
                  CheckedRangeWithin(sec_off, sec_sz, file_size)) {
                has_cert_hdr =
                    (read_file_at(sec_off, cert_hdr.data(), cert_hdr.size()) ==
                     cert_hdr.size());
              }
            }
          }
        }
      }
    }
    report = InspectPeCore(head, filename_utf8, file_size, cert_hdr,
                           has_cert_hdr);
  } else if (HasShellLinkMagic(head) || ext == "lnk") {
    if (file_size <= kMaxLnkInspectBytes && file_size > head.size()) {
      std::vector<uint8_t> full_lnk(static_cast<size_t>(file_size));
      const size_t got = read_file_at(0u, full_lnk.data(), full_lnk.size());
      full_lnk.resize(got);
      report = InspectShellLinkBytes(full_lnk);
    } else {
      report = InspectShellLinkBytes(head);
    }
  } else if (ext == "msi") {
    report = InspectMsiBytes(head, filename_utf8);
  } else if (ext == "iso" || ext == "img" ||
             file_size >= kIsoPrimaryDescriptorOffset + kIsoSectorSize) {
    // Bounded seek to sector 16..31 without loading the disc image into RAM.
    bool is_iso_candidate = (ext == "iso" || ext == "img");
    IsoDescriptorRef pvd;
    IsoDescriptorRef joliet;
    std::vector<uint8_t> sector(static_cast<size_t>(kIsoSectorSize));
    for (size_t i = 0; i < kMaxIsoDescriptorsToScan; ++i) {
      const uint64_t desc_off = kIsoPrimaryDescriptorOffset +
                                static_cast<uint64_t>(i) * kIsoSectorSize;
      if (read_file_at(desc_off, sector.data(), sector.size()) !=
          sector.size()) {
        break;
      }
      if (!HasIsoDescriptorSignature(sector)) {
        break;
      }
      is_iso_candidate = true;
      if (sector[0] == 0xFFu) {
        break;
      }
      IsoDescriptorRef parsed;
      if (ParseIsoVolumeDescriptor(sector, &parsed)) {
        if (!parsed.is_joliet && !pvd.found) {
          pvd = parsed;
        } else if (parsed.is_joliet && !joliet.found) {
          joliet = parsed;
        }
      }
    }

    if (is_iso_candidate) {
      report.kind = BinaryFileKind::kIso9660;
      size_t total_entries = 0u;
      bool hit_limit = false;
      bool saw_malformed = false;

      auto scan_file_desc = [&](const IsoDescriptorRef& desc) {
        if (!desc.found) {
          return;
        }
        uint64_t root_offset = 0u;
        if (!CheckedMulU64(desc.root_extent_lba, desc.block_size,
                           &root_offset) ||
            root_offset >= file_size) {
          saw_malformed = true;
          return;
        }
        const uint64_t avail = file_size - root_offset;
        const uint64_t clamped = std::min<uint64_t>(desc.root_data_length,
                                                    kMaxIsoRootDirectoryBytes);
        if (clamped > avail) {
          saw_malformed = true;
        }
        const size_t to_read =
            static_cast<size_t>(std::min<uint64_t>(clamped, avail));
        if (to_read == 0u) {
          return;
        }
        std::vector<uint8_t> dir_buf(to_read);
        const size_t got = read_file_at(root_offset, dir_buf.data(), to_read);
        dir_buf.resize(got);
        ScanIsoRootDirectoryBuffer(dir_buf, desc.block_size, desc.is_joliet,
                                   &total_entries, &hit_limit, &saw_malformed,
                                   &report);
      };

      scan_file_desc(pvd);
      if (joliet.found &&
          (!pvd.found || joliet.root_extent_lba != pvd.root_extent_lba ||
           joliet.root_data_length != pvd.root_data_length)) {
        scan_file_desc(joliet);
      }
      FinalizeIsoReport(&report, pvd.found, hit_limit, saw_malformed);
    } else {
      report.kind = BinaryFileKind::kUnknown;
      report.risk_level = BinaryRiskLevel::kSafe;
      report.summary =
          "No suspicious executable, shortcut, or disc-image structures were "
          "detected.";
    }
  } else {
    report.kind = BinaryFileKind::kUnknown;
    report.risk_level = BinaryRiskLevel::kSafe;
    report.summary =
        "No suspicious executable, shortcut, or disc-image structures were "
        "detected.";
  }

  in.close();

  if (compute_sha256) {
    report.sha256_hex = ComputeFileSha256Hex(path, max_sha256_bytes);
  }
  return report;
}

}  // namespace boring::downloads
