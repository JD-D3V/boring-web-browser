// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/remote_access_tools.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace boring {
namespace guards {

namespace {

struct Tool {
  const char* name;
  const char* token;  // Looked for in the file name, see the list.
  const char* host;   // The vendor's download server, see the list.
};

constexpr Tool kTools[] = {
#define TOOL(name, token, host) {name, token, host},
#include "components/boring/guards/remote_access_tools.inc"
#undef TOOL
};

// Things a person runs, installs, or mounts as a drive. Judged by the end of
// the name.
constexpr const char* kProgramTypes[] = {
    "exe",  "msi", "msix", "msixbundle", "appx", "appxbundle",
    "dmg",  "pkg", "deb",  "rpm",        "apk",  "appimage",
    // Programs under another name, or disk images that mount as a drive.
    "scr",  "com", "pif",  "bat",        "cmd",  "ps1",
    "vbs",  "vbe", "hta",  "lnk",        "msp",  "iso",
    "img",  "vhd", "vhdx",
    // Scripts and files Windows runs or applies on a double click.
    "js",   "jse", "wsf",  "wsh",        "msc",  "cpl",
    "chm",  "jar", "reg",
};

// Could hold one of them. Counts for a name match, but not for a host
// match: a zip from the vendor's server is as likely to be a manual.
constexpr const char* kArchiveTypes[] = {"zip", "7z", "rar", "cab"};

// High-risk standalone lure extensions commonly used in phishing, ClickFix,
// and Mark-of-the-Web bypasses. Ordinary software installers (.exe, .msi) and
// regular scripts (.js) are intentionally NOT in this standalone list.
constexpr const char* kSuspiciousLureTypes[] = {
    "hta", "lnk", "vbs", "vbe", "jse", "wsf",
    "wsh", "msc", "chm", "vhd", "vhdx", "img",
};

// Benign document/media endings scammers place before an executable extension
// to make "invoice.pdf.exe" or "report.docx.scr" look safe.
constexpr const char* kDisguiseInnerTypes[] = {
    "pdf",  "doc",  "docx", "xls",  "xlsx", "ppt",  "pptx", "rtf",
    "odt",  "ods",  "txt",  "csv",  "jpg",  "jpeg", "png",  "gif",
    "bmp",  "webp", "svg",  "mp3",  "mp4",  "mov",  "avi",  "wav",
    "html", "htm",  "xml",  "ics",  "eml",  "msg",
};

// Executable/script/container endings that are dangerous when disguised after
// a benign document extension.
constexpr const char* kDisguiseOuterTypes[] = {
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe",
    "js",  "jse", "wsf", "wsh", "hta", "lnk", "msi", "msp", "msc",
    "cpl", "jar", "reg", "chm", "iso", "img", "vhd", "vhdx",
};

char Lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAlnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

bool IsDigit(char c) {
  return c >= '0' && c <= '9';
}

// Latin letters with marks as their base letter ('-' for none): U+00C0 to
// U+00FF, then U+0100 to U+017F. A name written with the marks as separate
// code points already folds, the marks are dropped below.
constexpr char kLatin1Base[] =
    "aaaaaaaceeeeiiiidnooooo-ouuuuy--"
    "aaaaaaaceeeeiiiidnooooo-ouuuuy-y";
constexpr char kLatinExtendedABase[] =
    "aaaaaa"            // 0100
    "cccccccc"          // 0106
    "dddd"              // 010E
    "eeeeeeeeee"        // 0112
    "gggggggg"          // 011C
    "hhhh"              // 0124
    "iiiiiiiiii"        // 0128
    "--"                // 0132
    "jj"                // 0134
    "kkk"               // 0136
    "llllllllll"        // 0139
    "nnnnnnnnn"         // 0143
    "oooooooo"          // 014C, and the ligature OE
    "rrrrrr"            // 0154
    "ssssssss"          // 015A
    "tttttt"            // 0162
    "uuuuuuuuuuuu"      // 0168
    "ww"                // 0174
    "yyy"               // 0176
    "zzzzzz"            // 0179
    "s";                // 017F
static_assert(sizeof(kLatin1Base) - 1 == 64);
static_assert(sizeof(kLatinExtendedABase) - 1 == 128);

// Letters of other alphabets that read as a Latin letter, as lower case
// ASCII, or 0 for any other code point. Enough for a Cyrillic A in AnyDesk to
// be seen as "anydesk": Latin letters with marks, Cyrillic and Greek capitals
// and small letters, and full width Latin.
char Confusable(uint32_t cp) {
  if (cp >= 0xC0 && cp <= 0xFF) {
    const char c = kLatin1Base[cp - 0xC0];
    return c == '-' ? 0 : c;
  }
  if (cp >= 0x100 && cp <= 0x17F) {
    const char c = kLatinExtendedABase[cp - 0x100];
    return c == '-' ? 0 : c;
  }
  static constexpr struct {
    uint32_t cp;
    char to;
  } kTable[] = {
      {0x0410, 'a'}, {0x0412, 'b'}, {0x0415, 'e'}, {0x041A, 'k'},
      {0x041C, 'm'}, {0x041D, 'h'}, {0x041E, 'o'}, {0x0420, 'p'},
      {0x0421, 'c'}, {0x0422, 't'}, {0x0423, 'y'}, {0x0425, 'x'},
      {0x0430, 'a'}, {0x0435, 'e'}, {0x043E, 'o'}, {0x0440, 'p'},
      {0x0441, 'c'}, {0x0443, 'y'}, {0x0445, 'x'}, {0x0455, 's'},
      {0x0456, 'i'}, {0x0458, 'j'}, {0x0391, 'a'}, {0x0392, 'b'},
      {0x0395, 'e'}, {0x0396, 'z'}, {0x0397, 'h'}, {0x0399, 'i'},
      {0x039A, 'k'}, {0x039C, 'm'}, {0x039D, 'n'}, {0x039F, 'o'},
      {0x03A1, 'p'}, {0x03A4, 't'}, {0x03A5, 'y'}, {0x03A7, 'x'},
      {0x03B1, 'a'}, {0x03B9, 'i'}, {0x03BD, 'v'}, {0x03BF, 'o'},
      {0x03C1, 'p'},
  };
  for (const auto& entry : kTable) {
    if (entry.cp == cp) {
      return entry.to;
    }
  }
  if (cp >= 0xFF21 && cp <= 0xFF3A) {
    return static_cast<char>('a' + (cp - 0xFF21));
  }
  if (cp >= 0xFF41 && cp <= 0xFF5A) {
    return static_cast<char>('a' + (cp - 0xFF41));
  }
  return 0;
}

// The letters and digits of a UTF-8 name as lower case ASCII, with look-alike
// letters folded and everything else (spaces, marks, other scripts) dropped.
std::string Squash(std::string_view name) {
  std::string out;
  for (size_t i = 0; i < name.size();) {
    const unsigned char lead = static_cast<unsigned char>(name[i]);
    uint32_t cp = lead;
    size_t length = 1;
    if (lead >= 0xF0) {
      length = 4;
      cp = lead & 0x07;
    } else if (lead >= 0xE0) {
      length = 3;
      cp = lead & 0x0F;
    } else if (lead >= 0xC0) {
      length = 2;
      cp = lead & 0x1F;
    }
    if (length > 1) {
      if (i + length > name.size()) {
        break;
      }
      for (size_t k = 1; k < length; ++k) {
        cp = (cp << 6) | (static_cast<unsigned char>(name[i + k]) & 0x3F);
      }
    }
    i += length;
    const char c = length == 1 ? Lower(static_cast<char>(cp)) : Confusable(cp);
    if (IsAlnum(c)) {
      out.push_back(c);
    }
  }
  return out;
}

template <size_t N>
bool OneOf(const std::string& value, const char* const (&list)[N]) {
  for (const char* item : list) {
    if (value == item) {
      return true;
    }
  }
  return false;
}

bool HostIsOrEndsWith(const std::string& host, const std::string& domain) {
  if (host == domain) {
    return true;
  }
  return host.size() > domain.size() &&
         host.compare(host.size() - domain.size(), domain.size(), domain) ==
             0 &&
         host[host.size() - domain.size() - 1] == '.';
}

std::string_view BaseName(std::string_view file_name) {
  const size_t slash = file_name.find_last_of("/\\");
  if (slash != std::string_view::npos) {
    file_name.remove_prefix(slash + 1);
  }
  return file_name;
}

std::string LowerAscii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(Lower(c));
  }
  return out;
}

// Detects Unicode bidirectional override/isolate control characters
// (U+202A..U+202E, U+2066..U+2069) used for RLO filename spoofing.
bool ContainsBidiControl(std::string_view s) {
  for (size_t i = 0; i + 2 < s.size(); ++i) {
    const unsigned char b0 = static_cast<unsigned char>(s[i]);
    if (b0 != 0xE2) {
      continue;
    }
    const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
    const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
    if ((b1 == 0x80 && b2 >= 0xAA && b2 <= 0xAE) ||
        (b1 == 0x81 && b2 >= 0xA6 && b2 <= 0xA9)) {
      return true;
    }
  }
  return false;
}

// Strips trailing whitespace and browser deduplication suffixes like " (1)"
// from a filename stem before checking for a disguised inner extension.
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
        if (!IsDigit(stem[i])) {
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

}  // namespace

std::string MatchRemoteAccessTool(std::string_view file_name,
                                  std::string_view host) {
  // Only the last part of a path is the name.
  file_name = BaseName(file_name);
  // A name with no ending may be saved as a program once the type is known
  // (served as application/x-msdownload), so it counts as one.
  const size_t dot = file_name.find_last_of('.');
  const bool no_extension = dot == std::string_view::npos;

  std::string extension;
  if (!no_extension) {
    extension = LowerAscii(file_name.substr(dot + 1));
  }
  const bool program = no_extension || OneOf(extension, kProgramTypes);
  if (!program && !OneOf(extension, kArchiveTypes)) {
    return std::string();
  }

  const std::string squashed = Squash(
      no_extension ? file_name : file_name.substr(0, dot));
  for (const Tool& tool : kTools) {
    if (tool.token[0] != '\0' &&
        squashed.find(tool.token) != std::string::npos) {
      return tool.name;
    }
  }

  // A host match needs a real program ending: an unnamed file from the
  // vendor's server may be anything.
  if (no_extension || !program) {
    return std::string();
  }
  std::string lowered_host = LowerAscii(host);
  while (!lowered_host.empty() && lowered_host.back() == '.') {
    lowered_host.pop_back();
  }
  for (const Tool& tool : kTools) {
    if (tool.host[0] != '\0' && HostIsOrEndsWith(lowered_host, tool.host)) {
      return tool.name;
    }
  }
  return std::string();
}

DownloadRiskAssessment ClassifySuspiciousDownload(std::string_view file_name,
                                                  std::string_view host) {
  DownloadRiskAssessment out;
  file_name = BaseName(file_name);
  if (file_name.empty()) {
    return out;
  }

  // 1. Remote-access / RMM tool check.
  const std::string tool = MatchRemoteAccessTool(file_name, host);
  if (!tool.empty()) {
    out.kind = DownloadThreatKind::kRemoteAccessTool;
    out.detail = tool;
    out.reason =
        "Scammers ask people to install " + tool +
        " so they can control the computer.";
    return out;
  }

  // 2. Unicode bidirectional override (RLO) filename spoofing.
  if (ContainsBidiControl(file_name)) {
    out.kind = DownloadThreatKind::kDoubleExtensionDisguise;
    out.detail = "bidi-spoof";
    out.reason =
        "This file name uses hidden text-direction controls to disguise its "
        "real file type.";
    return out;
  }

  // Strip trailing dots/spaces Windows ignores when executing a file.
  std::string_view trimmed = file_name;
  while (!trimmed.empty() &&
         (trimmed.back() == ' ' || trimmed.back() == '\t' ||
          trimmed.back() == '.')) {
    trimmed.remove_suffix(1);
  }
  const size_t last_dot = trimmed.find_last_of('.');
  if (last_dot == std::string_view::npos || last_dot + 1 >= trimmed.size()) {
    return out;
  }
  const std::string outer_ext = LowerAscii(trimmed.substr(last_dot + 1));

  // 3. Double-extension disguise: e.g. invoice.pdf.exe, report.docx.scr,
  // statement.pdf   .bat, receipt.pdf (1).exe.
  if (OneOf(outer_ext, kDisguiseOuterTypes)) {
    const std::string_view stem =
        StripPaddingAndCopyNumber(trimmed.substr(0, last_dot));
    const size_t prev_dot = stem.find_last_of('.');
    if (prev_dot != std::string_view::npos && prev_dot > 0 &&
        prev_dot + 1 < stem.size()) {
      const std::string inner_ext = LowerAscii(stem.substr(prev_dot + 1));
      if (OneOf(inner_ext, kDisguiseInnerTypes)) {
        out.kind = DownloadThreatKind::kDoubleExtensionDisguise;
        out.detail = "." + inner_ext + "." + outer_ext;
        out.reason =
            "This file is disguised as a ." + inner_ext +
            " document, but it is actually a ." + outer_ext + " file that can "
            "run on your computer.";
        return out;
      }
    }
  }

  // 4. High-risk standalone lure extensions (.hta, .lnk, .vbs, .vbe, .jse,
  // .wsf, .wsh, .msc, .chm, .vhd, .vhdx, .img).
  if (OneOf(outer_ext, kSuspiciousLureTypes)) {
    out.kind = DownloadThreatKind::kSuspiciousLureExtension;
    out.detail = "." + outer_ext;
    out.reason =
        "Files ending in ." + outer_ext +
        " are often used in scams to run hidden commands on Windows.";
    return out;
  }

  return out;
}

}  // namespace guards
}  // namespace boring
