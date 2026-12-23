// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/qr_url_guard.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace boring {
namespace guards {

namespace {

using View = std::string_view;

constexpr int kMaxRedirectDepth = 3;

char Lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int HexValue(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  if (c >= 'A' && c <= 'F') {
    return 10 + (c - 'A');
  }
  return -1;
}

std::string ToLowerAscii(View s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(Lower(c));
  }
  return out;
}

View TrimWhitespace(View s) {
  while (!s.empty() && (static_cast<unsigned char>(s.front()) <= 0x20)) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (static_cast<unsigned char>(s.back()) <= 0x20)) {
    s.remove_suffix(1);
  }
  return s;
}

// Browsers strip ASCII tab, CR, and LF anywhere inside a URL before parsing.
std::string StripUrlControlChars(View s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '\t' || c == '\r' || c == '\n') {
      continue;
    }
    out.push_back(c);
  }
  return out;
}

std::string PercentDecode(View s) {
  std::string out;
  out.reserve(s.size());
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] == '%' && i + 2 < s.size()) {
      const int hi = HexValue(s[i + 1]);
      const int lo = HexValue(s[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    out.push_back(s[i]);
  }
  return out;
}

void AddFlag(DestinationRiskReport* report,
             DestinationRiskFlag flag,
             DestinationRiskLevel min_level,
             std::string reason) {
  const uint32_t bit = static_cast<uint32_t>(flag);
  const bool already = (report->flags & bit) != 0;
  report->flags |= bit;
  if (static_cast<int>(min_level) > static_cast<int>(report->level)) {
    report->level = min_level;
  }
  report->needs_preview = true;
  if (!already && !reason.empty()) {
    report->reasons.push_back(std::move(reason));
  }
}

bool HostIsOrSubdomainOf(View host, View domain) {
  if (host == domain) {
    return true;
  }
  return host.size() > domain.size() &&
         host.compare(host.size() - domain.size(), domain.size(), domain) ==
             0 &&
         host[host.size() - domain.size() - 1] == '.';
}

// Extracts the scheme if present at the start of `url`, returning true and
// setting `scheme_out` (lowercased) and `after_colon`.
bool ExtractScheme(View url, std::string* scheme_out, View* after_colon) {
  if (url.empty() || !IsAsciiAlpha(url[0])) {
    return false;
  }
  size_t i = 1;
  while (i < url.size()) {
    const char c = url[i];
    if (c == ':') {
      *scheme_out = ToLowerAscii(url.substr(0, i));
      *after_colon = url.substr(i + 1);
      return true;
    }
    if (!IsAsciiAlpha(c) && !IsAsciiDigit(c) && c != '+' && c != '-' &&
        c != '.') {
      return false;
    }
    ++i;
  }
  return false;
}

// Parses a single IPv4 part in decimal, octal (leading 0), or hex (0x...).
bool ParseIpv4Part(View part, uint64_t* value_out) {
  if (part.empty()) {
    return false;
  }
  uint64_t val = 0;
  if (part.size() >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X')) {
    if (part.size() == 2) {
      return false;
    }
    for (size_t i = 2; i < part.size(); ++i) {
      const int d = HexValue(part[i]);
      if (d < 0) {
        return false;
      }
      if (val > 0xFFFFFFFFULL) {
        return false;
      }
      val = (val << 4) | static_cast<uint64_t>(d);
    }
    *value_out = val;
    return val <= 0xFFFFFFFFULL;
  }
  if (part.size() > 1 && part[0] == '0') {
    for (char c : part) {
      if (c < '0' || c > '7') {
        return false;
      }
      if (val > 0xFFFFFFFFULL) {
        return false;
      }
      val = (val << 3) | static_cast<uint64_t>(c - '0');
    }
    *value_out = val;
    return val <= 0xFFFFFFFFULL;
  }
  for (char c : part) {
    if (!IsAsciiDigit(c)) {
      return false;
    }
    if (val > 0xFFFFFFFFULL) {
      return false;
    }
    val = val * 10 + static_cast<uint64_t>(c - '0');
  }
  *value_out = val;
  return val <= 0xFFFFFFFFULL;
}

// Detects standard dotted-quad IPv4 as well as shorthand, decimal integer,
// octal, and hex IPv4 forms accepted by URL parsers.
bool IsRawIpv4Host(View host) {
  if (host.empty()) {
    return false;
  }
  std::vector<View> parts;
  size_t start = 0;
  while (start <= host.size()) {
    const size_t dot = host.find('.', start);
    if (dot == View::npos) {
      parts.push_back(host.substr(start));
      break;
    }
    parts.push_back(host.substr(start, dot - start));
    start = dot + 1;
  }
  if (parts.empty() || parts.size() > 4) {
    return false;
  }
  for (size_t i = 0; i < parts.size(); ++i) {
    uint64_t val = 0;
    if (!ParseIpv4Part(parts[i], &val)) {
      return false;
    }
    if (i + 1 < parts.size()) {
      if (val > 255) {
        return false;
      }
    } else {
      const uint64_t max_last =
          parts.size() == 1
              ? 0xFFFFFFFFULL
              : (1ULL << (8 * (5 - parts.size()))) - 1ULL;
      if (val > max_last) {
        return false;
      }
    }
  }
  return true;
}

bool IsRawIpv6Host(View host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  if (host.size() < 2 || host.find(':') == View::npos) {
    return false;
  }
  for (char c : host) {
    if (c != ':' && c != '.' && !IsAsciiHex(c)) {
      return false;
    }
  }
  return true;
}

// ---- RFC 3492 Punycode decoding & IDN confusable analysis ----

int PunycodeDigit(char c) {
  if (c >= 'a' && c <= 'z') {
    return c - 'a';
  }
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= '0' && c <= '9') {
    return 26 + (c - '0');
  }
  return -1;
}

uint32_t PunycodeAdapt(uint32_t delta, uint32_t numpoints, bool firsttime) {
  delta = firsttime ? delta / 700 : delta / 2;
  delta += delta / numpoints;
  uint32_t k = 0;
  while (delta > 455) {  // ((36 - 1) * 26) / 2
    delta /= 35;
    k += 36;
  }
  return k + (36 * delta) / (delta + 38);
}

// Decodes a punycode payload (after "xn--") into Unicode code points.
// Returns false on malformed input or overflow.
bool DecodePunycode(View input, std::vector<uint32_t>* out) {
  out->clear();
  if (input.empty() || input.size() > 63) {
    return false;
  }
  const size_t delim = input.rfind('-');
  size_t in_pos = 0;
  if (delim != View::npos) {
    for (size_t i = 0; i < delim; ++i) {
      const unsigned char ch = static_cast<unsigned char>(input[i]);
      if (ch >= 0x80) {
        return false;
      }
      out->push_back(static_cast<uint32_t>(Lower(static_cast<char>(ch))));
    }
    in_pos = delim + 1;
  }
  if (in_pos >= input.size()) {
    return false;
  }

  uint32_t n = 128;
  uint32_t i = 0;
  uint32_t bias = 72;
  constexpr uint32_t kMaxCp = 0x10FFFF;

  while (in_pos < input.size()) {
    const uint32_t oldi = i;
    uint32_t w = 1;
    for (uint32_t k = 36;; k += 36) {
      if (in_pos >= input.size()) {
        return false;
      }
      const int digit = PunycodeDigit(input[in_pos++]);
      if (digit < 0) {
        return false;
      }
      const uint32_t d = static_cast<uint32_t>(digit);
      if (d > (std::numeric_limits<uint32_t>::max() - i) / w) {
        return false;
      }
      i += d * w;
      const uint32_t t = (k <= bias) ? 1 : (k >= bias + 26 ? 26 : k - bias);
      if (d < t) {
        break;
      }
      if (w > std::numeric_limits<uint32_t>::max() / (36 - t)) {
        return false;
      }
      w *= (36 - t);
    }
    const uint32_t len_plus_one = static_cast<uint32_t>(out->size()) + 1;
    bias = PunycodeAdapt(i - oldi, len_plus_one, oldi == 0);
    if (i / len_plus_one > kMaxCp - n) {
      return false;
    }
    n += i / len_plus_one;
    if (n > kMaxCp || (n >= 0xD800 && n <= 0xDFFF)) {
      return false;
    }
    i %= len_plus_one;
    out->insert(out->begin() + static_cast<std::ptrdiff_t>(i), n);
    if (out->size() > 63) {
      return false;
    }
    ++i;
  }
  return !out->empty();
}

bool DecodeUtf8(View s, std::vector<uint32_t>* out) {
  out->clear();
  for (size_t i = 0; i < s.size();) {
    const unsigned char b0 = static_cast<unsigned char>(s[i]);
    uint32_t cp = 0;
    size_t len = 1;
    if (b0 < 0x80) {
      cp = static_cast<uint32_t>(Lower(static_cast<char>(b0)));
    } else if ((b0 & 0xE0) == 0xC0) {
      len = 2;
      cp = b0 & 0x1F;
    } else if ((b0 & 0xF0) == 0xE0) {
      len = 3;
      cp = b0 & 0x0F;
    } else if ((b0 & 0xF8) == 0xF0) {
      len = 4;
      cp = b0 & 0x07;
    } else {
      return false;
    }
    if (i + len > s.size()) {
      return false;
    }
    for (size_t k = 1; k < len; ++k) {
      const unsigned char bk = static_cast<unsigned char>(s[i + k]);
      if ((bk & 0xC0) != 0x80) {
        return false;
      }
      cp = (cp << 6) | (bk & 0x3F);
    }
    out->push_back(cp);
    i += len;
  }
  return true;
}

enum class ScriptKind {
  kCommon,
  kLatin,
  kCyrillic,
  kGreek,
  kHanKanaHangul,
  kOther,
};

ScriptKind ClassifyScript(uint32_t cp) {
  if ((cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') ||
      (cp >= 0x00C0 && cp <= 0x024F) || (cp >= 0x1E00 && cp <= 0x1EFF)) {
    return ScriptKind::kLatin;
  }
  if ((cp >= 0x0400 && cp <= 0x052F) || (cp >= 0x2DE0 && cp <= 0x2DFF)) {
    return ScriptKind::kCyrillic;
  }
  if ((cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x1F00 && cp <= 0x1FFF)) {
    return ScriptKind::kGreek;
  }
  if ((cp >= 0x3040 && cp <= 0x30FF) || (cp >= 0x3400 && cp <= 0x9FFF) ||
      (cp >= 0xAC00 && cp <= 0xD7AF)) {
    return ScriptKind::kHanKanaHangul;
  }
  if ((cp >= '0' && cp <= '9') || cp == '-' || cp == '_') {
    return ScriptKind::kCommon;
  }
  return ScriptKind::kOther;
}

bool IsInvisibleOrFormatChar(uint32_t cp) {
  return cp == 0x00AD || cp == 0x034F ||
         (cp >= 0x200B && cp <= 0x200F) ||
         (cp >= 0x202A && cp <= 0x202E) ||
         (cp >= 0x2060 && cp <= 0x2069) || cp == 0xFEFF;
}

bool IsFullwidthOrMathSpoof(uint32_t cp) {
  return (cp >= 0xFF01 && cp <= 0xFF5E) || (cp >= 0x1D400 && cp <= 0x1D7FF) ||
         (cp >= 0x24B6 && cp <= 0x24E9);
}

// Cyrillic and Greek characters that closely imitate ASCII Latin letters
// (used for whole-script confusable detection like "аррӏе.com" -> "apple").
char ConfusableNonLatinToAscii(uint32_t cp) {
  static constexpr struct {
    uint32_t cp;
    char ascii;
  } kMap[] = {
      // Cyrillic
      {0x0410, 'a'}, {0x0430, 'a'}, {0x0412, 'b'}, {0x0421, 'c'},
      {0x0441, 'c'}, {0x0415, 'e'}, {0x0435, 'e'}, {0x0454, 'e'},
      {0x041D, 'h'}, {0x04BB, 'h'}, {0x0406, 'i'}, {0x0456, 'i'},
      {0x0408, 'j'}, {0x0458, 'j'}, {0x041A, 'k'}, {0x043A, 'k'},
      {0x04CF, 'l'}, {0x04C0, 'l'}, {0x041C, 'm'}, {0x041E, 'o'},
      {0x043E, 'o'}, {0x0420, 'p'}, {0x0440, 'p'}, {0x0405, 's'},
      {0x0455, 's'}, {0x0422, 't'}, {0x0425, 'x'}, {0x0445, 'x'},
      {0x0423, 'y'}, {0x0443, 'y'}, {0x04AE, 'y'}, {0x04AF, 'y'},
      {0x0501, 'd'}, {0x051B, 'q'}, {0x051D, 'w'},
      // Greek
      {0x0391, 'a'}, {0x03B1, 'a'}, {0x0392, 'b'}, {0x0395, 'e'},
      {0x0396, 'z'}, {0x0397, 'h'}, {0x0399, 'i'}, {0x03B9, 'i'},
      {0x039A, 'k'}, {0x03BA, 'k'}, {0x039C, 'm'}, {0x039D, 'n'},
      {0x03BD, 'v'}, {0x039F, 'o'}, {0x03BF, 'o'}, {0x03A1, 'p'},
      {0x03C1, 'p'}, {0x03A4, 't'}, {0x03C4, 't'}, {0x03A5, 'y'},
      {0x03C5, 'u'}, {0x03A7, 'x'}, {0x03C7, 'x'}, {0x03F2, 'c'},
  };
  for (const auto& e : kMap) {
    if (e.cp == cp) {
      return e.ascii;
    }
  }
  return 0;
}

// Folds Latin diacritics in U+00C0..U+017F to base ASCII letters to catch
// diacritic brand spoofs (e.g., "pàypal.com", "góogle.com", "ápple.com")
// without flagging ordinary European words like "münchen.de" or "café.fr".
char FoldLatinDiacritic(uint32_t cp) {
  static constexpr char kLatin1[] =
      "aaaaaaaceeeeiiiidnooooo-ouuuuy--"
      "aaaaaaaceeeeiiiidnooooo-ouuuuy-y";
  static constexpr char kLatinExtA[] =
      "aaaaaaccccccccddddeeeeeeeeeegggggggghhhhiiiiiiiiii--jjkkk"
      "llllllllllnnnnnnnnnoooooooorrrrrrssssssssttttttuuuuuuuuuuuu"
      "wwyyyzzzzzzs";
  if (cp >= 0xC0 && cp <= 0xFF) {
    const char c = kLatin1[cp - 0xC0];
    return c == '-' ? 0 : c;
  }
  if (cp >= 0x100 && cp <= 0x17F) {
    const char c = kLatinExtA[cp - 0x100];
    return c == '-' ? 0 : c;
  }
  return 0;
}

constexpr View kProtectedBrands[] = {
    "amazon",    "apple",      "bankofamerica", "barclays",  "binance",
    "chase",     "citibank",   "coinbase",      "dropbox",   "ebay",
    "facebook",  "github",     "google",        "hsbc",      "icloud",
    "instagram", "linkedin",   "mcafee",        "microsoft", "netflix",
    "norton",    "office",     "outlook",       "paypal",    "revolut",
    "santander", "spotify",    "stripe",        "telegram",  "wellsfargo",
    "whatsapp",  "yahoo",      "zoom",
};

bool IsNonAsciiTld(View tld) {
  return tld.size() >= 4 && tld.substr(0, 4) == "xn--";
}

bool IsCyrillicFriendlyTld(View tld) {
  return tld == "ru" || tld == "su" || tld == "ua" || tld == "by" ||
         tld == "kz" || tld == "bg" || tld == "rs" || tld == "mk" ||
         tld == "xn--p1ai" || tld == "xn--j1amh" || tld == "xn--90ais";
}

bool IsGreekFriendlyTld(View tld) {
  return tld == "gr" || tld == "cy" || tld == "xn--qxam";
}

bool HasPunycodeOrIdnSpoof(View host) {
  if (host.empty()) {
    return false;
  }
  std::vector<View> labels;
  size_t start = 0;
  while (start <= host.size()) {
    const size_t dot = host.find('.', start);
    if (dot == View::npos) {
      labels.push_back(host.substr(start));
      break;
    }
    labels.push_back(host.substr(start, dot - start));
    start = dot + 1;
  }
  if (labels.empty()) {
    return false;
  }
  const View tld = labels.back();

  for (View label : labels) {
    if (label.empty()) {
      continue;
    }
    const bool is_punycode = label.size() >= 4 && label.substr(0, 4) == "xn--";
    bool has_non_ascii = false;
    for (unsigned char ch : label) {
      if (ch >= 0x80) {
        has_non_ascii = true;
        break;
      }
    }
    if (!is_punycode && !has_non_ascii) {
      continue;
    }

    std::vector<uint32_t> cps;
    if (is_punycode) {
      if (!DecodePunycode(label.substr(4), &cps)) {
        return true;  // Malformed punycode label.
      }
    } else {
      if (!DecodeUtf8(label, &cps)) {
        return true;  // Invalid UTF-8 in hostname.
      }
    }

    bool has_latin = false;
    bool has_cyrillic = false;
    bool has_greek = false;
    bool has_other_alpha = false;
    bool has_diacritic_latin = false;
    int non_latin_letters = 0;
    int confusable_non_latin = 0;
    std::string folded_latin;

    for (uint32_t cp : cps) {
      if (IsInvisibleOrFormatChar(cp) || IsFullwidthOrMathSpoof(cp)) {
        return true;
      }
      const ScriptKind script = ClassifyScript(cp);
      if (script == ScriptKind::kLatin) {
        has_latin = true;
        if (cp < 0x80) {
          folded_latin.push_back(Lower(static_cast<char>(cp)));
        } else {
          has_diacritic_latin = true;
          const char base = FoldLatinDiacritic(cp);
          if (base != 0) {
            folded_latin.push_back(base);
          }
        }
      } else if (script == ScriptKind::kCyrillic) {
        has_cyrillic = true;
        ++non_latin_letters;
        const char ascii = ConfusableNonLatinToAscii(cp);
        if (ascii != 0) {
          ++confusable_non_latin;
          folded_latin.push_back(ascii);
        }
      } else if (script == ScriptKind::kGreek) {
        has_greek = true;
        ++non_latin_letters;
        const char ascii = ConfusableNonLatinToAscii(cp);
        if (ascii != 0) {
          ++confusable_non_latin;
          folded_latin.push_back(ascii);
        }
      } else if (script == ScriptKind::kCommon) {
        if (cp < 0x80) {
          folded_latin.push_back(static_cast<char>(cp));
        }
      } else {
        has_other_alpha = true;
      }
    }

    // 1. Mixed-script confusable label (e.g., Latin + Cyrillic or Latin + Greek).
    const int confusable_scripts =
        (has_latin ? 1 : 0) + (has_cyrillic ? 1 : 0) + (has_greek ? 1 : 0);
    if (confusable_scripts >= 2) {
      return true;
    }

    // 2. Whole-script confusable label (every letter in Cyrillic/Greek looks
    // like an ASCII Latin letter, e.g. "аррӏе.com" / "xn--80ak6aa92e.com").
    if (non_latin_letters >= 3 && confusable_non_latin == non_latin_letters &&
        !has_other_alpha) {
      if (has_cyrillic && !IsCyrillicFriendlyTld(tld) && !IsNonAsciiTld(tld)) {
        return true;
      }
      if (has_greek && !IsGreekFriendlyTld(tld) && !IsNonAsciiTld(tld)) {
        return true;
      }
    }

    // 3. Diacritic or confusable skeleton impersonating a major brand
    // (e.g., "pàypal.com", "secure-pàypal.com", "góogle.com", or "аррӏе.ru").
    if ((has_diacritic_latin || confusable_non_latin > 0) &&
        !folded_latin.empty()) {
      for (View brand : kProtectedBrands) {
        if (folded_latin == brand) {
          return true;
        }
      }
      size_t part_start = 0;
      while (part_start <= folded_latin.size()) {
        const size_t dash = folded_latin.find('-', part_start);
        const View part =
            dash == View::npos
                ? View(folded_latin).substr(part_start)
                : View(folded_latin).substr(part_start, dash - part_start);
        for (View brand : kProtectedBrands) {
          if (part == brand) {
            return true;
          }
        }
        if (dash == View::npos) {
          break;
        }
        part_start = dash + 1;
      }
    }
  }

  return false;
}

// Known URL and QR shortener domains whose destination cannot be seen before
// following the redirect.
constexpr View kUrlShorteners[] = {
    "bit.ly",       "j.mp",        "tinyurl.com", "t.co",
    "goo.gl",       "ow.ly",       "is.gd",       "v.gd",
    "buff.ly",      "rebrand.ly",  "cutt.ly",     "rb.gy",
    "shorturl.at",  "tiny.cc",     "t.ly",        "s.id",
    "bl.ink",       "lnkd.in",     "qrco.de",     "qr.co",
    "me-qr.com",    "clck.ru",     "short.io",    "dub.sh",
    "x.co",         "adf.ly",      "bc.vc",       "shrtco.de",
    "qrfy.io",      "qr.ae",
};

bool IsKnownUrlShortener(View host) {
  for (View s : kUrlShorteners) {
    if (HostIsOrSubdomainOf(host, s)) {
      return true;
    }
  }
  return false;
}

// Lightweight eTLD+1 extraction for same-site redirect comparisons.
std::string RegistrableSite(View host) {
  if (host.empty() || IsRawIpv4Host(host) || IsRawIpv6Host(host)) {
    return std::string(host);
  }
  std::vector<View> parts;
  size_t start = 0;
  while (start <= host.size()) {
    const size_t dot = host.find('.', start);
    if (dot == View::npos) {
      parts.push_back(host.substr(start));
      break;
    }
    parts.push_back(host.substr(start, dot - start));
    start = dot + 1;
  }
  if (parts.size() <= 2) {
    return std::string(host);
  }
  const std::string last2 =
      std::string(parts[parts.size() - 2]) + "." + std::string(parts.back());
  static constexpr View kMultiPartTlds[] = {
      "co.uk", "org.uk", "ac.uk",  "gov.uk", "com.au", "net.au",
      "org.au", "co.jp", "ne.jp",  "com.br", "com.mx", "co.nz",
      "co.za", "co.in",  "com.sg", "com.hk", "gouv.fr", "co.kr",
  };
  for (View multi : kMultiPartTlds) {
    if (last2 == multi && parts.size() >= 3) {
      return std::string(parts[parts.size() - 3]) + "." + last2;
    }
  }
  return last2;
}

constexpr View kRedirectParamNames[] = {
    "url",         "u",           "q",          "redirect",
    "redirect_url","redirect_to", "redir",      "next",
    "dest",        "destination", "target",     "goto",
    "go",          "to",          "out",        "return",
    "return_url",  "return_to",   "ret",        "r",
    "continue",    "link",        "forward",    "jump",
    "ref_url",     "redirect_uri","callback",
};

bool IsRedirectParam(View key) {
  for (View name : kRedirectParamNames) {
    if (key == name) {
      return true;
    }
  }
  return false;
}

// Extracts an embedded redirect target from `query` if present.
struct RedirectCandidate {
  std::string key;
  std::string target_url;
};

std::vector<RedirectCandidate> FindRedirectCandidates(View query) {
  std::vector<RedirectCandidate> out;
  size_t pos = 0;
  while (pos < query.size()) {
    const size_t amp = query.find('&', pos);
    const View pair =
        amp == View::npos ? query.substr(pos) : query.substr(pos, amp - pos);
    pos = (amp == View::npos) ? query.size() : amp + 1;

    const size_t eq = pair.find('=');
    if (eq == View::npos || eq == 0) {
      continue;
    }
    const std::string key = ToLowerAscii(pair.substr(0, eq));
    if (!IsRedirectParam(key)) {
      continue;
    }
    // Decode up to twice to uncover double-encoded targets (%253A%252F%252F).
    std::string val = PercentDecode(pair.substr(eq + 1));
    if (val.find('%') != std::string::npos) {
      val = PercentDecode(val);
    }
    const std::string cleaned = StripUrlControlChars(TrimWhitespace(val));
    if (cleaned.size() < 5) {
      continue;
    }

    // Protocol-relative redirect: //evil.example/path
    if (cleaned.size() >= 4 && cleaned[0] == '/' && cleaned[1] == '/' &&
        cleaned[2] != '/') {
      out.push_back({key, "https:" + cleaned});
      continue;
    }

    std::string sub_scheme;
    View sub_rest;
    if (ExtractScheme(cleaned, &sub_scheme, &sub_rest)) {
      if (sub_scheme == "http" || sub_scheme == "https" ||
          sub_scheme == "javascript" || sub_scheme == "data" ||
          sub_scheme == "blob" || sub_scheme == "file" ||
          sub_scheme == "vbscript") {
        out.push_back({key, cleaned});
      }
    }
  }
  return out;
}

bool LooksLikeStandardOauthAuthorize(View path, View query, View key) {
  if (key != "redirect_uri" && key != "callback") {
    return false;
  }
  const std::string low_path = ToLowerAscii(path);
  const bool oauth_path = low_path.find("oauth") != std::string::npos ||
                          low_path.find("authorize") != std::string::npos ||
                          low_path.find("oidc") != std::string::npos;
  const std::string low_query = ToLowerAscii(query);
  const bool has_client_id =
      low_query.find("client_id=") != std::string::npos;
  return oauth_path && has_client_id;
}

void FinalizeSummary(DestinationRiskReport* report) {
  if (report->reasons.empty()) {
    report->summary = "No destination risks detected.";
    return;
  }
  if (report->reasons.size() == 1) {
    report->summary = report->reasons[0];
    return;
  }
  report->summary = report->reasons[0] + " (" +
                    std::to_string(report->reasons.size()) +
                    " risk signals found.)";
}

DestinationRiskReport AnalyzeInternal(std::string_view raw_url, int depth) {
  DestinationRiskReport report;
  const std::string cleaned = StripUrlControlChars(TrimWhitespace(raw_url));
  if (cleaned.empty()) {
    FinalizeSummary(&report);
    return report;
  }

  std::string scheme;
  View rest;
  if (!ExtractScheme(cleaned, &scheme, &rest)) {
    FinalizeSummary(&report);
    return report;
  }
  report.scheme = scheme;

  // 1. Dangerous non-web schemes.
  if (scheme == "javascript") {
    AddFlag(&report, DestinationRiskFlag::kDangerousScheme,
            DestinationRiskLevel::kDanger,
            "This link runs code directly in your browser instead of opening "
            "a web page.");
    FinalizeSummary(&report);
    return report;
  }
  if (scheme == "data") {
    AddFlag(&report, DestinationRiskFlag::kDangerousScheme,
            DestinationRiskLevel::kDanger,
            "This link contains embedded page data instead of a real website "
            "address.");
    FinalizeSummary(&report);
    return report;
  }
  if (scheme == "blob") {
    AddFlag(&report, DestinationRiskFlag::kDangerousScheme,
            DestinationRiskLevel::kDanger,
            "This link points to temporary browser data instead of a "
            "verifiable website.");
    FinalizeSummary(&report);
    return report;
  }
  if (scheme == "file") {
    AddFlag(&report, DestinationRiskFlag::kDangerousScheme,
            DestinationRiskLevel::kDanger,
            "This link tries to open a local file on your device.");
    FinalizeSummary(&report);
    return report;
  }
  if (scheme == "vbscript") {
    AddFlag(&report, DestinationRiskFlag::kDangerousScheme,
            DestinationRiskLevel::kDanger,
            "This link tries to run a script instead of opening a web page.");
    FinalizeSummary(&report);
    return report;
  }
  if (scheme == "filesystem" || scheme == "view-source" ||
      scheme == "chrome" || scheme == "chrome-extension") {
    AddFlag(&report, DestinationRiskFlag::kDangerousScheme,
            DestinationRiskLevel::kDanger,
            "This link uses a restricted browser scheme.");
    FinalizeSummary(&report);
    return report;
  }

  // Ordinary non-HTTP schemes (mailto:, tel:, sms:, geo:, etc.).
  if (scheme != "http" && scheme != "https") {
    FinalizeSummary(&report);
    return report;
  }

  // Expect "//" after http: or https:.
  if (rest.size() < 2 || rest[0] != '/' || rest[1] != '/') {
    FinalizeSummary(&report);
    return report;
  }
  rest.remove_prefix(2);

  // Split authority from path/query/fragment. Backslashes terminate authority
  // in WHATWG URL parsing for special schemes, except note backslash-before-@
  // obfuscation.
  const size_t auth_end = rest.find_first_of("/?#");
  View authority =
      auth_end == View::npos ? rest : rest.substr(0, auth_end);
  View tail = auth_end == View::npos ? View() : rest.substr(auth_end);

  // Check for credential-in-URL (userinfo@host) inside authority.
  const size_t at_pos = authority.rfind('@');
  if (at_pos != View::npos) {
    AddFlag(&report, DestinationRiskFlag::kCredentialInUrl,
            DestinationRiskLevel::kDanger,
            "This address hides the real destination behind a login prefix "
            "before the @ symbol.");
    authority = authority.substr(at_pos + 1);
  }

  // Trim any trailing backslash segment if authority had a backslash without @.
  const size_t bslash = authority.find('\\');
  if (bslash != View::npos) {
    authority = authority.substr(0, bslash);
  }

  // Strip optional :port from authority (preserving bracketed IPv6).
  View host_view = authority;
  if (!host_view.empty() && host_view.front() == '[') {
    const size_t close = host_view.find(']');
    if (close != View::npos) {
      host_view = host_view.substr(0, close + 1);
    }
  } else {
    const size_t colon = host_view.rfind(':');
    if (colon != View::npos) {
      host_view = host_view.substr(0, colon);
    }
  }
  while (!host_view.empty() && host_view.back() == '.') {
    host_view.remove_suffix(1);
  }

  // Lowercase ASCII letters in host (preserving UTF-8 bytes for IDN check).
  std::string host;
  host.reserve(host_view.size());
  for (char c : host_view) {
    host.push_back(static_cast<unsigned char>(c) < 0x80 ? Lower(c) : c);
  }
  report.host = host;

  // 2. Raw IPv4 / IPv6 host check.
  if (IsRawIpv4Host(host) || IsRawIpv6Host(host)) {
    AddFlag(&report, DestinationRiskFlag::kRawIpHost,
            DestinationRiskLevel::kDanger,
            "This link goes directly to a raw IP address instead of a named "
            "website.");
  }

  // 3. Punycode / IDN confusable hostname check.
  if (HasPunycodeOrIdnSpoof(host)) {
    AddFlag(&report, DestinationRiskFlag::kPunycodeOrIdnSpoof,
            DestinationRiskLevel::kDanger,
            "This web address uses lookalike characters that can imitate a "
            "trusted site.");
  }

  // 4. Known URL / QR shortener check (needs preview before opening).
  if (IsKnownUrlShortener(host)) {
    AddFlag(&report, DestinationRiskFlag::kUrlShortener,
            DestinationRiskLevel::kCaution,
            "This shortened link hides the real destination. Preview where "
            "it goes before opening.");
  }

  // 5. Open-redirect chain inspection in query parameters.
  const size_t hash_pos = tail.find('#');
  const View before_hash =
      hash_pos == View::npos ? tail : tail.substr(0, hash_pos);
  const size_t q_pos = before_hash.find('?');
  const View path =
      q_pos == View::npos ? before_hash : before_hash.substr(0, q_pos);
  const View query =
      q_pos == View::npos ? View() : before_hash.substr(q_pos + 1);

  if (!query.empty() && depth < kMaxRedirectDepth) {
    const std::string outer_site = RegistrableSite(host);
    const std::vector<RedirectCandidate> candidates =
        FindRedirectCandidates(query);
    for (const RedirectCandidate& cand : candidates) {
      const DestinationRiskReport sub =
          AnalyzeInternal(cand.target_url, depth + 1);
      const bool sub_dangerous = sub.level == DestinationRiskLevel::kDanger;
      const bool sub_caution = sub.level == DestinationRiskLevel::kCaution;
      const bool different_site =
          sub.host.empty() || RegistrableSite(sub.host) != outer_site;

      if (!different_site && !sub_dangerous && !sub_caution) {
        continue;  // Same-site return URL to a clean page.
      }
      if (!sub_dangerous && !sub_caution &&
          LooksLikeStandardOauthAuthorize(path, query, cand.key)) {
        continue;  // Standard OAuth callback to a clean HTTPS app.
      }

      if (report.embedded_target.empty()) {
        report.embedded_target = cand.target_url;
      }
      AddFlag(&report, DestinationRiskFlag::kOpenRedirectChain,
              sub_dangerous ? DestinationRiskLevel::kDanger
                            : DestinationRiskLevel::kCaution,
              "This link redirects through another site before opening the "
              "final destination.");

      // Propagate any nested risks found on the redirect target.
      if (sub.flags != 0) {
        const uint32_t new_flags = sub.flags & ~report.flags;
        report.flags |= sub.flags;
        if (static_cast<int>(sub.level) > static_cast<int>(report.level)) {
          report.level = sub.level;
        }
        if (new_flags != 0) {
          for (const std::string& sub_reason : sub.reasons) {
            if (std::find(report.reasons.begin(), report.reasons.end(),
                          sub_reason) == report.reasons.end()) {
              report.reasons.push_back(sub_reason);
            }
          }
        }
      }
      break;
    }
  }

  FinalizeSummary(&report);
  return report;
}

}  // namespace

bool EqualsIgnoreCaseAscii(View a, View b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (Lower(a[i]) != Lower(b[i])) {
      return false;
    }
  }
  return true;
}

bool IsRedirectParamCaseInsensitive(View key) {
  for (View name : kRedirectParamNames) {
    if (EqualsIgnoreCaseAscii(key, name)) {
      return true;
    }
  }
  return false;
}

// Zero-allocation ASCII fast-path for clean plain http(s)://ascii-host/path
// URLs (the >95% navigation case): avoids StripUrlControlChars, ToLowerAscii,
// vector allocations, and IDN/IP parsing while preserving 100% identical
// DestinationRiskReport output.
bool TryAnalyzePlainAsciiSafeUrl(View raw_url, DestinationRiskReport* out) {
  if (raw_url.size() < 10) {
    return false;
  }
  // Reject leading/trailing whitespace or control characters up front.
  if (static_cast<unsigned char>(raw_url.front()) <= 0x20 ||
      static_cast<unsigned char>(raw_url.back()) <= 0x20) {
    return false;
  }

  View scheme;
  size_t pos = 0;
  if (raw_url.starts_with("https://")) {
    scheme = "https";
    pos = 8;
  } else if (raw_url.starts_with("http://")) {
    scheme = "http";
    pos = 7;
  } else {
    return false;
  }

  // Scan authority: must be pure lowercase ASCII hostname with at least one
  // dot, no trailing dot, no userinfo ('@'), no port (':'), no IPv6 ('['),
  // no backslash, no punycode ("xn--"), and a TLD starting with 'a'..'z'
  // (which mathematically rules out every decimal/octal/hex IPv4 form).
  const size_t host_start = pos;
  size_t last_dot = View::npos;
  size_t label_start = pos;
  while (pos < raw_url.size()) {
    const unsigned char ch = static_cast<unsigned char>(raw_url[pos]);
    if (ch == '/' || ch == '?' || ch == '#') {
      break;
    }
    if (ch == '.') {
      if (pos == label_start) {
        return false;
      }
      last_dot = pos;
      label_start = pos + 1;
      ++pos;
      continue;
    }
    const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                    ch == '-' || ch == '_';
    if (!ok) {
      return false;
    }
    ++pos;
  }

  if (last_dot == View::npos || last_dot + 1 >= pos) {
    return false;
  }
  const char tld_first = raw_url[last_dot + 1];
  if (tld_first < 'a' || tld_first > 'z') {
    return false;
  }
  const View host = raw_url.substr(host_start, pos - host_start);
  if (host.starts_with("xn--") || host.find(".xn--") != View::npos) {
    return false;
  }
  if (IsKnownUrlShortener(host)) {
    return false;
  }

  // Scan remainder for control characters (\t, \r, \n) and locate query.
  size_t query_start = View::npos;
  size_t query_end = raw_url.size();
  bool seen_hash = false;
  for (size_t i = pos; i < raw_url.size(); ++i) {
    const char c = raw_url[i];
    if (c == '\t' || c == '\r' || c == '\n') {
      return false;
    }
    if (!seen_hash) {
      if (c == '#') {
        seen_hash = true;
        if (query_start != View::npos) {
          query_end = i;
        }
      } else if (c == '?' && query_start == View::npos) {
        query_start = i + 1;
      }
    }
  }

  // If a query string is present, bail to the full analyzer only when a key
  // matches kRedirectParamNames (zero-alloc case-insensitive key scan).
  if (query_start != View::npos && query_start < query_end) {
    const View query = raw_url.substr(query_start, query_end - query_start);
    size_t qpos = 0;
    while (qpos < query.size()) {
      const size_t amp = query.find('&', qpos);
      const View pair = amp == View::npos ? query.substr(qpos)
                                          : query.substr(qpos, amp - qpos);
      qpos = (amp == View::npos) ? query.size() : amp + 1;
      const size_t eq = pair.find('=');
      if (eq != View::npos && eq > 0 &&
          IsRedirectParamCaseInsensitive(pair.substr(0, eq))) {
        return false;
      }
    }
  }

  out->scheme.assign(scheme.data(), scheme.size());
  out->host.assign(host.data(), host.size());
  out->summary = "No destination risks detected.";
  return true;
}

DestinationRiskReport AnalyzeDestinationUrl(std::string_view raw_url) {
  DestinationRiskReport fast_report;
  if (TryAnalyzePlainAsciiSafeUrl(raw_url, &fast_report)) {
    return fast_report;
  }
  return AnalyzeInternal(raw_url, 0);
}

DestinationRiskReport AnalyzeQrPayload(std::string_view payload) {
  const View trimmed = TrimWhitespace(payload);
  if (trimmed.empty()) {
    return AnalyzeInternal(trimmed, 0);
  }
  // Standard non-URL QR payloads (Wi-Fi config, vCard, calendar event) are not
  // web navigation destinations.
  const std::string head =
      ToLowerAscii(trimmed.substr(0, std::min<size_t>(trimmed.size(), 16)));
  if (head.rfind("wifi:", 0) == 0 || head.rfind("begin:vcard", 0) == 0 ||
      head.rfind("begin:vevent", 0) == 0 || head.rfind("mecard:", 0) == 0) {
    DestinationRiskReport safe;
    FinalizeSummary(&safe);
    return safe;
  }
  return AnalyzeInternal(trimmed, 0);
}

}  // namespace guards
}  // namespace boring
