// Copyright 2026 boring. BSD style license.

#include "components/boring/i18n/i18n.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::i18n {

namespace {

inline constexpr std::array<std::string_view, kStringCount> kCatalogKeys = {
#define BORING_I18N_KEY_ENTRIES
#include "components/boring/i18n/catalog_data.inc"
#undef BORING_I18N_KEY_ENTRIES
};

#define BORING_I18N_LOCALE_TABLES
#include "components/boring/i18n/catalog_data.inc"
#undef BORING_I18N_LOCALE_TABLES

inline constexpr std::array<const std::array<std::string_view, kStringCount>*,
                            kLocaleCount>
    kLocaleTables = {
        &kStringsEn, &kStringsEs,   &kStringsFr,
        &kStringsDe, &kStringsPtBr, &kStringsJa,
};

constexpr char ToLowerAscii(char c) noexcept {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

constexpr bool IsAsciiWhitespace(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

constexpr bool IsAsciiAlpha(char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

constexpr bool IsLocaleSeparator(char c) noexcept {
  return c == '-' || c == '_';
}

void AppendHexByteUpper(std::string& out, uint8_t value) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  out.push_back(kHex[(value >> 4) & 0x0F]);
  out.push_back(kHex[value & 0x0F]);
}

void AppendCodePointUtf16(std::u16string& out, uint32_t cp) {
  if (cp <= 0xFFFFu) {
    out.push_back(static_cast<char16_t>(cp));
  } else if (cp <= 0x10FFFFu) {
    const uint32_t adjusted = cp - 0x10000u;
    out.push_back(static_cast<char16_t>(0xD800u + (adjusted >> 10)));
    out.push_back(static_cast<char16_t>(0xDC00u + (adjusted & 0x3FFu)));
  } else {
    out.push_back(u'\uFFFD');
  }
}

template <typename CharT, typename ViewT>
std::basic_string<CharT> FormatTemplateSinglePass(
    ViewT tmpl,
    const std::vector<ViewT>& args) {
  std::basic_string<CharT> out;
  out.reserve(tmpl.size() + 32);
  const size_t n = tmpl.size();
  size_t i = 0;
  while (i < n) {
    if (tmpl[i] == static_cast<CharT>('{')) {
      size_t j = i + 1;
      size_t index = 0;
      bool has_digits = false;
      bool overflow = false;
      while (j < n && tmpl[j] >= static_cast<CharT>('0') &&
             tmpl[j] <= static_cast<CharT>('9')) {
        has_digits = true;
        const size_t digit = static_cast<size_t>(tmpl[j] - static_cast<CharT>('0'));
        if (index > 1000) {
          overflow = true;
        } else {
          index = index * 10 + digit;
        }
        ++j;
      }
      if (has_digits && !overflow && j < n &&
          tmpl[j] == static_cast<CharT>('}') && index < args.size()) {
        out.append(args[index]);
        i = j + 1;
        continue;
      }
    }
    out.push_back(tmpl[i]);
    ++i;
  }
  return out;
}

}  // namespace

Locale ResolveBoringLocale(std::string_view bcp47) noexcept {
  size_t begin = 0;
  size_t end = bcp47.size();
  while (begin < end && IsAsciiWhitespace(bcp47[begin])) {
    ++begin;
  }
  while (end > begin && IsAsciiWhitespace(bcp47[end - 1])) {
    --end;
  }
  if (begin >= end) {
    return Locale::kEn;
  }

  // Extract the primary language subtag (2..3 ASCII letters before '-' or '_').
  size_t sep = begin;
  while (sep < end && !IsLocaleSeparator(bcp47[sep])) {
    if (!IsAsciiAlpha(bcp47[sep])) {
      return Locale::kEn;
    }
    ++sep;
  }
  const size_t lang_len = sep - begin;
  if (lang_len < 2 || lang_len > 3) {
    return Locale::kEn;
  }

  char primary[3] = {0, 0, 0};
  for (size_t k = 0; k < lang_len; ++k) {
    primary[k] = ToLowerAscii(bcp47[begin + k]);
  }
  const std::string_view lang(primary, lang_len);

  if (lang == "en") {
    return Locale::kEn;
  }
  if (lang == "es") {
    return Locale::kEs;
  }
  if (lang == "fr") {
    return Locale::kFr;
  }
  if (lang == "de") {
    return Locale::kDe;
  }
  if (lang == "pt") {
    return Locale::kPtBr;
  }
  if (lang == "ja" || lang == "jpn") {
    return Locale::kJa;
  }
  return Locale::kEn;
}

std::string_view LocaleTag(Locale locale) noexcept {
  switch (locale) {
    case Locale::kEn:
      return "en";
    case Locale::kEs:
      return "es";
    case Locale::kFr:
      return "fr";
    case Locale::kDe:
      return "de";
    case Locale::kPtBr:
      return "pt-BR";
    case Locale::kJa:
      return "ja";
  }
  return "en";
}

std::string_view LocaleDisplayName(Locale locale) noexcept {
  switch (locale) {
    case Locale::kEn:
      return "English";
    case Locale::kEs:
      return "Espa\303\261ol";
    case Locale::kFr:
      return "Fran\303\247ais";
    case Locale::kDe:
      return "Deutsch";
    case Locale::kPtBr:
      return "Portugu\303\252s (Brasil)";
    case Locale::kJa:
      return "\346\227\245\346\234\254\350\252\236";
  }
  return "English";
}

std::string_view KeyName(StringId id) noexcept {
  const size_t idx = static_cast<size_t>(id);
  if (idx >= kStringCount) {
    return {};
  }
  return kCatalogKeys[idx];
}

std::u16string Utf8ToUtf16(std::string_view utf8) {
  std::u16string out;
  out.reserve(utf8.size());
  const size_t n = utf8.size();
  size_t i = 0;
  while (i < n) {
    const uint8_t b0 = static_cast<uint8_t>(utf8[i]);
    if (b0 < 0x80u) {
      out.push_back(static_cast<char16_t>(b0));
      ++i;
      continue;
    }
    if ((b0 & 0xE0u) == 0xC0u && i + 1 < n) {
      const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
      if ((b1 & 0xC0u) == 0x80u) {
        const uint32_t cp =
            ((static_cast<uint32_t>(b0 & 0x1Fu) << 6) | (b1 & 0x3Fu));
        if (cp >= 0x80u) {
          AppendCodePointUtf16(out, cp);
          i += 2;
          continue;
        }
      }
    } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < n) {
      const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(utf8[i + 2]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((static_cast<uint32_t>(b0 & 0x0Fu) << 12) |
                             (static_cast<uint32_t>(b1 & 0x3Fu) << 6) |
                             (b2 & 0x3Fu));
        if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
          AppendCodePointUtf16(out, cp);
          i += 3;
          continue;
        }
      }
    } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < n) {
      const uint8_t b1 = static_cast<uint8_t>(utf8[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(utf8[i + 2]);
      const uint8_t b3 = static_cast<uint8_t>(utf8[i + 3]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u &&
          (b3 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((static_cast<uint32_t>(b0 & 0x07u) << 18) |
                             (static_cast<uint32_t>(b1 & 0x3Fu) << 12) |
                             (static_cast<uint32_t>(b2 & 0x3Fu) << 6) |
                             (b3 & 0x3Fu));
        if (cp >= 0x10000u && cp <= 0x10FFFFu) {
          AppendCodePointUtf16(out, cp);
          i += 4;
          continue;
        }
      }
    }
    out.push_back(u'\uFFFD');
    ++i;
  }
  return out;
}

std::string_view GetString(StringId id, Locale locale) noexcept {
  const size_t idx = static_cast<size_t>(id);
  if (idx >= kStringCount) {
    return {};
  }
  const size_t loc_idx = static_cast<size_t>(locale);
  if (loc_idx < kLocaleCount) {
    const std::string_view candidate = (*kLocaleTables[loc_idx])[idx];
    if (!candidate.empty()) {
      return candidate;
    }
  }
  return kStringsEn[idx];
}

std::u16string GetString16(StringId id, Locale locale) {
  return Utf8ToUtf16(GetString(id, locale));
}

std::string FormatString(StringId id,
                         Locale locale,
                         std::initializer_list<std::string_view> args) {
  const std::string_view tmpl = GetString(id, locale);
  std::vector<std::string_view> arg_vec(args.begin(), args.end());
  return FormatTemplateSinglePass<char, std::string_view>(tmpl, arg_vec);
}

std::u16string FormatString16(StringId id,
                              Locale locale,
                              std::initializer_list<std::u16string_view> args) {
  const std::u16string tmpl = GetString16(id, locale);
  std::vector<std::u16string_view> arg_vec(args.begin(), args.end());
  return FormatTemplateSinglePass<char16_t, std::u16string_view>(tmpl, arg_vec);
}

std::u16string FormatString16(StringId id,
                              Locale locale,
                              std::initializer_list<std::string_view> args) {
  return Utf8ToUtf16(FormatString(id, locale, args));
}

std::string EscapeJsonStringForWebUi(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 8);
  const size_t n = input.size();
  for (size_t i = 0; i < n; ++i) {
    const uint8_t byte = static_cast<uint8_t>(input[i]);
    switch (byte) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      case '<':
        out.append("\\u003C");
        break;
      case '>':
        out.append("\\u003E");
        break;
      case '&':
        out.append("\\u0026");
        break;
      case '/':
        out.append("\\/");
        break;
      default:
        if (byte < 0x20u) {
          out.append("\\u00");
          AppendHexByteUpper(out, byte);
        } else if (byte == 0xE2u && i + 2 < n &&
                   static_cast<uint8_t>(input[i + 1]) == 0x80u &&
                   (static_cast<uint8_t>(input[i + 2]) == 0xA8u ||
                    static_cast<uint8_t>(input[i + 2]) == 0xA9u)) {
          // Escape JS line/paragraph separators U+2028 and U+2029.
          out.append(static_cast<uint8_t>(input[i + 2]) == 0xA8u ? "\\u2028"
                                                                 : "\\u2029");
          i += 2;
        } else {
          out.push_back(static_cast<char>(byte));
        }
        break;
    }
  }
  return out;
}

std::string SerializeWebUiStringsJson(Locale locale, std::string_view prefix) {
  std::string out;
  out.reserve(4096);
  out.push_back('{');
  bool first = true;
  for (size_t i = 0; i < kStringCount; ++i) {
    const std::string_view key = kCatalogKeys[i];
    if (!prefix.empty() && !key.starts_with(prefix)) {
      continue;
    }
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.push_back('"');
    out.append(EscapeJsonStringForWebUi(key));
    out.append("\":\"");
    out.append(EscapeJsonStringForWebUi(
        GetString(static_cast<StringId>(i), locale)));
    out.push_back('"');
  }
  out.push_back('}');
  return out;
}

std::string LocalizeHtmlLang(std::string_view html, Locale locale) {
  std::string out(html);
  if (locale == Locale::kEn) {
    return out;
  }
  static constexpr std::string_view kDefaultLang = "<html lang=\"en\">";
  const size_t pos = out.find(kDefaultLang);
  if (pos != std::string::npos) {
    std::string replacement = "<html lang=\"";
    replacement.append(LocaleTag(locale));
    replacement.append("\">");
    out.replace(pos, kDefaultLang.size(), replacement);
  }
  return out;
}

}  // namespace boring::i18n
