// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_I18N_I18N_H_
#define COMPONENTS_BORING_I18N_I18N_H_

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>

namespace boring::i18n {

// Supported compile-time Boring UI locales.
enum class Locale : uint8_t {
  kEn = 0,
  kEs = 1,
  kFr = 2,
  kDe = 3,
  kPtBr = 4,
  kJa = 5,
};

inline constexpr size_t kLocaleCount = 6;

// Strongly-typed compile-time catalog identifiers generated from
// components/boring/i18n/locales/*.json.
enum class StringId : uint16_t {
#define BORING_I18N_ENUM_ENTRIES
#include "components/boring/i18n/catalog_data.inc"
#undef BORING_I18N_ENUM_ENTRIES
  kCount,
};

inline constexpr size_t kStringCount = static_cast<size_t>(StringId::kCount);

// Resolves a BCP-47 locale tag (case-insensitive, '-' or '_' separators) to a
// supported Boring UI locale. Unknown or empty tags fall back to Locale::kEn.
// Examples: "es-MX" -> kEs, "fr_CA" -> kFr, "de-AT" -> kDe, "pt-PT"/"pt" ->
// kPtBr, "ja-JP" -> kJa.
Locale ResolveBoringLocale(std::string_view bcp47) noexcept;

// Convenience wrapper for Chromium callers passing
// g_browser_process ? g_browser_process->GetApplicationLocale() : "en".
inline Locale ResolveLocaleOrDefault(std::string_view bcp47) noexcept {
  return bcp47.empty() ? Locale::kEn : ResolveBoringLocale(bcp47);
}

// Canonical BCP-47 tag suitable for <html lang="..."> ("en", "es", "fr", "de",
// "pt-BR", "ja").
std::string_view LocaleTag(Locale locale) noexcept;

// Native language display label ("English", "Espanol", etc. in UTF-8).
std::string_view LocaleDisplayName(Locale locale) noexcept;

// Returns the dotted catalog key (e.g. "welcome.title") for `id`, or empty if
// `id` is out of range.
std::string_view KeyName(StringId id) noexcept;

// Decodes UTF-8 into UTF-16 without Chromium //base dependencies. Invalid byte
// sequences emit U+FFFD cleanly.
std::u16string Utf8ToUtf16(std::string_view utf8);

// Zero-allocation static lookup returning a UTF-8 view into the compile-time
// catalog. Falls back to English if the locale is invalid, or empty if `id` is
// out of range.
std::string_view GetString(StringId id, Locale locale) noexcept;

// UTF-16 convenience lookup for Chromium Views and InfoBar delegates.
std::u16string GetString16(StringId id, Locale locale);

// Single-pass numbered placeholder formatting ({0}, {1}, ...). Substitution
// values are never re-scanned, preventing placeholder injection and supporting
// arbitrary word-order reordering across languages.
std::string FormatString(StringId id,
                         Locale locale,
                         std::initializer_list<std::string_view> args);

std::u16string FormatString16(StringId id,
                              Locale locale,
                              std::initializer_list<std::u16string_view> args);

std::u16string FormatString16(StringId id,
                              Locale locale,
                              std::initializer_list<std::string_view> args);

// Escapes a UTF-8 string into a JSON string literal payload (without outer
// quotes) that is also safe inside HTML/JS script contexts (escapes quotes,
// backslashes, control characters, '/', '<', '>', '&', U+2028, and U+2029 so
// `</script>` can never break out).
std::string EscapeJsonStringForWebUi(std::string_view input);

// Serializes all catalog entries whose key starts with `prefix` (or all keys
// when `prefix` is empty) as a strictly escaped JSON object for WebUI
// hydration.
std::string SerializeWebUiStringsJson(Locale locale,
                                      std::string_view prefix = {});

// Replaces the opening `<html lang="en">` tag in static WebUI HTML with the
// resolved BCP-47 tag for `locale`.
std::string LocalizeHtmlLang(std::string_view html, Locale locale);

}  // namespace boring::i18n

#endif  // COMPONENTS_BORING_I18N_I18N_H_
