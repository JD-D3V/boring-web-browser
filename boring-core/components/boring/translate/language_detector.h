// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_TRANSLATE_LANGUAGE_DETECTOR_H_
#define COMPONENTS_BORING_TRANSLATE_LANGUAGE_DETECTOR_H_

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace boring::translate {

// Pure C++20 offline script + character-trigram language detector covering the
// top 20 web languages:
//   en, es, fr, de, pt, it, nl, pl, ru, uk, tr, ar, hi, ja, ko, zh, vi, id,
//   sv, cs
//
// Zero network access, zero external dependencies, and Chromium-header-free so
// standalone unit probes compile and run the exact production implementation.

inline constexpr double kDefaultMinDetectionConfidence = 0.55;
inline constexpr double kDefaultOfferMinConfidence = 0.60;
inline constexpr size_t kMaxDetectInputBytes = 16 * 1024;

struct DetectionResult {
  // Lowercase ISO-639-1 language code (e.g. "en", "ja", "zh"), or empty when
  // detection abstains due to insufficient or ambiguous text.
  std::string language;
  // Calibrated confidence score in [0.0, 1.0].
  double confidence = 0.0;
  // True only when language is non-empty and meets reliability thresholds.
  bool is_reliable = false;
  // True when a consistent <html lang> hint contributed to the decision.
  bool used_html_lang_hint = false;
};

// Returns all 20 supported ISO-639-1 language codes.
std::span<const std::string_view> SupportedLanguages();

// Normalizes a BCP-47 or locale tag (e.g. "en-US", "pt_BR", "zh-Hant-TW") to
// its canonical lowercase 2-letter ISO-639-1 primary subtag, or "" if invalid.
std::string NormalizeLanguageCode(std::string_view raw_tag);

// Returns true iff |code| (after normalization) is one of the 20 supported
// languages.
bool IsSupportedLanguage(std::string_view code);

// Detects the dominant language of UTF-8 |text| offline.
// Honors |html_lang_hint| (e.g. from <html lang="...">) only when consistent
// with the text's script and statistical evidence.
DetectionResult DetectLanguage(std::string_view text,
                               std::string_view html_lang_hint = {});

// Extracts a normalized lowercase hostname from a web URL (http/https) or bare
// hostname string. Returns "" for non-web schemes (chrome://, boring://,
// file://, about:, data:, javascript:, etc.) or malformed inputs.
std::string NormalizeSiteHost(std::string_view site_or_url);

// Decides whether the browser should offer on-device page translation.
// Enforces:
//  - reliable detection with confidence >= |min_confidence|
//  - detected language differs from |ui_lang| (normalized ISO-639-1)
//  - detected language is not listed in |never_translate_langs|
//  - |page_host| (when provided) is a valid web host not matching any entry in
//    |never_translate_sites| (exact match or subdomain boundary match).
bool ShouldOfferTranslate(
    const DetectionResult& detected,
    std::string_view ui_lang,
    std::span<const std::string> never_translate_langs,
    std::span<const std::string> never_translate_sites,
    std::string_view page_host = {},
    double min_confidence = kDefaultOfferMinConfidence);

}  // namespace boring::translate

#endif  // COMPONENTS_BORING_TRANSLATE_LANGUAGE_DETECTOR_H_
