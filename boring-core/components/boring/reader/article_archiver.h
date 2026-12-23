// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_READER_ARTICLE_ARCHIVER_H_
#define COMPONENTS_BORING_READER_ARTICLE_ARCHIVER_H_

#include <cstddef>
#include <string>
#include <string_view>

#include "components/boring/reader/reader_prefs.h"

namespace boring::reader {

// Pure C++20 offline article archiver & web clipper.
// Kept strictly free of Chromium //base, //content, and //chrome headers so
// standalone C++20 unit tests, libFuzzer harnesses, and Chromium 159 builds
// compile and execute the exact same production code.

inline constexpr size_t kMaxArchiveInputHtmlBytes = 2u * 1024u * 1024u;
inline constexpr size_t kMaxArchiveNestingDepth = 64u;
inline constexpr size_t kMaxArchiveOutputBytes = 4u * 1024u * 1024u;
inline constexpr size_t kMaxArchiveFilenameLength = 120u;
inline constexpr size_t kMaxArchiveTitleBytes = 512u;
inline constexpr size_t kMaxArchiveBylineBytes = 256u;
inline constexpr size_t kMaxArchiveUrlBytes = 4096u;
inline constexpr size_t kMaxArchiveTimestampBytes = 64u;
inline constexpr size_t kMaxArchiveImgDataUriBytes = 512u * 1024u;
inline constexpr size_t kMaxArchiveNodes = 65536u;

inline constexpr std::string_view kOfflineHtmlCspContent =
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:;";

// Isolated-world extraction script mirrored with article_extract.js.
// Locates main article content, strips chrome/scripts/iframes/forms/inputs
// without ever reading form field values, and returns a bounded plain object
// {ok, title, byline, url, html, blocks, truncated, nodeCount}.
extern const char kArticleExtractScript[];

struct ArticlePayload {
  std::string title;
  std::string byline;
  std::string source_url;
  std::string saved_at_iso8601;
  std::string html;
};

struct SanitizeStats {
  size_t stripped_tags = 0;
  size_t stripped_attributes = 0;
  size_t rejected_urls = 0;
  size_t clamped_depth_tags = 0;
  bool input_truncated = false;
  bool output_truncated = false;
};

struct ArchiveOutput {
  bool ok = false;
  bool input_too_large = false;
  bool output_truncated = false;
  std::string content;
  std::string suggested_filename;
  std::string clean_source_url;
  SanitizeStats stats;
};

// Single-pass bounded HTML entity decoder (zero double-decoding, NUL/surrogate
// safe, handles HTML5 legacy semicolon-less numeric refs for anti-bypass).
std::string DecodeHtmlEntitiesOnce(std::string_view text, size_t max_bytes);

// Escapes &, <, >, ", ' for safe HTML text and attribute emission.
std::string EscapeHtmlText(std::string_view text);

// Validates and normalizes an article URL. Strictly allows http:// and https://
// only (rejecting javascript:, vbscript:, data:, file:, blob:, chrome:, and any
// control-char or whitespace smuggling). Always strips userinfo (user:pass@).
// When `strip_tracking` is true, also strips known tracking query parameters.
// Returns empty string if rejected.
std::string SanitizeArticleUrl(std::string_view raw_url,
                               bool strip_tracking = false);

// Convenience wrapper for archive source URLs: strictly http(s), userinfo
// stripped, and tracking query parameters removed.
std::string SanitizeArchiveSourceUrl(std::string_view raw_url);

// Validates an inline raster image data URI for offline HTML `img-src data:`.
// Strictly allows base64 PNG/JPEG/WEBP/GIF up to kMaxArchiveImgDataUriBytes.
// Rejects SVG (data:image/svg+xml) and any non-base64 or control-char payload.
std::string SanitizeInlineImageDataUri(std::string_view raw_uri);

// Generates a cross-platform safe filename (<= 120 bytes, valid UTF-8, strips
// control chars, bidi overrides, path separators, traversal sequences, and
// Windows reserved device names CON/PRN/AUX/NUL/COM1..9/LPT1..9).
std::string SanitizeArchiveFilename(std::string_view title,
                                    std::string_view extension = "");

// Linear single-pass allowlist HTML sanitizer (zero regex, zero recursion,
// depth <= 64, input <= 2 MiB, output <= max_output_bytes).
std::string SanitizeArticleHtml(
    std::string_view raw_html,
    SanitizeStats* stats = nullptr,
    size_t max_output_bytes = kMaxArchiveOutputBytes);

// Converts an extracted article payload into clean Markdown (.md) with YAML
// frontmatter, stripped source URL, headings, paragraphs, blockquotes, lists,
// safe http(s) links, code blocks, tables, and safe suggested filename.
ArchiveOutput ArchiveToMarkdown(const ArticlePayload& payload);

// Converts an extracted article payload into a CSP-sandboxed single-file
// offline HTML document (.html) with strict allowlist sanitization and clean
// local Reader Mode typography CSS.
ArchiveOutput ArchiveToOfflineHtml(
    const ArticlePayload& payload,
    const ReaderPrefs& prefs = ReaderPrefs{});

}  // namespace boring::reader

#endif  // COMPONENTS_BORING_READER_ARTICLE_ARCHIVER_H_
