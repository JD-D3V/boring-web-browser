// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_IMPORTER_BOOKMARKS_HTML_IMPORTER_H_
#define COMPONENTS_BORING_IMPORTER_BOOKMARKS_HTML_IMPORTER_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 Netscape bookmarks.html and Reading List parser (Firefox, Safari,
// Chrome, Edge, Arc, Zen exports). Kept free of Chromium headers so offline
// unit tests and libFuzzer harnesses compile and execute the exact production
// parser directly.
//
// Security invariants:
//   - Non-recursive, single-pass linear scan (immune to deep <DL> stack
//     overflows and quadratic backtracking).
//   - Strictly allows ONLY http:// and https:// URLs (rejects javascript:,
//     data:, file:, vbscript:, blob:, chrome:, and control-char obfuscations).
//   - Hard input, depth, bookmark count, URL length, and title length caps.
//   - Never reads or decrypts another browser's password database.

inline constexpr size_t kMaxBookmarksHtmlBytes = 8u * 1024u * 1024u;
inline constexpr size_t kMaxBookmarkFolderDepth = 32u;
inline constexpr size_t kMaxImportedBookmarks = 10000u;
inline constexpr size_t kMaxBookmarkUrlLength = 4096u;
inline constexpr size_t kMaxBookmarkTitleLength = 512u;
inline constexpr size_t kMaxBookmarkFolderNameLength = 256u;

struct ImportedBookmark {
  std::string url;
  std::string title;
  std::vector<std::string> folder_path;
  int64_t add_date = 0;
  bool is_reading_list = false;
};

struct BookmarksHtmlParseResult {
  std::vector<ImportedBookmark> bookmarks;
  size_t reading_list_count = 0;
  size_t skipped_invalid_scheme = 0;
  size_t skipped_malformed_url = 0;
  size_t skipped_duplicates = 0;
  size_t skipped_over_limit = 0;
  size_t truncated_depth_count = 0;
  bool input_too_large = false;
  bool bookmark_limit_reached = false;
};

// Decodes standard HTML named entities (&amp;, &lt;, &gt;, &quot;, &apos;,
// &nbsp;) and numeric entities (&#NNN; / &#xHHH;) in a single pass without
// double-decoding. Rejects NUL and surrogate/out-of-range code points cleanly.
// When |max_output_bytes| is non-zero, output is safely capped on a UTF-8
// code point boundary.
std::string DecodeHtmlEntities(std::string_view input,
                               size_t max_output_bytes = 0);

// Returns true strictly when |url| is a bounded http:// or https:// web URL
// with a non-empty host and zero ASCII control characters.
bool IsAllowedBookmarkUrl(std::string_view url);

// Decodes HTML entities on |raw_href|, trims ASCII whitespace, normalizes the
// scheme to lowercase, and validates strict http:// or https:// bounds.
// Returns an empty string when rejected.
std::string NormalizeBookmarkUrl(std::string_view raw_href);

// Parses a Netscape bookmarks.html document (including Safari/Chrome/Edge
// Reading List folders) under strict security and memory bounds.
BookmarksHtmlParseResult ParseBookmarksHtml(std::string_view html);

}  // namespace boring

#endif  // COMPONENTS_BORING_IMPORTER_BOOKMARKS_HTML_IMPORTER_H_
