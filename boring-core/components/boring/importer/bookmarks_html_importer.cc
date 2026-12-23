// Copyright 2026 boring. BSD style license.

#include "components/boring/importer/bookmarks_html_importer.h"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace boring {

namespace {

inline constexpr size_t kMaxTrackedDlDepth = 256u;
inline constexpr size_t kMaxEntityTokenLength = 16u;
inline constexpr size_t kMaxRawHrefBytes = kMaxBookmarkUrlLength * 6u;
inline constexpr size_t kMaxRawTextBufferBytes = kMaxBookmarkTitleLength * 8u;
// Upper bound for Unix timestamp seconds (year 3000-01-01T00:00:00Z).
inline constexpr int64_t kMaxAddDateSeconds = 32503680000LL;

bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' ||
         c == '\v';
}

bool IsAsciiControl(unsigned char c) {
  return c <= 0x1Fu || c == 0x7Fu;
}

bool IsAsciiTagChar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9');
}

char AsciiToLower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool AsciiEqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (AsciiToLower(a[i]) != AsciiToLower(b[i])) {
      return false;
    }
  }
  return true;
}

bool AsciiStartsWithIgnoreCase(std::string_view s, std::string_view prefix) {
  if (s.size() < prefix.size()) {
    return false;
  }
  return AsciiEqualsIgnoreCase(s.substr(0u, prefix.size()), prefix);
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  size_t start = 0;
  while (start < s.size() && IsAsciiSpace(s[start])) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && IsAsciiSpace(s[end - 1u])) {
    --end;
  }
  return s.substr(start, end - start);
}

// Appends |cp| encoded as UTF-8, or U+FFFD if invalid / NUL / surrogate.
// Returns false if appending would exceed |max_bytes| (when max_bytes > 0).
bool AppendUtf8CodePoint(uint32_t cp, std::string& out, size_t max_bytes) {
  if (cp == 0u || (cp >= 0xD800u && cp <= 0xDFFFu) || cp > 0x10FFFFu) {
    cp = 0xFFFDu;
  }
  char buf[4];
  size_t len = 0;
  if (cp <= 0x7Fu) {
    buf[0] = static_cast<char>(cp);
    len = 1u;
  } else if (cp <= 0x7FFu) {
    buf[0] = static_cast<char>(0xC0u | (cp >> 6u));
    buf[1] = static_cast<char>(0x80u | (cp & 0x3Fu));
    len = 2u;
  } else if (cp <= 0xFFFFu) {
    buf[0] = static_cast<char>(0xE0u | (cp >> 12u));
    buf[1] = static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu));
    buf[2] = static_cast<char>(0x80u | (cp & 0x3Fu));
    len = 3u;
  } else {
    buf[0] = static_cast<char>(0xF0u | (cp >> 18u));
    buf[1] = static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu));
    buf[2] = static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu));
    buf[3] = static_cast<char>(0x80u | (cp & 0x3Fu));
    len = 4u;
  }
  if (max_bytes > 0u && out.size() + len > max_bytes) {
    return false;
  }
  out.append(buf, len);
  return true;
}

// Truncates |s| to at most |max_bytes| without splitting a UTF-8 sequence.
std::string TruncateUtf8Safe(std::string_view s, size_t max_bytes) {
  if (s.size() <= max_bytes) {
    return std::string(s);
  }
  size_t cut = max_bytes;
  // Walk back past any trailing UTF-8 continuation bytes (10xxxxxx).
  while (cut > 0u &&
         (static_cast<unsigned char>(s[cut]) & 0xC0u) == 0x80u) {
    --cut;
  }
  // If we stopped on a multi-byte lead byte whose sequence does not fit within
  // max_bytes, step back past the lead byte as well.
  if (cut < max_bytes) {
    const unsigned char lead = static_cast<unsigned char>(s[cut]);
    if ((lead & 0xC0u) == 0x80u) {
      // Stray continuation byte at index 0; keep empty prefix.
      return {};
    }
    size_t seq_len = 1u;
    if ((lead & 0xE0u) == 0xC0u) {
      seq_len = 2u;
    } else if ((lead & 0xF0u) == 0xE0u) {
      seq_len = 3u;
    } else if ((lead & 0xF8u) == 0xF0u) {
      seq_len = 4u;
    }
    if (cut + seq_len > max_bytes) {
      // Leave cut pointing right before the incomplete sequence.
    } else {
      cut += seq_len;
    }
  }
  return std::string(s.substr(0u, cut));
}

// Replaces control characters and collapses whitespace runs into single spaces,
// trims edges, and truncates safely to |max_bytes|.
std::string SanitizeDisplayText(std::string_view raw, size_t max_bytes) {
  const std::string decoded =
      DecodeHtmlEntities(raw, max_bytes > 0u ? max_bytes * 2u : 0u);
  std::string out;
  out.reserve(std::min(decoded.size(), max_bytes));
  bool prev_space = true;
  for (char ch : decoded) {
    const unsigned char uch = static_cast<unsigned char>(ch);
    if (uch == 0u) {
      continue;
    }
    if (IsAsciiControl(uch) || ch == ' ') {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    out.push_back(ch);
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return TruncateUtf8Safe(out, max_bytes);
}

enum class UrlValidationStatus {
  kOk = 0,
  kDisallowedScheme = 1,
  kMalformedOrTooLong = 2,
};

bool HasValidHttpAuthority(std::string_view rest) {
  if (rest.empty()) {
    return false;
  }
  // Authority ends at first '/', '?', or '#'.
  size_t auth_end = rest.size();
  for (size_t i = 0; i < rest.size(); ++i) {
    const char c = rest[i];
    if (c == '/' || c == '?' || c == '#') {
      auth_end = i;
      break;
    }
  }
  std::string_view authority = rest.substr(0u, auth_end);
  if (authority.empty()) {
    return false;
  }
  // Reject dangerous or invalid characters in the authority segment.
  for (char c : authority) {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (IsAsciiControl(uc) || c == ' ' || c == '<' || c == '>' || c == '"' ||
        c == '\\') {
      return false;
    }
  }
  // Strip optional userinfo (user[:pass]@) to inspect host[:port].
  const size_t at_pos = authority.rfind('@');
  std::string_view host_port =
      (at_pos == std::string_view::npos) ? authority
                                         : authority.substr(at_pos + 1u);
  if (host_port.empty()) {
    return false;
  }
  if (host_port[0] == '[') {
    const size_t close_bracket = host_port.find(']');
    if (close_bracket == std::string_view::npos || close_bracket <= 1u) {
      return false;
    }
    if (close_bracket + 1u < host_port.size()) {
      if (host_port[close_bracket + 1u] != ':') {
        return false;
      }
      const std::string_view port = host_port.substr(close_bracket + 2u);
      if (port.empty()) {
        return false;
      }
      for (char c : port) {
        if (c < '0' || c > '9') {
          return false;
        }
      }
    }
    return true;
  }
  const size_t colon = host_port.find(':');
  std::string_view host =
      (colon == std::string_view::npos) ? host_port : host_port.substr(0u, colon);
  if (host.empty() || host[0] == '.') {
    return false;
  }
  if (colon != std::string_view::npos) {
    const std::string_view port = host_port.substr(colon + 1u);
    if (port.empty()) {
      return false;
    }
    for (char c : port) {
      if (c < '0' || c > '9') {
        return false;
      }
    }
  }
  return true;
}

UrlValidationStatus ValidateAndNormalizeUrl(std::string_view raw_href,
                                            std::string* out_url) {
  if (out_url) {
    out_url->clear();
  }
  if (raw_href.empty() || raw_href.size() > kMaxRawHrefBytes) {
    return UrlValidationStatus::kMalformedOrTooLong;
  }

  const std::string decoded =
      DecodeHtmlEntities(raw_href, kMaxBookmarkUrlLength + 32u);
  const std::string_view trimmed = TrimAsciiWhitespace(decoded);
  if (trimmed.empty()) {
    return UrlValidationStatus::kMalformedOrTooLong;
  }
  if (trimmed.size() > kMaxBookmarkUrlLength) {
    return UrlValidationStatus::kMalformedOrTooLong;
  }

  // Detect control-character obfuscated schemes (e.g., "java\tscript:").
  bool has_control = false;
  for (char c : trimmed) {
    if (IsAsciiControl(static_cast<unsigned char>(c))) {
      has_control = true;
      break;
    }
  }
  if (has_control) {
    std::string stripped;
    stripped.reserve(trimmed.size());
    for (char c : trimmed) {
      if (!IsAsciiControl(static_cast<unsigned char>(c)) && c != ' ') {
        stripped.push_back(c);
      }
    }
    if (!AsciiStartsWithIgnoreCase(stripped, "http://") &&
        !AsciiStartsWithIgnoreCase(stripped, "https://")) {
      return UrlValidationStatus::kDisallowedScheme;
    }
    return UrlValidationStatus::kMalformedOrTooLong;
  }

  std::string normalized;
  size_t scheme_len = 0u;
  if (AsciiStartsWithIgnoreCase(trimmed, "https://")) {
    scheme_len = 8u;
    normalized.reserve(trimmed.size());
    normalized.append("https://");
  } else if (AsciiStartsWithIgnoreCase(trimmed, "http://")) {
    scheme_len = 7u;
    normalized.reserve(trimmed.size());
    normalized.append("http://");
  } else {
    return UrlValidationStatus::kDisallowedScheme;
  }

  const std::string_view rest = trimmed.substr(scheme_len);
  if (!HasValidHttpAuthority(rest)) {
    return UrlValidationStatus::kMalformedOrTooLong;
  }
  normalized.append(rest);
  if (out_url) {
    *out_url = std::move(normalized);
  }
  return UrlValidationStatus::kOk;
}

int64_t ParseAddDate(std::string_view raw) {
  const std::string_view trimmed = TrimAsciiWhitespace(raw);
  if (trimmed.empty() || trimmed.size() > 16u) {
    return 0;
  }
  uint64_t val = 0u;
  for (char c : trimmed) {
    if (c < '0' || c > '9') {
      return 0;
    }
    val = val * 10u + static_cast<uint64_t>(c - '0');
    if (val > static_cast<uint64_t>(kMaxAddDateSeconds)) {
      return 0;
    }
  }
  return static_cast<int64_t>(val);
}

std::string NormalizeFolderTitle(std::string_view raw_inner) {
  std::string name = SanitizeDisplayText(raw_inner, kMaxBookmarkFolderNameLength);
  if (AsciiEqualsIgnoreCase(name, "com.apple.ReadingList") ||
      AsciiEqualsIgnoreCase(name, "Reading List")) {
    return "Reading List";
  }
  return name;
}

bool IsReadingListFolderStack(const std::vector<std::string>& folder_stack) {
  for (const std::string& segment : folder_stack) {
    if (AsciiEqualsIgnoreCase(segment, "Reading List") ||
        AsciiEqualsIgnoreCase(segment, "com.apple.ReadingList")) {
      return true;
    }
  }
  return false;
}

// Builds a collision-free deduplication key for (folder_path, url).
// Neither sanitized folder names nor validated URLs can contain NUL bytes.
std::string BuildDedupKey(const std::vector<std::string>& folder_path,
                          std::string_view url) {
  size_t total = url.size() + 2u;
  for (const std::string& seg : folder_path) {
    total += seg.size() + 1u;
  }
  std::string key;
  key.reserve(total);
  for (const std::string& seg : folder_path) {
    key.append(seg);
    key.push_back('\0');
  }
  key.push_back('\x01');
  key.append(url);
  return key;
}

// Peeks a tag name at |lt| (pointing to '<'). Returns false if not a valid tag.
bool PeekTagHeader(std::string_view html,
                   size_t lt,
                   bool* is_close,
                   std::string* tag_lower,
                   size_t* after_name) {
  const size_t n = html.size();
  if (lt >= n || html[lt] != '<') {
    return false;
  }
  size_t i = lt + 1u;
  bool closing = false;
  if (i < n && html[i] == '/') {
    closing = true;
    ++i;
  }
  const size_t start = i;
  while (i < n && IsAsciiTagChar(html[i])) {
    ++i;
  }
  if (i == start) {
    return false;
  }
  // Ensure tag name ends at whitespace, '>', '/', or EOF.
  if (i < n && !IsAsciiSpace(html[i]) && html[i] != '>' && html[i] != '/') {
    return false;
  }
  if (is_close) {
    *is_close = closing;
  }
  if (tag_lower) {
    tag_lower->clear();
    const size_t cap = std::min<size_t>(i - start, 16u);
    tag_lower->reserve(cap);
    for (size_t k = 0; k < cap; ++k) {
      tag_lower->push_back(AsciiToLower(html[start + k]));
    }
  }
  if (after_name) {
    *after_name = i;
  }
  return true;
}

// Advances from |start| (right after tag name) to the byte past closing '>'.
// Optionally captures HREF and ADD_DATE attribute slices for <A> tags.
size_t ScanTagAttributes(std::string_view html,
                         size_t start,
                         bool capture_a_attrs,
                         std::string_view* raw_href,
                         bool* has_href,
                         std::string_view* raw_add_date,
                         bool* has_add_date) {
  const size_t n = html.size();
  size_t i = start;
  while (i < n) {
    while (i < n && IsAsciiSpace(html[i])) {
      ++i;
    }
    if (i >= n) {
      return n;
    }
    if (html[i] == '>') {
      return i + 1u;
    }
    if (html[i] == '/') {
      ++i;
      continue;
    }
    const size_t name_start = i;
    while (i < n && !IsAsciiSpace(html[i]) && html[i] != '=' &&
           html[i] != '>' && html[i] != '/') {
      ++i;
    }
    const std::string_view attr_name = html.substr(name_start, i - name_start);
    while (i < n && IsAsciiSpace(html[i])) {
      ++i;
    }
    if (i >= n || html[i] != '=') {
      continue;
    }
    ++i;  // Consume '='.
    while (i < n && IsAsciiSpace(html[i])) {
      ++i;
    }
    if (i >= n) {
      return n;
    }
    std::string_view val;
    if (html[i] == '"' || html[i] == '\'') {
      const char quote = html[i++];
      const size_t val_start = i;
      const size_t close_q = html.find(quote, i);
      if (close_q == std::string_view::npos) {
        val = html.substr(val_start);
        i = n;
      } else {
        val = html.substr(val_start, close_q - val_start);
        i = close_q + 1u;
      }
    } else {
      const size_t val_start = i;
      while (i < n && !IsAsciiSpace(html[i]) && html[i] != '>') {
        ++i;
      }
      val = html.substr(val_start, i - val_start);
    }

    if (capture_a_attrs) {
      if (has_href && !*has_href && AsciiEqualsIgnoreCase(attr_name, "href")) {
        if (raw_href) {
          *raw_href = val;
        }
        *has_href = true;
      } else if (has_add_date && !*has_add_date &&
                 AsciiEqualsIgnoreCase(attr_name, "add_date")) {
        if (raw_add_date) {
          *raw_add_date = val;
        }
        *has_add_date = true;
      }
    }
  }
  return n;
}

// Skips raw text content of <script> or <style> up to the matching end tag.
size_t SkipRawTextElement(std::string_view html,
                          size_t pos,
                          std::string_view end_tag) {
  const size_t n = html.size();
  while (pos < n) {
    const size_t lt = html.find('<', pos);
    if (lt == std::string_view::npos) {
      return n;
    }
    bool is_close = false;
    std::string tag;
    size_t after_name = 0u;
    if (PeekTagHeader(html, lt, &is_close, &tag, &after_name) && is_close &&
        tag == end_tag) {
      return ScanTagAttributes(html, after_name, false, nullptr, nullptr,
                               nullptr, nullptr);
    }
    pos = lt + 1u;
  }
  return n;
}

bool IsStructuralBoundaryTag(bool is_close, std::string_view tag) {
  if (tag == "dt" || tag == "dl" || tag == "h3" || tag == "a" || tag == "dd") {
    return true;
  }
  if (is_close && (tag == "body" || tag == "html")) {
    return true;
  }
  return false;
}

// Extracts bounded visible inner text for <H3> or <A> until its closing tag
// (consuming the closing tag) or until an unexpected structural bookmark tag
// (leaving |pos| right at that boundary tag).
std::string ExtractElementInnerText(std::string_view html,
                                    size_t& pos,
                                    std::string_view close_tag) {
  const size_t n = html.size();
  std::string raw_text;
  while (pos < n) {
    const size_t lt = html.find('<', pos);
    const size_t chunk_end = (lt == std::string_view::npos) ? n : lt;
    if (chunk_end > pos && raw_text.size() < kMaxRawTextBufferBytes) {
      const size_t take =
          std::min(chunk_end - pos, kMaxRawTextBufferBytes - raw_text.size());
      raw_text.append(html.substr(pos, take));
    }
    if (lt == std::string_view::npos) {
      pos = n;
      break;
    }
    // Skip inline HTML comment.
    if (lt + 4u <= n && html.substr(lt, 4u) == "<!--") {
      const size_t end_comment = html.find("-->", lt + 4u);
      pos = (end_comment == std::string_view::npos) ? n : (end_comment + 3u);
      continue;
    }
    bool is_close = false;
    std::string tag;
    size_t after_name = 0u;
    if (!PeekTagHeader(html, lt, &is_close, &tag, &after_name)) {
      if (raw_text.size() < kMaxRawTextBufferBytes) {
        raw_text.push_back('<');
      }
      pos = lt + 1u;
      continue;
    }
    if (is_close && tag == close_tag) {
      pos = ScanTagAttributes(html, after_name, false, nullptr, nullptr,
                              nullptr, nullptr);
      break;
    }
    if (IsStructuralBoundaryTag(is_close, tag)) {
      pos = lt;
      break;
    }
    // Inline tag (e.g., <b>, <span>) inside title: skip tag markup cleanly.
    pos = ScanTagAttributes(html, after_name, false, nullptr, nullptr, nullptr,
                            nullptr);
  }
  return raw_text;
}

}  // namespace

std::string DecodeHtmlEntities(std::string_view input,
                               size_t max_output_bytes) {
  std::string out;
  const size_t reserve_cap =
      max_output_bytes > 0u ? std::min(input.size(), max_output_bytes)
                            : input.size();
  out.reserve(reserve_cap);

  const size_t n = input.size();
  size_t i = 0u;
  while (i < n) {
    if (max_output_bytes > 0u && out.size() >= max_output_bytes) {
      break;
    }
    if (input[i] != '&') {
      // Copy literal UTF-8 sequence or ASCII byte without emitting NUL.
      const unsigned char ch = static_cast<unsigned char>(input[i]);
      if (ch == 0u) {
        ++i;
        continue;
      }
      size_t seq_len = 1u;
      if ((ch & 0xE0u) == 0xC0u) {
        seq_len = 2u;
      } else if ((ch & 0xF0u) == 0xE0u) {
        seq_len = 3u;
      } else if ((ch & 0xF8u) == 0xF0u) {
        seq_len = 4u;
      }
      if (seq_len > 1u) {
        bool valid_cont = (i + seq_len <= n);
        for (size_t k = 1u; valid_cont && k < seq_len; ++k) {
          if ((static_cast<unsigned char>(input[i + k]) & 0xC0u) != 0x80u) {
            valid_cont = false;
          }
        }
        if (!valid_cont) {
          seq_len = 1u;
        }
      }
      if (max_output_bytes > 0u && out.size() + seq_len > max_output_bytes) {
        break;
      }
      out.append(input.substr(i, seq_len));
      i += seq_len;
      continue;
    }

    // Bounded lookahead for ';' within kMaxEntityTokenLength bytes.
    const size_t scan_limit = std::min(n, i + 1u + kMaxEntityTokenLength);
    size_t semi = std::string_view::npos;
    for (size_t j = i + 1u; j < scan_limit; ++j) {
      if (input[j] == ';') {
        semi = j;
        break;
      }
      if (input[j] == '&' || IsAsciiSpace(input[j])) {
        break;
      }
    }

    if (semi == std::string_view::npos || semi <= i + 1u) {
      out.push_back('&');
      ++i;
      continue;
    }

    const std::string_view entity = input.substr(i + 1u, semi - (i + 1u));
    bool decoded = false;
    uint32_t code_point = 0u;

    if (entity[0] == '#') {
      if (entity.size() >= 2u && (entity[1] == 'x' || entity[1] == 'X')) {
        if (entity.size() >= 3u) {
          bool ok = true;
          uint32_t acc = 0u;
          for (size_t k = 2u; k < entity.size(); ++k) {
            const char c = entity[k];
            uint32_t digit = 0u;
            if (c >= '0' && c <= '9') {
              digit = static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
              digit = static_cast<uint32_t>(10 + (c - 'a'));
            } else if (c >= 'A' && c <= 'F') {
              digit = static_cast<uint32_t>(10 + (c - 'A'));
            } else {
              ok = false;
              break;
            }
            if (acc <= 0x10FFFFu) {
              acc = (acc << 4u) | digit;
            }
          }
          if (ok) {
            code_point = acc;
            decoded = true;
          }
        }
      } else if (entity.size() >= 2u) {
        bool ok = true;
        uint32_t acc = 0u;
        for (size_t k = 1u; k < entity.size(); ++k) {
          const char c = entity[k];
          if (c < '0' || c > '9') {
            ok = false;
            break;
          }
          if (acc <= 0x10FFFFu) {
            acc = acc * 10u + static_cast<uint32_t>(c - '0');
          }
        }
        if (ok) {
          code_point = acc;
          decoded = true;
        }
      }
    } else if (AsciiEqualsIgnoreCase(entity, "amp")) {
      code_point = '&';
      decoded = true;
    } else if (AsciiEqualsIgnoreCase(entity, "lt")) {
      code_point = '<';
      decoded = true;
    } else if (AsciiEqualsIgnoreCase(entity, "gt")) {
      code_point = '>';
      decoded = true;
    } else if (AsciiEqualsIgnoreCase(entity, "quot")) {
      code_point = '"';
      decoded = true;
    } else if (AsciiEqualsIgnoreCase(entity, "apos")) {
      code_point = '\'';
      decoded = true;
    } else if (AsciiEqualsIgnoreCase(entity, "nbsp")) {
      code_point = ' ';
      decoded = true;
    }

    if (decoded) {
      if (!AppendUtf8CodePoint(code_point, out, max_output_bytes)) {
        break;
      }
      i = semi + 1u;
    } else {
      out.push_back('&');
      ++i;
    }
  }
  return out;
}

bool IsAllowedBookmarkUrl(std::string_view url) {
  if (url.empty() || url.size() > kMaxBookmarkUrlLength) {
    return false;
  }
  for (char c : url) {
    if (IsAsciiControl(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  size_t scheme_len = 0u;
  if (AsciiStartsWithIgnoreCase(url, "https://")) {
    scheme_len = 8u;
  } else if (AsciiStartsWithIgnoreCase(url, "http://")) {
    scheme_len = 7u;
  } else {
    return false;
  }
  return HasValidHttpAuthority(url.substr(scheme_len));
}

std::string NormalizeBookmarkUrl(std::string_view raw_href) {
  std::string out;
  if (ValidateAndNormalizeUrl(raw_href, &out) != UrlValidationStatus::kOk) {
    return {};
  }
  return out;
}

BookmarksHtmlParseResult ParseBookmarksHtml(std::string_view html) {
  BookmarksHtmlParseResult result;
  if (html.size() > kMaxBookmarksHtmlBytes) {
    result.input_too_large = true;
    return result;
  }
  // Strip optional UTF-8 BOM.
  if (html.size() >= 3u && static_cast<unsigned char>(html[0]) == 0xEFu &&
      static_cast<unsigned char>(html[1]) == 0xBBu &&
      static_cast<unsigned char>(html[2]) == 0xBFu) {
    html.remove_prefix(3u);
  }
  if (html.empty()) {
    return result;
  }

  std::vector<std::string> folder_stack;
  folder_stack.reserve(kMaxBookmarkFolderDepth);
  std::vector<bool> dl_pushed_folder;
  dl_pushed_folder.reserve(64u);
  size_t overflow_dl_depth = 0u;
  std::optional<std::string> pending_folder;
  std::unordered_set<std::string> seen_entries;

  const size_t n = html.size();
  size_t pos = 0u;

  while (pos < n) {
    const size_t lt = html.find('<', pos);
    if (lt == std::string_view::npos) {
      break;
    }

    // HTML comment: <!-- ... -->
    if (lt + 4u <= n && html.substr(lt, 4u) == "<!--") {
      const size_t end_comment = html.find("-->", lt + 4u);
      pos = (end_comment == std::string_view::npos) ? n : (end_comment + 3u);
      continue;
    }

    // Declaration or processing instruction: <!DOCTYPE ...>, <?xml ...?>
    if (lt + 1u < n && (html[lt + 1u] == '!' || html[lt + 1u] == '?')) {
      const size_t gt = html.find('>', lt + 2u);
      pos = (gt == std::string_view::npos) ? n : (gt + 1u);
      continue;
    }

    bool is_close = false;
    std::string tag;
    size_t after_name = 0u;
    if (!PeekTagHeader(html, lt, &is_close, &tag, &after_name)) {
      pos = lt + 1u;
      continue;
    }

    const bool is_open_anchor = (!is_close && tag == "a");
    std::string_view raw_href;
    bool has_href = false;
    std::string_view raw_add_date;
    bool has_add_date = false;

    pos = ScanTagAttributes(html, after_name, is_open_anchor, &raw_href,
                            &has_href, &raw_add_date, &has_add_date);

    if (!is_close && (tag == "script" || tag == "style")) {
      pos = SkipRawTextElement(html, pos, tag);
      continue;
    }

    if (!is_close && tag == "dl") {
      if (pending_folder.has_value()) {
        std::string folder = std::move(*pending_folder);
        pending_folder.reset();
        if (overflow_dl_depth == 0u &&
            dl_pushed_folder.size() < kMaxTrackedDlDepth &&
            folder_stack.size() < kMaxBookmarkFolderDepth) {
          folder_stack.push_back(std::move(folder));
          dl_pushed_folder.push_back(true);
        } else {
          ++result.truncated_depth_count;
          if (overflow_dl_depth == 0u &&
              dl_pushed_folder.size() < kMaxTrackedDlDepth) {
            dl_pushed_folder.push_back(false);
          } else {
            ++overflow_dl_depth;
          }
        }
      } else {
        if (overflow_dl_depth == 0u &&
            dl_pushed_folder.size() < kMaxTrackedDlDepth) {
          dl_pushed_folder.push_back(false);
        } else {
          ++overflow_dl_depth;
        }
      }
      continue;
    }

    if (is_close && tag == "dl") {
      pending_folder.reset();
      if (overflow_dl_depth > 0u) {
        --overflow_dl_depth;
      } else if (!dl_pushed_folder.empty()) {
        const bool popped_folder = dl_pushed_folder.back();
        dl_pushed_folder.pop_back();
        if (popped_folder && !folder_stack.empty()) {
          folder_stack.pop_back();
        }
      }
      continue;
    }

    if (!is_close && tag == "h3") {
      const std::string raw_inner = ExtractElementInnerText(html, pos, "h3");
      std::string folder_name = NormalizeFolderTitle(raw_inner);
      if (!folder_name.empty()) {
        pending_folder = std::move(folder_name);
      } else {
        pending_folder.reset();
      }
      continue;
    }

    if (is_open_anchor) {
      pending_folder.reset();
      const std::string raw_title = ExtractElementInnerText(html, pos, "a");
      if (!has_href) {
        continue;
      }

      std::string normalized_url;
      const UrlValidationStatus status =
          ValidateAndNormalizeUrl(raw_href, &normalized_url);
      if (status != UrlValidationStatus::kOk) {
        if (status == UrlValidationStatus::kDisallowedScheme) {
          ++result.skipped_invalid_scheme;
        } else {
          ++result.skipped_malformed_url;
        }
        continue;
      }

      // Enforce kMaxImportedBookmarks BEFORE allocating or inserting dedup keys
      // so hostile < 8 MiB inputs cannot amplify seen_entries heap usage.
      if (result.bookmarks.size() >= kMaxImportedBookmarks) {
        result.bookmark_limit_reached = true;
        ++result.skipped_over_limit;
        continue;
      }

      const std::string dedup_key = BuildDedupKey(folder_stack, normalized_url);
      if (!seen_entries.insert(dedup_key).second) {
        ++result.skipped_duplicates;
        continue;
      }

      std::string title =
          SanitizeDisplayText(raw_title, kMaxBookmarkTitleLength);
      if (title.empty()) {
        title = TruncateUtf8Safe(normalized_url, kMaxBookmarkTitleLength);
      }

      ImportedBookmark entry;
      entry.url = std::move(normalized_url);
      entry.title = std::move(title);
      entry.folder_path = folder_stack;
      entry.add_date = has_add_date ? ParseAddDate(raw_add_date) : 0;
      entry.is_reading_list = IsReadingListFolderStack(folder_stack);
      if (entry.is_reading_list) {
        ++result.reading_list_count;
      }
      result.bookmarks.push_back(std::move(entry));
    }
  }

  return result;
}

}  // namespace boring
