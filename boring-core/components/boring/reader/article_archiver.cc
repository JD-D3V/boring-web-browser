// Copyright 2026 boring. BSD style license.

#include "components/boring/reader/article_archiver.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace boring::reader {

namespace {

constexpr bool IsAsciiSpace(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

constexpr bool IsAsciiAlpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

constexpr bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

constexpr bool IsAsciiAlnum(char c) {
  return IsAsciiAlpha(c) || IsAsciiDigit(c);
}

constexpr char ToLowerAscii(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

std::string ToLowerString(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(ToLowerAscii(c));
  }
  return out;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (ToLowerAscii(a[i]) != ToLowerAscii(b[i])) {
      return false;
    }
  }
  return true;
}

bool StartsWithIgnoreCaseAscii(std::string_view s, std::string_view prefix) {
  if (s.size() < prefix.size()) {
    return false;
  }
  return EqualsIgnoreCaseAscii(s.substr(0, prefix.size()), prefix);
}

std::string_view TrimAsciiWhitespace(std::string_view s) {
  size_t start = 0;
  while (start < s.size() && IsAsciiSpace(s[start])) {
    ++start;
  }
  size_t end = s.size();
  while (end > start && IsAsciiSpace(s[end - 1])) {
    --end;
  }
  return s.substr(start, end - start);
}

// Truncates UTF-8 string cleanly at or below max_bytes without splitting a
// multi-byte UTF-8 sequence.
void TruncateUtf8InPlace(std::string* s, size_t max_bytes) {
  if (s->size() <= max_bytes) {
    return;
  }
  size_t cut = max_bytes;
  while (cut > 0 &&
         (static_cast<unsigned char>((*s)[cut]) & 0xC0u) == 0x80u) {
    --cut;
  }
  s->resize(cut);
}

// Appends a Unicode codepoint as UTF-8, replacing NUL/surrogates/out-of-range
// with U+FFFD or dropping NUL safely.
void AppendUtf8Codepoint(uint32_t cp, std::string* out, size_t max_bytes) {
  if (cp == 0u) {
    return;
  }
  if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
    cp = 0xFFFDu;
  }
  char buf[4];
  size_t n = 0;
  if (cp <= 0x7Fu) {
    buf[0] = static_cast<char>(cp);
    n = 1;
  } else if (cp <= 0x7FFu) {
    buf[0] = static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu));
    buf[1] = static_cast<char>(0x80u | (cp & 0x3Fu));
    n = 2;
  } else if (cp <= 0xFFFFu) {
    buf[0] = static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu));
    buf[1] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
    buf[2] = static_cast<char>(0x80u | (cp & 0x3Fu));
    n = 3;
  } else {
    buf[0] = static_cast<char>(0xF0u | ((cp >> 18) & 0x07u));
    buf[1] = static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu));
    buf[2] = static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu));
    buf[3] = static_cast<char>(0x80u | (cp & 0x3Fu));
    n = 4;
  }
  if (out->size() + n <= max_bytes) {
    out->append(buf, n);
  }
}

// Strips ASCII control characters (keeping printable text) and collapses runs
// of whitespace into single spaces for single-line metadata fields.
std::string CleanSingleLineText(std::string_view text, size_t max_bytes) {
  std::string out;
  out.reserve(std::min(text.size(), max_bytes));
  bool prev_space = true;
  for (size_t i = 0; i < text.size() && out.size() < max_bytes; ++i) {
    const unsigned char c = static_cast<unsigned char>(text[i]);
    if (c == 0u || c == 0x7Fu) {
      continue;
    }
    if (c < 0x20u || c == ' ') {
      if (!prev_space && out.size() < max_bytes) {
        out.push_back(' ');
        prev_space = true;
      }
      continue;
    }
    out.push_back(static_cast<char>(c));
    prev_space = false;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  TruncateUtf8InPlace(&out, max_bytes);
  return out;
}

bool IsSafeIsoTimestamp(std::string_view ts) {
  if (ts.empty() || ts.size() > kMaxArchiveTimestampBytes) {
    return false;
  }
  for (char c : ts) {
    if (!(IsAsciiDigit(c) || c == '-' || c == ':' || c == 'T' || c == 'Z' ||
          c == '+' || c == '.')) {
      return false;
    }
  }
  return true;
}

// Tracking parameter list aligned with boring's privacy cleaner.
bool IsTrackingParamKey(std::string_view key) {
  if (key.empty()) {
    return false;
  }
  static constexpr std::array<std::string_view, 4> kTrackingPrefixes = {
      "utm_",
      "mtm_",
      "pk_",
      "hsa_",
  };
  for (std::string_view prefix : kTrackingPrefixes) {
    if (StartsWithIgnoreCaseAscii(key, prefix)) {
      return true;
    }
  }

  static constexpr std::array<std::string_view, 31> kTrackingExact = {
      "fbclid",     "gclid",           "gclsrc",     "gbraid",     "wbraid",
      "dclid",      "msclkid",         "twclid",     "yclid",      "ttclid",
      "wickedid",   "oly_anon_id",     "oly_enc_id", "vero_id",    "vero_conv",
      "_hsenc",     "_hsmi",           "mc_cid",     "mc_eid",     "s_cid",
      "igshid",     "igsh",            "ref_src",    "ref_url",    "mkt_tok",
      "ck_subscriber_id", "srsltid",   "epik",       "_ga",        "_gl",
      "si",
  };
  for (std::string_view exact : kTrackingExact) {
    if (EqualsIgnoreCaseAscii(key, exact)) {
      return true;
    }
  }
  return false;
}

std::string StripTrackingQuery(std::string_view query) {
  std::string kept;
  kept.reserve(query.size());
  size_t pos = 0;
  while (pos <= query.size()) {
    const size_t amp = query.find('&', pos);
    const std::string_view pair =
        (amp == std::string_view::npos)
            ? query.substr(pos)
            : query.substr(pos, amp - pos);
    if (!pair.empty()) {
      const size_t eq = pair.find('=');
      const std::string_view key =
          (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
      if (!IsTrackingParamKey(key)) {
        if (!kept.empty()) {
          kept.push_back('&');
        }
        kept.append(pair);
      }
    }
    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }
  return kept;
}

bool IsWindowsReservedDeviceName(std::string_view stem) {
  if (stem.empty()) {
    return false;
  }
  // Windows reserves device names even when followed by an extension
  // (e.g. CON.txt, lpt1.backup). Check both the prefix before '.' and the
  // entire stem.
  const size_t dot = stem.find('.');
  const std::string_view base =
      (dot == std::string_view::npos) ? stem : stem.substr(0, dot);
  if (base.empty()) {
    return false;
  }

  static constexpr std::array<std::string_view, 26> kReserved = {
      "con",    "prn",    "aux",    "nul",    "conin$", "conout$",
      "com0",   "com1",   "com2",   "com3",   "com4",   "com5",
      "com6",   "com7",   "com8",   "com9",   "lpt0",   "lpt1",
      "lpt2",   "lpt3",   "lpt4",   "lpt5",   "lpt6",   "lpt7",
      "lpt8",   "lpt9",
  };
  for (std::string_view name : kReserved) {
    if (EqualsIgnoreCaseAscii(base, name)) {
      return true;
    }
  }
  return false;
}

bool IsBidiOrInvisibleControlUtf8(std::string_view s,
                                  size_t pos,
                                  size_t* advance) {
  const unsigned char b0 = static_cast<unsigned char>(s[pos]);
  // U+061C Arabic Letter Mark (D8 9C)
  if (b0 == 0xD8u && pos + 1 < s.size() &&
      static_cast<unsigned char>(s[pos + 1]) == 0x9Cu) {
    *advance = 2;
    return true;
  }
  // C1 control characters U+0080..U+009F (C2 80 .. C2 9F)
  if (b0 == 0xC2u && pos + 1 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    if (b1 >= 0x80u && b1 <= 0x9Fu) {
      *advance = 2;
      return true;
    }
  }
  // UTF-8 BOM U+FEFF (EF BB BF)
  if (b0 == 0xEFu && pos + 2 < s.size() &&
      static_cast<unsigned char>(s[pos + 1]) == 0xBBu &&
      static_cast<unsigned char>(s[pos + 2]) == 0xBFu) {
    *advance = 3;
    return true;
  }
  // U+200E, U+200F, U+202A..U+202E, U+2066..U+2069 (E2 80 .. / E2 81 ..)
  if (b0 == 0xE2u && pos + 2 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    if (b1 == 0x80u &&
        (b2 == 0x8Eu || b2 == 0x8Fu || (b2 >= 0xAAu && b2 <= 0xAEu))) {
      *advance = 3;
      return true;
    }
    if (b1 == 0x81u && (b2 >= 0xA6u && b2 <= 0xA9u)) {
      *advance = 3;
      return true;
    }
  }
  return false;
}

// --- Allowlist HTML Parser & AST -------------------------------------------

enum class TagKind {
  kNone = 0,
  kAllow,
  kDropSubtree,
  kDropRawText,
  kDropVoid,
};

bool IsVoidAllowedTag(std::string_view tag) {
  return tag == "br" || tag == "hr" || tag == "img";
}

// Returns the static canonical lowercase tag name if allowlisted, or empty.
std::string_view CanonicalAllowedTag(std::string_view lower_tag) {
  static constexpr std::array<std::string_view, 46> kAllowed = {
      "a",      "abbr",    "article", "b",       "blockquote", "br",
      "caption","cite",    "code",    "dd",      "del",        "div",
      "dl",     "dt",      "em",      "figcaption", "figure",  "h1",
      "h2",     "h3",      "h4",      "h5",      "h6",         "hr",
      "i",      "img",     "ins",     "kbd",     "li",         "main",
      "mark",   "ol",      "p",       "pre",     "q",          "s",
      "samp",   "section", "small",   "span",    "strong",     "sub",
      "sup",    "table",   "tbody",   "td",
  };
  static constexpr std::array<std::string_view, 6> kAllowedExtra = {
      "tfoot", "th", "thead", "time", "tr", "u",
  };
  // Also include "ul" explicitly.
  if (lower_tag == "ul") {
    return "ul";
  }
  for (std::string_view t : kAllowed) {
    if (lower_tag == t) {
      return t;
    }
  }
  for (std::string_view t : kAllowedExtra) {
    if (lower_tag == t) {
      return t;
    }
  }
  return {};
}

TagKind ClassifyTag(std::string_view lower_tag, std::string_view* canonical) {
  // Raw-text elements whose inner text must be scanned until matching </tag>.
  static constexpr std::array<std::string_view, 10> kRawTextDrop = {
      "script", "style",   "iframe",   "textarea", "title",
      "xmp",    "noembed", "noframes", "noscript", "plaintext",
  };
  for (std::string_view t : kRawTextDrop) {
    if (lower_tag == t) {
      *canonical = t;
      return TagKind::kDropRawText;
    }
  }

  // Void dangerous/chrome elements (no closing tag).
  static constexpr std::array<std::string_view, 9> kVoidDrop = {
      "meta", "link",   "base",   "embed", "input",
      "area", "param",  "source", "track",
  };
  for (std::string_view t : kVoidDrop) {
    if (lower_tag == t) {
      *canonical = t;
      return TagKind::kDropVoid;
    }
  }

  // Container dangerous/chrome elements whose entire subtree is dropped.
  static constexpr std::array<std::string_view, 17> kSubtreeDrop = {
      "svg",    "math",     "object",  "form",     "template", "select",
      "option", "optgroup", "button",  "head",     "applet",   "frame",
      "frameset","portal",  "canvas",  "audio",    "video",
  };
  for (std::string_view t : kSubtreeDrop) {
    if (lower_tag == t) {
      *canonical = t;
      return TagKind::kDropSubtree;
    }
  }

  std::string_view allowed = CanonicalAllowedTag(lower_tag);
  if (!allowed.empty()) {
    *canonical = allowed;
    return TagKind::kAllow;
  }
  return TagKind::kNone;
}

struct AstNode {
  bool is_text = false;
  std::string_view tag;  // Always points to static canonical literal or empty
  std::string text;
  std::string href;        // Validated http(s) URL for <a>
  std::string src;         // Validated data:image/* base64 URI for <img>
  std::string alt;         // Escapable alt text for <img>
  std::string title_attr;  // Safe plain title/datetime for <abbr>/<time>
  std::string code_lang;   // Safe language hint for <code> (Markdown only)
  int colspan = 0;
  int rowspan = 0;
  int ol_start = 1;
  std::vector<size_t> children;
};

struct RawAttr {
  std::string name_lower;
  std::string value;
};

int ParseBoundedPositiveInt(std::string_view s, int min_val, int max_val) {
  s = TrimAsciiWhitespace(s);
  if (s.empty() || s.size() > 8) {
    return -1;
  }
  int acc = 0;
  for (char c : s) {
    if (!IsAsciiDigit(c)) {
      return -1;
    }
    acc = acc * 10 + (c - '0');
    if (acc > max_val) {
      return max_val;
    }
  }
  return acc < min_val ? -1 : acc;
}

std::string ExtractSafeCodeLanguage(std::string_view class_attr) {
  size_t pos = 0;
  while (pos < class_attr.size()) {
    while (pos < class_attr.size() && IsAsciiSpace(class_attr[pos])) {
      ++pos;
    }
    size_t start = pos;
    while (pos < class_attr.size() && !IsAsciiSpace(class_attr[pos])) {
      ++pos;
    }
    const std::string_view token = class_attr.substr(start, pos - start);
    constexpr std::string_view kLangPrefix = "language-";
    constexpr std::string_view kShortPrefix = "lang-";
    std::string_view lang;
    if (StartsWithIgnoreCaseAscii(token, kLangPrefix)) {
      lang = token.substr(kLangPrefix.size());
    } else if (StartsWithIgnoreCaseAscii(token, kShortPrefix)) {
      lang = token.substr(kShortPrefix.size());
    }
    if (!lang.empty() && lang.size() <= 32) {
      bool valid = true;
      for (char c : lang) {
        if (!(IsAsciiAlnum(c) || c == '_' || c == '-' || c == '+' ||
              c == '#')) {
          valid = false;
          break;
        }
      }
      if (valid) {
        return ToLowerString(lang);
      }
    }
  }
  return {};
}

// Single-pass bounded HTML tokenizer & AST builder (zero recursion).
struct ParsedArticleAst {
  std::vector<AstNode> nodes;  // nodes[0] is synthetic document root
  SanitizeStats stats;
};

bool MatchesRawClosingTag(std::string_view html,
                          size_t pos,
                          std::string_view tag_lower,
                          size_t* after_tag) {
  if (pos + 2 + tag_lower.size() > html.size()) {
    return false;
  }
  if (html[pos] != '<' || html[pos + 1] != '/') {
    return false;
  }
  if (!EqualsIgnoreCaseAscii(html.substr(pos + 2, tag_lower.size()),
                             tag_lower)) {
    return false;
  }
  size_t p = pos + 2 + tag_lower.size();
  if (p < html.size() && !IsAsciiSpace(html[p]) && html[p] != '>' &&
      html[p] != '/') {
    return false;
  }
  while (p < html.size() && html[p] != '>') {
    ++p;
  }
  if (p < html.size() && html[p] == '>') {
    ++p;
  }
  *after_tag = p;
  return true;
}

ParsedArticleAst ParseAndSanitizeToAst(std::string_view raw_html) {
  ParsedArticleAst ast;
  ast.nodes.reserve(256);
  ast.nodes.push_back(AstNode{});  // root = index 0

  if (raw_html.size() > kMaxArchiveInputHtmlBytes) {
    ast.stats.input_truncated = true;
    raw_html = raw_html.substr(0, kMaxArchiveInputHtmlBytes);
  }

  std::vector<size_t> open_stack;
  open_stack.push_back(0u);
  std::vector<std::string_view> drop_stack;

  auto append_text = [&](std::string_view raw_chunk) {
    if (!drop_stack.empty() || raw_chunk.empty()) {
      return;
    }
    if (ast.nodes.size() >= kMaxArchiveNodes) {
      ast.stats.output_truncated = true;
      return;
    }
    std::string decoded = DecodeHtmlEntitiesOnce(raw_chunk, raw_chunk.size());
    if (decoded.empty()) {
      return;
    }
    const size_t parent_idx = open_stack.back();
    auto& parent_children = ast.nodes[parent_idx].children;
    if (!parent_children.empty() && ast.nodes[parent_children.back()].is_text) {
      ast.nodes[parent_children.back()].text.append(decoded);
      return;
    }
    AstNode txt;
    txt.is_text = true;
    txt.text = std::move(decoded);
    const size_t idx = ast.nodes.size();
    ast.nodes.push_back(std::move(txt));
    ast.nodes[parent_idx].children.push_back(idx);
  };

  size_t pos = 0;
  const size_t n = raw_html.size();
  while (pos < n) {
    const size_t lt = raw_html.find('<', pos);
    if (lt == std::string_view::npos) {
      append_text(raw_html.substr(pos));
      break;
    }
    if (lt > pos) {
      append_text(raw_html.substr(pos, lt - pos));
    }
    pos = lt;

    // Comment: <!-- ... -->
    if (pos + 4 <= n && raw_html.substr(pos, 4) == "<!--") {
      const size_t end_comment = raw_html.find("-->", pos + 4);
      if (end_comment == std::string_view::npos) {
        pos = n;
      } else {
        pos = end_comment + 3;
      }
      continue;
    }

    // CDATA: <![CDATA[ ... ]]> (drop raw markup safely)
    if (pos + 9 <= n &&
        StartsWithIgnoreCaseAscii(raw_html.substr(pos, 9), "<![cdata[")) {
      const size_t end_cdata = raw_html.find("]]>", pos + 9);
      pos = (end_cdata == std::string_view::npos) ? n : end_cdata + 3;
      continue;
    }

    // DOCTYPE / declaration / processing instruction: <! ... > or <? ... >
    if (pos + 1 < n && (raw_html[pos + 1] == '!' || raw_html[pos + 1] == '?')) {
      const size_t gt = raw_html.find('>', pos + 2);
      pos = (gt == std::string_view::npos) ? n : gt + 1;
      continue;
    }

    // Closing tag: </name ...>
    if (pos + 1 < n && raw_html[pos + 1] == '/') {
      size_t p = pos + 2;
      while (p < n && IsAsciiSpace(raw_html[p])) {
        ++p;
      }
      const size_t name_start = p;
      while (p < n && !IsAsciiSpace(raw_html[p]) && raw_html[p] != '>' &&
             raw_html[p] != '/') {
        ++p;
      }
      const std::string tag_lower =
          ToLowerString(raw_html.substr(name_start, p - name_start));
      while (p < n && raw_html[p] != '>') {
        ++p;
      }
      pos = (p < n) ? p + 1 : n;

      if (!drop_stack.empty()) {
        // Pop matching dropped container if present.
        for (size_t i = drop_stack.size(); i > 0; --i) {
          if (drop_stack[i - 1] == tag_lower) {
            drop_stack.resize(i - 1);
            break;
          }
        }
        continue;
      }

      // Pop matching open allowlisted element (bounded search).
      std::string_view canonical = CanonicalAllowedTag(tag_lower);
      if (!canonical.empty() && !IsVoidAllowedTag(canonical)) {
        for (size_t i = open_stack.size(); i > 1; --i) {
          if (ast.nodes[open_stack[i - 1]].tag == canonical) {
            open_stack.resize(i - 1);
            break;
          }
        }
      }
      continue;
    }

    // Opening tag: <name ...>
    if (pos + 1 < n && IsAsciiAlpha(raw_html[pos + 1])) {
      size_t p = pos + 1;
      const size_t name_start = p;
      while (p < n && !IsAsciiSpace(raw_html[p]) && raw_html[p] != '>' &&
             raw_html[p] != '/' && raw_html[p] != '<') {
        ++p;
      }
      const std::string tag_lower =
          ToLowerString(raw_html.substr(name_start, p - name_start));

      // Parse attributes linearly until '>' or EOF.
      std::vector<RawAttr> attrs;
      bool self_closing = false;
      constexpr size_t kMaxAttrsPerTag = 64u;
      while (p < n && raw_html[p] != '>') {
        while (p < n && (IsAsciiSpace(raw_html[p]) || raw_html[p] == '/')) {
          if (raw_html[p] == '/') {
            self_closing = true;
          }
          ++p;
        }
        if (p >= n || raw_html[p] == '>') {
          break;
        }
        if (raw_html[p] == '<') {
          // Malformed unclosed tag start; treat up to here as tag boundary.
          break;
        }
        self_closing = false;
        const size_t attr_start = p;
        while (p < n && !IsAsciiSpace(raw_html[p]) && raw_html[p] != '=' &&
               raw_html[p] != '>' && raw_html[p] != '/' && raw_html[p] != '<') {
          ++p;
        }
        std::string attr_name =
            ToLowerString(raw_html.substr(attr_start, p - attr_start));

        while (p < n && IsAsciiSpace(raw_html[p])) {
          ++p;
        }
        std::string attr_val;
        if (p < n && raw_html[p] == '=') {
          ++p;
          while (p < n && IsAsciiSpace(raw_html[p])) {
            ++p;
          }
          if (p < n && (raw_html[p] == '"' || raw_html[p] == '\'')) {
            const char quote = raw_html[p++];
            const size_t val_start = p;
            while (p < n && raw_html[p] != quote) {
              ++p;
            }
            const size_t val_len =
                std::min<size_t>(p - val_start, kMaxArchiveImgDataUriBytes);
            attr_val.assign(raw_html.substr(val_start, val_len));
            if (p < n && raw_html[p] == quote) {
              ++p;
            }
          } else {
            const size_t val_start = p;
            while (p < n && !IsAsciiSpace(raw_html[p]) && raw_html[p] != '>' &&
                   raw_html[p] != '<') {
              ++p;
            }
            const size_t val_len =
                std::min<size_t>(p - val_start, kMaxArchiveImgDataUriBytes);
            attr_val.assign(raw_html.substr(val_start, val_len));
          }
        }
        if (!attr_name.empty() && attrs.size() < kMaxAttrsPerTag) {
          attrs.push_back(RawAttr{std::move(attr_name), std::move(attr_val)});
        }
      }
      if (p < n && raw_html[p] == '>') {
        ++p;
      }
      pos = p;

      std::string_view canonical;
      const TagKind kind = ClassifyTag(tag_lower, &canonical);

      if (kind == TagKind::kDropRawText) {
        ++ast.stats.stripped_tags;
        if (canonical == "plaintext") {
          pos = n;
          break;
        }
        // Scan forward linearly for the matching closing tag.
        while (pos < n) {
          const size_t next_lt = raw_html.find('<', pos);
          if (next_lt == std::string_view::npos) {
            pos = n;
            break;
          }
          size_t after_close = 0;
          if (MatchesRawClosingTag(raw_html, next_lt, canonical,
                                   &after_close)) {
            pos = after_close;
            break;
          }
          pos = next_lt + 1;
        }
        continue;
      }

      if (kind == TagKind::kDropVoid) {
        ++ast.stats.stripped_tags;
        continue;
      }

      if (kind == TagKind::kDropSubtree) {
        ++ast.stats.stripped_tags;
        if (!self_closing && drop_stack.size() < kMaxArchiveNestingDepth * 2) {
          drop_stack.push_back(canonical);
        }
        continue;
      }

      if (!drop_stack.empty()) {
        ++ast.stats.stripped_tags;
        continue;
      }

      if (kind != TagKind::kAllow) {
        // Strip non-allowlisted tag wrapper while letting safe inner text flow.
        ++ast.stats.stripped_tags;
        ast.stats.stripped_attributes += attrs.size();
        continue;
      }

      // Enforce hard nesting depth cap <= kMaxArchiveNestingDepth (64).
      const size_t current_depth = open_stack.size() - 1;
      if (current_depth >= kMaxArchiveNestingDepth) {
        ++ast.stats.clamped_depth_tags;
        ast.stats.stripped_attributes += attrs.size();
        continue;
      }

      if (ast.nodes.size() >= kMaxArchiveNodes) {
        ast.stats.output_truncated = true;
        continue;
      }

      // Build sanitized AST node with strict per-tag attribute allowlist.
      AstNode node;
      node.is_text = false;
      node.tag = canonical;
      bool keep_node = true;

      for (const RawAttr& attr : attrs) {
        // Explicitly reject all event handlers, inline style, and srcdoc.
        if (StartsWithIgnoreCaseAscii(attr.name_lower, "on") ||
            attr.name_lower == "style" || attr.name_lower == "srcdoc") {
          ++ast.stats.stripped_attributes;
          continue;
        }
        if (canonical == "a" && attr.name_lower == "href") {
          const std::string decoded =
              DecodeHtmlEntitiesOnce(attr.value, kMaxArchiveUrlBytes);
          const std::string clean_url =
              SanitizeArticleUrl(decoded, /*strip_tracking=*/false);
          if (!clean_url.empty()) {
            node.href = clean_url;
          } else {
            ++ast.stats.rejected_urls;
            ++ast.stats.stripped_attributes;
          }
          continue;
        }
        if (canonical == "img" && attr.name_lower == "src") {
          const std::string decoded = DecodeHtmlEntitiesOnce(
              attr.value, kMaxArchiveImgDataUriBytes + 64u);
          const std::string clean_data = SanitizeInlineImageDataUri(decoded);
          if (!clean_data.empty()) {
            node.src = clean_data;
          } else {
            ++ast.stats.rejected_urls;
            ++ast.stats.stripped_attributes;
          }
          continue;
        }
        if (canonical == "img" && attr.name_lower == "alt") {
          node.alt = CleanSingleLineText(
              DecodeHtmlEntitiesOnce(attr.value, 512u), 512u);
          continue;
        }
        if ((canonical == "td" || canonical == "th") &&
            attr.name_lower == "colspan") {
          const int val = ParseBoundedPositiveInt(attr.value, 1, 64);
          if (val > 1) {
            node.colspan = val;
          } else {
            ++ast.stats.stripped_attributes;
          }
          continue;
        }
        if ((canonical == "td" || canonical == "th") &&
            attr.name_lower == "rowspan") {
          const int val = ParseBoundedPositiveInt(attr.value, 1, 64);
          if (val > 1) {
            node.rowspan = val;
          } else {
            ++ast.stats.stripped_attributes;
          }
          continue;
        }
        if (canonical == "ol" && attr.name_lower == "start") {
          const int val = ParseBoundedPositiveInt(attr.value, 0, 100000);
          if (val >= 0) {
            node.ol_start = val;
          } else {
            ++ast.stats.stripped_attributes;
          }
          continue;
        }
        if (canonical == "code" && attr.name_lower == "class") {
          node.code_lang = ExtractSafeCodeLanguage(attr.value);
          // Language hint is stored only for Markdown code fences; attribute is
          // never echoed raw into sanitized HTML.
          ++ast.stats.stripped_attributes;
          continue;
        }
        if (canonical == "abbr" && attr.name_lower == "title") {
          node.title_attr = CleanSingleLineText(
              DecodeHtmlEntitiesOnce(attr.value, 128u), 128u);
          continue;
        }
        if (canonical == "time" && attr.name_lower == "datetime") {
          node.title_attr = CleanSingleLineText(
              DecodeHtmlEntitiesOnce(attr.value, 64u), 64u);
          continue;
        }
        ++ast.stats.stripped_attributes;
      }

      // Drop <img> if src is missing or rejected (prevents external requests).
      if (canonical == "img" && node.src.empty()) {
        ++ast.stats.stripped_tags;
        keep_node = false;
      }

      if (!keep_node) {
        continue;
      }

      // Auto-close sibling <li> when a nested <li> opens directly inside <li>.
      if (canonical == "li" && open_stack.size() > 1 &&
          ast.nodes[open_stack.back()].tag == "li") {
        open_stack.pop_back();
      }
      // Auto-close <p> when another block element starts directly inside <p>.
      if (open_stack.size() > 1 && ast.nodes[open_stack.back()].tag == "p" &&
          (canonical == "p" || canonical == "div" || canonical == "h1" ||
           canonical == "h2" || canonical == "h3" || canonical == "h4" ||
           canonical == "h5" || canonical == "h6" || canonical == "ul" ||
           canonical == "ol" || canonical == "blockquote" ||
           canonical == "pre" || canonical == "hr" || canonical == "table")) {
        open_stack.pop_back();
      }

      const size_t parent_idx = open_stack.back();
      const size_t idx = ast.nodes.size();
      ast.nodes.push_back(std::move(node));
      ast.nodes[parent_idx].children.push_back(idx);

      if (!self_closing && !IsVoidAllowedTag(canonical)) {
        open_stack.push_back(idx);
      }
      continue;
    }

    // Bare '<' not starting a tag: treat as literal character.
    append_text("<");
    ++pos;
  }

  return ast;
}

// --- Iterative Canonical HTML Serializer (zero recursion, strict byte cap) --

void SerializeAstToHtml(const ParsedArticleAst& ast,
                        size_t max_bytes,
                        std::string* out,
                        bool* truncated) {
  struct Frame {
    size_t node_idx;
    size_t child_pos;
    bool opened;
    bool emitted_tag;
  };

  std::vector<Frame> stack;
  stack.push_back(Frame{0u, 0u, true, false});

  // Reserve space for closing open tags so output always stays valid HTML
  // strictly <= max_bytes.
  size_t reserved_close_bytes = 0u;

  auto can_append = [&](size_t add_len, size_t extra_close_len) -> bool {
    return out->size() + add_len + reserved_close_bytes + extra_close_len <=
           max_bytes;
  };

  while (!stack.empty()) {
    Frame& frame = stack.back();
    const AstNode& node = ast.nodes[frame.node_idx];

    if (frame.node_idx != 0u && !frame.opened) {
      frame.opened = true;
      if (node.is_text) {
        const std::string escaped = EscapeHtmlText(node.text);
        if (can_append(escaped.size(), 0u)) {
          out->append(escaped);
        } else {
          const size_t avail =
              (out->size() + reserved_close_bytes < max_bytes)
                  ? (max_bytes - out->size() - reserved_close_bytes)
                  : 0u;
          if (avail > 0u) {
            std::string slice = escaped.substr(0, avail);
            // Do not cut inside an HTML entity (&...;) or UTF-8 sequence.
            TruncateUtf8InPlace(&slice, avail);
            const size_t amp = slice.rfind('&');
            if (amp != std::string::npos &&
                slice.find(';', amp) == std::string::npos) {
              slice.resize(amp);
            }
            out->append(slice);
          }
          *truncated = true;
        }
        stack.pop_back();
        continue;
      }

      // Unwrap <a> without a valid http(s) href so we never emit inert/unsafe
      // anchor tags.
      const bool unwrap_anchor = (node.tag == "a" && node.href.empty());
      if (!unwrap_anchor) {
        std::string open_tag;
        open_tag.reserve(node.tag.size() + 32u);
        open_tag.push_back('<');
        open_tag.append(node.tag);

        if (node.tag == "a") {
          open_tag.append(" href=\"");
          open_tag.append(EscapeHtmlText(node.href));
          open_tag.append("\" rel=\"noopener noreferrer\"");
        } else if (node.tag == "img") {
          open_tag.append(" src=\"");
          open_tag.append(node.src);
          open_tag.push_back('"');
          if (!node.alt.empty()) {
            open_tag.append(" alt=\"");
            open_tag.append(EscapeHtmlText(node.alt));
            open_tag.push_back('"');
          }
        } else if ((node.tag == "td" || node.tag == "th")) {
          if (node.colspan > 1) {
            open_tag.append(" colspan=\"");
            open_tag.append(std::to_string(node.colspan));
            open_tag.push_back('"');
          }
          if (node.rowspan > 1) {
            open_tag.append(" rowspan=\"");
            open_tag.append(std::to_string(node.rowspan));
            open_tag.push_back('"');
          }
        } else if (node.tag == "ol" && node.ol_start != 1) {
          open_tag.append(" start=\"");
          open_tag.append(std::to_string(node.ol_start));
          open_tag.push_back('"');
        } else if (node.tag == "abbr" && !node.title_attr.empty()) {
          open_tag.append(" title=\"");
          open_tag.append(EscapeHtmlText(node.title_attr));
          open_tag.push_back('"');
        } else if (node.tag == "time" && !node.title_attr.empty()) {
          open_tag.append(" datetime=\"");
          open_tag.append(EscapeHtmlText(node.title_attr));
          open_tag.push_back('"');
        }
        open_tag.push_back('>');

        const bool is_void = IsVoidAllowedTag(node.tag);
        const size_t close_len = is_void ? 0u : (node.tag.size() + 3u);
        if (!can_append(open_tag.size(), close_len)) {
          *truncated = true;
          stack.pop_back();
          continue;
        }
        out->append(open_tag);
        if (is_void) {
          stack.pop_back();
          continue;
        }
        frame.emitted_tag = true;
        reserved_close_bytes += close_len;
      }
    }

    if (!*truncated && frame.child_pos < node.children.size()) {
      const size_t child_idx = node.children[frame.child_pos++];
      stack.push_back(Frame{child_idx, 0u, false, false});
      continue;
    }

    if (frame.emitted_tag) {
      out->append("</");
      out->append(node.tag);
      out->push_back('>');
      reserved_close_bytes -= (node.tag.size() + 3u);
    }
    stack.pop_back();
  }
}

// --- Iterative AST-to-Markdown Emitter (zero recursion, strict byte cap) ----

std::string EscapeYamlDoubleQuoted(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 2);
  out.push_back('"');
  for (unsigned char c : text) {
    if (c == '\\') {
      out.append("\\\\");
    } else if (c == '"') {
      out.append("\\\"");
    } else if (c == '\n') {
      out.append("\\n");
    } else if (c == '\r') {
      out.append("\\r");
    } else if (c == '\t') {
      out.append("\\t");
    } else if (c < 0x20u || c == 0x7Fu) {
      continue;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  out.push_back('"');
  return out;
}

std::string EscapeMarkdownLinkText(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  for (char c : text) {
    if (c == '[' || c == ']' || c == '\\') {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

std::string EscapeMarkdownLinkUrl(std::string_view url) {
  std::string out;
  out.reserve(url.size());
  for (char c : url) {
    if (c == '(') {
      out.append("%28");
    } else if (c == ')') {
      out.append("%29");
    } else if (c == ' ') {
      out.append("%20");
    } else {
      out.push_back(c);
    }
  }
  return out;
}

std::string EscapeMarkdownTableCell(std::string_view cell) {
  std::string out;
  out.reserve(cell.size());
  bool prev_space = true;
  for (unsigned char c : cell) {
    if (c == '|') {
      out.append("\\|");
      prev_space = false;
    } else if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
      if (!prev_space) {
        out.push_back(' ');
        prev_space = true;
      }
    } else if (c >= 0x20u && c != 0x7Fu) {
      out.push_back(static_cast<char>(c));
      prev_space = false;
    }
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

// Collects plain text iteratively under a subtree (e.g., for <pre> or heading).
std::string CollectSubtreeRawText(const ParsedArticleAst& ast,
                                  size_t root_idx,
                                  size_t max_bytes) {
  std::string out;
  std::vector<std::pair<size_t, size_t>> stack;
  stack.push_back({root_idx, 0u});
  while (!stack.empty() && out.size() < max_bytes) {
    auto& top = stack.back();
    const AstNode& node = ast.nodes[top.first];
    if (node.is_text) {
      const size_t take = std::min(node.text.size(), max_bytes - out.size());
      out.append(node.text.data(), take);
      stack.pop_back();
      continue;
    }
    if (node.tag == "br") {
      if (out.size() < max_bytes) {
        out.push_back('\n');
      }
      stack.pop_back();
      continue;
    }
    if (top.second < node.children.size()) {
      const size_t child = node.children[top.second++];
      stack.push_back({child, 0u});
    } else {
      stack.pop_back();
    }
  }
  TruncateUtf8InPlace(&out, max_bytes);
  return out;
}

std::string FindFirstCodeLang(const ParsedArticleAst& ast, size_t pre_idx) {
  const AstNode& pre = ast.nodes[pre_idx];
  for (size_t child : pre.children) {
    if (ast.nodes[child].tag == "code" && !ast.nodes[child].code_lang.empty()) {
      return ast.nodes[child].code_lang;
    }
  }
  return {};
}

std::string MakeBacktickFence(std::string_view code, size_t min_len) {
  size_t longest = 0;
  size_t run = 0;
  for (char c : code) {
    if (c == '`') {
      ++run;
      if (run > longest) {
        longest = run;
      }
    } else {
      run = 0;
    }
  }
  return std::string(std::max(min_len, longest + 1), '`');
}

class MarkdownEmitter {
 public:
  MarkdownEmitter(const ParsedArticleAst& ast, size_t max_bytes)
      : ast_(ast), max_bytes_(max_bytes) {}

  void Emit(size_t root_idx) {
    struct Work {
      size_t node_idx;
      size_t child_pos;
      bool entered;
      bool pushed_list;
      bool pushed_quote;
      size_t inline_start_pos;
      bool link_active;
    };

    std::vector<Work> stack;
    stack.push_back(Work{root_idx, 0u, false, false, false, 0u, false});

    while (!stack.empty() && !truncated_) {
      Work& w = stack.back();
      const AstNode& node = ast_.nodes[w.node_idx];

      if (!w.entered) {
        w.entered = true;

        if (node.is_text) {
          EmitInlineText(node.text);
          stack.pop_back();
          continue;
        }

        const std::string_view tag = node.tag;

        if (tag == "pre") {
          EmitCodeBlock(w.node_idx);
          stack.pop_back();
          continue;
        }
        if (tag == "table") {
          EmitTable(w.node_idx);
          stack.pop_back();
          continue;
        }
        if (tag == "hr") {
          EnsureBlankLine();
          AppendLinePrefix();
          Append("---\n\n");
          stack.pop_back();
          continue;
        }
        if (tag == "br") {
          Append("  \n");
          if (quote_depth_ > 0u) {
            AppendQuotePrefix();
          }
          stack.pop_back();
          continue;
        }
        if (tag == "img") {
          if (!node.alt.empty()) {
            Append("[Image: ");
            Append(EscapeMarkdownLinkText(node.alt));
            Append("]");
          }
          stack.pop_back();
          continue;
        }
        if (tag == "code") {
          const std::string raw = CollectSubtreeRawText(ast_, w.node_idx, 8192);
          const std::string trimmed = CleanSingleLineText(raw, 8192);
          if (!trimmed.empty()) {
            const std::string ticks = MakeBacktickFence(trimmed, 1u);
            Append(ticks);
            if (!trimmed.empty() &&
                (trimmed.front() == '`' || trimmed.back() == '`')) {
              Append(" ");
              Append(trimmed);
              Append(" ");
            } else {
              Append(trimmed);
            }
            Append(ticks);
          }
          stack.pop_back();
          continue;
        }
        if (tag.size() == 2 && tag[0] == 'h' && tag[1] >= '1' &&
            tag[1] <= '6') {
          const size_t level = static_cast<size_t>(tag[1] - '0');
          const std::string heading_text = CleanSingleLineText(
              CollectSubtreeRawText(ast_, w.node_idx, 1024u), 1024u);
          if (!heading_text.empty()) {
            EnsureBlankLine();
            AppendLinePrefix();
            Append(std::string(level, '#'));
            Append(" ");
            Append(heading_text);
            Append("\n\n");
          }
          stack.pop_back();
          continue;
        }

        if (tag == "p" || tag == "figcaption" || tag == "dt" || tag == "dd") {
          EnsureBlankLine();
          AppendLinePrefix();
        } else if (tag == "blockquote") {
          EnsureBlankLine();
          ++quote_depth_;
          w.pushed_quote = true;
        } else if (tag == "ul" || tag == "ol") {
          if (list_stack_.empty()) {
            EnsureBlankLine();
          } else {
            EnsureNewline();
          }
          list_stack_.push_back(ListState{tag == "ol", node.ol_start});
          w.pushed_list = true;
        } else if (tag == "li") {
          EnsureNewline();
          AppendQuotePrefix();
          if (!list_stack_.empty()) {
            const size_t indent_levels =
                list_stack_.size() > 1u ? list_stack_.size() - 1u : 0u;
            Append(std::string(indent_levels * 2u, ' '));
            auto& top_list = list_stack_.back();
            if (top_list.ordered) {
              Append(std::to_string(top_list.next_index++));
              Append(". ");
            } else {
              Append("- ");
            }
          } else {
            Append("- ");
          }
        } else if (tag == "strong" || tag == "b") {
          w.inline_start_pos = out_.size();
          Append("**");
        } else if (tag == "em" || tag == "i") {
          w.inline_start_pos = out_.size();
          Append("*");
        } else if (tag == "del" || tag == "s") {
          w.inline_start_pos = out_.size();
          Append("~~");
        } else if (tag == "a" && !node.href.empty()) {
          w.inline_start_pos = out_.size();
          w.link_active = true;
          Append("[");
        }
        if (truncated_) {
          break;
        }
      }

      if (w.child_pos < node.children.size()) {
        const size_t child = node.children[w.child_pos++];
        stack.push_back(Work{child, 0u, false, false, false, 0u, false});
        continue;
      }

      if (truncated_) {
        break;
      }

      // Leaving node.
      const std::string_view tag = node.tag;
      if (tag == "p" || tag == "figcaption" || tag == "dt" || tag == "dd") {
        TrimTrailingSpacesOnLastLine();
        EnsureBlankLine();
      } else if (w.pushed_quote) {
        if (quote_depth_ > 0u) {
          --quote_depth_;
        }
        EnsureBlankLine();
      } else if (w.pushed_list) {
        if (!list_stack_.empty()) {
          list_stack_.pop_back();
        }
        if (list_stack_.empty()) {
          EnsureBlankLine();
        }
      } else if (tag == "li") {
        TrimTrailingSpacesOnLastLine();
        EnsureNewline();
      } else if (tag == "strong" || tag == "b") {
        if (w.inline_start_pos <= out_.size() &&
            out_.size() <= w.inline_start_pos + 2u) {
          out_.resize(w.inline_start_pos);
        } else {
          Append("**");
        }
      } else if (tag == "em" || tag == "i") {
        if (w.inline_start_pos <= out_.size() &&
            out_.size() <= w.inline_start_pos + 1u) {
          out_.resize(w.inline_start_pos);
        } else {
          Append("*");
        }
      } else if (tag == "del" || tag == "s") {
        if (w.inline_start_pos <= out_.size() &&
            out_.size() <= w.inline_start_pos + 2u) {
          out_.resize(w.inline_start_pos);
        } else {
          Append("~~");
        }
      } else if (w.link_active) {
        // Escape brackets inside the emitted anchor label.
        if (w.inline_start_pos + 1u > out_.size()) {
          if (w.inline_start_pos <= out_.size()) {
            out_.resize(w.inline_start_pos);
          }
        } else {
          std::string label = out_.substr(w.inline_start_pos + 1u);
          label = CleanSingleLineText(label, 1024u);
          out_.resize(w.inline_start_pos);
          if (label.empty()) {
            label = node.href;
          }
          Append("[");
          Append(EscapeMarkdownLinkText(label));
          Append("](");
          Append(EscapeMarkdownLinkUrl(node.href));
          Append(")");
        }
      }
      stack.pop_back();
    }
  }

  std::string Finish() {
    while (!out_.empty() && (out_.back() == '\n' || out_.back() == ' ')) {
      out_.pop_back();
    }
    if (!out_.empty() && out_.size() < max_bytes_) {
      out_.push_back('\n');
    }
    return std::move(out_);
  }

  bool truncated() const { return truncated_; }

 private:
  struct ListState {
    bool ordered = false;
    int next_index = 1;
  };

  void Append(std::string_view s) {
    if (truncated_ || s.empty()) {
      return;
    }
    if (out_.size() + s.size() > max_bytes_) {
      const size_t avail = max_bytes_ - out_.size();
      if (avail > 0u) {
        out_.append(s.data(), avail);
        TruncateUtf8InPlace(&out_, max_bytes_);
      }
      truncated_ = true;
      return;
    }
    out_.append(s);
  }

  void AppendQuotePrefix() {
    for (size_t i = 0; i < quote_depth_; ++i) {
      Append("> ");
    }
  }

  void AppendLinePrefix() {
    if (out_.empty() || out_.back() == '\n') {
      AppendQuotePrefix();
    }
  }

  void TrimTrailingSpacesOnLastLine() {
    while (!out_.empty() && out_.back() == ' ') {
      out_.pop_back();
    }
  }

  void EnsureNewline() {
    TrimTrailingSpacesOnLastLine();
    if (!out_.empty() && out_.back() != '\n') {
      Append("\n");
    }
  }

  void EnsureBlankLine() {
    TrimTrailingSpacesOnLastLine();
    if (out_.empty()) {
      return;
    }
    if (out_.back() != '\n') {
      Append("\n\n");
    } else if (out_.size() >= 2u && out_[out_.size() - 2u] != '\n') {
      Append("\n");
    }
  }

  void EmitInlineText(std::string_view text) {
    std::string collapsed;
    collapsed.reserve(text.size());
    bool prev_ws = out_.empty() || out_.back() == '\n' || out_.back() == ' ';
    for (unsigned char c : text) {
      if (c == 0u || c == 0x7Fu) {
        continue;
      }
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
          c == '\v') {
        if (!prev_ws) {
          collapsed.push_back(' ');
          prev_ws = true;
        }
      } else if (c >= 0x20u) {
        collapsed.push_back(static_cast<char>(c));
        prev_ws = false;
      }
    }
    if (collapsed.empty()) {
      return;
    }
    if (out_.empty() || out_.back() == '\n') {
      if (collapsed == " ") {
        return;
      }
      AppendQuotePrefix();
    }
    Append(collapsed);
  }

  void EmitCodeBlock(size_t pre_idx) {
    const std::string raw = CollectSubtreeRawText(ast_, pre_idx, 256u * 1024u);
    if (raw.empty()) {
      return;
    }
    const std::string lang = FindFirstCodeLang(ast_, pre_idx);
    const std::string fence = MakeBacktickFence(raw, 3u);
    EnsureBlankLine();
    AppendQuotePrefix();
    Append(fence);
    if (!lang.empty()) {
      Append(lang);
    }
    Append("\n");

    size_t pos = 0;
    while (pos <= raw.size() && !truncated_) {
      const size_t nl = raw.find('\n', pos);
      std::string_view line = (nl == std::string_view::npos)
                                  ? std::string_view(raw).substr(pos)
                                  : std::string_view(raw).substr(pos, nl - pos);
      if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
      }
      AppendQuotePrefix();
      Append(line);
      Append("\n");
      if (nl == std::string_view::npos) {
        break;
      }
      pos = nl + 1;
    }

    AppendQuotePrefix();
    Append(fence);
    Append("\n\n");
  }

  void EmitTable(size_t table_idx) {
    std::vector<std::vector<std::string>> rows;
    std::vector<size_t> work = {table_idx};
    constexpr size_t kMaxRows = 512u;
    constexpr size_t kMaxCols = 64u;

    while (!work.empty() && rows.size() < kMaxRows) {
      const size_t idx = work.back();
      work.pop_back();
      const AstNode& n = ast_.nodes[idx];
      if (n.tag == "tr") {
        std::vector<std::string> cells;
        for (size_t cidx : n.children) {
          if (cells.size() >= kMaxCols) {
            break;
          }
          const AstNode& cell = ast_.nodes[cidx];
          if (cell.tag == "th" || cell.tag == "td") {
            cells.push_back(EscapeMarkdownTableCell(
                CollectSubtreeRawText(ast_, cidx, 2048u)));
          }
        }
        if (!cells.empty()) {
          rows.push_back(std::move(cells));
        }
        continue;
      }
      // Push children in reverse so stack visits them in document order.
      for (size_t i = n.children.size(); i > 0; --i) {
        work.push_back(n.children[i - 1]);
      }
    }

    if (rows.empty()) {
      return;
    }
    size_t cols = 0;
    for (const auto& r : rows) {
      cols = std::max(cols, r.size());
    }
    if (cols == 0u) {
      return;
    }

    EnsureBlankLine();
    for (size_t r = 0; r < rows.size() && !truncated_; ++r) {
      AppendQuotePrefix();
      Append("|");
      for (size_t c = 0; c < cols; ++c) {
        Append(" ");
        if (c < rows[r].size()) {
          Append(rows[r][c]);
        }
        Append(" |");
      }
      Append("\n");
      if (r == 0u) {
        AppendQuotePrefix();
        Append("|");
        for (size_t c = 0; c < cols; ++c) {
          Append(" --- |");
        }
        Append("\n");
      }
    }
    Append("\n");
  }

  const ParsedArticleAst& ast_;
  size_t max_bytes_;
  std::string out_;
  size_t quote_depth_ = 0u;
  std::vector<ListState> list_stack_;
  bool truncated_ = false;
};

// Ensures no literal "</style" sequence can ever escape the <style> block.
std::string MakeSafeInlineStyleSheet(std::string css) {
  std::string out;
  out.reserve(css.size());
  for (size_t i = 0; i < css.size(); ++i) {
    if (css[i] == '<' && i + 7 <= css.size() &&
        StartsWithIgnoreCaseAscii(std::string_view(css).substr(i, 7),
                                  "</style")) {
      out.append("<\\/");
      i += 1;
      continue;
    }
    out.push_back(css[i]);
  }
  return out;
}

std::string BuildOfflineArticleExtraCss() {
  return R"(
/* Offline single-file article archive layout (strictly local, zero remote URLs). */
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--boring-reader-bg, #ffffff);
  color: var(--boring-reader-text, #1a1a1a);
  font-family: var(--boring-reader-font-family, Georgia, serif);
  font-size: var(--boring-reader-font-size, 19px);
  line-height: var(--boring-reader-line-height, 1.65);
}
.boring-archive-article {
  max-width: var(--boring-reader-column-width, 680px);
  margin: 0 auto;
  padding: 36px 24px 64px;
}
.boring-archive-header {
  border-bottom: 1px solid var(--boring-reader-border, #d8d8d8);
  padding-bottom: 18px;
  margin-bottom: 28px;
}
.boring-archive-header h1 {
  margin: 0 0 10px 0;
  font-size: 1.85em;
  line-height: 1.25;
}
.boring-archive-meta {
  font-size: 0.85em;
  color: var(--boring-reader-muted, #555555);
  word-break: break-word;
}
.boring-archive-meta a {
  color: var(--boring-reader-link, #1a56db);
}
.boring-archive-body a {
  color: var(--boring-reader-link, #1a56db);
}
.boring-archive-body img {
  max-width: 100%;
  height: auto;
  display: block;
  margin: 18px 0;
}
.boring-archive-body blockquote {
  margin: 18px 0;
  padding: 6px 18px;
  border-left: 3px solid var(--boring-reader-border, #cccccc);
  color: var(--boring-reader-muted, #444444);
}
.boring-archive-body pre {
  background: var(--boring-reader-code-bg, #f4f4f5);
  padding: 14px 16px;
  border-radius: 6px;
  overflow-x: auto;
  font-size: 0.85em;
  line-height: 1.45;
}
.boring-archive-body code {
  background: var(--boring-reader-code-bg, #f4f4f5);
  padding: 2px 5px;
  border-radius: 4px;
  font-size: 0.88em;
}
.boring-archive-body pre code {
  background: transparent;
  padding: 0;
}
.boring-archive-body table {
  border-collapse: collapse;
  width: 100%;
  margin: 18px 0;
}
.boring-archive-body th,
.boring-archive-body td {
  border: 1px solid var(--boring-reader-border, #d8d8d8);
  padding: 8px 10px;
  text-align: left;
}
)";
}

}  // namespace

// Isolated-world extraction script kept in sync with article_extract.js.
// Never touches form/input/textarea/select values, cookies, or storage.
const char kArticleExtractScript[] = R"BORING_JS((function() {
  'use strict';
  var MAX_NODES = 25000;
  var MAX_DEPTH = 64;
  var MAX_HTML = 524288;
  var MAX_TITLE = 512;
  var MAX_BYLINE = 256;
  var MAX_URL = 4096;

  var SKIP_TAGS = {
    SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEMPLATE: 1, IFRAME: 1,
    OBJECT: 1, EMBED: 1, SVG: 1, MATH: 1, CANVAS: 1, AUDIO: 1,
    VIDEO: 1, SOURCE: 1, TRACK: 1, FORM: 1, INPUT: 1, TEXTAREA: 1,
    SELECT: 1, OPTION: 1, OPTGROUP: 1, BUTTON: 1, FIELDSET: 1,
    LABEL: 1, NAV: 1, FOOTER: 1, ASIDE: 1, DIALOG: 1, MENU: 1,
    APPLET: 1, FRAME: 1, FRAMESET: 1, PORTAL: 1, HEAD: 1
  };
  var ALLOWED_TAGS = {
    A: 1, ABBR: 1, ARTICLE: 1, B: 1, BLOCKQUOTE: 1, BR: 1,
    CAPTION: 1, CITE: 1, CODE: 1, DD: 1, DEL: 1, DIV: 1,
    DL: 1, DT: 1, EM: 1, FIGCAPTION: 1, FIGURE: 1,
    H1: 1, H2: 1, H3: 1, H4: 1, H5: 1, H6: 1, HR: 1,
    I: 1, IMG: 1, INS: 1, KBD: 1, LI: 1, MAIN: 1, MARK: 1,
    OL: 1, P: 1, PRE: 1, Q: 1, S: 1, SAMP: 1, SECTION: 1,
    SMALL: 1, SPAN: 1, STRONG: 1, SUB: 1, SUP: 1, TABLE: 1,
    TBODY: 1, TD: 1, TFOOT: 1, TH: 1, THEAD: 1, TIME: 1,
    TR: 1, U: 1, UL: 1
  };
  var VOID_TAGS = { BR: 1, HR: 1, IMG: 1 };
  var BOILERPLATE_ROLES = {
    navigation: 1, banner: 1, contentinfo: 1, complementary: 1,
    search: 1, dialog: 1, alertdialog: 1
  };
  var BOILERPLATE_RE =
    /(?:^|[\s_-])(ad|ads|advert|advertisement|sponsored|promo|cookie|consent|newsletter|subscribe|sidebar|comments?|share|social|related|recommended|breadcrumb|pagination|navbar|topbar|footer|menu|popup|modal|paywall)(?:$|[\s_-])/i;

  function getAttr(el, name) {
    if (!el || typeof el.getAttribute !== 'function') return '';
    var v = el.getAttribute(name);
    return typeof v === 'string' ? v : '';
  }
  function tagOf(el) {
    return el && typeof el.tagName === 'string' ? el.tagName.toUpperCase() : '';
  }
  function isHidden(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.hidden === true) return true;
    if (getAttr(el, 'aria-hidden').toLowerCase() === 'true') return true;
    if (getAttr(el, 'aria-modal').toLowerCase() === 'true') return true;
    if (el.style && (el.style.display === 'none' || el.style.visibility === 'hidden')) {
      return true;
    }
    return false;
  }
  function isBoilerplate(el, isRoot) {
    var t = tagOf(el);
    if (SKIP_TAGS[t]) return true;
    if (isHidden(el)) return true;
    var role = getAttr(el, 'role').trim().toLowerCase();
    if (BOILERPLATE_ROLES[role]) return true;
    if (!isRoot && t !== 'ARTICLE' && t !== 'MAIN' && t !== 'BODY') {
      var cls = (typeof el.className === 'string' ? el.className : getAttr(el, 'class')) || '';
      var id = (typeof el.id === 'string' ? el.id : getAttr(el, 'id')) || '';
      var combined = (cls + ' ' + id).trim();
      if (combined && BOILERPLATE_RE.test(combined)) return true;
    }
    return false;
  }
  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }
  function cleanText(s, limit) {
    var t = String(s || '').replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s+/g, ' ').trim();
    return t.length > limit ? t.slice(0, limit) : t;
  }
  function resolveSafeUrl(raw, baseUrl) {
    var s = String(raw || '').trim();
    if (!s || /[\x00-\x1f\x7f]/.test(s)) return '';
    try {
      var u = baseUrl ? new URL(s, baseUrl) : new URL(s);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
      var href = u.href;
      return href.length <= MAX_URL ? href : '';
    } catch (_e) {
      return '';
    }
  }
  function safeImgDataUri(raw) {
    var s = String(raw || '').trim();
    if (!s || s.length > 524288) return '';
    if (!/^data:image\/(?:png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(s)) {
      return '';
    }
    return s;
  }
  function safeTextOf(node, budget) {
    if (!node || budget.nodes >= MAX_NODES) return '';
    budget.nodes += 1;
    if (node.nodeType === 3) return String(node.nodeValue || '');
    if (node.nodeType !== 1) return '';
    if (SKIP_TAGS[tagOf(node)] || isHidden(node)) return '';
    var kids = node.childNodes || [];
    var parts = [];
    for (var i = 0; i < kids.length && budget.nodes < MAX_NODES; i++) {
      parts.push(safeTextOf(kids[i], budget));
    }
    return parts.join(' ');
  }
  function scoreCandidate(el) {
    var budget = { nodes: 0 };
    var textLen = 0;
    var linkLen = 0;
    var pCount = 0;
    var stack = [{ node: el, depth: 0, inLink: false }];
    while (stack.length > 0 && budget.nodes < 4000) {
      var cur = stack.pop();
      var n = cur.node;
      if (!n) continue;
      budget.nodes += 1;
      if (n.nodeType === 3) {
        var len = cleanText(n.nodeValue, 4096).length;
        textLen += len;
        if (cur.inLink) linkLen += len;
        continue;
      }
      if (n.nodeType !== 1 || cur.depth > 32) continue;
      if (isBoilerplate(n, cur.depth === 0)) continue;
      var t = tagOf(n);
      if (t === 'P' || t === 'PRE' || t === 'BLOCKQUOTE') pCount += 1;
      var kids = n.childNodes || [];
      for (var i = kids.length - 1; i >= 0; i--) {
        stack.push({ node: kids[i], depth: cur.depth + 1, inLink: cur.inLink || t === 'A' });
      }
    }
    if (textLen < 40) return 0;
    var linkDensity = linkLen / Math.max(1, textLen);
    return textLen * (1 - Math.min(0.85, linkDensity)) + pCount * 30;
  }
  function pickMainRoot(doc) {
    if (!doc) return null;
    var selectors = ['article', '[role="main"]', 'main'];
    var best = null;
    var bestScore = 0;
    for (var s = 0; s < selectors.length; s++) {
      var list = typeof doc.querySelectorAll === 'function' ? doc.querySelectorAll(selectors[s]) : [];
      for (var i = 0; i < list.length; i++) {
        if (isHidden(list[i])) continue;
        var sc = scoreCandidate(list[i]) * (s === 0 ? 1.25 : 1.15);
        if (sc > bestScore) {
          bestScore = sc;
          best = list[i];
        }
      }
      if (best && bestScore >= 120) return best;
    }
    var containers = typeof doc.querySelectorAll === 'function'
      ? doc.querySelectorAll('section, div')
      : [];
    for (var j = 0; j < containers.length && j < 400; j++) {
      if (isBoilerplate(containers[j], false)) continue;
      var cScore = scoreCandidate(containers[j]);
      if (cScore > bestScore) {
        bestScore = cScore;
        best = containers[j];
      }
    }
    return best || doc.body || null;
  }
  function findMeta(doc, attr, value) {
    if (!doc || typeof doc.querySelectorAll !== 'function') return '';
    var metas = doc.querySelectorAll('meta');
    var target = value.toLowerCase();
    for (var i = 0; i < metas.length; i++) {
      if (getAttr(metas[i], attr).toLowerCase() === target) {
        var c = getAttr(metas[i], 'content');
        if (c) return c;
      }
    }
    return '';
  }

  var doc = document;
  var pageUrl = (doc && doc.location && typeof doc.location.href === 'string') ? doc.location.href : '';
  var safePageUrl = resolveSafeUrl(pageUrl, '');
  var root = pickMainRoot(doc);
  var title = cleanText(
    findMeta(doc, 'property', 'og:title') ||
    findMeta(doc, 'name', 'twitter:title') ||
    (doc && typeof doc.title === 'string' ? doc.title : ''),
    MAX_TITLE
  );
  if (!title && root && typeof root.querySelector === 'function') {
    var h1 = root.querySelector('h1');
    if (h1 && !isBoilerplate(h1, false)) {
      title = cleanText(safeTextOf(h1, { nodes: 0 }), MAX_TITLE);
    }
  }
  var byline = cleanText(
    findMeta(doc, 'name', 'author') ||
    findMeta(doc, 'property', 'article:author'),
    MAX_BYLINE
  );

  var out = [];
  var outLen = 0;
  var nodeCount = 0;
  var truncated = false;

  function emit(chunk) {
    if (truncated || !chunk) return;
    if (outLen + chunk.length > MAX_HTML) {
      truncated = true;
      return;
    }
    out.push(chunk);
    outLen += chunk.length;
  }
  function serialize(node, depth, isRoot) {
    if (!node || truncated) return;
    if (nodeCount >= MAX_NODES || depth > MAX_DEPTH) {
      truncated = true;
      return;
    }
    nodeCount += 1;
    if (node.nodeType === 3) {
      var val = String(node.nodeValue || '');
      if (val) emit(escapeHtml(val));
      return;
    }
    if (node.nodeType !== 1) return;
    if (isBoilerplate(node, isRoot)) return;
    var tag = tagOf(node);
    var lower = tag.toLowerCase();
    var allowed = !!ALLOWED_TAGS[tag];
    if (tag === 'IMG') {
      var safeSrc = safeImgDataUri(getAttr(node, 'src'));
      if (!safeSrc) return;
      var alt = cleanText(getAttr(node, 'alt'), 512);
      emit('<img src="' + safeSrc + '"' + (alt ? ' alt="' + escapeHtml(alt) + '"' : '') + '>');
      return;
    }
    if (allowed) {
      var open = '<' + lower;
      if (tag === 'A') {
        var href = resolveSafeUrl(getAttr(node, 'href'), safePageUrl);
        if (href) open += ' href="' + escapeHtml(href) + '"';
      } else if (tag === 'TD' || tag === 'TH') {
        var cs = parseInt(getAttr(node, 'colspan'), 10);
        var rs = parseInt(getAttr(node, 'rowspan'), 10);
        if (cs > 1 && cs <= 64) open += ' colspan="' + cs + '"';
        if (rs > 1 && rs <= 64) open += ' rowspan="' + rs + '"';
      } else if (tag === 'OL') {
        var st = parseInt(getAttr(node, 'start'), 10);
        if (st >= 0 && st <= 100000 && st !== 1) open += ' start="' + st + '"';
      } else if (tag === 'CODE') {
        var codeCls = (typeof node.className === 'string' ? node.className : getAttr(node, 'class')) || '';
        var m = /(?:^|\s)((?:language|lang)-[a-z0-9_+#-]{1,32})(?:\s|$)/i.exec(codeCls);
        if (m) open += ' class="' + escapeHtml(m[1].toLowerCase()) + '"';
      }
      open += '>';
      emit(open);
      if (VOID_TAGS[tag]) return;
    }
    var kids = node.childNodes || [];
    for (var i = 0; i < kids.length && !truncated; i++) {
      serialize(kids[i], depth + 1, false);
    }
    if (allowed && !VOID_TAGS[tag]) {
      emit('</' + lower + '>');
    }
  }

  if (root) {
    serialize(root, 0, true);
  }
  var html = out.join('');
  return {
    ok: html.replace(/<[^>]+>/g, '').trim().length > 0,
    title: title,
    byline: byline,
    url: safePageUrl,
    html: html,
    truncated: truncated,
    nodeCount: nodeCount
  };
})())BORING_JS";

std::string DecodeHtmlEntitiesOnce(std::string_view text, size_t max_bytes) {
  std::string out;
  out.reserve(std::min(text.size(), max_bytes));

  size_t i = 0;
  const size_t n = text.size();
  while (i < n && out.size() < max_bytes) {
    if (text[i] != '&') {
      if (text[i] != '\0') {
        out.push_back(text[i]);
      }
      ++i;
      continue;
    }

    // Numeric reference: &#NNN; or &#xHHH; (semicolon optional per HTML5).
    if (i + 2 < n && text[i + 1] == '#') {
      size_t p = i + 2;
      bool is_hex = false;
      if (p < n && (text[p] == 'x' || text[p] == 'X')) {
        is_hex = true;
        ++p;
      }
      const size_t digits_start = p;
      uint32_t cp = 0;
      bool overflow = false;
      while (p < n && (p - digits_start) < 16u) {
        const char c = text[p];
        uint32_t digit = 0;
        if (is_hex) {
          if (c >= '0' && c <= '9') {
            digit = static_cast<uint32_t>(c - '0');
          } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint32_t>(10 + (c - 'a'));
          } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<uint32_t>(10 + (c - 'A'));
          } else {
            break;
          }
          if (cp <= 0x10FFFFu) {
            cp = (cp << 4) | digit;
          } else {
            overflow = true;
          }
        } else {
          if (c >= '0' && c <= '9') {
            digit = static_cast<uint32_t>(c - '0');
          } else {
            break;
          }
          if (cp <= 0x10FFFFu) {
            cp = cp * 10u + digit;
          } else {
            overflow = true;
          }
        }
        ++p;
      }
      // Consume additional trailing digits if more than 16 digits were present.
      while (p < n &&
             (is_hex ? (IsAsciiDigit(text[p]) ||
                        (text[p] >= 'a' && text[p] <= 'f') ||
                        (text[p] >= 'A' && text[p] <= 'F'))
                     : IsAsciiDigit(text[p]))) {
        overflow = true;
        ++p;
      }
      if (p > digits_start) {
        if (p < n && text[p] == ';') {
          ++p;
        }
        AppendUtf8Codepoint(overflow ? 0xFFFDu : cp, &out, max_bytes);
        i = p;
        continue;
      }
    }

    // Named reference: &name;
    size_t semi = i + 1;
    while (semi < n && (semi - i) <= 12u && IsAsciiAlnum(text[semi])) {
      ++semi;
    }
    if (semi > i + 1 && semi < n && text[semi] == ';') {
      const std::string_view name = text.substr(i + 1, semi - (i + 1));
      std::string_view repl;
      if (name == "amp" || name == "AMP") {
        repl = "&";
      } else if (name == "lt" || name == "LT") {
        repl = "<";
      } else if (name == "gt" || name == "GT") {
        repl = ">";
      } else if (name == "quot" || name == "QUOT") {
        repl = "\"";
      } else if (name == "apos") {
        repl = "'";
      } else if (name == "nbsp") {
        repl = " ";
      } else if (name == "ndash") {
        repl = "\xE2\x80\x93";
      } else if (name == "hellip") {
        repl = "...";
      } else if (name == "lsquo") {
        repl = "\xE2\x80\x98";
      } else if (name == "rsquo") {
        repl = "\xE2\x80\x99";
      } else if (name == "ldquo") {
        repl = "\xE2\x80\x9C";
      } else if (name == "rdquo") {
        repl = "\xE2\x80\x9D";
      } else if (name == "copy") {
        repl = "\xC2\xA9";
      } else if (name == "reg") {
        repl = "\xC2\xAE";
      } else if (name == "trade") {
        repl = "\xE2\x84\xA2";
      } else if (name == "middot") {
        repl = "\xC2\xB7";
      } else if (name == "bull") {
        repl = "\xE2\x80\xA2";
      } else if (name == "times") {
        repl = "\xC3\x97";
      } else if (name == "divide") {
        repl = "\xC3\xB7";
      }
      if (!repl.empty()) {
        if (out.size() + repl.size() <= max_bytes) {
          out.append(repl);
        }
        i = semi + 1;
        continue;
      }
    }

    out.push_back('&');
    ++i;
  }

  TruncateUtf8InPlace(&out, max_bytes);
  return out;
}

std::string EscapeHtmlText(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 16u);
  for (unsigned char c : text) {
    switch (c) {
      case '&':
        out.append("&amp;");
        break;
      case '<':
        out.append("&lt;");
        break;
      case '>':
        out.append("&gt;");
        break;
      case '"':
        out.append("&quot;");
        break;
      case '\'':
        out.append("&#39;");
        break;
      case '\0':
        break;
      default:
        out.push_back(static_cast<char>(c));
        break;
    }
  }
  return out;
}

std::string SanitizeArticleUrl(std::string_view raw_url, bool strip_tracking) {
  const std::string_view trimmed = TrimAsciiWhitespace(raw_url);
  if (trimmed.empty() || trimmed.size() > kMaxArchiveUrlBytes) {
    return {};
  }

  // Reject any control character, ASCII whitespace, quotes, angle brackets,
  // backslashes, or backticks inside the URL. This prevents scheme smuggling
  // (e.g. java\tscript:), CRLF injection, authority backslash differentials,
  // and HTML/Markdown attribute breakout.
  for (unsigned char c : trimmed) {
    if (c <= 0x20u || c == 0x7Fu || c == '"' || c == '\'' || c == '<' ||
        c == '>' || c == '\\' || c == '`') {
      return {};
    }
  }

  std::string scheme;
  size_t after_scheme = 0;
  if (StartsWithIgnoreCaseAscii(trimmed, "https://")) {
    scheme = "https://";
    after_scheme = 8u;
  } else if (StartsWithIgnoreCaseAscii(trimmed, "http://")) {
    scheme = "http://";
    after_scheme = 7u;
  } else {
    return {};
  }

  const std::string_view rest = trimmed.substr(after_scheme);
  const size_t auth_end = rest.find_first_of("/?#");
  std::string_view authority =
      (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
  const std::string_view suffix =
      (auth_end == std::string_view::npos) ? std::string_view{}
                                           : rest.substr(auth_end);

  // Strip userinfo (user:pass@) if present.
  const size_t at_pos = authority.rfind('@');
  if (at_pos != std::string_view::npos) {
    authority = authority.substr(at_pos + 1);
  }
  if (authority.empty()) {
    return {};
  }

  // Validate host[:port].
  std::string_view host = authority;
  std::string_view port;
  if (authority.front() == '[') {
    const size_t close_bracket = authority.find(']');
    if (close_bracket == std::string_view::npos || close_bracket == 1u) {
      return {};
    }
    host = authority.substr(0, close_bracket + 1);
    if (close_bracket + 1 < authority.size()) {
      if (authority[close_bracket + 1] != ':') {
        return {};
      }
      port = authority.substr(close_bracket + 2);
    }
  } else {
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      host = authority.substr(0, colon);
      port = authority.substr(colon + 1);
    }
  }
  if (host.empty()) {
    return {};
  }
  for (char c : host) {
    if (c == '@' || c == ':') {
      if (authority.front() != '[') {
        return {};
      }
    }
  }
  if (!port.empty()) {
    if (port.size() > 5u) {
      return {};
    }
    for (char c : port) {
      if (!IsAsciiDigit(c)) {
        return {};
      }
    }
  }

  // Lowercase ASCII host while preserving path/query/fragment case.
  std::string out;
  out.reserve(trimmed.size());
  out.append(scheme);
  for (char c : host) {
    out.push_back(ToLowerAscii(c));
  }
  if (!port.empty()) {
    out.push_back(':');
    out.append(port);
  }

  if (suffix.empty()) {
    return out;
  }

  const size_t hash_pos = suffix.find('#');
  const std::string_view before_hash =
      (hash_pos == std::string_view::npos) ? suffix : suffix.substr(0, hash_pos);
  const std::string_view fragment =
      (hash_pos == std::string_view::npos) ? std::string_view{}
                                           : suffix.substr(hash_pos);

  const size_t q_pos = before_hash.find('?');
  const std::string_view path =
      (q_pos == std::string_view::npos) ? before_hash
                                        : before_hash.substr(0, q_pos);
  const std::string_view query =
      (q_pos == std::string_view::npos) ? std::string_view{}
                                        : before_hash.substr(q_pos + 1);

  out.append(path);
  if (q_pos != std::string_view::npos) {
    if (strip_tracking) {
      const std::string clean_q = StripTrackingQuery(query);
      if (!clean_q.empty()) {
        out.push_back('?');
        out.append(clean_q);
      }
    } else if (!query.empty()) {
      out.push_back('?');
      out.append(query);
    }
  }
  out.append(fragment);

  if (out.size() > kMaxArchiveUrlBytes) {
    return {};
  }
  return out;
}

std::string SanitizeArchiveSourceUrl(std::string_view raw_url) {
  return SanitizeArticleUrl(raw_url, /*strip_tracking=*/true);
}

std::string SanitizeInlineImageDataUri(std::string_view raw_uri) {
  const std::string_view trimmed = TrimAsciiWhitespace(raw_uri);
  if (trimmed.empty() || trimmed.size() > kMaxArchiveImgDataUriBytes) {
    return {};
  }

  static constexpr std::array<std::string_view, 5> kSafePrefixes = {
      "data:image/png;base64,",
      "data:image/jpeg;base64,",
      "data:image/jpg;base64,",
      "data:image/webp;base64,",
      "data:image/gif;base64,",
  };

  std::string_view matched_prefix;
  for (std::string_view prefix : kSafePrefixes) {
    if (StartsWithIgnoreCaseAscii(trimmed, prefix)) {
      matched_prefix = prefix;
      break;
    }
  }
  if (matched_prefix.empty()) {
    return {};
  }

  const std::string_view payload = trimmed.substr(matched_prefix.size());
  if (payload.empty()) {
    return {};
  }
  for (char c : payload) {
    const bool ok_b64 = IsAsciiAlnum(c) || c == '+' || c == '/' || c == '=';
    if (!ok_b64) {
      return {};
    }
  }

  std::string out;
  out.reserve(matched_prefix.size() + payload.size());
  out.append(matched_prefix);
  out.append(payload);
  return out;
}

std::string SanitizeArchiveFilename(std::string_view title,
                                    std::string_view extension) {
  // Validate optional extension (e.g. ".md" or ".html").
  std::string clean_ext;
  if (!extension.empty()) {
    std::string_view ext_body = extension;
    if (ext_body.front() == '.') {
      ext_body.remove_prefix(1);
    }
    if (!ext_body.empty() && ext_body.size() <= 16u) {
      bool valid_ext = true;
      for (char c : ext_body) {
        if (!IsAsciiAlnum(c)) {
          valid_ext = false;
          break;
        }
      }
      if (valid_ext) {
        clean_ext.push_back('.');
        clean_ext.append(ToLowerString(ext_body));
      }
    }
  }

  const size_t max_stem =
      (kMaxArchiveFilenameLength > clean_ext.size())
          ? (kMaxArchiveFilenameLength - clean_ext.size())
          : 1u;

  std::string stem;
  stem.reserve(std::min(title.size(), max_stem));
  bool prev_dash = true;

  for (size_t i = 0; i < title.size();) {
    const unsigned char c = static_cast<unsigned char>(title[i]);
    if (c < 0x20u || c == 0x7Fu) {
      ++i;
      continue;
    }
    size_t skip_utf8 = 0;
    if (c >= 0x80u && IsBidiOrInvisibleControlUtf8(title, i, &skip_utf8)) {
      i += skip_utf8;
      continue;
    }
    // Strip path separators, Windows forbidden chars, dots that could form
    // traversal, and noisy punctuation by folding to '-'.
    if (c < 0x80u) {
      const bool safe_ascii =
          IsAsciiAlnum(static_cast<char>(c)) || c == '_';
      if (safe_ascii) {
        stem.push_back(static_cast<char>(c));
        prev_dash = false;
      } else if (c == '.' && !stem.empty() && stem.back() != '.' &&
                 stem.back() != '-') {
        // Allow single internal dot only if not adjacent to another dot.
        stem.push_back('.');
        prev_dash = false;
      } else if (!prev_dash) {
        stem.push_back('-');
        prev_dash = true;
      }
      ++i;
      continue;
    }

    // Copy strictly valid RFC 3629 non-ASCII UTF-8 sequence (rejecting
    // overlong encodings, UTF-16 surrogates U+D800..U+DFFF, and > U+10FFFF).
    size_t seq_len = 0;
    if (c >= 0xC2u && c <= 0xDFu && i + 1 < title.size()) {
      const unsigned char b1 = static_cast<unsigned char>(title[i + 1]);
      if ((b1 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((static_cast<uint32_t>(c) & 0x1Fu) << 6) |
                            (static_cast<uint32_t>(b1) & 0x3Fu);
        if (cp >= 0x80u && cp <= 0x7FFu) {
          seq_len = 2;
        }
      }
    } else if (c >= 0xE0u && c <= 0xEFu && i + 2 < title.size()) {
      const unsigned char b1 = static_cast<unsigned char>(title[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(title[i + 2]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((static_cast<uint32_t>(c) & 0x0Fu) << 12) |
                            ((static_cast<uint32_t>(b1) & 0x3Fu) << 6) |
                            (static_cast<uint32_t>(b2) & 0x3Fu);
        if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
          seq_len = 3;
        }
      }
    } else if (c >= 0xF0u && c <= 0xF4u && i + 3 < title.size()) {
      const unsigned char b1 = static_cast<unsigned char>(title[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(title[i + 2]);
      const unsigned char b3 = static_cast<unsigned char>(title[i + 3]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u &&
          (b3 & 0xC0u) == 0x80u) {
        const uint32_t cp = ((static_cast<uint32_t>(c) & 0x07u) << 18) |
                            ((static_cast<uint32_t>(b1) & 0x3Fu) << 12) |
                            ((static_cast<uint32_t>(b2) & 0x3Fu) << 6) |
                            (static_cast<uint32_t>(b3) & 0x3Fu);
        if (cp >= 0x10000u && cp <= 0x10FFFFu) {
          seq_len = 4;
        }
      }
    }
    if (seq_len == 0) {
      ++i;
      continue;
    }
    stem.append(title.data() + i, seq_len);
    prev_dash = false;
    i += seq_len;
  }

  // Collapse any accidental ".." sequences (e.g. from control chars between dots).
  while (true) {
    const size_t dd = stem.find("..");
    if (dd == std::string::npos) {
      break;
    }
    stem.erase(dd, 1);
  }

  auto trim_edges = [](std::string* s) {
    size_t start = 0;
    while (start < s->size() &&
           ((*s)[start] == '-' || (*s)[start] == '.' || (*s)[start] == ' ')) {
      ++start;
    }
    if (start > 0) {
      s->erase(0, start);
    }
    while (!s->empty() &&
           (s->back() == '-' || s->back() == '.' || s->back() == ' ')) {
      s->pop_back();
    }
  };

  trim_edges(&stem);
  TruncateUtf8InPlace(&stem, max_stem);
  trim_edges(&stem);

  // Strip Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9).
  if (stem.empty() || IsWindowsReservedDeviceName(stem)) {
    stem = "article";
    TruncateUtf8InPlace(&stem, max_stem);
  }

  return stem + clean_ext;
}

std::string SanitizeArticleHtml(std::string_view raw_html,
                                SanitizeStats* stats,
                                size_t max_output_bytes) {
  const size_t cap = std::min(max_output_bytes, kMaxArchiveOutputBytes);
  ParsedArticleAst ast = ParseAndSanitizeToAst(raw_html);
  std::string out;
  bool out_truncated = ast.stats.output_truncated;
  SerializeAstToHtml(ast, cap, &out, &out_truncated);
  ast.stats.output_truncated = out_truncated;
  if (stats != nullptr) {
    *stats = ast.stats;
  }
  return out;
}

ArchiveOutput ArchiveToMarkdown(const ArticlePayload& payload) {
  ArchiveOutput result;

  if (payload.html.size() > kMaxArchiveInputHtmlBytes) {
    result.ok = false;
    result.input_too_large = true;
    result.stats.input_truncated = true;
    return result;
  }

  const std::string title =
      CleanSingleLineText(payload.title, kMaxArchiveTitleBytes);
  const std::string display_title = title.empty() ? "Untitled article" : title;
  const std::string byline =
      CleanSingleLineText(payload.byline, kMaxArchiveBylineBytes);
  const std::string clean_url = SanitizeArchiveSourceUrl(payload.source_url);
  const std::string saved_at =
      IsSafeIsoTimestamp(payload.saved_at_iso8601)
          ? std::string(payload.saved_at_iso8601)
          : std::string{};

  result.clean_source_url = clean_url;
  result.suggested_filename = SanitizeArchiveFilename(display_title, ".md");

  std::string header;
  header.reserve(512u);
  header.append("---\n");
  header.append("title: ");
  header.append(EscapeYamlDoubleQuoted(display_title));
  header.push_back('\n');
  if (!byline.empty()) {
    header.append("byline: ");
    header.append(EscapeYamlDoubleQuoted(byline));
    header.push_back('\n');
  }
  if (!clean_url.empty()) {
    header.append("source: ");
    header.append(EscapeYamlDoubleQuoted(clean_url));
    header.push_back('\n');
  }
  if (!saved_at.empty()) {
    header.append("saved_at: ");
    header.append(EscapeYamlDoubleQuoted(saved_at));
    header.push_back('\n');
  }
  header.append("---\n\n# ");
  header.append(display_title);
  header.append("\n\n");
  if (!byline.empty()) {
    header.append("*By ");
    header.append(byline);
    header.append("*\n\n");
  }
  if (!clean_url.empty()) {
    header.append("Source: [");
    header.append(EscapeMarkdownLinkText(clean_url));
    header.append("](");
    header.append(EscapeMarkdownLinkUrl(clean_url));
    header.append(")\n\n");
  }
  if (!saved_at.empty()) {
    header.append("Saved: ");
    header.append(saved_at);
    header.append("\n\n");
  }
  header.append("---\n\n");

  ParsedArticleAst ast = ParseAndSanitizeToAst(payload.html);
  const size_t body_budget =
      (kMaxArchiveOutputBytes > header.size())
          ? (kMaxArchiveOutputBytes - header.size())
          : 0u;
  MarkdownEmitter emitter(ast, body_budget);
  emitter.Emit(0u);
  std::string body = emitter.Finish();

  result.stats = ast.stats;
  result.stats.output_truncated =
      result.stats.output_truncated || emitter.truncated();
  result.output_truncated = result.stats.output_truncated;

  result.content = std::move(header);
  result.content.append(body);
  if (result.content.size() > kMaxArchiveOutputBytes) {
    TruncateUtf8InPlace(&result.content, kMaxArchiveOutputBytes);
    result.output_truncated = true;
    result.stats.output_truncated = true;
  }
  result.ok = true;
  return result;
}

ArchiveOutput ArchiveToOfflineHtml(const ArticlePayload& payload,
                                   const ReaderPrefs& prefs) {
  ArchiveOutput result;

  if (payload.html.size() > kMaxArchiveInputHtmlBytes) {
    result.ok = false;
    result.input_too_large = true;
    result.stats.input_truncated = true;
    return result;
  }

  const std::string title =
      CleanSingleLineText(payload.title, kMaxArchiveTitleBytes);
  const std::string display_title = title.empty() ? "Untitled article" : title;
  const std::string byline =
      CleanSingleLineText(payload.byline, kMaxArchiveBylineBytes);
  const std::string clean_url = SanitizeArchiveSourceUrl(payload.source_url);
  const std::string saved_at =
      IsSafeIsoTimestamp(payload.saved_at_iso8601)
          ? std::string(payload.saved_at_iso8601)
          : std::string{};

  result.clean_source_url = clean_url;
  result.suggested_filename = SanitizeArchiveFilename(display_title, ".html");

  const std::string reader_css = MakeSafeInlineStyleSheet(
      GenerateReaderStylesheet(prefs) + BuildOfflineArticleExtraCss());

  std::string prefix;
  prefix.reserve(reader_css.size() + 1024u);
  prefix.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
  prefix.append("<meta charset=\"utf-8\">\n");
  prefix.append("<meta http-equiv=\"Content-Security-Policy\" content=\"");
  prefix.append(kOfflineHtmlCspContent);
  prefix.append("\">\n");
  prefix.append(
      "<meta name=\"viewport\" content=\"width=device-width, "
      "initial-scale=1\">\n");
  prefix.append("<meta name=\"referrer\" content=\"no-referrer\">\n");
  prefix.append("<title>");
  prefix.append(EscapeHtmlText(display_title));
  prefix.append("</title>\n<style>\n");
  prefix.append(reader_css);
  prefix.append("\n</style>\n</head>\n<body>\n");
  prefix.append("<main class=\"boring-archive-article\">\n");
  prefix.append("<header class=\"boring-archive-header\">\n<h1>");
  prefix.append(EscapeHtmlText(display_title));
  prefix.append("</h1>\n");

  if (!byline.empty() || !clean_url.empty() || !saved_at.empty()) {
    prefix.append("<div class=\"boring-archive-meta\">");
    bool need_sep = false;
    if (!byline.empty()) {
      prefix.append("<span>By ");
      prefix.append(EscapeHtmlText(byline));
      prefix.append("</span>");
      need_sep = true;
    }
    if (!saved_at.empty()) {
      if (need_sep) {
        prefix.append(" | ");
      }
      prefix.append("<span>Saved ");
      prefix.append(EscapeHtmlText(saved_at));
      prefix.append("</span>");
      need_sep = true;
    }
    if (!clean_url.empty()) {
      if (need_sep) {
        prefix.append(" | ");
      }
      prefix.append("<a href=\"");
      prefix.append(EscapeHtmlText(clean_url));
      prefix.append("\" rel=\"noopener noreferrer\">");
      prefix.append(EscapeHtmlText(clean_url));
      prefix.append("</a>");
    }
    prefix.append("</div>\n");
  }
  prefix.append("</header>\n<article class=\"boring-archive-body\">\n");

  constexpr std::string_view kSuffix =
      "\n</article>\n</main>\n</body>\n</html>\n";

  const size_t overhead = prefix.size() + kSuffix.size();
  const size_t body_budget =
      (kMaxArchiveOutputBytes > overhead) ? (kMaxArchiveOutputBytes - overhead)
                                          : 0u;

  SanitizeStats stats;
  const std::string sanitized_body =
      SanitizeArticleHtml(payload.html, &stats, body_budget);

  result.stats = stats;
  result.output_truncated = stats.output_truncated;

  result.content.reserve(overhead + sanitized_body.size());
  result.content.append(prefix);
  result.content.append(sanitized_body);
  result.content.append(kSuffix);
  result.ok = true;
  return result;
}

}  // namespace boring::reader
