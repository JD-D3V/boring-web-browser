// Copyright 2026 boring. BSD style license.

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/reader/article_archiver.h"
#include "components/boring/reader/reader_prefs.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

std::string ToLowerAsciiStr(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

bool ContainsCaseInsensitive(std::string_view haystack,
                             std::string_view needle_lower) {
  if (needle_lower.empty() || haystack.size() < needle_lower.size()) {
    return false;
  }
  const std::string low = ToLowerAsciiStr(haystack);
  return low.find(needle_lower) != std::string::npos;
}

void AssertSafeSanitizedBody(std::string_view body) {
  if (body.size() > boring::reader::kMaxArchiveOutputBytes) {
    std::abort();
  }
  if (body.find('\0') != std::string_view::npos) {
    std::abort();
  }

  // Strictly forbidden raw element tags must NEVER appear in sanitized HTML.
  static constexpr std::string_view kForbiddenTags[] = {
      "<script", "<style", "<iframe", "<object", "<embed",  "<svg",
      "<math",   "<form",  "<meta",   "<link",   "<base",   "<input",
      "<textarea", "<select", "<button", "<template", "<noscript",
  };
  const std::string lower = ToLowerAsciiStr(body);
  for (std::string_view tag : kForbiddenTags) {
    if (lower.find(tag) != std::string::npos) {
      std::abort();
    }
  }

  // Scan every emitted HTML tag to ensure ZERO event handlers, style, srcdoc,
  // or dangerous href/src schemes ever slip through.
  size_t pos = 0;
  while (pos < lower.size()) {
    const size_t lt = lower.find('<', pos);
    if (lt == std::string::npos) {
      break;
    }
    const size_t gt = lower.find('>', lt + 1);
    if (gt == std::string::npos) {
      std::abort();
    }
    const std::string_view tag_slice(lower.data() + lt, gt - lt + 1);
    if (tag_slice.find(" on") != std::string_view::npos ||
        tag_slice.find(" style=") != std::string_view::npos ||
        tag_slice.find(" srcdoc=") != std::string_view::npos ||
        tag_slice.find("href=\"javascript:") != std::string_view::npos ||
        tag_slice.find("href=\"vbscript:") != std::string_view::npos ||
        tag_slice.find("href=\"data:") != std::string_view::npos ||
        tag_slice.find("href=\"file:") != std::string_view::npos ||
        tag_slice.find("src=\"data:image/svg") != std::string_view::npos) {
      std::abort();
    }
    pos = gt + 1;
  }
}

bool IsValidUtf8Rfc3629(std::string_view s) {
  for (size_t i = 0; i < s.size();) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80u) {
      ++i;
      continue;
    }
    if (c >= 0xC2u && c <= 0xDFu && i + 1 < s.size()) {
      const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
      if ((b1 & 0xC0u) != 0x80u) return false;
      i += 2;
    } else if (c >= 0xE0u && c <= 0xEFu && i + 2 < s.size()) {
      const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
      const uint32_t cp = ((static_cast<uint32_t>(c) & 0x0Fu) << 12) |
                          ((static_cast<uint32_t>(b1) & 0x3Fu) << 6) |
                          (static_cast<uint32_t>(b2) & 0x3Fu);
      if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) return false;
      i += 3;
    } else if (c >= 0xF0u && c <= 0xF4u && i + 3 < s.size()) {
      const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
      const unsigned char b3 = static_cast<unsigned char>(s[i + 3]);
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u ||
          (b3 & 0xC0u) != 0x80u) {
        return false;
      }
      const uint32_t cp = ((static_cast<uint32_t>(c) & 0x07u) << 18) |
                          ((static_cast<uint32_t>(b1) & 0x3Fu) << 12) |
                          ((static_cast<uint32_t>(b2) & 0x3Fu) << 6) |
                          (static_cast<uint32_t>(b3) & 0x3Fu);
      if (cp < 0x10000u || cp > 0x10FFFFu) return false;
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

void AssertSafeFilename(std::string_view name) {
  if (name.empty() || name.size() > boring::reader::kMaxArchiveFilenameLength) {
    std::abort();
  }
  if (!IsValidUtf8Rfc3629(name)) {
    std::abort();
  }
  if (name.find("..") != std::string_view::npos) {
    std::abort();
  }
  for (unsigned char c : name) {
    if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\' || c == ':' ||
        c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
      std::abort();
    }
  }
  const size_t dot = name.find('.');
  const std::string stem_low =
      ToLowerAsciiStr(dot == std::string_view::npos ? name : name.substr(0, dot));
  static constexpr std::string_view kReserved[] = {
      "con",  "prn",  "aux",  "nul",  "com1", "com2", "com3", "com4",
      "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3",
      "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
  };
  for (std::string_view r : kReserved) {
    if (stem_low == r) {
      std::abort();
    }
  }
}

void AssertSafeOfflineHtml(const boring::reader::ArchiveOutput& out) {
  if (!out.ok) {
    return;
  }
  if (out.content.size() > boring::reader::kMaxArchiveOutputBytes) {
    std::abort();
  }
  if (out.content.find('\0') != std::string::npos) {
    std::abort();
  }
  const std::string expected_csp =
      std::string("<meta http-equiv=\"Content-Security-Policy\" content=\"") +
      std::string(boring::reader::kOfflineHtmlCspContent) + "\">";
  if (out.content.find(expected_csp) == std::string::npos) {
    std::abort();
  }
  // Extract the <article class="boring-archive-body"> slice and validate.
  constexpr std::string_view kBodyStart =
      "<article class=\"boring-archive-body\">\n";
  constexpr std::string_view kBodyEnd = "\n</article>";
  const size_t s = out.content.find(kBodyStart);
  const size_t e = out.content.rfind(kBodyEnd);
  if (s == std::string::npos || e == std::string::npos || e < s + kBodyStart.size()) {
    std::abort();
  }
  AssertSafeSanitizedBody(
      std::string_view(out.content)
          .substr(s + kBodyStart.size(), e - (s + kBodyStart.size())));
  AssertSafeFilename(out.suggested_filename);
}

void AssertSafeMarkdown(const boring::reader::ArchiveOutput& out) {
  if (!out.ok) {
    return;
  }
  if (out.content.size() > boring::reader::kMaxArchiveOutputBytes) {
    std::abort();
  }
  if (out.content.find('\0') != std::string::npos) {
    std::abort();
  }
  AssertSafeFilename(out.suggested_filename);
  if (!out.clean_source_url.empty()) {
    const std::string low = ToLowerAsciiStr(out.clean_source_url);
    if (!low.starts_with("http://") && !low.starts_with("https://")) {
      std::abort();
    }
  }
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

std::vector<uint8_t> BuildDeepNestSeed(size_t depth) {
  std::string html;
  html.reserve(depth * 12u + 64u);
  for (size_t i = 0; i < depth; ++i) {
    html += "<div>";
  }
  html += "<p><a href=\"https://deep.example.invalid/ok\">Leaf</a></p>";
  for (size_t i = 0; i < depth; ++i) {
    html += "</div>";
  }
  return boring::fuzz::BytesFromString(html);
}

#endif  // !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  // 1. Direct HTML allowlist sanitizer check.
  boring::reader::SanitizeStats stats;
  const std::string clean_html =
      boring::reader::SanitizeArticleHtml(input, &stats);
  AssertSafeSanitizedBody(clean_html);

  // 2. Entity decoder & URL/data-URI validators.
  const std::string_view small = input.substr(0, std::min<size_t>(size, 2048u));
  const std::string decoded =
      boring::reader::DecodeHtmlEntitiesOnce(small, 1024u);
  if (decoded.size() > 1024u || decoded.find('\0') != std::string::npos) {
    std::abort();
  }
  const std::string clean_url = boring::reader::SanitizeArchiveSourceUrl(small);
  if (!clean_url.empty()) {
    if (clean_url.size() > boring::reader::kMaxArchiveUrlBytes ||
        ContainsCaseInsensitive(clean_url, "javascript:") ||
        ContainsCaseInsensitive(clean_url, "vbscript:") ||
        ContainsCaseInsensitive(clean_url, "data:")) {
      std::abort();
    }
  }
  const std::string clean_img =
      boring::reader::SanitizeInlineImageDataUri(small);
  if (!clean_img.empty() && ContainsCaseInsensitive(clean_img, "svg")) {
    std::abort();
  }

  // 3. Filename sanitizer invariants (with and without extensions).
  AssertSafeFilename(boring::reader::SanitizeArchiveFilename(small, ".md"));
  AssertSafeFilename(boring::reader::SanitizeArchiveFilename(small, ".html"));

  // 4. Full Markdown and CSP-sandboxed offline HTML archivers.
  boring::reader::ArticlePayload payload;
  payload.title.assign(small.substr(0, std::min<size_t>(small.size(), 180u)));
  payload.byline.assign(small.substr(0, std::min<size_t>(small.size(), 90u)));
  payload.source_url.assign(small);
  payload.saved_at_iso8601 = "2026-12-23T23:45:00Z";
  payload.html.assign(input.substr(0, std::min<size_t>(size, 16384u)));

  AssertSafeMarkdown(boring::reader::ArchiveToMarkdown(payload));
  AssertSafeOfflineHtml(boring::reader::ArchiveToOfflineHtml(payload));

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Normal rich article seed.
  seeds.push_back(boring::fuzz::BytesFromString(
      "<h1>Article Title</h1>"
      "<p>Intro with <a href=\"https://docs.example.invalid/a?x=1&amp;y=2\">"
      "link</a>, <strong>bold</strong>, and <em>italic</em>.</p>"
      "<blockquote><p>Quoted line.</p></blockquote>"
      "<pre><code class=\"language-cpp\">int main() { return 0; }</code></pre>"
      "<ul><li>One</li><li>Two</li></ul>"
      "<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>"));

  // Entity-encoded, semicolon-less, control-char, and mXSS attack payloads.
  seeds.push_back(boring::fuzz::BytesFromString(
      "<script>alert(1)</script>"
      "<style>body{background:url(https://evil.example.invalid/x)}</style>"
      "<iframe srcdoc=\"<script>alert(2)</script>\"></iframe>"
      "<svg onload=\"alert(3)\"><script>alert(4)</script></svg>"
      "<math><mtext><style><img src=x onerror=alert(5)></style></mtext></math>"
      "<form action=\"https://evil.example.invalid\"><input value=\"pw\"></form>"
      "<meta http-equiv=\"refresh\" content=\"0;url=javascript:alert(6)\">"
      "<link rel=\"stylesheet\" href=\"https://evil.example.invalid/a.css\">"
      "<base href=\"https://evil.example.invalid/\">"
      "<object data=\"javascript:alert(7)\"></object>"
      "<embed src=\"data:text/html,<script>alert(8)</script>\">"
      "<a href=\"j&#x61;vascript:alert(9)\">Hex JS</a>"
      "<a href=\"&#0000106&#0000097vascript:alert(10)\">NoSemi JS</a>"
      "<a href=\"java&#x09;script:alert(11)\">Tab JS</a>"
      "<a href=\"vbscript:msgbox(12)\">VBS</a>"
      "<a href=\"data:text/html;base64,PHNjcmlwdD4=\">Data</a>"
      "<a href=\"file:///C:/Windows/win.ini\">File</a>"
      "<img src=\"data:image/svg+xml;base64,PHN2Zy8+\" onerror=\"alert(13)\">"
      "<div style=\"color:red\" onclick=\"alert(14)\" onmouseover=alert(15)>Safe</div>"
      "<scr<script>ipt>alert(16)</script>"));

  // Windows reserved filenames, traversal strings, and malformed UTF-8.
  seeds.push_back(boring::fuzz::BytesFromString("CON"));
  seeds.push_back(boring::fuzz::BytesFromString("lpt9.backup"));
  seeds.push_back(boring::fuzz::BytesFromString("..\\..\\..\\NUL\x01\x02"));
  seeds.push_back(std::vector<uint8_t>{0xC0u, 0xAFu, 0xE0u, 0x80u, 0xAFu,
                                       0xEDu, 0xA0u, 0x80u, 0xF4u, 0x90u,
                                       0x80u, 0x80u});

  // Deep nesting + empty anchor/formatting tags.
  seeds.push_back(BuildDeepNestSeed(128u));
  seeds.push_back(boring::fuzz::BytesFromString(
      "<blockquote><blockquote><p>pad</p><a href=\"https://a.example.invalid\">"
      "</a><strong></strong><em></em><del></del></blockquote></blockquote>"));

  // Unterminated tags, comments, scripts, and entities.
  seeds.push_back(boring::fuzz::BytesFromString(
      "<!-- unterminated <script>alert(1)</script>"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "<script>var s = '<p>fake</p>'; // unterminated"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "<p>&amp;lt;script&amp;gt;&#99999999999999;&#0;&#xD800;&unterm"));

  // Explicit > 2 MiB input guard check.
  {
    boring::reader::ArticlePayload huge;
    huge.title = "Oversized";
    huge.source_url = "https://huge.example.invalid/post";
    huge.html.assign(boring::reader::kMaxArchiveInputHtmlBytes + 32u, 'A');
    const auto md = boring::reader::ArchiveToMarkdown(huge);
    const auto html = boring::reader::ArchiveToOfflineHtml(huge);
    if (md.ok || !md.input_too_large || html.ok || !html.input_too_large) {
      std::abort();
    }
  }

  return boring::fuzz::RunStandaloneFuzzer("fuzz_article_archiver", seeds, argc,
                                           argv, 1000, 0x23a7c10eULL);
}
#endif
