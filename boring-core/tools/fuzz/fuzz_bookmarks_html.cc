// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "components/boring/importer/bookmarks_html_importer.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

void ValidateParseInvariants(const boring::BookmarksHtmlParseResult& result) {
  if (result.bookmarks.size() > boring::kMaxImportedBookmarks) {
    std::abort();
  }
  std::unordered_set<std::string> seen;
  seen.reserve(result.bookmarks.size());
  size_t reading_list_counted = 0u;

  for (const boring::ImportedBookmark& bm : result.bookmarks) {
    if (bm.url.empty() || bm.url.size() > boring::kMaxBookmarkUrlLength) {
      std::abort();
    }
    if (!boring::IsAllowedBookmarkUrl(bm.url)) {
      std::abort();
    }
    if (bm.url.find('\0') != std::string::npos) {
      std::abort();
    }
    if (bm.title.empty() || bm.title.size() > boring::kMaxBookmarkTitleLength) {
      std::abort();
    }
    if (bm.title.find('\0') != std::string::npos) {
      std::abort();
    }
    if (bm.folder_path.size() > boring::kMaxBookmarkFolderDepth) {
      std::abort();
    }
    std::string key;
    for (const std::string& folder : bm.folder_path) {
      if (folder.empty() ||
          folder.size() > boring::kMaxBookmarkFolderNameLength) {
        std::abort();
      }
      if (folder.find('\0') != std::string::npos) {
        std::abort();
      }
      key.append(folder);
      key.push_back('\0');
    }
    key.push_back('\x01');
    key.append(bm.url);
    if (!seen.insert(std::move(key)).second) {
      std::abort();
    }
    if (bm.is_reading_list) {
      ++reading_list_counted;
    }
  }
  if (reading_list_counted != result.reading_list_count) {
    std::abort();
  }
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

std::vector<uint8_t> BuildDeepDlBombSeed(size_t depth) {
  std::string html = "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<DL><p>\n";
  for (size_t i = 0; i < depth; ++i) {
    html += "<DT><H3>Level " + std::to_string(i) + "</H3>\n<DL><p>\n";
  }
  html += "<DT><A HREF=\"https://deep.example.invalid/leaf\">Deep Leaf</A>\n";
  for (size_t i = 0; i < depth; ++i) {
    html += "</DL><p>\n";
  }
  html += "</DL><p>\n";
  return boring::fuzz::BytesFromString(html);
}

#endif  // !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  // 1. Exercise full Netscape bookmarks.html parser on raw fuzzer bytes.
  ValidateParseInvariants(boring::ParseBookmarksHtml(input));

  // 2. Exercise bounded HTML entity decoder directly.
  const size_t entity_slice = size < 4096u ? size : 4096u;
  const std::string decoded =
      boring::DecodeHtmlEntities(input.substr(0u, entity_slice), 1024u);
  if (decoded.size() > 1024u || decoded.find('\0') != std::string::npos) {
    std::abort();
  }

  // 3. Exercise URL normalizer & scheme validator directly.
  const std::string normalized =
      boring::NormalizeBookmarkUrl(input.substr(0u, entity_slice));
  if (!normalized.empty()) {
    if (normalized.size() > boring::kMaxBookmarkUrlLength ||
        !boring::IsAllowedBookmarkUrl(normalized)) {
      std::abort();
    }
  }

  // 4. Wrap mutated input inside a Netscape bookmark template so mutations
  // exercise nested folder stacks, attributes, and entity edge cases deeply.
  if (size > 0u && size <= 8192u) {
    std::string wrapped;
    wrapped.reserve(size + 128u);
    wrapped += "<DL><p><DT><H3>";
    wrapped.append(input.substr(0u, size < 64u ? size : 64u));
    wrapped += "</H3><DL><p><DT><A HREF=\"";
    wrapped.append(input);
    wrapped += "\">";
    wrapped.append(input.substr(0u, size < 128u ? size : 128u));
    wrapped += "</A></DL></DL>";
    ValidateParseInvariants(boring::ParseBookmarksHtml(wrapped));
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Firefox / Chrome / Edge nested export with entities and attributes.
  seeds.push_back(boring::fuzz::BytesFromString(
      "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n"
      "<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n"
      "<H1>Bookmarks</H1>\n"
      "<DL><p>\n"
      "  <DT><H3 PERSONAL_TOOLBAR_FOLDER=\"true\">Bookmarks Bar</H3>\n"
      "  <DL><p>\n"
      "    <DT><A HREF=\"https://docs.example.invalid/a?x=1&amp;y=2\" "
      "ADD_DATE=\"1700000001\">Docs &amp; Guides &#39;26</A>\n"
      "    <DT><A HREF=\"http://intranet.example.invalid:8080/home\">Home</A>\n"
      "  </DL><p>\n"
      "</DL><p>\n"));

  // Safari Reading List export (no outer <DL>).
  seeds.push_back(boring::fuzz::BytesFromString(
      "<!DOCTYPE NETSCAPE-Bookmark-file-1><HTML><H1>Bookmarks</H1>\n"
      "<DT><H3 FOLDED>com.apple.ReadingList</H3>\n"
      "<DL><p><DT><A HREF=\"https://read.example.invalid/post\">Story</A>"
      "</DL><p></HTML>"));

  // XSS / local-file / dangerous scheme lures (all must be rejected).
  seeds.push_back(boring::fuzz::BytesFromString(
      "<DL><p>\n"
      "<DT><A HREF=\"javascript:alert(1)\">JS</A>\n"
      "<DT><A HREF=\"&#x6a;avascript:alert(2)\">Encoded JS</A>\n"
      "<DT><A HREF=\"java&#x09;script:alert(3)\">Tab JS</A>\n"
      "<DT><A HREF=\"data:text/html,<script>alert(1)</script>\">Data</A>\n"
      "<DT><A HREF=\"file:///C:/Windows/win.ini\">Local File</A>\n"
      "<DT><A HREF=\"vbscript:msgbox(1)\">VBS</A>\n"
      "<DT><A HREF=\"blob:https://example.invalid/uuid\">Blob</A>\n"
      "<DT><A HREF=\"chrome://settings\">Chrome</A>\n"
      "</DL><p>\n"));

  // Deeply nested <DL> bomb well past kMaxBookmarkFolderDepth (32).
  seeds.push_back(BuildDeepDlBombSeed(96u));

  // Unterminated quotes, comments, entities, and oversized numeric refs.
  seeds.push_back(boring::fuzz::BytesFromString(
      "<!-- unterminated comment <A HREF=\"https://a.example.invalid\">x</A>"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "<DL><DT><H3>&amp;&lt;&#99999999999999999999;&#0;&#xD800;&unterm</H3>"
      "<DL><DT><A HREF=\"https://ok.example.invalid/q?a=&amp;b=&#x2F;\">"
      "Title &quot;unterm"));

  // Oversize (> 8 MiB) input guard check before mutating loop.
  {
    std::string huge(boring::kMaxBookmarksHtmlBytes + 64u, 'A');
    const boring::BookmarksHtmlParseResult huge_res =
        boring::ParseBookmarksHtml(huge);
    if (!huge_res.input_too_large || !huge_res.bookmarks.empty()) {
      std::abort();
    }
  }

  return boring::fuzz::RunStandaloneFuzzer("fuzz_bookmarks_html", seeds, argc,
                                           argv, 2500, 0x21f0b00cULL);
}
#endif
