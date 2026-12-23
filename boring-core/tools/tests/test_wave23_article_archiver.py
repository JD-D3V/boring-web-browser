#!/usr/bin/env python3
r"""Wave 23G tests for Offline Clean Article Archiver & Web Clipper.

Verifies:
  1. Pure C++20 `article_archiver.{h,cc}` compiled and executed directly:
     - Clean Markdown (.md) generation: YAML frontmatter, stripped source URL
       (tracking params + userinfo removed), headings h1..h6, paragraphs,
       blockquotes, nested lists, tables, fenced code blocks, safe http(s) links
     - Strict link scheme allowlist: rejects javascript:, vbscript:, data:,
       file:, entity-encoded (j&#x61;vascript:, semicolon-less &#106&#97;),
       and control-char (java&#x09;script:) bypasses
     - CSP-sandboxed single-file offline HTML (.html): exact CSP meta tag
       `default-src 'none'; style-src 'unsafe-inline'; img-src data:;`,
       clean local Reader Mode stylesheet, zero external fetches, allowlist
       HTML sanitizer stripping <script>, <style>, <iframe>, <object>, <embed>,
       <svg>, <math>, <form>, <meta>, <link>, <base>, on*, style=, srcdoc,
       and data:image/svg+xml while permitting safe raster base64 data URIs
     - Safe filename generator: Windows reserved names (CON/PRN/AUX/NUL/
       COM1..9/LPT1..9), path separators, traversal (..), control chars,
       bidi overrides, and <= 120 byte UTF-8-safe length cap
     - Hard bounds: > 2 MiB input rejected, nesting depth > 64 clamped,
       output capped <= 4 MiB, ZERO std::regex in article_archiver.{h,cc}
  2. Node.js test suite (`node --test boring-core/components/boring/reader/test_article_extract.js`)
     plus verification that `kArticleExtractScript` executes cleanly in Node.
  3. `fuzz_article_archiver.cc` standalone (`/W3 /WX`, >= 500 iters) AND
     libFuzzer (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  4. `boring_reader_button.{h,cc}` wiring & privacy contracts:
     - All existing Reader Mode features preserved (OnPressed, kReaderAnchorScript,
       ReaderScrollKeeper::Remember, DistillCurrentPageAndViewIfSuccessful)
     - Dropdown/context menu actions: Save Markdown (.md), Save offline HTML
       (.html), Copy clean Markdown
     - HTTP(S)-only isolated-world extraction, off-UI-thread MayBlock ThreadPool
       atomic file write, and ScopedClipboardWriter with DataTransferEndpoint +
       MarkAsOffTheRecord() when profile->IsOffTheRecord()
     - Zero em dashes, zero banned words, zero cloud calls
  5. `gn format --dry-run` on `reader/BUILD.gn`, pure C++20 `source_set("article_archiver")`
     with zero Chromium deps, and read-only Chromium 159 `clang-cl /Zs /WX` on
     both `article_archiver.cc` and `boring_reader_button.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave23_article_archiver.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
READER_DIR = CORE / "components" / "boring" / "reader"
TOOLBAR_DIR = CORE / "chromium_src" / "chrome" / "browser" / "ui" / "views" / "toolbar"
FUZZ_DIR = TOOLS / "fuzz"

ARCHIVER_H = READER_DIR / "article_archiver.h"
ARCHIVER_CC = READER_DIR / "article_archiver.cc"
PREFS_CC = READER_DIR / "reader_prefs.cc"
EXTRACT_JS = READER_DIR / "article_extract.js"
TEST_EXTRACT_JS = READER_DIR / "test_article_extract.js"
READER_GN = READER_DIR / "BUILD.gn"
BUTTON_H = TOOLBAR_DIR / "boring_reader_button.h"
BUTTON_CC = TOOLBAR_DIR / "boring_reader_button.cc"
FUZZ_CC = FUZZ_DIR / "fuzz_article_archiver.cc"

CHROMIUM_159_SRC = Path(r"E:\ung-159-112\build\src")
CHROMIUM_159_OUT = CHROMIUM_159_SRC / "out" / "Default"
CHROMIUM_159_FALLBACK_GEN = Path(r"E:\ung-159-58\build\src\out\Default\gen")
CHROMIUM_159_CLANG_CL = (
    CHROMIUM_159_SRC
    / "third_party"
    / "llvm-build"
    / "Release+Asserts"
    / "bin"
    / "clang-cl.exe"
)

if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import _probe_cache  # noqa: E402
import check_compile  # noqa: E402


def temp_root() -> str | None:
    return r"E:\tmp" if os.path.isdir(r"E:\tmp") else None


def find_clang_cl() -> Path | None:
    if CHROMIUM_159_CLANG_CL.is_file():
        return CHROMIUM_159_CLANG_CL
    found = shutil.which("clang-cl")
    return Path(found) if found else None


def find_gn() -> Path | None:
    candidates = [
        CHROMIUM_159_OUT / "gn.exe",
        Path(r"E:\ung-159-112\boring-bump\gnbin\gn.exe"),
        Path(r"E:\ung-159-58\build\src\out\Default\gn.exe"),
        Path(r"E:\ung-159-58\boring-bump\gnbin\gn.exe"),
        CHROMIUM_159_SRC / "buildtools" / "win" / "gn.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    found = shutil.which("gn")
    return Path(found) if found else None


PROBE_SOURCE = r"""
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

#include "components/boring/reader/article_archiver.h"
#include "components/boring/reader/reader_prefs.h"

namespace {

std::string JsonEscape(std::string_view s) {
  std::string out;
  out.push_back('"');
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20u) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string ReadWholeFile(const std::string& path) {
  std::ifstream in(std::filesystem::u8path(path), std::ios::binary);
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

void PrintArchiveJson(const boring::reader::ArchiveOutput& r, bool include_content) {
  std::cout << "{"
            << "\"ok\":" << (r.ok ? "true" : "false") << ","
            << "\"inputTooLarge\":" << (r.input_too_large ? "true" : "false") << ","
            << "\"outputTruncated\":" << (r.output_truncated ? "true" : "false") << ","
            << "\"suggestedFilename\":" << JsonEscape(r.suggested_filename) << ","
            << "\"cleanSourceUrl\":" << JsonEscape(r.clean_source_url) << ","
            << "\"contentBytes\":" << r.content.size() << ","
            << "\"strippedTags\":" << r.stats.stripped_tags << ","
            << "\"strippedAttributes\":" << r.stats.stripped_attributes << ","
            << "\"rejectedUrls\":" << r.stats.rejected_urls << ","
            << "\"clampedDepthTags\":" << r.stats.clamped_depth_tags;
  if (include_content) {
    std::cout << ",\"content\":" << JsonEscape(r.content);
  }
  std::cout << "}\n";
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    return 2;
  }
  const std::string_view cmd = argv[1];

  if (cmd == "sanitize_html" && argc == 3) {
    boring::reader::SanitizeStats stats;
    const std::string html = ReadWholeFile(argv[2]);
    const std::string clean = boring::reader::SanitizeArticleHtml(html, &stats);
    std::cout << "{"
              << "\"clean\":" << JsonEscape(clean) << ","
              << "\"strippedTags\":" << stats.stripped_tags << ","
              << "\"strippedAttributes\":" << stats.stripped_attributes << ","
              << "\"rejectedUrls\":" << stats.rejected_urls << ","
              << "\"clampedDepthTags\":" << stats.clamped_depth_tags << "}\n";
    return 0;
  }

  if (cmd == "archive_md" && argc == 7) {
    boring::reader::ArticlePayload p;
    p.title = argv[2];
    p.byline = argv[3];
    p.source_url = argv[4];
    p.saved_at_iso8601 = argv[5];
    p.html = ReadWholeFile(argv[6]);
    PrintArchiveJson(boring::reader::ArchiveToMarkdown(p), true);
    return 0;
  }

  if (cmd == "archive_html" && argc == 7) {
    boring::reader::ArticlePayload p;
    p.title = argv[2];
    p.byline = argv[3];
    p.source_url = argv[4];
    p.saved_at_iso8601 = argv[5];
    p.html = ReadWholeFile(argv[6]);
    PrintArchiveJson(boring::reader::ArchiveToOfflineHtml(p), true);
    return 0;
  }

  if (cmd == "filename" && argc == 4) {
    std::cout << JsonEscape(boring::reader::SanitizeArchiveFilename(argv[2], argv[3]))
              << "\n";
    return 0;
  }

  if (cmd == "filename_hex" && argc == 4) {
    std::string raw;
    const std::string_view hex = argv[2];
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
      auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return 0;
      };
      raw.push_back(static_cast<char>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    std::cout << JsonEscape(boring::reader::SanitizeArchiveFilename(raw, argv[3]))
              << "\n";
    return 0;
  }

  if (cmd == "source_url" && argc == 3) {
    std::cout << JsonEscape(boring::reader::SanitizeArchiveSourceUrl(argv[2]))
              << "\n";
    return 0;
  }

  if (cmd == "img_uri" && argc == 3) {
    std::cout << JsonEscape(boring::reader::SanitizeInlineImageDataUri(argv[2]))
              << "\n";
    return 0;
  }

  if (cmd == "test_bounds") {
    // 1. > 2 MiB input rejected
    boring::reader::ArticlePayload huge;
    huge.title = "Oversized";
    huge.source_url = "https://huge.example.invalid/a";
    huge.html.assign(boring::reader::kMaxArchiveInputHtmlBytes + 128u, 'X');
    const auto md_huge = boring::reader::ArchiveToMarkdown(huge);
    const auto html_huge = boring::reader::ArchiveToOfflineHtml(huge);

    // 2. Nesting depth > 64 clamped safely
    std::string deep;
    for (int i = 0; i < 120; ++i) deep += "<div>";
    deep += "<p>Deep Leaf</p>";
    for (int i = 0; i < 120; ++i) deep += "</div>";
    boring::reader::SanitizeStats deep_stats;
    const std::string deep_clean =
        boring::reader::SanitizeArticleHtml(deep, &deep_stats);

    // 3. Output cap enforcement (small custom cap verifies balanced closing tags)
    std::string big_p = "<p>";
    big_p.append(50000u, 'A');
    big_p += "</p>";
    boring::reader::SanitizeStats cap_stats;
    const std::string capped =
        boring::reader::SanitizeArticleHtml(big_p, &cap_stats, 256u);

    // 4. Exact body_budget exhaustion right before empty <a>/<strong>/<em>/<del>
    // (regression for MarkdownEmitter out-of-range substr on truncation).
    boring::reader::ArticlePayload budget_base;
    budget_base.title = "Budget Exhaustion";
    budget_base.source_url = "https://budget.example.invalid/post";
    budget_base.saved_at_iso8601 = "2026-12-23T23:45:00Z";
    const size_t header_bytes =
        boring::reader::ArchiveToMarkdown(budget_base).content.size();
    const size_t exact_budget =
        boring::reader::kMaxArchiveOutputBytes - header_bytes;
    // Measure exact bytes emitted by 40000 <br> inside 50 nested <blockquote>.
    std::string bprefix;
    bprefix.reserve(200000u);
    for (int i = 0; i < 50; ++i) bprefix += "<blockquote>";
    for (int i = 0; i < 40000; ++i) bprefix += "<br>";
    budget_base.html = bprefix;
    for (int i = 0; i < 50; ++i) budget_base.html += "</blockquote>";
    const size_t prefix_emitted =
        boring::reader::ArchiveToMarkdown(budget_base).content.size() -
        header_bytes;
    bool all_budget_ok = true;
    bool any_budget_trunc = false;
    size_t max_budget_bytes = 0;
    for (int delta = -2; delta <= 2; ++delta) {
      boring::reader::ArticlePayload p = budget_base;
      const size_t rem =
          exact_budget > prefix_emitted ? (exact_budget - prefix_emitted) : 0u;
      const size_t pad_len =
          static_cast<size_t>(static_cast<long long>(rem) + delta > 0
                                  ? static_cast<long long>(rem) + delta
                                  : 0);
      p.html = bprefix;
      if (pad_len > 0u) {
        p.html.append(pad_len, 'x');
      }
      p.html += "<a href=\"https://crash.example.invalid\"></a>";
      p.html += "<strong></strong><em></em><del></del>";
      for (int i = 0; i < 50; ++i) p.html += "</blockquote>";
      const auto res = boring::reader::ArchiveToMarkdown(p);
      all_budget_ok = all_budget_ok && res.ok;
      any_budget_trunc = any_budget_trunc || res.output_truncated;
      if (res.content.size() > max_budget_bytes) {
        max_budget_bytes = res.content.size();
      }
    }

    std::cout << "{"
              << "\"mdHugeOk\":" << (md_huge.ok ? "true" : "false") << ","
              << "\"mdHugeTooLarge\":" << (md_huge.input_too_large ? "true" : "false") << ","
              << "\"htmlHugeOk\":" << (html_huge.ok ? "true" : "false") << ","
              << "\"htmlHugeTooLarge\":" << (html_huge.input_too_large ? "true" : "false") << ","
              << "\"deepClamped\":" << deep_stats.clamped_depth_tags << ","
              << "\"deepHasLeaf\":" << (deep_clean.find("Deep Leaf") != std::string::npos ? "true" : "false") << ","
              << "\"cappedBytes\":" << capped.size() << ","
              << "\"cappedTruncated\":" << (cap_stats.output_truncated ? "true" : "false") << ","
              << "\"cappedEndsWithCloseP\":" << (capped.ends_with("</p>") ? "true" : "false") << ","
              << "\"mdBudgetOk\":" << (all_budget_ok ? "true" : "false") << ","
              << "\"mdBudgetTruncated\":" << (any_budget_trunc ? "true" : "false") << ","
              << "\"mdBudgetBytes\":" << max_budget_bytes
              << "}\n";
    return 0;
  }

  if (cmd == "print_extract_script") {
    std::cout << boring::reader::kArticleExtractScript;
    return 0;
  }

  return 2;
}
"""


class ArticleArchiverContractTest(unittest.TestCase):
    def test_no_em_dashes_no_std_regex_no_cloud_calls(self) -> None:
        files = (
            ARCHIVER_H,
            ARCHIVER_CC,
            EXTRACT_JS,
            TEST_EXTRACT_JS,
            READER_GN,
            BUTTON_H,
            BUTTON_CC,
            FUZZ_CC,
        )
        for path in files:
            self.assertTrue(path.is_file(), f"Missing file: {path}")
            raw = path.read_bytes()
            self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}")
            text = raw.decode("utf-8")
            self.assertNotIn("\u2014", text, path.name)
            self.assertNotIn("&mdash;", text.lower(), path.name)
            self.assertNotIn("&#8212;", text, path.name)
            self.assertNotIn("&#x2014;", text.lower(), path.name)
            self.assertNotRegex(text, r"\bsenior\b", path.name)

        # Pure C++20 archiver MUST NOT use std::regex or Chromium headers.
        for path in (ARCHIVER_H, ARCHIVER_CC):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("<regex>", text, path.name)
            self.assertNotIn("std::regex", text, path.name)
            self.assertNotIn('#include "base/', text, path.name)
            self.assertNotIn('#include "content/', text, path.name)
            self.assertNotIn('#include "chrome/', text, path.name)
            self.assertNotIn('#include "net/', text, path.name)

        # Zero network/cloud calls in JS extractor.
        js_text = EXTRACT_JS.read_text(encoding="utf-8")
        for forbidden in (
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "navigator.sendBeacon",
        ):
            self.assertNotIn(forbidden, js_text)

    def test_reader_button_wiring_and_otr_clipboard_guard(self) -> None:
        h_text = BUTTON_H.read_text(encoding="utf-8")
        cc_text = BUTTON_CC.read_text(encoding="utf-8")

        # Existing Reader Mode wiring 100% preserved.
        for token in (
            "DistillCurrentPageAndViewIfSuccessful",
            "boring::kReaderAnchorScript",
            "boring::ReaderScrollKeeper::Remember",
            "web_distiller::GetLatestResult",
            "ISOLATED_WORLD_ID_CHROME_INTERNAL",
        ):
            self.assertIn(token, cc_text)

        # New dropdown/context menu actions and security/privacy invariants.
        for token in (
            "Save article as Markdown (.md)",
            "Save offline HTML (.html)",
            "Copy clean Markdown",
            "SchemeIsHTTPOrHTTPS()",
            "ExecuteJavaScriptInIsolatedWorld",
            "boring::reader::kArticleExtractScript",
            "boring::reader::ArchiveToMarkdown",
            "boring::reader::ArchiveToOfflineHtml",
            "ui::ScopedClipboardWriter",
            "ui::DataTransferEndpoint",
            "profile->IsOffTheRecord()",
            "scw.MarkAsOffTheRecord()",
            "base::MayBlock()",
            "base::ThreadPool::PostTask",
            "base::ImportantFileWriter::WriteFileAtomically",
            "ListenerDestroyed()",
        ):
            self.assertIn(token, cc_text)

        self.assertIn("ui::SimpleMenuModel::Delegate", h_text)
        self.assertIn("ui::SelectFileDialog::Listener", h_text)

    def test_build_gn_format_and_pure_source_set(self) -> None:
        gn_text = READER_GN.read_text(encoding="utf-8")
        self.assertIn('source_set("article_archiver")', gn_text)
        self.assertIn('"article_archiver.cc"', gn_text)
        self.assertIn('"article_archiver.h"', gn_text)
        self.assertIn('":article_archiver"', gn_text)
        self.assertIn('"article_extract.js"', gn_text)

        archiver_block = gn_text.split('source_set("article_archiver")', 1)[1].split(
            'static_library("reader")', 1
        )[0]
        self.assertNotIn("//base", archiver_block)
        self.assertNotIn("//content/", archiver_block)
        self.assertNotIn("//chrome/", archiver_block)

        gn_exe = find_gn()
        if gn_exe:
            done = subprocess.run(
                [str(gn_exe), "format", "--dry-run", str(READER_GN)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(
                done.returncode,
                0,
                f"gn format --dry-run failed:\n{done.stdout}\n{done.stderr}",
            )


class ArticleArchiverRuntimeProbeTest(unittest.TestCase):
    exe: str | None = None
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp_dir = tempfile.TemporaryDirectory(
            prefix="w23g_probe_src_", dir=temp_root()
        )
        probe_path = Path(cls.tmp_dir.name) / "article_archiver_probe.cc"
        probe_path.write_text(PROBE_SOURCE, encoding="utf-8")
        cls.exe = _probe_cache.build_probe(
            "wave23_article_archiver_probe",
            [probe_path, ARCHIVER_CC, PREFS_CC],
            include_dirs=[CORE],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.tmp_dir is not None:
            cls.tmp_dir.cleanup()

    def run_probe(self, *args: str) -> str:
        assert self.exe is not None
        done = subprocess.run(
            [self.exe, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done.stdout

    def test_markdown_and_offline_html_generation(self) -> None:
        sample_html = (
            "<h2>Section One</h2>"
            '<p>Read <a href="https://user:pass@docs.example.invalid/guide?id=7">'
            "the guide</a> &amp; enjoy <strong>clean</strong> <em>prose</em>.</p>"
            "<blockquote><p>Calm software lasts.</p></blockquote>"
            '<pre><code class="language-rust">fn main() { println!("hi"); }</code></pre>'
            "<ul><li>Alpha</li><li>Beta</li></ul>"
            '<ol start="3"><li>Third</li><li>Fourth</li></ol>'
            "<table><thead><tr><th>Key</th><th>Val</th></tr></thead>"
            "<tbody><tr><td>A</td><td>1</td></tr></tbody></table>"
        )
        with tempfile.TemporaryDirectory(prefix="w23g_case_", dir=temp_root()) as td:
            html_file = Path(td) / "article.html"
            html_file.write_text(sample_html, encoding="utf-8")

            raw_url = (
                "https://alice:secret@news.example.invalid/post/42"
                "?utm_source=x&fbclid=zzz&page=2&gclid=123#intro"
            )
            md_res = json.loads(
                self.run_probe(
                    "archive_md",
                    "Clean Archiving Guide",
                    "Grace Hopper",
                    raw_url,
                    "2026-12-23T23:45:00Z",
                    str(html_file),
                )
            )
            self.assertTrue(md_res["ok"])
            self.assertEqual(md_res["suggestedFilename"], "Clean-Archiving-Guide.md")
            self.assertEqual(
                md_res["cleanSourceUrl"],
                "https://news.example.invalid/post/42?page=2#intro",
            )
            md = md_res["content"]
            self.assertIn('title: "Clean Archiving Guide"', md)
            self.assertIn('byline: "Grace Hopper"', md)
            self.assertIn(
                'source: "https://news.example.invalid/post/42?page=2#intro"', md
            )
            self.assertNotIn("alice:secret", md)
            self.assertNotIn("utm_source", md)
            self.assertNotIn("fbclid", md)
            self.assertNotIn("gclid", md)
            self.assertIn("## Section One", md)
            self.assertIn("[the guide](https://docs.example.invalid/guide?id=7)", md)
            self.assertNotIn("user:pass@", md)
            self.assertIn("**clean**", md)
            self.assertIn("*prose*", md)
            self.assertIn("> Calm software lasts.", md)
            self.assertIn('```rust\nfn main() { println!("hi"); }\n```', md)
            self.assertIn("- Alpha", md)
            self.assertIn("3. Third", md)
            self.assertIn("4. Fourth", md)
            self.assertIn("| Key | Val |", md)

            html_res = json.loads(
                self.run_probe(
                    "archive_html",
                    "Clean Archiving Guide",
                    "Grace Hopper",
                    raw_url,
                    "2026-12-23T23:45:00Z",
                    str(html_file),
                )
            )
            self.assertTrue(html_res["ok"])
            self.assertEqual(
                html_res["suggestedFilename"], "Clean-Archiving-Guide.html"
            )
            doc = html_res["content"]
            self.assertIn(
                '<meta http-equiv="Content-Security-Policy" '
                "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">",
                doc,
            )
            self.assertIn("--boring-reader-font-size:", doc)
            self.assertIn("@media print", doc)
            self.assertIn('rel="noopener noreferrer"', doc)
            self.assertNotIn("alice:secret", doc)
            self.assertNotIn("utm_source", doc)

    def test_xss_entity_and_scheme_bypasses_blocked(self) -> None:
        xss_html = (
            "<script>alert(1)</script>"
            "<style>body{background:url(https://evil.example.invalid/bg)}</style>"
            '<iframe srcdoc="<script>alert(2)</script>"></iframe>'
            '<object data="javascript:alert(3)">obj</object>'
            '<embed src="data:text/html,<script>alert(4)</script>">'
            '<svg onload="alert(5)"><script>alert(6)</script></svg>'
            "<math><mtext><style><img src=x onerror=alert(7)></style></mtext></math>"
            '<form action="https://evil.example.invalid"><input value="secret"></form>'
            '<meta http-equiv="refresh" content="0;url=javascript:alert(8)">'
            '<link rel="stylesheet" href="https://evil.example.invalid/s.css">'
            '<base href="https://evil.example.invalid/">'
            '<p onclick="alert(9)" style="color:red" onmouseover=alert(10)>Visible</p>'
            '<a href="javascript:alert(11)">JS1</a>'
            '<a href="j&#x61;vascript:alert(12)">JS2</a>'
            '<a href="&#0000106&#0000097vascript:alert(13)">JS3</a>'
            '<a href="java&#x09;script:alert(14)">JS4</a>'
            '<a href="vbscript:msgbox(15)">VBS</a>'
            '<a href="data:text/html,<script>alert(16)</script>">DataLink</a>'
            '<a href="file:///C:/Windows/win.ini">FileLink</a>'
            '<img src="data:image/svg+xml;base64,PHN2Zy8+" onerror="alert(17)">'
            '<img src="https://tracker.example.invalid/pixel.png" alt="Tracker">'
            '<img src="data:image/png;base64,iVBORw0KGgo=" alt="SafePNG">'
            "<scr<script>ipt>alert(18)</script>"
            "<p>&amp;lt;script&amp;gt;</p>"
        )
        with tempfile.TemporaryDirectory(prefix="w23g_xss_", dir=temp_root()) as td:
            html_file = Path(td) / "xss.html"
            html_file.write_text(xss_html, encoding="utf-8")

            san = json.loads(self.run_probe("sanitize_html", str(html_file)))
            clean = san["clean"]
            low = clean.lower()

            for forbidden in (
                "<script",
                "<style",
                "<iframe",
                "<object",
                "<embed",
                "<svg",
                "<math",
                "<form",
                "<meta",
                "<link",
                "<base",
                "<input",
                "onclick",
                "onmouseover",
                "onerror",
                "onload",
                "style=",
                "srcdoc",
                "javascript:",
                "vbscript:",
                "data:text/html",
                "data:image/svg",
                "file:///",
                "tracker.example.invalid",
            ):
                self.assertNotIn(forbidden, low, f"Leaked {forbidden!r} in:\n{clean}")

            self.assertIn("<p>Visible</p>", clean)
            self.assertIn(
                '<img src="data:image/png;base64,iVBORw0KGgo=" alt="SafePNG">', clean
            )
            # Double-encoded entity stays safely escaped (zero double-decode).
            self.assertIn("&amp;lt;script&amp;gt;", clean)
            self.assertGreaterEqual(san["rejectedUrls"], 9)

            # Markdown conversion also drops every unsafe link scheme.
            md_res = json.loads(
                self.run_probe(
                    "archive_md",
                    "XSS Test",
                    "",
                    "javascript:alert(1)",
                    "2026-12-23T23:45:00Z",
                    str(html_file),
                )
            )
            self.assertTrue(md_res["ok"])
            self.assertEqual(md_res["cleanSourceUrl"], "")
            md_low = md_res["content"].lower()
            for bad in ("javascript:", "vbscript:", "data:text/html", "file:///"):
                self.assertNotIn(bad, md_low)

    def test_windows_reserved_and_unsafe_filenames(self) -> None:
        reserved = [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "CON.txt",
            "aux.backup",
            "  NUL\x01\x02  ",
        ]
        for name in reserved:
            with self.subTest(name=name):
                out = json.loads(self.run_probe("filename", name, ".md"))
                self.assertEqual(out, "article.md")

        raw_traversal = "../../etc/passwd\x00\x1f\u202e:<>|?*".encode("utf-8").hex()
        traversal = json.loads(self.run_probe("filename_hex", raw_traversal, ".html"))
        self.assertTrue(traversal.endswith(".html"))
        self.assertNotIn("..", traversal)
        self.assertNotIn("\u202e", traversal)
        for bad in ("/", "\\", ":", "<", ">", "|", "?", "*", "\x00"):
            self.assertNotIn(bad, traversal)

        long_title = "A" * 300
        long_name = json.loads(self.run_probe("filename", long_title, ".html"))
        self.assertLessEqual(len(long_name.encode("utf-8")), 120)
        self.assertTrue(long_name.endswith(".html"))

        # Non-ASCII UTF-8 truncation must never split a multi-byte character.
        cjk_title = "\u65e5\u672c\u8a9e\u306e\u8a18\u4e8b" * 20
        cjk_name = json.loads(self.run_probe("filename", cjk_title, ".md"))
        self.assertLessEqual(len(cjk_name.encode("utf-8")), 120)
        self.assertTrue(cjk_name.endswith(".md"))

        # Overlong UTF-8, UTF-16 surrogates, and > U+10FFFF must be stripped.
        bad_utf8_hex = (
            "61" + "c0af" + "e080af" + "f08080af" + "eda080" + "f4908080" + "62"
        )
        clean_utf8 = json.loads(self.run_probe("filename_hex", bad_utf8_hex, ".md"))
        self.assertEqual(clean_utf8, "ab.md")

    def test_hard_bounds_input_depth_and_output_cap(self) -> None:
        res = json.loads(self.run_probe("test_bounds"))
        self.assertFalse(res["mdHugeOk"])
        self.assertTrue(res["mdHugeTooLarge"])
        self.assertFalse(res["htmlHugeOk"])
        self.assertTrue(res["htmlHugeTooLarge"])
        self.assertGreater(res["deepClamped"], 50)
        self.assertTrue(res["deepHasLeaf"])
        self.assertLessEqual(res["cappedBytes"], 256)
        self.assertTrue(res["cappedTruncated"])
        self.assertTrue(res["cappedEndsWithCloseP"])
        self.assertTrue(res["mdBudgetOk"])
        self.assertTrue(res["mdBudgetTruncated"])
        self.assertLessEqual(res["mdBudgetBytes"], 4 * 1024 * 1024)

    def test_node_extractor_suite_and_embedded_script_parity(self) -> None:
        done = subprocess.run(
            ["node", "--test", str(TEST_EXTRACT_JS)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertEqual(
            done.returncode, 0, f"node --test failed:\n{done.stdout}\n{done.stderr}"
        )

        # Also execute the C++ embedded kArticleExtractScript inside Node VM.
        embedded_js = self.run_probe("print_extract_script")
        harness = (
            "const vm = require('node:vm');\n"
            "const assert = require('node:assert/strict');\n"
            "const script = " + json.dumps(embedded_js) + ";\n"
            "let trap = 0;\n"
            "const inputNode = { nodeType: 1, tagName: 'INPUT', childNodes: [], getAttribute: () => null };\n"
            "Object.defineProperty(inputNode, 'value', { get() { trap++; throw new Error('TRAP'); } });\n"
            "const pNode = { nodeType: 1, tagName: 'P', childNodes: [{ nodeType: 3, nodeValue: 'Embedded script extracts article paragraphs cleanly and safely.' }], getAttribute: () => null };\n"
            "const articleNode = { nodeType: 1, tagName: 'ARTICLE', childNodes: [pNode, inputNode], getAttribute: () => null, querySelector: () => null };\n"
            "const doc = { title: 'Embedded Test', location: { href: 'https://test.example.invalid/a' }, body: articleNode, querySelectorAll: (s) => s === 'article' ? [articleNode] : [] };\n"
            "const res = vm.runInNewContext(script, { document: doc, URL });\n"
            "assert.equal(trap, 0);\n"
            "assert.equal(res.ok, true);\n"
            "assert.equal(res.title, 'Embedded Test');\n"
            "assert.ok(res.html.includes('Embedded script extracts'));\n"
            "console.log('EMBEDDED_EXTRACT_OK');\n"
        )
        run = subprocess.run(
            ["node", "-e", harness],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("EMBEDDED_EXTRACT_OK", run.stdout)


class ArticleArchiverFuzzerAndChromiumCompileTest(unittest.TestCase):
    def test_fuzz_article_archiver_standalone_and_libfuzzer(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w23g_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_article_archiver.exe"
            build_cmd = [
                str(clang_cl),
                "/nologo",
                "/std:c++20",
                "/EHsc",
                "/O2",
                "/W3",
                "/WX",
                "/DBORING_FUZZ_STANDALONE",
                "/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH",
                f"/I{CORE}",
                str(FUZZ_CC),
                str(ARCHIVER_CC),
                str(PREFS_CC),
                f"/Fe:{out_exe}",
                f"/Fo:{td}{os.sep}",
            ]
            built = subprocess.run(
                build_cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                built.returncode,
                0,
                f"Standalone fuzzer build failed:\n{built.stdout}\n{built.stderr}",
            )

            ran = subprocess.run(
                [str(out_exe), "--iters=600"],
                cwd=td,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                ran.returncode,
                0,
                f"Standalone fuzzer run failed:\n{ran.stdout}\n{ran.stderr}",
            )
            self.assertIn("fuzz_article_archiver: OK", ran.stdout)

            # Strict libFuzzer /Zs /W4 /WX check.
            libfuzz_cmd = [
                str(clang_cl),
                "/nologo",
                "/Zs",
                "/std:c++20",
                "/EHsc",
                "/W4",
                "/WX",
                "/DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
                "/clang:-Wall",
                "/clang:-Wextra",
                "/clang:-Wexit-time-destructors",
                "/clang:-Werror",
                f"/I{CORE}",
                str(FUZZ_CC),
            ]
            lf = subprocess.run(
                libfuzz_cmd,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
            )
            self.assertEqual(
                lf.returncode,
                0,
                f"libFuzzer /Zs /W4 /WX failed:\n{lf.stdout}\n{lf.stderr}",
            )

    def test_chromium_159_clang_cl_zs_wx_on_archiver_and_reader_button(self) -> None:
        if not (CHROMIUM_159_OUT / "build.ninja").is_file():
            self.skipTest(f"Chromium 159 build.ninja missing in {CHROMIUM_159_OUT}")
        fallback_gen = (
            CHROMIUM_159_FALLBACK_GEN
            if (
                CHROMIUM_159_FALLBACK_GEN / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
            else None
        )
        if (
            fallback_gen is None
            and not (
                CHROMIUM_159_OUT / "gen" / "base" / "debug" / "debugging_buildflags.h"
            ).is_file()
        ):
            self.skipTest("Chromium 159 generated headers missing")

        targets = (
            (
                ARCHIVER_CC,
                "obj/components/boring/reader/reader_prefs/reader_prefs.obj",
            ),
            (
                BUTTON_CC,
                "obj/chrome/browser/ui/views/toolbar/impl/boring_reader_button.obj",
            ),
        )
        for src, like_obj in targets:
            with self.subTest(source=src.name):
                base_cmd = check_compile.ninja_command(CHROMIUM_159_OUT, like_obj)
                cmd = check_compile.retarget(base_cmd, src.resolve(), None)
                if (
                    cmd[0].lower().endswith(("ninja", "ninja.exe"))
                    or cmd[1:3] == ["-t", "msvc"]
                ) and "--" in cmd:
                    cmd = cmd[cmd.index("--") + 1 :]
                if "/" in cmd[0] or "\\" in cmd[0]:
                    cmd[0] = str((CHROMIUM_159_OUT / cmd[0]).resolve())
                if fallback_gen is not None:
                    remapped: list[str] = []
                    for arg in cmd:
                        remapped.append(arg)
                        if arg in ("-Igen", "/Igen"):
                            remapped.append(f"-I{fallback_gen.as_posix()}")
                        elif arg.startswith(("-Igen/", "/Igen/")):
                            remapped.append(f"-I{(fallback_gen / arg[6:]).as_posix()}")
                    cmd = remapped
                cmd.extend(
                    [
                        "/WX",
                        "/clang:-Wall",
                        "/clang:-Wextra",
                        "/clang:-Wno-missing-field-initializers",
                        "/clang:-Wmissing-designated-field-initializers",
                        "/clang:-Wno-unused-parameter",
                        "/clang:-Wexit-time-destructors",
                        "/clang:-Werror",
                    ]
                )
                done = subprocess.run(
                    cmd,
                    cwd=CHROMIUM_159_OUT,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=180,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"Chromium 159 clang-cl /Zs /WX failed on {src.name}:\n"
                    f"STDOUT:\n{done.stdout}\nSTDERR:\n{done.stderr}",
                )


if __name__ == "__main__":
    unittest.main()
