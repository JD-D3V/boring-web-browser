#!/usr/bin/env python3
r"""Wave 21F tests for Netscape bookmarks.html & Reading List Importer,
Welcome Wizard bookmarks.html + Guided Password CSV Deep-Link, and Fuzzer.

Verifies:
  1. Pure C++20 `bookmarks_html_importer.{h,cc}` compiled and executed directly:
     - Firefox, Safari (`com.apple.ReadingList`), and Chrome/Edge/Arc/Zen exports
     - Nested `<DL>`/`<DT>`/`<H3>` folder stacks & case-insensitive tag/attr parsing
     - Single-pass bounded HTML entity decoding (`&amp;`, `&lt;`, `&gt;`, `&quot;`,
       `&apos;`, `&nbsp;`, `&#39;`, `&#NNN;`, `&#xHHH;`) with zero double-decoding
       and NUL/surrogate/overflow safety
     - Strict `http://` & `https://` allowlist (rejects `javascript:`, `data:`,
       `file:`, `vbscript:`, `blob:`, `chrome:`, entity/control-char obfuscations)
     - Hard bounds: 8 MiB input cap, depth 32 cap, 10,000 bookmark cap,
       4096 URL cap, 512 title UTF-8-safe cap, and `(folder_path, url)` dedup
     - Malformed HTML resilience (deep `<DL>` bombs, unterminated quotes/comments,
       `<script>` blocks, missing closing tags)
  2. `fuzz_bookmarks_html.cc` standalone (`/W3 /WX /DBORING_FUZZ_STANDALONE`)
     execution AND libFuzzer (`/Zs /W4 /WX -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`).
  3. `welcome_ui.{h,cc}` & `BUILD.gn` contracts + Node DOM execution:
     - "Import bookmarks.html" off-UI-thread `MayBlock` `ThreadPool` pipeline,
       `SelectFileDialog` (`.html`/`.htm`), `BookmarkModel` `"Imported Bookmarks"`
       insertion with duplicate check, strict non-OTR guard, and
       `OnJavascriptDisallowed()` cleanup
     - "Import passwords (CSV)" guided 3-step deep-link to
       `chrome://password-manager/settings` with strictly `textContent`,
       zero em dashes, English HTML defaults, and clean i18n hydration
  4. `gn format --dry-run` rc=0 on `importer/BUILD.gn` and `welcome/BUILD.gn`,
     zero `//chrome/` or `//content/` deps in `importer/BUILD.gn`, and
     read-only Chromium 159 `clang-cl /Zs /WX` on `bookmarks_html_importer.cc`
     and `welcome_ui.cc`.

Usage:
  TMP=E:/tmp TEMP=E:/tmp python -m pytest boring-core/tools/tests/test_wave21_bookmarks_html_importer.py
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent
CORE = TOOLS.parent
REPO = CORE.parent
BORING = CORE / "components" / "boring"
IMPORTER_DIR = BORING / "importer"
WELCOME_DIR = BORING / "welcome"
I18N_LOCALES_DIR = BORING / "i18n" / "locales"
FUZZ_DIR = TOOLS / "fuzz"

IMPORTER_H = IMPORTER_DIR / "bookmarks_html_importer.h"
IMPORTER_CC = IMPORTER_DIR / "bookmarks_html_importer.cc"
IMPORTER_GN = IMPORTER_DIR / "BUILD.gn"
WELCOME_H = WELCOME_DIR / "welcome_ui.h"
WELCOME_CC = WELCOME_DIR / "welcome_ui.cc"
WELCOME_GN = WELCOME_DIR / "BUILD.gn"
FUZZ_CC = FUZZ_DIR / "fuzz_bookmarks_html.cc"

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
import page_checks  # noqa: E402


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
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/importer/bookmarks_html_importer.h"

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

void PrintParseResultJson(const boring::BookmarksHtmlParseResult& r,
                          bool include_items) {
  std::cout << "{"
            << "\"count\":" << r.bookmarks.size() << ","
            << "\"readingListCount\":" << r.reading_list_count << ","
            << "\"skippedInvalidScheme\":" << r.skipped_invalid_scheme << ","
            << "\"skippedMalformedUrl\":" << r.skipped_malformed_url << ","
            << "\"skippedDuplicates\":" << r.skipped_duplicates << ","
            << "\"skippedOverLimit\":" << r.skipped_over_limit << ","
            << "\"truncatedDepthCount\":" << r.truncated_depth_count << ","
            << "\"inputTooLarge\":" << (r.input_too_large ? "true" : "false") << ","
            << "\"bookmarkLimitReached\":"
            << (r.bookmark_limit_reached ? "true" : "false");
  if (include_items) {
    std::cout << ",\"bookmarks\":[";
    for (size_t i = 0; i < r.bookmarks.size(); ++i) {
      if (i > 0u) std::cout << ",";
      const auto& bm = r.bookmarks[i];
      std::cout << "{"
                << "\"url\":" << JsonEscape(bm.url) << ","
                << "\"title\":" << JsonEscape(bm.title) << ","
                << "\"addDate\":" << bm.add_date << ","
                << "\"isReadingList\":"
                << (bm.is_reading_list ? "true" : "false") << ","
                << "\"folderPath\":[";
      for (size_t j = 0; j < bm.folder_path.size(); ++j) {
        if (j > 0u) std::cout << ",";
        std::cout << JsonEscape(bm.folder_path[j]);
      }
      std::cout << "]}";
    }
    std::cout << "]";
  }
  std::cout << "}\n";
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "missing command\n";
    return 2;
  }
  const std::string_view cmd = argv[1];

  if (cmd == "parse_file" && argc == 3) {
    const std::string html = ReadWholeFile(argv[2]);
    PrintParseResultJson(boring::ParseBookmarksHtml(html), true);
    return 0;
  }

  if (cmd == "parse_file_summary" && argc == 3) {
    const std::string html = ReadWholeFile(argv[2]);
    PrintParseResultJson(boring::ParseBookmarksHtml(html), false);
    return 0;
  }

  if (cmd == "decode_entity" && argc == 4) {
    const size_t max_bytes = static_cast<size_t>(std::stoull(argv[2]));
    const std::string decoded = boring::DecodeHtmlEntities(argv[3], max_bytes);
    std::cout << JsonEscape(decoded) << "\n";
    return 0;
  }

  if (cmd == "normalize_url" && argc == 3) {
    const std::string norm = boring::NormalizeBookmarkUrl(argv[2]);
    std::cout << JsonEscape(norm) << "\n";
    return 0;
  }

  if (cmd == "test_oversize_8mib") {
    std::string huge(boring::kMaxBookmarksHtmlBytes + 16u, ' ');
    const std::string_view marker =
        "<DL><DT><A HREF=\"https://late.example.invalid\">Late</A></DL>";
    huge.replace(0u, marker.size(), marker);
    PrintParseResultJson(boring::ParseBookmarksHtml(huge), false);
    return 0;
  }

  if (cmd == "test_10040_bookmarks") {
    std::string html;
    html.reserve(10040u * 64u);
    html += "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\n";
    for (int i = 0; i < 10040; ++i) {
      html += "<DT><A HREF=\"https://item.example.invalid/p/";
      html += std::to_string(i);
      html += "\">Item ";
      html += std::to_string(i);
      html += "</A>\n";
    }
    html += "</DL><p>\n";
    PrintParseResultJson(boring::ParseBookmarksHtml(html), false);
    return 0;
  }

  if (cmd == "test_dl_bomb_2000") {
    std::string html = "<!DOCTYPE NETSCAPE-Bookmark-file-1>";
    for (int i = 0; i < 2000; ++i) {
      html += "<DL><p>";
    }
    html += "<DT><A HREF=\"https://bomb.example.invalid/ok\">Survived</A>";
    for (int i = 0; i < 2000; ++i) {
      html += "</DL><p>";
    }
    PrintParseResultJson(boring::ParseBookmarksHtml(html), true);
    return 0;
  }

  if (cmd == "test_heap_amplification_cap") {
    // 32 nested 256-byte folders (~8.6 KiB) + 20,000 unique links (< 1 MiB)
    // must stay strictly capped at kMaxImportedBookmarks without allocating
    // post-cap dedup keys.
    std::string html;
    html.reserve(1024u * 1024u);
    html += "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>\n";
    for (size_t depth = 0; depth < boring::kMaxBookmarkFolderDepth; ++depth) {
      std::string seg = "F" + std::to_string(depth) + "_";
      seg.append(boring::kMaxBookmarkFolderNameLength - seg.size(), 'x');
      html += "<DT><H3>" + seg + "</H3><DL><p>\n";
    }
    for (int i = 0; i < 20000; ++i) {
      html += "<DT><A HREF=\"http://a.invalid/";
      html += std::to_string(i);
      html += "\">x</A>\n";
    }
    for (size_t depth = 0; depth < boring::kMaxBookmarkFolderDepth; ++depth) {
      html += "</DL><p>\n";
    }
    html += "</DL><p>\n";
    PrintParseResultJson(boring::ParseBookmarksHtml(html), false);
    return 0;
  }

  std::cerr << "unknown command: " << cmd << "\n";
  return 2;
}
"""


def build_wave21f_probe() -> str:
    cdir = _probe_cache.cache_dir()
    digest = hashlib.sha256(PROBE_SOURCE.encode("utf-8")).hexdigest()[:16]
    probe_src = cdir / f"wave21f_bookmarks_html_probe_{digest}.cc"
    if not probe_src.is_file() or probe_src.read_text(encoding="utf-8") != PROBE_SOURCE:
        probe_src.write_text(PROBE_SOURCE, encoding="utf-8", newline="\n")
    return _probe_cache.build_probe(
        "wave21f_bookmarks_html_probe",
        [probe_src, IMPORTER_CC],
        include_dirs=[CORE],
    )


def run_probe(exe: str, *args: str) -> str:
    done = subprocess.run(
        [exe, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    if done.returncode != 0:
        raise AssertionError(
            f"probe {args[0]} failed (rc={done.returncode}):\n{done.stderr}"
        )
    return done.stdout.strip()


class BookmarksHtmlCppProbeTest(unittest.TestCase):
    exe: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.exe = build_wave21f_probe()

    def _parse_html(self, html: str | bytes) -> dict:
        assert self.exe is not None
        with tempfile.TemporaryDirectory(prefix="w21f_html_", dir=temp_root()) as td:
            path = Path(td) / "bookmarks.html"
            if isinstance(html, bytes):
                path.write_bytes(html)
            else:
                path.write_text(html, encoding="utf-8")
            return json.loads(run_probe(self.exe, "parse_file", str(path)))

    def test_firefox_safari_chrome_exports_and_reading_list(self) -> None:
        # 1. Firefox export with ICON data URI, <DD> description, <HR>, nested folders.
        big_icon = "data:image/png;base64," + ("A" * 4096)
        firefox_html = (
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n"
            '<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">\n'
            "<TITLE>Bookmarks</TITLE>\n"
            "<H1>Bookmarks Menu</H1>\n"
            "<DL><p>\n"
            '  <DT><H3 ADD_DATE="1700000000" PERSONAL_TOOLBAR_FOLDER="true">'
            "Bookmarks Toolbar</H3>\n"
            "  <DL><p>\n"
            f'    <DT><A HREF="https://mozilla.example.invalid/docs?a=1&amp;b=2" '
            f'ADD_DATE="1700000002" ICON="{big_icon}">Mozilla &amp; Docs</A>\n'
            "    <DD>Description ignored cleanly\n"
            "    <HR>\n"
            "    <DT><H3>Dev &amp; Tools</H3>\n"
            "    <DL><p>\n"
            '      <DT><A HREF="http://127.0.0.1:8080/local" ADD_DATE="1700000009">'
            "Local &#39;Dev&#39;</A>\n"
            "    </DL><p>\n"
            "  </DL><p>\n"
            '  <DT><H3 UNFILED_BOOKMARKS_FOLDER="true">Other Bookmarks</H3>\n'
            "  <DL><p>\n"
            '    <DT><A HREF="https://news.example.invalid/">News</A>\n'
            "  </DL><p>\n"
            "</DL><p>\n"
        )
        ff = self._parse_html(firefox_html)
        self.assertEqual(ff["count"], 3, ff)
        self.assertEqual(ff["readingListCount"], 0)
        self.assertEqual(ff["skippedInvalidScheme"], 0)
        self.assertEqual(
            ff["bookmarks"][0]["url"], "https://mozilla.example.invalid/docs?a=1&b=2"
        )
        self.assertEqual(ff["bookmarks"][0]["title"], "Mozilla & Docs")
        self.assertEqual(ff["bookmarks"][0]["folderPath"], ["Bookmarks Toolbar"])
        self.assertEqual(ff["bookmarks"][0]["addDate"], 1700000002)
        self.assertEqual(
            ff["bookmarks"][1]["folderPath"], ["Bookmarks Toolbar", "Dev & Tools"]
        )
        self.assertEqual(ff["bookmarks"][1]["title"], "Local 'Dev'")
        self.assertEqual(ff["bookmarks"][2]["folderPath"], ["Other Bookmarks"])

        # 2. Safari export (no outer <DL>, FOLDED attribute, com.apple.ReadingList).
        safari_html = (
            "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n"
            "<HTML>\n"
            "<H1>Bookmarks</H1>\n"
            "<DT><H3 FOLDED>Favorites</H3>\n"
            "<DL><p>\n"
            '  <DT><A HREF="https://apple.example.invalid/">Apple</A>\n'
            "</DL><p>\n"
            "<DT><H3 FOLDED>com.apple.ReadingList</H3>\n"
            "<DL><p>\n"
            '  <DT><A HREF="https://read.example.invalid/story">Saved &quot;Story&quot;</A>\n'
            "</DL><p>\n"
            "</HTML>\n"
        )
        sf = self._parse_html(safari_html)
        self.assertEqual(sf["count"], 2, sf)
        self.assertEqual(sf["readingListCount"], 1, sf)
        self.assertEqual(sf["bookmarks"][0]["folderPath"], ["Favorites"])
        self.assertFalse(sf["bookmarks"][0]["isReadingList"])
        self.assertEqual(sf["bookmarks"][1]["folderPath"], ["Reading List"])
        self.assertTrue(sf["bookmarks"][1]["isReadingList"])
        self.assertEqual(sf["bookmarks"][1]["title"], 'Saved "Story"')

        # 3. Chrome / Edge / Arc / Zen export with UTF-8 BOM, CRLF, mixed case,
        # unquoted/single-quoted attrs, and Reading List.
        chrome_bytes = (
            "\ufeff<!DOCTYPE NETSCAPE-Bookmark-file-1>\r\n"
            '<!-- Do not edit <A HREF="https://comment.example.invalid">nope</A> -->\r\n'
            "<dl><p>\r\n"
            "  <dt><h3 PERSONAL_TOOLBAR_FOLDER='true'>Bookmarks bar</h3>\r\n"
            "  <dl><p>\r\n"
            "    <dt><a HrEf='HTTPS://Arc.Example.Invalid/Home' aDd_DaTe=1710000100>"
            "Arc <b>Home</b></a>\r\n"
            "  </dl><p>\r\n"
            "  <dt><a href=https://root.example.invalid/></a>\r\n"
            "  <dt><h3>Reading List</h3>\r\n"
            "  <dl><p>\r\n"
            '    <dt><a href="https://zen.example.invalid/essay">Zen Essay</a>\r\n'
            "  </dl><p>\r\n"
            "</dl><p>\r\n"
        ).encode("utf-8")
        ch = self._parse_html(chrome_bytes)
        self.assertEqual(ch["count"], 3, ch)
        self.assertEqual(ch["readingListCount"], 1, ch)
        # Scheme normalized to lowercase; comment ignored; inline <b> stripped.
        self.assertEqual(ch["bookmarks"][0]["url"], "https://Arc.Example.Invalid/Home")
        self.assertEqual(ch["bookmarks"][0]["title"], "Arc Home")
        self.assertEqual(ch["bookmarks"][0]["addDate"], 1710000100)
        # Empty title falls back to normalized URL.
        self.assertEqual(ch["bookmarks"][1]["url"], "https://root.example.invalid/")
        self.assertEqual(ch["bookmarks"][1]["title"], "https://root.example.invalid/")
        self.assertEqual(ch["bookmarks"][1]["folderPath"], [])
        self.assertTrue(ch["bookmarks"][2]["isReadingList"])

    def test_strict_xss_and_dangerous_scheme_rejection(self) -> None:
        assert self.exe is not None
        dangerous_hrefs = [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "   javascript:alert(1)",
            "&#x6a;avascript:alert(1)",
            "&#106;avascript:alert(1)",
            "java&#x09;script:alert(1)",
            "java&#10;script:alert(1)",
            "javascript&#58;alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///C:/Windows/win.ini",
            "vbscript:msgbox(1)",
            "blob:https://example.invalid/550e8400",
            "chrome://settings",
            "chrome-extension://cjpalhdlnbpafiamejdnhcphjbkeiagm/popup.html",
            "edge://settings",
            "about:blank",
            "ftp://files.example.invalid/archive.zip",
            "ms-msdt:/id%20PCWDiagnostic",
            "mailto:user@example.invalid",
            "/relative/path",
            "//protocol-relative.example.invalid/a",
            "http://",
            "https://?q=missing-host",
            "https://example.invalid/a\r\nb",
        ]
        html_lines = ["<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>"]
        for idx, href in enumerate(dangerous_hrefs):
            html_lines.append(f'<DT><A HREF="{href}">Bad {idx}</A>')
        html_lines.append('<DT><A HREF="https://safe.example.invalid/ok">Safe Link</A>')
        html_lines.append('<DT><A HREF="http://[::1]:8080/v6">IPv6 Local</A>')
        html_lines.append("</DL><p>")

        res = self._parse_html("\n".join(html_lines))
        self.assertEqual(res["count"], 2, res)
        self.assertEqual(res["bookmarks"][0]["url"], "https://safe.example.invalid/ok")
        self.assertEqual(res["bookmarks"][1]["url"], "http://[::1]:8080/v6")
        self.assertEqual(
            res["skippedInvalidScheme"] + res["skippedMalformedUrl"],
            len(dangerous_hrefs),
            res,
        )
        self.assertGreaterEqual(res["skippedInvalidScheme"], 18)

        # Direct NormalizeBookmarkUrl checks.
        for bad in (
            "javascript:alert(1)",
            "&#x6a;avascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "vbscript:foo",
            "blob:https://example.invalid/x",
            "chrome://version",
        ):
            self.assertEqual(
                json.loads(run_probe(self.exe, "normalize_url", bad)), "", bad
            )

    def test_html_entity_decoding_and_anti_double_decode(self) -> None:
        assert self.exe is not None
        cases = [
            ("&amp; &lt; &gt; &quot; &apos; &#39; &#x27;", "& < > \" ' ' '"),
            ("A&nbsp;B", "A B"),
            ("&#8217; &#x1F4D6;", "\u2019 \U0001f4d6"),
            ("&amp;lt;script&amp;gt; &amp;#39;", "&lt;script&gt; &#39;"),
            (
                "unterminated &amp and &# and &#x and &unknown;",
                "unterminated &amp and &# and &#x and &unknown;",
            ),
            ("&#99999999; &#0; &#xD800;", "\ufffd \ufffd \ufffd"),
            ("&#99999999999999999999;", "&#99999999999999999999;"),
        ]
        for raw, expected in cases:
            got = json.loads(run_probe(self.exe, "decode_entity", "0", raw))
            self.assertEqual(got, expected, raw)
            self.assertNotIn("\x00", got)

    def test_dedup_folder_depth_cap_url_title_caps_and_script_skip(self) -> None:
        assert self.exe is not None
        # 1. Dedup identical (folder_path, url) while keeping same URL in different folders.
        dedup_html = (
            "<DL><p>\n"
            "  <DT><H3>Work</H3><DL><p>\n"
            '    <DT><A HREF="https://dup.example.invalid/a">First Title</A>\n'
            '    <DT><A HREF="HTTPS://dup.example.invalid/a">Duplicate Uppercase Scheme</A>\n'
            "  </DL><p>\n"
            "  <DT><H3>Reading List</H3><DL><p>\n"
            '    <DT><A HREF="https://dup.example.invalid/a">Same URL Different Folder</A>\n'
            "  </DL><p>\n"
            '  <SCRIPT>var x = "<A HREF=\\"https://script.example.invalid\\">Trap</A>";</SCRIPT>\n'
            "</DL><p>\n"
        )
        dd = self._parse_html(dedup_html)
        self.assertEqual(dd["count"], 2, dd)
        self.assertEqual(dd["skippedDuplicates"], 1, dd)
        self.assertEqual(dd["bookmarks"][0]["title"], "First Title")
        self.assertEqual(dd["bookmarks"][0]["folderPath"], ["Work"])
        self.assertEqual(dd["bookmarks"][1]["folderPath"], ["Reading List"])

        # 2. Deep nesting > 32 folders (50 levels) caps folder_path at 32 and restores on </DL>.
        deep_parts = ["<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><p>"]
        for i in range(50):
            deep_parts.append(f"<DT><H3>F{i}</H3><DL><p>")
        deep_parts.append(
            '<DT><A HREF="https://deep.example.invalid/leaf">Deep Leaf</A>'
        )
        for _ in range(50):
            deep_parts.append("</DL><p>")
        deep_parts.append(
            '<DT><A HREF="https://root-after.example.invalid/">Root After</A></DL><p>'
        )
        deep = self._parse_html("\n".join(deep_parts))
        self.assertEqual(deep["count"], 2, deep)
        self.assertEqual(len(deep["bookmarks"][0]["folderPath"]), 32)
        self.assertEqual(deep["bookmarks"][0]["folderPath"][0], "F0")
        self.assertEqual(deep["bookmarks"][0]["folderPath"][-1], "F31")
        self.assertEqual(deep["truncatedDepthCount"], 18)
        self.assertEqual(deep["bookmarks"][1]["folderPath"], [])

        # 3. URL 4096 accepted, 4097 rejected; Title > 512 truncated safely on UTF-8 boundary.
        prefix = "https://len.example.invalid/"
        url_4096 = prefix + ("a" * (4096 - len(prefix)))
        url_4097 = prefix + ("b" * (4097 - len(prefix)))
        long_utf8_title = "\U0001f4d6" * 200  # 800 bytes of 4-byte emoji
        cap_html = (
            "<DL><p>\n"
            f'<DT><A HREF="{url_4096}">{long_utf8_title}</A>\n'
            f'<DT><A HREF="{url_4097}">Too Long URL</A>\n'
            "</DL><p>\n"
        )
        cap = self._parse_html(cap_html)
        self.assertEqual(cap["count"], 1, cap)
        self.assertEqual(len(cap["bookmarks"][0]["url"]), 4096)
        self.assertEqual(cap["skippedMalformedUrl"], 1)
        title_bytes = cap["bookmarks"][0]["title"].encode("utf-8")
        self.assertLessEqual(len(title_bytes), 512)
        self.assertEqual(len(title_bytes), 512)  # 128 * 4-byte emoji intact

        # 4. 8 MiB oversize input cap, 10,000 bookmark cap, and 2,000-deep <DL> bomb.
        oversize = json.loads(run_probe(self.exe, "test_oversize_8mib"))
        self.assertTrue(oversize["inputTooLarge"])
        self.assertEqual(oversize["count"], 0)

        ten_k = json.loads(run_probe(self.exe, "test_10040_bookmarks"))
        self.assertEqual(ten_k["count"], 10000)
        self.assertTrue(ten_k["bookmarkLimitReached"])
        self.assertEqual(ten_k["skippedOverLimit"], 40)

        bomb = json.loads(run_probe(self.exe, "test_dl_bomb_2000"))
        self.assertEqual(bomb["count"], 1)
        self.assertEqual(bomb["bookmarks"][0]["url"], "https://bomb.example.invalid/ok")

        amp = json.loads(run_probe(self.exe, "test_heap_amplification_cap"))
        self.assertEqual(amp["count"], 10000)
        self.assertTrue(amp["bookmarkLimitReached"])
        self.assertEqual(amp["skippedOverLimit"], 10000)


class WelcomeUiAndBuildGnContractTest(unittest.TestCase):
    def test_hygiene_and_disjoint_contracts(self) -> None:
        forbidden_word_re = re.compile(r"\b" + "sen" + "ior" + r"\b", re.IGNORECASE)
        owned_files = (
            IMPORTER_H,
            IMPORTER_CC,
            IMPORTER_GN,
            WELCOME_H,
            WELCOME_CC,
            WELCOME_GN,
            FUZZ_CC,
            Path(__file__).resolve(),
        )
        html_mdash = "&" + "mdash;"
        for path in owned_files:
            with self.subTest(file=path.name):
                self.assertTrue(path.is_file(), f"Missing {path}")
                raw = path.read_bytes()
                self.assertGreater(len(raw), 0, f"Zero-byte file: {path}")
                self.assertFalse(
                    raw.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {path}"
                )
                text = raw.decode("utf-8")
                self.assertNotIn("\u2014", text, f"Em dash in {path}")
                self.assertNotIn(html_mdash, text, f"HTML mdash in {path}")
                self.assertIsNone(forbidden_word_re.search(text), str(path))

        # importer/BUILD.gn must stay pure C++20 with ZERO //chrome/ or //content/ deps.
        imp_gn = IMPORTER_GN.read_text(encoding="utf-8")
        imp_code = "\n".join(
            ln for ln in imp_gn.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertIn('"bookmarks_html_importer.cc"', imp_code)
        self.assertIn('"bookmarks_html_importer.h"', imp_code)
        for forbidden in ("//chrome/", "//content/"):
            self.assertNotIn(forbidden, imp_code)

        # bookmarks_html_importer must never access password DBs or Chromium headers.
        imp_src = IMPORTER_H.read_text(encoding="utf-8") + IMPORTER_CC.read_text(
            encoding="utf-8"
        )
        for forbidden in (
            "sqlite",
            "Login Data",
            "logins.json",
            "CryptUnprotectData",
            "chrome/browser/",
            "content/public/",
            "base/",
        ):
            self.assertNotIn(forbidden, imp_src)

    def test_gn_format_dry_run_clean(self) -> None:
        gn = find_gn()
        if not gn:
            self.skipTest("gn.exe not installed")
        for gn_file in (IMPORTER_GN, WELCOME_GN):
            with self.subTest(gn=gn_file.relative_to(CORE).as_posix()):
                done = subprocess.run(
                    [str(gn), "format", "--dry-run", str(gn_file)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=30,
                )
                self.assertEqual(
                    done.returncode,
                    0,
                    f"gn format --dry-run failed on {gn_file}:\n{done.stdout}\n{done.stderr}",
                )

    def test_welcome_ui_cpp_threading_otr_bookmark_and_csv_contracts(self) -> None:
        src = WELCOME_CC.read_text(encoding="utf-8")
        for required in (
            '#include "chrome/browser/bookmarks/bookmark_model_factory.h"',
            '#include "chrome/browser/ui/select_file_policy/chrome_select_file_policy.h"',
            '#include "components/bookmarks/browser/bookmark_model.h"',
            '#include "components/boring/importer/bookmarks_html_importer.h"',
            "public ui::SelectFileDialog::Listener",
            '"importBookmarksHtml"',
            "HandleImportBookmarksHtml",
            "ReadAndParseBookmarksHtmlFile",
            "OnBookmarksHtmlParsed",
            "IsOffTheRecord()",
            "select_file_dialog_->ListenerDestroyed()",
            "weak_factory_.InvalidateWeakPtrs()",
            "base::ThreadPool::PostTaskAndReplyWithResult",
            "base::MayBlock()",
            "base::ReadFileToStringWithMaxSize",
            "ParseBookmarksHtml(raw_html)",
            "BookmarkModelFactory::GetForBrowserContext",
            'u"Imported Bookmarks"',
            "BeginExtensiveChanges()",
            "EndExtensiveChanges()",
            "gurl.SchemeIsHTTPOrHTTPS()",
            "loadBookmarksHtmlImportResult",
            'id="import-bookmarks-html"',
            'id="bookmarks-html-status"',
            'id="open-password-manager"',
            "chrome://password-manager/settings",
        ):
            self.assertIn(required, src, required)
        self.assertNotIn("innerHTML", src)

        # Verify 3-step CSV password guide and button label inside kPage.
        page = page_checks.raw_string(src, "kPage")
        self.assertIsNotNone(page)
        assert page is not None
        csv_block = page[page.index('id="csv-password-guide"') :]
        csv_block = csv_block[: csv_block.index("</div>\n\n  <div")]
        steps = re.findall(r"<li\b[^>]*>.*?</li>", csv_block, re.S)
        self.assertEqual(len(steps), 3, f"Expected 3 CSV steps, found {len(steps)}")
        self.assertIn("Import passwords", csv_block)
        self.assertIn("(CSV)", csv_block)

        # Ensure file reading does NOT happen in HandleImportBookmarksHtml or FileSelected.
        file_selected = src[
            src.index("void FileSelected(") : src.index("void FileSelectionCanceled()")
        ]
        self.assertNotIn("ReadFileToString", file_selected)
        self.assertIn("PostTaskAndReplyWithResult", file_selected)

    def test_welcome_ui_node_dom_and_i18n_hydration(self) -> None:
        if not page_checks.have_node():
            self.skipTest("node is not installed")
        src = WELCOME_CC.read_text(encoding="utf-8")
        js = page_checks.raw_string(src, "kScript")
        self.assertIsNotNone(js)
        assert js is not None
        self.assertIsNone(page_checks.js_syntax_error(js))

        en_catalog = json.loads(
            (I18N_LOCALES_DIR / "en.json").read_text(encoding="utf-8")
        )
        en_welcome = {k: v for k, v in en_catalog.items() if k.startswith("welcome.")}

        harness = (
            f"""
const assert = require('node:assert/strict');
const sent = [];
function makeClassList(initial) {{
  const set = new Set(initial || []);
  return {{
    add(c) {{ set.add(c); }},
    remove(c) {{ set.delete(c); }},
    contains(c) {{ return set.has(c); }},
    toggle(c, force) {{
      if (force === undefined) {{
        if (set.has(c)) {{ set.delete(c); return false; }}
        set.add(c); return true;
      }}
      if (force) set.add(c); else set.delete(c);
      return !!force;
    }},
  }};
}}
function makeEl(tag, id, i18nKey, initialText) {{
  const attrs = i18nKey ? {{ 'data-i18n': i18nKey }} : {{}};
  return {{
    tagName: (tag || 'div').toUpperCase(),
    id: id || '',
    className: '',
    classList: makeClassList(),
    disabled: false,
    textContent: initialText || '',
    href: '',
    target: '',
    rel: '',
    children: [],
    listeners: {{}},
    getAttribute(k) {{ return attrs[k] || null; }},
    focus() {{}},
    appendChild(n) {{ this.children.push(n); return n; }},
    addEventListener(ev, fn) {{ (this.listeners[ev] ||= []).push(fn); }},
    click() {{ (this.listeners.click || []).forEach(fn => fn()); }},
  }};
}}
const byId = {{
  'no-bypass-on': makeEl('button', 'no-bypass-on', 'welcome.turn_on', 'Turn on'),
  'no-bypass-off': makeEl('div', 'no-bypass-off'),
  'no-bypass-done': makeEl('p', 'no-bypass-done'),
  'earlier-on': makeEl('button', 'earlier-on'),
  'earlier-off': makeEl('div', 'earlier-off'),
  'earlier-done': makeEl('p', 'earlier-done'),
  'start': makeEl('button', 'start', 'welcome.start_browsing', 'Start browsing'),
  'import-chromium': makeEl('button', 'import-chromium'),
  'import-other': makeEl('a', 'import-other'),
  'import-bookmarks-html': makeEl(
      'button', 'import-bookmarks-html', 'welcome.import_bookmarks_html',
      'Import bookmarks.html'),
  'bookmarks-html-status': makeEl('p', 'bookmarks-html-status'),
  'open-password-manager': makeEl(
      'button', 'open-password-manager', 'welcome.import_passwords_csv',
      'Import passwords (CSV)'),
  'scan-extensions': makeEl('button', 'scan-extensions'),
  'ext-status': makeEl('p', 'ext-status'),
  'ext-list': makeEl('ul', 'ext-list'),
}};
const i18nNodes = Object.values(byId).filter(n => n.getAttribute('data-i18n'));
global.chrome = {{ send(msg, args) {{ sent.push([msg, args || []]); }} }};
global.location = {{ href: '' }};
global.document = {{
  getElementById: id => byId[id] || null,
  createElement: tag => makeEl(tag),
  querySelector: () => null,
  querySelectorAll: sel => sel === '[data-i18n]' ? i18nNodes : [],
  body: makeEl('body'),
  activeElement: null,
}};
global.window = {{ BORING_I18N: {json.dumps(en_welcome)} }};
"""
            + js
            + r"""
// 1. i18n hydration preserves English defaults on new keys & hydrates existing keys.
assert.equal(byId['import-bookmarks-html'].textContent, 'Import bookmarks.html');
assert.equal(byId['open-password-manager'].textContent, 'Import passwords (CSV)');
assert.equal(byId['start'].textContent, 'Start browsing');

// 2. Clicking Import passwords (CSV) navigates to chrome://password-manager/settings.
byId['open-password-manager'].click();
assert.equal(global.location.href, 'chrome://password-manager/settings');

// 3. Clicking Import bookmarks.html disables button and sends importBookmarksHtml.
byId['import-bookmarks-html'].click();
assert.equal(byId['import-bookmarks-html'].disabled, true);
assert.ok(sent.some(s => s[0] === 'importBookmarksHtml'));

// 4. Success callback renders imported + Reading List + duplicates via textContent.
window.loadBookmarksHtmlImportResult({
  ok: true,
  canceled: false,
  imported: 7,
  readingListCount: 2,
  skippedDuplicates: 1,
});
assert.equal(byId['import-bookmarks-html'].disabled, false);
assert.equal(byId['bookmarks-html-status'].className, 'done');
assert.ok(byId['bookmarks-html-status'].textContent.includes('7 bookmarks'));
assert.ok(byId['bookmarks-html-status'].textContent.includes('2 Reading List'));
assert.ok(byId['bookmarks-html-status'].textContent.includes('1 duplicate'));

// 5. Cancel hides status cleanly.
window.loadBookmarksHtmlImportResult({ ok: false, canceled: true });
assert.equal(byId['bookmarks-html-status'].textContent, '');
assert.equal(byId['bookmarks-html-status'].className, 'why hidden');

// 6. Error keeps raw markup strictly plain text (no innerHTML).
window.loadBookmarksHtmlImportResult({
  ok: false,
  canceled: false,
  error: 'read_failed',
  message: '<img src=x onerror=alert(1)>',
});
assert.equal(byId['bookmarks-html-status'].textContent, '<img src=x onerror=alert(1)>');

// 7. Off-the-record state disables bookmarks.html import.
window.loadWelcome({
  chromium: false,
  firefox: false,
  offTheRecord: true,
  'no-bypass': false,
  earlier: false,
});
assert.equal(byId['import-bookmarks-html'].disabled, true);
assert.ok(byId['bookmarks-html-status'].textContent.includes('regular window'));

console.log('WELCOME_W21F_DOM_OK');
"""
        )
        done = subprocess.run(
            ["node", "-e", harness],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("WELCOME_W21F_DOM_OK", done.stdout)


class Wave21FuzzerAndChromiumCompileTest(unittest.TestCase):
    def test_fuzz_bookmarks_html_standalone_and_libfuzzer_syntax(self) -> None:
        clang_cl = find_clang_cl()
        if not clang_cl:
            self.skipTest("clang-cl not installed")
        vcvars = _probe_cache.find_vcvars()
        if not vcvars:
            self.skipTest("VS 2022 headers not installed")
        env, _cl = _probe_cache._vcvars_env(vcvars)

        with tempfile.TemporaryDirectory(prefix="w21f_fuzz_", dir=temp_root()) as td:
            out_exe = Path(td) / "fuzz_bookmarks_html.exe"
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
                str(IMPORTER_CC),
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
                [str(out_exe), "--iters=1000"],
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
            self.assertIn("fuzz_bookmarks_html: OK", ran.stdout)

            # LibFuzzer mode strict /Zs /W4 /WX check.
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

    def test_chromium_159_clang_cl_zs_wx_on_importer_and_welcome(self) -> None:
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
                IMPORTER_CC,
                "obj/components/boring/importer/importer/chromium_profile_rules.obj",
            ),
            (
                WELCOME_CC,
                "obj/components/boring/welcome/welcome/welcome_ui.obj",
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
