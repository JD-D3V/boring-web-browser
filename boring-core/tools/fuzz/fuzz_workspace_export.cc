// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/notes/notes_store.h"
#include "components/boring/workspaces/workspace_export.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool IsAllowedHttpOrHttpsUrl(std::string_view url) {
  if (!url.starts_with("http://") && !url.starts_with("https://")) {
    return false;
  }
  const size_t sep = url.find("://");
  const std::string_view rest = url.substr(sep + 3u);
  const size_t end = rest.find_first_of("/?#");
  const std::string_view authority =
      end == std::string_view::npos ? rest : rest.substr(0u, end);
  if (authority.empty() || authority.find('@') != std::string_view::npos ||
      authority.find('\\') != std::string_view::npos) {
    return false;
  }
  for (unsigned char c : url) {
    if (c <= 0x20u || c == 0x7Fu) {
      return false;
    }
  }
  return true;
}

void VerifyBundleInvariants(
    const boring::workspaces::WorkspaceExportBundle& bundle) {
  if (bundle.workspaces.size() > boring::workspaces::kMaxImportedWorkspaces) {
    std::abort();
  }
  std::set<std::string> seen_ws_ids;
  for (const boring::workspaces::ExportedWorkspace& ws : bundle.workspaces) {
    if (ws.id.empty() || !seen_ws_ids.insert(ws.id).second) {
      std::abort();
    }
    if (ws.name.empty() ||
        ws.name.size() > boring::workspaces::kMaxExportedNameBytes ||
        ws.tabs.size() > boring::workspaces::kMaxImportedTabsPerWorkspace) {
      std::abort();
    }
    std::set<std::string> seen_urls;
    for (const boring::workspaces::ExportedTab& tab : ws.tabs) {
      if (!IsAllowedHttpOrHttpsUrl(tab.url) ||
          tab.url.size() > boring::workspaces::kMaxExportedUrlBytes ||
          tab.title.size() > boring::workspaces::kMaxExportedTitleBytes) {
        std::abort();
      }
      if (!seen_urls.insert(tab.url).second) {
        std::abort();
      }
    }
  }
}

void VerifyNotesStoreInvariants(const boring::notes::NotesStore& store) {
  if (store.size() > boring::notes::kMaxNotes) {
    std::abort();
  }
  std::set<std::string> seen_ids;
  for (const boring::notes::NoteEntry& note : store.raw_notes()) {
    if (!boring::notes::IsValidNoteId(note.id) ||
        !seen_ids.insert(note.id).second) {
      std::abort();
    }
    if (note.title.size() > boring::notes::kMaxNoteTitleBytes ||
        note.body.size() > boring::notes::kMaxNoteBodyBytes) {
      std::abort();
    }
    if (note.scope == boring::notes::NoteScope::kGeneral) {
      if (!note.url.empty() || !note.origin.empty()) {
        std::abort();
      }
    } else if (note.scope == boring::notes::NoteScope::kPage) {
      if (!IsAllowedHttpOrHttpsUrl(note.url) ||
          !IsAllowedHttpOrHttpsUrl(note.origin)) {
        std::abort();
      }
    } else if (note.scope == boring::notes::NoteScope::kOrigin) {
      if (!note.url.empty() || !IsAllowedHttpOrHttpsUrl(note.origin)) {
        std::abort();
      }
    }
  }

  const std::string serialized = boring::notes::SerializeNotesStore(store);
  if (serialized.size() > boring::notes::kMaxNotesFileBytes) {
    std::abort();
  }
  const boring::notes::NotesParseResult reparsed =
      boring::notes::ParseNotesJson(serialized);
  if (!reparsed.ok() || reparsed.store.size() != store.size()) {
    std::abort();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const std::string_view bounded =
      input.substr(0u, size < 8192u ? size : 8192u);

  // 1. URL sanitization & HTML escaping invariants.
  const std::string clean_ws_url =
      boring::workspaces::SanitizeExportUrl(bounded);
  if (!clean_ws_url.empty()) {
    if (!IsAllowedHttpOrHttpsUrl(clean_ws_url) ||
        boring::workspaces::SanitizeExportUrl(clean_ws_url) != clean_ws_url) {
      std::abort();
    }
  }
  const boring::notes::CanonicalNoteUrl canon_note =
      boring::notes::CanonicalizeNoteUrl(bounded);
  if (canon_note.ok) {
    if (!IsAllowedHttpOrHttpsUrl(canon_note.url) ||
        !IsAllowedHttpOrHttpsUrl(canon_note.origin)) {
      std::abort();
    }
  }

  const std::string escaped =
      boring::workspaces::EscapeHtmlAttributeAndText(bounded);
  for (char c : escaped) {
    if (c == '<' || c == '>' || c == '"' || c == '\'') {
      std::abort();
    }
  }

  const std::string fname =
      boring::workspaces::SanitizeWorkspaceExportFilename(
          bounded, boring::workspaces::WorkspaceExportFormat::kHtml);
  if (fname.empty() || fname.find('/') != std::string::npos ||
      fname.find('\\') != std::string::npos ||
      fname.find("..") != std::string::npos) {
    std::abort();
  }

  // 2. Workspace JSON, HTML, Markdown, and Auto importers + round-trip exports.
  const boring::workspaces::WorkspaceImportResult json_res =
      boring::workspaces::ImportWorkspaceJson(input);
  VerifyBundleInvariants(json_res.bundle);

  const boring::workspaces::WorkspaceImportResult html_res =
      boring::workspaces::ImportWorkspaceHtml(input);
  VerifyBundleInvariants(html_res.bundle);

  const boring::workspaces::WorkspaceImportResult md_res =
      boring::workspaces::ImportWorkspaceMarkdown(input);
  VerifyBundleInvariants(md_res.bundle);

  const boring::workspaces::WorkspaceImportResult auto_res =
      boring::workspaces::ImportWorkspaceAuto(input);
  VerifyBundleInvariants(auto_res.bundle);

  if (auto_res.ok() && !auto_res.bundle.workspaces.empty()) {
    const std::string exp_json =
        boring::workspaces::ExportWorkspacesToJson(auto_res.bundle);
    const boring::workspaces::WorkspaceImportResult re_json =
        boring::workspaces::ImportWorkspaceJson(exp_json);
    if (!re_json.ok()) {
      std::abort();
    }
    VerifyBundleInvariants(re_json.bundle);

    const std::string exp_html =
        boring::workspaces::ExportWorkspacesToHtml(auto_res.bundle);
    if (exp_html.find("<script") != std::string::npos ||
        exp_html.find("<SCRIPT") != std::string::npos ||
        exp_html.find("HREF=\"javascript:") != std::string::npos ||
        exp_html.find("HREF=\"data:") != std::string::npos ||
        exp_html.find("HREF=\"file:") != std::string::npos) {
      std::abort();
    }
    const boring::workspaces::WorkspaceImportResult re_html =
        boring::workspaces::ImportWorkspaceHtml(exp_html);
    VerifyBundleInvariants(re_html.bundle);

    const std::string exp_md =
        boring::workspaces::ExportWorkspacesToMarkdown(auto_res.bundle);
    const boring::workspaces::WorkspaceImportResult re_md =
        boring::workspaces::ImportWorkspaceMarkdown(exp_md);
    VerifyBundleInvariants(re_md.bundle);
  }

  // 3. NotesStore JSON parse + round-trip serialization + search invariants.
  const boring::notes::NotesParseResult notes_res =
      boring::notes::ParseNotesJson(input);
  VerifyNotesStoreInvariants(notes_res.store);
  (void)notes_res.store.SearchNotes(bounded.substr(0u, size < 64u ? size : 64u),
                                    10u);
  (void)notes_res.store.FindNotesForUrl(bounded);

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Workspace JSON seeds (valid, XSS payloads, newer schema, bad URLs).
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"exported_at_ms\":1700000000000,\"workspaces\":[{"
      "\"id\":\"work\",\"name\":\"Work <script>alert(1)</script>\","
      "\"icon_id\":\"briefcase\",\"accent_id\":\"indigo\",\"is_default\":true,"
      "\"tabs\":[{\"url\":\"https://user:pass@docs.example.invalid/guide\","
      "\"title\":\"Guide\",\"pinned\":true},{\"url\":\"javascript:alert(1)\","
      "\"title\":\"Bad\"}]}]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":99,\"workspaces\":[]}"));

  // Netscape Bookmark HTML seeds (valid + entity-obfuscated XSS + scripts).
  seeds.push_back(boring::fuzz::BytesFromString(
      "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<DL><p>\n"
      "<DT><H3 DATA-BORING-ICON=\"code\" DATA-BORING-ACCENT=\"teal\">"
      "Dev &amp; Ops</H3>\n<DL><p>\n"
      "<DT><A HREF=\"https://docs.example.invalid/a?x=1&amp;y=2\" "
      "DATA-BORING-PINNED=\"true\">Docs &lt;1&gt;</A>\n"
      "<DT><A HREF=\"&#106;avascript:alert(1)\">XSS</A>\n"
      "<DT><A HREF=\"data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;\">"
      "Data</A>\n<script>evil()</script>\n</DL><p>\n</DL><p>\n"));

  // Markdown workspace export seeds (valid + hostile links + nested brackets).
  seeds.push_back(boring::fuzz::BytesFromString(
      "# Boring Workspaces Export\n\n"
      "## Research [icon:book accent:emerald]\n\n"
      "### Pinned\n"
      "- [Spec \\[v1\\]](https://spec.example.invalid/a%281%29)\n\n"
      "### Tabs\n"
      "- [Evil](javascript:alert(1))\n"
      "- [Local](file:///C:/Windows/win.ini)\n"
      "- [Creds](https://alice:pw@notes.example.invalid/p)\n"));

  // NotesStore JSON seeds (page, origin, general, corrupt, newer schema).
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"notes\":[{"
      "\"id\":\"n1\",\"scope\":\"page\","
      "\"url\":\"https://user:secret@docs.example.invalid/spec#sec\","
      "\"origin\":\"https://docs.example.invalid\","
      "\"title\":\"Spec notes\",\"body\":\"- Check **bounds**\","
      "\"created_at_ms\":1000,\"updated_at_ms\":2000,\"pinned\":true},{"
      "\"id\":\"n2\",\"scope\":\"origin\",\"url\":\"\","
      "\"origin\":\"https://docs.example.invalid\","
      "\"title\":\"Site wide\",\"body\":\"General site info\","
      "\"created_at_ms\":1000,\"updated_at_ms\":1500,\"pinned\":false},{"
      "\"id\":\"n3\",\"scope\":\"general\",\"url\":\"\",\"origin\":\"\","
      "\"title\":\"Scratchpad\",\"body\":\"Todo list\","
      "\"created_at_ms\":1000,\"updated_at_ms\":1200,\"pinned\":false}]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":99,\"notes\":[]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"notes\":[{\"id\":\"bad\",\"scope\":\"page\","
      "\"url\":\"javascript:alert(1)\",\"title\":\"Bad\",\"body\":\"x\"}]}"));

  return boring::fuzz::RunStandaloneFuzzer("fuzz_workspace_export", seeds, argc,
                                           argv, 2000, 0x23a7e519ULL);
}
#endif
