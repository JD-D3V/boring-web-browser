// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_CLIPBOARD_GUARD_H_
#define COMPONENTS_BORING_GUARDS_CLIPBOARD_GUARD_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "components/boring/clipboard_shield/clipboard_shield.h"

#if !defined(BORING_CLIPBOARD_GUARD_STANDALONE)
#include "content/public/browser/clipboard_types.h"
#include "ui/base/clipboard/clipboard_metadata.h"
#endif  // !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

namespace boring {
namespace guards {

// Pure decision output combining ClickFix shell-command detection, copy-hijack
// (crypto/IBAN/bidi/ANSI/newline pastejacking) analysis, and digest-checked
// sensitive clipboard auto-clear planning. Never stores or returns plaintext
// secrets (only the SHA-256 digest inside `auto_clear_plan`).
struct ClipboardCopyAssessment {
  bool blocked = false;
  bool show_warning = false;
  bool is_command = false;
  bool is_hijack = false;
  bool is_sensitive = false;

  clipboard_shield::HijackAnalysis hijack;
  clipboard_shield::ClipboardAutoClearPlan auto_clear_plan;

  // Plain-language warning and safe replacement text (ASCII/UTF-8, zero em
  // dashes). Empty when unused.
  std::string warning_message;
  std::string replacement_text;
};

// Evaluates a web page clipboard write against:
//   1. ClickFix / FileFix shell command detection (`LooksLikeShellCommand`).
//   2. Copy-hijack / pastejacking detection (`AnalyzeCopyHijack`) when the
//      page alters selected text (crypto address swap, IBAN swap, bidi/ANSI
//      injection, bare CR overwrite, or hidden shell command/newlines).
//   3. Sensitive secret auto-clear scheduling (`CreateAutoClearPlan`), storing
//      only the SHA-256 digest (never plaintext).
ClipboardCopyAssessment AssessClipboardCopy(
    std::string_view selected_utf8,
    std::string_view clipboard_text_utf8,
    std::string_view clipboard_html_utf8,
    bool strong_context,
    clipboard_shield::CopyContext copy_context,
    int64_t now_ms,
    clipboard_shield::ClipboardAutoClearPolicy auto_clear_policy = {});

// Returns true when `clipboard_text_utf8` must be redacted instead of logged
// (e.g. copied from a password field or classified as an API key, seed phrase,
// or payment card). Scrubs any transient digest and never logs plaintext.
bool ShouldRedactClipboardTextForLog(
    std::string_view clipboard_text_utf8,
    clipboard_shield::CopyContext copy_context);

#if !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

// The ClickFix and Clipboard Shield guard. Called from
// ChromeContentBrowserClient::IsClipboardCopyAllowedByPolicy(), which
// every write to the clipboard from a page goes through, before Chromium
// writes it.
//
// When the page is putting a command on the clipboard for the person to
// paste into Windows (see shell_command.h) or silently hijacking selected
// text (swapping a crypto/IBAN address or injecting bidi/ANSI/newline
// pastejacking payloads), this returns a harmless plain-text replacement and
// puts a quiet warning bar on the tab. A page that is fullscreen is taken out
// of fullscreen first, so the bar can be seen.
//
// When a non-blocked copy contains sensitive secret material (password field,
// API token, BIP-39 seed phrase, or payment card), this arms a per-profile
// digest-verified auto-clear timer that clears the clipboard after the TTL
// only if the clipboard's SHA-256 still matches. Plaintext secrets are never
// logged or stored.
//
// Returns nothing for ordinary copies, pages that are not on the web, and a
// profile with "Warn about scam tricks" off.
std::optional<std::u16string> CheckClipboardCopy(
    const content::ClipboardEndpoint& source,
    const ui::ClipboardMetadata& metadata,
    const content::ClipboardPasteData& data);

// Test only. With --boring-guards-test-clipboard, runs the guard, logs the
// text that would have been written ("boring-guards: clipboard: " and a
// JSON string, redacting sensitive secrets) and returns true, and the caller
// drops the copy. Without the switch, or when the page is not on localhost,
// it returns false and does nothing.
bool SwallowClipboardCopyForTest(const content::ClipboardEndpoint& source,
                                 const ui::ClipboardMetadata& metadata,
                                 const content::ClipboardPasteData& data);

#endif  // !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_CLIPBOARD_GUARD_H_
