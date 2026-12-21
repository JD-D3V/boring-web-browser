// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_SHELL_COMMAND_H_
#define COMPONENTS_BORING_GUARDS_SHELL_COMMAND_H_

#include <string_view>

namespace boring {
namespace guards {

// ClickFix and FileFix: a fake "verify you are human" or "fix this error" page
// puts a command on the clipboard, then tells the person to press Win+R, open
// File Explorer's address bar, or open a terminal, paste and press Enter. That
// hands the computer to the page's author. This says whether copied text looks
// like such a command: a PowerShell, cmd or mshta one-liner, a download piped
// into iex or a shell (including curl/wget piped to sh/bash and base64-decoded
// shell payloads), an encoded blob, or one of the Windows tools scammers
// borrow (certutil, regsvr32, rundll32, msiexec, bitsadmin, wscript/cscript,
// conhost --headless, and the like).
//
// It looks for the commands themselves, wherever they sit in the text,
// because the page often adds a fake captcha or FileFix path comment around
// them, and it also normalizes cmd caret (^) and PowerShell backtick (`)
// obfuscation. Plain sentences, addresses, URLs, ordinary code and everyday
// developer commands (git, npm, pip, winget, curl fetching JSON or piping into
// jq/tar/gpg) do not match.
//
// The trade-off is on purpose and written down: one-liner remote installers
// piped straight into a shell (irm ... | iex, curl ... | sh, wget ... | bash)
// match too, because that is the exact shape ClickFix copies across Windows,
// macOS and Linux. Those are rare for most people, and the guard has its own
// switch.
//
// Plain standard C++ on purpose: tools/tests/test_scam_guards.py
// compiles this file by itself and checks it against a table. `text` is
// UTF-8.
bool LooksLikeShellCommand(std::string_view text);

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_SHELL_COMMAND_H_
