// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_GUARDS_CLICKFIX_PAGE_GUARD_H_
#define COMPONENTS_BORING_GUARDS_CLICKFIX_PAGE_GUARD_H_

#include <string>
#include <string_view>

namespace boring {
namespace guards {

// Pure C++20 classifier (zero //chrome/, //content/, //base/, or regex
// engine dependencies) that detects on-page ClickFix and FileFix fake-CAPTCHA /
// verification-step overlays BEFORE any clipboard copy occurs:
//   - ClickFix: fake human check / browser fix telling the visitor to press
//     Win+R (or open Run / PowerShell / Terminal), paste (Ctrl+V), and press
//     Enter.
//   - FileFix: fake human check / document verification telling the visitor to
//     open File Explorer's address bar (Ctrl+L / Alt+D / File Explorer address
//     bar), paste (Ctrl+V), and press Enter.
//
// Requires a multi-signal lure structure (deceptive verification/CAPTCHA/fix
// framing + execution-surface open step + paste-and-execute step sequence,
// bounded by proximity and excluding documentation, shortcut cheat sheets, and
// security-awareness prose) to maintain 0% false positives on legitimate
// Windows documentation and tutorials.

enum class ClickFixPageKind {
  kNone = 0,
  kClickFixRunDialog,
  kFileFixExplorerBar,
};

struct ClickFixPageResult {
  bool is_clickfix = false;
  ClickFixPageKind kind = ClickFixPageKind::kNone;
  std::string reason;
};

ClickFixPageResult ClassifyClickFixPage(std::string_view page_text,
                                        std::string_view headline = {});

}  // namespace guards
}  // namespace boring

#endif  // COMPONENTS_BORING_GUARDS_CLICKFIX_PAGE_GUARD_H_
