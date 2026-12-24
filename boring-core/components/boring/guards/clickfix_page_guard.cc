// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/clickfix_page_guard.h"

#include <algorithm>
#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>

namespace boring {
namespace guards {

namespace {

using View = std::string_view;

constexpr size_t kMaxPageScanBytes = 16 * 1024;
constexpr size_t kMaxHeadlineScanBytes = 512;
constexpr size_t kMinPageTextBytes = 12;
// Maximum character distance between the open step (Win+R / Ctrl+L / Explorer)
// and the paste + Enter steps in a single verification-step sequence.
constexpr size_t kStepSequenceWindow = 420;
// Maximum distance from the step sequence to lure framing text inside the
// body (framing in the overlay headline always applies to the whole overlay).
constexpr size_t kFramingWindow = 640;

char Lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsWordChar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

// Normalizes UTF-8 text: strips zero-width/bidi/soft-hyphen invisibles,
// converts fullwidth ASCII (U+FF01..U+FF5E) to ASCII, translates the Windows
// key glyph U+229E ("squared plus") to " win ", translates arrows and dashes
// to spaces, canonicalizes '+' spacing ("win+r" / "win + r" -> "win + r"),
// collapses whitespace to a single space, and lowercases ASCII.
std::string NormalizeOverlayText(View raw, size_t max_bytes) {
  if (raw.size() > max_bytes) {
    raw = raw.substr(0, max_bytes);
  }
  std::string out;
  out.reserve(raw.size() + 16);
  bool prev_space = true;

  auto push_space = [&]() {
    if (!prev_space) {
      out.push_back(' ');
      prev_space = true;
    }
  };

  auto push_ascii = [&](char c) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' ||
        c == '\f') {
      push_space();
      return;
    }
    if (c == '+') {
      push_space();
      out.push_back('+');
      out.push_back(' ');
      prev_space = true;
      return;
    }
    if (c == '>' && !out.empty() && out.back() == '-') {
      out.pop_back();
      prev_space = out.empty() || out.back() == ' ';
      push_space();
      return;
    }
    out.push_back(Lower(c));
    prev_space = false;
  };

  for (size_t i = 0; i < raw.size();) {
    const unsigned char b0 = static_cast<unsigned char>(raw[i]);
    if (b0 < 0x80) {
      push_ascii(static_cast<char>(b0));
      ++i;
      continue;
    }
    // 2-byte UTF-8: NBSP (U+00A0) and soft hyphen (U+00AD).
    if (b0 == 0xC2 && i + 1 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      if (b1 == 0xA0) {
        push_space();
        i += 2;
        continue;
      }
      if (b1 == 0xAD) {
        i += 2;
        continue;
      }
    }
    // 3-byte UTF-8 symbols, arrows, dashes, smart quotes, zero-width chars.
    if (b0 == 0xE2 && i + 2 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);
      // Zero-width U+200B..U+200F and bidi U+202A..U+202E.
      if (b1 == 0x80 &&
          ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) {
        i += 3;
        continue;
      }
      // Word joiner / invisible isolates U+2060..U+2069.
      if (b1 == 0x81 && b2 >= 0xA0 && b2 <= 0xA9) {
        i += 3;
        continue;
      }
      // En dash U+2013, em dash U+2014 -> space.
      if (b1 == 0x80 && (b2 == 0x93 || b2 == 0x94)) {
        push_space();
        i += 3;
        continue;
      }
      // Smart quotes U+2018..U+201D.
      if (b1 == 0x80 && (b2 == 0x98 || b2 == 0x99)) {
        push_ascii('\'');
        i += 3;
        continue;
      }
      if (b1 == 0x80 && (b2 == 0x9C || b2 == 0x9D)) {
        push_ascii('"');
        i += 3;
        continue;
      }
      // Right arrow U+2192 (E2 86 92) and heavy arrows U+279C..U+27A4.
      if ((b1 == 0x86 && b2 == 0x92) ||
          (b1 == 0x9E && b2 >= 0x9C && b2 <= 0xA4)) {
        push_space();
        i += 3;
        continue;
      }
      // Windows key glyph U+229E (squared plus: E2 8A 9E) -> " win ".
      if (b1 == 0x8A && b2 == 0x9E) {
        push_space();
        out.append("win");
        prev_space = false;
        push_space();
        i += 3;
        continue;
      }
      // macOS command glyph U+2318 (E2 8C 98) -> " cmd ".
      if (b1 == 0x8C && b2 == 0x98) {
        push_space();
        out.append("cmd");
        prev_space = false;
        push_space();
        i += 3;
        continue;
      }
    }
    // Ideographic space U+3000 (E3 80 80).
    if (b0 == 0xE3 && i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i + 1]) == 0x80 &&
        static_cast<unsigned char>(raw[i + 2]) == 0x80) {
      push_space();
      i += 3;
      continue;
    }
    // BOM U+FEFF and fullwidth ASCII U+FF01..U+FF5E.
    if (b0 == 0xEF && i + 2 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);
      if (b1 == 0xBB && b2 == 0xBF) {
        i += 3;
        continue;
      }
      if (b1 == 0xBC && b2 >= 0x81 && b2 <= 0xBF) {
        push_ascii(static_cast<char>(b2 - 0x60));
        i += 3;
        continue;
      }
      if (b1 == 0xBD && b2 >= 0x80 && b2 <= 0x9E) {
        push_ascii(static_cast<char>(b2 - 0x20));
        i += 3;
        continue;
      }
    }
    out.push_back(static_cast<char>(b0));
    prev_space = false;
    ++i;
  }
  while (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

size_t FindPhrase(View text, View phrase, size_t from = 0) {
  if (phrase.empty()) {
    return View::npos;
  }
  const bool left_word = IsWordChar(phrase.front());
  const bool right_word = IsWordChar(phrase.back());
  while ((from = text.find(phrase, from)) != View::npos) {
    const bool before_ok =
        !left_word || from == 0 || !IsWordChar(text[from - 1]);
    const size_t end = from + phrase.size();
    const bool after_ok =
        !right_word || end >= text.size() || !IsWordChar(text[end]);
    if (before_ok && after_ok) {
      return from;
    }
    ++from;
  }
  return View::npos;
}

size_t FindFirstPhrase(View text,
                       std::initializer_list<View> phrases,
                       size_t from = 0) {
  size_t best = View::npos;
  for (View phrase : phrases) {
    const size_t at = FindPhrase(text, phrase, from);
    if (at != View::npos && (best == View::npos || at < best)) {
      best = at;
    }
  }
  return best;
}

bool HasPhraseAny(View text, std::initializer_list<View> phrases) {
  return FindFirstPhrase(text, phrases) != View::npos;
}

bool HasLureFraming(View text) {
  return HasPhraseAny(
      text,
      {
          // Fake CAPTCHA / human verification pretexts.
          "verify you are human",      "verify you're human",
          "verify that you are human", "verify that you're human",
          "prove you are human",       "prove you're human",
          "confirm you are human",     "confirm you're human",
          "i am not a robot",          "i'm not a robot",
          "not a robot",               "human verification",
          "human check",               "robot check",
          "bot check",                 "anti-bot",
          "captcha",                   "recaptcha",
          "cloudflare verification",   "cloudflare security check",
          "cloudflare human",          "cloudflare ray id",
          "ray id",                    "verification steps",
          "verification step",         "verification code",
          "verification id",           "verification required",
          "complete verification",     "complete the verification",
          "manual verification",       "security verification",
          "security check",            "browser check",
          "checking your browser",     "verify your browser",
          "verify your device",        "verify your identity",
          "verify your session",       "unusual traffic",
          "ddos protection",
          // Fake error / browser-fix / document-unlock pretexts.
          "fix this error",            "fix the error",
          "fix your browser",          "fix chrome",
          "fix google chrome",         "fix edge",
          "install the fix",           "apply the fix",
          "repair your browser",       "missing font",
          "font wasn't found",         "cannot display this document",
          "couldn't display",          "unlock document",
          "verify to continue",        "verify to view",
          "verify to download",        "verify to access",
          "follow these steps to verify",
          "complete these steps to verify",
      });
}

// Excludes cybersecurity advisories, awareness guides, and blog posts that
// describe ClickFix / FileFix attacks rather than executing them.
bool IsEducationalOrSecurityWarningProse(View text) {
  return HasPhraseAny(
      text,
      {
          "clickfix",            "filefix",
          "social engineering",  "malware campaign",
          "phishing campaign",   "threat actor",
          "threat actors",       "attackers",
          "scammers",            "fraudsters",
          "cybercriminals",      "fake captcha",
          "fake verification",   "scam alert",
          "security advisory",   "beware of",
          "how to spot",         "how to protect",
          "protect yourself",    "never paste",
          "do not paste",        "don't paste",
          "dont paste",          "never run commands",
          "do not run commands", "don't run commands",
          "never press win",     "do not press win",
          "don't press win",     "never follow",
          "trick you into",      "tricks you into",
          "tricking users",      "tells you to press",
          "telling you to press", "asks you to press",
          "instruct users to",   "instructs victims",
          "victims to press",    "lures users",
          "luring users",        "real sites never ask",
      });
}

// Excludes Windows keyboard shortcut references and cheat sheets that list
// many unrelated hotkeys on one page.
bool LooksLikeShortcutCheatSheet(View text) {
  if (HasPhraseAny(text, {"keyboard shortcuts", "shortcut keys",
                          "hotkey list", "cheat sheet", "cheatsheet",
                          "table of shortcuts", "windows logo key + d",
                          "windows logo key + l"})) {
    return true;
  }
  int unrelated_hotkeys = 0;
  for (View key : {View("ctrl + z"), View("ctrl + s"), View("ctrl + x"),
                   View("ctrl + a"), View("ctrl + f"), View("alt + tab"),
                   View("alt + f4"), View("win + d"), View("win + l"),
                   View("win + m")}) {
    if (FindPhrase(text, key) != View::npos) {
      ++unrelated_hotkeys;
    }
  }
  return unrelated_hotkeys >= 3;
}

// Finds a paste instruction inside `window` and returns its offset, or npos.
size_t FindPasteStep(View window) {
  const size_t explicit_paste = FindFirstPhrase(
      window,
      {"ctrl + v", "control + v", "cmd + v", "command + v", "paste the",
       "paste it", "paste and", "paste command", "paste code", "paste into",
       "paste in", "paste path", "paste text", "right-click and paste",
       "right click and paste", "press paste", "then paste", "and paste",
       "paste (", ", paste", ". paste", "2. paste", "3. paste",
       "step 2: paste", "step 3: paste", "step 2 paste", "step 3 paste"});
  if (explicit_paste != View::npos) {
    return explicit_paste;
  }
  // Allow bare "paste" when paired with copy/clipboard wording in the same
  // overlay window (e.g. "1. Copy code 2. Win+R 3. Paste 4. Enter").
  const size_t bare_paste = FindPhrase(window, "paste");
  if (bare_paste != View::npos &&
      HasPhraseAny(window, {"copy", "copied", "clipboard", "press enter",
                            "hit enter", "press ok"})) {
    return bare_paste;
  }
  return View::npos;
}

bool EndsWithWord(View text, View word) {
  if (text.size() < word.size() || !text.ends_with(word)) {
    return false;
  }
  return text.size() == word.size() ||
         !IsWordChar(text[text.size() - word.size() - 1]);
}

bool StartsWithWord(View text, View word) {
  if (text.size() < word.size() || !text.starts_with(word)) {
    return false;
  }
  return text.size() == word.size() || !IsWordChar(text[word.size()]);
}

bool IsStepPunctuation(char c) {
  return c == '.' || c == '!' || c == ',' || c == ';' || c == ')' || c == ']' ||
         c == '/';
}

// Checks whether an execute / submit key step (Enter / Return / OK / Run)
// follows `paste_pos` within `window`, while rejecting ordinary English verb
// and noun uses such as "enter your verification code", "return to the
// browser", and "check the return value".
bool HasExecuteStepAfterPaste(View window, size_t paste_pos) {
  const View tail = window.substr(paste_pos);
  if (HasPhraseAny(tail,
                   {"press enter", "hit enter", "tap enter", "press the enter",
                    "press 'enter'", "press \"enter\"", "enter key",
                    "press return", "hit return", "tap return",
                    "press the return", "press 'return'", "press \"return\"",
                    "return key", "press ok", "click ok", "click run",
                    "hit ok"})) {
    return true;
  }

  // Check bare "enter" / "return" with strict key-step boundary validation.
  for (View key : {View("enter"), View("return")}) {
    const bool is_return = (key == "return");
    for (size_t at = FindPhrase(tail, key); at != View::npos;
         at = FindPhrase(tail, key, at + 1)) {
      // Inspect prefix immediately before key to reject noun forms like
      // "the return value" or "check return".
      size_t p = at;
      while (p > 0 && (tail[p - 1] == ' ' || tail[p - 1] == '\'' ||
                       tail[p - 1] == '"')) {
        --p;
      }
      const View before = tail.substr(0, p);
      if (EndsWithWord(before, "the") || EndsWithWord(before, "a") ||
          EndsWithWord(before, "check") || EndsWithWord(before, "verify") ||
          EndsWithWord(before, "see") || EndsWithWord(before, "get")) {
        continue;
      }

      size_t after_pos = at + key.size();
      while (after_pos < tail.size() &&
             (tail[after_pos] == '\'' || tail[after_pos] == '"')) {
        ++after_pos;
      }
      while (after_pos < tail.size() && tail[after_pos] == ' ') {
        ++after_pos;
      }
      // End of text or closing punctuation (e.g. "Ctrl+V -> Enter",
      // "then Ctrl+V, then Enter.", "3. Enter").
      if (after_pos >= tail.size() || IsStepPunctuation(tail[after_pos])) {
        return true;
      }
      const View after = tail.substr(after_pos);
      if (StartsWithWord(after, "key") || StartsWithWord(after, "button")) {
        return true;
      }
      // Allow "enter to verify/continue/confirm/complete/..." (never
      // "enter your verification code" or "return to the browser").
      if (!is_return &&
          (StartsWithWord(after, "to verify") ||
           StartsWithWord(after, "to continue") ||
           StartsWithWord(after, "to confirm") ||
           StartsWithWord(after, "to complete") ||
           StartsWithWord(after, "to proceed") ||
           StartsWithWord(after, "to finish") ||
           StartsWithWord(after, "to run") ||
           StartsWithWord(after, "to unlock") ||
           StartsWithWord(after, "to open") ||
           StartsWithWord(after, "to view") ||
           StartsWithWord(after, "to access") ||
           StartsWithWord(after, "to download") ||
           StartsWithWord(after, "to fix"))) {
        return true;
      }
    }
  }
  return false;
}

// Evaluates whether a detected execution-surface anchor at `anchor_pos` is
// part of a full multi-signal ClickFix / FileFix verification step sequence.
bool MatchesLureSequenceAt(View body,
                           bool headline_has_framing,
                           size_t anchor_pos) {
  const size_t seq_start = anchor_pos > 140 ? anchor_pos - 140 : 0;
  const size_t seq_end =
      std::min(body.size(), anchor_pos + kStepSequenceWindow);
  const View seq_window = body.substr(seq_start, seq_end - seq_start);

  const size_t paste_pos = FindPasteStep(seq_window);
  if (paste_pos == View::npos) {
    return false;
  }
  if (!HasExecuteStepAfterPaste(seq_window, paste_pos)) {
    return false;
  }

  const size_t frame_start =
      anchor_pos > kFramingWindow ? anchor_pos - kFramingWindow : 0;
  const size_t frame_end =
      std::min(body.size(), anchor_pos + kFramingWindow);
  const View frame_window = body.substr(frame_start, frame_end - frame_start);

  if (!headline_has_framing && !HasLureFraming(frame_window)) {
    return false;
  }
  if (IsEducationalOrSecurityWarningProse(frame_window)) {
    return false;
  }
  return true;
}

bool HasClickFixRunSurface(View body, bool headline_has_framing) {
  static constexpr View kRunDialogAnchors[] = {
      "win + r",         "windows + r",      "windows key + r",
      "windows logo key + r", "win key + r", "winkey + r",
      "windows button + r", "win button + r", "win-r",
      "windows-r",       "run dialog",       "run box",
      "run window",      "windows run",      "open run",
      "press windows and r", "press win and r",
      "hold windows and press r", "hold win and press r",
      "win + x",         "windows + x",      "open powershell",
      "open terminal",   "open command prompt",
  };
  for (View anchor : kRunDialogAnchors) {
    for (size_t at = FindPhrase(body, anchor); at != View::npos;
         at = FindPhrase(body, anchor, at + 1)) {
      if (MatchesLureSequenceAt(body, headline_has_framing, at)) {
        return true;
      }
    }
  }
  return false;
}

bool HasFileFixExplorerSurface(View body, bool headline_has_framing) {
  // Direct Explorer address-bar focus shortcut or explicit Explorer address
  // bar wording.
  static constexpr View kDirectFileFixAnchors[] = {
      "ctrl + l",
      "control + l",
      "explorer address bar",
      "explorer's address bar",
      "address bar in file explorer",
      "address bar of file explorer",
      "file explorer address bar",
      "windows explorer address bar",
  };
  for (View anchor : kDirectFileFixAnchors) {
    for (size_t at = FindPhrase(body, anchor); at != View::npos;
         at = FindPhrase(body, anchor, at + 1)) {
      if (anchor == "ctrl + l" || anchor == "control + l") {
        const size_t start = at > 140 ? at - 140 : 0;
        const size_t end = std::min(body.size(), at + kStepSequenceWindow);
        const View window = body.substr(start, end - start);
        if (!HasPhraseAny(window, {"file explorer", "windows explorer",
                                   "explorer"}) &&
            HasPhraseAny(window, {"browser address bar", "paste the url",
                                  "paste a url", "paste a copied url",
                                  "copy the url", "copy the page url",
                                  "copy page url", "select the url",
                                  "select the page url", "reload the page"})) {
          continue;
        }
      }
      if (MatchesLureSequenceAt(body, headline_has_framing, at)) {
        return true;
      }
    }
  }

  // Two-part FileFix anchor: File Explorer / upload dialog + address bar /
  // Alt+D / F4 / paste-path cue within the same step window.
  static constexpr View kExplorerAnchors[] = {
      "file explorer",    "windows explorer", "open explorer",
      "upload dialog",    "file dialog",      "open file dialog",
      "choose file dialog", "win + e",        "windows + e",
      "windows key + e",
  };
  for (View anchor : kExplorerAnchors) {
    for (size_t at = FindPhrase(body, anchor); at != View::npos;
         at = FindPhrase(body, anchor, at + 1)) {
      const size_t start = at > 140 ? at - 140 : 0;
      const size_t end = std::min(body.size(), at + kStepSequenceWindow);
      const View window = body.substr(start, end - start);
      if (HasPhraseAny(window, {"address bar", "location bar", "path bar",
                                "navigation bar", "alt + d", "f4", "ctrl + l",
                                "paste the path", "paste path",
                                "copy the path", "copy path"}) &&
          MatchesLureSequenceAt(body, headline_has_framing, at)) {
        return true;
      }
    }
  }

  // Alt+D paired directly with address bar / explorer / path paste.
  for (size_t at = FindPhrase(body, "alt + d"); at != View::npos;
       at = FindPhrase(body, "alt + d", at + 1)) {
    const size_t start = at > 140 ? at - 140 : 0;
    const size_t end = std::min(body.size(), at + kStepSequenceWindow);
    const View window = body.substr(start, end - start);
    if (HasPhraseAny(window, {"explorer", "address bar", "file", "path"}) &&
        MatchesLureSequenceAt(body, headline_has_framing, at)) {
      return true;
    }
  }

  return false;
}

}  // namespace

ClickFixPageResult ClassifyClickFixPage(std::string_view page_text,
                                        std::string_view headline) {
  ClickFixPageResult result;
  if (page_text.size() + headline.size() < kMinPageTextBytes) {
    return result;
  }

  const std::string norm_headline =
      NormalizeOverlayText(headline, kMaxHeadlineScanBytes);
  const std::string norm_body =
      NormalizeOverlayText(page_text, kMaxPageScanBytes);
  if (norm_body.size() < kMinPageTextBytes &&
      norm_headline.size() < kMinPageTextBytes) {
    return result;
  }

  // Whole-overlay headline exclusions for security articles and shortcut lists.
  if (IsEducationalOrSecurityWarningProse(norm_headline) ||
      LooksLikeShortcutCheatSheet(norm_headline) ||
      LooksLikeShortcutCheatSheet(norm_body)) {
    return result;
  }

  const bool headline_has_framing = HasLureFraming(norm_headline);

  // Combine headline and body only when the body alone is empty; otherwise
  // scan body while letting headline satisfy the framing requirement.
  const View scan_text = norm_body.empty() ? View(norm_headline)
                                           : View(norm_body);

  if (HasClickFixRunSurface(scan_text, headline_has_framing)) {
    result.is_clickfix = true;
    result.kind = ClickFixPageKind::kClickFixRunDialog;
    result.reason =
        "This page asks you to press Win+R, paste, and press Enter as a fake "
        "verification step. Real sites never ask you to run commands in "
        "Windows.";
    return result;
  }

  if (HasFileFixExplorerSurface(scan_text, headline_has_framing)) {
    result.is_clickfix = true;
    result.kind = ClickFixPageKind::kFileFixExplorerBar;
    result.reason =
        "This page asks you to paste into the File Explorer address bar as a "
        "fake verification step. Real sites never ask you to run paths or "
        "commands in File Explorer.";
    return result;
  }

  return result;
}

}  // namespace guards
}  // namespace boring
