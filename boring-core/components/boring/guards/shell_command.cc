// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/shell_command.h"

#include <algorithm>
#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>

namespace boring {
namespace guards {

namespace {

using View = std::string_view;

// Nothing shorter is a command worth warning about.
constexpr size_t kMinLength = 6;
constexpr size_t kMaxLength = 64 * 1024;
// Longer text is padding around something. A terminal runs what it is
// pasted, so the start and the end are looked at (see LooksLikeShellCommand).
constexpr size_t kEdge = 4 * 1024;
// How far past a command word its arguments are looked for.
constexpr size_t kReach = 4000;
// Up to this much long text is scanned whole, in overlapping windows, so a
// command padded on both sides is still found. Above it only the ends are.
constexpr size_t kScanCap = 1024 * 1024;
// Max length of one quoted segment considered in '+'-concatenation collapse.
constexpr size_t kMaxConcatPiece = 128;

char Lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAlpha(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAlnum(char c) {
  return IsAlpha(c) || IsDigit(c);
}

bool IsWordChar(char c) {
  return IsAlnum(c) || c == '_';
}

bool IsBlank(char c) {
  return c == ' ' || c == '\t';
}

bool IsCommandBoundaryBefore(View text, size_t pos) {
  while (pos > 0 && IsBlank(text[pos - 1])) {
    --pos;
  }
  if (pos == 0) {
    return true;
  }
  const char prev = text[pos - 1];
  return prev == '\n' || prev == '\r' || prev == '&' || prev == '|' ||
         prev == ';' || prev == '(' || prev == '"' || prev == '\'';
}

// The next whole word `word` at or after `from`, or npos. Whole means
// not part of a longer name: "powershell" is found in "x | powershell"
// and "C:\...\powershell.exe" but not in "windowspowershell" or
// "powershell_ise".
size_t FindWord(View text, View word, size_t from = 0) {
  while ((from = text.find(word, from)) != View::npos) {
    const bool before_ok =
        from == 0 || !(IsWordChar(text[from - 1]) || text[from - 1] == '-');
    const size_t end = from + word.size();
    const bool after_ok = end >= text.size() || !IsWordChar(text[end]);
    if (before_ok && after_ok) {
      return from;
    }
    ++from;
  }
  return View::npos;
}

bool HasWordAny(View text, std::initializer_list<View> words) {
  for (View word : words) {
    if (FindWord(text, word) != View::npos) {
      return true;
    }
  }
  return false;
}

bool Contains(View text, View part) {
  return text.find(part) != View::npos;
}

bool ContainsAny(View text, std::initializer_list<View> parts) {
  for (View part : parts) {
    if (Contains(text, part)) {
      return true;
    }
  }
  return false;
}

// What follows a command word that ends at `end`, past an optional ".exe"
// (and an optional closing quote on a quoted executable path), to the end of
// its line: a one-liner keeps its options on one line, and prose that happens
// to mention a command does not.
View After(View text, size_t end) {
  if (text.substr(end, 4) == ".exe") {
    end += 4;
  }
  if (end < text.size() && (text[end] == '"' || text[end] == '\'')) {
    ++end;
  }
  View rest = text.substr(end, kReach);
  const size_t newline = rest.find('\n');
  return newline == View::npos ? rest : rest.substr(0, newline);
}

View SkipBlanks(View text) {
  size_t i = 0;
  while (i < text.size() && IsBlank(text[i])) {
    ++i;
  }
  return text.substr(i);
}

// The line `pos` is on.
View LineAt(View text, size_t pos) {
  const size_t start = text.rfind('\n', pos);
  const size_t from = start == View::npos ? 0 : start + 1;
  const size_t stop = text.find('\n', pos);
  return text.substr(from, stop == View::npos ? View::npos : stop - from);
}

// "-w", "-enc", "-e", "/c": a dash or slash and a letter, after a blank.
bool StartsWithFlag(View rest) {
  if (rest.empty() || !IsBlank(rest[0])) {
    return false;
  }
  rest = SkipBlanks(rest);
  return rest.size() >= 2 && (rest[0] == '-' || rest[0] == '/') &&
         IsAlpha(rest[1]);
}

// Normalizes UTF-8 text into lowercase ASCII while stripping invisible
// zero-width characters (U+200B..U+200F, U+202A..U+202E, U+2060..U+2069,
// U+FEFF, soft hyphen U+00AD), converting fullwidth ASCII (U+FF01..U+FF5E ->
// 0x21..0x7E), folding NBSP / ideographic space to ASCII space, and folding
// smart quotes to ASCII quotes.
std::string NormalizeUnicodeAndLower(View raw) {
  std::string out;
  out.reserve(raw.size());
  for (size_t i = 0; i < raw.size();) {
    const unsigned char b0 = static_cast<unsigned char>(raw[i]);
    if (b0 < 0x80) {
      out.push_back(Lower(static_cast<char>(b0)));
      ++i;
      continue;
    }
    // 2-byte UTF-8: NBSP (U+00A0: C2 A0) and soft hyphen (U+00AD: C2 AD).
    if (b0 == 0xC2 && i + 1 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      if (b1 == 0xA0) {
        out.push_back(' ');
        i += 2;
        continue;
      }
      if (b1 == 0xAD) {
        i += 2;
        continue;
      }
    }
    // 3-byte UTF-8: zero-width / bidi invisibles and smart quotes.
    if (b0 == 0xE2 && i + 2 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);
      // U+200B..U+200F (ZWSP..RLM) and U+202A..U+202E (bidi overrides).
      if (b1 == 0x80 &&
          ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) {
        i += 3;
        continue;
      }
      // U+2060..U+2069 (Word Joiner and invisible formatters/isolates).
      if (b1 == 0x81 && b2 >= 0xA0 && b2 <= 0xA9) {
        i += 3;
        continue;
      }
      // Smart single quotes U+2018, U+2019.
      if (b1 == 0x80 && (b2 == 0x98 || b2 == 0x99)) {
        out.push_back('\'');
        i += 3;
        continue;
      }
      // Smart double quotes U+201C, U+201D.
      if (b1 == 0x80 && (b2 == 0x9C || b2 == 0x9D)) {
        out.push_back('"');
        i += 3;
        continue;
      }
    }
    // Ideographic fullwidth space U+3000 (E3 80 80).
    if (b0 == 0xE3 && i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i + 1]) == 0x80 &&
        static_cast<unsigned char>(raw[i + 2]) == 0x80) {
      out.push_back(' ');
      i += 3;
      continue;
    }
    // BOM / ZWNBSP U+FEFF (EF BB BF) and Fullwidth ASCII U+FF01..U+FF5E.
    if (b0 == 0xEF && i + 2 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);
      if (b1 == 0xBB && b2 == 0xBF) {
        i += 3;
        continue;
      }
      // U+FF01..U+FF3F (EF BC 81..BF) -> ASCII 0x21..0x5F.
      if (b1 == 0xBC && b2 >= 0x81 && b2 <= 0xBF) {
        out.push_back(Lower(static_cast<char>(b2 - 0x60)));
        i += 3;
        continue;
      }
      // U+FF40..U+FF5E (EF BD 80..9E) -> ASCII 0x60..0x7E.
      if (b1 == 0xBD && b2 >= 0x80 && b2 <= 0x9E) {
        out.push_back(Lower(static_cast<char>(b2 - 0x20)));
        i += 3;
        continue;
      }
    }
    out.push_back(static_cast<char>(b0));
    ++i;
  }
  return out;
}

// Strips right-side unquoted `# comment` padding on each line (keeping `<#`
// PowerShell block comments and URL `#fragment` intact) and collapses long
// runs of horizontal spaces/tabs so huge right-side padding cannot separate a
// command from its flags or exceed kReach.
std::string StripRightSideCommentAndCollapseSpaces(View text) {
  std::string out;
  out.reserve(text.size());
  char quote = '\0';
  bool in_blank_run = false;

  for (size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (c == '\r') {
      continue;
    }
    if (c == '\n') {
      while (!out.empty() && out.back() == ' ') {
        out.pop_back();
      }
      out.push_back('\n');
      quote = '\0';
      in_blank_run = false;
      continue;
    }
    if (quote != '\0') {
      if (c == quote) {
        quote = '\0';
      }
      out.push_back(c);
      in_blank_run = false;
      continue;
    }
    if (c == '"' || c == '\'') {
      // Only open a quote span when a matching quote exists on the same line,
      // so an unmatched apostrophe in prose never disables comment stripping.
      const size_t nl = text.find('\n', i + 1);
      const size_t close = text.find(c, i + 1);
      if (close != View::npos && (nl == View::npos || close < nl)) {
        quote = c;
      }
      out.push_back(c);
      in_blank_run = false;
      continue;
    }
    if (IsBlank(c)) {
      if (!in_blank_run) {
        out.push_back(' ');
        in_blank_run = true;
      }
      continue;
    }
    // Right-side `# comment` padding: `#` preceded by whitespace (or start of
    // line), excluding `<#` / `#>` PowerShell block-comment delimiters.
    if (c == '#' && (i == 0 || text[i - 1] == '\n' || IsBlank(text[i - 1])) &&
        !(i + 1 < text.size() && text[i + 1] == '>')) {
      const size_t nl = text.find('\n', i + 1);
      while (!out.empty() && out.back() == ' ') {
        out.pop_back();
      }
      if (nl == View::npos) {
        break;
      }
      i = nl - 1;
      in_blank_run = false;
      continue;
    }
    out.push_back(c);
    in_blank_run = false;
  }
  while (!out.empty() && (out.back() == ' ' || out.back() == '\n')) {
    out.pop_back();
  }
  return out;
}

// Collapses PowerShell string concatenation chains of 2+ quoted literals
// joined by `+` (e.g. 'i'+'e'+'x', 'pow' + 'ershell', "m"+"s"+"h"+"t"+"a")
// into their concatenated text, and unwraps simple call-operator wrappers like
// `&('i'+'e'+'x')` -> `iex`.
std::string CollapsePlusConcat(View text) {
  std::string out;
  out.reserve(text.size());

  auto parse_quoted = [&](size_t pos, View* content, size_t* next_pos) -> bool {
    if (pos >= text.size() || (text[pos] != '\'' && text[pos] != '"')) {
      return false;
    }
    const char q = text[pos];
    size_t j = pos + 1;
    while (j < text.size() && j - (pos + 1) <= kMaxConcatPiece) {
      const char ch = text[j];
      if (ch == '\n' || ch == '\r') {
        return false;
      }
      if (ch == q) {
        *content = text.substr(pos + 1, j - (pos + 1));
        *next_pos = j + 1;
        return true;
      }
      ++j;
    }
    return false;
  };

  for (size_t i = 0; i < text.size();) {
    if (text[i] == '\'' || text[i] == '"') {
      View first_piece;
      size_t cursor = i;
      if (parse_quoted(i, &first_piece, &cursor)) {
        std::string merged(first_piece);
        size_t pieces = 1;
        size_t end_pos = cursor;
        while (end_pos < text.size()) {
          size_t probe = end_pos;
          while (probe < text.size() && IsBlank(text[probe])) {
            ++probe;
          }
          if (probe >= text.size() || text[probe] != '+') {
            break;
          }
          ++probe;
          while (probe < text.size() && IsBlank(text[probe])) {
            ++probe;
          }
          View next_piece;
          size_t after_next = probe;
          if (!parse_quoted(probe, &next_piece, &after_next)) {
            break;
          }
          merged.append(next_piece);
          end_pos = after_next;
          ++pieces;
        }
        if (pieces >= 2) {
          out.append(merged);
          i = end_pos;
          continue;
        }
      }
    }
    out.push_back(text[i]);
    ++i;
  }

  // Unwrap PowerShell call-operator single-token invocations such as
  // `&(iex)` or `. (powershell)` produced after collapsing '+'-concatenation.
  std::string unwrapped;
  unwrapped.reserve(out.size());
  for (size_t i = 0; i < out.size(); ++i) {
    if ((out[i] == '&' || out[i] == '.') &&
        (i == 0 || !IsWordChar(out[i - 1]))) {
      size_t p = i + 1;
      while (p < out.size() && IsBlank(out[p])) {
        ++p;
      }
      if (p < out.size() && out[p] == '(') {
        size_t q = p + 1;
        while (q < out.size() && IsBlank(out[q])) {
          ++q;
        }
        const size_t tok_start = q;
        while (q < out.size() && (IsWordChar(out[q]) || out[q] == '-' ||
                                  out[q] == '.')) {
          ++q;
        }
        const size_t tok_end = q;
        while (q < out.size() && IsBlank(out[q])) {
          ++q;
        }
        if (tok_end > tok_start && q < out.size() && out[q] == ')') {
          if (!unwrapped.empty() && IsWordChar(unwrapped.back())) {
            unwrapped.push_back(' ');
          }
          unwrapped.append(out.data() + tok_start, tok_end - tok_start);
          i = q;
          continue;
        }
      }
    }
    unwrapped.push_back(out[i]);
  }
  return unwrapped;
}

// Strips cmd caret escapes (p^o^w^e^r^s^h^e^l^l), PowerShell inline backtick
// escapes (i`e`x, -`e`n`c), double-quote empty splits (m""shta), single-quote
// empty splits (p''owershell), PowerShell '+'-concatenation ('i'+'e'+'x'),
// and right-side `# comment` padding.
std::string Deobfuscate(View lowered) {
  const std::string stripped = StripRightSideCommentAndCollapseSpaces(lowered);
  std::string out;
  out.reserve(stripped.size());
  for (size_t i = 0; i < stripped.size(); ++i) {
    const char c = stripped[i];
    // Cmd caret escape: `^x` where x is printable.
    if (c == '^' && i + 1 < stripped.size() &&
        static_cast<unsigned char>(stripped[i + 1]) >= 0x20) {
      continue;
    }
    // PowerShell inline backtick escape inside a word or flag token
    // (preserves Markdown `powershell` surrounded by blanks).
    if (c == '`' && !out.empty() && i + 1 < stripped.size() &&
        (IsWordChar(out.back()) || out.back() == '-' || out.back() == '/') &&
        IsWordChar(stripped[i + 1])) {
      continue;
    }
    // Empty double-quote or single-quote splits inside a token:
    // m""shta, p''owershell, c''m''d.
    if ((c == '"' || c == '\'') && !out.empty() && IsWordChar(out.back()) &&
        i + 1 < stripped.size() && stripped[i + 1] == c) {
      size_t j = i;
      while (j + 1 < stripped.size() && stripped[j] == c &&
             stripped[j + 1] == c) {
        j += 2;
      }
      if (j < stripped.size() && IsWordChar(stripped[j])) {
        i = j - 1;
        continue;
      }
    }
    out.push_back(c);
  }
  return CollapsePlusConcat(out);
}

// powershell and pwsh: with any option, or anything in the arguments
// that downloads, decodes or runs. A bare mention is only a word.
bool PowerShellCommand(View t) {
  for (View name : {View("powershell"), View("pwsh")}) {
    for (size_t at = FindWord(t, name); at != View::npos;
         at = FindWord(t, name, at + 1)) {
      const View rest = After(t, at + name.size());
      if (StartsWithFlag(rest) ||
          HasWordAny(rest, {"iex", "iwr", "irm", "invoke-expression",
                            "invoke-webrequest", "invoke-restmethod",
                            "downloadstring", "downloadfile", "downloaddata",
                            "frombase64string", "start-process",
                            "start-bitstransfer", "new-object", "xmlhttp"})) {
        return true;
      }
    }
  }
  return false;
}

// cmd /c, cmd /k, cmd /r, cmd /v:on, and combinations with leading switches
// such as cmd /q /c or cmd /d /c.
bool CmdCommand(View t) {
  for (size_t at = FindWord(t, "cmd"); at != View::npos;
       at = FindWord(t, "cmd", at + 1)) {
    View rest = After(t, at + 3);
    if (rest.empty() || !IsBlank(rest[0])) {
      continue;
    }
    rest = SkipBlanks(rest);
    // Walk up to 4 leading cmd switches (/q, /d, /a, /u, /s, /e:on, /f:on,
    // /v:on) looking for /c, /k, /r, or /v.
    for (int step = 0; step < 4 && rest.size() >= 2 && rest[0] == '/'; ++step) {
      const char flag = rest[1];
      const bool boundary = rest.size() == 2 || !IsAlnum(rest[2]);
      if ((flag == 'c' || flag == 'k' || flag == 'r' || flag == 'v') &&
          boundary) {
        return true;
      }
      if ((flag == 'q' || flag == 'd' || flag == 'a' || flag == 'u' ||
           flag == 's' || flag == 'e' || flag == 'f') &&
          boundary) {
        size_t next = 2;
        while (next < rest.size() && !IsBlank(rest[next])) {
          ++next;
        }
        rest = SkipBlanks(rest.substr(next));
        continue;
      }
      break;
    }
  }
  return false;
}

// mshta runs a remote or inline script, which is all ClickFix needs from
// it: a web address, a script of its own, or a .hta file.
bool MshtaCommand(View t) {
  for (size_t at = FindWord(t, "mshta"); at != View::npos;
       at = FindWord(t, "mshta", at + 1)) {
    const View rest = SkipBlanks(After(t, at + 5));
    for (View target : {View("http"), View("\\\\"), View("vbscript:"),
                        View("javascript:"), View("about:"), View("file:"),
                        View("\""), View("'")}) {
      if (rest.substr(0, target.size()) == target) {
        return true;
      }
    }
    if (Contains(rest, ".hta")) {
      return true;
    }
  }
  return false;
}

// How many characters of `text` make up one command or path.
size_t WordLength(View text) {
  size_t n = 0;
  while (n < text.size() &&
         (IsWordChar(text[n]) || text[n] == '.' || text[n] == '/' ||
          text[n] == '\\' || text[n] == '-')) {
    ++n;
  }
  return n;
}

View BaseCommandName(View word) {
  const size_t slash = word.find_last_of("/\\");
  if (slash != View::npos) {
    word.remove_prefix(slash + 1);
  }
  if (word.size() > 4 && word.substr(word.size() - 4) == ".exe") {
    word.remove_suffix(4);
  }
  return word;
}

// Wrappers that commonly precede a shell after a pipe (e.g. "| sudo bash").
bool IsPipeWrapper(View word) {
  const View base = BaseCommandName(word);
  return base == "sudo" || base == "env" || base == "doas" || base == "command";
}

// Shells and evaluators that execute piped remote scripts on Windows, macOS,
// or Linux.
bool IsRunWord(View word) {
  const View base = BaseCommandName(word);
  for (View shell : {View("cmd"), View("powershell"), View("pwsh"), View("iex"),
                     View("invoke-expression"), View("sh"), View("bash"),
                     View("zsh"), View("dash"), View("ash"), View("ksh")}) {
    if (base == shell) {
      return true;
    }
  }
  return false;
}

// Something that fetches (or decodes), a "|", then something that runs what
// came through: curl ... | sh, curl ... | sudo bash, irm ... | iex,
// curl ... | powershell -.
bool PipedIntoShell(View t, size_t from) {
  const View rest = After(t, from);
  for (size_t bar = rest.find('|'); bar != View::npos;
       bar = rest.find('|', bar + 1)) {
    if (bar + 1 < rest.size() && rest[bar + 1] == '|') {
      ++bar;  // "||" is "or", not a pipe.
      continue;
    }
    View target = SkipBlanks(rest.substr(bar + 1));
    View cmd = target.substr(0, WordLength(target));
    // Skip wrappers like "sudo" or "env" and their short flags (e.g. sudo -E).
    for (int wrap = 0; wrap < 2 && IsPipeWrapper(cmd); ++wrap) {
      target = SkipBlanks(target.substr(cmd.size()));
      while (!target.empty() && target[0] == '-') {
        const size_t flag_len = WordLength(target);
        target = SkipBlanks(target.substr(flag_len));
      }
      cmd = target.substr(0, WordLength(target));
    }
    if (IsRunWord(cmd)) {
      return true;
    }
  }
  return false;
}

// curl/wget downloading a script/binary and immediately executing it via
// &&, " & ", or ; on the same line (e.g. curl -o a.bat http://... && a.bat).
bool DownloadedAndChained(View rest) {
  const bool has_url =
      Contains(rest, "http://") || Contains(rest, "https://");
  if (!has_url) {
    return false;
  }
  const bool has_output_flag =
      Contains(rest, " -o ") || Contains(rest, " -o\"") ||
      Contains(rest, " --output") || Contains(rest, " -o-") ||
      Contains(rest, " >");
  if (!has_output_flag) {
    return false;
  }
  auto check_after = [](View after_chain) {
    return HasWordAny(after_chain, {"sh", "bash", "zsh", "cmd", "powershell",
                                    "pwsh", "start", "chmod", "python",
                                    "python3", "perl", "ruby", "wscript",
                                    "cscript", "mshta"}) ||
           Contains(after_chain, ".exe") || Contains(after_chain, ".bat") ||
           Contains(after_chain, ".cmd") || Contains(after_chain, ".ps1") ||
           Contains(after_chain, ".vbs") || Contains(after_chain, ".hta") ||
           Contains(after_chain, ".sh") || Contains(after_chain, "./");
  };
  for (View sep : {View("&&"), View(";"), View(" & ")}) {
    for (size_t pos = rest.find(sep); pos != View::npos;
         pos = rest.find(sep, pos + sep.size())) {
      if (check_after(rest.substr(pos + sep.size()))) {
        return true;
      }
    }
  }
  return false;
}

bool FetchedAndRun(View t) {
  for (View tool : {View("curl"), View("wget"), View("iwr"), View("irm"),
                    View("invoke-webrequest"), View("invoke-restmethod")}) {
    for (size_t at = FindWord(t, tool); at != View::npos;
         at = FindWord(t, tool, at + 1)) {
      if (PipedIntoShell(t, at + tool.size())) {
        return true;
      }
      if ((tool == "curl" || tool == "wget") &&
          DownloadedAndChained(After(t, at + tool.size()))) {
        return true;
      }
    }
  }
  return false;
}

// /bin/bash -c "$(curl -fsSL https://...)" or sh -c "$(wget -qO- https://...)".
bool ShellSubshellFetch(View t) {
  for (View shell : {View("bash"), View("sh"), View("zsh"), View("dash")}) {
    for (size_t at = FindWord(t, shell); at != View::npos;
         at = FindWord(t, shell, at + 1)) {
      const View rest = After(t, at + shell.size());
      if (!Contains(rest, " -c ") && !Contains(rest, " -c\"") &&
          !Contains(rest, " -c'")) {
        continue;
      }
      const bool has_subshell =
          Contains(rest, "$(") || Contains(rest, "`");
      if (has_subshell && HasWordAny(rest, {"curl", "wget"}) &&
          (Contains(rest, "http://") || Contains(rest, "https://"))) {
        return true;
      }
    }
  }
  return false;
}

// macOS / Linux ClickFix pattern: echo <b64> | base64 -d | bash (or -D /
// --decode piped into sh/bash/zsh/powershell).
bool Base64PipedToShell(View t) {
  for (size_t at = FindWord(t, "base64"); at != View::npos;
       at = FindWord(t, "base64", at + 1)) {
    const View rest = After(t, at + 6);
    if ((Contains(rest, " -d") || Contains(rest, " --decode")) &&
        PipedIntoShell(t, at + 6)) {
      return true;
    }
  }
  return false;
}

// iex and Invoke-Expression run text as code. Alone the word is a stock
// ticker, so it needs a pipe in front of it or a download on its line.
bool InvokeExpression(View t) {
  for (View name : {View("iex"), View("invoke-expression")}) {
    for (size_t at = FindWord(t, name); at != View::npos;
         at = FindWord(t, name, at + 1)) {
      size_t i = at;
      while (i > 0 && IsBlank(t[i - 1])) {
        --i;
      }
      if (i > 0 && t[i - 1] == '|') {
        return true;
      }
      const View line = LineAt(t, at);
      if (HasWordAny(line, {"irm", "iwr", "invoke-restmethod",
                            "invoke-webrequest", "downloadstring",
                            "downloaddata", "new-object",
                            "frombase64string"}) ||
          Contains(line, "http://") || Contains(line, "https://")) {
        return true;
      }
    }
  }
  return false;
}

// Dangerous Windows URI handlers abused by ClickFix / FileFix:
//   ms-msdt:/id PCWDiagnostic ...
//   search-ms:displayname=...&crumb=location:\\evil\share
bool DangerousProtocolHandler(View t) {
  for (View scheme : {View("ms-msdt:"), View("search-ms:")}) {
    for (size_t at = t.find(scheme); at != View::npos;
         at = t.find(scheme, at + 1)) {
      const bool before_ok =
          at == 0 || !(IsWordChar(t[at - 1]) || t[at - 1] == '-');
      const size_t after_pos = at + scheme.size();
      if (!before_ok || after_pos >= t.size()) {
        continue;
      }
      const char next = t[after_pos];
      // Require an actual payload argument after ':' so plain docs prose such
      // as "The ms-msdt: protocol was deprecated" never triggers.
      if (static_cast<unsigned char>(next) > 0x20 && next != ')' &&
          next != ',' && next != '.' && next != ';' && next != '"' &&
          next != '\'') {
        return true;
      }
    }
  }
  return false;
}

bool HasWebDavHostTag(View host) {
  const size_t at = host.find('@');
  if (at == View::npos || at == 0 || at + 1 >= host.size()) {
    return false;
  }
  const View tag = host.substr(at + 1);
  if (tag.starts_with("ssl")) {
    return tag.size() == 3 || tag[3] == '@';
  }
  // @<port> (e.g. @80, @443, @8080) or @<port>@ssl.
  size_t digits = 0;
  while (digits < tag.size() && IsDigit(tag[digits])) {
    ++digits;
  }
  return digits > 0 && (digits == tag.size() || tag[digits] == '@');
}

bool EndsWithExecutablePayloadExt(View path) {
  static constexpr View kPayloadExts[] = {
      ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",  ".jse",
      ".hta", ".lnk", ".scr", ".com", ".msi", ".msc", ".wsf", ".wsh",
      ".pif", ".cpl", ".dll", ".chm", ".reg", ".jar", ".sct",
  };
  for (View ext : kPayloadExts) {
    if (path.size() > ext.size() &&
        path.substr(path.size() - ext.size()) == ext) {
      return true;
    }
  }
  return false;
}

// FileFix WebDAV and UNC executable paths pasted into File Explorer's address
// bar or Run dialog (e.g. \\host@SSL\DavWWWRoot\..., \\evil\share\a.exe).
// Ordinary document share paths such as \\fileserver\shared\documents\Q3.pdf
// do not trigger.
bool FileFixWebDavOrUncPayload(View t) {
  for (size_t at = t.find("\\\\"); at != View::npos;
       at = t.find("\\\\", at + 2)) {
    // Reject escaped backslashes inside a path or after a word/colon.
    if (at > 0 &&
        (t[at - 1] == '\\' || t[at - 1] == ':' || IsWordChar(t[at - 1]))) {
      continue;
    }
    const char opener =
        (at > 0 && (t[at - 1] == '"' || t[at - 1] == '\'')) ? t[at - 1] : '\0';
    const size_t host_start = at + 2;
    size_t host_end = host_start;
    while (host_end < t.size()) {
      const char c = t[host_end];
      if (IsAlnum(c) || c == '.' || c == '-' || c == '_' || c == '@' ||
          c == ':') {
        ++host_end;
      } else {
        break;
      }
    }
    if (host_end == host_start || host_end >= t.size() || t[host_end] != '\\') {
      continue;
    }
    const View host = t.substr(host_start, host_end - host_start);
    size_t path_end = host_end + 1;
    while (path_end < t.size() && path_end - at < kReach) {
      const char c = t[path_end];
      if (c == '\n' || c == '\r') {
        break;
      }
      if (opener != '\0') {
        if (c == opener) {
          break;
        }
      } else if (IsBlank(c) || c == '"' || c == '\'' || c == ';' ||
                 c == '|' || c == '&' || c == ')') {
        break;
      }
      ++path_end;
    }
    if (path_end <= host_end + 1) {
      continue;
    }
    const View share_path = t.substr(host_end, path_end - host_end);
    if (HasWebDavHostTag(host)) {
      return true;
    }
    if (Contains(share_path, "\\davwwwroot\\") ||
        share_path.ends_with("\\davwwwroot")) {
      return true;
    }
    if (EndsWithExecutablePayloadExt(share_path)) {
      return true;
    }
  }
  return false;
}

// Windows tools and active LOLBins that scammers borrow to fetch and run
// payloads. Each one counts only with the option or target that makes it do
// that, preserving 0 FP on ordinary developer snippets and documentation.
bool BorrowedTools(View t) {
  struct Tool {
    View word;
    std::initializer_list<View> signs;
  };
  const Tool tools[] = {
      {"certutil",
       {"-urlcache", "/urlcache", "-decode", "/decode", "-verifyctl",
        "/verifyctl", "http://", "https://"}},
      {"bitsadmin", {"/transfer", "-transfer", "/addfile", "-addfile"}},
      {"regsvr32", {"scrobj", "/i:", "-i:", "http://", "https://", "\\\\"}},
      {"msiexec", {"http://", "https://", "\\\\"}},
      {"rundll32",
       {"javascript:", "http://", "https://", "mshtml", "url.dll", "advpack",
        "ieadvpack", "syssetup", "zipfldr", "\\\\"}},
      {"wscript",
       {"http://", "https://", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        "//e:", "/e:", "\\\\"}},
      {"cscript",
       {"http://", "https://", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        "//e:", "/e:", "\\\\"}},
      {"conhost", {"--headless"}},
      {"pcalua", {"-a ", "/a "}},
      // Active ClickFix v2 LOLBins.
      {"certreq", {"-post", "/post", "http://", "https://"}},
      {"esentutl", {"/y", "-y", "\\\\", "http://", "https://"}},
      {"odbcconf",
       {"/a ", "-a ", "/s ", "-s ", "/f ", "-f ", "/ld ", "-ld ", "regsvr",
        ".dll", ".rsp", "\\\\", "http://", "https://"}},
      {"installutil",
       {"/u", "-u", "/logfile", "/logtoconsole", ".dll", ".exe", "\\\\",
        "http://", "https://", "%temp%", "c:\\"}},
      {"regasm",
       {"/u", "-u", "/codebase", "/tlb", ".dll", ".exe", "\\\\", "http://",
        "https://", "%temp%", "c:\\"}},
      {"regsvcs",
       {"/u", "-u", "/c ", "/fc ", ".dll", ".exe", "\\\\", "http://",
        "https://", "%temp%", "c:\\"}},
      {"scriptrunner",
       {"-appvscript", "/appvscript", ".exe", ".bat", ".cmd", ".ps1", ".vbs",
        ".hta", "\\\\", "http://", "https://"}},
  };
  for (const Tool& tool : tools) {
    for (size_t at = FindWord(t, tool.word); at != View::npos;
         at = FindWord(t, tool.word, at + 1)) {
      const View rest = After(t, at + tool.word.size());
      for (View sign : tool.signs) {
        if (Contains(rest, sign)) {
          return true;
        }
      }
    }
  }

  // hh.exe used to execute remote HTML Help / CHM payloads.
  for (size_t at = FindWord(t, "hh"); at != View::npos;
       at = FindWord(t, "hh", at + 1)) {
    if (t.substr(at + 2, 4) != ".exe") {
      continue;
    }
    const View rest = After(t, at + 2);
    if (Contains(rest, "http://") || Contains(rest, "https://") ||
        Contains(rest, ".chm")) {
      return true;
    }
  }

  // forfiles LOLBin spawning a shell or remote command.
  for (size_t at = FindWord(t, "forfiles"); at != View::npos;
       at = FindWord(t, "forfiles", at + 1)) {
    const View rest = After(t, at + 8);
    if ((Contains(rest, "/c ") || Contains(rest, "-c ")) &&
        (HasWordAny(rest, {"cmd", "powershell", "pwsh", "mshta"}) ||
         Contains(rest, "http://") || Contains(rest, "https://"))) {
      return true;
    }
  }

  // explorer.exe http / remote URL / UNC / HTA proxy launch.
  for (size_t at = FindWord(t, "explorer"); at != View::npos;
       at = FindWord(t, "explorer", at + 1)) {
    const bool has_exe = t.substr(at + 8, 4) == ".exe";
    const View rest = After(t, at + 8);
    const View trimmed = SkipBlanks(rest);
    if (has_exe) {
      if (ContainsAny(rest, {"http://", "https://", "\\\\", ".hta",
                             "ms-msdt:", "search-ms:"})) {
        return true;
      }
    } else if (IsCommandBoundaryBefore(t, at)) {
      if (trimmed.starts_with("http://") || trimmed.starts_with("https://") ||
          trimmed.starts_with("\"http://") ||
          trimmed.starts_with("\"https://") || trimmed.starts_with("\\\\")) {
        return true;
      }
    }
  }

  // wt.exe (Windows Terminal) LOLBin spawning a command or shell. Require a
  // flag, wt subcommand, immediate shell/LOLBin token, quoted executable path,
  // or URL/UNC right after wt.exe so prose such as "Use wt.exe to run
  // PowerShell or bash sessions" stays 0 FP.
  for (size_t at = FindWord(t, "wt"); at != View::npos;
       at = FindWord(t, "wt", at + 1)) {
    if (t.substr(at + 2, 4) != ".exe") {
      continue;
    }
    const View rest = After(t, at + 2);
    if (rest.empty() || !IsBlank(rest[0])) {
      continue;
    }
    if (StartsWithFlag(rest)) {
      return true;
    }
    const View trimmed = SkipBlanks(rest);
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://") ||
        trimmed.starts_with("\\\\") || trimmed.starts_with("\"") ||
        trimmed.starts_with("'") || trimmed.starts_with("c:\\")) {
      return true;
    }
    const View first_cmd = BaseCommandName(trimmed.substr(0, WordLength(trimmed)));
    for (View tok : {View("nt"), View("new-tab"), View("sp"),
                     View("split-pane"), View("mf"), View("move-focus"),
                     View("ft"), View("focus-tab"), View("powershell"),
                     View("pwsh"), View("cmd"), View("mshta"), View("bash"),
                     View("sh"), View("wsl"), View("curl"), View("wget"),
                     View("conhost"), View("cscript"), View("wscript"),
                     View("certutil")}) {
      if (first_cmd == tok) {
        return true;
      }
    }
  }

  // wsl.exe (and bare wsl at command position with command-shaped execution
  // flags/shells) while sparing benign admin commands (`wsl --list`,
  // `wsl --status`, `wsl --shutdown`) and developer prose (`In WSL, run ...`,
  // `Install WSL from https://...`, `Use WSL with bash or zsh`).
  for (size_t at = FindWord(t, "wsl"); at != View::npos;
       at = FindWord(t, "wsl", at + 1)) {
    const bool has_exe = t.substr(at + 3, 4) == ".exe";
    const View rest = After(t, at + 3);
    if (rest.empty() || !IsBlank(rest[0])) {
      continue;
    }
    if (!has_exe && !IsCommandBoundaryBefore(t, at)) {
      continue;
    }
    if (PipedIntoShell(t, at + 3)) {
      return true;
    }
    View cursor = SkipBlanks(rest);
    bool saw_user_or_distro = false;
    // Walk up to 3 leading switches (-d <distro>, -u <user>, --cd <dir>,
    // --distribution <distro>, --user <user>) looking for execution flags
    // (-e, --exec, --) or an immediate shell/downloader/interpreter command.
    for (int step = 0; step < 3 && !cursor.empty(); ++step) {
      const size_t tok_len = WordLength(cursor);
      const View tok = cursor.substr(0, tok_len);
      if (tok == "-e" || tok == "--exec" || tok == "--") {
        return true;
      }
      if (tok == "-d" || tok == "--distribution" || tok == "-u" ||
          tok == "--user" || tok == "--cd" || tok == "--shell-type") {
        saw_user_or_distro = true;
        cursor = SkipBlanks(cursor.substr(tok_len));
        // Skip the switch argument token.
        size_t arg_len = 0;
        while (arg_len < cursor.size() && !IsBlank(cursor[arg_len])) {
          ++arg_len;
        }
        cursor = SkipBlanks(cursor.substr(arg_len));
        continue;
      }
      break;
    }
    if (cursor.empty()) {
      continue;
    }
    if (cursor.starts_with("/bin/") || cursor.starts_with("/usr/bin/") ||
        cursor.starts_with("http://") || cursor.starts_with("https://")) {
      return true;
    }
    const View first_cmd = BaseCommandName(cursor.substr(0, WordLength(cursor)));
    for (View exec_tok : {View("bash"), View("sh"), View("zsh"), View("dash"),
                          View("curl"), View("wget"), View("python"),
                          View("python3"), View("perl"), View("base64"),
                          View("eval"), View("cmd"), View("powershell"),
                          View("pwsh")}) {
      if (first_cmd == exec_tok) {
        return true;
      }
    }
    if (saw_user_or_distro && cursor.starts_with("-e")) {
      return true;
    }
  }

  // finger.exe LOLBin (e.g. `finger.exe user@evil.example | cmd`).
  for (size_t at = FindWord(t, "finger"); at != View::npos;
       at = FindWord(t, "finger", at + 1)) {
    const bool has_exe = t.substr(at + 6, 4) == ".exe";
    const View rest = After(t, at + 6);
    if (has_exe) {
      if (ContainsAny(rest, {"@", "|", ">", "http://", "https://"})) {
        return true;
      }
    } else if (IsCommandBoundaryBefore(t, at)) {
      const View trimmed = SkipBlanks(rest);
      const size_t first_blank = trimmed.find(' ');
      const View first_tok = first_blank == View::npos
                                 ? trimmed
                                 : trimmed.substr(0, first_blank);
      if (Contains(first_tok, "@") &&
          (PipedIntoShell(t, at + 6) || Contains(rest, " >"))) {
        return true;
      }
    }
  }

  // makecab LOLBin (copy/compress from UNC/URL or with CAB/DDF/flag args).
  for (size_t at = FindWord(t, "makecab"); at != View::npos;
       at = FindWord(t, "makecab", at + 1)) {
    const View rest = After(t, at + 7);
    if (StartsWithFlag(rest) ||
        ContainsAny(rest, {"\\\\", "http://", "https://", ".exe", ".dll",
                           ".cab", ".ddf", "%temp%", "%appdata%"})) {
      return true;
    }
  }

  // expand LOLBin (CAB/UNC extraction). Ordinary English prose ("Click to
  // expand the section", "Please expand the directory under \\fileserver\...")
  // and Unix `expand -t 4 file.txt` stay 0 FP.
  for (size_t at = FindWord(t, "expand"); at != View::npos;
       at = FindWord(t, "expand", at + 1)) {
    const bool has_exe = t.substr(at + 6, 4) == ".exe";
    const View rest = After(t, at + 6);
    if (rest.empty() || !IsBlank(rest[0])) {
      continue;
    }
    if (!has_exe && !IsCommandBoundaryBefore(t, at)) {
      continue;
    }
    const View trimmed = SkipBlanks(rest);
    if (trimmed.starts_with("-f:") || trimmed.starts_with("/f:") ||
        trimmed.starts_with("\\\\")) {
      return true;
    }
    const size_t first_end = trimmed.find(' ');
    const View first_arg =
        first_end == View::npos ? trimmed : trimmed.substr(0, first_end);
    if (first_arg.ends_with(".cab") ||
        (Contains(rest, ".cab") &&
         (trimmed.starts_with("\"") || trimmed.starts_with("'") ||
          trimmed.starts_with("c:\\") || trimmed.starts_with("%") ||
          trimmed.starts_with("-r") || trimmed.starts_with("/r") ||
          trimmed.starts_with("-d") || trimmed.starts_with("/d")))) {
      return true;
    }
    if (has_exe &&
        (StartsWithFlag(rest) ||
         trimmed.starts_with("http://") || trimmed.starts_with("https://") ||
         trimmed.starts_with("\"") || trimmed.starts_with("'") ||
         trimmed.starts_with("c:\\") || trimmed.starts_with("%"))) {
      return true;
    }
  }

  // SyncAppvPublishingServer (.exe / .vbs / bare) PowerShell execution proxy.
  for (size_t at = FindWord(t, "syncappvpublishingserver"); at != View::npos;
       at = FindWord(t, "syncappvpublishingserver", at + 1)) {
    size_t end = at + 24;
    if (t.substr(end, 4) == ".vbs") {
      end += 4;
    }
    const View rest = After(t, end);
    if (StartsWithFlag(rest) ||
        ContainsAny(rest, {";", "\"", "'", "|", "&", "http://", "https://",
                           "\\\\"}) ||
        HasWordAny(rest, {"iex", "irm", "iwr", "start-process", "new-object",
                          "powershell", "cmd", "mshta"})) {
      return true;
    }
  }

  return false;
}

bool CheckLowered(View t) {
  return PowerShellCommand(t) || CmdCommand(t) || MshtaCommand(t) ||
         FetchedAndRun(t) || ShellSubshellFetch(t) || Base64PipedToShell(t) ||
         InvokeExpression(t) || DangerousProtocolHandler(t) ||
         FileFixWebDavOrUncPayload(t) || BorrowedTools(t);
}

bool LooksLikeCommandText(View text) {
  const std::string normalized = NormalizeUnicodeAndLower(text);
  if (CheckLowered(normalized)) {
    return true;
  }
  const std::string clean = Deobfuscate(normalized);
  if (clean != normalized && CheckLowered(clean)) {
    return true;
  }
  return false;
}

// Without the blank space a page pads a command with.
View Trimmed(View text) {
  const auto is_space = [](char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
  };
  while (!text.empty() && is_space(text.front())) {
    text.remove_prefix(1);
  }
  while (!text.empty() && is_space(text.back())) {
    text.remove_suffix(1);
  }
  return text;
}

}  // namespace

std::string DeobfuscateShellCommand(std::string_view text) {
  if (text.size() > kMaxLength) {
    text = text.substr(0, kMaxLength);
  }
  return Deobfuscate(NormalizeUnicodeAndLower(text));
}

bool LooksLikeShellCommand(std::string_view text) {
  text = Trimmed(text);
  if (text.size() < kMinLength) {
    return false;
  }
  if (text.size() > kMaxLength) {
    // Padding must not hide a command: a page can put > 64 KB of whitespace,
    // NBSP, right-side # comment padding, or filler around a command. Up to
    // kScanCap, compact horizontal whitespace and right-side comments first so
    // space-separated command flags still stay within kReach, and scan in
    // overlapping windows if still large.
    if (text.size() <= kScanCap) {
      const std::string normalized = NormalizeUnicodeAndLower(text);
      const std::string compacted =
          StripRightSideCommentAndCollapseSpaces(normalized);
      if (compacted.size() <= kMaxLength) {
        if (CheckLowered(compacted)) {
          return true;
        }
        const std::string clean = Deobfuscate(compacted);
        return clean != compacted && CheckLowered(clean);
      }
      for (size_t at = 0; at < compacted.size(); at += kEdge) {
        const View win = View(compacted).substr(at, kEdge + kReach);
        if (CheckLowered(win)) {
          return true;
        }
        const std::string clean = Deobfuscate(win);
        if (clean != win && CheckLowered(clean)) {
          return true;
        }
      }
      return false;
    }
    // Huge text (> 1 MB): what a terminal runs is still at one end.
    return LooksLikeCommandText(text.substr(0, kEdge)) ||
           LooksLikeCommandText(text.substr(text.size() - kEdge));
  }
  return LooksLikeCommandText(text);
}

}  // namespace guards
}  // namespace boring
