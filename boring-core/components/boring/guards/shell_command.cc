// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/shell_command.h"

#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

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

char Lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAlpha(char c) {
  return c >= 'a' && c <= 'z';
}

bool IsAlnum(char c) {
  return IsAlpha(c) || (c >= '0' && c <= '9');
}

bool IsWordChar(char c) {
  return IsAlnum(c) || c == '_';
}

bool IsBlank(char c) {
  return c == ' ' || c == '\t';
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

// What follows a command word that ends at `end`, past a ".exe" (and an
// optional closing quote on a quoted executable path), to the end of its line:
// a one-liner keeps its options on one line, and prose that happens to mention
// a command does not.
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
      if (has_subshell &&
          HasWordAny(rest, {"curl", "wget"}) &&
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

// Windows tools that scammers borrow to fetch and run things. Each one
// counts only with the option or target that makes it do that.
bool BorrowedTools(View t) {
  struct Tool {
    View word;
    std::vector<View> signs;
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
  return false;
}

bool CheckLowered(View t) {
  return PowerShellCommand(t) || CmdCommand(t) || MshtaCommand(t) ||
         FetchedAndRun(t) || ShellSubshellFetch(t) || Base64PipedToShell(t) ||
         InvokeExpression(t) || BorrowedTools(t);
}

// Strips cmd caret escapes (p^o^w^e^r^s^h^e^l^l), PowerShell inline backtick
// escapes (i`e`x, i`r`m), and empty quote splits (m""shta) inside tokens.
std::string Deobfuscate(View lowered) {
  std::string out;
  out.reserve(lowered.size());
  for (size_t i = 0; i < lowered.size(); ++i) {
    const char c = lowered[i];
    if (c == '^' && i + 1 < lowered.size() &&
        static_cast<unsigned char>(lowered[i + 1]) >= 0x20) {
      continue;
    }
    if (c == '`' && i > 0 && i + 1 < lowered.size() &&
        IsWordChar(lowered[i - 1]) && IsWordChar(lowered[i + 1])) {
      continue;
    }
    if (c == '"' && i + 1 < lowered.size() && lowered[i + 1] == '"' && i > 0 &&
        i + 2 < lowered.size() && IsAlpha(lowered[i - 1]) &&
        IsAlpha(lowered[i + 2])) {
      ++i;
      continue;
    }
    out.push_back(c);
  }
  return out;
}

bool LooksLikeCommandText(View text) {
  std::string lowered;
  lowered.reserve(text.size());
  bool maybe_obfuscated = false;
  for (char c : text) {
    if (c == '^' || c == '`' || c == '"') {
      maybe_obfuscated = true;
    }
    lowered.push_back(Lower(c));
  }
  if (CheckLowered(lowered)) {
    return true;
  }
  if (maybe_obfuscated) {
    const std::string clean = Deobfuscate(lowered);
    if (clean != lowered && CheckLowered(clean)) {
      return true;
    }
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

bool LooksLikeShellCommand(std::string_view text) {
  text = Trimmed(text);
  if (text.size() < kMinLength) {
    return false;
  }
  if (text.size() > kMaxLength) {
    // Padding must not hide a command: a page can put 64 KB of filler on
    // either side of it, or both. Windows of kEdge + kReach, stepping by
    // kEdge, hold every command start with its arguments.
    if (text.size() <= kScanCap) {
      for (size_t at = 0; at < text.size(); at += kEdge) {
        if (LooksLikeCommandText(text.substr(at, kEdge + kReach))) {
          return true;
        }
      }
      return false;
    }
    // Huge text: what a terminal runs is still at one end.
    return LooksLikeCommandText(text.substr(0, kEdge)) ||
           LooksLikeCommandText(text.substr(text.size() - kEdge));
  }
  return LooksLikeCommandText(text);
}

}  // namespace guards
}  // namespace boring
