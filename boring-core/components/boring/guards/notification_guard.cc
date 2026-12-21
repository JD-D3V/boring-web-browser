// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/notification_guard.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>

namespace boring {
namespace guards {

namespace {

using View = std::string_view;

constexpr size_t kMaxTextScan = 64 * 1024;
constexpr size_t kWindowBefore = 160;
constexpr size_t kWindowAfter = 180;

char Lower(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool IsAsciiDigit(char c) {
  return c >= '0' && c <= '9';
}

bool IsAsciiHex(char c) {
  return IsAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool IsWordChar(char c) {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

std::string NormalizeHost(View host) {
  while (!host.empty() && (host.front() == ' ' || host.front() == '\t')) {
    host.remove_prefix(1);
  }
  while (!host.empty() && (host.back() == ' ' || host.back() == '\t' ||
                           host.back() == '.')) {
    host.remove_suffix(1);
  }
  std::string out;
  out.reserve(host.size());
  for (char c : host) {
    out.push_back(Lower(c));
  }
  return out;
}

// Normalizes UTF-8 text: strips zero-width chars, folds smart quotes,
// collapses whitespace (including NBSP) to a single space, lowercases ASCII.
std::string NormalizeText(View raw) {
  if (raw.size() > kMaxTextScan) {
    raw = raw.substr(0, kMaxTextScan);
  }
  std::string out;
  out.reserve(raw.size());
  bool prev_space = true;

  auto push_space = [&]() {
    if (!prev_space) {
      out.push_back(' ');
      prev_space = true;
    }
  };

  for (size_t i = 0; i < raw.size();) {
    const unsigned char b0 = static_cast<unsigned char>(raw[i]);
    if (b0 < 0x80) {
      const char c = static_cast<char>(b0);
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' ||
          c == '\f') {
        push_space();
      } else {
        out.push_back(Lower(c));
        prev_space = false;
      }
      ++i;
      continue;
    }
    // UTF-8 2-byte NBSP (U+00A0: C2 A0) or soft hyphen (U+00AD: C2 AD).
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
    // UTF-8 3-byte sequences: zero-width chars and smart quotes.
    if (b0 == 0xE2 && i + 2 < raw.size()) {
      const unsigned char b1 = static_cast<unsigned char>(raw[i + 1]);
      const unsigned char b2 = static_cast<unsigned char>(raw[i + 2]);
      // U+200B..U+200F, U+202A..U+202E, U+2060..U+2069
      if (b1 == 0x80 &&
          ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) {
        i += 3;
        continue;
      }
      if (b1 == 0x81 && b2 >= 0xA0 && b2 <= 0xA9) {
        i += 3;
        continue;
      }
      // Smart single quotes U+2018, U+2019
      if (b1 == 0x80 && (b2 == 0x98 || b2 == 0x99)) {
        out.push_back('\'');
        prev_space = false;
        i += 3;
        continue;
      }
      // Smart double quotes U+201C, U+201D
      if (b1 == 0x80 && (b2 == 0x9C || b2 == 0x9D)) {
        out.push_back('"');
        prev_space = false;
        i += 3;
        continue;
      }
    }
    // UTF-8 BOM U+FEFF (EF BB BF).
    if (b0 == 0xEF && i + 2 < raw.size() &&
        static_cast<unsigned char>(raw[i + 1]) == 0xBB &&
        static_cast<unsigned char>(raw[i + 2]) == 0xBF) {
      i += 3;
      continue;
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
  while ((from = text.find(phrase, from)) != View::npos) {
    const bool left_word = IsWordChar(phrase.front());
    const bool right_word = IsWordChar(phrase.back());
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

bool HasPhraseAny(View text, std::initializer_list<View> phrases) {
  for (View phrase : phrases) {
    if (FindPhrase(text, phrase) != View::npos) {
      return true;
    }
  }
  return false;
}

// Matches "<number> <noun>" where noun is one of `nouns`, or "<verb> <number>
// <noun>" for fake threat-count claims like "found 5 threats" / "3 viruses".
bool HasCountedThreat(View text) {
  static constexpr View kThreatNouns[] = {
      "virus",   "viruses",  "threat",     "threats",   "trojan",
      "trojans", "malware",  "infection",  "infections", "spyware",
      "critical threat", "critical threats", "critical error",
      "critical errors", "infected file", "infected files",
  };
  for (size_t i = 0; i < text.size(); ++i) {
    if (!IsAsciiDigit(text[i])) {
      continue;
    }
    if (i > 0 && IsWordChar(text[i - 1])) {
      continue;
    }
    size_t j = i;
    while (j < text.size() && IsAsciiDigit(text[j])) {
      ++j;
    }
    if (j >= text.size() || text[j] != ' ') {
      i = j;
      continue;
    }
    const View after = text.substr(j + 1);
    for (View noun : kThreatNouns) {
      if (after.size() >= noun.size() &&
          after.substr(0, noun.size()) == noun &&
          (after.size() == noun.size() || !IsWordChar(after[noun.size()]))) {
        return true;
      }
    }
    i = j;
  }
  return false;
}

bool HostIsOrSubdomainOf(View host, View domain) {
  if (host == domain) {
    return true;
  }
  return host.size() > domain.size() &&
         host.compare(host.size() - domain.size(), domain.size(), domain) ==
             0 &&
         host[host.size() - domain.size() - 1] == '.';
}

bool IsStrictSubdomainOf(View host, View suffix) {
  return host.size() > suffix.size() + 1 &&
         host.compare(host.size() - suffix.size(), suffix.size(), suffix) ==
             0 &&
         host[host.size() - suffix.size() - 1] == '.';
}

bool IsLoopbackHost(View host) {
  return host == "localhost" || host == "127.0.0.1" || host == "::1" ||
         host == "[::1]" || IsStrictSubdomainOf(host, "localhost");
}

bool IsIpv4Literal(View host) {
  if (host.empty()) {
    return false;
  }
  int parts = 0;
  size_t i = 0;
  while (i < host.size()) {
    if (parts >= 4) {
      return false;
    }
    size_t start = i;
    unsigned int value = 0;
    while (i < host.size() && IsAsciiDigit(host[i])) {
      value = value * 10 + static_cast<unsigned int>(host[i] - '0');
      if (value > 255) {
        return false;
      }
      ++i;
    }
    if (i == start || i - start > 3) {
      return false;
    }
    ++parts;
    if (i == host.size()) {
      break;
    }
    if (host[i] != '.') {
      return false;
    }
    ++i;
    if (i == host.size()) {
      return false;
    }
  }
  return parts == 4;
}

bool IsIpv6Literal(View host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  if (host.size() < 2 || host.find(':') == View::npos) {
    return false;
  }
  bool saw_colon = false;
  for (char c : host) {
    if (c == ':') {
      saw_colon = true;
    } else if (!IsAsciiHex(c) && c != '.') {
      return false;
    }
  }
  return saw_colon;
}

// Checks whether the CTA at `cta_pos` is directly negated or quoted in
// security-education prose (e.g., "Never click Allow to verify you are human",
// "Scammers tell you to click Allow").
bool IsEducationalOrNegatedCta(View text, size_t cta_pos) {
  const size_t start = cta_pos > 48 ? cta_pos - 48 : 0;
  View prefix = text.substr(start, cta_pos - start);
  // Stop at the last sentence break so "Do not close this tab. Click Allow..."
  // is never treated as negating "Click Allow".
  const size_t last_break = prefix.find_last_of(".!?\n");
  if (last_break != View::npos) {
    prefix = prefix.substr(last_break + 1);
  }
  return HasPhraseAny(
      prefix,
      {"never", "do not", "don't", "dont", "avoid", "refuse to",
       "telling you to", "tell you to", "ask you to", "asks you to",
       "asking you to", "trick you into", "tricks you into", "tricking you",
       "fake prompt", "fake captcha", "scammers", "fraudsters", "beware",
       "example:", "such as", "saying", "say \""});
}

// Checks whether a direct button CTA ("click allow", "press allow", etc.)
// or a notification-enable CTA ("allow notifications", etc.) appears, and
// inspects its surrounding window for deceptive pretexts.
bool MatchesPretextInWindow(View text,
                            size_t cta_pos,
                            size_t cta_len,
                            bool is_direct_button_cta,
                            NotificationTrapKind* out_kind) {
  const size_t win_start = cta_pos > kWindowBefore ? cta_pos - kWindowBefore : 0;
  const size_t win_end = std::min(text.size(), cta_pos + cta_len + kWindowAfter);
  const View window = text.substr(win_start, win_end - win_start);
  const View after_cta =
      text.substr(cta_pos + cta_len,
                  std::min(kWindowAfter, text.size() - (cta_pos + cta_len)));

  // 1. Fake CAPTCHA / robot verification traps.
  if (HasPhraseAny(
          window,
          {"verify you are human", "verify you're human",
           "verify that you are human", "verify that you're human",
           "prove you are human", "prove you're human",
           "confirm you are human", "confirm you're human",
           "verify you are not a robot", "verify you're not a robot",
           "prove you are not a robot", "prove you're not a robot",
           "confirm you are not a robot", "confirm you're not a robot",
           "i am not a robot", "not a robot", "not a bot",
           "human verification", "robot check", "bot check",
           "captcha verification", "complete the captcha",
           "pass the captcha", "pass captcha", "complete captcha",
           "verify captcha", "verify your browser", "anti-bot verification",
           "complete human check", "robot verification"})) {
    *out_kind = NotificationTrapKind::kFakeCaptchaVerification;
    return true;
  }

  // 2. Fake antivirus / security remediation traps.
  if (HasPhraseAny(
          window,
          {"remove virus", "remove viruses", "remove malware",
           "remove threat", "remove threats", "clean your pc",
           "clean your computer", "clean your device", "clean virus",
           "clean malware", "fix your pc", "fix your computer",
           "fix your browser", "scan your pc", "scan your computer",
           "scan for viruses", "protect your pc", "protect your device",
           "renew antivirus", "renew mcafee", "renew norton",
           "unblock your browser", "unblock your computer",
           "unblock this page", "pc is infected", "computer is infected",
           "device is infected", "system is infected", "viruses detected",
           "viruses found", "threats detected", "threats found",
           "malware detected", "virus detected", "trojan detected",
           "remove the infection"})) {
    *out_kind = NotificationTrapKind::kFakeSecurityOrVirusAlert;
    return true;
  }

  // 3. Fake media / download / continue / age-gate traps.
  // For "allow/enable notifications", guard against legitimate phrasing like
  // "Enable notifications to get notified when new videos are ready to watch".
  const bool calm_notify_purpose =
      !is_direct_button_cta &&
      HasPhraseAny(after_cta.substr(0, std::min<size_t>(after_cta.size(), 64)),
                   {"to get notified", "to be notified", "to receive alerts",
                    "to receive updates", "to receive messages",
                    "to receive reminders", "for new messages",
                    "for calendar", "for breaking news", "for updates",
                    "for order updates", "for reminders", "when your",
                    "when new"});

  if (!calm_notify_purpose &&
      HasPhraseAny(
          window,
          {"to continue", "to proceed", "to watch", "to play the video",
           "to play video", "to play this video", "to stream",
           "to view the video", "to view this video", "to view this content",
           "to view the content", "to view this page", "to download",
           "to start download", "to start your download", "to begin download",
           "to resume download", "to unlock", "to access the file",
           "to access this file", "to access this page", "to access the site",
           "to open the file", "to open this file", "to get the file",
           "to get the link", "to redirect", "to be redirected",
           "to enter the site", "to enter this site",
           "to confirm you are 18", "to confirm your age",
           "to verify your age", "confirm you are 18", "if you are 18",
           "if you're 18", "if you are over 18", "are you 18",
           "continue watching", "continue to site", "continue to the site",
           "continue to page", "continue to download",
           "your download is ready", "file is ready to download",
           "video is ready to play", "press allow to continue",
           "click allow to continue"})) {
    *out_kind = NotificationTrapKind::kFakeMediaOrDownloadGate;
    return true;
  }

  return false;
}

bool MatchesAuthenticVendorHost(View host, View brand_group) {
  if (host.empty()) {
    return false;
  }
  if (brand_group == "mcafee") {
    return HostIsOrSubdomainOf(host, "mcafee.com");
  }
  if (brand_group == "norton") {
    return HostIsOrSubdomainOf(host, "norton.com") ||
           HostIsOrSubdomainOf(host, "nortonlifelock.com") ||
           HostIsOrSubdomainOf(host, "gendigital.com");
  }
  if (brand_group == "microsoft") {
    return HostIsOrSubdomainOf(host, "microsoft.com") ||
           HostIsOrSubdomainOf(host, "live.com") ||
           HostIsOrSubdomainOf(host, "office.com") ||
           HostIsOrSubdomainOf(host, "outlook.com");
  }
  if (brand_group == "apple") {
    return HostIsOrSubdomainOf(host, "apple.com") ||
           HostIsOrSubdomainOf(host, "icloud.com");
  }
  if (brand_group == "paypal") {
    return HostIsOrSubdomainOf(host, "paypal.com");
  }
  if (brand_group == "amazon") {
    return HostIsOrSubdomainOf(host, "amazon.com") ||
           HostIsOrSubdomainOf(host, "amazon.co.uk") ||
           HostIsOrSubdomainOf(host, "amazon.ca") ||
           HostIsOrSubdomainOf(host, "amazon.de");
  }
  return false;
}

bool HasDeviceCompromiseClaim(View text) {
  return HasPhraseAny(
      text,
      {"your pc is infected", "your pc has been infected",
       "your computer is infected", "your computer has been infected",
       "your device is infected", "your device has been infected",
       "your mac is infected", "your mac has been infected",
       "your phone is infected", "your system is infected",
       "your system has been infected", "pc is infected",
       "computer is infected", "device is infected", "system is infected",
       "your pc is at risk", "your pc is unprotected", "your pc is damaged",
       "your pc is heavily damaged", "your computer is at risk",
       "your computer is compromised", "your computer has been hacked",
       "your device is compromised", "your device is at risk",
       "your mac is compromised", "your mac has been hacked",
       "your browser is infected", "your browser has been blocked",
       "your windows is infected", "your ip is exposed",
       "your ip address is exposed", "your ip has been compromised",
       "virus detected on your", "viruses detected on your",
       "trojan detected on your", "malware detected on your",
       "spyware detected on your", "ransomware detected on your",
       "threat detected on your", "threats detected on your",
       "threats found on your", "viruses found on your",
       "your windows license has expired", "your windows licence has expired",
       "windows license expired", "windows licence expired"});
}

// Well-known free-hosting, serverless, object-storage, and dynamic tunnel
// suffixes whose tenant subdomains are frequently abused for notification spam.
constexpr View kFreeHostingSuffixes[] = {
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "netlify.app",
    "vercel.app",
    "web.app",
    "firebaseapp.com",
    "appspot.com",
    "azurewebsites.net",
    "azurestaticapps.net",
    "blob.core.windows.net",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "glitch.me",
    "replit.app",
    "repl.co",
    "surge.sh",
    "webflow.io",
    "carrd.co",
    "wixsite.com",
    "blogspot.com",
    "000webhostapp.com",
    "duckdns.org",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "user.fm",
    "ipfs.dweb.link",
    "eth.limo",
};

// Legitimate email, calendar, chat, and workspace communication origins where
// notification permission requests are genuinely expected by users.
constexpr View kLegitimateNotificationHosts[] = {
    "mail.google.com",
    "calendar.google.com",
    "chat.google.com",
    "meet.google.com",
    "messages.google.com",
    "voice.google.com",
    "docs.google.com",
    "drive.google.com",
    "outlook.live.com",
    "outlook.office.com",
    "outlook.office365.com",
    "teams.microsoft.com",
    "teams.live.com",
    "mail.yahoo.com",
    "calendar.yahoo.com",
    "mail.proton.me",
    "calendar.proton.me",
    "proton.me",
    "fastmail.com",
    "icloud.com",
    "web.whatsapp.com",
    "web.telegram.org",
    "discord.com",
    "slack.com",
    "messenger.com",
    "element.io",
    "zoom.us",
    "webex.com",
    "notion.so",
    "linear.app",
    "github.com",
    "gitlab.com",
    "trello.com",
    "asana.com",
    "figma.com",
    "basecamp.com",
    "zoho.com",
    "mail.zoho.com",
    "calendar.zoho.com",
    "hey.com",
    "tuta.com",
    "tutanota.com",
};

}  // namespace

NotificationTrapResult ClassifyNotificationPermissionTrap(
    std::string_view text) {
  NotificationTrapResult result;
  if (text.size() < 10) {
    return result;
  }
  const std::string norm = NormalizeText(text);
  if (norm.size() < 10) {
    return result;
  }

  static constexpr View kDirectButtonCtas[] = {
      "click allow",     "click 'allow'",    "click \"allow\"",
      "click the allow", "click on allow",   "press allow",
      "press 'allow'",   "press \"allow\"",  "press the allow",
      "tap allow",       "tap 'allow'",      "tap \"allow\"",
      "tap the allow",   "hit allow",        "hit 'allow'",
      "hit \"allow\"",   "select allow",     "choose allow",
      "push allow",
  };
  static constexpr View kPermissionCtas[] = {
      "allow notifications",          "enable notifications",
      "turn on notifications",        "accept notifications",
      "subscribe to notifications",   "allow push notifications",
      "enable push notifications",    "allow browser notifications",
      "enable browser notifications",
  };

  auto check_ctas = [&](const auto& list, bool direct_button) -> bool {
    for (View cta : list) {
      for (size_t at = FindPhrase(norm, cta); at != View::npos;
           at = FindPhrase(norm, cta, at + 1)) {
        if (IsEducationalOrNegatedCta(norm, at)) {
          continue;
        }
        NotificationTrapKind kind = NotificationTrapKind::kNone;
        if (MatchesPretextInWindow(norm, at, cta.size(), direct_button,
                                   &kind)) {
          result.is_trap = true;
          result.kind = kind;
          switch (kind) {
            case NotificationTrapKind::kFakeCaptchaVerification:
              result.reason =
                  "This page asks you to click Allow as a fake human check. "
                  "Real verification checks never ask for notification "
                  "permission.";
              break;
            case NotificationTrapKind::kFakeSecurityOrVirusAlert:
              result.reason =
                  "This page uses a fake virus or security alert to trick you "
                  "into turning on notifications.";
              break;
            case NotificationTrapKind::kFakeMediaOrDownloadGate:
              result.reason =
                  "This page pretends you must click Allow to continue, watch "
                  "media, or download a file.";
              break;
            case NotificationTrapKind::kNone:
              break;
          }
          return true;
        }
      }
    }
    return false;
  };

  if (check_ctas(kDirectButtonCtas, true)) {
    return result;
  }
  check_ctas(kPermissionCtas, false);
  return result;
}

NotificationPayloadResult ClassifyNotificationPayload(
    std::string_view title,
    std::string_view body,
    std::string_view origin_host) {
  NotificationPayloadResult result;
  std::string combined;
  combined.reserve(title.size() + body.size() + 2);
  combined.append(title);
  if (!title.empty() && !body.empty()) {
    combined.append(". ");
  }
  combined.append(body);
  const std::string norm = NormalizeText(combined);
  if (norm.size() < 8) {
    return result;
  }
  const std::string host = NormalizeHost(origin_host);

  // 1. Fake antivirus alerts ("McAfee expired", "Norton found 5 viruses", etc.)
  const bool mentions_mcafee = FindPhrase(norm, "mcafee") != View::npos;
  const bool mentions_norton = FindPhrase(norm, "norton") != View::npos ||
                               FindPhrase(norm, "nortonlifelock") != View::npos;
  const bool mentions_other_av = HasPhraseAny(
      norm, {"avast", "avg antivirus", "bitdefender", "kaspersky",
             "malwarebytes", "totalav", "webroot", "trend micro", "eset",
             "pc protect", "antivirus"});
  const bool mentions_av =
      mentions_mcafee || mentions_norton || mentions_other_av;

  const bool av_scare =
      HasDeviceCompromiseClaim(norm) || HasCountedThreat(norm) ||
      HasPhraseAny(
          norm,
          {"has expired", "is expired", "expired!", "expired.", "expired today",
           "subscription expired", "license expired", "licence expired",
           "protection expired", "protection disabled", "protection is off",
           "protection turned off", "unprotected", "renew now",
           "renew immediately", "renew today", "clean now", "remove now",
           "remove threats", "remove virus", "remove viruses", "scan now",
           "fix now", "critical alert", "critical warning", "security warning",
           "security alert", "urgent action required",
           "immediate action required", "virus detected", "viruses detected",
           "trojan detected", "malware detected", "spyware detected",
           "threats detected", "threats found", "viruses found",
           "auto-renewed", "has been charged"});
  // Also catch compact titles like "McAfee Expired" or "Norton Expired".
  const bool compact_av_expired =
      mentions_av &&
      HasPhraseAny(norm, {"mcafee expired", "norton expired",
                          "antivirus expired", "avast expired",
                          "bitdefender expired", "kaspersky expired",
                          "totalav expired"});

  if (mentions_av && (av_scare || compact_av_expired)) {
    const bool authentic_av =
        (mentions_mcafee && MatchesAuthenticVendorHost(host, "mcafee")) ||
        (mentions_norton && MatchesAuthenticVendorHost(host, "norton"));
    // Even from a vendor host, real web push never claims your PC is infected
    // with counted viruses; only allow calm renewal notices on authentic hosts.
    if (!authentic_av || HasDeviceCompromiseClaim(norm) ||
        HasCountedThreat(norm)) {
      result.is_scam = true;
      result.kind = NotificationScamKind::kFakeAntivirusAlert;
      result.reason =
          "This notification looks like a fake antivirus alert trying to "
          "scare you into clicking or paying.";
      return result;
    }
  }

  // 2. Fake Windows Defender / OS / system alerts.
  const bool mentions_system_security = HasPhraseAny(
      norm,
      {"windows defender", "microsoft defender", "windows security",
       "microsoft security", "apple security", "macos security",
       "system warning", "system alert", "security center", "security centre",
       "firewall alert", "browser security", "android security",
       "windows alert", "system security"});

  const bool system_scare =
      HasDeviceCompromiseClaim(norm) || HasCountedThreat(norm) ||
      HasPhraseAny(
          norm,
          {"virus detected", "viruses detected", "trojan detected",
           "malware detected", "spyware detected", "ransomware detected",
           "threats detected", "threats found", "viruses found",
           "found threats", "found viruses", "clean now", "remove now",
           "remove threats", "remove virus", "scan now", "critical error",
           "critical threat", "action required", "urgent action",
           "your pc", "your computer", "your device", "your mac"});

  // Require real threat/compromise evidence for system security mentions so
  // news notifications like "Microsoft releases Windows Defender update" stay
  // completely clean.
  const bool system_has_threat_word =
      HasDeviceCompromiseClaim(norm) || HasCountedThreat(norm) ||
      HasPhraseAny(
          norm,
          {"infected", "trojan", "spyware", "ransomware", "virus detected",
           "viruses detected", "viruses found", "malware detected",
           "threats detected", "threats found", "found threats",
           "found viruses", "clean now", "remove now", "remove threats",
           "remove virus", "critical error", "at risk", "compromised",
           "hacked", "unprotected", "damaged"});

  if (HasDeviceCompromiseClaim(norm) ||
      (mentions_system_security && system_scare && system_has_threat_word) ||
      (HasCountedThreat(norm) &&
       HasPhraseAny(norm, {"found", "detected", "remove", "clean", "scan",
                           "warning", "alert", "critical", "urgent",
                           "infected", "pc", "computer", "device", "system"}))) {
    result.is_scam = true;
    result.kind = NotificationScamKind::kFakeSystemAlert;
    result.reason =
        "This notification pretends to be a system security warning. Websites "
        "cannot scan your computer for viruses.";
    return result;
  }

  // 3. Fake urgent account suspension / unauthorized charge push scams.
  const bool mentions_account_brand = HasPhraseAny(
      norm, {"paypal", "amazon", "apple id", "icloud", "microsoft account",
             "bank account", "chase", "wells fargo", "bank of america",
             "citibank", "hsbc", "barclays", "coinbase", "netflix",
             "usps", "fedex", "dhl", "ups"});
  const bool urgent_account_scare = HasPhraseAny(
      norm,
      {"account suspended", "account has been suspended", "account locked",
       "account has been locked", "account disabled", "account compromised",
       "unauthorized charge", "unauthorised charge",
       "unauthorized transaction", "unauthorised transaction",
       "suspicious login", "unusual sign-in", "payment declined",
       "will be permanently closed", "will be suspended"});
  const bool push_pressure = HasPhraseAny(
      norm, {"click here", "click now", "tap here", "verify immediately",
             "verify now", "unlock now", "unlock immediately",
             "act immediately", "act now", "cancel immediately",
             "within 24 hours", "urgent action", "immediate action"});

  if (mentions_account_brand && urgent_account_scare && push_pressure) {
    const bool authentic_account_host =
        (FindPhrase(norm, "paypal") != View::npos &&
         MatchesAuthenticVendorHost(host, "paypal")) ||
        (FindPhrase(norm, "amazon") != View::npos &&
         MatchesAuthenticVendorHost(host, "amazon")) ||
        ((FindPhrase(norm, "apple id") != View::npos ||
          FindPhrase(norm, "icloud") != View::npos) &&
         MatchesAuthenticVendorHost(host, "apple")) ||
        (FindPhrase(norm, "microsoft account") != View::npos &&
         MatchesAuthenticVendorHost(host, "microsoft"));
    if (!authentic_account_host) {
      result.is_scam = true;
      result.kind = NotificationScamKind::kFakeUrgentAccountScam;
      result.reason =
          "This notification uses urgent account trouble wording to pressure "
          "you into clicking a link.";
      return result;
    }
  }

  return result;
}

bool IsFreeHostingTenantHost(std::string_view host) {
  const std::string norm = NormalizeHost(host);
  if (norm.empty()) {
    return false;
  }
  for (View suffix : kFreeHostingSuffixes) {
    if (IsStrictSubdomainOf(norm, suffix)) {
      return true;
    }
  }
  return false;
}

bool IsRawIpHost(std::string_view host) {
  const std::string norm = NormalizeHost(host);
  return IsIpv4Literal(norm) || IsIpv6Literal(norm);
}

bool IsLegitimateNotificationOrigin(std::string_view host) {
  const std::string norm = NormalizeHost(host);
  if (norm.empty()) {
    return false;
  }
  for (View allowed : kLegitimateNotificationHosts) {
    if (HostIsOrSubdomainOf(norm, allowed)) {
      return true;
    }
  }
  return false;
}

NotificationPermissionVerdict EvaluateNotificationPermission(
    const NotificationPermissionContext& ctx) {
  NotificationPermissionVerdict verdict;
  const std::string host = NormalizeHost(ctx.host);
  const std::string scheme = NormalizeHost(ctx.scheme);

  verdict.is_free_hosting_tenant = IsFreeHostingTenantHost(host);
  verdict.is_raw_ip = IsRawIpHost(host);
  verdict.is_known_communication_site = IsLegitimateNotificationOrigin(host);

  // 1. Deceptive permission trap text on the requesting page always blocks.
  if (!ctx.page_text.empty()) {
    const NotificationTrapResult trap =
        ClassifyNotificationPermissionTrap(ctx.page_text);
    if (trap.is_trap) {
      verdict.decision = NotificationPermissionDecision::kBlockRequest;
      verdict.trap_kind = trap.kind;
      verdict.reason = trap.reason;
      return verdict;
    }
  }

  // 2. Hard blocks: scam-listed, active scam tab, lookalike, punycode spoof.
  if (ctx.familiarity == SiteFamiliarity::kBlockedOrScamListed) {
    verdict.decision = NotificationPermissionDecision::kBlockRequest;
    verdict.reason = "Blocked notifications from a flagged scam site.";
    return verdict;
  }
  if (ctx.tab_looks_like_scam) {
    verdict.decision = NotificationPermissionDecision::kBlockRequest;
    verdict.reason =
        "Blocked notifications because this tab shows scam behavior.";
    return verdict;
  }
  if (ctx.is_lookalike || ctx.is_punycode_spoof) {
    verdict.decision = NotificationPermissionDecision::kBlockRequest;
    verdict.reason =
        "Blocked notifications from a lookalike or spoofed web address.";
    return verdict;
  }

  // Non-HTTPS non-localhost origins cannot safely ask for push notifications.
  if (!scheme.empty() && scheme != "https" && !IsLoopbackHost(host)) {
    verdict.decision = NotificationPermissionDecision::kBlockRequest;
    verdict.reason = "Blocked notifications from an unencrypted connection.";
    return verdict;
  }

  // 3. Popunder / unsolicited requests from untrusted or high-risk origins.
  if (ctx.is_popunder_or_unsolicited &&
      (verdict.is_raw_ip || verdict.is_free_hosting_tenant ||
       ctx.familiarity == SiteFamiliarity::kNewToYou)) {
    verdict.decision = NotificationPermissionDecision::kBlockRequest;
    verdict.reason =
        "Blocked an unsolicited notification request from an untrusted origin.";
    return verdict;
  }

  // 4. Legitimate communication/productivity sites (email, calendar, chat)
  // are allowed normally unless they triggered a hard block above or are a
  // popunder.
  if (verdict.is_known_communication_site && !ctx.is_popunder_or_unsolicited) {
    verdict.decision = NotificationPermissionDecision::kAllowPrompt;
    verdict.reason =
        "Allowed normal notification prompt for a recognized communication "
        "site.";
    return verdict;
  }

  // 5. Raw IP origins (non-loopback) are quiet-gated.
  if (verdict.is_raw_ip && !IsLoopbackHost(host)) {
    verdict.decision = NotificationPermissionDecision::kQuietPrompt;
    verdict.reason =
        "Kept notification request quiet because this site uses a raw IP "
        "address.";
    return verdict;
  }

  // 6. Popunder or unsolicited requests on other sites are quiet-gated.
  if (ctx.is_popunder_or_unsolicited) {
    verdict.decision = NotificationPermissionDecision::kQuietPrompt;
    verdict.reason =
        "Kept notification request quiet because it opened without your "
        "request.";
    return verdict;
  }

  // 7. Known sites (regularly visited or marked known) with user intent pass.
  if (ctx.familiarity == SiteFamiliarity::kKnown && ctx.prior_dismissals < 2) {
    verdict.decision = NotificationPermissionDecision::kAllowPrompt;
    verdict.reason = "Allowed normal notification prompt for a known site.";
    return verdict;
  }

  // 8. Free-hosting tenant subdomains are quiet-gated unless already known.
  if (verdict.is_free_hosting_tenant) {
    verdict.decision = NotificationPermissionDecision::kQuietPrompt;
    verdict.reason =
        "Kept notification request quiet for a free-hosting subdomain.";
    return verdict;
  }

  // 9. New-to-you sites are quiet-gated so first-visit push traps cannot
  // ambush users.
  if (ctx.familiarity == SiteFamiliarity::kNewToYou) {
    verdict.decision = NotificationPermissionDecision::kQuietPrompt;
    verdict.reason =
        "Kept notification request quiet because this site is new to you.";
    return verdict;
  }

  // 10. Repeatedly dismissed or gestureless requests are quiet-gated.
  if (ctx.prior_dismissals >= 2 || !ctx.has_user_gesture) {
    verdict.decision = NotificationPermissionDecision::kQuietPrompt;
    verdict.reason =
        "Kept notification request quiet because it was not triggered by your "
        "click.";
    return verdict;
  }

  verdict.decision = NotificationPermissionDecision::kAllowPrompt;
  verdict.reason = "Allowed normal notification prompt.";
  return verdict;
}

}  // namespace guards
}  // namespace boring
